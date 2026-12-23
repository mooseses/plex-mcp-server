"""Single-owner OAuth 2.1 authorization server for the MCP SDK.

The SDK serves the protocol endpoints (metadata, `/authorize`, `/token` with PKCE,
`/register`, `/revoke`) and checks the bearer token on `/mcp`. This adds:

- storage for clients and tokens (`oauth-state.json` in DATA_DIR; tokens are kept only as
  SHA-256 hashes, written atomically with mode 0600),
- the owner sign-in page at `/login`, checked against an scrypt hash of the owner passphrase,
  with a lockout per source address that survives a restart (`lockout.py`),
- restrictions: a registered redirect URI must be on an allow-list, every token is bound to
  this server's resource URL, refresh tokens rotate, and presenting a rotated refresh token
  again revokes every token of that client.

It is the sign-in layer of the owner's mail connectors, with one scope: the tools this server
registers, less those held back over HTTP.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import re
import secrets
import tempfile
import threading
import time
from collections import deque
from typing import TYPE_CHECKING, Any
from urllib.parse import urlparse

import anyio
import anyio.to_thread
from mcp.server.auth.provider import (
    AccessToken,
    AuthorizationCode,
    AuthorizationParams,
    AuthorizeError,
    OAuthAuthorizationServerProvider,
    RefreshToken,
    RegistrationError,
    construct_redirect_uri,
)
from mcp.shared.auth import OAuthClientInformationFull, OAuthToken
from starlette.responses import RedirectResponse, Response

from owner_auth.lockout import Lockout, client_source, parse_trusted_proxies
from owner_auth.pages import expired_page, login_form, page
from owner_auth.passphrase import parse_passphrase_hash, verify_passphrase

if TYPE_CHECKING:
    from pathlib import Path

    from starlette.requests import Request

logger = logging.getLogger(__name__)

SCOPE = "plex"

DEFAULT_REDIRECT_URIS = (
    "https://claude.ai/api/mcp/auth_callback",
    "https://claude.com/api/mcp/auth_callback",
)

CODE_TTL = 300  # authorization code lifetime (s)
PENDING_TTL = 600  # time allowed to finish the sign-in page (s)
MAX_PENDING = 20
MAX_CLIENTS = 50
MAX_REGISTRATIONS_PER_HOUR = 20
MAX_ATTEMPTS_PER_REQUEST = 3

_LOOPBACK_RE = re.compile(r"^http://(localhost|127\.0\.0\.1|\[::1\])(:\d{1,5})?(/[^\s#]*)?$")
# What a "*" entry of the allow-list may look like, and what may stand for its "*".
_STAR_BASE_RE = re.compile(r"https://[^/*\s]+/([^*\s]*/)?")
_STAR_REST_RE = re.compile(r"[A-Za-z0-9_-]+(/[A-Za-z0-9_-]+)*")
# Google's account linking, which stores one refresh token and doesn't take a new one.
_GOOGLE_LINK_RE = re.compile(r"https://oauth-redirect(-sandbox|-test)?\.googleusercontent\.com/")
_TABLES = ("access", "refresh", "rotated")


class StateSaveError(Exception):
    """The OAuth state couldn't be written to disk; the app answers 503 with this text."""


def _sha(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _norm_url(url: str | None) -> str:
    return (url or "").rstrip("/")


def redirect_matches(entry: str, uri: str) -> bool:
    """True when `uri` is the allow-list's `entry`, or a callback below an `entry` that ends
    in "/*": ChatGPT and Google put an ID that isn't known in advance at the callback's end."""
    if not entry.endswith("*"):
        return uri == entry
    base = entry[:-1]
    return bool(
        _STAR_BASE_RE.fullmatch(base)
        and uri.startswith(base)
        and _STAR_REST_RE.fullmatch(uri[len(base) :])
    )


def keeps_refresh_token(client: OAuthClientInformationFull) -> bool:
    """True for a client whose callbacks are all Google's: its refresh token never rotates."""
    uris = [str(u) for u in client.redirect_uris or []]
    return bool(uris) and all(_GOOGLE_LINK_RE.match(u) for u in uris)


class OwnerOAuthProvider(
    OAuthAuthorizationServerProvider[AuthorizationCode, RefreshToken, AccessToken]
):
    """The SDK's provider interface for exactly one human owner."""

    def __init__(
        self,
        *,
        issuer_url: str,
        resource_url: str,
        password_hash: str,
        data_dir: Path,
        access_note: str,
        extra_redirect_uris: list[str],
        allow_loopback_redirects: bool,
        access_ttl: int,
        refresh_ttl: int,
        trusted_proxies: str,
    ) -> None:
        parse_passphrase_hash(password_hash)  # fail fast on a bad value
        self.issuer_url = issuer_url.rstrip("/")
        self.resource_url = resource_url
        self.password_hash = password_hash
        self.state_path = data_dir / "oauth-state.json"
        self.audit_path = data_dir / "auth-log.jsonl"
        self.lockout = Lockout(data_dir / "oauth-lockout.json")
        self.trusted_proxies = parse_trusted_proxies(trusted_proxies)
        self.access_note = access_note
        self.allowed_redirects = set(DEFAULT_REDIRECT_URIS) | set(extra_redirect_uris)
        self.allow_loopback = allow_loopback_redirects
        self.access_ttl = access_ttl
        self.refresh_ttl = refresh_ttl
        self._lock = threading.RLock()
        self._codes: dict[str, AuthorizationCode] = {}
        self._pending: dict[str, dict[str, Any]] = {}
        self._registrations: deque[float] = deque()
        self._verify_lock = anyio.Lock()  # one scrypt check at a time (memory)
        self._state = self._load()

    # ---------------- persistence ----------------

    def _load(self) -> dict[str, Any]:
        empty: dict[str, Any] = {"clients": {}, "access": {}, "refresh": {}, "rotated": {}}
        try:
            with self.state_path.open(encoding="utf-8") as fh:
                data = json.load(fh)
        except FileNotFoundError:
            return empty
        except (ValueError, OSError) as exc:
            logger.error(
                "Cannot read %s (%s); starting with no clients or tokens", self.state_path, exc
            )
            return empty
        if not isinstance(data, dict):
            return empty
        for key, value in empty.items():
            if not isinstance(data.get(key), dict):
                data[key] = value
        return data

    def _save(self) -> None:
        """Write the state atomically; on failure, drop the unsaved change and raise
        StateSaveError, which the app turns into a 503 instead of a bare 500."""
        now = time.time()
        for table in _TABLES:
            tbl = self._state[table]
            for key in [k for k, v in tbl.items() if v.get("expires_at", now + 1) < now]:
                del tbl[key]
        tmp: str | None = None
        try:
            fd, tmp = tempfile.mkstemp(dir=str(self.state_path.parent), prefix=".oauth-state.")
            try:
                os.fchmod(fd, 0o600)
            except OSError as exc:  # some ACL file systems refuse chmod
                logger.warning("Cannot set mode 0600 on the OAuth state file: %s", exc)
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(self._state, fh)
            os.replace(tmp, self.state_path)
            tmp = None
        except OSError as exc:
            logger.error("Cannot save OAuth state to %s: %s", self.state_path, exc)
            self._state = self._load()  # back to what's on disk
            msg = (
                f"The server cannot write its OAuth state ({type(exc).__name__}: "
                f"{exc.strerror or exc}). Check that {self.state_path.parent} is writable by "
                f"uid {os.getuid()}."
            )
            raise StateSaveError(msg) from None
        finally:
            if tmp is not None:
                with contextlib.suppress(OSError):
                    os.unlink(tmp)

    def _audit(self, event: str, **fields: Any) -> None:
        rec = {"ts": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "event": event, **fields}
        logger.info("auth %s %s", event, json.dumps(fields, ensure_ascii=False))
        try:
            fd = os.open(self.audit_path, os.O_CREAT | os.O_WRONLY | os.O_APPEND, 0o600)
            with os.fdopen(fd, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        except OSError as exc:
            logger.warning("Cannot write the auth audit log: %s", exc)

    # ---------------- clients ----------------

    def _redirect_allowed(self, uri: str) -> bool:
        if self.allow_loopback and _LOOPBACK_RE.match(uri):
            return True
        return any(redirect_matches(entry, uri) for entry in self.allowed_redirects)

    async def get_client(self, client_id: str) -> OAuthClientInformationFull | None:
        with self._lock:
            rec = self._state["clients"].get(client_id)
        return OAuthClientInformationFull.model_validate(rec["info"]) if rec else None

    async def register_client(self, client_info: OAuthClientInformationFull) -> None:
        uris = [str(u) for u in (client_info.redirect_uris or [])]
        bad = [u for u in uris if not self._redirect_allowed(u)]
        if bad:
            self._audit("register_rejected", redirect_uris=uris)
            raise RegistrationError(
                "invalid_redirect_uri", f"Redirect URI not allowed by this server: {bad[0]}"
            )
        if not set(client_info.grant_types or []) <= {"authorization_code", "refresh_token"}:
            raise RegistrationError("invalid_client_metadata", "Unsupported grant_types")
        now = time.time()
        with self._lock:
            while self._registrations and self._registrations[0] < now - 3600:
                self._registrations.popleft()
            if len(self._registrations) >= MAX_REGISTRATIONS_PER_HOUR:
                raise RegistrationError(
                    "invalid_client_metadata", "Too many registrations; try again later"
                )
            self._registrations.append(now)
            clients = self._state["clients"]
            while len(clients) >= MAX_CLIENTS:
                self._drop_client(min(clients, key=lambda c: clients[c].get("last_used", 0)))
            clients[client_info.client_id] = {
                "info": client_info.model_dump(mode="json", exclude_none=True),
                "registered_at": now,
                "last_used": now,
            }
            self._save()
        self._audit(
            "client_registered",
            client_id=client_info.client_id,
            client_name=client_info.client_name,
            redirect_uris=uris,
        )

    def _drop_client(self, client_id: str) -> None:
        self._state["clients"].pop(client_id, None)
        self._drop_tokens(client_id)

    def _drop_tokens(self, client_id: str | None) -> None:
        for table in ("access", "refresh"):
            tbl = self._state[table]
            for key in [k for k, v in tbl.items() if v["client_id"] == client_id]:
                del tbl[key]

    # ---------------- authorization ----------------

    async def authorize(
        self, client: OAuthClientInformationFull, params: AuthorizationParams
    ) -> str:
        if params.resource and _norm_url(params.resource) != _norm_url(self.resource_url):
            raise AuthorizeError(
                "invalid_request", f"Unknown resource; this server is {self.resource_url}"
            )
        if not set(params.scopes or [SCOPE]) <= {SCOPE}:
            raise AuthorizeError("invalid_scope", "Requested scope is not available")
        now = time.time()
        with self._lock:
            for key in [k for k, v in self._pending.items() if v["expires_at"] < now]:
                del self._pending[key]
            while len(self._pending) >= MAX_PENDING:
                del self._pending[min(self._pending, key=lambda k: self._pending[k]["expires_at"])]
            req = secrets.token_urlsafe(32)
            self._pending[req] = {
                "client_id": client.client_id,
                "client_name": client.client_name or "(no name given)",
                "params": params,
                "expires_at": now + PENDING_TTL,
                "attempts": 0,
            }
        return f"{self.issuer_url}/login?req={req}"

    async def load_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: str
    ) -> AuthorizationCode | None:
        with self._lock:
            code = self._codes.get(authorization_code)
        if code and code.client_id == client.client_id and code.expires_at > time.time():
            return code
        return None

    async def exchange_authorization_code(
        self, client: OAuthClientInformationFull, authorization_code: AuthorizationCode
    ) -> OAuthToken:
        with self._lock:
            self._codes.pop(authorization_code.code, None)  # single use
            token = self._issue(str(client.client_id), authorization_code.scopes)
        self._audit("token_issued", client_id=client.client_id, grant="authorization_code")
        return token

    def _issue(
        self, client_id: str, scopes: list[str], refresh: str | None = None
    ) -> OAuthToken:
        """New tokens for the client; `refresh` is the refresh token to keep, if any."""
        now = int(time.time())
        access = "pmcp_at_" + secrets.token_urlsafe(32)
        refresh = refresh or "pmcp_rt_" + secrets.token_urlsafe(32)
        a_sha, r_sha = _sha(access), _sha(refresh)
        common = {"client_id": client_id, "scopes": scopes, "resource": self.resource_url}
        self._state["access"][a_sha] = {
            **common,
            "expires_at": now + self.access_ttl,
            "refresh": r_sha,
        }
        self._state["refresh"][r_sha] = {
            **common,
            "expires_at": now + self.refresh_ttl,
            "access": a_sha,
        }
        if client_id in self._state["clients"]:
            self._state["clients"][client_id]["last_used"] = now
        self._save()
        return OAuthToken(
            access_token=access,
            token_type="Bearer",
            expires_in=self.access_ttl,
            scope=" ".join(scopes),
            refresh_token=refresh,
        )

    # ---------------- tokens ----------------

    async def load_refresh_token(
        self, client: OAuthClientInformationFull, refresh_token: str
    ) -> RefreshToken | None:
        digest = _sha(refresh_token)
        with self._lock:
            rec = self._state["refresh"].get(digest)
            if rec is None:
                rotated = self._state["rotated"].get(digest)
                if rotated and rotated["client_id"] == client.client_id:
                    # A rotated refresh token came back: treat it as stolen.
                    self._drop_tokens(client.client_id)
                    self._save()
                    self._audit("refresh_reuse_detected", client_id=client.client_id)
                return None
            if rec["client_id"] != client.client_id or rec["expires_at"] < time.time():
                return None
            return RefreshToken(
                token=refresh_token,
                client_id=rec["client_id"],
                scopes=self._current(rec["scopes"]),
                expires_at=rec["expires_at"],
                resource=rec["resource"],
                )

    async def exchange_refresh_token(
        self,
        client: OAuthClientInformationFull,
        refresh_token: RefreshToken,
        scopes: list[str],
    ) -> OAuthToken:
        digest = _sha(refresh_token.token)
        keep = keeps_refresh_token(client)
        with self._lock:
            old = self._state["refresh"].pop(digest, None)
            if old:
                self._state["access"].pop(old.get("access", ""), None)
                if not keep:
                    self._state["rotated"][digest] = {
                        "client_id": client.client_id,
                        "expires_at": old["expires_at"],
                    }
            token = self._issue(
                str(client.client_id),
                scopes or refresh_token.scopes,
                refresh_token.token if keep else None,
            )
        self._audit("token_refreshed", client_id=client.client_id)
        return token

    async def load_access_token(self, token: str) -> AccessToken | None:
        with self._lock:
            rec = self._state["access"].get(_sha(token))
        if not rec or rec["expires_at"] < time.time():
            return None
        return AccessToken(
            token=token,
            client_id=rec["client_id"],
            scopes=self._current(rec["scopes"]),
            expires_at=rec["expires_at"],
            resource=rec["resource"],
        )

    @staticmethod
    def _current(scopes: list[str]) -> list[str]:
        return [s for s in scopes if s == SCOPE]

    async def revoke_token(self, token: AccessToken | RefreshToken) -> None:
        digest = _sha(token.token)
        with self._lock:
            access = self._state["access"].pop(digest, None)
            refresh = self._state["refresh"].pop(digest, None)
            if access:
                self._state["refresh"].pop(access.get("refresh", ""), None)
            if refresh:
                self._state["access"].pop(refresh.get("access", ""), None)
            self._save()
        self._audit("token_revoked", client_id=token.client_id)

    # ---------------- sign-in page ----------------

    def _pending_request(self, req: str) -> dict[str, Any] | None:
        with self._lock:
            pending = self._pending.get(req)
        if not pending or pending["expires_at"] < time.time():
            return None
        return pending

    def _form(self, req: str, pending: dict[str, Any], **kwargs: Any) -> Response:
        return login_form(
            req, pending["client_name"], pending["params"], self.access_note, **kwargs
        )

    async def login(self, request: Request) -> Response:
        """`/login`: GET shows the form for a pending request, POST answers it."""
        if request.method == "GET":
            req = request.query_params.get("req", "")
            pending = self._pending_request(req)
            return expired_page() if pending is None else self._form(req, pending)
        form = await request.form()
        req = str(form.get("req", ""))
        pending = self._pending_request(req)
        if pending is None:
            return expired_page()
        if str(form.get("action", "")) == "deny":
            return self._deny(req, pending)
        source = client_source(request, self.trusted_proxies)
        with self._lock:
            wait = self.lockout.wait(source, time.time())
        if wait > 0:
            self._audit("sign_in_locked_out", client_id=pending["client_id"], source=source)
            return page(
                "Too many attempts",
                f"<p>Sign-in is locked for about {int(wait // 60) + 1} minutes "
                "after repeated wrong passphrases.</p>",
                429,
            )
        async with self._verify_lock:
            ok = await anyio.to_thread.run_sync(
                verify_passphrase, str(form.get("passphrase", "")), self.password_hash
            )
        return self._allow(req, source) if ok else self._wrong_passphrase(req, source)

    def _deny(self, req: str, pending: dict[str, Any]) -> Response:
        with self._lock:
            self._pending.pop(req, None)
        self._audit("sign_in_denied_by_owner", client_id=pending["client_id"])
        params: AuthorizationParams = pending["params"]
        return RedirectResponse(
            construct_redirect_uri(
                str(params.redirect_uri), error="access_denied", state=params.state
            ),
            303,
        )

    def _wrong_passphrase(self, req: str, source: str) -> Response:
        with self._lock:
            self.lockout.record(source, time.time())
            pending = self._pending.get(req)
            if pending is None:
                return expired_page()
            pending["attempts"] += 1
            self._audit("sign_in_failed", client_id=pending["client_id"], source=source)
            if pending["attempts"] >= MAX_ATTEMPTS_PER_REQUEST:
                del self._pending[req]
                return page(
                    "Sign-in failed",
                    "<p>Too many wrong passphrases for this request. "
                    "Start again from your MCP client.</p>",
                    403,
                )
        return self._form(req, pending, error="Wrong passphrase.", status=403)

    def _allow(self, req: str, source: str) -> Response:
        with self._lock:
            pending = self._pending.pop(req, None)
            if pending is None:
                return expired_page()
            params: AuthorizationParams = pending["params"]
            code = secrets.token_urlsafe(32)
            now = time.time()
            self._codes = {k: v for k, v in self._codes.items() if v.expires_at > now}
            self._codes[code] = AuthorizationCode(
                code=code,
                scopes=[SCOPE],
                expires_at=now + CODE_TTL,
                client_id=pending["client_id"],
                code_challenge=params.code_challenge,
                redirect_uri=params.redirect_uri,
                redirect_uri_provided_explicitly=params.redirect_uri_provided_explicitly,
                resource=self.resource_url,
                )
        self._audit(
            "sign_in_ok",
            client_id=pending["client_id"],
            source=source,
            redirect_host=urlparse(str(params.redirect_uri)).netloc,
        )
        return RedirectResponse(
            construct_redirect_uri(str(params.redirect_uri), code=code, state=params.state), 303
        )
