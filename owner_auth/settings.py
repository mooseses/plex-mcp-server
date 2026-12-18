"""The `owner-http` transport's settings, from environment variables, and the checks they must pass.

The names match the owner's mail connectors, so one `.env` habit covers all of them:
LISTEN_HOST, LISTEN_PORT, PUBLIC_HOSTS, OAUTH_ISSUER_URL, OWNER_PASSWORD_HASH, ACCESS_TOKEN_TTL,
REFRESH_TOKEN_TTL, OAUTH_ALLOW_LOOPBACK_REDIRECTS, OAUTH_EXTRA_REDIRECT_URIS,
OAUTH_TRUSTED_PROXIES and DATA_DIR. HTTP_WITHHELD_TOOLS is this server's own: tools left out
over HTTP. PLEX_URL and PLEX_TOKEN are the upstream server's own variables.
"""

from __future__ import annotations

import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING
from urllib.parse import urlparse

from owner_auth.passphrase import parse_passphrase_hash

if TYPE_CHECKING:
    from collections.abc import Mapping

LOCAL_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
DEFAULT_PORT = 8768

# Off over HTTP unless HTTP_WITHHELD_TOOLS says otherwise: what deletes media, playlists,
# collections or the trash (or can, as a butler task), and the two tools that read a local
# file path, which in a container is the container's, not the remote client's.
DEFAULT_WITHHELD_TOOLS = frozenset(
    {
        "media_delete",
        "collection_delete",
        "playlist_delete",
        "server_empty_trash",
        "server_run_butler_task",
        "playlist_upload_poster",
        "media_set_artwork",
    }
)


def _env_list(env: Mapping[str, str], name: str) -> list[str]:
    return [item.strip() for item in env.get(name, "").split(",") if item.strip()]


def _env_bool(env: Mapping[str, str], name: str, default: bool, errors: list[str]) -> bool:
    raw = env.get(name, "").strip().lower()
    if not raw:
        return default
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False
    errors.append(f"{name} must be true or false")
    return default


def _env_int(
    env: Mapping[str, str], name: str, default: int, low: int, high: int, errors: list[str]
) -> int:
    raw = env.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError:
        errors.append(f"{name} must be a whole number")
        return default
    if not low <= value <= high:
        errors.append(f"{name} must be between {low} and {high}")
        return default
    return value


def _withheld(env: Mapping[str, str]) -> frozenset[str]:
    if "HTTP_WITHHELD_TOOLS" not in env:
        return DEFAULT_WITHHELD_TOOLS
    names = _env_list(env, "HTTP_WITHHELD_TOOLS")
    return frozenset() if names == ["none"] else frozenset(names)


@dataclass(frozen=True)
class HttpSettings:
    listen_host: str = "127.0.0.1"
    listen_port: int = DEFAULT_PORT
    public_hosts: tuple[str, ...] = ()
    issuer_url: str = ""
    password_hash: str = ""
    access_ttl: int = 3600
    refresh_ttl: int = 2_592_000
    allow_loopback_redirects: bool = True
    extra_redirect_uris: tuple[str, ...] = ()
    trusted_proxies: str = "127.0.0.1/32,::1/128"
    data_dir: Path = field(default_factory=lambda: Path("data"))
    withheld_tools: frozenset[str] = DEFAULT_WITHHELD_TOOLS
    plex_url: str = ""
    plex_token_set: bool = False  # the token itself is never kept in the settings
    # Problems found while reading the variables; `problems()` adds the rest.
    read_errors: tuple[str, ...] = ()

    @property
    def auth_enabled(self) -> bool:
        return bool(self.issuer_url)

    @property
    def resource_url(self) -> str:
        return f"{self.issuer_url}/mcp" if self.auth_enabled else ""

    @property
    def allowed_hosts(self) -> frozenset[str]:
        return frozenset(h.lower() for h in self.public_hosts) | LOCAL_HOSTS

    @classmethod
    def from_env(cls, env: Mapping[str, str] | None = None) -> HttpSettings:
        env = os.environ if env is None else env
        errors: list[str] = []
        return cls(
            listen_host=env.get("LISTEN_HOST", "").strip() or "127.0.0.1",
            listen_port=_env_int(env, "LISTEN_PORT", DEFAULT_PORT, 1, 65535, errors),
            public_hosts=tuple(h.lower() for h in _env_list(env, "PUBLIC_HOSTS")),
            issuer_url=env.get("OAUTH_ISSUER_URL", "").strip().rstrip("/"),
            password_hash=env.get("OWNER_PASSWORD_HASH", "").strip(),
            access_ttl=_env_int(env, "ACCESS_TOKEN_TTL", 3600, 60, 86_400, errors),
            refresh_ttl=_env_int(env, "REFRESH_TOKEN_TTL", 2_592_000, 3600, 31_536_000, errors),
            allow_loopback_redirects=_env_bool(env, "OAUTH_ALLOW_LOOPBACK_REDIRECTS", True, errors),
            extra_redirect_uris=tuple(_env_list(env, "OAUTH_EXTRA_REDIRECT_URIS")),
            trusted_proxies=env.get("OAUTH_TRUSTED_PROXIES", "127.0.0.1/32,::1/128"),
            data_dir=Path(env.get("DATA_DIR", "").strip() or "data"),
            withheld_tools=_withheld(env),
            plex_url=env.get("PLEX_URL", "").strip(),
            plex_token_set=bool(env.get("PLEX_TOKEN", "").strip()),
            read_errors=tuple(errors),
        )

    def problems(self) -> list[str]:
        """Every reason not to start. Unlike the upstream transports, `owner-http` never runs
        without the sign-in layer: OAUTH_ISSUER_URL, a passphrase hash and a writable DATA_DIR
        are all required, and so are PLEX_URL and PLEX_TOKEN (their values are never printed)."""
        errors = list(self.read_errors)
        if not self.auth_enabled:
            errors.append(
                "OAUTH_ISSUER_URL is required: the owner-http transport does not run without "
                "the sign-in layer"
            )
        else:
            errors.extend(self._auth_problems())
        if not self.plex_url:
            errors.append("PLEX_URL is required")
        elif urlparse(self.plex_url).scheme not in ("http", "https"):
            errors.append("PLEX_URL must start with http:// or https://")
        if not self.plex_token_set:
            errors.append("PLEX_TOKEN is required")
        return errors

    def _auth_problems(self) -> list[str]:
        errors: list[str] = []
        url = urlparse(self.issuer_url)
        host = (url.hostname or "").lower()
        if url.scheme not in ("https", "http") or not host or url.path or url.query:
            errors.append("OAUTH_ISSUER_URL must look like https://host (no path)")
        elif url.scheme == "http" and host not in LOCAL_HOSTS:
            errors.append("OAUTH_ISSUER_URL must use https unless it is localhost")
        if host and host not in self.allowed_hosts:
            errors.append(f"The OAUTH_ISSUER_URL host {host!r} must also be listed in PUBLIC_HOSTS")
        if not self.password_hash:
            errors.append("OWNER_PASSWORD_HASH is required when OAUTH_ISSUER_URL is set")
        else:
            try:
                parse_passphrase_hash(self.password_hash)
            except ValueError as exc:
                errors.append(str(exc))
        if problem := _not_writable(self.data_dir):
            errors.append(
                f"DATA_DIR {self.data_dir} is not writable by uid {os.getuid()} ({problem}); "
                "the sign-in state is kept there"
            )
        return errors


def _not_writable(path: Path) -> str | None:
    """None if a file can be created, written and removed in ``path``."""
    try:
        fd, tmp = tempfile.mkstemp(dir=str(path), prefix=".write-check.")
        os.close(fd)
        os.unlink(tmp)
    except OSError as exc:
        return f"{type(exc).__name__}: {exc.strerror or exc}"
    return None
