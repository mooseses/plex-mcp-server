"""The owner-http transport: settings checks, passphrase hash, lockout, and the whole sign-in
flow (register, authorize, /login, token, refresh, revoke) against a small FastMCP server."""

import base64
import hashlib
import json
import secrets
import tempfile
import time
import unittest
from pathlib import Path
from urllib.parse import parse_qs, urlparse

from mcp.server.fastmcp import FastMCP
from starlette.testclient import TestClient

from owner_auth import app as owner_app
from owner_auth.lockout import Lockout
from owner_auth.passphrase import hash_passphrase, parse_passphrase_hash, verify_passphrase
from owner_auth.provider import redirect_matches
from owner_auth.settings import DEFAULT_WITHHELD_TOOLS, HttpSettings

PASSPHRASE = "correct horse battery staple"
HOST = "plex-mcp.example.ts.net"
ISSUER = f"https://{HOST}"
RESOURCE = f"{ISSUER}/mcp"
CALLBACK = "https://claude.ai/api/mcp/auth_callback"
CHATGPT = "https://chatgpt.com/connector/oauth/"
GOOGLE = "https://oauth-redirect.googleusercontent.com/r/"
MCP_HEADERS = {
    "accept": "application/json, text/event-stream",
    "content-type": "application/json",
}
HASH = hash_passphrase(PASSPHRASE)  # scrypt is slow on purpose: once for the module


def make_mcp() -> FastMCP:
    mcp = FastMCP("plex-test")

    @mcp.tool()
    def library_list() -> str:
        """A read tool."""
        return "Movies"

    @mcp.tool()
    def media_delete() -> str:
        """A tool that is withheld by default."""
        return "deleted"

    return mcp


def make_settings(data_dir: Path, **kw) -> HttpSettings:
    base = {
        "listen_host": "0.0.0.0",
        "public_hosts": (HOST,),
        "issuer_url": ISSUER,
        "password_hash": HASH,
        "data_dir": data_dir,
        "plex_url": "http://192.168.1.10:32400",
        "plex_token_set": True,
        "withheld_tools": frozenset({"media_delete"}),
    }
    base.update(kw)
    return HttpSettings(**base)


def pkce():
    verifier = secrets.token_urlsafe(40)
    digest = hashlib.sha256(verifier.encode()).digest()
    return verifier, base64.urlsafe_b64encode(digest).decode().rstrip("=")


class SettingsTests(unittest.TestCase):
    ENV = {
        "OAUTH_ISSUER_URL": ISSUER,
        "PUBLIC_HOSTS": HOST,
        "OWNER_PASSWORD_HASH": HASH,
        "PLEX_URL": "http://192.168.1.10:32400",
        "PLEX_TOKEN": "not-a-real-token",
    }

    def problems(self, **override):
        env = {**self.ENV, **override}
        with tempfile.TemporaryDirectory() as tmp:
            env.setdefault("DATA_DIR", tmp)
            return HttpSettings.from_env({k: v for k, v in env.items() if v is not None}).problems()

    def test_complete_settings_have_no_problems(self):
        self.assertEqual(self.problems(), [])

    def test_it_never_runs_without_the_sign_in_layer(self):
        text = " ".join(self.problems(OAUTH_ISSUER_URL=None))
        self.assertIn("OAUTH_ISSUER_URL is required", text)

    def test_hash_and_public_host_are_checked(self):
        self.assertTrue(any("OWNER_PASSWORD_HASH" in p for p in self.problems(OWNER_PASSWORD_HASH=None)))
        self.assertTrue(any("OWNER_PASSWORD_HASH" in p for p in self.problems(OWNER_PASSWORD_HASH="nope")))
        self.assertTrue(any("PUBLIC_HOSTS" in p for p in self.problems(PUBLIC_HOSTS="other.ts.net")))

    def test_issuer_must_be_https_without_a_path(self):
        self.assertTrue(self.problems(OAUTH_ISSUER_URL=f"http://{HOST}", PUBLIC_HOSTS=HOST))
        self.assertTrue(self.problems(OAUTH_ISSUER_URL=f"{ISSUER}/mcp"))

    def test_plex_connection_is_required_and_never_echoed(self):
        problems = self.problems(PLEX_URL=None, PLEX_TOKEN=None)
        self.assertEqual(sorted(problems), ["PLEX_TOKEN is required", "PLEX_URL is required"])
        secret = "do-not-print-this-token"
        self.assertNotIn(secret, repr(HttpSettings.from_env({**self.ENV, "PLEX_TOKEN": secret})))

    def test_data_dir_must_be_writable(self):
        self.assertTrue(any("DATA_DIR" in p for p in self.problems(DATA_DIR="/nonexistent/dir")))

    def test_withheld_default_and_override(self):
        self.assertEqual(HttpSettings.from_env({}).withheld_tools, DEFAULT_WITHHELD_TOOLS)
        self.assertEqual(HttpSettings.from_env({"HTTP_WITHHELD_TOOLS": "none"}).withheld_tools, frozenset())
        self.assertEqual(
            HttpSettings.from_env({"HTTP_WITHHELD_TOOLS": "a, b"}).withheld_tools, frozenset({"a", "b"})
        )

    def test_default_withheld_tools_all_exist(self):
        import plex_mcp_server  # noqa: F401  registers every tool on the real server
        from modules import mcp

        names = {t.name for t in mcp._tool_manager.list_tools()}
        self.assertEqual(sorted(DEFAULT_WITHHELD_TOOLS - names), [])


class PassphraseTests(unittest.TestCase):
    def test_round_trip_and_format(self):
        self.assertTrue(verify_passphrase(PASSPHRASE, HASH))
        self.assertFalse(verify_passphrase(PASSPHRASE + "x", HASH))
        self.assertNotIn("$", HASH)
        self.assertNotEqual(hash_passphrase(PASSPHRASE), HASH)  # fresh salt

    def test_bad_formats_are_refused(self):
        for bad in ("", "scrypt:1:2", "bcrypt:16384:8:5:AA:AA", "scrypt:16:8:5:AAAA:AAAA", "scrypt:16384:8:5:!!:!!"):
            with self.assertRaises(ValueError, msg=bad):
                parse_passphrase_hash(bad)


class LockoutTests(unittest.TestCase):
    def test_five_failures_lock_a_source_and_survive_a_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "lock.json"
            lock = Lockout(path)
            now = time.time()
            for i in range(5):
                self.assertEqual(lock.wait("1.2.3.4", now + i), 0)
                lock.record("1.2.3.4", now + i)
            self.assertGreater(lock.wait("1.2.3.4", now + 6), 0)
            self.assertEqual(lock.wait("5.6.7.8", now + 6), 0)
            self.assertGreater(Lockout(path).wait("1.2.3.4", now + 6), 0)
            self.assertEqual(oct(path.stat().st_mode & 0o777), "0o600")


class OwnerAppTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.data = Path(self._tmp.name)
        self.mcp = make_mcp()
        settings = make_settings(self.data, extra_redirect_uris=(f"{CHATGPT}*", f"{GOOGLE}*"))
        self.app = owner_app.build_app(self.mcp, settings)
        self.client = TestClient(self.app, base_url=ISSUER)
        self.client.__enter__()
        self.addCleanup(self.client.__exit__, None, None, None)

    # ---- helpers ----
    def register(self, redirect_uri=CALLBACK):
        return self.client.post(
            "/register",
            json={
                "redirect_uris": [redirect_uri],
                "client_name": "Claude",
                "grant_types": ["authorization_code", "refresh_token"],
                "response_types": ["code"],
                "token_endpoint_auth_method": "none",
            },
        )

    def start(self, client_id, challenge, **extra):
        reply = self.client.get(
            "/authorize",
            params={
                "response_type": "code",
                "client_id": client_id,
                "redirect_uri": CALLBACK,
                "code_challenge": challenge,
                "code_challenge_method": "S256",
                "state": "st",
                "resource": RESOURCE,
                **extra,
            },
            follow_redirects=False,
        )
        return reply

    def sign_in(self, callback=CALLBACK):
        client_id = self.register(callback).json()["client_id"]
        verifier, challenge = pkce()
        reply = self.start(client_id, challenge, redirect_uri=callback)
        self.assertEqual(reply.status_code, 302, reply.text)
        location = urlparse(reply.headers["location"])
        self.assertEqual(f"{location.scheme}://{location.netloc}{location.path}", f"{ISSUER}/login")
        req = parse_qs(location.query)["req"][0]
        done = self.client.post(
            "/login", data={"req": req, "action": "allow", "passphrase": PASSPHRASE}, follow_redirects=False
        )
        self.assertEqual(done.status_code, 303, done.text)
        query = parse_qs(urlparse(done.headers["location"]).query)
        self.assertEqual(query["state"], ["st"])
        token = self.client.post(
            "/token",
            data={
                "grant_type": "authorization_code",
                "code": query["code"][0],
                "redirect_uri": callback,
                "client_id": client_id,
                "code_verifier": verifier,
                "resource": RESOURCE,
            },
        )
        self.assertEqual(token.status_code, 200, token.text)
        return {**token.json(), "client_id": client_id}

    def rpc(self, method, params=None, token=None, id_=1):
        headers = dict(MCP_HEADERS)
        if token:
            headers["authorization"] = f"Bearer {token}"
        return self.client.post(
            "/mcp", headers=headers, json={"jsonrpc": "2.0", "id": id_, "method": method, "params": params or {}}
        )

    def initialize(self, token):
        return self.rpc(
            "initialize",
            {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}},
            token,
        )

    # ---- tests ----
    def test_healthz_answers_without_sign_in(self):
        reply = self.client.get("/healthz")
        self.assertEqual((reply.status_code, reply.text), (200, "ok\n"))

    def test_other_hosts_get_421_on_every_route(self):
        for path in ("/healthz", "/mcp", "/login", "/.well-known/oauth-authorization-server"):
            reply = self.client.get(path, headers={"host": "evil.example"})
            self.assertEqual(reply.status_code, 421, path)
        self.assertEqual(self.client.get("/healthz", headers={"host": "localhost:8768"}).status_code, 200)

    def test_mcp_needs_a_token_and_names_the_metadata(self):
        reply = self.initialize(None)
        self.assertEqual(reply.status_code, 401)
        self.assertIn("resource_metadata=", reply.headers["www-authenticate"])
        self.assertIn("/.well-known/oauth-protected-resource/mcp", reply.headers["www-authenticate"])
        self.assertEqual(self.initialize("pmcp_at_forged").status_code, 401)

    def test_discovery_documents(self):
        meta = self.client.get("/.well-known/oauth-authorization-server").json()
        self.assertEqual(meta["issuer"].rstrip("/"), ISSUER)
        self.assertEqual(meta["code_challenge_methods_supported"], ["S256"])
        self.assertTrue(meta["registration_endpoint"].endswith("/register"))
        res = self.client.get("/.well-known/oauth-protected-resource/mcp").json()
        self.assertEqual(res["resource"], RESOURCE)

    def test_full_flow_then_tools(self):
        tokens = self.sign_in()
        self.assertTrue(tokens["access_token"].startswith("pmcp_at_"))
        init = self.initialize(tokens["access_token"])
        self.assertEqual(init.status_code, 200, init.text)
        self.assertEqual(init.headers["content-type"].split(";")[0], "application/json")  # JSON, not SSE
        self.assertNotIn("mcp-session-id", init.headers)  # stateless
        self.assertIn("media_delete", init.json()["result"]["instructions"])
        listed = self.rpc("tools/list", token=tokens["access_token"]).json()
        names = [t["name"] for t in listed["result"]["tools"]]
        self.assertEqual(names, ["library_list"])  # media_delete is withheld
        called = self.rpc("tools/call", {"name": "library_list", "arguments": {}}, tokens["access_token"]).json()
        self.assertEqual(called["result"]["content"][0]["text"], "Movies")
        denied = self.rpc("tools/call", {"name": "media_delete", "arguments": {}}, tokens["access_token"]).json()
        self.assertTrue(denied["result"].get("isError") or "error" in denied)

    def test_wrong_passphrase_is_refused_and_logged_without_the_secret(self):
        client_id = self.register().json()["client_id"]
        _, challenge = pkce()
        req = parse_qs(urlparse(self.start(client_id, challenge).headers["location"]).query)["req"][0]
        bad = self.client.post(
            "/login", data={"req": req, "action": "allow", "passphrase": "wrong wrong wrong"}, follow_redirects=False
        )
        self.assertEqual(bad.status_code, 403)
        self.assertNotIn("location", bad.headers)
        log = (self.data / "auth-log.jsonl").read_text()
        self.assertIn("sign_in_failed", log)
        self.assertNotIn("wrong wrong wrong", log)
        self.assertNotIn(PASSPHRASE, log)

    def test_deny_returns_access_denied(self):
        client_id = self.register().json()["client_id"]
        _, challenge = pkce()
        req = parse_qs(urlparse(self.start(client_id, challenge).headers["location"]).query)["req"][0]
        reply = self.client.post("/login", data={"req": req, "action": "deny"}, follow_redirects=False)
        self.assertEqual(reply.status_code, 303)
        self.assertIn("error=access_denied", reply.headers["location"])

    def test_sign_in_locks_after_repeated_failures(self):
        statuses = []
        for _ in range(7):
            client_id = self.register().json()["client_id"]
            _, challenge = pkce()
            req = parse_qs(urlparse(self.start(client_id, challenge).headers["location"]).query)["req"][0]
            statuses.append(
                self.client.post("/login", data={"req": req, "action": "allow", "passphrase": "x" * 20}).status_code
            )
        self.assertEqual(statuses[:5], [403] * 5)
        self.assertEqual(statuses[5:], [429, 429])

    def test_unlisted_redirect_uri_cannot_register(self):
        reply = self.register("https://evil.example/cb")
        self.assertEqual(reply.status_code, 400)
        self.assertEqual(reply.json()["error"], "invalid_redirect_uri")
        self.assertEqual(self.register("http://localhost:6274/cb").status_code, 201)  # loopback is allowed

    def test_star_entry_accepts_only_callbacks_below_it(self):
        self.assertEqual(self.register(f"{CHATGPT}aB3_x-9").status_code, 201)
        self.assertEqual(self.register(f"{GOOGLE}my-project").status_code, 201)
        for uri in (
            CHATGPT,
            f"{CHATGPT}*",
            f"{CHATGPT}../../x",
            f"{CHATGPT}%2e%2e/x",
            f"{CHATGPT}a?next=https://evil.example",
            "https://chatgpt.com.evil.example/connector/oauth/a",
            "http://chatgpt.com/connector/oauth/a",
        ):
            with self.subTest(uri=uri):
                self.assertEqual(self.register(uri).status_code, 400)

    def test_star_entry_needs_a_full_host_and_a_whole_folder(self):
        for entry, uri in (
            ("https://*", "https://intranet/cb"),
            ("https://*/cb/*", "https://evil.example/cb/a"),
            ("http://a.example/*", "http://a.example/cb"),
            ("https://chatgpt.com/con*", "https://chatgpt.com/connector"),
        ):
            with self.subTest(entry=entry):
                self.assertFalse(redirect_matches(entry, uri))

    def test_other_resource_is_refused(self):
        client_id = self.register().json()["client_id"]
        _, challenge = pkce()
        reply = self.start(client_id, challenge, resource="https://other.example/mcp")
        self.assertIn(reply.status_code, (302, 400))
        self.assertNotIn("/login?req=", reply.headers.get("location", ""))

    def test_refresh_rotates_and_reuse_revokes_everything(self):
        first = self.sign_in()
        client_id = first["client_id"]

        def refresh(token):
            return self.client.post(
                "/token", data={"grant_type": "refresh_token", "refresh_token": token, "client_id": client_id}
            )

        second = refresh(first["refresh_token"])
        self.assertEqual(second.status_code, 200, second.text)
        self.assertEqual(self.initialize(first["access_token"]).status_code, 401)  # old access token is gone
        self.assertEqual(self.initialize(second.json()["access_token"]).status_code, 200)
        self.assertEqual(refresh(first["refresh_token"]).status_code, 400)  # reuse of a rotated token
        self.assertEqual(self.initialize(second.json()["access_token"]).status_code, 401)  # ...revokes the family
        self.assertIn("refresh_reuse_detected", (self.data / "auth-log.jsonl").read_text())

    def test_chatgpt_refresh_token_rotates(self):
        first = self.sign_in(f"{CHATGPT}abc")
        second = self.client.post(
            "/token",
            data={
                "grant_type": "refresh_token",
                "refresh_token": first["refresh_token"],
                "client_id": first["client_id"],
            },
        ).json()
        self.assertNotEqual(first["refresh_token"], second["refresh_token"])

    def test_google_refresh_token_stays_the_same(self):
        # Google's account linking stores one refresh token and doesn't take a new one.
        first = self.sign_in(f"{GOOGLE}my-project")
        access = first["access_token"]
        for _ in range(2):
            reply = self.client.post(
                "/token",
                data={
                    "grant_type": "refresh_token",
                    "refresh_token": first["refresh_token"],
                    "client_id": first["client_id"],
                },
            )
            self.assertEqual(reply.status_code, 200, reply.text)
            self.assertEqual(reply.json()["refresh_token"], first["refresh_token"])
            self.assertEqual(self.initialize(access).status_code, 401)  # the old access token is gone
            access = reply.json()["access_token"]
            self.assertEqual(self.initialize(access).status_code, 200)

    def test_revoked_token_stops_working(self):
        tokens = self.sign_in()
        reply = self.client.post(
            "/revoke",
            # mcp 1.26 declares client_secret as a required form field, even for a public client.
            data={"token": tokens["access_token"], "client_id": tokens["client_id"], "client_secret": ""},
        )
        self.assertEqual(reply.status_code, 200, reply.text)
        self.assertEqual(self.initialize(tokens["access_token"]).status_code, 401)

    def test_state_file_keeps_only_hashes_and_is_private(self):
        tokens = self.sign_in()
        path = self.data / "oauth-state.json"
        raw = path.read_text()
        self.assertNotIn(tokens["access_token"], raw)
        self.assertNotIn(tokens["refresh_token"], raw)
        self.assertIn(hashlib.sha256(tokens["access_token"].encode()).hexdigest(), json.loads(raw)["access"])
        self.assertEqual(oct(path.stat().st_mode & 0o777), "0o600")

    def test_state_survives_a_restart(self):
        tokens = self.sign_in()
        again = owner_app.build_app(make_mcp(), make_settings(self.data))
        with TestClient(again, base_url=ISSUER) as client:
            headers = {**MCP_HEADERS, "authorization": f"Bearer {tokens['access_token']}"}
            body = {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}},
            }
            self.assertEqual(client.post("/mcp", headers=headers, json=body).status_code, 200)


class WithholdTests(unittest.TestCase):
    def test_unknown_name_is_an_error_and_removes_nothing(self):
        mcp = make_mcp()
        with self.assertRaises(ValueError) as ctx:
            owner_app.withhold_tools(mcp, frozenset({"media_delete", "media_delet"}))
        self.assertIn("media_delet", str(ctx.exception))
        self.assertEqual(len(mcp._tool_manager.list_tools()), 2)

    def test_none_withheld_leaves_instructions_alone(self):
        mcp = make_mcp()
        self.assertEqual(owner_app.withhold_tools(mcp, frozenset()), [])
        self.assertEqual(len(mcp._tool_manager.list_tools()), 2)


if __name__ == "__main__":
    unittest.main()
