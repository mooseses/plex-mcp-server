"""The web app for `--transport owner-http`: the MCP server at `/mcp` (stateless, JSON replies),
the owner sign-in layer, a liveness check at `/healthz`, and a Host check in front of all of it."""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING

from mcp.server.auth.middleware.auth_context import AuthContextMiddleware
from mcp.server.auth.middleware.bearer_auth import BearerAuthBackend, RequireAuthMiddleware
from mcp.server.auth.provider import ProviderTokenVerifier
from mcp.server.auth.routes import (
    build_resource_metadata_url,
    create_auth_routes,
    create_protected_resource_routes,
)
from mcp.server.auth.settings import ClientRegistrationOptions, RevocationOptions
from mcp.server.streamable_http_manager import StreamableHTTPSessionManager
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import AnyHttpUrl
from starlette.applications import Starlette
from starlette.authentication import AuthenticationError
from starlette.middleware import Middleware
from starlette.middleware.authentication import AuthenticationMiddleware
from starlette.responses import JSONResponse, PlainTextResponse
from starlette.routing import Route

from owner_auth.login_status import watch
from owner_auth.plex_login import PlexLogin
from owner_auth.provider import SCOPE, OwnerOAuthProvider, StateSaveError

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP
    from starlette.requests import Request
    from starlette.types import ASGIApp, Receive, Scope, Send

    from owner_auth.settings import HttpSettings

logger = logging.getLogger(__name__)

MCP_PATH = "/mcp"


def _host_only(host: str) -> str:
    host = host.strip().lower()
    if host.startswith("["):  # [v6]:port
        return host[1 : host.index("]")] if "]" in host else host
    return host.rsplit(":", 1)[0] if host.count(":") == 1 else host


class HostCheckMiddleware:
    """Answer 421 to a request whose Host isn't this server's: localhost or a PUBLIC_HOSTS
    name. It covers every route (the sign-in pages included), which the SDK's own DNS
    rebinding check, kept for `/mcp`, doesn't."""

    def __init__(self, app: ASGIApp, allowed: frozenset[str]) -> None:
        self.app = app
        self.allowed = allowed

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] in ("http", "websocket"):
            host = next(
                (v.decode("latin-1") for k, v in scope.get("headers", []) if k == b"host"), ""
            )
            if _host_only(host) not in self.allowed:
                logger.warning("Rejected request with Host %r", host[:200])
                if scope["type"] == "websocket":
                    await send({"type": "websocket.close", "code": 1008})
                    return
                body = b"Misdirected Request: Host not allowed\n"
                headers = [
                    (b"content-type", b"text/plain"),
                    (b"content-length", str(len(body)).encode()),
                ]
                await send({"type": "http.response.start", "status": 421, "headers": headers})
                await send({"type": "http.response.body", "body": body})
                return
        await self.app(scope, receive, send)


async def _healthz(_request: Request) -> PlainTextResponse:
    """Liveness only: it says the process answers, and nothing about Plex or the sign-in."""
    return PlainTextResponse("ok\n", headers={"Cache-Control": "no-store"})


async def _state_save_error(_request: Request, exc: Exception) -> JSONResponse:
    return JSONResponse(
        {"error": "temporarily_unavailable", "error_description": str(exc)},
        status_code=503,
        headers={"Cache-Control": "no-store"},
    )


def withhold_tools(mcp: FastMCP, withheld: frozenset[str]) -> list[str]:
    """Remove the ``withheld`` tools from ``mcp`` and tell clients which ones.

    Returns the names removed. A name that isn't a registered tool raises ValueError, so a
    typo in HTTP_WITHHELD_TOOLS can't leave a tool exposed that the owner meant to hold back.
    """
    registered = {tool.name for tool in mcp._tool_manager.list_tools()}
    unknown = sorted(withheld - registered)
    if unknown:
        msg = "HTTP_WITHHELD_TOOLS names no such tool: " + ", ".join(unknown)
        raise ValueError(msg)
    for name in sorted(withheld):
        mcp._tool_manager.remove_tool(name)
    if withheld:
        mcp._mcp_server.instructions = (
            "The owner of this server has switched these tools off over this connection: "
            + ", ".join(sorted(withheld))
            + ". If asked for one of them, say it is disabled by the owner, not unsupported."
        )
    return sorted(withheld)


def access_note(withheld: frozenset[str]) -> str:
    """What the sign-in page says a connection gets."""
    note = "Use this Plex Media Server through this server's tools: browse, search, playback, "
    note += "playlists, collections and settings."
    if withheld:
        note += " Held back on this server: " + ", ".join(sorted(withheld)) + "."
    return note


def build_app(mcp: FastMCP, settings: HttpSettings) -> ASGIApp:
    """The whole web app. Call only after ``settings.problems()`` came back empty."""
    withhold_tools(mcp, settings.withheld_tools)
    provider = OwnerOAuthProvider(
        issuer_url=settings.issuer_url,
        resource_url=settings.resource_url,
        password_hash=settings.password_hash,
        data_dir=settings.data_dir,
        access_note=access_note(settings.withheld_tools),
        extra_redirect_uris=list(settings.extra_redirect_uris),
        allow_loopback_redirects=settings.allow_loopback_redirects,
        access_ttl=settings.access_ttl,
        refresh_ttl=settings.refresh_ttl,
        trusted_proxies=settings.trusted_proxies,
    )
    issuer = AnyHttpUrl(settings.issuer_url)
    resource = AnyHttpUrl(settings.resource_url)

    # Stateless with JSON replies: no session to lose when the container restarts, and the
    # sign-in tokens, not a session id, say who may call.
    # The Host check below covers every route; the SDK's would cover /mcp only, and would
    # also refuse the public name unless repeated here.
    session_manager = StreamableHTTPSessionManager(
        app=mcp._mcp_server,
        json_response=True,
        stateless=True,
        security_settings=TransportSecuritySettings(enable_dns_rebinding_protection=False),
    )

    class _MCPApp:
        async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
            await session_manager.handle_request(scope, receive, send)

    routes = [
        *create_auth_routes(
            provider=provider,
            issuer_url=issuer,
            client_registration_options=ClientRegistrationOptions(
                enabled=True, valid_scopes=[SCOPE], default_scopes=[SCOPE]
            ),
            revocation_options=RevocationOptions(enabled=True),
        ),
        *create_protected_resource_routes(
            resource_url=resource, authorization_servers=[issuer], scopes_supported=[SCOPE]
        ),
        Route("/login", endpoint=provider.login, methods=["GET", "POST"], include_in_schema=False),
        Route("/healthz", endpoint=_healthz, methods=["GET"], include_in_schema=False),
        Route(
            MCP_PATH,
            endpoint=RequireAuthMiddleware(
                _MCPApp(), [SCOPE], build_resource_metadata_url(resource)
            ),
        ),
    ]

    def _no_credentials(_conn: object, exc: AuthenticationError) -> JSONResponse:
        return JSONResponse({"error": "invalid_token", "error_description": str(exc)}, 401)

    app = Starlette(
        routes=routes,
        middleware=[
            Middleware(
                AuthenticationMiddleware,
                backend=BearerAuthBackend(ProviderTokenVerifier(provider)),
                on_error=_no_credentials,
            ),
            Middleware(AuthContextMiddleware),
        ],
        lifespan=lambda _app: session_manager.run(),
    )
    app.add_exception_handler(StateSaveError, _state_save_error)
    return HostCheckMiddleware(app, settings.allowed_hosts)


def run(mcp: FastMCP, settings: HttpSettings) -> None:  # pragma: no cover - blocks
    """Serve until SIGTERM or SIGINT. Forwarded headers are read only by the sign-in lockout,
    from trusted proxies."""
    import uvicorn

    import modules

    app = build_app(mcp, settings)
    if modules.plex_url and modules.plex_token:
        watch(settings.data_dir, PlexLogin(modules.plex_url, modules.plex_token))
    logger.info(
        "Serving MCP over HTTP on %s:%s%s; sign-in: OAuth, issuer %s; held back: %s",
        settings.listen_host,
        settings.listen_port,
        MCP_PATH,
        settings.issuer_url,
        ", ".join(sorted(settings.withheld_tools)) or "nothing",
    )
    uvicorn.run(
        app,
        host=settings.listen_host,
        port=settings.listen_port,
        proxy_headers=False,
        server_header=False,
        log_level="warning",
    )
