"""The owner sign-in page and its error pages: plain HTML, no script, strict headers."""

from __future__ import annotations

import html
from typing import TYPE_CHECKING
from urllib.parse import urlparse

from starlette.responses import HTMLResponse

if TYPE_CHECKING:
    from mcp.server.auth.provider import AuthorizationParams

SERVICE_NAME = "Plex Media Server"

_SEC_HEADERS = {
    "Cache-Control": "no-store",
    "Pragma": "no-cache",
    "X-Frame-Options": "DENY",
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
}

_CSS = """
:root{color-scheme:light dark;--bg:#f6f7f9;--card:#fff;--fg:#1d2330;--mut:#5b6474;--bd:#d9dde4;\
--acc:#2456d6;--err:#b42318}
@media (prefers-color-scheme:dark){:root{--bg:#14171c;--card:#1d2128;--fg:#e8ebf0;--mut:#a3abb8;\
--bd:#343a45;--acc:#7aa2ff;--err:#ff8a80}}
body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,-apple-system,sans-serif}
main{max-width:440px;margin:8vh auto;padding:0 16px}
.card{background:var(--card);border:1px solid var(--bd);border-radius:12px;padding:24px}
h1{font-size:1.25rem;margin:0 0 12px}p,li{color:var(--mut)}dt{font-weight:600}
dd{margin:0 0 10px;color:var(--mut);word-break:break-all}
input[type=password]{width:100%;box-sizing:border-box;padding:10px;border:1px solid var(--bd);\
border-radius:8px;background:var(--bg);color:var(--fg);font-size:1rem}
.row{display:flex;gap:8px;margin-top:16px}
button{flex:1;padding:10px;border-radius:8px;border:1px solid var(--bd);font-size:1rem;\
cursor:pointer;background:var(--card);color:var(--fg)}
button.primary{background:var(--acc);border-color:var(--acc);color:#fff}
.err{color:var(--err);font-weight:600}
"""


def page(title: str, body: str, status: int = 200) -> HTMLResponse:
    """A page with ``body`` (already escaped HTML) under an escaped ``title``."""
    doc = (
        "<!doctype html><html lang=en><head><meta charset=utf-8>"
        "<meta name=viewport content='width=device-width,initial-scale=1'>"
        f"<title>{html.escape(title)}</title><style>{_CSS}</style></head>"
        f"<body><main><div class=card><h1>{html.escape(title)}</h1>{body}"
        "</div></main></body></html>"
    )
    return HTMLResponse(doc, status_code=status, headers=_SEC_HEADERS)


def expired_page() -> HTMLResponse:
    return page(
        "Sign-in request expired",
        "<p>This sign-in request is unknown or has expired. "
        "Start the connection again from your MCP client.</p>",
        400,
    )


def login_form(
    req: str,
    client_name: str,
    params: AuthorizationParams,
    access_note: str,
    *,
    error: str | None = None,
    status: int = 200,
) -> HTMLResponse:
    """The form that asks the owner for the passphrase, with who asks and where access goes."""
    dest = urlparse(str(params.redirect_uri))
    err = f"<p class=err>{html.escape(error)}</p>" if error else ""
    body = (
        "<form method=post action='login' autocomplete=off>"
        f"<p>An application is asking for access to your {SERVICE_NAME} through this server.</p>"
        "<dl>"
        "<dt>Application (name supplied by the application)</dt>"
        f"<dd>{html.escape(client_name)}</dd>"
        f"<dt>Access is returned to</dt><dd>{html.escape(dest.scheme + '://' + dest.netloc)}</dd>"
        f"<dt>Access</dt><dd>{html.escape(access_note)}</dd>"
        "</dl>"
        "<p>Continue only if you started this connection yourself.</p>"
        f"{err}"
        f"<input type=hidden name=req value='{html.escape(req, quote=True)}'>"
        "<label for=pp>Owner passphrase</label>"
        "<input id=pp type=password name=passphrase autocomplete=current-password autofocus>"
        # Allow first, so Enter in the passphrase field allows.
        "<div class=row><button class=primary type=submit name=action value=allow>Allow</button>"
        "<button type=submit name=action value=deny formnovalidate>Deny</button></div>"
        "</form>"
    )
    return page(f"Sign in to {SERVICE_NAME} MCP", body, status)
