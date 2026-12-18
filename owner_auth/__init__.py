"""Owner sign-in for the Plex MCP server's `owner-http` transport.

`settings.py` reads the environment variables, `provider.py` is the single-owner OAuth 2.1
authorization server (the owner's passphrase on `/login`), `lockout.py` and `passphrase.py`
back it, `pages.py` draws the sign-in page and `app.py` assembles the web app. Nothing here
is imported unless `--transport owner-http` is chosen.

The layer follows the owner's mail connectors and the mcp-synology HTTP transport, and uses
the same environment variable names.
"""
