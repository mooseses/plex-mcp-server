# Plex MCP over Tailscale Funnel, for a claude.ai custom connector

`--transport owner-http` serves the Plex tools at `/mcp` (streamable HTTP, stateless) behind a
single-owner OAuth 2.1 sign-in: the owner passphrase, stored only as an scrypt hash, is asked on
`/login` every time a client connects. It is the layer of the owner's mail connectors and of the
`mcp-synology` `http-transport` branch, with the same variable names. It never starts without
`OAUTH_ISSUER_URL`, `OWNER_PASSWORD_HASH`, `PLEX_URL` and `PLEX_TOKEN`; the other transports
(`stdio`, `sse`, `streamable-http`) are unchanged.

Layout: `Dockerfile`, `docker-compose.yml` (Tailscale sidecar `plex-mcp` + the server, which
share one network namespace), `tailscale/serve.json` (Funnel 443 to `127.0.0.1:8768`),
`env.example`, `tailscale.env.example`. Port 8768 is free next to the mail connectors (8766) and
synology-mcp (8767).

## Setup (on the NAS)

1. **Tailscale admin console.** Funnel must be allowed for the new node (a `funnel` entry under
   `nodeAttrs` in the tailnet policy, or the tag you give it), and HTTPS certificates must be
   enabled. Generate a one-off, non-ephemeral auth key.
2. **Get the code** on the NAS: `git clone` the branch `owner-oauth-docker`, or apply
   `plex-owner-oauth.patch` to a checkout of upstream v1.5.0 (`git am` or `git apply`).
3. **Files** (in `deploy/`):
   ```
   cp env.example .env && chmod 600 .env
   cp tailscale.env.example tailscale.env && chmod 600 tailscale.env
   mkdir -p data && sudo chown PUID:PGID data
   ```
   - `.env`: `PUID`/`PGID` from `id` for the user that should own `data/`; `PLEX_URL` as the
     NAS's LAN address (`http://192.168.x.x:32400`, not localhost); `PLEX_TOKEN`; and
     `OAUTH_ISSUER_URL` / `PUBLIC_HOSTS` as `https://plex-mcp.<tailnet>.ts.net` / its host.
     The Plex token is the `X-Plex-Token` of the account that owns the server (Plex Web, a
     library item, Get Info, View XML, the `X-Plex-Token=` part of the URL). It lives in `.env`
     only; do not paste it anywhere else.
   - `tailscale.env`: `TS_AUTHKEY`.
4. **Passphrase hash** (at least 16 characters; typed twice, not echoed):
   ```
   sudo docker compose -p plex-mcp build plex-mcp
   sudo docker run --rm -it --network none plex-mcp:latest --hash-password
   ```
   Put the printed `OWNER_PASSWORD_HASH=...` line into `.env`.
5. **Start and check:**
   ```
   sudo docker compose -p plex-mcp up -d
   curl -s http://127.0.0.1:8768/healthz          # ok
   curl -si -X POST https://plex-mcp.<tailnet>.ts.net/mcp | head -5   # from outside: 401 + WWW-Authenticate
   ```
   A configuration problem is printed as `Configuration error: ...` (one line each, no values)
   and the container exits; `sudo docker compose -p plex-mcp logs plex-mcp` shows it.
6. **Claude:** Settings > Connectors > Add custom connector, address
   `https://plex-mcp.<tailnet>.ts.net/mcp`, OAuth fields empty. Connect, enter the passphrase
   on the page that opens, Allow.

## ChatGPT and Gemini

Set `OAUTH_EXTRA_REDIRECT_URIS` in `.env` (comma-separated, only the clients in use), then
`docker compose -p plex-mcp up -d`:

| Client | Entry |
|---|---|
| ChatGPT | `https://chatgpt.com/connector/oauth/*` |
| Gemini app | `https://oauth-redirect.googleusercontent.com/r/*,https://oauth-redirect.googleusercontent.com/a/*` |
| Antigravity CLI | `https://antigravity.google/oauth-callback` |

An https entry that ends in `/*` allows every callback below that path, since ChatGPT and Google
append an ID that isn't known in advance. Refresh tokens rotate for every client except Google,
whose account linking requires a token that never changes. Gemini CLI uses a loopback callback,
which is already allowed. There is one scope, so each client gets every tool the instance serves:
for fewer tools, run a second instance with a longer `HTTP_WITHHELD_TOOLS`.

## Defaults and changes

- **Held back over HTTP** (not registered at all): `media_delete`, `collection_delete`,
  `playlist_delete`, `server_empty_trash`, `server_run_butler_task`, `playlist_upload_poster`,
  `media_set_artwork` (the last two read a local file path, which in a container is the
  container's). Change with `HTTP_WITHHELD_TOOLS` in `.env` (`none` for nothing); a misspelt name
  stops the server from starting. Claude is told which tools are off.
- **Revoke every connection:** stop the container, delete `data/oauth-state.json`, start it.
- **New passphrase:** a new hash in `.env`, then `docker compose -p plex-mcp up -d`.
- **Lockout:** five wrong passphrases from one address lock that address for 15 minutes.
- `data/` holds `oauth-state.json` (token hashes only), `oauth-lockout.json` and
  `auth-log.jsonl` (no secrets), all mode 0600.
- **Alerts:** every 30 minutes, the server tests `PLEX_TOKEN` against the Plex server and writes
  the result (`ok`, `refused`, `unreachable` or `unknown`) to `data/login-status`, which the alert
  script of the NAS reads.

## Known limits

- The SDK pinned by upstream (`mcp==1.26.0`) requires a `client_secret` form field on
  `/revoke`, even for public clients, so a client that omits it gets 400 when it tries to revoke.
  Tokens still expire (access 1 h, refresh 30 days) and rotate.
- Plex's own tools use the owner token, so Claude can do whatever the remaining tools allow
  (playback control, watched state, metadata edits, playlists). Review the tool list before
  widening `HTTP_WITHHELD_TOOLS`.
