# Plex MCP server over streamable HTTP with the owner sign-in layer (--transport owner-http).
# Built by docker-compose.yml in this folder, with the repository root as the build context.

FROM python:3.12-slim AS build
ENV PIP_NO_CACHE_DIR=1 PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /src
COPY pyproject.toml README.md LICENSE plex_mcp_server.py watcher.py ./
COPY modules ./modules
COPY owner_auth ./owner_auth
# pyproject.toml pins every dependency exactly.
RUN pip install --prefix=/install .

FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    DATA_DIR=/app/data \
    MCP_TRANSPORT=owner-http \
    LISTEN_HOST=0.0.0.0 \
    LISTEN_PORT=8768
COPY --from=build /install /usr/local
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin mcp \
 && mkdir -p /app/data && chown 10001:10001 /app/data
WORKDIR /app
USER 10001:10001
EXPOSE 8768
# Environment only: PLEX_URL, PLEX_TOKEN, OAUTH_ISSUER_URL, PUBLIC_HOSTS, OWNER_PASSWORD_HASH.
ENTRYPOINT ["plex-mcp-server"]
