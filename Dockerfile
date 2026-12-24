# Lightweight zero-dependency container for the read-only VeriCrate MCP discovery server
# Usage:
#   docker build -t vericrate-mcp .
#   docker run -i --rm vericrate-mcp
# Optional live remote refresh (with bundled snapshot cache fallback):
#   docker run -i --rm -e VERICRATE_CATALOG_URL=https://vericrate.dev/catalog.json vericrate-mcp

FROM node:22-alpine

LABEL org.opencontainers.image.title="VeriCrate Discovery MCP" \
      org.opencontainers.image.description="Read-only MCP discovery server for VeriCrate formal specs and audit-ready AI agent packs." \
      org.opencontainers.image.source="https://github.com/kpcpark/vericrate" \
      org.opencontainers.image.url="https://vericrate.dev" \
      org.opencontainers.image.licenses="MIT"

WORKDIR /app

# Copy only the zero-dependency MCP server and bundled fallback catalog snapshot
COPY packages/mcp/package.json packages/mcp/server.mjs packages/mcp/catalog.fallback.json ./packages/mcp/

# Uses bundled /app/packages/mcp/catalog.fallback.json automatically for OFFICIAL_CATALOG_URLS
# (https://vericrate.dev/catalog.json & legacy https://vericrate.pages.dev/catalog.json)
# and URL-keyed cache under /tmp/vericrate-mcp/ (writable by USER node), while remaining
# strictly fail-closed when a custom non-official VERICRATE_CATALOG_URL is supplied.
ENV NODE_ENV=production

USER node

ENTRYPOINT ["node", "/app/packages/mcp/server.mjs"]
