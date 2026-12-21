# `@vericrate/mcp` — Read-Only VeriCrate MCP Discovery Server

Zero-dependency Node.js ESM Model Context Protocol (MCP) server exposing VeriCrate's unified `/registry` (Lean 4 formal specifications) and `/library` (Tier-0-screened AI agent packs) catalog to AI coding agents.

## Exposed Tools (Strictly Read-Only)

| Tool | Purpose |
| :--- | :--- |
| `search_vericrate` | Filter `/registry` formal specs and `/library` AI agent packs by keyword, wing, track, language, target agent, or minimum verification tier. |
| `get_item_receipt` | Fetch commit-SHA / bundle-SHA-256 Verification Receipt, permissions manifest, checks, metrics, and external DOI/Palomar links. |
| `get_install_instructions` | Return native 5-target installation commands (`claude`, `cursor`, `codex`, `antigravity`, `mcp`, `lean4`) while strictly respecting Public Spec / Gated Payload boundaries. |

## Quickstart (Zero-Clone Remote Mode via `npx`)

Works anywhere with Node.js 18+ without cloning the repository. Fetches `https://vericrate.pages.dev/catalog.json` automatically and caches the last good snapshot locally for offline resilience.

### Claude Code / Cursor / Codex / Antigravity MCP Config

```json
{
  "mcpServers": {
    "vericrate": {
      "command": "npx",
      "args": [
        "-y",
        "@vericrate/mcp",
        "--catalog-url",
        "https://vericrate.pages.dev/catalog.json"
      ]
    }
  }
}
```

### Local File Mode (Monorepo / Air-Gapped)

```json
{
  "mcpServers": {
    "vericrate": {
      "command": "node",
      "args": ["packages/mcp/server.mjs", "--catalog-path", "packages/web/public/catalog.json"]
    }
  }
}
```

### CLI Options & Environment Variables

| Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--catalog-url <url>` | `VERICRATE_CATALOG_URL` | `https://vericrate.pages.dev/catalog.json` | Remote VeriCrate `catalog.json` URL |
| `--catalog-path <path>` | `VERICRATE_CATALOG_PATH` | Monorepo `packages/web/public/catalog.json` if present | Explicit local `catalog.json` file |
| `--cache-path <path>` | `VERICRATE_CATALOG_CACHE_PATH` | `<tmpdir>/vericrate-mcp/catalog-cache.json` | Local fallback cache for remote fetches |
| `--http [port]` | — | `8787` | Optional local HTTP JSON-RPC mode on `127.0.0.1` |

## Links

- Live Registry & Library: https://vericrate.pages.dev
- Source Repository: https://github.com/kpcpark/vericrate
- License: MIT
