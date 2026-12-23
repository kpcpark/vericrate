# `@vericrate/mcp` — Read-Only VeriCrate MCP Discovery Server

Zero-dependency Node.js ESM Model Context Protocol (MCP) server exposing VeriCrate's unified `/registry` (Lean 4 formal specifications) and `/library` (Tier-0-screened AI agent packs) catalog to AI coding agents.

## Exposed Tools (Strictly Read-Only)

| Tool | Purpose |
| :--- | :--- |
| `search_vericrate` | Filter `/registry` formal specs and `/library` AI agent packs by keyword, wing, track, language, target agent, or minimum verification tier. |
| `get_item_receipt` | Fetch commit-SHA / bundle-SHA-256 Verification Receipt, permissions manifest, checks, metrics, and external DOI/Palomar links. |
| `get_install_instructions` | Return native 5-target installation commands (`claude`, `cursor`, `codex`, `antigravity`, `mcp`, `lean4`) while strictly respecting Public Spec / Gated Payload boundaries. |

## Quickstart (Zero-Clone Remote Mode via `npx`)

Works anywhere with Node.js 18+ without cloning the repository. Resolves the catalog **remote-first** (`https://vericrate.pages.dev/catalog.json`), persists refreshes to a writable local cache, and automatically falls back to the bundled `catalog.fallback.json` snapshot when offline (custom non-default `--catalog-url` endpoints fail closed unless `--fallback-path` / `VERICRATE_CATALOG_FALLBACK_PATH` is explicitly configured).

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
      "args": ["packages/mcp/server.mjs", "--catalog-path", "packages/mcp/catalog.fallback.json"]
    }
  }
}
```

### CLI Options & Environment Variables

| Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--catalog-url <url>` | `VERICRATE_CATALOG_URL` | `https://vericrate.pages.dev/catalog.json` | Remote VeriCrate `catalog.json` URL (fetched remote-first) |
| `--catalog-path <path>` | `VERICRATE_CATALOG_PATH` | — | Explicit local `catalog.json` file (offline mode, skips network) |
| `--cache-path <path>` | `VERICRATE_CATALOG_CACHE_PATH` | `<tmpdir>/vericrate-mcp/catalog-cache-<sha256[:16]>.json` | Writable URL-keyed local cache for remote fetches |
| `--fallback-path <path>` | `VERICRATE_CATALOG_FALLBACK_PATH` | Bundled `catalog.fallback.json` (for default URL only) | Explicit offline fallback catalog snapshot |
| `--http [port]` | — | `8787` | Optional local HTTP JSON-RPC mode on `127.0.0.1` |

## Links

- Live Registry & Library: https://vericrate.pages.dev
- Source Repository: https://github.com/kpcpark/vericrate
- License: MIT
