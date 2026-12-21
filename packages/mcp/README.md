# `@vericrate/mcp` — Read-Only VeriCrate MCP Discovery Server

Zero-dependency Node.js ESM Model Context Protocol server exposing VeriCrate's unified `/registry` and `/library` catalog (`catalog.json`) to AI coding agents.

## Exposed Tools (Read-Only)

| Tool | Purpose |
| :--- | :--- |
| `search_vericrate` | Filter `/registry` formal specs and `/library` AI agent packs by keyword, wing, track, language, target agent, or minimum verification tier. |
| `get_item_receipt` | Fetch commit-SHA / bundle-SHA-256 Verification Receipt, permissions manifest, checks, metrics, and external DOI/Palomar links. |
| `get_install_instructions` | Return native 5-target installation commands (`claude`, `cursor`, `codex`, `antigravity`, `mcp`, `lean4`) while strictly respecting Public Spec / Gated Payload boundaries. |

## Usage

### Stdio (Default MCP Client Config)

```json
{
  "mcpServers": {
    "vericrate": {
      "command": "node",
      "args": ["packages/mcp/server.mjs"],
      "env": {
        "VERICRATE_CATALOG_PATH": "packages/web/public/catalog.json"
      }
    }
  }
}
```

### Local HTTP JSON-RPC Mode

```bash
node packages/mcp/server.mjs --http 8787
```
