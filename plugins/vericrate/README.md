# VeriCrate

**The verified registry and package manager for formal specifications and audit-ready AI agent packs.**

VeriCrate is 100% free and open-source (MIT) with a **Fail-Closed Tier 0 Safety Gate**, canonical SHA-256 content pinning, and **Zero Pay-to-Win** verification. This lightweight Antigravity plugin bundles VeriCrate's zero-dependency, strictly read-only MCP discovery server alongside three focused bridge skills—without modifying or duplicating SHA-256-sealed `/library` packs.

---

## Included Components

### 1. Read-Only MCP Discovery Server (`vericrate_discovery`)

Runs locally over `stdio` via Node.js (`${PLUGIN_ROOT}/scripts/server.mjs`) with zero external npm dependencies, fetching `https://vericrate.dev/catalog.json` remote-first with automatic URL-keyed caching and an offline bundled snapshot fallback (`scripts/catalog.fallback.json`).

| Tool | Read-Only | Purpose |
| :--- | :---: | :--- |
| `search_vericrate` | Yes | Search and filter `/library` AI agent packs and `/registry` Lean 4 formal specifications by keyword, wing, track, BCP-47 language, runtime target, or minimum verification tier. |
| `get_item_receipt` | Yes | Inspect immutable SHA-256 and commit-pinned Verification Receipts, permission cards (`network`, `shell`, `filesystem`, `secrets_access`), checks, metrics, and Zenodo/Palomar links. |
| `get_install_instructions` | Yes | Retrieve native install commands and mount paths for Antigravity, Claude Code, Cursor, Codex, MCP, or Lean 4 while preserving Public Spec / Gated Payload separation. |

### 2. Focused Bridge Skills

| Skill | Slash Command | Purpose |
| :--- | :--- | :--- |
| `vericrate-discover` | `/vericrate-discover` | Discover verified `/library` packs and `/registry` specs via MCP, inspect receipts and permission cards, and mount/remove packs into `.agents/skills/<slug>/` with fail-closed SHA-256 checks. |
| `vericrate-verify` | `/vericrate-verify` | Run VeriCrate CLI verification checks (`check pack`, `check citations`, `check semantic`, and offline `verify` drift checks) and mount `agent-skill-security-auditor` for third-party skill/MCP screening. |
| `vericrate-lean` | `/vericrate-lean` | Run static Lean 4 / Palomar `v0.4` pre-flight (`check lean`) and Tier 2 Lean 4 kernel replay + axiom verification (`check lean-kernel`), configure GitHub OIDC attestation, and clone commit-pinned `/registry` specs. |

---

## Prerequisites & Compatibility

- **MCP Discovery Server:** Requires **Node.js 18+**. Runs as a local `stdio` MCP server on Antigravity App, Antigravity CLI, Antigravity IDE, and supported IDE extensions (local `stdio` plugins are not carried over to Remote Agents). Works offline via the bundled catalog snapshot.
- **Verification & Pack Mounting CLI (optional, on demand):** Running `uvx vericrate ...` requires [`uv`](https://github.com/astral-sh/uv) (which provisions Python 3.11+ automatically); running `npx vericrate ...` (or `npx.cmd -y vericrate ...` on Windows PowerShell) requires Node.js + npm **plus** local Python 3.11+ or `uv` on `PATH`.
- **Lean 4 Tier 2 Kernel Replay (optional):** Running `check lean-kernel` requires a local Lean 4 (`elan`/`lake`) toolchain.

---

## Installation

### From the Antigravity Marketplace (once published)

Install from **Plugins > Marketplace** in the Antigravity App, or via the Antigravity CLI:

```bash
agy plugin install vericrate@antigravity-plugins-partners
```

### From a Local Clone

Clone the open-core repository and install the isolated `plugins/vericrate` directory:

```bash
git clone https://github.com/kpcpark/vericrate.git
agy plugin install ./vericrate/plugins/vericrate
```

Or copy `plugins/vericrate/` into `~/.gemini/config/plugins/vericrate/` (global) or `.agents/plugins/vericrate/` (workspace).

---

## Security & Trust Boundaries

- **Zero Credentials Collected:** The plugin requires no API keys, OAuth tokens, or accounts to install or discover the public catalog. Optional BYOK Tier 3 semantic checks read provider credentials strictly from user-managed environment variables.
- **Fail-Closed Installation:** Mounting any `/library` pack via `uvx vericrate add <slug> --target antigravity` recomputes canonical `bundle_sha256` before writing a single byte and records `.vericrate/receipt.json` for offline drift checks (`uvx vericrate verify`).
- **Public Spec / Gated Payload Separation:** The bundled fallback catalog and MCP server expose public open-core metadata only (zero gated bundle payloads).

---

## Links & License

- **Live Registry & Library:** https://vericrate.dev *(coexisting mirror: https://vericrate.pages.dev)*
- **Source Repository:** https://github.com/kpcpark/vericrate
- **Maintainer:** Yoon-Jong Lee (`@kpcpark`) — Independent researcher; author of open-source Lean 4 verified repositories; open-source formal-economics contributor.
- **License:** [MIT](LICENSE)
