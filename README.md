# VeriCrate

**The verified registry and package manager for formal specifications and audit-ready AI agent packs.**

VeriCrate unites two complementary wings on a single `VerifiedItem` v1 schema ([`schemas/verified-item.schema.json`](schemas/verified-item.schema.json)), one fail-closed SHA-256 content-pinned verification engine, one `/llms.txt`, and one read-only MCP discovery server:

- **`/registry` — Formal & Citation Verification Registry (29 public MIT Lean 4 formalizations):** Commit-SHA pinned Lean 4 repositories with `0 sorry`, standard axioms only, Zenodo DOIs, proof-free `*Statement.lean` isolation, live Palomar Registry links, and copy-paste README SVG badges.
- **`/library` — Audit-Ready AI Manual & Skill Pack Library (12 bilingual EN/KO seed packs):** 6 **Track A (Enterprise Operational SOPs)** + 6 **Track B (Technical & Verification Packs)**, screened by a mandatory **Tier 0 Safety Gate**, backed by deterministic Python stdlib `verify.py` self-tests, and mountable across **Claude Code, Cursor, Codex, Antigravity, and MCP** with one command.

---

## Quickstart

### 1. Run 3-in-1 60-Second Pre-Flight Diagnostics (`vericrate check`)

```bash
# AI Pack Tier 0 Safety Gate (AST + hidden Unicode + prompt injection + SHA-256) + Tier 1 self-test
PYTHONPATH=packages/cli python -m vericrate_cli check pack packs/zero-error-financial-reconciler

# Live arXiv / CrossRef / DataCite Citation & Scope Auditor
PYTHONPATH=packages/cli python -m vericrate_cli check citations path/to/brief.md --scope-terms formal,verification

# Fast Static Lean 4 / Palomar Pre-Flight (no Mathlib rebuild required)
PYTHONPATH=packages/cli python -m vericrate_cli check lean path/to/lean4-repo
```

On Windows PowerShell 5.1, use `uv run --no-project python` (and `npm.cmd` / `npx.cmd` instead of `npm.ps1`):

```powershell
$env:PYTHONPATH = "$PWD\packages\cli"
uv run --no-project python -m vericrate_cli check pack packs/zero-error-financial-reconciler
```

### 2. Mount Any Verified Pack Across 5 Agent Runtimes (`vericrate add`)

```bash
# Claude Code (.claude/skills/<slug>/SKILL.md)
node packages/cli/bin/vericrate.mjs add zero-error-financial-reconciler --target claude

# Cursor (.cursor/rules/<slug>.mdc)
node packages/cli/bin/vericrate.mjs add zero-error-financial-reconciler --target cursor

# Codex (.codex/skills/<slug>/SKILL.md + managed AGENTS.md block)
node packages/cli/bin/vericrate.mjs add zero-error-financial-reconciler --target codex

# Antigravity (.agents/skills/<slug>/SKILL.md)
node packages/cli/bin/vericrate.mjs add zero-error-financial-reconciler --target antigravity

# MCP (.vericrate/mcp-config.json)
node packages/cli/bin/vericrate.mjs add zero-error-financial-reconciler --target mcp
```

### 3. Build Catalog & Static Web App (`$0/month` Cloudflare Pages)

```bash
# Rebuild catalog.json, receipts/*.json, badge/*.svg, llms.txt, sitemap.xml, .well-known/vericrate.json
PYTHONPATH=packages/cli python -m vericrate_cli build-catalog --root . --out packages/web/public

# Build static web bundle -> packages/web/dist/
cd packages/web && npm run build
```

### 4. Connect the Read-Only MCP Discovery Server (`packages/mcp`)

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

Exposes `search_vericrate`, `get_item_receipt`, and `get_install_instructions` strictly respecting Public Spec / Gated Payload boundaries.

---

## Verification Ladder (Zero Pay-to-Win)

| Tier | Name | Scope |
| :---: | :--- | :--- |
| **Tier 0** | `Safety & Schema Gate` | Mandatory static AST RCE blocker, hidden Unicode/bidi/injection scan, explicit permission card (`secrets_access: false`), schema validation, SHA-256 content pin |
| **Tier 1** | `Mechanical & Citation Check` | Isolated deterministic verifier self-tests (`verify.py --self-test`), live arXiv/DOI citation audit, or Lean 4 spec/axiom check |
| **Tier 2** | `Kernel / OIDC Attested` | Reproducible CI / external high-trust registry attestation bound to exact 40-hex commit SHA |
| **Tier 3** | `Semantic Scope Audited` | Independent prose-to-code Claim-Scope fidelity audit (Phase 1+) |

---

## Repository Structure

```text
vericrate/
├── AGENTS.md                         # Standalone clean-room rules & safety invariants
├── docs/PHASE0_BLUEPRINT.md          # Phase 0 technical blueprint & roadmap
├── schemas/verified-item.schema.json # VerifiedItem v1 JSON Schema (Draft 2020-12)
├── packages/
│   ├── cli/                          # 3-in-1 checker, 5-target installer, catalog builder, MIT importer
│   ├── mcp/                          # Zero-dependency read-only MCP discovery server
│   └── web/                          # Dual-wing static site (Vite + TypeScript -> Cloudflare Pages)
├── registry/                         # 29 commit-pinned public MIT Lean 4 formalizations
├── packs/                            # 12 bilingual (EN/KO) first-party audit-ready AI packs
├── tests/                            # Python CLI & Node MCP automated test suites
├── .github/workflows/ci.yml          # Automated CI verification & web build pipeline
└── wrangler.toml                     # Cloudflare Pages build configuration ($0/month)
```

---

## Maintainer & Independence Notice

Maintained by **Yoon-Jong Lee (`@kpcpark`)** — Independent researcher; author of open-source Lean 4 verified repositories; open-source formal-economics contributor. VeriCrate is an independent clean-room infrastructure project and implies no official affiliation with or endorsement by any university or external registry.

## License

[MIT](LICENSE)
