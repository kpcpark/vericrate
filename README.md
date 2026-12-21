# VeriCrate

**The verified registry and package manager for formal specifications and audit-ready AI agent packs.**

VeriCrate unites two complementary wings on a single `VerifiedItem` v1 schema ([`schemas/verified-item.schema.json`](schemas/verified-item.schema.json)), one fail-closed SHA-256 content-pinned verification engine, one `/llms.txt`, and one read-only MCP discovery server:

- **`/registry` — Formal & Citation Verification Registry (29 public MIT Lean 4 formalizations):** Commit-SHA pinned Lean 4 repositories with `0 sorry`, standard axioms only, Zenodo DOIs, proof-free `*Statement.lean` isolation, live Palomar Registry links, and copy-paste README SVG badges.
- **`/library` — Audit-Ready AI Manual & Skill Pack Library (12 bilingual EN/KO seed packs):** 6 **Track A (Enterprise Operational SOPs)** + 6 **Track B (Technical & Verification Packs)**, screened by a mandatory **Tier 0 Safety Gate**, backed by deterministic Python stdlib `verify.py` self-tests, and mountable across **Claude Code, Cursor, Codex, Antigravity, and MCP** with one command.

---

## Quickstart

### 1. Run 3-in-1 60-Second Pre-Flight Diagnostics (GitHub Action or CLI)

Drop the zero-dependency composite GitHub Action into any repository (posts a structured audit table to `$GITHUB_STEP_SUMMARY` and outputs `ok`, `tier-reached`, `bundle-sha256`, and `receipt-json`):

```yaml
- uses: kpcpark/vericrate@v0.1.1
  with:
    mode: pack # pack | citations | lean
    target: ./packs/zero-error-financial-reconciler
```

Or run locally via CLI:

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

Works anywhere outside this repository (downloads directly from `https://vericrate.pages.dev/catalog.json` & `/packs/<slug>/`, verifies exact `bundle_sha256` Fail-Closed before writing any file):

```bash
# Ephemeral 1-line remote install via uvx (zero clone required)
uvx vericrate add zero-error-financial-reconciler --target claude

# Or after `pip install vericrate` / `npm i -g vericrate`:
# Claude Code (.claude/skills/<slug>/SKILL.md)
vericrate add zero-error-financial-reconciler --target claude

# Cursor (.cursor/rules/<slug>.mdc)
vericrate add zero-error-financial-reconciler --target cursor

# Codex (.codex/skills/<slug>/SKILL.md + managed AGENTS.md block)
vericrate add zero-error-financial-reconciler --target codex

# Antigravity (.agents/skills/<slug>/SKILL.md)
vericrate add zero-error-financial-reconciler --target antigravity

# MCP (.vericrate/mcp-config.json)
vericrate add zero-error-financial-reconciler --target mcp

# Gated/paid packs via non-custodial License Gate (--license-token or VERICRATE_LICENSE_TOKEN)
vericrate add <gated-slug> --target claude --license-token vc1.<payload>.<sig>
```

### 3. Build Catalog & Static Web App (`$0/month` Cloudflare Pages)

```bash
# Rebuild catalog.json, receipts/*.json, badge/*.svg, llms.txt, sitemap.xml, .well-known/vericrate.json
PYTHONPATH=packages/cli python -m vericrate_cli build-catalog --root . --out packages/web/public

# Build static web bundle -> packages/web/dist/
cd packages/web && npm run build
```

### 4. Connect the Read-Only MCP Discovery Server (`@vericrate/mcp`)

Zero-clone remote discovery (fetches `https://vericrate.pages.dev/catalog.json` with automatic local cache fallback):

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

Exposes `search_vericrate`, `get_item_receipt`, and `get_install_instructions` strictly respecting Public Spec / Gated Payload boundaries. See [`docs/PHASE1A_DISTRIBUTION.md`](docs/PHASE1A_DISTRIBUTION.md) for registry manifests (`server.json`, `glama.json`, `smithery.yaml`), PyPI/npm publishing, and copy-paste README badges for all 29 `/registry` repos.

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
├── action.yml                        # Reusable 3-in-1 composite GitHub Action (kpcpark/vericrate@v0.1.1)
├── server.json                       # Official MCP Registry manifest (io.github.kpcpark/vericrate)
├── glama.json                        # Glama MCP directory ownership manifest
├── smithery.yaml                     # Smithery stdio MCP manifest
├── Dockerfile                        # Zero-dependency non-root container for @vericrate/mcp
├── docs/
│   ├── PHASE0_BLUEPRINT.md           # Phase 0 technical blueprint & roadmap
│   ├── PHASE1A_DISTRIBUTION.md       # Phase 1A distribution checklist & 29-repo badge table
│   ├── PHASE1B_MONETIZATION.md       # Phase 1B non-custodial MoR & R2 License Gate guide
│   └── LAUNCH_KIT.md                 # Clean-room, zero-hype async launch post drafts
├── .github/
│   ├── ISSUE_TEMPLATE/               # Structured forms for /library, /registry, and /wanted
│   └── workflows/
│       ├── ci.yml                    # Automated CI verification, Action test & web build pipeline
│       └── release.yml               # Zero-secret 4-channel v* release (GitHub, PyPI, npm, MCP Registry)
├── schemas/verified-item.schema.json # VerifiedItem v1 JSON Schema (Draft 2020-12)
├── packages/
│   ├── cli/                          # 3-in-1 checker, remote 5-target installer, catalog builder
│   ├── mcp/                          # Zero-dependency read-only MCP discovery server (@vericrate/mcp)
│   ├── web/                          # Dual-wing static site (Vite + TypeScript -> Cloudflare Pages)
│   └── worker/                       # Non-custodial MoR webhook & R2 License Gate Worker ($0/month)
├── registry/                         # 29 commit-pinned public MIT Lean 4 formalizations
├── packs/                            # 12 bilingual (EN/KO) first-party audit-ready AI packs
├── scripts/                          # Clean-room distribution & badge automation scripts
├── tests/                            # Python CLI, Action, Node MCP & Worker automated test suites
└── wrangler.toml                     # Cloudflare Pages build configuration ($0/month)
```

---

## Maintainer & Independence Notice

Maintained by **Yoon-Jong Lee (`@kpcpark`)** — Independent researcher; author of open-source Lean 4 verified repositories; open-source formal-economics contributor. VeriCrate is an independent clean-room infrastructure project and implies no official affiliation with or endorsement by any university or external registry.

## License

[MIT](LICENSE)
