# VeriCrate

**The verified registry and package manager for formal specifications and audit-ready AI agent packs.**

VeriCrate is **100% free and open-source (MIT)**, built on a single `VerifiedItem` v1 schema ([`schemas/verified-item.schema.json`](schemas/verified-item.schema.json)), a fail-closed SHA-256 content-pinned 3-tier verification engine, one `/llms.txt`, and one read-only MCP discovery server (`$0/month` static Cloudflare Pages):

- **`/registry` — Formal & Citation Verification Registry (29 public MIT Lean 4 formalizations):** Commit-SHA pinned Lean 4 repositories (`leanprover/lean4:v4.36.0`, **376,035** lines across **331** files, `0 sorry`, standard axioms only), Zenodo DOIs, proof-free `*Statement.lean` isolation, live Palomar Registry links, and copy-paste README SVG badges.
- **`/library` — Audit-Ready AI Manual & Skill Pack Library (12 bilingual EN/KO packs):** 6 **Track A (Enterprise Operational SOPs)** + 6 **Track B (Technical & Verification Packs)**, hardened by a mandatory **Tier 0 Safety Gate**, backed by production real-world Python stdlib `verify.py` parsers (Markdown tables, CSV, raw EN/KO contracts, Lean 4 repos, `SKILL.md`/MCP configs), and mountable across **Claude Code, Cursor, Codex, Antigravity, and MCP** with one command.

---

## Quickstart

### 1. Run Transparent 3-Tier Hybrid Verification (CLI or GitHub Action)

Drop the zero-dependency composite GitHub Action into any repository (posts a structured audit summary to `$GITHUB_STEP_SUMMARY` and outputs `ok`, `tier-reached`, `bundle-sha256`, `receipt-json`, and `receipt-path`):

```yaml
- uses: kpcpark/vericrate@v0.2.0
  with:
    mode: pack # pack | citations | lean | lean-kernel | semantic
    target: ./packs/zero-error-financial-reconciler
```

Or run locally via CLI with zero repo clone (`uvx vericrate`, or after `pip install vericrate` / `npm i -g vericrate`):

```bash
# Tier 0+1 — AI Pack Safety Gate (AST RCE/reflection blocker, extension allowlist, bidi/injection, SHA-256) + isolated verify.py --self-test
uvx vericrate check pack ./my-pack --json

# Tier 1 — Live arXiv / CrossRef / DataCite Citation & Scope Auditor
uvx vericrate check citations path/to/brief.md --scope-terms formal,verification --json

# Tier 1 — Fast Static Lean 4 / Palomar Pre-Flight (no Mathlib rebuild required)
uvx vericrate check lean path/to/lean4-repo --json

# Tier 2 — Lean 4 Kernel Build, #print axioms (standard axioms only), Comparator & GitHub OIDC Receipt
uvx vericrate check lean-kernel path/to/lean4-repo --receipt-out tier2-receipt.json --json

# Tier 3 — Model-Neutral BYOK Semantic Scope Auditor (Open Rubric v1; openai | anthropic | gemini)
uvx vericrate check semantic ./my-pack --provider openai --dry-run --json
```

For local monorepo development on Windows PowerShell 5.1, use `uv run --no-project python` (and `npm.cmd` / `npx.cmd` instead of `npm.ps1`):

```powershell
$env:PYTHONPATH = "$PWD\packages\cli"
uv run --no-project python -m vericrate_cli check pack packs/zero-error-financial-reconciler
```

### 2. Mount Any Verified Pack Across 5 Agent Runtimes (`vericrate add`)

All 12 `/library` packs are 100% free and work anywhere outside this repository (downloads directly from `https://vericrate.pages.dev/catalog.json` & `/packs/<slug>/`, recomputes canonical `bundle_sha256`, and refuses to write a single byte on any mismatch or path traversal):

```bash
# Ephemeral 1-line remote install via uvx (zero clone required)
uvx vericrate add zero-error-financial-reconciler --target claude

# Or after `pip install vericrate` / `npm i -g vericrate`:
# Claude Code (.claude/skills/<slug>/SKILL.md + verify.py + examples/)
vericrate add zero-error-financial-reconciler --target claude

# Cursor (.cursor/rules/<slug>.mdc + .cursor/rules/<slug>/verify.py + examples/)
vericrate add zero-error-financial-reconciler --target cursor

# Codex (.codex/skills/<slug>/SKILL.md + managed AGENTS.md block)
vericrate add zero-error-financial-reconciler --target codex

# Antigravity (.agents/skills/<slug>/SKILL.md + verify.py + examples/)
vericrate add zero-error-financial-reconciler --target antigravity

# MCP (.vericrate/mcp-config.json)
vericrate add zero-error-financial-reconciler --target mcp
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

Exposes `search_vericrate`, `get_item_receipt`, and `get_install_instructions` on the Official MCP Registry (`io.github.kpcpark/vericrate`). See [`docs/PHASE1A_DISTRIBUTION.md`](docs/PHASE1A_DISTRIBUTION.md) for registry manifests (`server.json`, `glama.json`, `smithery.yaml`), OIDC release details, and copy-paste README badges for all 29 `/registry` repos.

---

## Transparent 3-Tier Hybrid Verification Ladder (Zero Pay-to-Win)

| Tier | Name | Scope |
| :---: | :--- | :--- |
| **Tier 0** | `Safety & Schema Gate` | Mandatory Fail-Closed gate: extension allowlist (blocks `.sh`/`.ps1`/`.js`/binaries), path-traversal guard, Python AST blocker (RCE, `getattr`/`__builtins__`/`importlib` obfuscation, read-only write prevention, `.env`/SSH access), hidden Unicode/bidi/injection scan, `secrets_access: false`, schema validation, and canonical SHA-256 content pin |
| **Tier 1** | `Pre-Flight & Deterministic Check` | Isolated deterministic verifier self-tests (`verify.py --self-test` run only after Tier 0 passes), live arXiv/CrossRef/DataCite citation audit (`check citations`), or fast static Lean 4 / Palomar pre-flight (`check lean`) |
| **Tier 2** | `Lean Kernel & OIDC Attested` | Reproducible `lake build`, `lean4checker`, `#print axioms` (strictly standard Lean axioms only), Challenge/Solution comparator, and `actions/attest-build-provenance` OIDC receipt pinned to exact 40-hex commit SHA (`check lean-kernel`) |
| **Tier 3** | `Model-Neutral BYOK Semantic Audit` | Published Open Rubric v1 (`vacuous_hypothesis`, `definition_gaming`, `claim_scope_inflation`, `untested_edge_cases`) across OpenAI (and OpenAI-compatible `--base-url`), Anthropic, and Gemini with deterministic `prompt_sha256` & `input_sha256` and Fail-Closed JSON validation (`check semantic`) |

---

## Repository Structure

```text
vericrate/
├── AGENTS.md                         # Standalone clean-room rules & safety invariants
├── action.yml                        # Reusable 3-tier composite GitHub Action (kpcpark/vericrate@v0.2.0)
├── server.json                       # Official MCP Registry manifest (io.github.kpcpark/vericrate)
├── glama.json                        # Glama MCP directory ownership manifest
├── smithery.yaml                     # Smithery stdio MCP manifest
├── Dockerfile                        # Zero-dependency non-root container for @vericrate/mcp
├── docs/
│   ├── PHASE0_BLUEPRINT.md           # Technical blueprint & architecture
│   ├── PHASE1A_DISTRIBUTION.md       # Distribution checklist & 29-repo badge table
│   └── LAUNCH_KIT.md                 # Clean-room, zero-hype async launch post drafts
├── .github/
│   ├── ISSUE_TEMPLATE/               # Structured forms for /library, /registry, and /wanted
│   └── workflows/
│       ├── ci.yml                    # Automated CI verification, Action test & web build pipeline
│       ├── pr-submission-verify.yml  # Safe read-only PR auto-verifier for /packs and /registry
│       └── release.yml               # Zero-secret 4-channel v* release (GitHub, PyPI, npm, MCP Registry)
├── schemas/verified-item.schema.json # VerifiedItem v1 JSON Schema (Draft 2020-12)
├── packages/
│   ├── cli/                          # 3-tier checker, remote 5-target installer, PR verifier, catalog builder
│   ├── mcp/                          # Zero-dependency read-only MCP discovery server (@vericrate/mcp)
│   ├── web/                          # Dual-wing static site (Vite + TypeScript -> Cloudflare Pages)
│   └── worker/                       # Optional non-custodial Cloudflare Worker reference implementation
├── registry/                         # 29 commit-pinned public MIT Lean 4 formalizations
├── packs/                            # 12 bilingual (EN/KO) production audit-ready AI packs
├── scripts/                          # Clean-room distribution & badge automation scripts
├── tests/                            # Python CLI, adversarial security, Action, Node MCP & Worker tests
└── wrangler.toml                     # Cloudflare Pages build configuration ($0/month)
```

---

## Maintainer & Independence Notice

Maintained by **Yoon-Jong Lee (`@kpcpark`)** — Independent researcher; author of open-source Lean 4 verified repositories; open-source formal-economics contributor. VeriCrate is an independent clean-room infrastructure project and implies no official affiliation with or endorsement by any university or external registry.

## License

[MIT](LICENSE)
