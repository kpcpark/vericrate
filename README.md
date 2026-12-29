# VeriCrate

**The verified registry and package manager for AI agent packs and Lean 4 formal specifications.**

VeriCrate is **100% free and open-source (MIT)**, built on a single `VerifiedItem` v1 schema ([`schemas/verified-item.schema.json`](schemas/verified-item.schema.json)), a fail-closed SHA-256 content-pinned verification engine (5 check modes), one `/llms.txt`, and one read-only MCP discovery server (`$0/month` static Cloudflare Pages):

- **`/library` — Verified AI Agent Packs (12 curated seed packs):** 6 Enterprise SOP packs + 6 Technical Verification packs in English, verified by the mandatory **Tier 0 Safety Gate** + **Tier 1 deterministic Python stdlib `verify.py`** (Markdown tables, CSV, raw commercial contracts, Lean 4 repos, `SKILL.md`/MCP configs), and mountable across **Claude Code, Cursor, Codex, Antigravity, and MCP** with one command. Community packs in any language (BCP-47 tagged) are welcome via PR.
- **`/registry` — Verified Lean 4 Formal Specs (29 public MIT formalizations):** Commit-SHA pinned Lean 4 repositories (`leanprover/lean4:v4.36.0`, **376,035** lines across **331** files, `0 sorry`, standard axioms only), Zenodo DOIs, proof-free `*Statement.lean` isolation, live Palomar Registry links, and copy-paste README SVG badges.

---

## Quickstart

### 1. Run Verification Diagnostics (5 Check Modes — CLI or GitHub Action)

Drop the zero-dependency composite GitHub Action into any repository (posts a structured audit summary to `$GITHUB_STEP_SUMMARY` and outputs `ok`, `tier-reached`, `bundle-sha256`, `receipt-json`, `receipt-path`, `receipt-file-sha256`, `receipt-digest-sha256`, `toolchain-sha256`, and `bound-receipt-digest-sha256`, with Lake `srcDir` resolution, Palomar `formalization.yaml` `v0.4` validation, opt-in `allow-meta-scripts` isolation, Lean 4.35+ `leanexport` + `leanchecker --from-export` replay, `require-lean4checker`, `lean4checker-fresh` (`auto` | `always` | `never`), `require-comparator`, `metrics.src_dirs`, `metrics.audited_modules`, `metrics.transitive_fresh_replay`, and the extended OIDC Step Summary on `@v0.3.6`):

```yaml
- uses: kpcpark/vericrate@v0.3.6
  with:
    mode: pack # pack | citations | lean | lean-kernel | semantic
    target: ./my-pack
```

For **Tier 2 Lean 4 Kernel + GitHub OIDC Provenance** (zero-secret Sigstore attestation backed by `actions/attest-build-provenance@v2` and verified via `gh attestation verify`), see the runnable 0-Mathlib fixture in [`examples/lean-tier2-showcase/`](examples/lean-tier2-showcase/) and [`.github/workflows/tier2-oidc-showcase.yml`](.github/workflows/tier2-oidc-showcase.yml). In OIDC-privileged jobs (`id-token: write`, `attestations: write`), pin `kpcpark/vericrate@<commit-sha>` (or release tag `@v0.3.6`) rather than mutable `@main`, and verify `elan-init.sh` by commit SHA + SHA-256 checksum before executing it:

```yaml
permissions:
  contents: read
  id-token: write
  attestations: write

steps:
  - uses: actions/checkout@v4 # pin to a commit SHA in production OIDC jobs
  - name: Install elan (SHA + checksum pinned) and build Lean 4 project
    run: |
      set -euo pipefail
      trap 'rm -f /tmp/elan-init.sh' EXIT
      ELAN_COMMIT="a39a93da45933cf1244b1cda1a300b5804366a15"
      ELAN_INIT_SHA256="4e745b036b1b79a11c88efd607032cf10bf81ed51eada7a8428078975cb26727"
      if [ ! -x "$HOME/.elan/bin/elan" ]; then
        curl -fsSL "https://raw.githubusercontent.com/leanprover/elan/${ELAN_COMMIT}/elan-init.sh" -o /tmp/elan-init.sh
        echo "${ELAN_INIT_SHA256}  /tmp/elan-init.sh" | sha256sum -c -
        sh /tmp/elan-init.sh -y --no-modify-path --default-toolchain none
        rm -f /tmp/elan-init.sh
      fi
      export PATH="$HOME/.elan/bin:$PATH"
      echo "$HOME/.elan/bin" >> "$GITHUB_PATH"
      elan toolchain install "$(tr -d '\r\n' < examples/lean-tier2-showcase/lean-toolchain)"
      (cd examples/lean-tier2-showcase && lake build)
  - id: vericrate
    uses: kpcpark/vericrate@v0.3.6 # pin to a commit SHA in production OIDC jobs
    with:
      mode: lean-kernel
      target: ./examples/lean-tier2-showcase
      receipt-out: artifacts/tier2-lean-kernel-receipt.json
  - if: github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository
    uses: actions/attest-build-provenance@v2 # pin to commit SHA in production OIDC jobs
    with:
      subject-path: ${{ steps.vericrate.outputs.receipt-path }}
  - if: github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository
    env:
      GH_TOKEN: ${{ github.token }}
      RECEIPT_PATH: ${{ steps.vericrate.outputs.receipt-path }}
      REPO_NAME: ${{ github.repository }}
      SIGNER_WORKFLOW: ${{ github.repository }}/.github/workflows/tier2-oidc-showcase.yml # match your workflow filename
    run: |
      set -euo pipefail
      gh attestation verify "$RECEIPT_PATH" \
        --repo "$REPO_NAME" \
        --signer-workflow "$SIGNER_WORKFLOW" \
        --predicate-type https://slsa.dev/provenance/v1 \
        --deny-self-hosted-runners
```

> **Note:** Immediately after `actions/attest-build-provenance@v2`, the GitHub Attestations API can take a few seconds to index a new bundle; wrap `gh attestation verify` in a short retry loop (e.g., 5 attempts × 5s) as shown in [`.github/workflows/tier2-oidc-showcase.yml`](.github/workflows/tier2-oidc-showcase.yml).

Or run locally via CLI with zero repo clone (`uvx vericrate` or `npx vericrate`, or after `pip install vericrate` / `npm i -g vericrate`):

```bash
# Tier 0+1 — AI Pack Safety Gate (AST RCE/reflection blocker, extension allowlist, bidi/injection, SHA-256) + restricted-builtins/PEP 578 sandboxed verify.py --self-test
uvx vericrate check pack ./my-pack --json

# Tier 1 — Live arXiv / CrossRef / DataCite Citation & Scope Auditor
uvx vericrate check citations ./paper.md --scope-terms formal,verification --json

# Tier 1 — Fast Static Lean 4 / Palomar v0.4 Pre-Flight (no Mathlib rebuild required; optional --allow-meta-scripts isolation)
uvx vericrate check lean ./my-lean-repo --json

# Tier 2 — Lean 4 Kernel Build, Lean 4.35+ leanexport + leanchecker --from-export (or lean4checker, --require-lean4checker, --lean4checker-fresh auto|always|never), #print axioms (standard axioms only), Palomar comparator.json + --require-comparator (explicit structural-fallback isolation), toolchain_sha256 binding & GitHub OIDC Receipt
uvx vericrate check lean-kernel ./my-lean-repo --receipt-out tier2-receipt.json --json

# Offline Session Drift Check — Re-verify mounted packs against .vericrate/receipt.json (alias: `check drift`)
uvx vericrate verify --dest . --json

# Tier 3 — Optional Model-Neutral BYOK Semantic Scope Auditor (Open Rubric v1; openai | anthropic | gemini)
uvx vericrate check semantic ./my-pack --provider openai --dry-run --json
```

For local monorepo development on Windows PowerShell 5.1, use `uv run --no-project python` (and `npm.cmd` / `npx.cmd` instead of `npm.ps1`):

```powershell
$env:PYTHONPATH = "$PWD\packages\cli"
uv run --no-project python -m vericrate_cli check pack packs/zero-error-financial-reconciler
```

### 2. Browse, Inspect, Mount & Remove Verified Packs (`list` / `info` / `add` / `remove`)

All 12 `/library` packs are 100% free and work anywhere outside this repository (downloads directly from `https://vericrate.dev/catalog.json` & `/packs/<slug>/` — with legacy `https://vericrate.pages.dev` coexistence — recomputes canonical `bundle_sha256`, and refuses to write a single byte on any mismatch or path traversal):

```bash
# Browse or search the live catalog
uvx vericrate list --kind pack
uvx vericrate list --query financial

# Inspect permissions, tier, pinned SHA-256, and install commands
uvx vericrate info zero-error-financial-reconciler

# Ephemeral 1-line remote install via uvx (or npx vericrate add ...)
uvx vericrate add zero-error-financial-reconciler --target claude
uvx vericrate add zero-error-financial-reconciler --target cursor
uvx vericrate add zero-error-financial-reconciler --target codex
uvx vericrate add zero-error-financial-reconciler --target antigravity
uvx vericrate add zero-error-financial-reconciler --target mcp

# Remove a mounted pack and its managed AGENTS.md block cleanly
uvx vericrate remove zero-error-financial-reconciler --target claude

# Offline cryptographic drift re-verification against .vericrate/receipt.json (optional --catalog-sha256 / --catalog-pubkey pinning)
uvx vericrate verify --dest .

# Recommended: Ed25519-signed install & anti-rollback verification pinned to the official catalog public key (key_id: a62f1cf39e884465)
uvx vericrate add <slug> --target <target> --catalog-pubkey "ed25519-pub:GQN7rph8oqqN2PGjci/YTXbAT1WNGmdX7QyJB/hn8a8=" --min-catalog-seq 1
uvx vericrate verify --dest . --catalog-pubkey "ed25519-pub:GQN7rph8oqqN2PGjci/YTXbAT1WNGmdX7QyJB/hn8a8=" --min-catalog-seq 1
```

**Official Production Catalog Ed25519 Public Key (3-Channel Out-of-Band Pin):**
- **Public key:** `ed25519-pub:GQN7rph8oqqN2PGjci/YTXbAT1WNGmdX7QyJB/hn8a8=` (`key_id`: `a62f1cf39e884465`)
- **Independent 3-channel cross-check:**
  1. **Channel 1 (open-core repository):** [`vericrate-catalog-keyring.json`](vericrate-catalog-keyring.json), this `README.md`, and [`docs/CANONICALIZATION.md`](docs/CANONICALIZATION.md) §6.3 in `kpcpark/vericrate`.
  2. **Channel 2 (dual-served hosting metadata):** `https://vericrate.dev/.well-known/vericrate.json` and `https://vericrate.pages.dev/.well-known/vericrate.json` (`catalog_signing`).
  3. **Channel 3 (DNS TXT):** `_vericrate-catalog-key.vericrate.dev` (`v=vc1; alg=ed25519; kid=a62f1cf39e884465; pub=ed25519-pub:GQN7rph8oqqN2PGjci/YTXbAT1WNGmdX7QyJB/hn8a8=`).

Target mount layouts:
- **Claude Code:** `.claude/skills/<slug>/SKILL.md` + `verify.py` + `examples/`
- **Cursor:** `.cursor/rules/<slug>.mdc` + `.cursor/rules/<slug>/verify.py` + `examples/`
- **Codex:** `.codex/skills/<slug>/SKILL.md` + managed `AGENTS.md` block
- **Antigravity:** `.agents/skills/<slug>/SKILL.md` + `verify.py` + `examples/`
- **MCP:** `.vericrate/mcp-config.json` (ready to paste into `.mcp.json` or `.cursor/mcp.json`)

### 3. Build Static Catalog & Machine Endpoints (`vericrate build-catalog`)

```bash
# Build catalog.json, receipts/*.json, badge/*.svg, llms.txt, sitemap.xml, .well-known/vericrate.json -> dist/public/
PYTHONPATH=packages/cli python -m vericrate_cli build-catalog --root . --out dist/public

# Public open-core update: rebuild and atomically sync both offline fallback catalogs (fail-closed if gated/extra/signed/custom URL)
PYTHONPATH=packages/cli python -m vericrate_cli build-catalog --root . --out tmp/ci-catalog --sync-fallbacks

# Scaffold and canonically seal a /registry Lean 4 record (auto-absorbs formalization.yaml v0.4, check lean metrics & optional Tier 2 --receipt; see CONTRIBUTING.md)
PYTHONPATH=packages/cli python -m vericrate_cli init ./my-lean-repo --kind registry --slug my-spec --output registry/my-spec.json
PYTHONPATH=packages/cli python -m vericrate_cli registry seal registry/my-spec.json

# Optional: merge additional local pack directories via repeatable --extra-packs-dir or sign/verify catalog.json offline (Ed25519 via `build-catalog --sign-key` or `catalog sign`)
PYTHONPATH=packages/cli python -m vericrate_cli build-catalog --root . --extra-packs-dir ./my-extra-packs --out dist/public
PYTHONPATH=packages/cli python -m vericrate_cli catalog keygen --out-private tmp/catalog.key.json --out-public tmp/catalog.pub.json
PYTHONPATH=packages/cli python -m vericrate_cli build-catalog --root . --sign-key tmp/catalog.key.json --out dist/public
PYTHONPATH=packages/cli python -m vericrate_cli catalog verify dist/public/catalog.json --pubkey tmp/catalog.pub.json
# Verify a production catalog.json + catalog.json.sig against the official pinned keyring (key_id: a62f1cf39e884465)
PYTHONPATH=packages/cli python -m vericrate_cli catalog verify catalog.json --pubkey vericrate-catalog-keyring.json --min-catalog-seq 1
```

The hosted web catalog & browser Tier 0 linter is served at https://vericrate.dev (coexisting with legacy https://vericrate.pages.dev without 301 redirects, deployed separately from this minimal MIT open-core repository). After updating `/registry` or `/library`, run `build-catalog --sync-fallbacks` to refresh both bundled offline snapshots (`packages/mcp/catalog.fallback.json` and `plugins/vericrate/scripts/catalog.fallback.json`) atomically with identical UTF-8 LF bytes so CI semantic and byte-exact parity checks stay green. See [`CONTRIBUTING.md`](CONTRIBUTING.md) for the full `/registry` and `/library` submission workflow.

### 4. Connect the Read-Only MCP Discovery Server (`@vericrate/mcp`)

Add to `.mcp.json` (Claude Code) or `.cursor/mcp.json` (Cursor) for zero-clone remote discovery (fetches `https://vericrate.dev/catalog.json` with automatic local cache fallback):

```json
{
  "mcpServers": {
    "vericrate": {
      "command": "npx",
      "args": [
        "-y",
        "@vericrate/mcp",
        "--catalog-url",
        "https://vericrate.dev/catalog.json"
      ]
    }
  }
}
```

Exposes `search_vericrate`, `get_item_receipt`, and `get_install_instructions` on the Official MCP Registry (`io.github.kpcpark/vericrate`). Registry manifests (`server.json`, `glama.json`, `smithery.yaml`), 4-channel OIDC release workflows (`.github/workflows/release.yml`), and owner-scoped README badge rollout (`scripts/rollout_registry_badges.py`) live in this open-core repository.

---

## Verification Model

AI agent packs and Lean 4 formal specifications use purpose-built verification gates (plus an optional BYOK semantic audit):

| Gate | Applies To | What Is Enforced |
| :--- | :--- | :--- |
| **Tier 0 · Safety & Schema Gate** | `/library` Packs | Mandatory fail-closed gate: extension allowlist (blocks `.sh`/`.ps1`/`.js`/binaries), path-traversal guard, Python AST blocker (RCE, `getattr`/`__builtins__`/`importlib` obfuscation, read-only write prevention, `.env`/SSH access), hidden Unicode (Bidi, Tag Block `U+E0000–E007F`, Variation Selectors `U+FE00–FE0F`/`U+E0100–E01EF`), NFKC-normalized injection/exfil scan, `secrets_access: false`, schema validation, and [canonical SHA-256 content pin](docs/CANONICALIZATION.md) |
| **Tier 1 · Deterministic Verifier / Static Pre-Flight** | `/library` Packs & `/registry` Specs | Isolated deterministic verifier self-tests (`verify.py --self-test`, completing standard pack verification), live arXiv/CrossRef/DataCite citation audit (`check citations`), or fast static Lean 4 / Palomar `formalization.yaml` `v0.4` pre-flight with opt-in fail-closed `--allow-meta-scripts` isolation (`check lean`) |
| **Tier 2 · Lean Kernel & OIDC Attested** | `/registry` Lean 4 Specs | Reproducible `lake build`, Lean 4.35+ `leanexport` + `leanchecker --from-export` fresh empty-environment replay (with external `lean4checker` & Lean 4.28–4.34 `.olean` fallback, `--require-lean4checker`, `--lean4checker-fresh {auto,always,never}`), `#print axioms` (strictly standard Lean axioms only), opt-in `--allow-meta-scripts` library-target isolation, Palomar-standard `comparator.json` & `Challenge.lean`/`Solution.lean` comparator with `--require-comparator` (Action `require-comparator`) and explicit `comparator_mode="structural-fallback"` / `checks["comparator_check"]="structural_fallback"` isolation (Tier 1 `lean_sorry` exemption applies strictly to `*Challenge.lean`; non-`*Challenge.lean` challenge modules in `comparator.json` must be sorry-free), and `actions/attest-build-provenance` OIDC receipt pinned to exact 40-hex commit SHA plus optional `VerifiedItem` v1 `/registry` OIDC anchor fields (`toolchain_sha256`, `bound_receipt_digest_sha256`, `signer_workflow`, `attestation_url`) projected onto `/receipts/<slug>.json` (`check lean-kernel`) |
| **Tier 3 · Optional BYOK Semantic Audit** | Optional (Both) | Published Open Rubric v1 (`vacuous_hypothesis`, `definition_gaming`, `claim_scope_inflation`, `untested_edge_cases`) across OpenAI (and OpenAI-compatible `--base-url`), Anthropic, and Gemini with deterministic `prompt_sha256` & `input_sha256` and fail-closed JSON validation (`check semantic`) |

> **Multilingual Tier 0 scope:** Language-agnostic invariants — file-extension allowlist, path-traversal guards, Python AST blocking, Trojan Source Unicode/bidi controls, permission isolation (`secrets_access: false`), and canonical SHA-256 pinning — are enforced uniformly on every pack regardless of language. Static `SKILL.md` prompt-injection detection uses the canonical 7-language (`en`, `ko`, `ja`, `zh`, `es`, `fr`, `de`) × 4-threat-axis (28-rule) ruleset shared between the CLI and hosted browser quick linter ([`docs/CANONICALIZATION.md`](docs/CANONICALIZATION.md)) to complement these structural controls.

---

## Repository Structure

```text
vericrate/
├── AGENTS.md                         # Standalone clean-room rules & safety invariants
├── CONTRIBUTING.md                   # Contributor guide for /registry Lean 4 specs & /library packs
├── action.yml                        # Reusable composite GitHub Action (kpcpark/vericrate@v0.3.6)
├── vericrate-catalog-keyring.json    # Official production Ed25519 catalog verification keyring (key_id: a62f1cf39e884465)
├── server.json                       # Official MCP Registry manifest (io.github.kpcpark/vericrate)
├── glama.json                        # Glama MCP directory ownership manifest
├── smithery.yaml                     # Smithery stdio MCP manifest
├── Dockerfile                        # Zero-dependency non-root container for @vericrate/mcp
├── docs/
│   └── CANONICALIZATION.md           # Normative bundle_sha256 canonicalization & Tier 0 spec
├── .github/
│   ├── PULL_REQUEST_TEMPLATE.md      # Verification & clean-room checklist for external PRs
│   ├── ISSUE_TEMPLATE/               # Structured forms for /library, /registry, and /wanted
│   └── workflows/
│       ├── ci.yml                    # Automated CI verification, Action test & fallback catalog parity
│       ├── pr-submission-verify.yml  # Safe read-only PR auto-verifier (--verify-remote static check lean + OIDC)
│       ├── publish-mcp-registry.yml  # Manual SHA-pinned GitHub OIDC Official MCP Registry publisher
│       ├── registry-issue-intake.yml # Maintainer-approved (intake-approved / workflow_dispatch) Issue -> verified PR intake
│       ├── release.yml               # Zero-secret 4-channel v* release (GitHub, PyPI, npm, MCP Registry)
│       └── tier2-oidc-showcase.yml   # Live Tier 2 Lean 4 kernel + GitHub OIDC attestation showcase
├── examples/
│   └── lean-tier2-showcase/          # 0-Mathlib Lean 4 fixture (srcDir, Statement/Proof split, 0 sorry)
├── schemas/verified-item.schema.json # VerifiedItem v1 JSON Schema (Draft 2020-12)
├── packages/
│   ├── cli/                          # 5-mode checker, list/info/add/remove manager, PR verifier, catalog builder
│   └── mcp/                          # Zero-dependency read-only MCP discovery server (@vericrate/mcp + catalog.fallback.json)
├── plugins/
│   └── vericrate/                    # Isolated Google Antigravity Marketplace partner plugin bundle (v1.0.0, 3 bridge skills + bundled read-only MCP)
├── registry/                         # 29 commit-pinned public MIT Lean 4 formalizations
├── packs/                            # 12 production audit-ready AI packs (English seed catalog; community packs in any language welcome via PR)
├── scripts/                          # Offline governance audit (vc_audit.py), live release check & badge rollout
└── tests/                            # 377 automated open-core tests (355 Python + 22 Node: 13 workspace guard + 9 MCP server tests)
```

---

## Maintainer & Independence Notice

Maintained by **Yoon-Jong Lee (`@kpcpark`)** — Independent researcher; author of open-source Lean 4 verified repositories; open-source formal-economics contributor. VeriCrate is an independent clean-room infrastructure project and implies no official affiliation with or endorsement by any university or external registry.

## License

[MIT](LICENSE)
