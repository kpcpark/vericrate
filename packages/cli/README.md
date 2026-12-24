# `vericrate` — Verification CLI & AI Agent Pack Manager

Zero-dependency Python 3.11+ CLI (with optional Node.js `npx` shim) for **VeriCrate** — the 100% free, open-source verified registry and package manager for AI agent packs (`/library`) and Lean 4 formal specifications (`/registry`).

## Install

```bash
# Python / PyPI
pip install vericrate
# or run ephemerally with uv
uvx vericrate --version

# Node.js / npm (delegates to local Python 3.11+ / uv)
npx vericrate --version
```

## Verification Commands (5 Check Modes + Drift & Catalog Verification)

```bash
# Tier 0+1 — AI Pack Safety Gate (AST + extension allowlist + hidden Unicode/bidi + SHA-256) + restricted-builtins/PEP 578 sandboxed self-test
vericrate check pack ./my-pack --json

# Tier 1 — Live arXiv / CrossRef / DataCite Citation & Scope Auditor
vericrate check citations ./paper.md --scope-terms formal,verification --json

# Tier 1 — Fast Static Lean 4 / Palomar v0.4 Pre-Flight (no Mathlib rebuild required; optional --allow-meta-scripts isolation)
vericrate check lean ./my-lean-repo --json

# Tier 2 — Lean 4 Kernel Build, Lean 4.35+ leanexport + leanchecker --from-export (or lean4checker, --require-lean4checker, --lean4checker-fresh auto|always|never), #print axioms, toolchain_sha256 & OIDC Receipt
vericrate check lean-kernel ./my-lean-repo --receipt-out tier2-receipt.json --json

# Offline Session Drift Verification against .vericrate/receipt.json (`vericrate verify` or `vericrate check drift`)
vericrate verify --dest . --json

# Offline Ed25519 Catalog Signing & Pin Verification (`catalog keygen|sign|verify`, `--catalog-sha256`, `--catalog-pubkey`)
vericrate catalog verify ./catalog.json --pubkey ./catalog.pub.json --json

# Tier 3 — Optional Model-Neutral BYOK Semantic Scope Auditor (Open Rubric v1; openai | anthropic | gemini)
vericrate check semantic ./my-pack --provider openai --dry-run --json
```

## Browse, Inspect, Mount & Remove Packs (`list` / `info` / `add` / `remove`)

Works anywhere outside the VeriCrate repository (downloads remote assets from `https://vericrate.dev` — with legacy `https://vericrate.pages.dev` coexistence — and verifies exact `bundle_sha256` fail-closed before writing any file):

```bash
# Browse or search the catalog
uvx vericrate list --kind pack
uvx vericrate list --query financial

# Inspect summary, permissions, tier, pinned SHA-256, and install commands
uvx vericrate info zero-error-financial-reconciler

# Mount into any of 5 agent runtimes (also works with `npx vericrate add ...`)
uvx vericrate add zero-error-financial-reconciler --target claude
uvx vericrate add zero-error-financial-reconciler --target cursor
uvx vericrate add zero-error-financial-reconciler --target codex
uvx vericrate add zero-error-financial-reconciler --target antigravity
uvx vericrate add zero-error-financial-reconciler --target mcp

# Remove a mounted pack and clean up its managed AGENTS.md block
uvx vericrate remove zero-error-financial-reconciler --target claude
```

## 1-Step GitHub Action

```yaml
- uses: kpcpark/vericrate@v0.3.3
  with:
    mode: pack # pack | citations | lean | lean-kernel | semantic
    target: ./my-pack
```

## Links

- Live Registry & Library: https://vericrate.dev (legacy mirror: https://vericrate.pages.dev)
- Source Repository: https://github.com/kpcpark/vericrate
- Read-Only MCP Discovery Server: `@vericrate/mcp`
- License: MIT
