# `vericrate` — 3-Tier Pre-Flight, Kernel & Semantic Verification CLI

Zero-dependency Python 3.11+ CLI (with optional Node.js `npx` shim) for **VeriCrate** — the 100% free, open-source verified registry and package manager for formal specifications (`/registry`) and audit-ready AI agent packs (`/library`).

## Install

```bash
# Python / PyPI
pip install vericrate
# or run ephemerally with uv
uvx vericrate --version

# Node.js / npm (delegates to local Python 3.11+ / uv)
npx vericrate --version
```

## Transparent 3-Tier Verification Commands

```bash
# Tier 0+1 — AI Pack Safety Gate (AST + extension allowlist + hidden Unicode/bidi + SHA-256) + isolated self-test
vericrate check pack ./my-pack --json

# Tier 1 — Live arXiv / CrossRef / DataCite Citation & Scope Auditor
vericrate check citations ./research-brief.md --scope-terms formal,verification --json

# Tier 1 — Fast Static Lean 4 / Palomar Pre-Flight (no Mathlib rebuild required)
vericrate check lean ./my-lean4-repo --json

# Tier 2 — Lean 4 Kernel Build, #print axioms (standard axioms only), Comparator & OIDC Receipt
vericrate check lean-kernel ./my-lean4-repo --receipt-out tier2-receipt.json --json

# Tier 3 — Model-Neutral BYOK Semantic Scope Auditor (Open Rubric v1; openai | anthropic | gemini)
vericrate check semantic ./my-pack --provider openai --dry-run --json
```

## Write Once, Mount Everywhere (`vericrate add`)

Works anywhere outside the VeriCrate repository (downloads remote assets from `https://vericrate.pages.dev` and verifies exact `bundle_sha256` Fail-Closed before writing any file):

```bash
uvx vericrate add zero-error-financial-reconciler --target claude
uvx vericrate add zero-error-financial-reconciler --target cursor
uvx vericrate add zero-error-financial-reconciler --target codex
uvx vericrate add zero-error-financial-reconciler --target antigravity
uvx vericrate add zero-error-financial-reconciler --target mcp
```

## 1-Step GitHub Action

```yaml
- uses: kpcpark/vericrate@v0.2.0
  with:
    mode: pack # pack | citations | lean | lean-kernel | semantic
    target: ./packs/zero-error-financial-reconciler
```

## Links

- Live Registry & Library: https://vericrate.pages.dev
- Source Repository: https://github.com/kpcpark/vericrate
- Read-Only MCP Discovery Server: `@vericrate/mcp`
- License: MIT
