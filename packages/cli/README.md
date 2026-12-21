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

## Verification Commands (5 Check Modes)

```bash
# Tier 0+1 — AI Pack Safety Gate (AST + extension allowlist + hidden Unicode/bidi + SHA-256) + isolated self-test
vericrate check pack ./my-pack --json

# Tier 1 — Live arXiv / CrossRef / DataCite Citation & Scope Auditor
vericrate check citations ./paper.md --scope-terms formal,verification --json

# Tier 1 — Fast Static Lean 4 / Palomar Pre-Flight (no Mathlib rebuild required)
vericrate check lean ./my-lean-repo --json

# Tier 2 — Lean 4 Kernel Build, #print axioms (standard axioms only), Comparator & OIDC Receipt
vericrate check lean-kernel ./my-lean-repo --receipt-out tier2-receipt.json --json

# Tier 3 — Optional Model-Neutral BYOK Semantic Scope Auditor (Open Rubric v1; openai | anthropic | gemini)
vericrate check semantic ./my-pack --provider openai --dry-run --json
```

## Browse, Inspect, Mount & Remove Packs (`list` / `info` / `add` / `remove`)

Works anywhere outside the VeriCrate repository (downloads remote assets from `https://vericrate.pages.dev` and verifies exact `bundle_sha256` fail-closed before writing any file):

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
- uses: kpcpark/vericrate@v0.2.1
  with:
    mode: pack # pack | citations | lean | lean-kernel | semantic
    target: ./my-pack
```

## Links

- Live Registry & Library: https://vericrate.pages.dev
- Source Repository: https://github.com/kpcpark/vericrate
- Read-Only MCP Discovery Server: `@vericrate/mcp`
- License: MIT
