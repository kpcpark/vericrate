# `vericrate` — 3-in-1 Pre-Flight Diagnostics & 5-Target Agent Pack CLI

Zero-dependency Python 3.11+ CLI (with optional Node.js `npx` shim) for **VeriCrate** — the verified registry and package manager for formal specifications (`/registry`) and audit-ready AI agent packs (`/library`).

## Install

```bash
# Python / PyPI
pip install vericrate
# or run ephemerally with uv
uvx vericrate --version

# Node.js / npm (delegates to local Python 3.11+ / uv)
npx vericrate --version
```

## 3-in-1 60-Second Pre-Flight Commands

```bash
# 1. AI Agent Pack Tier 0 Safety Gate (AST + hidden Unicode/bidi + prompt injection + SHA-256) + Tier 1 self-test
vericrate check pack ./my-pack --json

# 2. Live arXiv / CrossRef / DataCite Citation & Scope Auditor
vericrate check citations ./research-brief.md --scope-terms formal,verification --json

# 3. Fast Static Lean 4 / Palomar Pre-Flight (no Mathlib rebuild required)
vericrate check lean ./my-lean4-repo --json
```

## Write Once, Mount Everywhere (`vericrate add`)

Works anywhere outside the VeriCrate repository (downloads remote assets from `https://vericrate.pages.dev` and verifies exact `bundle_sha256` Fail-Closed before writing any file):

```bash
uvx vericrate add zero-error-financial-reconciler --target claude
vericrate add zero-error-financial-reconciler --target cursor
vericrate add zero-error-financial-reconciler --target codex
vericrate add zero-error-financial-reconciler --target antigravity
vericrate add zero-error-financial-reconciler --target mcp

# Gated/paid packs via non-custodial License Gate:
vericrate add <gated-slug> --target claude --license-token vc1.<payload>.<sig>
```

## 1-Step GitHub Action

```yaml
- uses: kpcpark/vericrate@v0.1.1
  with:
    mode: pack # pack | citations | lean
    target: ./packs/zero-error-financial-reconciler
```

## Links

- Live Registry & Library: https://vericrate.pages.dev
- Source Repository: https://github.com/kpcpark/vericrate
- Read-Only MCP Discovery Server: `@vericrate/mcp`
- License: MIT
