---
name: vericrate-discover
description: >-
  Discover verified AI agent packs (/library) and Lean 4 formal specifications
  (/registry) through the bundled read-only VeriCrate MCP server, inspect
  SHA-256 receipts and permission cards, and mount or remove packs in
  Antigravity with fail-closed checksum verification. Use when searching
  VeriCrate, inspecting a pack receipt or permissions, or installing or
  uninstalling a verified pack.
---

# VeriCrate Discovery & Pack Mounting

Use the bundled read-only `vericrate_discovery` MCP server to search VeriCrate's unified catalog, review immutable receipts and permission cards, and mount verified packs on demand.

## 1. Discover & Inspect via Read-Only MCP Tools

Always start with the bundled read-only MCP tools before running any shell commands:

1. **`search_vericrate`**: Filter by `query`, `kind` (`"pack"` or `"registry"`), `track` (`"enterprise-sop"`, `"technical-verification"`, or `"formal-spec"`), `language` (BCP-47 tag), `target` (`"antigravity"`, `"claude"`, `"cursor"`, `"codex"`, `"mcp"`, or `"lean4"`), `min_tier` (`0`–`3`), or `limit` (`1`–`50`, default `10`).
2. **`get_item_receipt`**: Fetch the full verification receipt for a chosen `slug`, including `bundle_sha256`, `repository.commit_sha` (for `/registry` specs), `permissions` (`network`, `shell`, `filesystem`, `secrets_access`), `verification.tier_reached`, `verification.checks`, `verification.metrics`, and Zenodo/Palomar links.
3. **`get_install_instructions`**: Retrieve exact install commands and mount paths for `target` (default to `"antigravity"` inside Antigravity workspaces unless the user requests another target).

Before mounting any pack, present its **Permission Card** (`network`, `shell`, `filesystem`, `secrets_access`), verification tier, and pinned `bundle_sha256` to the user.

## 2. Mount, Verify Drift, or Remove a Pack

VeriCrate `/library` packs are cryptographically sealed and mounted on demand rather than pre-bundled inside this plugin. When the user approves mounting a pack into the current workspace:

```bash
# Mount a verified /library pack into .agents/skills/<slug>/ with fail-closed SHA-256 checks
uvx vericrate add <slug> --target antigravity

# Verify mounted pack integrity offline against .vericrate/receipt.json
uvx vericrate verify --dest . --json

# Run the pack's bundled deterministic self-test after mounting (when verify.py is present)
python3 .agents/skills/<slug>/verify.py --self-test

# Cleanly remove a mounted pack and its receipt entry
uvx vericrate remove <slug> --target antigravity
```

- On Windows PowerShell, use `uvx vericrate ...` (or `npx.cmd -y vericrate ...`) and `python .agents/skills/<slug>/verify.py --self-test`.
- For non-Antigravity targets, replace `--target antigravity` with `claude`, `cursor`, `codex`, or `mcp`.
- For `/registry` formal specifications, use the `lean4` clone/checkout command from `get_install_instructions` instead of `vericrate add --target antigravity`.

## 3. Public Spec / Gated Payload & Execution Honesty

- **Respect Public Spec / Gated Payload boundaries:** If `get_install_instructions` reports `gated: true`, display the public specification, permission card, checkout link (if present), and install syntax. Never ask the user to paste license tokens or secrets into chat; instruct them to export `VERICRATE_LICENSE_TOKEN` in their local shell environment when running `vericrate add`.
- **Execution Honesty:** Never claim a pack's `verify.py` executed or passed before the pack is actually mounted and run. If `uvx` or `vericrate` is not installed in the user's shell, report that clearly and provide the exact command from `get_install_instructions` without fabricating verification output.
- **Catalog Links:** Reference `https://vericrate.dev` (coexisting mirror: `https://vericrate.pages.dev`) and `https://github.com/kpcpark/vericrate`.
