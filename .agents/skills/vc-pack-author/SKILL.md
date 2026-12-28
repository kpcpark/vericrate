---
name: vc-pack-author
description: >-
  Author, harden, seal, and verify a /library AI agent pack under packs/<slug>/
  (VerifiedItem v1 manifest, Tier 0 Safety Gate compliance, deterministic Python stdlib
  verify.py, pass/fail fixtures, canonical bundle_sha256, build-catalog rebuild, and
  adversarial security regression tests). Use when creating or modifying any pack.
---

# VeriCrate `/library` Pack Authoring & Hardening Runbook (`vc-pack-author`)

Normative references: [`docs/CANONICALIZATION.md`](../../../docs/CANONICALIZATION.md), [`schemas/verified-item.schema.json`](../../../schemas/verified-item.schema.json), and [`packages/cli/vericrate_cli/pack_checker.py`](../../../packages/cli/vericrate_cli/pack_checker.py).

---

## Step 1 — Plan Slug, Track & Directory Layout

- Choose a lowercase hyphenated slug matching `^[a-z0-9][a-z0-9-]{2,63}$`.
- **Reserved prefix rule:** Never start a `/library` pack slug with `vc-` (avoids colliding with workspace skills when mounted via `vericrate add --target antigravity` into `.agents/skills/<slug>/`).
- Required pack structure under `packs/<slug>/`:

```text
packs/<slug>/
├── vericrate.json       # VerifiedItem v1 manifest (kind: "pack")
├── SKILL.md             # Concise operational manual & verification workflow
├── verify.py            # Pure Python 3 stdlib deterministic checker (--self-test)
└── examples/
    ├── pass_<case>.*    # Realistic passing fixtures
    └── fail_<case>.*    # Realistic failing fixtures (must fail cleanly)
```

- **Strict Tier 0 Extension Allowlist:** Only `.md`, `.txt`, `.json`, `.yaml`, `.yml`, `.mdc`, `.csv`, `.tsv`, `.lean`, `.toml`, `.py`, and exact filenames `lean-toolchain` and `LICENSE`. Never include `.sh`, `.ps1`, `.js`, `.mjs`, binaries, NUL bytes, invalid UTF-8, or symlinks escaping `packs/<slug>/`.

---

## Step 2 — Author `vericrate.json`, `SKILL.md` & `verify.py`

1. **Optional starter manifest:**
   ```powershell
   $env:PYTHONPATH = "$PWD\packages\cli"
   uv run --no-project python -m vericrate_cli init packs/<slug>
   ```
2. **Manifest invariants (`vericrate.json`):**
   - `schema_version: "1.0"`, `kind: "pack"`, `track: "enterprise-sop"` or `"technical-verification"`, `languages` using valid BCP-47 tags (e.g. `["en"]`).
   - `permissions`: `secrets_access: false` (mandatory fail-closed), least-privilege `network` (`"none"` unless public read-only APIs are strictly needed), `shell: "sandboxed-verifier-only"`, `filesystem: "read-only"`.
   - `targets`: `["claude", "cursor", "codex", "antigravity", "mcp"]`.
   - `public_spec`: complete `problem`, `failure_modes_prevented`, `sample_interface`, `install_command`.
   - `payload`: `gated: false` (for free public packs), `entrypoint: "SKILL.md"`, sorted `files` array matching every non-manifest file in `packs/<slug>/`.
   - **Public Spec / Gated Payload boundary:** This open-core repository hosts public MIT packs only; never commit gated payloads (`"gated": true`) or `tmp/<slug>-bundle.json` bundles into this repository or public static exports.
3. **Tier 0 `SKILL.md` hygiene:**
   - Valid UTF-8 with zero hidden Unicode (Bidi `U+202A–202E`/`U+2066–2069`, zero-width `U+200B–200F`, Tag Block `U+E0000–E007F`, Variation Selectors `U+FE00–FE0F`/`U+E0100–E01EF`, mid-file `U+FEFF`).
   - Zero shell-exfil commands, prompt-override wording, or undeclared external URLs.
4. **Tier 1 `verify.py` hardening:**
   - Pure Python 3 stdlib only; zero banned imports (`subprocess`, `socket`, `ctypes`, `importlib`, `builtins`, `inspect`, `pickle`, `runpy`, `os.system`, etc.).
   - Zero dynamic reflection (`eval`, `exec`, `compile`, `getattr` on dangerous targets, `__builtins__`) and zero filesystem writes when `filesystem: "read-only"`.
   - Decode text inputs with `utf-8-sig` (UTF-8 BOM resilience) and return structured JSON errors (`{"ok": false, ...}`) on malformed inputs without unhandled exceptions.
   - Implement `--self-test` verifying every `examples/pass_*` succeeds and every `examples/fail_*` fails cleanly when run via `python -I verify.py --self-test`.

---

## Step 3 — Seal Canonical `bundle_sha256` & Verify Tier 0 + Tier 1

```powershell
$env:PYTHONPATH = "$PWD\packages\cli"

# Recompute and seal canonical bundle_sha256 in vericrate.json
uv run --no-project python -m vericrate_cli check pack packs/<slug> --update-hash
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# Run full fail-closed Tier 0 Safety Gate + isolated Tier 1 verify.py --self-test
uv run --no-project python -m vericrate_cli check pack packs/<slug> --json
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

Confirm `"ok": true`, `"tier_reached": 1`, and `"checks"` containing `"schema_valid": "pass"`, `"safety_gate": "pass"`, and `"verifier_tests": "pass"`.

---

## Step 4 — Rebuild Catalog, Run Regression Tests & Dry-Run Mount

```powershell
$env:PYTHONPATH = "$PWD\packages\cli;$PWD\tests"

# Build catalog into gitignored tmp/ and atomically refresh BOTH committed fallback catalogs
uv run --no-project python -m vericrate_cli build-catalog --root . --out tmp/pack-catalog --sync-fallbacks
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# Run pack, adversarial security & PR verifier regression suites
uv run --no-project python -m unittest test_pack_checker test_adversarial_security test_pr_verifier -v
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# Dry-run installer mount verification
uv run --no-project python -m vericrate_cli add <slug> --target claude --source . --dry-run
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

---

## Step 5 — Final Verification & Dual Audit

1. Run [`vc-verify-all`](../vc-verify-all/SKILL.md) (or invoke `vc-verifier`) so all tests pass and both `packages/mcp/catalog.fallback.json` and `plugins/vericrate/scripts/catalog.fallback.json` match a fresh `build-catalog` run byte-for-byte.
2. Run `vc-sentinel` + `egm-codebase-details` to audit Tier 0 boundary compliance, clean-room hygiene, and manifest accuracy.
