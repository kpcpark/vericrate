---
name: vc-verify-all
description: >-
  Run the full 1:1 Windows PowerShell 5.1 local verification parity suite matching
  .github/workflows/ci.yml (offline governance audit via scripts/vc_audit.py,
  serial local default Python 3.15 & CI Python 3.12 unittest incl. 5-mode Action
  runner tests, 29 /registry schema checks, 12 /library check pack runs,
  build-catalog to temp dir with packages/mcp/catalog.fallback.json semantic
  parity, and Node guard/MCP tests). Use before commits, PRs, releases, or after
  any multi-package change.
---

# VeriCrate Local CI Parity Runbook (`vc-verify-all`)

Execute these exact Windows PowerShell 5.1 commands from the repository root to mirror [`.github/workflows/ci.yml`](../../../.github/workflows/ci.yml) locally.

> **PowerShell 5.1 & Single-CPU Serial Rules:** Use `;` with `$LASTEXITCODE` checks (never `&&`/`||`), **`npm.cmd` / `npx.cmd`** (never `npm.ps1`/`npx.ps1`), and **`uv run --no-project python`**. Always execute local default Python (currently 3.15) and CI-parity Python 3.12 (`uv run --python 3.12 --no-project python`) suites **serially** — never in parallel — to avoid single-CPU contention.

---

## Step 0 — Fast Offline Governance Audit (`scripts/vc_audit.py`, 0-Network, <2s)

Run the stdlib governance auditor first to check `AGENTS.md`/`ROADMAP.md` byte budgets, 6-file/7-field version & MCP identity parity, `schemas/` byte parity, static `catalog.fallback.json` parity, open-core `docs/` boundary (`CANONICALIZATION.md` only), `plugins/vericrate/` Antigravity plugin schema/skill/MCP byte parity (`antigravity_plugin_parity`), cross-doc test-count consistency (`ROADMAP.md` & `README.md`), git `user.email`/`.agents/local/` hygiene, local clean-room blocklist (never echoing raw terms), local milestone reminders, and `tmp/` size:

```powershell
uv run --no-project python scripts/vc_audit.py
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

---

## Step 1 — Python CLI, Adversarial Security, `/registry` Schema, `/library` Packs & Catalog

```powershell
$env:PYTHONPATH = "$PWD\packages\cli"

# 1. All Python unit, integration & 11-class adversarial security tests
uv run --no-project python -m unittest discover -s tests -v
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# 2. Validate every /registry/*.json record against VerifiedItem v1 schema
uv run --no-project python -c "import json; from pathlib import Path; from vericrate_cli.schema_validator import validate_verified_item; files = sorted(Path('registry').glob('*.json')); assert files, 'No registry files'; [(_ for _ in ()).throw(AssertionError(f'{rf.name}: {errs}')) for rf in files if (errs := validate_verified_item(json.loads(rf.read_text(encoding='utf-8-sig'))))]; print(f'Validated {len(files)} /registry records successfully.')"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# 3. Run Tier 0 Safety Gate + Tier 1 deterministic self-tests on every /library pack
Get-ChildItem packs -Directory | Sort-Object Name | ForEach-Object {
  Write-Output "Checking packs/$($_.Name)"
  uv run --no-project python -m vericrate_cli check pack $_.FullName
  if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
}

# 4. Build static catalog into gitignored tmp/ & verify MCP fallback semantic parity + static endpoints
if (Test-Path -LiteralPath tmp\ci-catalog) { Remove-Item -Recurse -Force tmp\ci-catalog }
uv run --no-project python -m vericrate_cli build-catalog --root . --out tmp/ci-catalog
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

uv run --no-project python -c "import json; from pathlib import Path; out = Path('tmp/ci-catalog'); [(_ for _ in ()).throw(AssertionError(f'Missing {r}')) for r in ('catalog.json','llms.txt','sitemap.xml','.well-known/vericrate.json') if not ((out/r).is_file() and (out/r).stat().st_size > 0)]; fresh = json.loads((out/'catalog.json').read_text(encoding='utf-8-sig')); fb = json.loads(Path('packages/mcp/catalog.fallback.json').read_text(encoding='utf-8-sig')); assert fresh.pop('generated_at', None) and fb.pop('generated_at', None); assert fresh == fb, 'packages/mcp/catalog.fallback.json out of sync with build-catalog'; n = fresh['counts']['total']; print(f'Verified build-catalog outputs & MCP fallback semantic parity ({n} items).')"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

---

## Step 2 — Node Guard & MCP Discovery Tests

```powershell
# 5. PreToolUse guard & MCP discovery server tests
node --test tests/test_agent_guard.mjs; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
node --test tests/test_mcp_server.mjs; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

---

## Step 3 — Direct CLI Smoke Checks (Optional When Touching `action.yml` or `packages/cli/`)

All 5 composite GitHub Action modes (`pack`, `citations`, `lean`, `lean-kernel`, `semantic`) are exercised in Step 1 via `tests/test_action_runner.py`. Optionally smoke-check direct CLI flags:

```powershell
$env:PYTHONPATH = "$PWD\packages\cli"
uv run --no-project python -m vericrate_cli check pack packs/zero-error-financial-reconciler --json | Out-Null; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
uv run --no-project python -m vericrate_cli check semantic packs/zero-error-financial-reconciler --provider openai --dry-run --json | Out-Null; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

---

## Step 4 — Serial Python 3.12 CI Cross-Check & Clean-Room Hygiene

Run Python 3.12 unit/integration tests **serially** after Step 1 completes (matching Ubuntu Linux GitHub Actions CI):

```powershell
$env:PYTHONPATH = "$PWD\packages\cli"
uv run --python 3.12 --no-project python -m unittest discover -s tests -v
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# Confirm clean working tree (git user.email & .agents/local/ & blocklist already audited in Step 0)
git status --porcelain
```

## Done Criteria

- `scripts/vc_audit.py` exits `0` with zero `FAIL` checks.
- Local default Python (3.15) and Python 3.12 suites (run serially) plus both Node test suites exit `0` with zero failures.
- All `/registry` records validate cleanly and all `/library` packs reach Tier 1.
- `build-catalog` generates `catalog.json`, `llms.txt`, `sitemap.xml`, and `.well-known/vericrate.json` and matches `packages/mcp/catalog.fallback.json` semantically (ignoring `generated_at`).
- `git status --porcelain` shows zero `.agents/local/`, `.env`, or gated bundle leaks.
