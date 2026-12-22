---
name: vc-verify-all
description: >-
  Run the full 1:1 Windows PowerShell 5.1 local verification parity suite matching
  .github/workflows/ci.yml (Python unittest incl. 5-mode Action runner tests, 29
  /registry schema checks, 12 /library check pack runs, build-catalog, Node
  guard/MCP/worker/web security tests, web build, and dist endpoint checks). Use
  before commits, PRs, releases, or after any multi-package change.
---

# VeriCrate Local CI Parity Runbook (`vc-verify-all`)

Execute these exact Windows PowerShell 5.1 commands from the repository root to mirror [`.github/workflows/ci.yml`](../../../.github/workflows/ci.yml) locally.

> **PowerShell 5.1 Rules:** Use `;` with `$LASTEXITCODE` checks (never `&&`/`||`), **`npm.cmd` / `npx.cmd`** (never `npm.ps1`/`npx.ps1`), and **`uv run --no-project python`**.

---

## Step 1 — Python CLI, Adversarial Security, `/registry` Schema, `/library` Packs & Catalog

```powershell
$env:PYTHONPATH = "$PWD\packages\cli"

# 1. All Python unit, integration & 10-category adversarial security tests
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

# 4. Rebuild static catalog, badges, receipts, llms.txt, sitemap.xml & .well-known
uv run --no-project python -m vericrate_cli build-catalog --root . --out packages/web/public
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

---

## Step 2 — Node Guard, MCP, Worker & Web Build + Security Tests

```powershell
# 5. PreToolUse guard, MCP discovery server & MoR/License Gate Worker tests
node --test tests/test_agent_guard.mjs; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
node --test tests/test_mcp_server.mjs; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
node --test tests/test_worker.mjs; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# 6. Build Cloudflare Pages static app (run `npm.cmd ci` first if package-lock.json changed)
Push-Location packages\web
npm.cmd run build
$webCode = $LASTEXITCODE
Pop-Location
if ($webCode -ne 0) { exit $webCode }

# 7. Web linter, markdown XSS & local file-loader security tests
node --test tests/test_web_security.mjs; if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# 8. Assert all 10 required static endpoints exist in packages/web/dist/
$required = @(
  "packages/web/dist/index.html",
  "packages/web/dist/catalog.json",
  "packages/web/dist/llms.txt",
  "packages/web/dist/sitemap.xml",
  "packages/web/dist/robots.txt",
  "packages/web/dist/og-card.png",
  "packages/web/dist/og-card.svg",
  "packages/web/dist/.well-known/vericrate.json",
  "packages/web/dist/_redirects",
  "packages/web/dist/_headers"
)
foreach ($p in $required) {
  if (-not (Test-Path -LiteralPath $p -PathType Leaf)) {
    throw "Missing required dist endpoint: $p"
  }
}
Write-Output "Verified all $($required.Count) required static dist/ endpoints."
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

## Step 4 — Clean-Room & Git Hygiene Check

```powershell
# Confirm noreply Git author email & confirm .agents/local/ is ignored
$email = (git config --get user.email).Trim()
if ($email -ne "362097895+kpcpark@users.noreply.github.com") {
  throw "Unexpected git user.email: $email"
}
git status --porcelain
```

If `.agents/local/blocklist.json` exists locally, run a runtime-read Node check over `git diff` and new non-ignored files without echoing raw terms onto the command line to verify zero matches.

## Done Criteria

- Every Python and Node test suite exits `0` with zero failures.
- All `/registry` records validate cleanly and all `/library` packs reach Tier 1.
- `packages/web/dist/` builds cleanly with all 10 required endpoints present.
- `git status --porcelain` shows zero `.agents/local/`, `.env`, or gated bundle leaks.
