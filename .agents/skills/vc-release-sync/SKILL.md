---
name: vc-release-sync
description: >-
  Synchronize the 6-file / 7-field release version manifests, runtime/doc version
  references, MCP fallback catalog parity, dry-run PyPI and npm packaging,
  4-channel OIDC pre-flight checks, single-conditional-approval 2-stage Linux CI
  tag gate, schedule-based post-push remote verification, and 7-stage E2E release
  status table matching .github/workflows/release.yml and hosted web sync. Use
  whenever bumping the VeriCrate version or preparing a v* Git release tag.
---

# VeriCrate Release Sync & 4-Channel Pre-Flight (`vc-release-sync`)

Follow this exact checklist before creating or pushing any `v*` tag to stay 1:1 with [`.github/workflows/release.yml`](../../../.github/workflows/release.yml) and the `PreToolUse` tag parity guard.

---

## Step 1 — Synchronize All 6 Mandatory Release Files (7 Fields)

`.github/workflows/release.yml` and `.agents/scripts/vericrate_guard.mjs` fail closed unless **all 7 fields** across the **6 public release files** equal each other and the `vX.Y.Z` tag:

| # | File | Field / Pattern |
| :-: | :--- | :--- |
| 1 | `packages/cli/pyproject.toml` | `[project]` -> `version = "X.Y.Z"` |
| 2 | `packages/cli/vericrate_cli/__init__.py` | `__version__ = "X.Y.Z"` |
| 3 | `packages/cli/package.json` | `"version": "X.Y.Z"` |
| 4 | `packages/mcp/package.json` | `"version": "X.Y.Z"` |
| 5 | `packages/mcp/server.mjs` | `SERVER_INFO.version` (`version: "X.Y.Z"`) |
| 6a | `server.json` | Root `"version": "X.Y.Z"` |
| 6b | `server.json` | `packages[0].version`: `"X.Y.Z"` |

---

## Step 2 — Synchronize Secondary Doc References & MCP Fallback Catalog

Update secondary references so docs, issue templates, and the bundled MCP fallback snapshot show the new version consistently:

- `AGENTS.md` (routing table release label)
- `README.md`, `packages/cli/README.md`, `ROADMAP.md`, `docs/PHASE1A_DISTRIBUTION.md`, `docs/LAUNCH_KIT.md`, `.github/ISSUE_TEMPLATE/registry-spec-submission.yml`
- Refresh `packages/mcp/catalog.fallback.json` via `vericrate build-catalog` (building into gitignored `tmp/release-catalog` and copying `tmp/release-catalog/catalog.json` to `packages/mcp/catalog.fallback.json`) so semantic parity checks pass in CI and `release.yml`.

---

## Step 3 — Verify Parity Programmatically (PowerShell 5.1)

Replace `X.Y.Z` with the target release version:

```powershell
$target = "X.Y.Z"
uv run --no-project python -c "import json, re, tomllib; from pathlib import Path; target = '$target'; versions = {'pyproject': tomllib.loads(Path('packages/cli/pyproject.toml').read_text(encoding='utf-8'))['project']['version'], '__init__': re.search(r'__version__\s*=\s*\x22([^\x22]+)\x22', Path('packages/cli/vericrate_cli/__init__.py').read_text(encoding='utf-8')).group(1), 'cli_pkg': json.loads(Path('packages/cli/package.json').read_text(encoding='utf-8'))['version'], 'mcp_pkg': json.loads(Path('packages/mcp/package.json').read_text(encoding='utf-8'))['version'], 'mcp_srv': re.search(r'export\s+const\s+SERVER_INFO\s*=\s*\{[^}]*\bversion\s*:\s*\x22([^\x22]+)\x22', Path('packages/mcp/server.mjs').read_text(encoding='utf-8'), re.DOTALL).group(1), 'server_root': json.loads(Path('server.json').read_text(encoding='utf-8'))['version'], 'server_pkg0': json.loads(Path('server.json').read_text(encoding='utf-8'))['packages'][0]['version']}; assert len(versions) == 7; bad = {k: v for k, v in versions.items() if v != target}; assert not bad, f'Mismatch vs {target}: {bad}'; mcp = json.loads(Path('packages/mcp/package.json').read_text(encoding='utf-8')); srv = json.loads(Path('server.json').read_text(encoding='utf-8')); assert isinstance(srv.get('name'), str) and srv['name'] and mcp.get('mcpName') == srv['name'], 'mcpName mismatch'; assert isinstance(mcp.get('name'), str) and mcp['name'] and srv['packages'][0].get('identifier') == mcp['name'], 'identifier mismatch'; print(f'All 7 manifest fields across 6 files + MCP identity verified for v{target}')"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

---

## Step 4 — Full Verification Suite (Incl. Python 3.12 Parity) & Dry-Run Packaging

1. Run the complete [`vc-verify-all`](../vc-verify-all/SKILL.md) suite (including `tests/test_release_workflow.py`, which audits all `id-token: write` workflows) or invoke `vc-verifier`.
2. Also run the Python unit/integration test suite under **Python 3.12** (matching Ubuntu Linux GitHub Actions CI) when local default Python differs:

```powershell
$env:PYTHONPATH = "$PWD\packages\cli"
uv run --python 3.12 --no-project python -m unittest discover -s tests -v
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

3. Dry-run npm & Python packaging locally without uploading (matching the pinned toolchain in `release.yml`):

```powershell
# npm tarballs dry-run (vericrate & @vericrate/mcp)
Push-Location packages\cli; npm.cmd pack --dry-run; $c1 = $LASTEXITCODE; Pop-Location
if ($c1 -ne 0) { exit $c1 }

Push-Location packages\mcp; npm.cmd pack --dry-run; $c2 = $LASTEXITCODE; Pop-Location
if ($c2 -ne 0) { exit $c2 }

# Python sdist & wheel dry-run into gitignored tmp/ (pinned build + setuptools, --no-isolation)
uv run --with build==1.6.1 --with packaging==26.4 --with pyproject_hooks==1.3.3 --with setuptools==84.2.1 --no-project python -m build --no-isolation packages/cli --outdir tmp/release-dryrun/pypi
$c3 = $LASTEXITCODE
if (Test-Path -LiteralPath packages\cli\vericrate.egg-info) { Remove-Item -Recurse -Force packages\cli\vericrate.egg-info }
if ($c3 -ne 0) { exit $c3 }
```

Verify all 4 built archives match the automated `Verify built PyPI & npm archives (schemas, fallback catalog & hygiene)` gate in `release.yml`:
- Every root `schemas/*.json` matches `packages/cli/vericrate_cli/schemas/*.json` byte-for-byte with strict UTF-8 (no BOM).
- Exact version-pinned archive filenames (`vericrate-X.Y.Z-*.whl`, `vericrate-X.Y.Z.tar.gz` with root `vericrate-X.Y.Z/`, `vericrate-X.Y.Z.tgz`, `vericrate-mcp-X.Y.Z.tgz`).
- PyPI wheel (`vericrate_cli/schemas/*.json`), PyPI sdist (`vericrate-X.Y.Z/vericrate_cli/schemas/*.json`), and `vericrate` CLI npm tarball (`package/vericrate_cli/schemas/*.json`) all ship the exact bundled schema files byte-for-byte.
- `@vericrate/mcp` tarball ships `package/server.mjs` and byte-identical `package/catalog.fallback.json`.
- Archive-wide hygiene across all 4 archives: zero path traversal/NUL/drive-letter colons, zero duplicate or case-colliding entries, zero symlinks/hardlinks/non-regular file modes, zero `.agents/`, `tmp/`, `.git/`, `.env`/`.env.*` (except `.env.example`), `*.pem`, `*.key`, `*.p12`, or `*-bundle.json` members.

---

## Step 5 — 4-Channel OIDC Supply-Chain Pre-Flight Checklist

Confirm readiness across all 4 automated jobs in `.github/workflows/release.yml` and the sibling manual workflow `.github/workflows/publish-mcp-registry.yml` (all `id-token: write` workflows keep top-level `permissions: { contents: read }`, job-scoped `id-token: write`, and full 40-char commit-SHA-pinned third-party Actions):

1. **GitHub Release (`build-and-release`):** Hash-pinned Python `build==1.6.1`/`setuptools==84.2.1` (`--require-hashes --only-binary=:all:` + `--no-isolation`), Node 24 native npm packing, consolidated archive schema/fallback/hygiene verification, flat-basename `SHA256SUMS.txt` (directly verifiable via `sha256sum -c SHA256SUMS.txt` on flattened Release assets), and release publication via `GITHUB_TOKEN`.
2. **PyPI (`publish-pypi`):** Downloads `vericrate-release-artifacts`, verifies `SHA256SUMS.txt` against `release-artifacts/pypi/`, checks `PYPI_TOKEN_PRESENT` without exposing raw secrets to shell mode-detection, and publishes via SHA-pinned `pypa/gh-action-pypi-publish` using OIDC (`vars.ENABLE_PYPI_TRUSTED_PUBLISHING=true`) or `PYPI_API_TOKEN`.
3. **npm (`publish-npm`):** Uses Node 24 native npm (`>= 11.5.1`, zero unpinned `npm install -g`), downloads `vericrate-release-artifacts`, verifies `SHA256SUMS.txt` + npm CLI version floor, and publishes the exact verified `.tgz` tarballs (`vericrate-X.Y.Z.tgz`, `vericrate-mcp-X.Y.Z.tgz`) with `--access public --provenance` in isolated OIDC vs token steps (`secrets.NPM_TOKEN` is never injected into the OIDC step).
4. **Official MCP Registry (`publish-mcp-registry` in `release.yml` & `.github/workflows/publish-mcp-registry.yml`):** Verifies `server.json` / `packages/mcp/package.json` / `SERVER_INFO.version` / `mcpName` / `identifier` parity, polls npm for `@vericrate/mcp@X.Y.Z` (in `release.yml`), installs pinned `mcp-publisher v1.8.41` with dual SHA-256 verification (archive + extracted regular non-symlink binary) and fail-closed `--version` check, validates `server.json`, and publishes `io.github.kpcpark/vericrate` via GitHub OIDC.

---

## Step 6 — Final Audit, No-Manual-Check Discipline & Single Conditional Approval (2-Stage Tag Gate)

1. Run dual audit (`vc-sentinel` + `egm-codebase-details`) on release diff and `ROADMAP.md`.
2. Confirm `git config --get user.email` equals `362097895+kpcpark@users.noreply.github.com` and inspect `git status --porcelain`.
3. **Strict No-Manual-Check / Approval Separation:**
   - **Never ask the user to manually check** GitHub Actions runs, copy/paste failure logs, inspect GitHub Releases, or verify PyPI/npm/MCP Registry pages. The agent performs 100% of verification directly via tools (`browser` subagent, CLI/API queries, etc.).
   - Ask the user **only** for irreversible external write approval (`git commit`, `git push`, conditional `git tag`) and actions impossible to automate (OAuth login, external account/payment clicks, CAPTCHA).
4. **Single Conditional Approval — 2-Stage Tag Gate (Never Push `main` and `vX.Y.Z` Simultaneously):**
   - Present the current **7-Stage E2E Release Status Table** (Step 8) with Stage 1 verified and Stages 2–7 `PENDING`, and request **one single conditional approval**:
     - *"Approve `git commit` + `git push origin main`, and **only after** all remote Ubuntu Linux CI jobs (`VeriCrate CI` + `VeriCrate Tier 2 Lean 4 & OIDC Showcase` when triggered) are directly verified `success`, automatically execute `git tag vX.Y.Z` + `git push origin vX.Y.Z` without a second approval?"*
   - **Stage A (Main Push Only):** Once approved, run `git commit` and `git push origin main` ONLY — do **not** create or push `vX.Y.Z` yet.
   - **Stage B (Conditional Tag Gate):** After confirming remote Ubuntu Linux CI on `main` is 100% green via Step 7, immediately run `git tag vX.Y.Z` (or annotated tag) and `git push origin vX.Y.Z` under the same conditional approval.
   - **Fail-Closed Abort:** If **any** Ubuntu Linux CI job on `main` fails, **do not create or push `vX.Y.Z`**; immediately inspect the exact remote failure logs via the `browser` subagent, diagnose/fix locally, re-verify, and report with updated status.

---

## Step 7 — Post-Push `schedule`-Based Remote Completion Verification

Never report a push as "done" before remote workflows finish, and never use shell `sleep` polling loops:

1. Immediately after `git push origin main`, call `schedule` with a one-shot timer (`DurationSeconds: 90`–`180`, e.g., `120` for CI + Tier 2 Showcase) and end your turn to wait reactively.
2. When woken by the timer, inspect remote GitHub Actions status directly (via `browser` subagent or read-only GitHub Actions query) for every triggered workflow on the pushed commit SHA (`VeriCrate CI`, and `VeriCrate Tier 2 Lean 4 & OIDC Showcase` when its path filter matched).
   - If still `queued` or `in_progress`, schedule one short follow-up timer (`DurationSeconds: 60`–`120`, capped at 4 checks max so it never loops indefinitely).
   - If any job failed, immediately use the `browser` subagent to read the verbatim failing step logs, root-cause and fix without asking the user for logs or manual checks.
3. Once Stage A passes and Stage B pushes `vX.Y.Z`, immediately call `schedule` (`DurationSeconds: 180`–`300`) to wait for `.github/workflows/release.yml` (`build-and-release`, `publish-pypi`, `publish-npm`, `publish-mcp-registry`).
4. When woken, check `VeriCrate Release` job status first:
   - If any job is still `queued` or `in_progress` (for example during `publish-mcp-registry`'s npm propagation polling), schedule one short follow-up timer (`DurationSeconds: 60`–`120`, capped at 4 checks max).
   - If any job failed, immediately inspect verbatim failing step logs via the `browser` subagent, diagnose root cause, and report/fix without asking the user for logs or manual checks.
   - Once completed, directly verify live public availability across every enabled channel:
     - **GitHub Release:** tag `vX.Y.Z`, 4 built archives + `SHA256SUMS.txt` attached.
     - **PyPI:** `https://pypi.org/pypi/vericrate/json` reports `X.Y.Z` (or verify explicit `SKIPPED` summary if neither OIDC nor token is configured).
     - **npm:** `https://registry.npmjs.org/vericrate/X.Y.Z` and `https://registry.npmjs.org/@vericrate%2Fmcp/X.Y.Z` report `X.Y.Z` (or explicit `SKIPPED`).
     - **Official MCP Registry:** `https://registry.modelcontextprotocol.io/v0/servers?search=io.github.kpcpark/vericrate` reflects `X.Y.Z` (or explicit `SKIPPED` if npm was skipped).
     - **Hosted Web Sync (Stage 6):** Query `https://vericrate.pages.dev/catalog.json` (`engine_version == vericrate-cli/X.Y.Z` & semantic parity with `packages/mcp/catalog.fallback.json`) and `https://vericrate.pages.dev/og-card.png` (HTTP `200`, `1200x630`). If still on an older version, mark Stage 6 `PENDING` and follow the Step 8 Fail-Closed handoff rule.
     - **Live Smoke & Docs Closure (Stage 7):** Once Stage 6 is `LIVE`, run clean `%TEMP%` smoke tests (`uvx --refresh vericrate`, `npx -y vericrate@X.Y.Z`, `npx -y @vericrate/mcp@X.Y.Z`) and close `docs/LAUNCH_KIT.md` §6 as `[PASS]`.

---

## Step 8 — Mandatory 7-Stage E2E Release Status Table

Include this exact **7-Stage E2E Release Status Table** in every release readiness, in-progress, abort, and completion report. Populate every cell only with directly verified evidence (exact test counts, commit SHA, Actions run/job URLs, queried live registry/hosting responses, and live smoke outputs — never assumptions):

| Stage | Verification / Distribution Gate | Status | Verified Evidence (Observed / Link) |
| :---: | :--- | :---: | :--- |
| **Stage 1** | Local verification (`vc-verify-all`, Python 3.12 parity, 6-file/7-field sync, dry-run packaging, dual audit) | `PASS / FAIL / PENDING` | Test counts, parity result, audit verdicts |
| **Stage 2** | `main` push & remote Ubuntu Linux CI (`VeriCrate CI` + `Tier 2 Showcase` when triggered) | `PASS / FAIL / PENDING` | Commit SHA, GitHub Actions run/job links & outcomes |
| **Stage 3** | `vX.Y.Z` tag push & `VeriCrate Release` (`build-and-release` + GitHub Release assets & `SHA256SUMS.txt`) | `PASS / FAIL / PENDING / BLOCKED` | Tag ref, Release URL, 4 archives + checksum verification |
| **Stage 4** | Package registries (**PyPI** `vericrate` + **npm** `vericrate` & `@vericrate/mcp`) | `LIVE / SKIPPED / FAIL / PENDING` | Live queried versions & publish mode (OIDC / token / skip) |
| **Stage 5** | **Official MCP Registry** (`io.github.kpcpark/vericrate`) | `LIVE / SKIPPED / FAIL / PENDING` | Live queried MCP Registry version |
| **Stage 6** | Hosted web sync (`vericrate.pages.dev/catalog.json` `engine_version == vericrate-cli/X.Y.Z` & `og-card.png` HTTP `200`) | `LIVE / FAIL / PENDING` | Live `engine_version`, fallback semantic parity, `og-card.png` HTTP `200` & `1200x630` |
| **Stage 7** | Live smoke tests (`uvx` / `npx` / `@vericrate/mcp`) & docs §6 `[PASS]` closure | `PASS / FAIL / PENDING` | Clean `%TEMP%` smoke outputs, `docs/LAUNCH_KIT.md` §6 `[PASS]`, final E2E verdict |

- **Fail-Closed Stage 6 Gate:** When Stage 5 finishes and Stage 6 is `PENDING`, **never** close the release as E2E complete. Read-only inspect sibling workspace folders at chat response time (never record private repo names or personal local absolute paths in tracked files) and automatically output the hosting repository folder name and Stage 6 starting prompt in `[다음 단계 안내]`.
