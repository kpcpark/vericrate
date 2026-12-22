---
name: vc-release-sync
description: >-
  Synchronize the 8-file / 9-field release version manifests, runtime/doc version
  references, dry-run PyPI and npm packaging, and 4-channel OIDC pre-flight checks
  matching .github/workflows/release.yml. Use whenever bumping the VeriCrate version
  or preparing a v* Git release tag.
---

# VeriCrate Release Sync & 4-Channel Pre-Flight (`vc-release-sync`)

Follow this exact checklist before creating or pushing any `v*` tag to stay 1:1 with [`.github/workflows/release.yml`](../../../.github/workflows/release.yml) and the `PreToolUse` tag parity guard.

---

## Step 1 — Synchronize All 8 Mandatory Release Files (9 Fields)

`.github/workflows/release.yml` and `.agents/scripts/vericrate_guard.mjs` fail closed unless **all 9 fields** equal each other and the `vX.Y.Z` tag:

| # | File | Field / Pattern |
| :-: | :--- | :--- |
| 1 | `packages/cli/pyproject.toml` | `[project]` -> `version = "X.Y.Z"` |
| 2 | `packages/cli/vericrate_cli/__init__.py` | `__version__ = "X.Y.Z"` |
| 3 | `packages/cli/package.json` | `"version": "X.Y.Z"` |
| 4 | `packages/mcp/package.json` | `"version": "X.Y.Z"` |
| 5 | `packages/mcp/server.mjs` | `SERVER_INFO.version` (`version: "X.Y.Z"`) |
| 6 | `packages/web/package.json` | `"version": "X.Y.Z"` |
| 7 | `packages/worker/package.json` | `"version": "X.Y.Z"` |
| 8a | `server.json` | Root `"version": "X.Y.Z"` |
| 8b | `server.json` | `packages[0].version`: `"X.Y.Z"` |

---

## Step 2 — Synchronize Secondary Runtime, Lockfile & Doc References

Update secondary references so live surfaces, docs, and generated receipts show the new version consistently:

- `packages/worker/src/index.mjs` (`export const WORKER_VERSION = "X.Y.Z";`)
- `packages/web/src/linter.ts` (`engine_version: "vericrate-cli/X.Y.Z"`)
- `packages/web/src/main.ts` (`kpcpark/vericrate@vX.Y.Z` Action snippets)
- `packages/web/package-lock.json` (root `"version"` and `packages[""].version`)
- `AGENTS.md` (routing table release label), `packages/web/public/og-card.svg` & `packages/web/public/og-card.png` (OG card version badge)
- `README.md`, `packages/cli/README.md`, `ROADMAP.md`, `docs/PHASE1A_DISTRIBUTION.md`, `docs/LAUNCH_KIT.md`, `.github/ISSUE_TEMPLATE/registry-spec-submission.yml`
- Re-run `build-catalog` (`packages/web/public/catalog.json`, `receipts/*.json`, `llms.txt`, `.well-known/vericrate.json`).

---

## Step 3 — Verify Parity Programmatically (PowerShell 5.1)

Replace `X.Y.Z` with the target release version:

```powershell
$target = "X.Y.Z"
uv run --no-project python -c "import json, re, tomllib; from pathlib import Path; target = '$target'; versions = {'pyproject': tomllib.loads(Path('packages/cli/pyproject.toml').read_text(encoding='utf-8'))['project']['version'], '__init__': re.search(r'__version__\s*=\s*\x22([^\x22]+)\x22', Path('packages/cli/vericrate_cli/__init__.py').read_text(encoding='utf-8')).group(1), 'cli_pkg': json.loads(Path('packages/cli/package.json').read_text(encoding='utf-8'))['version'], 'mcp_pkg': json.loads(Path('packages/mcp/package.json').read_text(encoding='utf-8'))['version'], 'mcp_srv': re.search(r'version:\s*\x22([^\x22]+)\x22', Path('packages/mcp/server.mjs').read_text(encoding='utf-8')).group(1), 'web_pkg': json.loads(Path('packages/web/package.json').read_text(encoding='utf-8'))['version'], 'worker_pkg': json.loads(Path('packages/worker/package.json').read_text(encoding='utf-8'))['version'], 'server_root': json.loads(Path('server.json').read_text(encoding='utf-8'))['version'], 'server_pkg0': json.loads(Path('server.json').read_text(encoding='utf-8'))['packages'][0]['version'], 'worker_src': re.search(r'WORKER_VERSION\s*=\s*\x22([^\x22]+)\x22', Path('packages/worker/src/index.mjs').read_text(encoding='utf-8')).group(1)}; bad = {k: v for k, v in versions.items() if v != target}; assert not bad, f'Mismatch vs {target}: {bad}'; mcp = json.loads(Path('packages/mcp/package.json').read_text(encoding='utf-8')); srv = json.loads(Path('server.json').read_text(encoding='utf-8')); assert mcp['mcpName'] == srv['name'], 'mcpName mismatch'; print(f'All 9 manifest fields + WORKER_VERSION + mcpName verified for v{target}')"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

---

## Step 4 — Full Verification Suite & Dry-Run Packaging

1. Run the complete [`vc-verify-all`](../vc-verify-all/SKILL.md) suite (or invoke `vc-verifier`).
2. Dry-run npm & Python packaging locally without uploading:

```powershell
# npm tarballs dry-run (vericrate & @vericrate/mcp)
Push-Location packages\cli; npm.cmd pack --dry-run; $c1 = $LASTEXITCODE; Pop-Location
if ($c1 -ne 0) { exit $c1 }

Push-Location packages\mcp; npm.cmd pack --dry-run; $c2 = $LASTEXITCODE; Pop-Location
if ($c2 -ne 0) { exit $c2 }

# Python sdist & wheel dry-run into gitignored tmp/
uv run --with build --no-project python -m build packages/cli --outdir tmp/release-dryrun/pypi
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

Verify the wheel/sdist includes `vericrate_cli/schemas/*.json` and neither npm tarball contains secrets, `.agents/`, or `tmp/` artifacts.

---

## Step 5 — 4-Channel Pre-Flight Checklist

Confirm readiness across all 4 automated jobs in `.github/workflows/release.yml`:

1. **GitHub Release (`build-and-release`):** Builds wheel/sdist, npm `.tgz`, `SHA256SUMS.txt`, and publishes release via `GITHUB_TOKEN`.
2. **PyPI (`publish-pypi`):** Uses OIDC Trusted Publishing (`vars.ENABLE_PYPI_TRUSTED_PUBLISHING=true`) or `PYPI_API_TOKEN`.
3. **npm (`publish-npm`):** Publishes `vericrate` and `@vericrate/mcp` with `--access public --provenance` via OIDC (`vars.ENABLE_NPM_TRUSTED_PUBLISHING=true`) or `NPM_TOKEN`.
4. **Official MCP Registry (`publish-mcp-registry`):** Polls npm for `@vericrate/mcp@X.Y.Z`, validates `server.json`, and publishes `io.github.kpcpark/vericrate` via GitHub OIDC.

---

## Step 6 — Final Audit & User Approval Gate

1. Run dual audit (`vc-sentinel` + `egm-codebase-details`) on release diff and `ROADMAP.md`.
2. Confirm `git config --get user.email` equals `362097895+kpcpark@users.noreply.github.com`.
3. Show `git status` and wait for explicit user approval before running `git commit`, `git tag vX.Y.Z`, or `git push`.
