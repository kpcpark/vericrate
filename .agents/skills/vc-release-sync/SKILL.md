---
name: vc-release-sync
description: >-
  Synchronize the 6-file / 7-field release version manifests, runtime/doc version
  references, MCP fallback catalog parity, dry-run PyPI and npm packaging, and
  4-channel OIDC pre-flight checks matching .github/workflows/release.yml. Use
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
uv run --no-project python -c "import json, re, tomllib; from pathlib import Path; target = '$target'; versions = {'pyproject': tomllib.loads(Path('packages/cli/pyproject.toml').read_text(encoding='utf-8'))['project']['version'], '__init__': re.search(r'__version__\s*=\s*\x22([^\x22]+)\x22', Path('packages/cli/vericrate_cli/__init__.py').read_text(encoding='utf-8')).group(1), 'cli_pkg': json.loads(Path('packages/cli/package.json').read_text(encoding='utf-8'))['version'], 'mcp_pkg': json.loads(Path('packages/mcp/package.json').read_text(encoding='utf-8'))['version'], 'mcp_srv': re.search(r'version:\s*\x22([^\x22]+)\x22', Path('packages/mcp/server.mjs').read_text(encoding='utf-8')).group(1), 'server_root': json.loads(Path('server.json').read_text(encoding='utf-8'))['version'], 'server_pkg0': json.loads(Path('server.json').read_text(encoding='utf-8'))['packages'][0]['version']}; assert len(versions) == 7; bad = {k: v for k, v in versions.items() if v != target}; assert not bad, f'Mismatch vs {target}: {bad}'; mcp = json.loads(Path('packages/mcp/package.json').read_text(encoding='utf-8')); srv = json.loads(Path('server.json').read_text(encoding='utf-8')); assert mcp['mcpName'] == srv['name'], 'mcpName mismatch'; print(f'All 7 manifest fields across 6 files + mcpName verified for v{target}')"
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

Verify the wheel/sdist includes `vericrate_cli/schemas/*.json`, the `@vericrate/mcp` tarball includes `package/catalog.fallback.json`, and neither npm tarball contains secrets, `.agents/`, or `tmp/` artifacts.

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
