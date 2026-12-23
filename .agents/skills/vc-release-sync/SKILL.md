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
uv run --no-project python -c "import json, re, tomllib; from pathlib import Path; target = '$target'; versions = {'pyproject': tomllib.loads(Path('packages/cli/pyproject.toml').read_text(encoding='utf-8'))['project']['version'], '__init__': re.search(r'__version__\s*=\s*\x22([^\x22]+)\x22', Path('packages/cli/vericrate_cli/__init__.py').read_text(encoding='utf-8')).group(1), 'cli_pkg': json.loads(Path('packages/cli/package.json').read_text(encoding='utf-8'))['version'], 'mcp_pkg': json.loads(Path('packages/mcp/package.json').read_text(encoding='utf-8'))['version'], 'mcp_srv': re.search(r'export\s+const\s+SERVER_INFO\s*=\s*\{[^}]*\bversion\s*:\s*\x22([^\x22]+)\x22', Path('packages/mcp/server.mjs').read_text(encoding='utf-8'), re.DOTALL).group(1), 'server_root': json.loads(Path('server.json').read_text(encoding='utf-8'))['version'], 'server_pkg0': json.loads(Path('server.json').read_text(encoding='utf-8'))['packages'][0]['version']}; assert len(versions) == 7; bad = {k: v for k, v in versions.items() if v != target}; assert not bad, f'Mismatch vs {target}: {bad}'; mcp = json.loads(Path('packages/mcp/package.json').read_text(encoding='utf-8')); srv = json.loads(Path('server.json').read_text(encoding='utf-8')); assert isinstance(srv.get('name'), str) and srv['name'] and mcp.get('mcpName') == srv['name'], 'mcpName mismatch'; assert isinstance(mcp.get('name'), str) and mcp['name'] and srv['packages'][0].get('identifier') == mcp['name'], 'identifier mismatch'; print(f'All 7 manifest fields across 6 files + MCP identity verified for v{target}')"
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

---

## Step 4 — Full Verification Suite & Dry-Run Packaging

1. Run the complete [`vc-verify-all`](../vc-verify-all/SKILL.md) suite (including `tests/test_release_workflow.py`, which audits all `id-token: write` workflows) or invoke `vc-verifier`.
2. Dry-run npm & Python packaging locally without uploading (matching the pinned toolchain in `release.yml`):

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

## Step 6 — Final Audit & User Approval Gate

1. Run dual audit (`vc-sentinel` + `egm-codebase-details`) on release diff and `ROADMAP.md`.
2. Confirm `git config --get user.email` equals `362097895+kpcpark@users.noreply.github.com`.
3. Show `git status` and wait for explicit user approval before running `git commit`, `git tag vX.Y.Z`, or `git push`.
