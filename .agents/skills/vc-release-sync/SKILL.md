---
name: vc-release-sync
description: >-
  Synchronize the 6-file / 7-field release version manifests, runtime/doc version
  references, MCP fallback catalog parity, scripts/vc_audit.py (--strict-docs &
  --verify-archives) dry-run PyPI and npm packaging, serial Python 3.15/3.12 runs,
  4-channel OIDC pre-flight checks, single-conditional-approval 2-stage Linux CI
  tag gate, schedule + scripts/check_release_live.py post-push verification,
  7-stage E2E status table, and lightweight Post-Release Retro checklist. Use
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
- `README.md`, `packages/cli/README.md`, `ROADMAP.md`, `.github/ISSUE_TEMPLATE/registry-spec-submission.yml`
- Refresh `packages/mcp/catalog.fallback.json` via `vericrate build-catalog` (building into gitignored `tmp/release-catalog` and copying `tmp/release-catalog/catalog.json` to `packages/mcp/catalog.fallback.json`) so semantic parity checks pass in CI and `release.yml`.
- Refresh the isolated Antigravity partner plugin runtime copies (`plugins/vericrate/scripts/server.mjs`, `plugins/vericrate/scripts/catalog.fallback.json`, and `plugins/vericrate/LICENSE` if root `LICENSE` changed) byte-for-byte from `packages/mcp/` and root so `scripts/vc_audit.py` (`antigravity_plugin_parity`) and `tests/test_antigravity_plugin.py` stay green. Keep `plugins/vericrate/plugin.json` `"version"` independently SemVer-versioned (outside the 6-file / 7-field release guard) and bump it only when submitting an updated plugin bundle to `antigravity-plugins-partners`.

---

## Step 3 — Verify Parity & Governance Programmatically (`scripts/vc_audit.py`)

Replace `X.Y.Z` with the target release version (use `--strict-docs` during release prep so `ROADMAP.md` & `README.md` test counts match HEAD exactly, and `open_core_boundary` / `local_milestones` are checked):

```powershell
uv run --no-project python scripts/vc_audit.py --expected-version X.Y.Z --strict-docs
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

---

## Step 4 — Serial Verification Suite (Default Python + Python 3.12) & 4-Archive Dry-Run

1. Run the complete [`vc-verify-all`](../vc-verify-all/SKILL.md) suite (including `tests/test_release_workflow.py`, which audits all `id-token: write` workflows) or invoke `vc-verifier`. **Always run local default Python (currently 3.15) and Python 3.12 serially** — never in parallel — to avoid single-CPU contention:

```powershell
$env:PYTHONPATH = "$PWD\packages\cli"
uv run --no-project python -m unittest discover -s tests -v
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

uv run --python 3.12 --no-project python -m unittest discover -s tests -v
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

2. Pack all 4 local release archives into gitignored `tmp/release-dryrun/{pypi,npm}` (matching the pinned toolchain in `release.yml`) and run `scripts/vc_audit.py --verify-archives` (1:1 parity with `release.yml`, with zero inline secret-file literals on the shell command line):

```powershell
if (Test-Path -LiteralPath tmp\release-dryrun) { Remove-Item -Recurse -Force tmp\release-dryrun }
New-Item -ItemType Directory -Force tmp\release-dryrun\pypi, tmp\release-dryrun\npm | Out-Null

# npm tarballs (vericrate & @vericrate/mcp) into tmp/release-dryrun/npm
Push-Location packages\cli; npm.cmd pack --pack-destination ..\..\tmp\release-dryrun\npm; $c1 = $LASTEXITCODE; Pop-Location
if ($c1 -ne 0) { exit $c1 }

Push-Location packages\mcp; npm.cmd pack --pack-destination ..\..\tmp\release-dryrun\npm; $c2 = $LASTEXITCODE; Pop-Location
if ($c2 -ne 0) { exit $c2 }

# Python sdist & wheel into tmp/release-dryrun/pypi (pinned build + setuptools, --no-isolation)
uv run --with build==1.6.1 --with packaging==26.4 --with pyproject_hooks==1.3.3 --with setuptools==84.2.1 --no-project python -m build --no-isolation packages/cli --outdir tmp/release-dryrun/pypi
$c3 = $LASTEXITCODE
if (Test-Path -LiteralPath packages\cli\vericrate.egg-info) { Remove-Item -Recurse -Force packages\cli\vericrate.egg-info }
if ($c3 -ne 0) { exit $c3 }

# 1:1 4-archive schema, fallback catalog & hygiene gate (zero inline shell literals)
uv run --no-project python scripts/vc_audit.py --expected-version X.Y.Z --verify-archives tmp/release-dryrun
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
```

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
3. **Strict No-Manual-Check / Approval Separation & Plugin Safety Boundary:**
   - **Never ask the user to manually check** GitHub Actions runs, copy/paste failure logs, inspect GitHub Releases, or verify PyPI/npm/MCP Registry pages. The agent performs 100% of verification directly via tools (`scripts/check_release_live.py` first; **1st fallback** read-only GitHub plugin `gh` CLI for GitHub rate-limit/CI logs and read-only Cloudflare MCP `dns_records` / restricted `GET` `execute` for Stage 6 incident diagnostics; **2nd fallback** `browser` subagent when `gh` is unavailable/blocked or for non-GitHub registries/DEV.to).
   - Ask the user **only** for irreversible external write approval (`git commit`, `git push`, conditional `git tag`, **any `gh` write command**, and **any Cloudflare MCP `execute` write** `POST`/`PUT`/`PATCH`/`DELETE`) and actions impossible to automate (OAuth login, external account/payment clicks, CAPTCHA).
   - **Hard `gh` Plugin Hygiene:** Invoke `gh` per the `github` plugin skill (`& "<github-skill-dir>\scripts\gh.cmd"` on Windows desktop resolved dynamically without hardcoding personal local paths; `gh` on remote agents). **Never chain `gh` and plain `git` commands on a single shell line** (always run as separate commands), **never run `gh auth setup-git`**, **never print/echo/log `gh auth token` or `GH_TOKEN`**, never pass `-f`/`-F` to `gh api` without `-X GET` on reads, and **never use `gh release create` to bypass the 2-stage tag gate** (or `.github/workflows/release.yml`).
4. **Single Conditional Approval — 2-Stage Tag Gate (Never Push `main` and `vX.Y.Z` Simultaneously or Bypass via `gh release create`):**
   - Present the current **7-Stage E2E Release Status Table** (Step 8) with Stage 1 verified and Stages 2–7 `PENDING`, and request **one single conditional approval**:
     - *"Approve `git commit` + `git push origin main`, and **only after** all remote Ubuntu Linux CI jobs (`VeriCrate CI` + `VeriCrate Tier 2 Lean 4 & OIDC Showcase` when triggered) are directly verified `success`, automatically execute `git tag vX.Y.Z` + `git push origin vX.Y.Z` without a second approval?"*
   - **Stage A (Main Push Only):** Once approved, run `git commit` and `git push origin main` ONLY — do **not** create or push `vX.Y.Z` yet.
   - **Stage B (Conditional Tag Gate):** After confirming remote Ubuntu Linux CI on `main` is 100% green via Step 7, immediately run `git tag vX.Y.Z` (or annotated tag) and `git push origin vX.Y.Z` under the same conditional approval.
   - **Fail-Closed Abort:** If **any** Ubuntu Linux CI job on `main` fails, **do not create or push `vX.Y.Z`** (and never create a release via `gh release create`); immediately read verbatim failing step logs via **1st fallback** read-only GitHub plugin `gh` CLI (`gh run view <run-id> -R kpcpark/vericrate --log-failed | Select-Object -Last 200`, run as its own command never chained with `git`), falling back immediately to **2nd fallback** `browser` subagent if `gh` is unavailable or blocked (e.g., OAuth expiry or `blob.core.windows.net` sandbox block), then diagnose/fix locally, re-verify, and report with updated status.

---

## Step 7 — Post-Push `schedule` + `scripts/check_release_live.py` Remote Verification

Never report a push as "done" before remote workflows finish, and never use shell `sleep` polling loops:

1. Immediately after `git push origin main`, call `schedule` with a one-shot timer (`DurationSeconds: 90`–`180`, e.g., `120` for CI + Tier 2 Showcase) and end your turn to wait reactively.
2. When woken by the timer, run the read-only live CI inspector first (strict 8-host HTTPS allowlist, zero secrets):
   ```powershell
   uv run --no-project python scripts/check_release_live.py --sha <PUSHED_SHA>
   ```
   - If `status` is `pending` or `in_progress`, schedule one short follow-up timer (`DurationSeconds: 60`–`120`, capped at 4 checks max).
   - If `status` is `rate_limited` or `failure`, immediately follow the emitted `fallback_note`: use **1st fallback** read-only GitHub plugin `gh` CLI (`gh run list -R kpcpark/vericrate --commit <40-hex-SHA> --limit 10` — note `--commit` requires the full 40-hex SHA — and `gh run view <run-id> -R kpcpark/vericrate --log-failed | Select-Object -Last 200`, separate shell command never chained with `git`); if `gh` is unavailable or blocked (e.g., OAuth expiry or `blob.core.windows.net` sandbox block), fall back directly to **2nd fallback** `browser` subagent to inspect the public GitHub Actions page and read verbatim failing step logs without asking the user.
3. Once Stage A passes and Stage B pushes `vX.Y.Z`, immediately call `schedule` (`DurationSeconds: 180`–`300`) to wait for `.github/workflows/release.yml` (`build-and-release`, `publish-pypi`, `publish-npm`, `publish-mcp-registry`).
4. When woken, query all live public release channels in one command:
   ```powershell
   uv run --no-project python scripts/check_release_live.py --version X.Y.Z --sha <PUSHED_SHA> --check-registry-candidates
   ```
   This verifies:
   - **GitHub Release (Stage 3):** tag `vX.Y.Z`, non-draft/non-prerelease, exact 5 assets (4 archives + `SHA256SUMS.txt`).
   - **PyPI & npm (Stage 4):** `https://pypi.org/pypi/vericrate/X.Y.Z/json`, `https://registry.npmjs.org/vericrate`, and `https://registry.npmjs.org/@vericrate%2Fmcp` (`Accept: application/vnd.npm.install-v1+json`, checking `X.Y.Z` in `versions`).
   - **Official MCP Registry (Stage 5):** `https://registry.modelcontextprotocol.io/v0/servers?search=io.github.kpcpark/vericrate` exact `name == "io.github.kpcpark/vericrate"` with `version == X.Y.Z`.
   - **Hosted Web & Gate Dual-Domain Sync (Stage 6):** Keep `scripts/check_release_live.py` as the authoritative verifier confirming both `https://vericrate.dev` and `https://vericrate.pages.dev` return HTTP `200` with zero `301`/`302` redirects across `/`, `/catalog.json` (`engine_version == vericrate-cli/X.Y.Z`, raw-byte & public open-core subset parity with `packages/mcp/catalog.fallback.json`, zero gated leaks), and `/og-card.png` (`image/png`, `1200x630`), plus `https://gate.vericrate.dev/health` and `https://vericrate-gate.kpcpark.workers.dev/health` return HTTP `200` (`ok: true`, zero redirects). If still on an older version, mark Stage 6 `PENDING` and follow the Step 8 Fail-Closed handoff rule. Only when Stage 6 reports unexpected failures (accidental 301/302 redirect, DNS mismatch, Pages/Workers 5xx or custom-domain routing errors), diagnose via read-only Cloudflare MCP (`cloudflare_cloudflare`: `dns_records` first; `execute` strictly `method: "GET"` via `cloudflare.request()` with `truncate: true` and minimal field projection stripping `source.config.repo_name`/`env_vars`/tokens/emails; forbid secret/PII/private-payload `GET` endpoints and never persist Cloudflare IDs or private names in tracked files; any `execute` write requires explicit prior user approval).
   - **Registry Candidate Auto-Detection (`--check-registry-candidates`):** Surfaces any unindexed public non-fork, non-archived Lean 4 repositories under `kpcpark` alongside SPDX license review notes.
   - **Fallback Lanes on `PENDING` / `RATE_LIMITED` / `FAIL`:** If any stage is `PENDING` (e.g., npm propagation polling), schedule a follow-up check (max 4). On `RATE_LIMITED` or `FAIL` for GitHub stages (Stage 2/3, candidates), use **1st fallback** read-only GitHub plugin `gh` CLI (`gh release view vX.Y.Z -R kpcpark/vericrate --json tagName,isDraft,isPrerelease,assets,url`, `gh run view <run-id> -R kpcpark/vericrate --log-failed | Select-Object -Last 200`, never chained with `git`; for candidates enforce `--visibility public --source --no-archived --limit 500` piped to local filter per `vc-ops-check`), falling back to **2nd fallback** `browser` subagent if `gh` is unavailable or blocked (OAuth expiry, `blob.core.windows.net` block, etc.). For non-GitHub stages (Stage 4 PyPI/npm, Stage 5 Official MCP Registry), fall back directly to the `browser` subagent.
   - **Live Smoke & Docs Closure (Stage 7):** Once Stage 6 is `LIVE`, run clean `%TEMP%` smoke tests (`uvx --refresh vericrate`, `npx.cmd -y vericrate@X.Y.Z`, `npx.cmd -y @vericrate/mcp@X.Y.Z`) and close `ROADMAP.md` release status.

---

## Step 8 — Mandatory 7-Stage E2E Release Status Table

Include this exact **7-Stage E2E Release Status Table** in every release readiness, in-progress, abort, and completion report. Populate every cell only with directly verified evidence (exact test counts, commit SHA, Actions run/job URLs, queried live registry/hosting responses, and live smoke outputs — never assumptions):

| Stage | Verification / Distribution Gate | Status | Verified Evidence (Observed / Link) |
| :---: | :--- | :---: | :--- |
| **Stage 1** | Local verification (`scripts/vc_audit.py`, serial Python 3.15/3.12 `vc-verify-all`, 6-file/7-field sync, 4-archive `--verify-archives`, dual audit) | `PASS / FAIL / PENDING` | Test counts, parity result, audit verdicts |
| **Stage 2** | `main` push & remote Ubuntu Linux CI (`VeriCrate CI` + `Tier 2 Showcase` when triggered) | `PASS / FAIL / PENDING` | Commit SHA, GitHub Actions run/job links & outcomes |
| **Stage 3** | `vX.Y.Z` tag push & `VeriCrate Release` (`build-and-release` + GitHub Release assets & `SHA256SUMS.txt`) | `PASS / FAIL / PENDING / BLOCKED` | Tag ref, Release URL, 4 archives + checksum verification |
| **Stage 4** | Package registries (**PyPI** `vericrate` + **npm** `vericrate` & `@vericrate/mcp`) | `LIVE / SKIPPED / FAIL / PENDING` | Live queried versions & publish mode (OIDC / token / skip) |
| **Stage 5** | **Official MCP Registry** (`io.github.kpcpark/vericrate`) | `LIVE / SKIPPED / FAIL / PENDING` | Live queried MCP Registry version |
| **Stage 6** | Dual-domain hosted web & gate sync (`vericrate.dev` + `vericrate.pages.dev` HTTP `200` no-301, public subset parity, `og-card.png`, `gate.vericrate.dev/health`) | `LIVE / FAIL / PENDING` | Live `engine_version`, no-301, subset parity, `og-card.png` `1200x630`, Gate health |
| **Stage 7** | Live smoke tests (`uvx` / `npx.cmd` / `@vericrate/mcp`), `--check-registry-candidates` & `ROADMAP.md` closure | `PASS / FAIL / PENDING` | Clean `%TEMP%` smoke outputs, candidate scan, `ROADMAP.md` status, final E2E verdict |

- **Fail-Closed Stage 6 Gate:** When Stage 5 finishes and Stage 6 is `PENDING`, **never** close the release as E2E complete. Read-only inspect sibling workspace folders at chat response time (never record private repo names or personal local absolute paths in tracked files), output the hosting repository folder name and Stage 6 starting prompt (`Part 1`) in `### [다음 단계 안내]`, and upfront emit Stage 7 (live smoke + `ROADMAP.md` closure back in `vericrate`) as an independent `#### [후속 파트 안내: Part 2 / 2]` block (or `Part k / N` when additional parts apply) per `AGENTS.md` §4.3 and `.agents/refs/session-and-release-ops.md` §2.

---

## Step 9 — Lightweight Post-Release Retro Checklist (<2 min, After Stage 7 E2E)

1. **Workspace & `tmp/` hygiene:** Run `uv run --no-project python scripts/vc_audit.py --expected-version X.Y.Z --strict-docs` (and `--prune-tmp` if `tmp/` accumulated dry-run/catalog artifacts) to confirm zero drift and clean working tree.
2. **Release friction capture (at most 1 item):** Note if any CI, guard, packaging, or OIDC step required unexpected retries; if clean, record "None" and move on without ceremony.
3. **Branch/tag sanity:** Confirm `git status --short` is clean and no temporary test tags or stale local release artifacts remain tracked.
4. **DEV.to single-channel release publishing & feedback policy (public open-core only — applies to ALL outbound drafts: new milestone posts, in-place revisions, comments, and nested replies):**
   - **Channel & scope:** Pin external release publishing exclusively to **DEV.to**, covering **public open-core scope only with zero non-public elements**.
   - **Minor vs. milestone cadence:** For **minor/patch releases**, edit the existing DEV.to article in place; for **milestone releases**, publish a new DEV.to article and add a top banner on the immediately preceding article pointing to the new milestone post.
   - **Single-chat one-shot `browser` execution & `Same-Chat Closeout` approval boundary:** Keep drafting, mandatory 2-stage auditing (`scripts/vc_audit.py --check-devto-draft` + `vc-sentinel`), `browser`-subagent publishing (Method ① direct publish, including cover image upload/replacement and, for milestones, the preceding-article top banner), post-publish public API verification, and `.agents/local/milestones.json` updates inside a **single conversation** — never ask the user to copy-paste manually or prematurely split derived code work into a new chat before publishing and public API verification complete. If the user pre-approved publishing in the starting prompt, proceed continuously immediately after both audit stages return `PASS`; otherwise present the full final draft body in chat and close via `.agents/refs/session-and-release-ops.md` §2 **`Same-Chat Closeout`** (`대화방: 현재 대화방 유지` + 1-line Method ① approval prompt) and execute immediately upon approval (pausing in the open tab only when login, 2FA, or CAPTCHA requires user action, then resuming in the same tab).
   - **Draft hygiene & mandatory 2-stage fail-closed audit (Stage 1 mechanical + Stage 2 `vc-sentinel`):** Write every outbound DEV.to draft (new post, in-place edit, comment, or nested reply) in the conversation `scratch/` directory (never polluting the tracked repository) using pure publish-ready public Markdown only — **never embed HTML comments (`<!-- ... -->`) outside fenced code blocks**, local paths, non-noreply personal emails, credential tokens, hidden Unicode, or non-public/commercial/internal terms. Before presenting or publishing any draft, run **BOTH**:
     1. **Stage 1 deterministic mechanical audit:** `uv run --no-project python scripts/vc_audit.py --check-devto-draft <scratch-draft-path>` (`exit 0` required).
     2. **Stage 2 read-only `vc-sentinel` audit:** 1 fixed read-only pass (`PASS` required).
     If **either** stage fails, **block draft output and publishing immediately (fail-closed)**, remediate every finding, and re-verify both stages (`exit 0` + `vc-sentinel` `PASS`, within the 2-round audit cap) before presenting or publishing.
   - **Mandatory cover image (`og-card.png`) & AI disclosure default:** Always fetch the Stage 6 `LIVE` `https://vericrate.dev/og-card.png` (`1200x630`, verified at `vX.Y.Z`), stage it as a single-segment filename under the conversation's `browser_sandbox/uploads/` directory, and upload/replace it as the DEV.to article **Cover Image** before publishing or saving. When DEV.to displays the required **AI Tooling Usage Disclosure** modal on a new post, select **`Some AI (AI-assisted)`** by default unless the user explicitly specifies another option.
   - **Independent DEV.to public API verification & comment check:** Verify published articles, banners, cover images, and comments via the public DEV.to API as an independent read-only procedure — **never modify** `scripts/check_release_live.py` or its strict 8-host `ALLOWED_HOSTS` allowlist.
   - **Local milestone reminder:** Track pending DEV.to publish or comment follow-ups in gitignored `.agents/local/milestones.json` (`status: "pending"` with `trigger_after_utc: "YYYY-MM-DD"`) so `scripts/vc_audit.py` surfaces due reminders as `WARN`.
