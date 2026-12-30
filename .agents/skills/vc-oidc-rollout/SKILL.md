---
name: vc-oidc-rollout
description: >-
  Roll out SHA-pinned VeriCrate Tier 2 Lean 4 kernel and GitHub OIDC build
  provenance workflows (kpcpark/vericrate@<40-hex-SHA> +
  actions/attest-build-provenance@v2) to public MIT /registry repositories
  with Local-vs-CI honest labeling, branch and diff cleanliness, HEAD ==
  ls-remote synchronization pre-checks, fail-closed meta-script isolation,
  and 100% asynchronous English PR hygiene.
---

# VeriCrate Tier 2 OIDC Rollout Runbook (`vc-oidc-rollout`)

Follow this clean-room runbook whenever adding or updating a VeriCrate Tier 2 Lean 4 kernel & GitHub OIDC provenance workflow on any public MIT `/registry` repository.

> **Approval & Isolation Boundary:** Perform local read-only audits and draft workflow diffs first. Never push branches, open PRs, merge PRs, or edit remote repositories without explicit maintainer approval. Keep all tracked files, commits, and PR bodies 100% clean-room (no local filesystem paths, no private repository names, no credentials, and no implied affiliation with any university, Lean FRO, Mathlib, or Palomar Registry).

---

## Step 1 — Local-vs-CI Honest Labeling Contract

Never blur local diagnostic output with GitHub-hosted OIDC build provenance. Label every status line, PR body, and registry update strictly by observed evidence:

| Verification Surface | What It Proves | Permitted Honest Label | `oidc_attested` |
| :--- | :--- | :--- | :---: |
| Local `vericrate check lean` (or local `lake build` / `leanchecker`) | Static trust-boundary hygiene, Palomar `formalization.yaml` v0.4 validity, and local machine build/replay | `Local verified (GitHub Actions OIDC pending)` | `false` |
| GitHub Actions `ubuntu-latest` run with `kpcpark/vericrate@<40-hex-SHA>` + `actions/attest-build-provenance@<v2-SHA>` **and** passing `gh attestation verify --predicate-type https://slsa.dev/provenance/v1 --deny-self-hosted-runners` | Reproducible cloud kernel verification bound to commit SHA, `toolchain_sha256`, `bound_receipt_digest_sha256`, and SLSA v1 OIDC provenance | `CI OIDC attested (<run URL> / <attestation ID>)` | `true` |

- Never write `CI passed`, `OIDC attested`, or set `verification.checks.oidc_attested: true` in `registry/<slug>.json` until a real GitHub Actions run on the target commit completes with `success` and `gh attestation verify` exits `0`.

---

## Step 2 — Branch, Working-Tree & `HEAD == ls-remote` Pre-Checks (Fail-Closed)

Run these read-only checks inside the target `/registry` repository before creating a rollout branch or drafting workflow changes (Windows PowerShell 5.1 syntax):

```powershell
# 1. Confirm clean working tree (zero stray modified/untracked files, zero .env/keys)
$st = git status --porcelain
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
if ($st) { Write-Error "Working tree is not clean. Commit/stash or clean before rollout."; exit 1 }

# 2. Confirm public noreply git user.email
git config --get user.email
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }

# 3. Fail-closed dynamic default-branch & HEAD == origin/<default> synchronization pre-check (exact 40-hex SHA equality)
$headRefRaw = git symbolic-ref --short refs/remotes/origin/HEAD 2>$null
if ($LASTEXITCODE -eq 0 -and $headRefRaw) {
  $defaultBranch = ($headRefRaw.Trim() -replace "^origin/", "")
} else {
  $defaultBranch = "main"
}
$curBranchRaw = git rev-parse --abbrev-ref HEAD
if ($LASTEXITCODE -ne 0 -or -not $curBranchRaw) { Write-Error "Failed to read current git branch"; exit 1 }
$curBranch = $curBranchRaw.Trim()
if ($curBranch -ne $defaultBranch) { Write-Error "Expected default branch '$defaultBranch', got '$curBranch'. Switch to clean '$defaultBranch' first."; exit 1 }
$localHeadRaw = git rev-parse HEAD
if ($LASTEXITCODE -ne 0 -or -not $localHeadRaw) { Write-Error "Failed to read local HEAD SHA"; exit 1 }
$localHead = $localHeadRaw.Trim().ToLower()
$remoteLine = (git ls-remote origin "refs/heads/$defaultBranch" | Select-Object -First 1)
if ($LASTEXITCODE -ne 0 -or -not $remoteLine) { Write-Error "Failed to query origin refs/heads/$defaultBranch"; exit 1 }
$remoteHead = ($remoteLine -split "`t")[0].Trim().ToLower()
if ($localHead -ne $remoteHead) {
  Write-Error "HEAD ($localHead) != origin/$defaultBranch ($remoteHead). Sync local $defaultBranch before branching."
  exit 1
}
Write-Output "Synced: HEAD == origin/$defaultBranch == $localHead"
```

Resolve the exact **40-hex commit SHA** of a released `kpcpark/vericrate` tag (`>= v0.3.2` for Lean 4.35+ `leanexport` + `leanchecker --from-export` replay avoiding `leanprover/lean4#17082` SIGSEGV exit 139 and `#16690`, plus `--allow-meta-scripts`, Palomar `v0.4`, and `--lean4checker-fresh`) before pinning (handle annotated tags via `^{}` dereferencing, falling back to lightweight tag ref):

```powershell
$tag = "<released-tag>"  # e.g. v0.3.2 (must be >= v0.3.2 once published on GitHub for Lean 4.35+/4.36+ Mathlib repos)
$refs = git ls-remote https://github.com/kpcpark/vericrate.git "refs/tags/$tag^{}" "refs/tags/$tag"
if ($LASTEXITCODE -ne 0 -or -not $refs) { Write-Error "Tag $tag not found on kpcpark/vericrate"; exit 1 }
$deref = $refs | Where-Object { $_ -match "\^\{\}$" } | Select-Object -First 1
$picked = if ($deref) { $deref } else { $refs | Select-Object -First 1 }
$vericrateSha = ($picked -split "`t")[0].Trim().ToLower()
if ($vericrateSha -notmatch "^[0-9a-f]{40}$") { Write-Error "Invalid 40-hex SHA: $vericrateSha"; exit 1 }
Write-Output "Pinned kpcpark/vericrate@$vericrateSha  # $tag"
```

Create a dedicated, single-purpose rollout branch (never mix unrelated proof edits into an OIDC rollout PR):

```powershell
git checkout -b ci/vericrate-tier2-oidc
```

---

## Step 3 — Local Pre-Flight Compatibility Check

Before adding the workflow, confirm local static compatibility using VeriCrate CLI (`>= v0.3.2` once released on PyPI; otherwise invoke directly from a local `kpcpark/vericrate` checkout in PowerShell 5.1 via `$env:PYTHONPATH = "packages/cli"; uv run --no-project python -m vericrate_cli ...`):

```powershell
# Default strict check (zero blind exemption on untrusted repos; once v0.3.2+ is on PyPI):
uvx "vericrate>=0.3.2" check lean .

# Only when the repo declares lean_lib target(s) and isolates non-library scripts/*.lean (e.g. scripts/check_axioms.lean):
uvx "vericrate>=0.3.2" check lean . --allow-meta-scripts
```

- Confirm `formalization.yaml` (if present, legacy or Palomar `v0.4`) passes with `0` errors (`sorry_count: 0`, valid closed vocabularies, existing `main_results[].file` paths).
- Confirm `allow-meta-scripts: "true"` is enabled **only** if the repository actually contains isolated non-library `scripts/*.lean` files and passes VeriCrate's fail-closed Lake target & zero-library-import check.
- For Lean 4.35+ / 4.36+ Mathlib repositories: leave `lean4checker-fresh: "auto"` (`kpcpark/vericrate >= v0.3.2` automatically runs theorem-cone `lake env leanexport` + `lake env leanchecker --from-export` into a fresh empty kernel environment, avoiding `leanprover/lean4#17082` SIGSEGV exit 139 and supporting post-`#16690` toolchains); for Lean 4.28–4.34 repos with external `lean4checker`, set `lean4checker-fresh: "never"` if needed.

---

## Step 4 — SHA-Pinned Tier 2 + OIDC Workflow Template

Add `.github/workflows/vericrate-tier2-oidc.yml` following strict least-privilege supply-chain rules:

- **Top-level permissions:** `permissions: { contents: read }` only.
- **Job-scoped OIDC permissions:** `contents: read`, `id-token: write`, `attestations: write`.
- **Full 40-hex commit-SHA pinning** on every third-party Action (`checkout`, `setup-python`, `cache`, `kpcpark/vericrate@<40-hex-SHA>`, `actions/attest-build-provenance@e8998f949152b193b063cb0ec769d69d929409be # v2`, `upload-artifact`).
- **Fork-PR OIDC guard:** gate `actions/attest-build-provenance` and `gh attestation verify` with `if: github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository`.
- **Pre-flight before cache / build & cache isolation:** run fast static `mode: lean` BEFORE `lake exe cache get` (and never cache `.lake/build` across untrusted PRs; only cache `~/.elan` toolchains keyed on `lean-toolchain`).

```yaml
name: VeriCrate Tier 2 Lean 4 & OIDC Provenance

on:
  push:
    branches: [main]
  pull_request:
    branches: [main]
  workflow_dispatch:

permissions:
  contents: read

jobs:
  vericrate-tier2-oidc:
    runs-on: ubuntu-latest
    timeout-minutes: 30
    permissions:
      contents: read
      id-token: write
      attestations: write
    steps:
      - name: Checkout repository
        uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0

      - name: Set up Python 3.12
        uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065 # v5.6.0
        with:
          python-version: "3.12"

      - name: Fast static Lean 4 / Palomar pre-flight (fail closed before cache or build)
        uses: kpcpark/vericrate@<40-HEX-COMMIT-SHA> # <released-tag> (>= v0.3.2)
        with:
          mode: lean
          target: .
          allow-meta-scripts: "false" # set "true" ONLY when verified-isolated scripts/*.lean exist
          fail-on-error: "true"

      - name: Cache elan toolchains
        uses: actions/cache@0057852bfaa89a56745cba8c7296529d2fc39830 # v4.3.0
        with:
          path: ~/.elan
          key: elan-a39a93da-${{ runner.os }}-${{ hashFiles('lean-toolchain') }}

      - name: Install elan and pinned Lean 4 toolchain
        run: |
          set -euo pipefail
          trap 'rm -f /tmp/elan-init.sh' EXIT
          ELAN_COMMIT="a39a93da45933cf1244b1cda1a300b5804366a15"
          ELAN_INIT_SHA256="4e745b036b1b79a11c88efd607032cf10bf81ed51eada7a8428078975cb26727"
          if [ ! -x "$HOME/.elan/bin/elan" ]; then
            curl -fsSL "https://raw.githubusercontent.com/leanprover/elan/${ELAN_COMMIT}/elan-init.sh" -o /tmp/elan-init.sh
            echo "${ELAN_INIT_SHA256}  /tmp/elan-init.sh" | sha256sum -c -
            sh /tmp/elan-init.sh -y --no-modify-path --default-toolchain none
            rm -f /tmp/elan-init.sh
          fi
          export PATH="$HOME/.elan/bin:$PATH"
          echo "$HOME/.elan/bin" >> "$GITHUB_PATH"
          TOOLCHAIN="$(tr -d '\r\n' < lean-toolchain)"
          elan toolchain install "$TOOLCHAIN"

      - name: Fetch Mathlib cache (when Mathlib is required; never cache .lake/build across untrusted PRs)
        run: |
          set -euo pipefail
          if grep -qi "mathlib" lake-manifest.json 2>/dev/null; then
            lake exe cache get
          fi

      - name: Run VeriCrate Tier 2 lean-kernel gate
        id: vericrate-tier2
        uses: kpcpark/vericrate@<40-HEX-COMMIT-SHA> # <released-tag> (>= v0.3.2)
        with:
          mode: lean-kernel
          target: .
          receipt-out: artifacts/tier2-lean-kernel-receipt.json
          require-lean4checker: "true"
          lean4checker-fresh: "auto"
          allow-meta-scripts: "false" # set "true" ONLY when verified-isolated scripts/*.lean exist
          fail-on-error: "true"

      - name: Attest Tier 2 receipt via GitHub OIDC (actions/attest-build-provenance@v2)
        id: attest-receipt
        if: github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository
        uses: actions/attest-build-provenance@e8998f949152b193b063cb0ec769d69d929409be # v2
        with:
          subject-path: ${{ steps.vericrate-tier2.outputs.receipt-path }}

      - name: Verify live GitHub OIDC provenance with gh attestation verify
        if: github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository
        env:
          GH_TOKEN: ${{ github.token }}
          RECEIPT_PATH: ${{ steps.vericrate-tier2.outputs.receipt-path }}
          REPO_NAME: ${{ github.repository }}
          SIGNER_WORKFLOW: ${{ github.repository }}/.github/workflows/vericrate-tier2-oidc.yml
        run: |
          set -euo pipefail
          verified=0
          for attempt in 1 2 3 4 5; do
            if gh attestation verify "$RECEIPT_PATH" \
              --repo "$REPO_NAME" \
              --signer-workflow "$SIGNER_WORKFLOW" \
              --predicate-type https://slsa.dev/provenance/v1 \
              --deny-self-hosted-runners; then
              verified=1
              break
            fi
            sleep 5
          done
          test "$verified" -eq 1

      - name: Upload Tier 2 Lean 4 verification receipt artifact
        uses: actions/upload-artifact@ea165f8d65b6e75b540449e92b4886f43607fa02 # v4.6.2
        with:
          name: tier2-lean-kernel-receipt
          path: ${{ steps.vericrate-tier2.outputs.receipt-path }}
          retention-days: 30
```

Inspect `git diff --stat` and `git diff` to verify only the intended workflow file changed before requesting commit/push/PR approval.

---

## Step 5 — 100% Asynchronous English PR Hygiene

Every rollout PR title, description, commit message, and review response MUST follow strict async open-source hygiene:

- **100% factual, concise English** — zero hype, zero marketing superlatives, zero non-English side notes.
- **100% asynchronous** — never suggest live calls, meetings, demos, or synchronous chat.
- **Strictly independent** — never imply endorsement by or affiliation with any university, Lean FRO, Mathlib, or Palomar Registry.
- **Explicit Local-vs-CI status block** in the PR body:

```markdown
## Summary
Adds a SHA-pinned VeriCrate Tier 2 Lean 4 kernel verification and GitHub OIDC
build provenance workflow (`.github/workflows/vericrate-tier2-oidc.yml`).

- Top-level permissions: `contents: read` (job-scoped `id-token: write`, `attestations: write`, guarded against fork PRs).
- Pinned Action: `kpcpark/vericrate@<40-hex-SHA>` (`<released-tag>`, `>= v0.3.2`) + `actions/attest-build-provenance@e8998f949152b193b063cb0ec769d69d929409be` (`v2`).
- Meta-script isolation: `allow-meta-scripts: "<false|true>"` (defaults to `"false"`; set `"true"` only when declared `lean_lib` targets are verified to have zero `scripts/` imports).
- Kernel replay: `require-lean4checker: "true"`, `lean4checker-fresh: "auto"` (Lean 4.35+ `leanexport` + `leanchecker --from-export`).

## Verification Status (Local vs CI)
- **Local check:** `uvx "vericrate>=0.3.2" check lean . [--allow-meta-scripts]` — PASS (`0` errors; local only, `oidc_attested: false`).
- **GitHub Actions CI / OIDC:** Pending workflow execution on this PR / default branch.

> Asynchronous review only; feedback welcome directly on this PR.
```

- **PR Creation & `gh` Plugin Safety Boundary (Explicit Approval Required):**
  - Creating, commenting on, or merging a rollout PR via the GitHub plugin `gh` CLI (e.g., `gh pr create -R <owner>/<repo> --base <defaultBranch> --head ci/vericrate-tier2-oidc --title "..." --body-file <temp-body.md>`, falling back to `gh api -X POST repos/<owner>/<repo>/pulls` if GraphQL writes return HTTP 403) is an irreversible external **write** requiring explicit prior user approval.
  - On Windows desktop, invoke via the `github` plugin skill launcher (`& "<github-skill-dir>\scripts\gh.cmd"`, resolved dynamically without hardcoding personal local paths; `gh` on remote agents) and pass multiline Markdown via `--body-file <temp-file>` (staged in conversation `scratch/` or `%TEMP%`, never left untracked in the repo) rather than inline `--body "..."`.
  - **Hard `gh` Hygiene:** Never chain `gh` and plain `git` commands on a single shell line (keep `git commit` / `git push` completely separate from `gh` calls), never run `gh auth setup-git`, never print/echo/log `gh auth token` or `GH_TOKEN`, and never use `gh release create` to bypass a 2-stage release tag gate.

---

## Step 6 — Post-Merge Verification & `/registry` Sync

1. After explicit user approval for any remote write (`gh pr merge`, `gh workflow run`, `gh run rerun`), push, PR merge, and completion of the default-branch workflow run:
   - Query public workflow run/job status first via `uv run --no-project python scripts/check_release_live.py --sha <40-hex-SHA> --repo <owner>/<repo>` (strict 8-host allowlist, zero secrets). On GitHub API rate-limit, CI failure verbatim logs (`gh run view <run-id> -R <owner>/<repo> --log-failed | Select-Object -Last 200`), or live attestation metadata lookup, use **1st fallback** read-only GitHub plugin `gh` CLI (`gh run list -R <owner>/<repo> --commit <40-hex-SHA>`, `gh run view`, or `gh api` with URL query params / explicit `-X GET` — never pass `-f`/`-F` without `-X GET` on reads, and never chain `gh` with plain `git` on one shell line).
   - If `gh` is unavailable or blocked (e.g., OAuth expiry/401 or `blob.core.windows.net` sandbox block on Actions logs/artifacts), fall back directly to **2nd fallback** `browser` subagent to inspect the public GitHub Actions run/attestation page verbatim (never ask the user for manual checks or log copy-paste).
   - Verify the run status is `success` and `gh attestation verify` passed with `--predicate-type https://slsa.dev/provenance/v1 --deny-self-hosted-runners`.
2. Only then absorb the verified Tier 2 CI receipt into `registry/<slug>.json` in `kpcpark/vericrate` via `vericrate init <repo-dir-or-github-url> --kind registry --slug <slug> --receipt <tier2-receipt.json> --attestation-url <attestation-url> --signer-workflow <owner>/<repo>/.github/workflows/<workflow>.yml --output registry/<slug>.json` (pass `--force` when overwriting an existing record, or update the existing record in place and seal canonically via `vericrate registry seal registry/<slug>.json`), populating exact `VerifiedItem` v1 schema paths including the v0.3.4 OIDC anchor 4-tuple:
   - `repository.commit_sha` (merged 40-hex commit SHA)
   - `verification.tier_reached: 2`
   - `verification.checks.kernel_check: "pass"`
   - `verification.checks.oidc_attested: true`
   - `verification.verified_at` (ISO-8601 UTC timestamp of the verified CI run; note that `vericrate init --receipt` stamps local `now_iso`, so sync from the verified CI receipt and re-seal via `vericrate registry seal registry/<slug>.json` when exact CI run metadata is required)
   - `verification.engine_version` (exact engine version from the CI receipt; note that `vericrate init --receipt` stamps local `ENGINE_VERSION`, so sync from the verified CI receipt before `vericrate registry seal registry/<slug>.json` when exact CI run metadata is required)
   - `verification.toolchain_sha256` (64-hex canonical toolchain hash from CI receipt)
   - `verification.bound_receipt_digest_sha256` (64-hex toolchain-bound receipt digest from CI receipt)
   - `verification.signer_workflow` (`<owner>/<repo>/.github/workflows/<workflow>.yml`)
   - `verification.attestation_url` (`https://github.com/<owner>/<repo>/attestations/<id>`)
3. Atomically refresh both bundled offline fallback catalogs (`packages/mcp/catalog.fallback.json` and `plugins/vericrate/scripts/catalog.fallback.json`) with `vericrate build-catalog --root . --out tmp/ci-catalog --sync-fallbacks`, then run [`vc-verify-all`](../vc-verify-all/SKILL.md).

---

## Hard Prohibitions

- Never use mutable tags (`@main`, `@<released-tag>`) in `id-token: write` workflows — always pin full 40-hex commit SHAs.
- Never blindly exempt `scripts/*.lean` from `IO.` scanning on untrusted repositories; only set `allow-meta-scripts: "true"` when declared `lean_lib` targets are verified to have zero `scripts/` imports.
- Never claim `CI OIDC attested` from local runs or unverified workflow drafts.
- Never commit `.env`, API tokens, private repo names, or local absolute paths.
