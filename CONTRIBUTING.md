# Contributing to VeriCrate

Thank you for helping grow the open-source VeriCrate registry and package manager (`MIT` license).
All contributions are reviewed asynchronously via GitHub Issues and Pull Requests.

VeriCrate uses one unified `VerifiedItem` v1 schema ([`schemas/verified-item.schema.json`](schemas/verified-item.schema.json)) and enforces fail-closed integrity across two public wings:

- **`/registry` (`registry/<slug>.json`)** — Commit-SHA pinned, public OSI-licensed Lean 4 formal specifications (`0 sorry`, standard axioms only).
- **`/library` (`packs/<slug>/`)** — Audit-ready AI agent packs (Track A Enterprise SOP or Track B Technical Verification, in any BCP-47 language) verified by the mandatory Tier 0 Safety Gate and deterministic Python stdlib `verify.py --self-test`.

---

## Local CLI Setup

From a clone of this repository, invoke the CLI directly with Python 3.11+ (CI runs 3.12; no external packages required):

**Linux / macOS (bash / zsh):**
```bash
export PYTHONPATH="$PWD/packages/cli"
python -m vericrate_cli --version
```

**Windows PowerShell 5.1:**
```powershell
$env:PYTHONPATH = "$PWD\packages\cli"
uv run --no-project python -m vericrate_cli --version
```

Outside this repository, published releases can also be run zero-install via `uvx vericrate ...` or `npx vericrate ...`.
In the examples below, `vericrate` refers to `python -m vericrate_cli` (with `PYTHONPATH=packages/cli`) or an installed `vericrate` binary.

---

## 1. Submitting a `/registry` Formal Specification

### Requirements

- Public repository under an OSI-approved open-source license (e.g., `MIT`, `Apache-2.0`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`).
- `0 sorry`, standard Lean axioms only (`propext`, `Classical.choice`, `Quot.sound`), and no unchecked meta-overrides (`native_decide`, `unsafe`, `implemented_by`, `@[extern]`).
- Record filename MUST match `registry/<slug>.json` where `<slug>` equals the manifest `id` (`^[a-z0-9][a-z0-9-]{2,63}$`).
- Invariants enforced fail-closed by `validate_registry_record_integrity`:
  - `kind: "registry"`, `track: "formal-spec"`, `targets` subset of `["lean4", "mcp"]` containing `"lean4"`.
  - `permissions.secrets_access: false`, `payload.gated: false`.
  - `repository.url`: canonical public `https://` repository URL (no userinfo/credentials, query, fragment, localhost, IP literals, or shell metacharacters).
  - `repository.commit_sha`: exact non-zero 40-character lowercase hexadecimal Git commit SHA.
  - `bundle_sha256`: canonical SHA-256 digest computed via `vericrate registry seal` (see [`docs/CANONICALIZATION.md`](docs/CANONICALIZATION.md)).

### Step-by-Step Workflow

1. **Pre-flight your Lean 4 repository:**
   ```bash
   vericrate check lean /path/to/your-lean-repo --json
   ```
   *(Optional Tier 2 kernel & OIDC provenance: run `vericrate check lean-kernel /path/to/your-lean-repo --receipt-out tier2-receipt.json --json` or use the `kpcpark/vericrate@v0.3.5` GitHub Action.)*

2. **Scaffold and seal a complete `/registry` record (auto-absorbs `formalization.yaml` v0.4, `check lean` metrics & optional Tier 2 receipt):**
   - **From a local Git checkout:**
     ```bash
     vericrate init /path/to/your-lean-repo --kind registry --slug <slug> --output registry/<slug>.json
     ```
     `vericrate init --kind registry` automatically runs static `check lean` (enforcing `0 sorry` outside `*Challenge.lean` and standard axioms only; pass `--allow-meta-scripts` to opt into fail-closed `scripts/*.lean` isolation), parses Palomar `formalization.yaml` `v0.4` (`project.name`, `project.description`, `authors`, `license`, `classification.arxiv`, `sources` DOI/arXiv, `status.main_results`), normalizes SSH remotes (`git@host:owner/repo.git` or `ssh://...`) to `https://` while stripping any credentials/query/fragment, and seals `bundle_sha256`.
   - **Absorbing a Tier 2 `check lean-kernel` receipt (with optional GitHub OIDC 4-tuple):**
     ```bash
     vericrate init /path/to/your-lean-repo --kind registry --slug <slug> \
       --receipt tier2-lean-kernel-receipt.json \
       --attestation-url https://github.com/<owner>/<repo>/attestations/<id> \
       --signer-workflow <owner>/<repo>/.github/workflows/<workflow>.yml \
       --output registry/<slug>.json
     ```
     Recomputes and verifies `receipt_digest_sha256` and `bound_receipt_digest_sha256` against the local repo, rejects receipts with `comparator_check == "structural_fallback"` fail-closed (re-run `vericrate check lean-kernel --require-comparator` with a real Lean comparator), and enforces the VerifiedItem v1 OIDC 4-tuple (`toolchain_sha256`, `bound_receipt_digest_sha256`, `signer_workflow`, `attestation_url`) plus repository match (`--signer-workflow` is optional when `github_workflow_ref` is present in the receipt; omitting `--attestation-url` keeps local Tier 2 pinning with `oidc_attested: false`). Tier 2 receipts and OIDC anchors are strictly disallowed on `/library` packs.
   - **From a non-Git directory (or local-only remote):**
     `vericrate init` refuses to fabricate placeholder URLs or all-zero commit SHAs. Pass `--repo-url` and `--commit-sha` explicitly:
     ```bash
     vericrate init /path/to/your-lean-repo --kind registry --slug <slug> \
       --repo-url https://github.com/<owner>/<repo> \
       --commit-sha <40-hex-commit-sha> \
       --output registry/<slug>.json
     ```
   - **From a public GitHub URL:**
     ```bash
     vericrate init https://github.com/<owner>/<repo> --kind registry --slug <slug> --output registry/<slug>.json
     ```
     *(Note: GitHub URL mode queries metadata via the GitHub API without cloning the repository locally, so local static `check lean` metrics and `formalization.yaml` `v0.4` fields are only absorbed in local checkout mode; passing `--receipt` in GitHub URL mode still cryptographically self-checks the receipt and OIDC 4-tuple, and PR CI always runs full remote shallow static `check lean` + OIDC cross-checks on the pinned commit.)*
   - **Repositories without an auto-detected OSI `LICENSE` file:**
     `vericrate init --kind registry` refuses to fabricate a default license or trust `formalization.yaml` without a `LICENSE` file. Add an OSI `LICENSE` file or pass `--license <SPDX>` (e.g., `--license MIT` or `--license Apache-2.0`) explicitly (conflicting `--license` values against a detected OSI `LICENSE` file are rejected fail-closed).

3. **Review and enrich `registry/<slug>.json`:**
   Update `title`, `summary`, `author` (optional `orcid`), `license`, `verification` (`tier_reached`, `toolchain`, `checks`, `metrics`), `public_spec`, `tags`, and optional `repository.tag`, `repository.statement_path`, or `external_refs` (Zenodo DOI, arXiv IDs, Palomar ID/URL).

4. **Validate and canonically re-seal `bundle_sha256`:**
   ```bash
   vericrate registry seal registry/<slug>.json
   ```
   Use `--dry-run` to preview the digest without writing, or `--check` to verify the existing digest fail-closed.

5. **(Optional for external single-file PRs; required for `main` sync)** Rebuild the catalog and atomically sync both offline fallback snapshots:
   ```bash
   vericrate build-catalog --root . --out tmp/ci-catalog --sync-fallbacks
   ```
   External single-file `/registry` PRs do not need to commit regenerated fallback catalogs: PR CI validates every live record and pack via a temporary `build-catalog` run, and maintainers sync both `packages/mcp/catalog.fallback.json` and `plugins/vericrate/scripts/catalog.fallback.json` on `main`. *(If a PR does modify either fallback file, PR CI strictly enforces full semantic and byte parity.)* `--sync-fallbacks` verifies every record and pack, enforces public-only isolation (refusing with 0 bytes written if extra pack directories, an empty 0-item catalog, gated items, paid/non-free items with `pricing.mode != "free"`, `price_usd != 0`, or `checkout_url`, signing keys, sequence numbers, non-default URLs, or symlinks/junctions are present), and atomically writes identical UTF-8 LF bytes to both `packages/mcp/catalog.fallback.json` and `plugins/vericrate/scripts/catalog.fallback.json`.

6. **Verify locally and open a Pull Request** (see [Local Verification](#3-local-verification-before-opening-a-pr)).
   Every PR touching `registry/<slug>.json` is automatically verified in read-only CI (`.github/workflows/pr-submission-verify.yml`, `pull_request` + `contents: read`) via `pr_verifier --verify-remote`: safe shallow checkout of the exact 40-hex `commit_sha` with hooks/fsmonitor/submodules/symlinks disabled and zero Lean code execution, static `check lean` metric/LICENSE cross-checking, unattested Tier 2 rejection, signer workflow file verification, and trustless GitHub OIDC Sigstore bundle & Attestations API verification whenever `oidc_attested: true` is declared.
   If you prefer an issue-based Tier 1 intake first, use the **`[Registry Spec]`** issue form under `.github/ISSUE_TEMPLATE/`; once a maintainer applies the `intake-approved` label (or triggers `workflow_dispatch`), `.github/workflows/registry-issue-intake.yml` safely parses the issue from `GITHUB_EVENT_PATH` / inputs, runs Tier 1 static `check lean` checks, generates & seals `registry/<slug>.json`, syncs both fallback catalogs, and opens a verified PR automatically. *(For Tier 2 kernel & OIDC absorption, use `vericrate init --receipt` via the PR flow above or the maintainer CLI `python -m vericrate_cli.issue_intake --receipt <tier2-receipt.json>`.)*

---

## 2. Submitting a `/library` AI Agent Pack

### Requirements

- Placed under `packs/<slug>/` where directory name matches `vericrate.json` `id`.
- Must pass the mandatory **Tier 0 Safety Gate** (`permissions.secrets_access: false`, extension allowlist, zero hidden Unicode/bidi controls, zero prompt-injection triggers, AST blocker for RCE/reflection/undeclared network/`.env` access) and **Tier 1 deterministic `verify.py --self-test`** (pure Python stdlib, passing and failing fixtures under `examples/`). Community packs only need to implement `verify.py --self-test` (positional malformed-JSON CLI testing applies only to the 12 official seed packs) and may include optional YAML frontmatter in `SKILL.md`.
- Community packs in any language are welcome (set BCP-47 tags in `languages`, e.g. `["en"]`, `["ko"]`, `["ja"]`, `["de"]`, `["es"]`).
- All public open-core submissions must have `payload.gated: false`.

### Step-by-Step Workflow

1. **Create `packs/<slug>/` with `SKILL.md`, `verify.py`, and `examples/pass_*` / `examples/fail_*` fixtures.**
2. **Generate a starter pack manifest (`packs/<slug>/vericrate.json`):**
   ```bash
   vericrate init packs/<slug> --kind pack
   ```
3. **Run Tier 0 + Tier 1 checks and seal `bundle_sha256`:**
   ```bash
   vericrate check pack packs/<slug> --update-hash --json
   ```
4. **(Optional for external single-file PRs; required for `main` sync)** Rebuild the catalog and sync both offline fallback snapshots:
   ```bash
   vericrate build-catalog --root . --out tmp/ci-catalog --sync-fallbacks
   ```
   External `/library` PRs may omit regenerated fallback catalogs and let PR CI validate the live repository via temporary `build-catalog`; maintainers sync both fallback files on `main`.
5. **Verify locally and open a Pull Request** (or start via the **`[Pack Submission]`** / **`[Wanted Pack]`** issue forms).

---

## 3. Local Verification Before Opening a PR

Run these contributor-safe checks from the repository root before submitting your PR *(maintainers additionally run `scripts/vc_audit.py` during release/governance review)*:

```bash
# 1. Verify your record seal (for /registry) or Tier 0+1 pack checks (for /library)
PYTHONPATH=packages/cli python -m vericrate_cli registry seal registry/<slug>.json --check --json
# or for /library packs:
# PYTHONPATH=packages/cli python -m vericrate_cli check pack packs/<slug> --json

# 2. Validate live catalog build (add --sync-fallbacks only if you also want to refresh both committed offline fallback snapshots)
PYTHONPATH=packages/cli python -m vericrate_cli build-catalog --root . --out tmp/ci-catalog

# 3. PR submission verifier on your changed file(s) (add --verify-remote to also run safe remote static check lean & OIDC cross-checks)
PYTHONPATH=packages/cli python -m vericrate_cli.pr_verifier \
  --repo-root . \
  --changed-file registry/<slug>.json

# 4. Python unit & integration tests
# Note: tests/test_vc_audit.py enforces strict local fallback-catalog parity and only relaxes
# that live parity check inside GitHub Actions pull_request CI (GITHUB_ACTIONS=true + GITHUB_EVENT_NAME=pull_request).
# - If you omitted --sync-fallbacks for a clean single-file PR, run the targeted contributor test modules
#   (include `tests` on PYTHONPATH so shared test helpers resolve; on Windows PowerShell use `;` instead of `:`):
PYTHONPATH=packages/cli:tests python -m unittest \
  tests.test_registry_record \
  tests.test_pack_checker \
  tests.test_schema_and_yaml \
  tests.test_antigravity_plugin \
  tests.test_adversarial_security -v
# - Or run the full discovery suite after syncing fallbacks (revert both catalog.fallback.json files before committing if submitting a single-file PR):
# PYTHONPATH=packages/cli python -m unittest discover -s tests -v

# 5. Node MCP discovery server & guard tests (point VERICRATE_CI_CATALOG_PATH to your fresh tmp catalog if fallbacks are unsynced)
VERICRATE_CI_CATALOG_PATH=tmp/ci-catalog/catalog.json node --test tests/test_mcp_server.mjs
node --test tests/test_agent_guard.mjs
```

---

## 4. Policies & Boundaries

- **Zero Pay-to-Win:** Verification criteria are deterministic, reproducible, and identical for every submission.
- **Public Open-Core Scope:** Do not include secrets, tokens, `.env` files, private credentials, or gated payloads in PRs. Keep `docs/` limited to the normative [`docs/CANONICALIZATION.md`](docs/CANONICALIZATION.md) specification.
- **Factual Attribution & Independence:** Keep claims factual and verifiable. Do not imply official affiliation with or endorsement by any university, company, or external registry.
- **License:** By submitting a pull request to this repository, you agree that your contribution is licensed under the repository's [MIT License](LICENSE).
