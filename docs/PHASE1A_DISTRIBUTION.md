# VeriCrate Phase 1A — Distribution & Free Inbound Magnets Checklist

> **Release:** `v0.3.2` (Live) | **Live Site:** https://vericrate.pages.dev | **Repository:** https://github.com/kpcpark/vericrate

---

## 1. Distribution Channels & Readiness Checklist

| Channel | Artifact / Entrypoint | Live / Automated Status (`v0.3.2` live across all channels) | Remaining Manual Auth / Click |
| :--- | :--- | :--- | :--- |
| **Hosted Web & Catalog** | https://vericrate.pages.dev (`/catalog.json`, `/og-card.png`, `/llms.txt`) | Live on Cloudflare Pages (`vericrate-cli/0.3.2`, 41 items matching `packages/mcp/catalog.fallback.json` semantically; `/og-card.png` HTTP `200`, `image/png`, `1200×630`, `247,591` bytes with `v0.3.2` badge) | None (live & verified `2026-12-24 UTC`) |
| **GitHub Action (5-Mode)** | [`action.yml`](../action.yml) (`uses: kpcpark/vericrate@v0.3.2`) | Live on GitHub Action Marketplace (https://github.com/marketplace/actions/vericrate-3-in-1-pre-flight-gate, `v0.3.2` live — adds Lean 4.35+ `leanexport` + `leanchecker --from-export` replay mitigating `#17082` & `#16690`); tested in CI across `pack`, `citations`, `lean`, `lean-kernel`, `semantic` | None (`v0.3.2` live on Marketplace) |
| **GitHub Release (`v0.3.2`)** | [`.github/workflows/release.yml`](../.github/workflows/release.yml) | Live (https://github.com/kpcpark/vericrate/releases/tag/v0.3.2 — 5 release assets: 4 verified package archives + flat `SHA256SUMS.txt`, automated via `GITHUB_TOKEN`) | None (live & automated) |
| **PyPI (`vericrate`)** | [`packages/cli/pyproject.toml`](../packages/cli/pyproject.toml) | Live (`vericrate==0.3.2` on https://pypi.org/project/vericrate/0.3.2/ via zero-secret PyPI OIDC Trusted Publishing; clean `%TEMP%` `uvx --refresh vericrate` add → `verify.py --self-test` → `vericrate verify --dest .` → remove verified) | None (OIDC Trusted Publishing live) |
| **npm (`vericrate` & `@vericrate/mcp`)** | [`packages/cli/package.json`](../packages/cli/package.json), [`packages/mcp/package.json`](../packages/mcp/package.json) | Live (`vericrate@0.3.2` & `@vericrate/mcp@0.3.2` via npm OIDC + SLSA provenance; clean `%TEMP%` `npx -y vericrate@0.3.2` & `npx -y @vericrate/mcp@0.3.2` 3-tool live smoke verified) | None (OIDC + SLSA provenance live) |
| **Official MCP Registry** | [`server.json`](../server.json) (`io.github.kpcpark/vericrate`) | Live (`io.github.kpcpark/vericrate` `0.3.2`, schema-aligned `2025-12-11/server.schema.json`, published via GitHub OIDC after `publish-npm`) | None (GitHub OIDC live) |
| **Glama MCP Directory** | [`glama.json`](../glama.json) | Live & verified (https://glama.ai/mcp/servers/kpcpark/vericrate — HTTP `200`, maintainer `kpcpark` verified by Glama, all 3 tools synced) | None (claimed & verified) |
| **Smithery MCP Directory** | [`smithery.yaml`](../smithery.yaml) | Legacy `stdio` manifest retained in-repo (`@vericrate/mcp` + `--catalog-url`) | N/A — Smithery (now part of Arcade) discontinued its self-serve MCP Proxy, accounts, API, and `/new` server submission flow on `2026-10-31` |

---

## 2. Drop-In 1-Step GitHub Action Snippet (Any External Repo)

```yaml
name: VeriCrate Pre-Flight Gate
on: [push, pull_request]
permissions:
  contents: read
jobs:
  vericrate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: kpcpark/vericrate@v0.3.2
        with:
          mode: lean # pack | citations | lean | lean-kernel | semantic
          target: .
```

Outputs exposed to downstream steps on `@v0.3.2`: `ok`, `tier-reached`, `bundle-sha256`, `receipt-json`, `receipt-path`, `receipt-file-sha256`, `receipt-digest-sha256`, `toolchain-sha256`, and `bound-receipt-digest-sha256` (plus an audit summary in `$GITHUB_STEP_SUMMARY`, Lake `srcDir` resolution, Palomar `formalization.yaml` `v0.4` validation, opt-in `allow-meta-scripts` isolation, Lean 4.35+ `leanexport` + `leanchecker --from-export` replay, `require-lean4checker`, `lean4checker-fresh` (`auto` | `always` | `never`), `metrics.src_dirs`, `metrics.audited_modules`, `metrics.transitive_fresh_replay`, and the extended OIDC provenance summary).

### 2.1 Tier 2 Lean 4 Kernel + GitHub OIDC Attestation Workflow

For Lean 4 repositories (including Lake projects with `srcDir` in `lakefile.toml` or `lakefile.lean`), pair `mode: lean-kernel` with `actions/attest-build-provenance@v2` and verify cryptographically via `gh attestation verify`. See the runnable 0-Mathlib fixture in [`examples/lean-tier2-showcase/`](../examples/lean-tier2-showcase/) and the SHA-pinned live reference workflow [`.github/workflows/tier2-oidc-showcase.yml`](../.github/workflows/tier2-oidc-showcase.yml). In OIDC-privileged jobs (`id-token: write`, `attestations: write`), pin `kpcpark/vericrate@<commit-sha>` (or release tag `@v0.3.2`) instead of mutable `@main`, and pin + checksum-verify `elan-init.sh` before running `sh`:

```yaml
name: VeriCrate Tier 2 Lean 4 & OIDC Provenance
on: [push, pull_request, workflow_dispatch]
permissions:
  contents: read
jobs:
  lean-tier2-oidc:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
      attestations: write
    steps:
      - uses: actions/checkout@v4 # pin to a commit SHA in production OIDC jobs
      - name: Install elan (SHA + checksum pinned) & build Lean 4 project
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
          elan toolchain install "$(tr -d '\r\n' < lean-toolchain)"
          lake build
      - name: Run VeriCrate Tier 2 lean-kernel gate
        id: vericrate
        uses: kpcpark/vericrate@v0.3.2 # pin to a commit SHA in production OIDC jobs
        with:
          mode: lean-kernel
          target: .
          receipt-out: artifacts/tier2-lean-kernel-receipt.json
      - name: Attest Tier 2 receipt via GitHub OIDC
        if: github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository
        uses: actions/attest-build-provenance@v2 # pin to a commit SHA in production OIDC jobs
        with:
          subject-path: ${{ steps.vericrate.outputs.receipt-path }}
      - name: Verify live OIDC attestation
        if: github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository
        env:
          GH_TOKEN: ${{ github.token }}
          RECEIPT_PATH: ${{ steps.vericrate.outputs.receipt-path }}
          REPO_NAME: ${{ github.repository }}
          SIGNER_WORKFLOW: ${{ github.repository }}/.github/workflows/tier2-oidc-showcase.yml # match this workflow's filename
        run: |
          set -euo pipefail
          gh attestation verify "$RECEIPT_PATH" \
            --repo "$REPO_NAME" \
            --signer-workflow "$SIGNER_WORKFLOW" \
            --predicate-type https://slsa.dev/provenance/v1 \
            --deny-self-hosted-runners
```

> **Propagation retry note:** Because newly minted GitHub OIDC attestations can take a few seconds to become queryable via the GitHub API, wrap `gh attestation verify` in a short retry loop (e.g., 5 attempts × 5s) as implemented in [`.github/workflows/tier2-oidc-showcase.yml`](../.github/workflows/tier2-oidc-showcase.yml).

---

## 3. Ready-to-Paste Verification Badge Table — 29 Public MIT `/registry` Repos

> **Rollout Status (`2026-12-23`):** **29/29** public MIT repositories live-verified on `main` (`29/29` exact VeriCrate badge Markdown present in `README.md` + `29/29` `/badge/<slug>.svg` endpoints returning HTTP `200`). Re-runnable idempotently via [`scripts/rollout_registry_badges.py`](../scripts/rollout_registry_badges.py).

Every badge below links directly to its immutable commit-SHA-pinned Verification Receipt on `https://vericrate.pages.dev/registry/<slug>`. Paste the Markdown cell into the top badge row of each repository's `README.md`.

| # | Repository | Tier | Pinned SHA | Palomar ID | Ready-to-Paste README Badge Markdown |
| :---: | :--- | :---: | :---: | :--- | :--- |
| 1 | [`kpcpark/amc-tseitin-threshold`](https://github.com/kpcpark/amc-tseitin-threshold) | Tier 1 | `2adc1085` | — | `[![VeriCrate](https://vericrate.pages.dev/badge/amc-tseitin-threshold.svg)](https://vericrate.pages.dev/registry/amc-tseitin-threshold)` |
| 2 | [`kpcpark/aprile-xd-disproof`](https://github.com/kpcpark/aprile-xd-disproof) | Tier 1 | `0cb6797d` | — | `[![VeriCrate](https://vericrate.pages.dev/badge/aprile-xd-disproof.svg)](https://vericrate.pages.dev/registry/aprile-xd-disproof)` |
| 3 | [`kpcpark/audited-delegated-play`](https://github.com/kpcpark/audited-delegated-play) | Tier 2 | `57f50846` | — | `[![VeriCrate](https://vericrate.pages.dev/badge/audited-delegated-play.svg)](https://vericrate.pages.dev/registry/audited-delegated-play)` |
| 4 | [`kpcpark/audited-multitask-contracts`](https://github.com/kpcpark/audited-multitask-contracts) | Tier 2 | `ef202c83` | `PALOMAR-2026-12-14-000052` | `[![VeriCrate](https://vericrate.pages.dev/badge/audited-multitask-contracts.svg)](https://vericrate.pages.dev/registry/audited-multitask-contracts)` |
| 5 | [`kpcpark/audited-persuasive-calibration`](https://github.com/kpcpark/audited-persuasive-calibration) | Tier 2 | `95a1bcb0` | — | `[![VeriCrate](https://vericrate.pages.dev/badge/audited-persuasive-calibration.svg)](https://vericrate.pages.dev/registry/audited-persuasive-calibration)` |
| 6 | [`kpcpark/big-descents-real-rooted`](https://github.com/kpcpark/big-descents-real-rooted) | Tier 2 | `bfe4cde4` | `PALOMAR-2026-12-15-000054` | `[![VeriCrate](https://vericrate.pages.dev/badge/big-descents-real-rooted.svg)](https://vericrate.pages.dev/registry/big-descents-real-rooted)` |
| 7 | [`kpcpark/bipartite-choice-threshold`](https://github.com/kpcpark/bipartite-choice-threshold) | Tier 2 | `b9f1a6c6` | — | `[![VeriCrate](https://vericrate.pages.dev/badge/bipartite-choice-threshold.svg)](https://vericrate.pages.dev/registry/bipartite-choice-threshold)` |
| 8 | [`kpcpark/collusion-resistant-authorization`](https://github.com/kpcpark/collusion-resistant-authorization) | Tier 2 | `6041a1b0` | `PALOMAR-2026-12-20-000062` | `[![VeriCrate](https://vericrate.pages.dev/badge/collusion-resistant-authorization.svg)](https://vericrate.pages.dev/registry/collusion-resistant-authorization)` |
| 9 | [`kpcpark/coloring-channel-capacity`](https://github.com/kpcpark/coloring-channel-capacity) | Tier 2 | `0bd40f3b` | — | `[![VeriCrate](https://vericrate.pages.dev/badge/coloring-channel-capacity.svg)](https://vericrate.pages.dev/registry/coloring-channel-capacity)` |
| 10 | [`kpcpark/cutwidth-twin-cover`](https://github.com/kpcpark/cutwidth-twin-cover) | Tier 2 | `7298d4f5` | — | `[![VeriCrate](https://vericrate.pages.dev/badge/cutwidth-twin-cover.svg)](https://vericrate.pages.dev/registry/cutwidth-twin-cover)` |
| 11 | [`kpcpark/dn-odd-lp`](https://github.com/kpcpark/dn-odd-lp) | Tier 1 | `98f53bc6` | — | `[![VeriCrate](https://vericrate.pages.dev/badge/dn-odd-lp.svg)](https://vericrate.pages.dev/registry/dn-odd-lp)` |
| 12 | [`kpcpark/fault-tolerant-oversight`](https://github.com/kpcpark/fault-tolerant-oversight) | Tier 2 | `a73c45ec` | `PALOMAR-2026-12-14-000002` | `[![VeriCrate](https://vericrate.pages.dev/badge/fault-tolerant-oversight.svg)](https://vericrate.pages.dev/registry/fault-tolerant-oversight)` |
| 13 | [`kpcpark/infinite-energy-np`](https://github.com/kpcpark/infinite-energy-np) | Tier 2 | `46f0a326` | — | `[![VeriCrate](https://vericrate.pages.dev/badge/infinite-energy-np.svg)](https://vericrate.pages.dev/registry/infinite-energy-np)` |
| 14 | [`kpcpark/interval-edge-coloring-span`](https://github.com/kpcpark/interval-edge-coloring-span) | Tier 2 | `7731e321` | — | `[![VeriCrate](https://vericrate.pages.dev/badge/interval-edge-coloring-span.svg)](https://vericrate.pages.dev/registry/interval-edge-coloring-span)` |
| 15 | [`kpcpark/iterated-layerings-bfs`](https://github.com/kpcpark/iterated-layerings-bfs) | Tier 2 | `868beec3` | — | `[![VeriCrate](https://vericrate.pages.dev/badge/iterated-layerings-bfs.svg)](https://vericrate.pages.dev/registry/iterated-layerings-bfs)` |
| 16 | [`kpcpark/lifted-treewidth`](https://github.com/kpcpark/lifted-treewidth) | Tier 2 | `c5e22e0b` | — | `[![VeriCrate](https://vericrate.pages.dev/badge/lifted-treewidth.svg)](https://vericrate.pages.dev/registry/lifted-treewidth)` |
| 17 | [`kpcpark/low-depth-tfnp`](https://github.com/kpcpark/low-depth-tfnp) | Tier 2 | `34be1402` | `PALOMAR-2026-12-20-000059` | `[![VeriCrate](https://vericrate.pages.dev/badge/low-depth-tfnp.svg)](https://vericrate.pages.dev/registry/low-depth-tfnp)` |
| 18 | [`kpcpark/multislope-ski-rental`](https://github.com/kpcpark/multislope-ski-rental) | Tier 2 | `9029075a` | `PALOMAR-2026-12-14-000044` | `[![VeriCrate](https://vericrate.pages.dev/badge/multislope-ski-rental.svg)](https://vericrate.pages.dev/registry/multislope-ski-rental)` |
| 19 | [`kpcpark/permutahedra-132213-real-rooted`](https://github.com/kpcpark/permutahedra-132213-real-rooted) | Tier 2 | `48fb4577` | — | `[![VeriCrate](https://vericrate.pages.dev/badge/permutahedra-132213-real-rooted.svg)](https://vericrate.pages.dev/registry/permutahedra-132213-real-rooted)` |
| 20 | [`kpcpark/pm-scheme-eigenvalues`](https://github.com/kpcpark/pm-scheme-eigenvalues) | Tier 1 | `d881f241` | — | `[![VeriCrate](https://vericrate.pages.dev/badge/pm-scheme-eigenvalues.svg)](https://vericrate.pages.dev/registry/pm-scheme-eigenvalues)` |
| 21 | [`kpcpark/power-down-scheduling`](https://github.com/kpcpark/power-down-scheduling) | Tier 2 | `1082cd07` | — | `[![VeriCrate](https://vericrate.pages.dev/badge/power-down-scheduling.svg)](https://vericrate.pages.dev/registry/power-down-scheduling)` |
| 22 | [`kpcpark/preorder-filter-polytopes`](https://github.com/kpcpark/preorder-filter-polytopes) | Tier 2 | `e3a19db5` | — | `[![VeriCrate](https://vericrate.pages.dev/badge/preorder-filter-polytopes.svg)](https://vericrate.pages.dev/registry/preorder-filter-polytopes)` |
| 23 | [`kpcpark/putinar-degree-bounds`](https://github.com/kpcpark/putinar-degree-bounds) | Tier 2 | `79cf6231` | `PALOMAR-2026-12-18-000002` | `[![VeriCrate](https://vericrate.pages.dev/badge/putinar-degree-bounds.svg)](https://vericrate.pages.dev/registry/putinar-degree-bounds)` |
| 24 | [`kpcpark/refresh-cot-transformers`](https://github.com/kpcpark/refresh-cot-transformers) | Tier 2 | `33df79b7` | — | `[![VeriCrate](https://vericrate.pages.dev/badge/refresh-cot-transformers.svg)](https://vericrate.pages.dev/registry/refresh-cot-transformers)` |
| 25 | [`kpcpark/selective-eval-certification`](https://github.com/kpcpark/selective-eval-certification) | Tier 2 | `3bdf07fc` | — | `[![VeriCrate](https://vericrate.pages.dev/badge/selective-eval-certification.svg)](https://vericrate.pages.dev/registry/selective-eval-certification)` |
| 26 | [`kpcpark/two-cnf-amo-lower-bound`](https://github.com/kpcpark/two-cnf-amo-lower-bound) | Tier 1 | `57ac317f` | — | `[![VeriCrate](https://vericrate.pages.dev/badge/two-cnf-amo-lower-bound.svg)](https://vericrate.pages.dev/registry/two-cnf-amo-lower-bound)` |
| 27 | [`kpcpark/unbounded-fanin-divalg`](https://github.com/kpcpark/unbounded-fanin-divalg) | Tier 1 | `d69df40f` | — | `[![VeriCrate](https://vericrate.pages.dev/badge/unbounded-fanin-divalg.svg)](https://vericrate.pages.dev/registry/unbounded-fanin-divalg)` |
| 28 | [`kpcpark/unbounded-fanin-m2`](https://github.com/kpcpark/unbounded-fanin-m2) | Tier 1 | `a41c134d` | — | `[![VeriCrate](https://vericrate.pages.dev/badge/unbounded-fanin-m2.svg)](https://vericrate.pages.dev/registry/unbounded-fanin-m2)` |
| 29 | [`kpcpark/zero-one-xc-nonadditivity`](https://github.com/kpcpark/zero-one-xc-nonadditivity) | Tier 1 | `7f04d10e` | — | `[![VeriCrate](https://vericrate.pages.dev/badge/zero-one-xc-nonadditivity.svg)](https://vericrate.pages.dev/registry/zero-one-xc-nonadditivity)` |
