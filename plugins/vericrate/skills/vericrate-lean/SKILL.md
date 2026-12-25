---
name: vericrate-lean
description: >-
  Audit Lean 4 formalization repositories and Palomar registry submissions with
  VeriCrate static pre-flight (check lean) and Tier 2 kernel replay plus axiom
  verification (check lean-kernel), or inspect and clone commit-pinned MIT
  specs from the VeriCrate /registry. Use when verifying Lean 4 proofs,
  checking axioms or Palomar formalization.yaml v0.4, setting up Tier 2 GitHub
  OIDC attestation, or browsing verified Lean 4 specs.
---

# VeriCrate Lean 4 & Formal Registry Verification

Use this skill to browse verified Lean 4 formalizations via MCP, run static pre-flight or Tier 2 kernel replay checks on local Lean 4 repositories, and configure SHA-pinned GitHub OIDC build provenance.

## 1. Browse & Inspect Verified `/registry` Specs via MCP

1. Call `search_vericrate` with `kind: "registry"` (and optional `query` or `min_tier: 2`) to locate commit-pinned MIT Lean 4 formalizations.
2. Call `get_item_receipt` for a spec `slug` to inspect `repository.commit_sha`, Lean toolchain version, axiom hygiene, Zenodo DOI, and Palomar Registry metadata.
3. Call `get_install_instructions` with `target: "lean4"` for the exact commit-pinned `git clone` + `git checkout` + `uvx vericrate check lean .` command.

## 2. Local Lean 4 Verification (Tier 1 Static vs Tier 2 Kernel)

Always distinguish **Tier 1 static pre-flight** from **Tier 2 live Lean 4 kernel replay**:

```bash
# Tier 1 — Fast static pre-flight (no Mathlib rebuild required)
# Checks sorry/admit, custom axioms, Statement/Proof split, and Palomar formalization.yaml v0.4
uvx vericrate check lean <lean-repo-dir> --json

# Optional: allow isolated non-library scripts/*.lean only when zero lean_lib targets import scripts/
uvx vericrate check lean <lean-repo-dir> --allow-meta-scripts --json

# Tier 2 — Live Lean 4 kernel replay, #print axioms (standard axioms only), and OIDC-ready receipt
# Supports Lean 4.35+ leanexport + leanchecker --from-export and external lean4checker
uvx vericrate check lean-kernel <lean-repo-dir> --receipt-out tier2-receipt.json --json

# Enforce strict fresh empty-environment replay (default is auto; use always + --require-lean4checker for fail-closed CI)
uvx vericrate check lean-kernel <lean-repo-dir> --lean4checker-fresh always --require-lean4checker --receipt-out tier2-receipt.json --json
```

- For specialized Lean 4 repository prep, you can also inspect and mount `lean4-statement-spec-isolator` or `palomar-submission-preflight` from `/library` via `uvx vericrate add <slug> --target antigravity`.

## 3. Tier 2 GitHub OIDC Attestation Hygiene

When helping a user configure GitHub Actions Tier 2 OIDC attestation for a Lean 4 repository:

- Scope `id-token: write` and `attestations: write` to the attesting job (keep top-level `permissions: { contents: read }`).
- Pin third-party actions and `kpcpark/vericrate@<40-hex-commit-sha>` by full commit SHA rather than mutable branches.
- Pair `mode: lean-kernel` (`receipt-out: artifacts/tier2-lean-kernel-receipt.json`) with `actions/attest-build-provenance@v2` (pinned to a full 40-hex commit SHA in production OIDC jobs) and verify with `gh attestation verify` (`--deny-self-hosted-runners`).
- Reference `https://github.com/kpcpark/vericrate` (`examples/lean-tier2-showcase/` for the 0-Mathlib Lean 4 fixture and `.github/workflows/tier2-oidc-showcase.yml` for the complete runnable OIDC workflow).

## 4. Execution Honesty

- Never report **Tier 2** verification as passed unless `uvx vericrate check lean-kernel` actually executed against a built Lean 4 toolchain (`lake`) and returned `ok: true` with `tier_reached: 2`.
- If `lake` or `uvx` is absent locally, run Tier 1 static checks if available (or report the missing toolchain honestly) and label Local vs CI verification scopes explicitly.
