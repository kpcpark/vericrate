# Review Guide — VeriCrate Tier 2 Lean 4 Showcase

This minimal 0-Mathlib Lean 4 project separates pure mathematical statements from proof scripts so reviewers can audit definitions independently of tactic proofs.

## Proof-Free Statement Pin

- **Statement file:** `src/Tier2Showcase/Statement.lean`
- **Pinned SHA-256 (LF-normalized):** `0b1175c3707e02b4fecac897035af7d0215ea23aecd8447dc088c54aed86c864`
- **Imports:** Lean 4 core (`Init`) only — zero Mathlib or third-party dependencies.
- **Proofs:** Located strictly in `src/Tier2Showcase/Proof.lean` (`0 sorry`, standard Lean 4 axioms only: `propext`, `Classical.choice`, `Quot.sound`).

## Audited Theorems

| Theorem | Specification | Standard Axioms |
| :--- | :--- | :--- |
| `Tier2Showcase.sumUpTo_succ` | `SumUpToSuccStmt` | *(none)* |
| `Tier2Showcase.sumUpTo_formula` | `SumUpToFormulaStmt` | `propext` |
| `Tier2Showcase.reverse_involutive` | `ReverseInvolutiveStmt` | `propext` |
| `Tier2Showcase.classical_witness` | `ClassicalWitnessStmt` | `propext`, `Classical.choice`, `Quot.sound` |

## Independent Verification

```bash
# 1. Static Tier 1 pre-flight (Statement isolation, REVIEW_GUIDE SHA-256, formalization.yaml)
PYTHONPATH=packages/cli python3 -m vericrate_cli check lean examples/lean-tier2-showcase --json

# 2. Tier 2 Lean 4 kernel build + #print axioms audit
#    (Lake `srcDir` support ships on `main` / next release v0.2.4+; after release, `uvx vericrate` works directly)
PYTHONPATH=packages/cli python3 -m vericrate_cli check lean-kernel examples/lean-tier2-showcase --receipt-out tier2-lean-kernel-receipt.json --json

# 3. Verify a CI-attested receipt via GitHub OIDC / Sigstore
gh attestation verify tier2-lean-kernel-receipt.json \
  --repo kpcpark/vericrate \
  --signer-workflow kpcpark/vericrate/.github/workflows/tier2-oidc-showcase.yml \
  --predicate-type https://slsa.dev/provenance/v1 \
  --deny-self-hosted-runners
```
