# VeriCrate Tier 2 Lean 4 + GitHub OIDC Showcase (`examples/lean-tier2-showcase`)

A lightweight, **0-Mathlib** Lean 4 fixture (`leanprover/lean4:v4.36.0`) built to demonstrate and continuously test VeriCrate's **Tier 2 kernel verification + GitHub OIDC build provenance** pipeline in seconds.

## Layout (`srcDir = "src"`)

```text
examples/lean-tier2-showcase/
├── lean-toolchain                  # Pins leanprover/lean4:v4.36.0
├── lakefile.toml                   # Declares srcDir = "src" and Tier2Showcase library (0 dependencies)
├── lake-manifest.json              # Locked empty dependency manifest
├── formalization.yaml              # Palomar-compatible metadata (relationship: exact)
├── REVIEW_GUIDE.md                 # Pinned SHA-256 for proof-free Statement.lean
└── src/
    ├── Tier2Showcase.lean          # Root library module
    └── Tier2Showcase/
        ├── Statement.lean          # Proof-free Prop specifications (0 tactics, 0 Mathlib)
        └── Proof.lean              # 4 verified theorems (0 sorry, standard axioms only)
```

## Run Locally

```bash
# Build with Lake
cd examples/lean-tier2-showcase
lake build

# Run Tier 1 static pre-flight + Tier 2 kernel & axiom audit from the monorepo root
# (Or run directly via `uvx vericrate` on v0.3.2)
cd ../..
PYTHONPATH=packages/cli python3 -m vericrate_cli check lean examples/lean-tier2-showcase
PYTHONPATH=packages/cli python3 -m vericrate_cli check lean-kernel examples/lean-tier2-showcase --receipt-out tier2-lean-kernel-receipt.json
```

## Live CI + GitHub OIDC Attestation

Executed automatically by [`.github/workflows/tier2-oidc-showcase.yml`](../../.github/workflows/tier2-oidc-showcase.yml):

1. Installs `elan` and the pinned `lean-toolchain`, then runs `lake build`.
2. Runs VeriCrate `lean-kernel` mode (`action.yml`) to verify Tier 1 pre-flight, `lake build`, Lean 4.35+ `lake env leanexport` + `lake env leanchecker --from-export` fresh-environment kernel replay (`lake-env-leanchecker-export`, `transitive_fresh_replay: true`), and `#print axioms` strictly within `propext`, `Classical.choice`, `Quot.sound`, writing `tier2-lean-kernel-receipt.json`.
3. Signs `tier2-lean-kernel-receipt.json` via `actions/attest-build-provenance@v2` (GitHub OIDC / Sigstore).
4. Verifies the live cryptographic attestation with `gh attestation verify` and uploads the receipt as a workflow artifact for independent third-party verification.
