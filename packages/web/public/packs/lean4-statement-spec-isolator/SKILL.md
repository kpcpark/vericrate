# Lean 4 Statement.lean Spec Isolator & Axiom Guard (`lean4-statement-spec-isolator`)

> **EN:** Separate formal specifications from proof implementations so human referees only need to audit a compact, Mathlib-only, SHA-256-pinned `*Statement.lean` file.
> **KO:** Lean 4 형식화 저장소에서 정리 명세(`*Statement.lean`)를 증명 코드와 완전히 격리하고, Mathlib 전용 임포트·SHA-256 리뷰 가이드 고정·비표준 공리 차단을 강제합니다.

## Mandatory Isolation Rules

1. **Proof-Free `*Statement.lean`:** Import ONLY `Mathlib`, `Std`, `Init`, or `Batteries`. Never include `:= by` tactic blocks, `sorry`, or proof-module imports inside `*Statement.lean`.
2. **Zero Trust-Boundary Escapes:** Reject `sorry`, custom `axiom`, `native_decide`, `unsafe`, `@[implemented_by]`, `@[extern]`, `@[csimp]`, `IO.`, and `run_cmd` across exported proof modules.
3. **SHA-256 Review Guide Pinning:** Record the exact 64-hex SHA-256 digest of `*Statement.lean` (LF-normalized) inside `REVIEW_GUIDE.md` so reviewers verify spec immutability in one command.
4. **Deterministic Pre-Flight:** Run `python verify.py <spec_bundle.json>` (or `vericrate check lean <repo-dir>`) before tagging any public release.
