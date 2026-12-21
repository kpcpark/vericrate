---
max_files: 6
max_diff_lines: 150
allowed_prefixes: [src/bounds/, tests/]
pr_intent: bugfix
head_branch: fix/finite-dim-zero-edge
force_push: false
---

# Fix zero-dimension boundary check in finite lower-bound evaluator

## Summary & Motivation
Resolves an off-by-one assertion failure when `dim == 0` is passed to `evaluate_lower_bound` (tracked in https://github.com/example-org/example-repo/issues/42). Scoped strictly to the boundary guard and its deterministic unit tests (+28/-6 lines).

## Changed Files
- `src/bounds/lower_bound.py` — guard `dim == 0` before indexing coefficient array
- `tests/test_lower_bound.py` — add regression cases for `dim == 0` and `dim == 1`

## Verification (Local vs CI)
- Local: `pytest -q tests/test_lower_bound.py` (exit 0, 18 passed, 0 failed)
- CI: Pending upstream GitHub Actions run after PR opens

## Claim Scope & Checklist
- Scope: `exact` — fixes the `dim == 0` edge case in `evaluate_lower_bound`; does not alter asymptotic estimators.
- [x] Diff stays inside declared prefixes and line budget
- [x] Zero stray debug files, workstation paths, credentials, or placeholder text
