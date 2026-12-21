# External OSS PR Discipline & Claim-Scope Guardian (`external-oss-pr-guardian`)

> **EN:** Maintain high-trust external open-source PRs by strictly separating Local vs CI checks, scoping file diffs cleanly, and binding every PR claim to verifiable commands and citations.
> **KO:** 외부 오픈소스 PR 작성 시 로컬 검증과 CI 검증의 명확한 구분, 변경 파일 범위 통제, 주장-근거 일치(Claim-Scope Fidelity)를 기계적으로 점검합니다.

## Mandatory PR Discipline Gates

1. **Strict Local-vs-CI Labeling:** Every entry in `verification_log[]` MUST specify `environment` (`local` or `ci`), `command`, and `exit_code`. Never write `"CI passed"` or `"all CI green"` in `pr_description` unless a `ci` entry with `exit_code == 0` exists.
2. **Stacked-PR Diff Hygiene:** Keep every changed file inside `allowed_prefixes[]` and keep total touched files <= `max_files` (default 12). Never commit `.env`, scratch notes, or unrelated lockfile churn.
3. **Claim-Scope Fidelity:** Every statement in `claims[]` MUST declare `scope_bound` (`exact`, `subset`, `conditional`) and reference at least one concrete `evidence_file` in `changed_files[]`.
4. **Run Before Opening PR:** Execute `python verify.py <pr_audit.json>` and resolve every finding before pushing.
