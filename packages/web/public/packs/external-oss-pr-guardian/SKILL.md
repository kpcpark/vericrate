# External OSS PR Discipline & Claim-Scope Guardian (`external-oss-pr-guardian`)

> **EN:** Operational playbook and deterministic verifier for high-trust external open-source PRs—enforcing minimal scoped diffs, clean artifact hygiene, honest Local-vs-CI verification, and Claim-Scope Fidelity.
> **KO:** 외부 오픈소스 PR 제출 전 변경 범위 통제, 불필요 아티팩트 및 로컬 경로·토큰 차단, 로컬/CI 검증 구분, 주장-근거 일치(Claim-Scope Fidelity)를 기계적으로 점검하는 실무 매뉴얼입니다.

## 1. When to Apply / 적용 대상

- **EN:** Apply before opening or updating any external pull request to upstream open-source repositories (Mathlib / Lean 4, Python, TypeScript, Rust/Go, or docs/CI repos) where maintainer bandwidth and review trust are critical.
- **KO:** Mathlib/Lean 4, Python, TypeScript 등 외부 업스트림 오픈소스 저장소에 PR을 생성·갱신하기 직전에 항상 적용합니다.

## 2. Supported Input Formats / 지원 입력 형식

1. **JSON PR Audit Payload (`.json`):** Structured audit snapshot with `changed_files[]`, `allowed_prefixes[]`, `max_files`, optional `max_diff_lines`/`diff_stats`/`pr_intent`, `verification_log[]`, `pr_title`, `pr_description`, `claims[]`, plus optional `diff_snippet`, `head_branch`, `force_push`, `co_authored_by`.
2. **Markdown PR Description & Checklist (`.md`):** Standard GitHub PR body containing `## Summary` / `## Motivation`, `## Changed Files`, `## Verification` / `## Test Plan`, and optional YAML-style frontmatter (`max_files`, `max_diff_lines`, `allowed_prefixes`, `pr_intent`, `head_branch`, `force_push`).

## 3. Step-by-Step PR Hygiene Protocol / 단계별 PR 위생 프로토콜

1. **Minimal Scoped Diff (최소 범위 Diff):** Keep every path in `changed_files[]` inside `allowed_prefixes[]`, stay within `max_files` (default `12`) and `max_diff_lines` (default `600`; `300` for `docs`/`chore`, `250` for `hotfix`, `120` for `typo`), and avoid unprompted refactors or unrelated lockfile churn.
2. **Zero Stray or Debug Artifacts (임시·디버그 파일 제로):** Never stage environment dotfiles (`.env`, `.env.local`), OS metadata (`.DS_Store`, `Thumbs.db`), editor configs (`.vscode/`), backup files (`*.bak`, `*.orig`), dependency trees (`node_modules/`), or cache/scratch directories (`__pycache__/`, `scratch/`, `tmp/`).
3. **Zero Hardcoded Local Paths or Tokens (로컬 경로·토큰 원천 차단):** Strip workstation absolute paths (`C:\Users\...`, `/Users/...`, `/home/...`) and any PATs, cloud access keys, bearer tokens, or private-key blocks from PR titles, descriptions, and diff snippets prior to pushing.
4. **Honest Local-vs-CI & Test Evidence (로컬·CI 구분 및 테스트 증빙):** Record concrete commands and exit codes in `verification_log[]` (JSON) or `## Verification` (Markdown). Never state `"CI passed"` or `"all CI green"` unless an executed `ci` entry with `exit_code == 0` (or linked CI workflow run evidence) exists.
5. **Claim-Scope Fidelity & Clean Prose (주장-범위 일치 및 문구 정제):** Bind every claim to `scope_bound` in `{exact, subset, conditional}` and cite an `evidence_file` present in `changed_files[]`. Remove unresolved `TODO`/`FIXME`/`TBD` placeholders and align `Co-authored-by` trailers with repo policy.
6. **Branch & History Hygiene (브랜치·이력 위생):** Open PRs from a dedicated topic branch rather than `main`/`master`, and avoid raw `git push --force` on shared branches (use clean commits or `--force-with-lease` only on private unreviewed branches).

## 4. Failure-Code Self-Repair Loop / 실패 코드 자가 복구 루프

Run the read-only verifier before pushing or opening the PR:
```text
python verify.py <pr_audit.json | pr_body.md>
```
If `"ok": false`, repair each finding and re-run until `"errors": []`:

| Failure Code / Warning | Required Remediation / 조치 방법 |
| --- | --- |
| `forbidden_file_in_diff` | Remove stray/env/cache/backup files from the commit (`git rm --cached` / drop hunk) and keep untracked debug files out of the patch. |
| `out_of_scope_file` / `diff_too_large` / `diff_churn_exceeded` / `intent_scope_mismatch` | Split unrelated edits into a stacked PR or separate issue; narrow the diff to the declared intent and prefix budget. |
| `hardcoded_local_path` / `leaked_credential_pattern` | Replace absolute user paths with repo-relative paths; rotate any exposed token immediately and scrub it from commits before pushing. |
| `false_ci_pass_claim_without_ci_log` | Relabel prose as `"Verified locally; remote CI pending"` unless an actual `ci` run passed with `exit_code == 0`. |
| `missing_verification_log` / `missing_test_verification_evidence` / `missing_pr_motivation` | Add a concise Motivation/Summary section and paste the exact reproducible test or build command with observed pass output. |
| `unresolved_placeholder_prose` / `co_authored_by_mismatch` | Resolve or delete every `TODO`/`FIXME`/`TBD` stub and align `Co-authored-by` trailers with repository contributor rules. |
| `invalid_scope_bound` / `evidence_file_not_in_diff` | Narrow each claim to `exact`, `subset`, or `conditional` and cite a file actually changed in this PR. |
| `force_push_warning` / `branch_hygiene_warning` | Move commits off `main`/`master` onto a topic branch and avoid destructive force-push commands on reviewed branches. |

## 5. PR Body Output Template / PR 본문 출력 템플릿

```markdown
# <Concise scoped title matching one PR intent>

## Summary & Motivation
- Concrete problem fixed or capability added and why it belongs in one focused PR.

## Changed Files
- `path/to/target_file` — minimal scoped change
- `tests/test_target_file` — deterministic regression test

## Verification (Local vs CI)
- Local: `<exact test or build command>` (exit 0, <N> passed)
- CI: Pending upstream workflow run after PR creation

## Claim Scope & Checklist
- Scope: `exact` (applies only to the tested condition above; no unrelated refactors)
- [x] Diff stays within target files and line budget
- [x] Zero stray files, workstation paths, credentials, or placeholder text
```

## 6. Prohibitions / 금지 사항

- **EN:** Never fabricate CI green status, never commit workstation paths or tokens, never bundle opportunistic refactors into an external PR, never leave `TODO`/`FIXME` placeholders in the PR body, never force-push over reviewed upstream history, and never imply official upstream maintainer endorsement.
- **KO:** 실행되지 않은 CI 통과를 허위 기재하지 말고, 로컬 절대 경로·인증 토큰·임시 파일·무관한 리팩터링·미완성 `TODO`/`FIXME` 문구를 PR에 포함하지 않으며, 리뷰 중인 공유 브랜치에 강제 푸시(`--force`)를 수행하지 않습니다.
