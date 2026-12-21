# Compliance & SOP Change Diff Impact Reviewer (`compliance-change-diff-reviewer`)

> **EN:** Produce auditable SOP and regulatory revision analyses with explicit before/after obligation diffs, control mappings, remediation deadlines, and role-based sign-off coverage.
> **KO:** 사내 SOP·규제 개정안 분석 시 개정 전/후 의무 조항 대조(Diff), 영향받는 통제 항목, 이행 기한, 필수 승인자 매트릭스 누락을 원천 차단합니다.

## Mandatory Rules

1. **Explicit Before/After Obligation Diffs:** Every item in `changes[]` MUST state `change_id`, `clause_ref`, `change_type` (`added`, `modified`, `removed`), `before_text`, `after_text`, `impact_direction` (`strictened`, `neutral`, `relaxed`), and `affected_controls[]`.
2. **Enforce Remediation & Sign-Off for Strictened Obligations:** Any change with `impact_direction == "strictened"` MUST specify a non-empty `owner_role`, an ISO `remediation_due` date (`YYYY-MM-DD`), AND have a matching entry for `owner_role` in `signoff_matrix[]`.
3. **Version Discipline:** `baseline_version` and `target_version` MUST differ and be non-empty.
4. **Verify Deterministically:** Run `python verify.py <diff.json>` and confirm `ok == true` before distributing the impact memo.
