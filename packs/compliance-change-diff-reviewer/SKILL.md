# Compliance & SOP Change Diff Impact Reviewer (`compliance-change-diff-reviewer`)

> **EN:** Audit regulatory and internal SOP revisions with verbatim before/after obligation diffs, control mappings, ISO remediation deadlines, and sign-off verification across JSON and Markdown change logs.
> **KO:** 사내 SOP 및 규제 개정안 검토 시 조항별 개정 전/후 원문 대조(Diff), 영향 통제 매핑, ISO 이행 기한, 승인 매트릭스 및 증빙 참조를 JSON·Markdown 형식으로 결정론적으로 검증합니다.

## 1. When to Apply / 적용 시점

- **EN:** Activate whenever reviewing SOP updates, security or privacy policy revisions, regulatory amendments (SOC 2, ISO 27001, GDPR, PIPA), or vendor compliance change notices prior to CAB approval or production rollout.
- **KO:** SOP 개정, 보안·개인정보 정책 변경, 규제(SOC 2·ISO 27001·개인정보보호법 등) 개정 영향도 분석, 변경승인위원회(CAB) 승인 및 배포 전 감사 메모 작성 시 즉시 적용합니다.

## 2. Accepted Input Formats / 지원 입력 형식

1. **JSON Diff Manifest (`.json`):**
   - Required top-level fields: `baseline_version`, `target_version` (distinct), `changes[]`, `signoff_matrix[]`; optional `effective_date` (`YYYY-MM-DD`).
   - Required fields per entry in `changes[]`: `change_id`, `clause_ref` (or `clause_id`), `change_type` (`added`, `modified`, `removed`), `before_text` (`before`), `after_text` (`after`), `impact_direction` (`strictened`, `new_obligation`, `breaking`, `neutral`, `relaxed`), `affected_controls[]`.
   - Governance fields for high-impact changes: `owner_role` (`owner`), `remediation_due` (`due_date`), and explicit `sign_off` / `evidence_ref` (with `signoff_matrix[]` role coverage).
2. **Markdown Policy Change Log (`.md`):**
   - Top metadata bullets: `Baseline Version`, `Target Version`, optional `Effective Date`.
   - Per-change `###` sections (or a `## Changes` table) declaring `Change ID`, `Clause ID`, `Change Type`, `Impact` (`Direction`), `Before`, `After`, `Affected Controls`, `Owner`, `Due Date`, `Sign-off`, `Evidence Ref`, plus optional `## Sign-off Matrix` table or bullet list.

```markdown
### CHG-1: Section 4.1 — MFA Policy Update
- **Change ID:** CHG-1
- **Clause ID:** Section 4.1
- **Change Type:** modified
- **Impact:** strictened
- **Before:** Privileged admins may use SMS or TOTP MFA.
- **After:** Privileged admins shall enforce FIDO2 hardware keys.
- **Affected Controls:** IAM-04, SOC2-CC6.1
- **Owner:** Security Lead
- **Due Date:** 2027-04-15
- **Sign-off:** Security Lead (approved)
- **Evidence Ref:** CAB-2027-108
```

## 3. Step-by-Step Compliance Diff Protocol / 단계별 검증 프로토콜

1. **Pin Version Bounds (버전 경계 고정):** Record non-empty, distinct `baseline_version` and `target_version` (and a valid ISO `effective_date` when announced).
2. **Enforce Unique Clause Deltas (조항 중복 방지):** Assign a globally unique `change_id` and unique `clause_ref`/`clause_id` to every changed clause; consolidate split edits targeting the same clause into one canonical diff.
3. **Quote Verbatim Before/After Text (원문 대조):**
   - `modified`: both `before_text` and `after_text` MUST be non-empty, non-placeholder, and substantively distinct (whitespace-only edits fail as no-ops).
   - `added`: `after_text` MUST be non-empty. `removed`: `before_text` MUST be non-empty.
4. **Classify Impact Direction & Controls (영향 방향 및 통제 매핑):**
   - **High-Impact (`strictened`, `new_obligation`, `breaking`):** Tightens an SLA/threshold, adds a net-new mandate, or breaks existing workflows — MUST have named non-placeholder `owner`, real ISO `due_date` (`YYYY-MM-DD`), explicit `sign_off` / `evidence_ref`, and matching valid `signoff_matrix` status.
   - **Standard (`neutral`, `relaxed`):** Clarifications or obligation reductions — still require verbatim diffs and concrete `affected_controls[]`; if a `due_date` is provided, it must be valid ISO `YYYY-MM-DD`.
5. **Run Deterministic Verifier (결정론적 검증 실행):** Run `python verify.py <review.json|review.md>` (and `python verify.py --self-test` for health checks) and confirm `"ok": true` before publishing.

## 4. Failure-Code Self-Repair Loop / 실패 코드 자가 수정 루프

When `verify.py` returns `"ok": false`, fix EVERY code listed in `errors[]` and re-run until `errors` is empty:

- `missing_version_bounds` / `identical_baseline_and_target_version` -> Supply distinct, non-placeholder baseline and target version identifiers.
- `*:duplicate_change_id` / `*:duplicate_clause_id:*` -> Deduplicate IDs and merge split edits to the same clause into a single canonical delta.
- `*:modified_requires_distinct_before_and_after` / `*:noop_before_and_after_identical` -> Replace prose summaries or whitespace no-ops with exact differing clause text.
- `*:added_requires_after_text` / `*:removed_requires_before_text` -> Provide the verbatim added or removed obligation text.
- `*:missing_affected_controls` / `*:invalid_affected_control` -> Map real control IDs (e.g. `IR-02`, `SOC2-CC7.4`, `ISO27001-A.8.15`).
- `*:*_missing_owner_role` / `*:owner_missing_from_signoff_matrix:*` -> Assign a concrete accountable role and add a valid status row (`required`/`approved`) in `signoff_matrix`.
- `*:*_invalid_remediation_due` / `invalid_effective_date` -> Replace placeholders (`TBD`, `Q2`) or impossible calendar dates (`2027-02-30`) with valid `YYYY-MM-DD` dates.
- `*:*_missing_sign_off*` / `*:*_invalid_sign_off` / `*:*_invalid_evidence_ref` / `invalid_signoff_matrix_status:*` -> Provide an explicit approver sign-off or CAB/ticket evidence reference and remove `pending`/`rejected` statuses.

## 5. Output Audit Table Template / 감사 출력 테이블 템플릿

Deliver the human-readable review summary in this exact structure alongside the verified `.json` or `.md` artifact:

| Change ID | Clause Ref | Type | Direction | Before -> After Delta | Affected Controls | Owner | Due Date | Sign-off / Evidence |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| CHG-1 | Section 4.3 | modified | strictened | Escalation window 72h -> 24h | IR-02, SOC2-CC7.4 | Security Lead | 2027-01-31 | Security Lead (approved) / CAB-2027-01 |

## 6. Prohibitions / 금지 사항

- **EN:** NEVER issue high-level thematic summaries without verbatim before/after clause diffs; NEVER fabricate sign-offs, placeholder deadlines (`TBD`, `ASAP`), or unverified control IDs; NEVER downgrade `strictened`, `new_obligation`, or `breaking` obligations to `neutral` to evade deadlines; NEVER publish a policy diff memo while `verify.py` returns `"ok": false`.
- **KO:** 조항별 전/후 원문 대조 없는 추상적 요약 금지; 가짜 승인·임시 기한(`TBD`, `추후 확정`)·허위 통제 코드 기입 금지; 이행 기한 회피를 위해 강화·신규·호환성 파괴 의무를 `neutral`로 축소 분류 금지; `verify.py` 검증 통과(`"ok": true`) 전 감사 메모 배포 금지.
