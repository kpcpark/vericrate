# B2B Vendor Security Questionnaire Evidence Mapper (`b2b-vendor-security-triage`)

> **EN:** Answer B2B security questionnaires (SIG Lite, CAIQ, SOC 2) with zero ungrounded attestations by binding every affirmative response to non-expired evidence anchors.
> **KO:** B2B 보안 질의서(SIG Lite·SOC 2·ISO 27001) 응답 시 모든 '예(Yes)' 답변을 유효기간 내 증빙 문서 앵커에 강제 연결하여 허위·근거 없는 확약을 차단합니다.

## Mandatory Verification Rules

1. **Maintain an Explicit Evidence Catalog:** Every document referenced in answers MUST exist in `evidence_catalog[]` with `doc_id`, `title`, and `valid_until` (`YYYY-MM-DD` >= `evaluation_date`).
2. **Zero Unsupported Affirmative Claims:** Every question answered `"yes"` or `"partial"` MUST provide non-empty `evidence_refs[]` containing valid `doc_id`s and exact `section_anchor` citations.
3. **Gap Transparency:** Any `"partial"` or `"no"` answer MUST specify `compensating_control` or set `requires_human_review: true`.
4. **Never Invent Certifications:** If no valid evidence document exists, mark `answer: "unknown"` with `requires_human_review: true`.
5. **Run Deterministically:** Execute `python verify.py <questionnaire.json>` before exporting answers to the customer.
