# Contract Clause Risk & Omission Auditor (`contract-clause-risk-auditor`)

> **EN:** Standardize commercial contract triage (MSA/SaaS/DPA) with mandatory 6-category coverage, exact section anchors, and deterministic escalation rules.
> **KO:** 상업 계약서(MSA/SaaS/DPA) 검토 시 6대 필수 조항 누락 여부, 원문 조항 번호 인용, 고위험 에스컬레이션 규칙을 결정론적으로 검증합니다.

## Mandatory 6 Risk Categories

Every contract review JSON MUST explicitly evaluate all 6 required categories (`present: true` with `section_ref` OR `present: false` marked as `high` risk with a redline request):
1. `liability_cap` (손해배상 한도)
2. `indemnification` (면책·배상)
3. `ip_ownership` (지식재산권 귀속)
4. `data_protection` (개인정보·데이터 보호)
5. `termination_renewal` (해지 및 자동갱신)
6. `governing_law` (준거법 및 관할)

## Mandatory Rules

- Every `high` risk finding MUST include a non-empty `redline_proposal` and `escalation_role` (e.g., `Legal Counsel`).
- Every `present: true` clause MUST include `section_ref` (e.g., `Section 8.2`) and `excerpt_anchor`.
- Include the legal disclaimer (`not_legal_advice_disclaimer: true`) confirming human counsel sign-off is required.
- Run `python verify.py <review.json>` and confirm `ok == true` before delivering the review memo.
