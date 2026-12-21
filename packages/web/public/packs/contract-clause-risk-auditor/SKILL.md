# Contract Clause Risk & Omission Auditor (`contract-clause-risk-auditor`)

> **EN:** Production-grade commercial contract triage SOP for MSA, SaaS, DPA, and service agreements. Combines deterministic baseline-clause verification, toxic-clause detection with verbatim line anchors, and structured redline escalation.
> **KO:** MSA·SaaS·DPA·용역계약서 등 상업 계약서를 실무 수준으로 사전 감사하는 표준 매뉴얼입니다. 필수 조항 누락 검증, 독소 조항 탐지(원문 인용·행 번호 고정), 수정안(Redline) 및 에스컬레이션 절차를 결정론적으로 수행합니다.

## 1. When to Use (적용 시점)

- Reviewing incoming third-party MSA, SaaS subscription, DPA, NDA, or Korean service agreements (용역계약서·업무위탁계약서) before commercial sign-off.
- Auditing contract renewals, order-form amendments, or counterparty redlines for silent risk regressions (e.g., uncapped liability, silent auto-renewal, background IP transfer, unilateral modification).
- Producing an audit-ready Risk Matrix, Bilingual Redline Table, and Legal Counsel escalation memo with exact section and line citations.
- Validating machine-generated contract review JSON artifacts before handoff to Legal Ops or Finance workflows.

## 2. Supported Input Formats (지원 입력 형식)

`verify.py` auto-detects input format by extension (100% read-only, Python standard library only, zero network access):

### A. Direct English & Korean Contracts (`.md`, `.txt`)
- **Clause Extraction:** Parses `Section N`, `Article N`, `Clause N`, Korean `제N조`, numbered section headers, and Markdown `#`–`####` headings with exact 1-based line numbers.
- **5 Mandatory Baseline Clauses (`missing_mandatory_clause:<key>`):**
  1. `confidentiality` (비밀유지 / 기밀유지)
  2. `intellectual_property` (지식재산권 귀속)
  3. `limitation_of_liability` (손해배상 책임한도)
  4. `termination` (계약 해지)
  5. `governing_law` (준거법 및 관할)
- **5 Toxic Clause Detectors (Safe/Negation-Aware):**
  - `toxic_unlimited_liability`: Uncapped/unlimited damages (`무제한 책임` / `한도 없는 손해배상`), ignoring capped phrasing (`"liability shall not exceed"`, `"초과하지 않는다"`).
  - `toxic_unilateral_termination`: Immediate termination without cause or advance notice (`사전 통지 없이 즉시 일방 해지`), ignoring notice-based termination (`"30일 전 서면 통지"`) and insolvency carve-outs.
  - `toxic_auto_renewal_trap`: Silent auto-renewal lacking an opt-out notice window or unilateral fee increases (`통지 없는 자동 갱신` / `일방적 요금 인상`), ignoring negated phrasing (`"shall not automatically renew"`, `"자동 갱신되지 않"`).
  - `toxic_overbroad_ip_assignment`: Transfer of pre-existing/background IP (`사전 보유 지식재산권 일체 양도`), ignoring mutual retention (`"각 당사자가 사전 보유한 지식재산권은 각 당사자에게 귀속"`).
  - `toxic_unilateral_modification`: Amending contract terms without mutual written consent (`일방적으로 계약 조건 변경`), ignoring mutual written amendment clauses.

### B. Structured Contract Review JSON (`.json`)
- Enforces explicit coverage of all 6 categories: `liability_cap`, `indemnification`, `ip_ownership`, `data_protection`, `termination_renewal`, `governing_law`.
- Requires `"not_legal_advice_disclaimer": true`, non-empty `section_ref` and `excerpt_anchor` for every `present: true` clause, and non-empty `redline_proposal` + `escalation_role` for every `high` risk or omitted (`present: false`) clause.

### C. CLI Verification Commands
```bash
python verify.py <contract.md|contract.txt|review.json>   # Exit 0 on pass, 1 on fail
python verify.py --self-test                              # Runs all 6 EN/KO & JSON fixtures
```

## 3. Step-by-Step Audit Protocol (단계별 감사 절차)

1. **Preflight Deterministic Scan (1차 기계 감사):** Run `python verify.py <target_file>` first to collect objective evidence (`clauses_extracted`, `mandatory_clauses`, `findings[]` with `code`, `severity`, `clause_ref`, `line`, `quote`, `remediation`).
2. **Verify Baseline Clause Coverage (필수 조항 누락 점검):** Confirm all 5 mandatory contract clauses (or 6 JSON categories) exist. Treat any omission as `high` severity and draft an insertion clause.
3. **Inspect Toxic Findings in Full Context (독소 조항 정밀 검토):** Jump to each reported `clause_ref` and `line`. Read the full surrounding paragraph to confirm commercial intent, check whether statutory carve-outs (fraud, willful misconduct, bodily injury) apply, and verify no hidden exceptions override the cap.
4. **Cross-Check Commercial Guardrails (연계 상업 리스크 보완):** Verify liability cap multiple (standard: 12 months' fees), mutual third-party IP indemnification, DPA/72-hour breach notice SLA, 15–30 day breach cure window, and pro-rata refund of prepaid unearned fees on termination.
5. **Author Bilingual Redlines & Escalation Map (수정안 및 승인권자 지정):** For every `high` or `medium` risk item, draft drop-in replacement language matching the contract's language (EN or KO), define a commercial fallback position, and assign an escalation owner (`Legal Counsel`, `Privacy Officer`, `Finance`).
6. **Re-Verify Before Delivery (최종 검증 게이트):** For structured JSON reviews, run `python verify.py <review.json>` and confirm `ok == true` before delivering the memo; for redlined `.md`/`.txt` drafts, re-run `verify.py` to confirm all findings clear (`ok == true`).

## 4. Failure-Code Self-Repair & Redline Loop (실패 코드 자가 복구 루프)

When `verify.py` exits with code `1`, apply the exact remediation below and re-run `verify.py`:

| Failure Code | Root Cause (원인) | Mandatory Redline / Repair Action (필수 조치) |
| --- | --- | --- |
| `missing_mandatory_clause:<key>` | Required baseline clause absent in `.md`/`.txt` | Insert balanced `<key>` clause and escalate to `Legal Counsel`. |
| `toxic_unlimited_liability` | Uncapped or unlimited damages exposure | Cap aggregate liability at 12 months' fees paid (`직전 12개월 대금 한도`); exclude consequential damages. |
| `toxic_unilateral_termination` | Immediate unilateral termination without notice/cause | Require mutual 30-day prior written notice (`30일 전 서면 통지`) + 15–30 day cure period + pro-rata refund. |
| `toxic_auto_renewal_trap` | Silent auto-renewal or unilateral fee hike | Require affirmative written renewal or 30-day opt-out window + capped renewal pricing (<=5% or CPI). |
| `toxic_overbroad_ip_assignment` | Pre-existing/background IP transferred to counterparty | Retain pre-existing/background IP with owning party (`각 당사자 귀속`); grant narrow usage license only. |
| `toxic_unilateral_modification` | Counterparty can amend terms without mutual consent | Require written amendment signed by both parties (`양 당사자의 서면 합의`). |
| `omitted_category:<cat>` (JSON) | Missing one of the 6 JSON review categories | Add object with `present: false`, `risk_level: "high"`, `redline_proposal`, `escalation_role`. |
| `missing_human_counsel_disclaimer` | `not_legal_advice_disclaimer` missing or `false` | Set `"not_legal_advice_disclaimer": true` and include the legal disclaimer block. |
| `clause[<cat>]:missing_section_ref` | Present JSON clause lacks exact citation | Populate verbatim `section_ref` and `excerpt_anchor` from the contract text. |
| `clause[<cat>]:high_risk_missing_*` | High-risk JSON entry lacks redline or owner | Add non-empty `redline_proposal` and `escalation_role`, then re-run `verify.py`. |

## 5. Structured Output Template (표준 출력 템플릿)

Deliver every audit memo using both Markdown tables below, followed by the mandatory disclaimer:

### Risk Matrix (리스크 매트릭스)

| Clause Ref | Line | Code / Category | Severity | Verbatim Quote Anchor | Escalation Owner |
| --- | --- | --- | --- | --- | --- |
| Section 5.1 | 24 | `toxic_unlimited_liability` | High | `"Customer shall bear unlimited liability..."` | Legal Counsel |
| 제3조 (지식재산권) | 13 | `toxic_overbroad_ip_assignment` | High | `"사전 보유 지식재산권 일체 ... 갑에게 양도된다."` | Legal Counsel |

### Redline Proposal Table (수정안 테이블)

| Clause Ref | Risk Summary (위험 요약) | Proposed Redline (수정 문구) | Fallback Position (차선안) |
| --- | --- | --- | --- |
| Section 5.1 | Uncapped damages exposure | `"Aggregate liability shall not exceed 12 months of fees paid."` | 2x annual fees with narrow fraud/willful-misconduct carve-out |
| 제3조 (지식재산권) | 사전 보유 IP 일체 양도 | `"각 당사자가 사전 보유한 지식재산권은 각 당사자에게 귀속한다."` | 산출물 활용에 필요한 범위 내 비독점적 사용권만 부여 |

### Mandatory Legal Disclaimer (필수 고지문)

> **EN:** *This audit is an automated operational pre-screening and does NOT constitute formal legal advice. All high-risk findings, missing baseline clauses, and proposed redlines MUST be reviewed and approved by qualified legal counsel prior to execution.*
> **KO:** *본 감사 결과는 계약 리스크 사전 점검을 위한 실무 보조 자료이며 공식 법률 자문이 아닙니다. 모든 고위험 조항, 필수 조항 누락 및 수정안은 계약 체결 전 반드시 담당 변호사 또는 법무팀의 최종 승인을 받아야 합니다.*

## 6. Prohibitions & Hard Guardrails (금지 사항 및 안전 경계)

- **Not Legal Advice:** Never present output as formal legal counsel or authorize signing without qualified human legal counsel sign-off.
- **Zero Fabrication:** Never invent clause numbers, article titles, line numbers, or quote text not literally present in the source document.
- **Verbatim Anchor Mandate:** Every finding MUST preserve the exact `clause_ref`, 1-based `line`, and verbatim `quote` / `excerpt_anchor`.
- **No Silent Suppression:** Never omit a mandatory category or downgrade a `toxic_*` / `missing_mandatory_clause:*` finding without documented Legal Counsel approval.
- **Read-Only Execution:** Run `verify.py` strictly read-only on local files; never alter original executed agreements or call external endpoints.
