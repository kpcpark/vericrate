# B2B Vendor Security Questionnaire & Triage Playbook (`b2b-vendor-security-triage`)

> **EN:** Triage B2B vendor security questionnaires (SOC 2 Type II, ISO 27001, SIG Lite, CAIQ, DPA) with evidence-anchored attestations, strict certification expiry checks, mandatory high-risk domain coverage, and fail-closed blocker gating.
> **KO:** B2B 벤더 보안 질의서(SOC 2 Type II·ISO 27001·SIG Lite·CAIQ·DPA) 검토 및 응답 시 모든 긍정 답변을 유효기간 내 증빙에 연결하고, 4대 필수 고위험 보안 영역 누락 및 미해결 블로커가 있는 모순적 승인을 차단합니다.

## 1. When to Apply / 적용 시점

- **Vendor Intake & Third-Party Risk Review (벤더 보안 심사):** Evaluating a SaaS or cloud vendor's SOC 2 Type II, ISO 27001, annual penetration test, and DPA/subprocessor disclosures prior to procurement or annual renewal.
- **Customer Security Questionnaire Response (고객 보안 질의서 작성):** Answering SIG Lite, CAIQ, or custom enterprise JSON/CSV questionnaires with zero ungrounded `"yes"` attestations.

## 2. Supported Input Formats / 지원 입력 형식

1. **JSON Triage Packet (`*.json`):** Includes `evaluation_date` or `review_date` (`YYYY-MM-DD`), `evidence_catalog[]` (`doc_id`, `title`, `valid_until`), optional `certifications[]`, optional `decision` (`approve | conditional_approve | hold | escalate | reject`), and `answers[]` (`question_id`/`control_id`, `domain`, `answer`, `evidence_refs[]` or `evidence_ref`, `evidence_expires`, `risk_level`, `status`, `compensating_control`, `requires_human_review`).
2. **CSV Security Questionnaire Export (`*.csv`):** Standard 8-column export with header:
   `control_id,domain,question,answer,evidence_ref,evidence_expires,risk_level,status`
   - Pass `--review-date YYYY-MM-DD` (or include `# review_date: YYYY-MM-DD` comment line) for reproducible expiry verification, and optional `--decision <mode>` for hold/escalation packets.

## 3. Step-by-Step Triage Protocol / 단계별 트리아지 프로토콜

1. **Anchor Review Date & Verify Evidence Validity (기준일 고정 및 증빙 유효기간 검증):**
   - Pin `review_date` / `evaluation_date` (`YYYY-MM-DD`). Verify every SOC 2, ISO 27001, pentest, DPA, and policy artifact carries a real calendar expiry (`valid_until` / `evidence_expires`) `>= review_date`. Reject expired or undated certifications.
2. **Confirm 4 Mandatory High-Risk Security Domains (4대 필수 고위험 보안 영역 확인):**
   - Full intake and CSV questionnaires MUST cover: (a) `encryption` (at rest & in transit), (b) `mfa_sso` (MFA/SSO & privileged access), (c) `incident_sla` (breach notification SLA), and (d) `subprocessor_dpa` (DPA & subprocessor disclosure).
3. **Bind Every Affirmative Claim to Verifiable Evidence (근거 없는 '예' 답변 차단):**
   - Allowed `answer` values: `yes`, `partial`, `no`, `na`, `unknown`. Every `control_id` / `question_id` MUST be unique.
   - Every `yes` or `partial` answer MUST cite non-expired `evidence_refs[]` (`doc_id` + `section_anchor`) or `evidence_ref` + `evidence_expires` (e.g., `SOC2-2026 CC6.1`, `DPA Sec 7.2`).
   - Every `partial`, `no`, or `unknown` answer MUST record a concrete `compensating_control` (`status: mitigated`) OR escalate for human review (`requires_human_review: true` / `status: needs_review | escalated | blocker`).
4. **Enforce Blocker Escalation & Status Consistency (블로커 에스컬레이션 및 상태 정합성):**
   - Never assign `status: verified` to `no`, `partial`, or `unknown` answers.
   - Never set `decision: "approve"` while any `high`/`critical` blocker remains unresolved; use `hold`, `escalate`, or `reject` instead.
5. **Run Deterministic Verifier (결정론적 검증 실행):**
   - Execute `python verify.py <file.json|file.csv> [--review-date YYYY-MM-DD]` and confirm `"ok": true` before exporting results.

## 4. Failure-Code Self-Repair Loop / 실패 코드 자가 복구 루프

When `verify.py` exits non-zero, resolve every reported code and re-run until `"ok": true`:

| Failure Code / 오류 코드 | Deterministic Fix / 복구 조치 |
| --- | --- |
| `unsupported_affirmative_without_evidence` | Attach a valid `doc_id` + `section_anchor` (or `evidence_ref`), or downgrade `answer` to `unknown` with human review. |
| `expired_evidence` / `expired_certification` | Replace with a current report (`valid_until >= review_date`), or downgrade `answer` to `unknown` and escalate as blocker. |
| `missing_evidence_expiry` / `missing_or_invalid_expiry` | Record exact `YYYY-MM-DD` validity from the vendor document; if omitted by vendor, request updated proof and flag `needs_review`. |
| `missing_mandatory_domain` | Add explicit rows covering `encryption`, `mfa_sso`, `incident_sla`, and `subprocessor_dpa` (`unknown` + review if vendor omitted). |
| `duplicate_control_id` | Deduplicate or renumber colliding `control_id` / `question_id` entries so each control maps 1-to-1. |
| `contradictory_status_for_answer` | Align `status` with `answer` (`no`/`unknown` -> `blocker`, `escalated`, or `needs_review`; never `verified`). |
| `contradictory_decision_approve_with_unresolved_blockers` / `unresolved_high_risk_blocker` | Switch `decision` to `hold`, `escalate`, or `reject`, or attach verified remediation evidence before re-running. |
| `gap_requires_compensating_control_or_human_review` | Document a verifiable `compensating_control` or set `requires_human_review: true` (`status: needs_review` / `escalated`). |

## 5. Triage Summary Output Template / 트리아지 요약 출력 템플릿

```markdown
### Vendor Security Triage Summary / 벤더 보안 검토 요약
- **Vendor / 벤더:** <vendor_name> | **Review Date / 검토일:** <YYYY-MM-DD>
- **Recommended Decision / 권고 결정:** <approve | conditional_approve | hold | escalate | reject>
- **Mandatory Domains / 4대 필수 영역:** encryption=<ok/gap>, mfa_sso=<ok/gap>, incident_sla=<ok/gap>, subprocessor_dpa=<ok/gap>
- **Evidence Anchors / 증빙 연결:** <evidence_anchored>/<answers_checked> verified (0 expired)
- **Open High/Critical Blockers / 미해결 고위험 블로커:** <control_ids or None>
- **Verifier Receipt / 검증 결과:** `verify.py` -> `ok: true` (errors: 0)
```

## 6. Prohibitions / 절대 금지 사항

- **Zero Fabricated Attestations:** Never invent SOC 2, ISO 27001, pentest dates, DPA clauses, or `section_anchor` citations.
- **Zero Expired Evidence Reuse:** Never cite expired audit reports (`valid_until < review_date`) as active passing evidence.
- **Zero Contradictory Approvals:** Never output `decision: "approve"` or `status: "verified"` when high/critical blockers or gaps remain open.
- **Zero Silent Gap Suppression:** Never remove `requires_human_review: true` or downgrade `critical`/`high` risks without documented owner approval.
- **Human Sign-Off Required:** Automated triage prepares audit-ready evidence packets; final vendor risk acceptance requires human Security/Legal sign-off.
