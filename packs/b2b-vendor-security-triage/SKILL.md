# B2B Vendor Security Questionnaire & Triage Playbook (`b2b-vendor-security-triage`)

> **EN:** Triage B2B vendor security questionnaires (SOC 2 Type II, ISO 27001, SIG Lite, CAIQ, DPA) with evidence-anchored attestations, strict certification expiry checks, mandatory high-risk domain coverage, and fail-closed blocker gating.
> **KO:** B2B 벤더 보안 질의서(SOC 2 Type II·ISO 27001·SIG Lite·CAIQ·DPA) 검토 시 유효 증빙 연결, 4대 필수 고위험 보안 영역, 미해결 블로커 모순 승인을 결정론적으로 차단합니다.

## 1. When to Apply

- **Vendor Intake & Third-Party Risk Review:** Evaluating a SaaS or cloud vendor's SOC 2 Type II, ISO 27001, annual penetration test, and DPA/subprocessor disclosures prior to procurement or annual renewal.
- **Customer Security Questionnaire Response:** Answering SIG Lite, CAIQ, or custom enterprise JSON/CSV questionnaires with zero ungrounded `"yes"` attestations.

## 2. Supported Input Formats

1. **JSON Triage Packet (`*.json`):** Includes `evaluation_date` or `review_date` (`YYYY-MM-DD`), `evidence_catalog[]` (`doc_id`, `title`, `valid_until`), optional `certifications[]`, optional `decision` (`approve | conditional_approve | hold | escalate | reject`), and `answers[]` (`question_id`/`control_id`, `domain`, `answer`, `evidence_refs[]` or `evidence_ref`, `evidence_expires`, `risk_level`, `status`, `compensating_control`, `requires_human_review`).
2. **CSV Security Questionnaire Export (`*.csv`):** Standard 8-column export with header:
   `control_id,domain,question,answer,evidence_ref,evidence_expires,risk_level,status`
   - Pass `--review-date YYYY-MM-DD` (or include `# review_date: YYYY-MM-DD` comment line) for reproducible expiry verification, and optional `--decision <mode>` for hold/escalation packets.

## 3. Step-by-Step Triage Protocol

1. **Anchor Review Date & Verify Evidence Validity:**
   - Pin `review_date` / `evaluation_date` (`YYYY-MM-DD`). Verify every SOC 2, ISO 27001, pentest, DPA, and policy artifact carries a real calendar expiry (`valid_until` / `evidence_expires`) `>= review_date`. Reject expired or undated certifications.
2. **Confirm 4 Mandatory High-Risk Security Domains:**
   - Full intake and CSV questionnaires MUST cover: (a) `encryption` (at rest & in transit), (b) `mfa_sso` (MFA/SSO & privileged access), (c) `incident_sla` (breach notification SLA), and (d) `subprocessor_dpa` (DPA & subprocessor disclosure).
3. **Bind Every Affirmative Claim to Verifiable Evidence:**
   - Allowed `answer` values: `yes`, `partial`, `no`, `na`, `unknown`. Every `control_id` / `question_id` MUST be unique.
   - Every `yes` or `partial` answer MUST cite non-expired `evidence_refs[]` (`doc_id` + `section_anchor`) or `evidence_ref` + `evidence_expires` (e.g., `SOC2-2026 CC6.1`, `DPA Sec 7.2`).
   - Every `partial`, `no`, or `unknown` answer MUST record a concrete `compensating_control` (`status: mitigated`) OR escalate for human review (`requires_human_review: true` / `status: needs_review | escalated | blocker`).
4. **Enforce Blocker Escalation & Status Consistency:**
   - Never assign `status: verified` to `no`, `partial`, or `unknown` answers.
   - Never set `decision: "approve"` while any `high`/`critical` blocker remains unresolved; use `hold`, `escalate`, or `reject` instead.
5. **Run Deterministic Verifier:**
   - Execute `python verify.py <file.json|file.csv> [--review-date YYYY-MM-DD]` and confirm `"ok": true` before exporting results.

## 4. Failure-Code Self-Repair Loop

When `verify.py` exits non-zero, resolve every reported code and re-run until `"ok": true`:

| Failure Code | Deterministic Fix |
| --- | --- |
| `unsupported_affirmative_without_evidence` | Attach a valid `doc_id` + `section_anchor` (or `evidence_ref`), or downgrade `answer` to `unknown` with human review. |
| `expired_evidence` / `expired_certification` | Replace with a current report (`valid_until >= review_date`), or downgrade `answer` to `unknown` and escalate as blocker. |
| `missing_evidence_expiry` / `missing_or_invalid_expiry` | Record exact `YYYY-MM-DD` validity from the vendor document; if omitted by vendor, request updated proof and flag `needs_review`. |
| `missing_mandatory_domain` | Add explicit rows covering `encryption`, `mfa_sso`, `incident_sla`, and `subprocessor_dpa` (`unknown` + review if vendor omitted). |
| `duplicate_control_id` | Deduplicate or renumber colliding `control_id` / `question_id` entries so each control maps 1-to-1. |
| `contradictory_status_for_answer` | Align `status` with `answer` (`no`/`unknown` -> `blocker`, `escalated`, or `needs_review`; never `verified`). |
| `contradictory_decision_approve_with_unresolved_blockers` / `unresolved_high_risk_blocker` | Switch `decision` to `hold`, `escalate`, or `reject`, or attach verified remediation evidence before re-running. |
| `gap_requires_compensating_control_or_human_review` | Document a verifiable `compensating_control` or set `requires_human_review: true` (`status: needs_review` / `escalated`). |

## 5. Triage Summary Output Template

```markdown
### Vendor Security Triage Summary
- **Vendor:** <vendor_name> | **Review Date:** <YYYY-MM-DD>
- **Recommended Decision:** <approve | conditional_approve | hold | escalate | reject>
- **Mandatory Domains:** encryption=<ok/gap>, mfa_sso=<ok/gap>, incident_sla=<ok/gap>, subprocessor_dpa=<ok/gap>
- **Evidence Anchors:** <evidence_anchored>/<answers_checked> verified (0 expired)
- **Open High/Critical Blockers:** <control_ids or None>
- **Verifier Receipt:** `verify.py` -> `ok: true` (errors: 0)
```

## 6. Prohibitions

- **Zero Fabricated Attestations:** Never invent SOC 2, ISO 27001, pentest dates, DPA clauses, or `section_anchor` citations.
- **Zero Expired Evidence Reuse:** Never cite expired audit reports (`valid_until < review_date`) as active passing evidence.
- **Zero Contradictory Approvals:** Never output `decision: "approve"` or `status: "verified"` when high/critical blockers or gaps remain open.
- **Zero Silent Gap Suppression:** Never remove `requires_human_review: true` or downgrade `critical`/`high` risks without documented owner approval.
- **Human Sign-Off Required:** Automated triage prepares audit-ready evidence packets; final vendor risk acceptance requires human Security/Legal sign-off.
