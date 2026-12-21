# Async Technical & Client Comms Hygiene Linter (`async-technical-comms-hygiene`)

> **EN:** Operational playbook and deterministic linter for privacy-safe, strictly asynchronous technical emails, GitHub issue/PR replies, RFC discussions, and incident updates.
> **KO:** 비동기 기술 이메일, GitHub 이슈/PR 답변, RFC 검토, 장애 공지 초안에서 미승인 화상회의 제안, 자격증명·로컬 경로·개인정보 노출, 미완성 자리표시자, 질문 누락을 사전 차단하는 실무 매뉴얼입니다.

## 1. When to Apply / 적용 대상

- **GitHub Issues & PR Reviews:** Maintainer responses, bug triage notes, and review follow-ups that must stay permanently readable in thread history.
- **Maintainer & Client Emails:** External written updates where real-time calls are unauthorized or impractical across time zones.
- **RFCs & Architecture Threads:** Technical design justifications backed by pinned commits, reproducible logs, or public citations.
- **Technical Incident Updates:** Calm, factual status bulletins that must never expose local paths, tokens, or personal contact details.

## 2. Supported Input Formats / 지원 입력 형식

1. **Structured JSON (`.json`):** Full schema with `channel`, `subject`, `allow_live_meeting`, `allowed_emails`, `incoming_questions[]`, `reply_blocks[]`, and `draft_body` (1:1 question coverage enforced).
2. **Markdown Drafts (`.md`):** Direct issue, PR, or email drafts with optional YAML frontmatter (`allow_live_meeting`, `allowed_emails`, `question_ids`, `strict_emails`).
3. **Plain-Text Drafts (`.txt`):** Direct raw email or incident-update text with zero extra scaffolding.

```bash
python verify.py draft.md
python verify.py draft.json
python verify.py draft.txt --allow-email maintainer@example.org
python verify.py --self-test
```

## 3. Step-by-Step Async Hygiene Protocol / 비동기 작성 프로토콜

1. **Confirm Async-First Boundary (비동기 원칙 확인):** Default `allow_live_meeting` to `false`. Resolve open questions in writing with numbered lists rather than offering calls, Zoom, Google Meet, Calendly, or Korean meeting invites (`화상 회의`, `통화 가능`, `줌 미팅`, `미팅 잡`).
2. **Map Every Question 1:1 (질문 1:1 매핑):** Assign an ID (`Q1`, `Q2`, ...) to every incoming question and write a self-contained answer (>= 8 characters) before polishing prose.
3. **Redact Credentials, PII, and Local Paths (민감정보·경로 마스킹):** Replace API tokens (`sk-...`, `ghp_...`, `AKIA...`, `Bearer ...`), private phone numbers, non-noreply personal emails, and absolute workstation paths (`C:\Users\...`, `/Users/...`, `/home/...`) with `[REDACTED]` or repo-relative paths.
4. **Attach Concrete Evidence & Public Links (구체적 근거 첨부):** Cite exact commit SHAs, file paths, version tags, or public links (`github.com`, `doi.org`, `arxiv.org`, `zenodo.org`) instead of vague assurances.
5. **Enforce Calm, Objective, Bounded Tone (객관적·차분한 어조 유지):** State verified facts and scope boundaries plainly; omit unverified affiliation/endorsement claims and unapproved SLA or legal guarantees.
6. **Eliminate All Placeholders (자리표시자 완전 제거):** Replace every `TBD`, `TODO`, `FIXME`, `{{var}}`, or `[INSERT LINK]` stub with real verified content before running the final gate.

## 4. Failure-Code Self-Repair Loop / 오류 코드 자가 복구 루프

Run `python verify.py <draft>` after every revision until `"ok": true` and `"error_count": 0`.

| Error Code | Remediation / 복구 조치 |
| :--- | :--- |
| `unapproved_live_meeting_offer` | Remove sync call/Zoom/Meet/Calendly/화상회의 phrasing; replace with an async written follow-up invitation. |
| `privacy_leak:api_token` | Strip raw API keys, GitHub/AWS/Bearer tokens, or private key headers; replace with `[REDACTED]`. |
| `privacy_leak:local_path` | Convert `C:\Users\...`, `/Users/...`, or `/home/...` paths into repository-relative paths. |
| `privacy_leak:phone_number` | Delete personal or mobile phone numbers; keep communication on the written issue or ticket channel. |
| `privacy_leak:unallowlisted_email:*` | Replace private email addresses with a `noreply` address or add an approved public address to `allowed_emails`. |
| `unverified_affiliation_claim` | Remove claims of official endorsement, partnership, or speaking on behalf of an external institution. |
| `placeholder_stub` | Fill every `TBD`, `TODO`, `[INSERT LINK]`, or `{{template}}` token with verified facts or links. |
| `unapproved_sla_guarantee` | Replace absolute promises (`100% guaranteed`, `legally binding SLA`) with bounded factual scope. |
| `unanswered_question:<ID>` | Add a concrete, self-contained answer (>= 8 chars) mapped to `<ID>`. |
| `empty_or_too_short_draft` | Expand the body to at least 20 characters with concrete technical substance. |

## 5. Output Reply Template / 표준 비동기 회신 템플릿

```markdown
Thank you for the detailed review. Below are written answers to each item:

- **Q1 (Pinned Version):** Reproducible on commit `a1b2c3d` (`v4.36.0`); see `README.md` and `https://github.com/example/repo`.
- **Q2 (Redacted Diagnostic):** Sanitized log confirmed header `Authorization: [REDACTED]` with repo-relative path `configs/ci.yml`.

**Next Step (Async):** Please reply directly in this thread if additional build logs or test vectors are needed.
```

## 6. Prohibitions / 절대 금지 사항

- **Never propose unapproved live calls:** Do not suggest Zoom, Google Meet, Calendly, phone calls, or `화상 회의`/`통화 가능` unless explicitly authorized (`allow_live_meeting: true`).
- **Never expose raw credentials, PII, or workstation paths:** Always scrub tokens, private keys, phone numbers, private emails, and absolute home directories before delivery.
- **Never claim unverified affiliation or endorsement:** Do not assert official partnership, certification, or representation for any university, organization, or external project.
- **Never publish unfinished stubs or binding guarantees:** Block drafts containing `TBD`/`TODO`/`[INSERT LINK]` or unapproved SLA/legal warranties.
- **Never bypass verification:** Always pass `python verify.py <draft>` with zero errors before publishing any external reply.
