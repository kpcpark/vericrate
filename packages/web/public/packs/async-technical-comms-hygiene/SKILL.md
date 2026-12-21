# Async Technical & Client Comms Hygiene Linter (`async-technical-comms-hygiene`)

> **EN:** Enforce disciplined, privacy-safe asynchronous technical emails, GitHub issue responses, and client updates with 1:1 question coverage and zero unapproved live-call offers.
> **KO:** 비동기 기술 이메일·이슈 답변·고객 회신 초안에서 미승인 화상회의 제안, 로컬 경로/토큰/개인 이메일 유출, 질문 누락을 사전 차단합니다.

## Mandatory Hygiene Gates

1. **100% Async-First Boundary:** Unless `allow_live_meeting: true` is explicitly set by the human sender, block phrases offering synchronous calls (`Zoom`, `Google Meet`, `hop on a call`, `schedule a call`, `화상 회의`, `통화 가능`).
2. **Zero Secret / Local Path / PII Leakage:** Block API key patterns (`sk-`, `ghp_`, `AKIA`), raw workstation paths (`C:\Users\`, `/Users/`), and raw non-noreply private email addresses unless explicitly allowlisted.
3. **1:1 Question Mapping:** Every question ID in `incoming_questions[]` MUST have a matching entry in `reply_blocks[]` with a concrete answer.
4. **No Unapproved SLA or Legal Guarantees:** Flag absolute promises (`100% guaranteed`, `legally binding SLA`) unless approved.
5. **Verify Before Sending:** Run `python verify.py <draft.json>` and resolve every finding before copying the reply out.
