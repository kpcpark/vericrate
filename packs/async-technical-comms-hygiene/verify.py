"""Deterministic verifier for async-technical-comms-hygiene."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

MEETING_PATTERNS = [
    re.compile(r"\b(hop on a call|jump on a call|schedule a call|book a meeting|zoom call|google meet|calendly)\b", re.IGNORECASE),
    re.compile(r"(화상\s*회의|줌\s*미팅|전화\s*통화|미팅\s*잡)"),
]

SECRET_PATTERNS = [
    ("api_token", re.compile(r"\b(sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})\b")),
    ("local_path", re.compile(r"([A-Za-z]:\\Users\\|/Users/[A-Za-z0-9._-]+/|/home/[A-Za-z0-9._-]+/)")),
]

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")


def verify_comms(data: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    allow_meeting = bool(data.get("allow_live_meeting", False))
    allowed_emails = {e.lower() for e in (data.get("allowed_emails") or [])}
    body = str(data.get("draft_body") or "")
    if len(body.strip()) < 20:
        errors.append("empty_or_too_short_draft")

    if not allow_meeting:
        for pat in MEETING_PATTERNS:
            if pat.search(body):
                errors.append("unapproved_live_meeting_offer")
                break

    leaks = 0
    for code, pat in SECRET_PATTERNS:
        if pat.search(body):
            leaks += 1
            errors.append(f"privacy_leak:{code}")

    for email in EMAIL_RE.findall(body):
        low = email.lower()
        if "noreply" in low or low in allowed_emails or low.endswith("@example.com"):
            continue
        leaks += 1
        errors.append(f"privacy_leak:unallowlisted_email:{email}")

    incoming = data.get("incoming_questions") or []
    replies = data.get("reply_blocks") or []
    incoming_ids = [str(q.get("id")) for q in incoming if isinstance(q, dict) and q.get("id")]
    reply_map = {
        str(r.get("question_id")): str(r.get("answer") or "").strip()
        for r in replies
        if isinstance(r, dict) and r.get("question_id")
    }

    for qid in incoming_ids:
        if qid not in reply_map or len(reply_map[qid]) < 8:
            errors.append(f"unanswered_question:{qid}")

    return {
        "ok": len(errors) == 0,
        "questions_mapped": len(incoming_ids),
        "leaks_detected": leaks,
        "errors": errors,
    }


def self_test() -> dict[str, Any]:
    base = Path(__file__).resolve().parent / "examples"
    p = verify_comms(json.loads((base / "pass_reply.json").read_text(encoding="utf-8")))
    f = verify_comms(json.loads((base / "fail_reply.json").read_text(encoding="utf-8")))
    passed = int(p["ok"]) + int(
        (not f["ok"])
        and "unapproved_live_meeting_offer" in f["errors"]
        and "privacy_leak:local_path" in f["errors"]
        and "unanswered_question:Q2" in f["errors"]
    )
    failed = 2 - passed
    return {"ok": failed == 0, "passed": passed, "failed": failed}


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        res = self_test()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["ok"] else 1
    if len(argv) < 2:
        print(json.dumps({"ok": False, "error": "Usage: verify.py <draft.json> | --self-test"}))
        return 1
    res = verify_comms(json.loads(Path(argv[1]).read_text(encoding="utf-8")))
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
