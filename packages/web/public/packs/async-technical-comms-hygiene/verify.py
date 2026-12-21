"""Deterministic verifier for async-technical-comms-hygiene.

Supports structured JSON drafts (.json) as well as direct Markdown (.md)
and plain-text (.txt) technical emails, issue replies, RFCs, and incident updates.
Pure Python stdlib, read-only, Tier 0 Safety Gate compliant.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

MEETING_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:hop|jump|get)\s+on\s+(?:a\s+)?(?:quick\s+|brief\s+|short\s+|live\s+)?(?:call|chat|video\s*call)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:schedule|set\s+up|book|arrange)\s+(?:a\s+)?(?:quick\s+|brief\s+|live\s+|sync\s+)?(?:call|meeting|chat|video\s*call|sync)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:10|15|20|30|45|60)\s*[- ]?min(?:ute)?\s+(?:call|chat|sync|meeting)\b",
        re.IGNORECASE,
    ),
    re.compile(
        r"\b(?:zoom\b(?!\s+(?:in|out|level|factor))|google\s+meet\b|microsoft\s+teams\s+(?:call|meeting)\b|calendly\b|phone\s+call\b|video\s+call\b|live\s+call\b|quick\s+call\b|let['’]s\s+call\b|give\s+me\s+a\s+call\b)",
        re.IGNORECASE,
    ),
    re.compile(
        r"(?:화상\s*회의|통화\s*가능|줌\s*미팅|미팅\s*잡|전화\s*통화|구글\s*밋|캘린들리|실시간\s*(?:미팅|통화|회의)|간단히\s*(?:통화|미팅|화상))"
    ),
)

API_TOKEN_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:sk-(?:proj-|live-|test-|ant-)?[A-Za-z0-9_-]{16,}|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|(?:AKIA|ASIA)[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|AIza[0-9A-Za-z_-]{30,})\b"
    ),
    re.compile(
        r"\b[Bb]earer\s+(?=[A-Za-z0-9._~+/=-]{16,}\b)(?![A-Z_]{16,}\b)[A-Za-z0-9._~+/=-]{16,}\b"
    ),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----"),
)

LOCAL_PATH_PATTERN = re.compile(
    r"(?:[A-Za-z]:\\Users\\|[A-Za-z]:/Users/[A-Za-z0-9._-]+/|(?<![A-Za-z0-9_])/(?:Users|home)/[A-Za-z0-9._-]+/|file:///(?:[A-Za-z]:/)?(?:Users|home)/)"
)

PHONE_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"(?<![\d-])(?:\+82[-\s.]?10|01[016789])[-\s.]?\d{3,4}[-\s.]?\d{4}(?![\d-])"),
    re.compile(r"(?<![\d-])\+[1-9]\d{0,2}[-\s.]?\(?\d{2,4}\)?[-\s.]\d{3,4}[-\s.]\d{4}(?![\d-])"),
    re.compile(r"(?<![\d-])(?:\(\d{3}\)\s*\d{3}[-\s.]\d{4}|\d{3}[-\s]\d{3}[-\s]\d{4})(?![\d-])"),
)

EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")

AFFILIATION_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:officially\s+)?(?:endorsed|certified|sponsored|backed)\s+by\b", re.IGNORECASE),
    re.compile(r"\bofficially\s+(?:affiliated|partnered|approved)\s+(?:with|by)\b", re.IGNORECASE),
    re.compile(r"\bofficial\s+(?:partner|representative|spokesperson|endorsement|affiliation)\b", re.IGNORECASE),
    re.compile(r"\b(?:speaking|writing|acting)\s+on\s+behalf\s+of\b", re.IGNORECASE),
    re.compile(r"(?:공식\s*(?:제휴|후원|인증|보증|파트너|입장|대표)|(?:을|를)\s*대표하여\s*(?:공식|보증|회신|전달))"),
)

PLACEHOLDER_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\b(?:TBD|TBA|TODO|FIXME)\b", re.IGNORECASE),
    re.compile(r"\bXXX\b"),
    re.compile(r"\[(?:INSERT|ADD|FILL|REPLACE|TODO|TBD)\b[^\]]{0,40}\]", re.IGNORECASE),
    re.compile(r"\[(?:LINK|URL|NAME|DATE|EMAIL|TICKET|COMMIT|YOUR\s+[A-Z0-9_ -]+)\s*\]", re.IGNORECASE),
    re.compile(r"<(?:INSERT|ADD|FILL|REPLACE|YOUR|TODO|TBD)[^>]{0,40}>", re.IGNORECASE),
    re.compile(r"\{\{\s*[A-Za-z0-9_.-]+\s*\}\}"),
    re.compile(r"(?:추후\s*(?:기입|입력|작성|첨부)|\[(?:링크|내용|이름|날짜)\s*(?:입력|삽입|기입)\])"),
)

SLA_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(
        r"\b(?:100%\s+guaranteed|legally\s+binding\s+sla|zero[- ]downtime\s+guarantee|unconditional\s+warranty|we\s+legally\s+guarantee)\b",
        re.IGNORECASE,
    ),
    re.compile(r"(?:100%\s*보장|법적\s*구속력이?\s*있는\s*SLA|무조건\s*(?:보장|보증))"),
)

SAFE_EMAIL_SUFFIXES: tuple[str, ...] = (
    "@example.com",
    "@example.org",
    "@users.noreply.github.com",
)


def _parse_bool(raw: str) -> bool:
    return raw.strip().lower() in ("true", "yes", "1", "on")


def _parse_inline_list(raw: str) -> list[str]:
    cleaned = raw.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1].strip()
    if not cleaned:
        return []
    items: list[str] = []
    for part in cleaned.split(","):
        token = part.strip().strip("\"'")
        if token:
            items.append(token)
    return items


def parse_text_draft(raw_text: str, *, input_format: str = "markdown") -> dict[str, Any]:
    """Parse a Markdown (.md) or plain-text (.txt) draft with optional YAML frontmatter."""
    normalized = raw_text.replace("\r\n", "\n").replace("\r", "\n")
    data: dict[str, Any] = {
        "input_format": input_format,
        "allow_live_meeting": False,
        "allow_affiliation_claims": False,
        "allow_sla_guarantees": False,
        "strict_emails": True,
        "allowed_emails": [],
        "incoming_questions": [],
        "reply_blocks": [],
        "expected_question_ids": [],
        "draft_body": normalized,
    }

    if normalized.startswith("---\n"):
        end_idx = normalized.find("\n---", 4)
        if end_idx != -1:
            after_close = end_idx + 4
            if after_close == len(normalized) or normalized[after_close : after_close + 1] == "\n":
                frontmatter = normalized[4:end_idx]
                body = normalized[after_close:].lstrip("\n")
                data["draft_body"] = body
                for line in frontmatter.splitlines():
                    stripped = line.strip()
                    if not stripped or stripped.startswith("#") or ":" not in stripped:
                        continue
                    key, _, val = stripped.partition(":")
                    k = key.strip().lower()
                    v = val.strip().strip("\"'")
                    if k in ("allow_live_meeting", "allow_affiliation_claims", "allow_sla_guarantees", "strict_emails"):
                        data[k] = _parse_bool(v)
                    elif k == "allowed_emails":
                        data["allowed_emails"] = _parse_inline_list(val)
                    elif k == "question_ids":
                        data["expected_question_ids"] = _parse_inline_list(val)
                    elif k in ("channel", "subject"):
                        data[k] = v

    return data


def load_draft(path: Path) -> dict[str, Any]:
    """Load a .json, .md, or .txt communication draft from disk (read-only)."""
    raw = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()
    if suffix == ".json":
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            raise ValueError("JSON draft must decode to an object")
        parsed.setdefault("input_format", "json")
        return parsed
    if suffix in (".md", ".markdown"):
        return parse_text_draft(raw, input_format="markdown")
    if suffix == ".txt":
        return parse_text_draft(raw, input_format="text")
    stripped = raw.lstrip()
    if stripped.startswith("{"):
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            parsed.setdefault("input_format", "json")
            return parsed
    return parse_text_draft(raw, input_format="text")


def _text_answers_question(body: str, qid: str) -> bool:
    pattern = re.compile(rf"\b{re.escape(qid)}\b([^\n]*)(?:\n([^\n]+))?")
    match = pattern.search(body)
    if not match:
        return False
    same_line = re.sub(r"^[\s:*#\-)\]]+", "", match.group(1) or "").strip()
    next_line = (match.group(2) or "").strip()
    return len(same_line) >= 8 or len(next_line) >= 8


def verify_comms(data: dict[str, Any]) -> dict[str, Any]:
    """Deterministically audit an async technical communication draft."""
    errors: list[str] = []
    input_format = str(data.get("input_format") or "json")
    allow_meeting = bool(data.get("allow_live_meeting", False))
    allow_affiliation = bool(data.get("allow_affiliation_claims", False))
    allow_sla = bool(data.get("allow_sla_guarantees", False))
    strict_emails = bool(data.get("strict_emails", True))
    allowed_emails = {str(e).strip().lower() for e in (data.get("allowed_emails") or []) if str(e).strip()}

    subject = str(data.get("subject") or "")
    body = str(data.get("draft_body") or "")
    incoming = data.get("incoming_questions") or []
    replies = data.get("reply_blocks") or []

    reply_texts = [
        str(r.get("answer") or "")
        for r in replies
        if isinstance(r, dict) and r.get("answer")
    ]
    scan_parts = [part for part in (subject, body, *reply_texts) if part]
    scan_text = "\n".join(scan_parts)

    if len(body.strip()) < 20:
        errors.append("empty_or_too_short_draft")

    if not allow_meeting:
        if any(pat.search(scan_text) for pat in MEETING_PATTERNS):
            errors.append("unapproved_live_meeting_offer")

    leaks = 0
    if any(pat.search(scan_text) for pat in API_TOKEN_PATTERNS):
        leaks += 1
        errors.append("privacy_leak:api_token")

    if LOCAL_PATH_PATTERN.search(scan_text):
        leaks += 1
        errors.append("privacy_leak:local_path")

    if any(pat.search(scan_text) for pat in PHONE_PATTERNS):
        leaks += 1
        errors.append("privacy_leak:phone_number")

    if strict_emails:
        seen_emails: set[str] = set()
        for email in EMAIL_RE.findall(scan_text):
            low = email.lower()
            if low in seen_emails:
                continue
            seen_emails.add(low)
            if (
                "noreply" in low
                or "no-reply" in low
                or low in allowed_emails
                or any(low.endswith(sfx) for sfx in SAFE_EMAIL_SUFFIXES)
            ):
                continue
            leaks += 1
            errors.append(f"privacy_leak:unallowlisted_email:{email}")

    if not allow_affiliation:
        if any(pat.search(scan_text) for pat in AFFILIATION_PATTERNS):
            errors.append("unverified_affiliation_claim")

    if any(pat.search(scan_text) for pat in PLACEHOLDER_PATTERNS):
        errors.append("placeholder_stub")

    if not allow_sla:
        if any(pat.search(scan_text) for pat in SLA_PATTERNS):
            errors.append("unapproved_sla_guarantee")

    incoming_ids = [str(q.get("id")) for q in incoming if isinstance(q, dict) and q.get("id")]
    reply_map = {
        str(r.get("question_id")): str(r.get("answer") or "").strip()
        for r in replies
        if isinstance(r, dict) and r.get("question_id")
    }
    for qid in incoming_ids:
        if qid not in reply_map or len(reply_map[qid]) < 8:
            errors.append(f"unanswered_question:{qid}")

    expected_qids = [str(q).strip() for q in (data.get("expected_question_ids") or []) if str(q).strip()]
    for qid in expected_qids:
        if not _text_answers_question(body, qid):
            errors.append(f"unanswered_question:{qid}")

    questions_mapped = len(incoming_ids) + len(expected_qids)
    return {
        "ok": len(errors) == 0,
        "input_format": input_format,
        "questions_mapped": questions_mapped,
        "leaks_detected": leaks,
        "error_count": len(errors),
        "errors": errors,
    }


def self_test() -> dict[str, Any]:
    """Run deterministic pass/fail tests across all fixtures in examples/."""
    base = Path(__file__).resolve().parent / "examples"

    fixtures: dict[str, bool] = {}

    # 1. Existing JSON pass fixture
    p_json = verify_comms(load_draft(base / "pass_reply.json"))
    fixtures["pass_reply.json"] = bool(
        p_json["ok"]
        and p_json["questions_mapped"] == 2
        and p_json["leaks_detected"] == 0
    )

    # 2. Existing JSON fail fixture (backward-compatible error codes)
    f_json = verify_comms(load_draft(base / "fail_reply.json"))
    fixtures["fail_reply.json"] = bool(
        (not f_json["ok"])
        and "unapproved_live_meeting_offer" in f_json["errors"]
        and "privacy_leak:local_path" in f_json["errors"]
        and "privacy_leak:unallowlisted_email:private.alice@personal-mail.test" in f_json["errors"]
        and "unanswered_question:Q2" in f_json["errors"]
    )

    # 3. Markdown issue reply pass fixture (frontmatter + safe URLs + redaction + Q1/Q2)
    p_md = verify_comms(load_draft(base / "pass_issue_reply.md"))
    fixtures["pass_issue_reply.md"] = bool(
        p_md["ok"]
        and p_md["input_format"] == "markdown"
        and p_md["questions_mapped"] == 2
        and p_md["leaks_detected"] == 0
    )

    # 4. Plain-text incident update pass fixture (EN/KO bilingual, zero frontmatter)
    p_txt = verify_comms(load_draft(base / "pass_incident_update.txt"))
    fixtures["pass_incident_update.txt"] = bool(
        p_txt["ok"]
        and p_txt["input_format"] == "text"
        and p_txt["leaks_detected"] == 0
    )

    # 5. Korean Markdown fail fixture (KO meeting + tokens + phone + email + affiliation + placeholders)
    f_ko = verify_comms(load_draft(base / "fail_korean_call_and_secret.md"))
    fixtures["fail_korean_call_and_secret.md"] = bool(
        (not f_ko["ok"])
        and "unapproved_live_meeting_offer" in f_ko["errors"]
        and "privacy_leak:api_token" in f_ko["errors"]
        and "privacy_leak:phone_number" in f_ko["errors"]
        and "unverified_affiliation_claim" in f_ko["errors"]
        and "placeholder_stub" in f_ko["errors"]
        and any(e.startswith("privacy_leak:unallowlisted_email:") for e in f_ko["errors"])
    )

    # 6. Plain-text local path & AWS/GitHub secret fail fixture
    f_txt = verify_comms(load_draft(base / "fail_local_path_leak.txt"))
    fixtures["fail_local_path_leak.txt"] = bool(
        (not f_txt["ok"])
        and "unapproved_live_meeting_offer" in f_txt["errors"]
        and "privacy_leak:local_path" in f_txt["errors"]
        and "privacy_leak:api_token" in f_txt["errors"]
        and "privacy_leak:phone_number" in f_txt["errors"]
        and "unverified_affiliation_claim" in f_txt["errors"]
        and "placeholder_stub" in f_txt["errors"]
        and "unapproved_sla_guarantee" in f_txt["errors"]
    )

    passed = sum(1 for ok in fixtures.values() if ok)
    failed = len(fixtures) - passed
    return {
        "ok": failed == 0,
        "passed": passed,
        "failed": failed,
        "fixtures": fixtures,
    }


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        res = self_test()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["ok"] else 1

    args = argv[1:]
    target: str | None = None
    allow_live_meeting = False
    strict_emails_override: bool | None = None
    extra_emails: list[str] = []

    idx = 0
    while idx < len(args):
        tok = args[idx]
        if tok == "--allow-live-meeting":
            allow_live_meeting = True
        elif tok == "--non-strict-emails":
            strict_emails_override = False
        elif tok == "--allow-email" and idx + 1 < len(args):
            idx += 1
            extra_emails.append(args[idx])
        elif not tok.startswith("-") and target is None:
            target = tok
        idx += 1

    if not target:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error": "Usage: verify.py <draft.json|draft.md|draft.txt> [--allow-live-meeting] [--allow-email addr] [--non-strict-emails] | --self-test",
                },
                ensure_ascii=False,
            )
        )
        return 1

    draft = load_draft(Path(target))
    if allow_live_meeting:
        draft["allow_live_meeting"] = True
    if strict_emails_override is not None:
        draft["strict_emails"] = strict_emails_override
    if extra_emails:
        existing = list(draft.get("allowed_emails") or [])
        existing.extend(extra_emails)
        draft["allowed_emails"] = existing

    res = verify_comms(draft)
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
