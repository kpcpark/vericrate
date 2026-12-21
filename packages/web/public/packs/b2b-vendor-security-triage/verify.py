"""Deterministic verifier for b2b-vendor-security-triage."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
VALID_ANSWERS = {"yes", "partial", "no", "na", "unknown"}


def verify_triage(data: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    eval_date = str(data.get("evaluation_date") or "").strip()
    if not ISO_DATE_RE.fullmatch(eval_date):
        errors.append("invalid_evaluation_date")

    catalog = data.get("evidence_catalog")
    if not isinstance(catalog, list) or not catalog:
        errors.append("missing_evidence_catalog")
        catalog = []

    evidence_map: dict[str, dict[str, Any]] = {}
    for idx, doc in enumerate(catalog):
        if not isinstance(doc, dict):
            errors.append(f"evidence[{idx}]:not_object")
            continue
        did = str(doc.get("doc_id") or "").strip()
        valid_until = str(doc.get("valid_until") or "").strip()
        if not did:
            errors.append(f"evidence[{idx}]:missing_doc_id")
            continue
        if not ISO_DATE_RE.fullmatch(valid_until):
            errors.append(f"evidence[{did}]:invalid_valid_until")
        evidence_map[did] = doc

    answers = data.get("answers")
    if not isinstance(answers, list) or not answers:
        return {"ok": False, "errors": errors + ["missing_answers"]}

    anchored_count = 0
    for idx, ans in enumerate(answers):
        if not isinstance(ans, dict):
            errors.append(f"answer[{idx}]:not_object")
            continue
        qid = str(ans.get("question_id") or f"Q{idx+1}")
        val = ans.get("answer")
        if val not in VALID_ANSWERS:
            errors.append(f"{qid}:invalid_answer:{val}")
            continue

        refs = ans.get("evidence_refs") or []
        if val in ("yes", "partial"):
            if not isinstance(refs, list) or not refs:
                errors.append(f"{qid}:unsupported_affirmative_without_evidence")
            else:
                anchored_count += 1
                for ref in refs:
                    if not isinstance(ref, dict):
                        errors.append(f"{qid}:malformed_evidence_ref")
                        continue
                    did = str(ref.get("doc_id") or "").strip()
                    anchor = str(ref.get("section_anchor") or "").strip()
                    if did not in evidence_map:
                        errors.append(f"{qid}:unknown_doc_id:{did}")
                    else:
                        vu = str(evidence_map[did].get("valid_until") or "")
                        if ISO_DATE_RE.fullmatch(eval_date) and ISO_DATE_RE.fullmatch(vu) and vu < eval_date:
                            errors.append(f"{qid}:expired_evidence:{did}")
                    if not anchor:
                        errors.append(f"{qid}:missing_section_anchor")

        if val in ("partial", "no", "unknown"):
            has_comp = bool(str(ans.get("compensating_control") or "").strip())
            flagged = ans.get("requires_human_review") is True
            if not has_comp and not flagged:
                errors.append(f"{qid}:gap_requires_compensating_control_or_human_review")

    return {
        "ok": len(errors) == 0,
        "answers_checked": len(answers),
        "evidence_anchored": anchored_count,
        "errors": errors,
    }


def self_test() -> dict[str, Any]:
    base = Path(__file__).resolve().parent / "examples"
    p = verify_triage(json.loads((base / "pass_triage.json").read_text(encoding="utf-8")))
    f = verify_triage(json.loads((base / "fail_triage.json").read_text(encoding="utf-8")))
    passed = int(p["ok"]) + int(
        (not f["ok"])
        and "Q1:unsupported_affirmative_without_evidence" in f["errors"]
        and "Q2:expired_evidence:EV-OLD" in f["errors"]
    )
    failed = 2 - passed
    return {"ok": failed == 0, "passed": passed, "failed": failed}


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        res = self_test()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["ok"] else 1
    if len(argv) < 2:
        print(json.dumps({"ok": False, "error": "Usage: verify.py <questionnaire.json> | --self-test"}))
        return 1
    res = verify_triage(json.loads(Path(argv[1]).read_text(encoding="utf-8")))
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
