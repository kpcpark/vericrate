"""Deterministic verifier for contract-clause-risk-auditor."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

REQUIRED_CATEGORIES = {
    "liability_cap",
    "indemnification",
    "ip_ownership",
    "data_protection",
    "termination_renewal",
    "governing_law",
}
VALID_RISKS = {"low", "medium", "high"}


def verify_contract_review(data: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    if data.get("not_legal_advice_disclaimer") is not True:
        errors.append("missing_human_counsel_disclaimer")
    if not isinstance(data.get("document_name"), str) or not data["document_name"].strip():
        errors.append("missing_document_name")

    clauses = data.get("clauses")
    if not isinstance(clauses, list) or not clauses:
        return {"ok": False, "errors": errors + ["missing_clauses"]}

    seen_categories: set[str] = set()
    high_risk_count = 0

    for idx, clause in enumerate(clauses):
        if not isinstance(clause, dict):
            errors.append(f"clause[{idx}]:not_object")
            continue
        cat = str(clause.get("category") or "")
        seen_categories.add(cat)
        present = clause.get("present")
        risk = clause.get("risk_level")
        if risk not in VALID_RISKS:
            errors.append(f"clause[{cat or idx}]:invalid_risk_level")
        if not isinstance(present, bool):
            errors.append(f"clause[{cat or idx}]:missing_present_bool")
        elif present:
            if not str(clause.get("section_ref") or "").strip():
                errors.append(f"clause[{cat}]:missing_section_ref")
            if not str(clause.get("excerpt_anchor") or "").strip():
                errors.append(f"clause[{cat}]:missing_excerpt_anchor")
        else:
            if risk != "high":
                errors.append(f"clause[{cat}]:omitted_required_clause_must_be_high_risk")

        if risk == "high":
            high_risk_count += 1
            if not str(clause.get("redline_proposal") or "").strip():
                errors.append(f"clause[{cat}]:high_risk_missing_redline")
            if not str(clause.get("escalation_role") or "").strip():
                errors.append(f"clause[{cat}]:high_risk_missing_escalation_role")

    missing = sorted(REQUIRED_CATEGORIES - seen_categories)
    for m in missing:
        errors.append(f"omitted_category:{m}")

    return {
        "ok": len(errors) == 0,
        "categories_covered": len(REQUIRED_CATEGORIES & seen_categories),
        "high_risk_count": high_risk_count,
        "errors": errors,
    }


def self_test() -> dict[str, Any]:
    base = Path(__file__).resolve().parent / "examples"
    p = verify_contract_review(json.loads((base / "pass_review.json").read_text(encoding="utf-8")))
    f = verify_contract_review(json.loads((base / "fail_review.json").read_text(encoding="utf-8")))
    passed = int(p["ok"]) + int((not f["ok"]) and "omitted_category:data_protection" in f["errors"])
    failed = 2 - passed
    return {"ok": failed == 0, "passed": passed, "failed": failed}


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        res = self_test()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["ok"] else 1
    if len(argv) < 2:
        print(json.dumps({"ok": False, "error": "Usage: verify.py <review.json> | --self-test"}))
        return 1
    res = verify_contract_review(json.loads(Path(argv[1]).read_text(encoding="utf-8")))
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
