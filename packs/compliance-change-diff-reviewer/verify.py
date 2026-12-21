"""Deterministic verifier for compliance-change-diff-reviewer."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

VALID_TYPES = {"added", "modified", "removed"}
VALID_DIRECTIONS = {"strictened", "neutral", "relaxed"}
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def verify_compliance_diff(data: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    base_v = str(data.get("baseline_version") or "").strip()
    target_v = str(data.get("target_version") or "").strip()
    if not base_v or not target_v:
        errors.append("missing_version_bounds")
    elif base_v == target_v:
        errors.append("identical_baseline_and_target_version")

    signoffs = data.get("signoff_matrix")
    if not isinstance(signoffs, list) or not signoffs:
        errors.append("missing_signoff_matrix")
        signoff_roles: set[str] = set()
    else:
        signoff_roles = {
            str(s.get("role") or "").strip()
            for s in signoffs
            if isinstance(s, dict) and str(s.get("role") or "").strip()
        }

    changes = data.get("changes")
    if not isinstance(changes, list) or not changes:
        return {"ok": False, "errors": errors + ["missing_changes"]}

    strictened_count = 0
    for idx, ch in enumerate(changes):
        if not isinstance(ch, dict):
            errors.append(f"change[{idx}]:not_object")
            continue
        cid = str(ch.get("change_id") or f"CHG-{idx+1}")
        ctype = ch.get("change_type")
        direction = ch.get("impact_direction")
        before = str(ch.get("before_text") or "").strip()
        after = str(ch.get("after_text") or "").strip()

        if ctype not in VALID_TYPES:
            errors.append(f"{cid}:invalid_change_type")
        if direction not in VALID_DIRECTIONS:
            errors.append(f"{cid}:invalid_impact_direction")
        if ctype == "modified" and (not before or not after or before == after):
            errors.append(f"{cid}:modified_requires_distinct_before_and_after")
        if ctype == "added" and not after:
            errors.append(f"{cid}:added_requires_after_text")
        if ctype == "removed" and not before:
            errors.append(f"{cid}:removed_requires_before_text")
        if not str(ch.get("clause_ref") or "").strip():
            errors.append(f"{cid}:missing_clause_ref")

        controls = ch.get("affected_controls")
        if not isinstance(controls, list) or not controls:
            errors.append(f"{cid}:missing_affected_controls")

        if direction == "strictened":
            strictened_count += 1
            owner = str(ch.get("owner_role") or "").strip()
            due = str(ch.get("remediation_due") or "").strip()
            if not owner:
                errors.append(f"{cid}:strictened_missing_owner_role")
            elif owner not in signoff_roles:
                errors.append(f"{cid}:owner_missing_from_signoff_matrix:{owner}")
            if not ISO_DATE_RE.fullmatch(due):
                errors.append(f"{cid}:strictened_invalid_remediation_due")

    return {
        "ok": len(errors) == 0,
        "changes_checked": len(changes),
        "strictened_count": strictened_count,
        "errors": errors,
    }


def self_test() -> dict[str, Any]:
    base = Path(__file__).resolve().parent / "examples"
    p = verify_compliance_diff(json.loads((base / "pass_diff.json").read_text(encoding="utf-8")))
    f = verify_compliance_diff(json.loads((base / "fail_diff.json").read_text(encoding="utf-8")))
    passed = int(p["ok"]) + int((not f["ok"]) and "CHG-1:strictened_invalid_remediation_due" in f["errors"])
    failed = 2 - passed
    return {"ok": failed == 0, "passed": passed, "failed": failed}


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        res = self_test()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["ok"] else 1
    if len(argv) < 2:
        print(json.dumps({"ok": False, "error": "Usage: verify.py <diff.json> | --self-test"}))
        return 1
    res = verify_compliance_diff(json.loads(Path(argv[1]).read_text(encoding="utf-8")))
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
