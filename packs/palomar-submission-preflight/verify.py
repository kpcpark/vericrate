"""Deterministic verifier for palomar-submission-preflight."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

VALID_RELATIONSHIPS = {
    "exact",
    "equivalent",
    "generalizes",
    "specializes",
    "partial",
    "counterexample",
    "formalizes",
}
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
DOI_OR_ARXIV_RE = re.compile(r"^(10\.\d{4,9}/\S+|[0-9]{4}\.[0-9]{4,5}(?:v[0-9]+)?)$")


def verify_submission(data: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    meta = data.get("formalization_yaml")
    if not isinstance(meta, dict):
        return {"ok": False, "errors": ["missing_formalization_yaml"]}

    for field in ("id", "title", "theorem_name", "lean_toolchain"):
        if not str(meta.get(field) or "").strip():
            errors.append(f"yaml_missing:{field}")

    rel = str(meta.get("relationship") or "").strip().lower()
    if rel not in VALID_RELATIONSHIPS:
        errors.append(f"yaml_invalid_relationship:{rel}")

    sha = str(data.get("commit_sha") or "").strip()
    if not HEX40_RE.fullmatch(sha):
        errors.append("invalid_commit_sha")

    source_ref = str(data.get("source_ref") or "").strip()
    if not DOI_OR_ARXIV_RE.fullmatch(source_ref):
        errors.append("missing_or_invalid_source_ref")

    challenge = str(data.get("challenge_lean") or "")
    solution = str(data.get("solution_lean") or "")

    if not challenge.strip():
        errors.append("missing_challenge_lean")
    elif re.search(r"(?:^|\n)\s*import\s+\S*Solution\b", challenge):
        errors.append("challenge_imports_solution")

    if not solution.strip():
        errors.append("missing_solution_lean")
    else:
        if re.search(r"\bsorry\b", solution):
            errors.append("solution_contains_sorry")
        if re.search(r"(?:^|\n)\s*axiom\s+", solution):
            errors.append("solution_contains_custom_axiom")
        if re.search(r"\bnative_decide\b", solution):
            errors.append("solution_contains_native_decide")

    return {
        "ok": len(errors) == 0,
        "relationship": rel,
        "errors": errors,
    }


def self_test() -> dict[str, Any]:
    base = Path(__file__).resolve().parent / "examples"
    p = verify_submission(json.loads((base / "pass_submission.json").read_text(encoding="utf-8")))
    f = verify_submission(json.loads((base / "fail_submission.json").read_text(encoding="utf-8")))
    passed = int(p["ok"]) + int(
        (not f["ok"])
        and "challenge_imports_solution" in f["errors"]
        and "solution_contains_sorry" in f["errors"]
    )
    failed = 2 - passed
    return {"ok": failed == 0, "passed": passed, "failed": failed}


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        res = self_test()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["ok"] else 1
    if len(argv) < 2:
        print(json.dumps({"ok": False, "error": "Usage: verify.py <submission.json> | --self-test"}))
        return 1
    res = verify_submission(json.loads(Path(argv[1]).read_text(encoding="utf-8")))
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
