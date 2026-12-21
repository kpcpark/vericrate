"""Deterministic verifier for external-oss-pr-guardian."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

CI_CLAIM_RE = re.compile(r"\b(ci\s+passed|all\s+ci\s+(?:checks\s+)?(?:green|pass(?:ed)?)|github\s+actions\s+passed)\b", re.IGNORECASE)
FORBIDDEN_FILE_PATTERNS = (".env", "scratch/", "tmp/", ".DS_Store")
VALID_SCOPES = {"exact", "subset", "conditional"}


def verify_pr(data: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    changed = data.get("changed_files")
    if not isinstance(changed, list) or not changed:
        return {"ok": False, "errors": ["missing_changed_files"]}

    max_files = int(data.get("max_files", 12))
    if len(changed) > max_files:
        errors.append(f"diff_too_large:{len(changed)}>{max_files}")

    prefixes = [str(p) for p in (data.get("allowed_prefixes") or [])]
    for fpath in changed:
        s = str(fpath)
        if any(tok in s for tok in FORBIDDEN_FILE_PATTERNS):
            errors.append(f"forbidden_file_in_diff:{s}")
        if prefixes and not any(s.startswith(pref) for pref in prefixes):
            errors.append(f"out_of_scope_file:{s}")

    logs = data.get("verification_log")
    if not isinstance(logs, list) or not logs:
        errors.append("missing_verification_log")
        logs = []

    has_passing_ci = False
    for idx, entry in enumerate(logs):
        if not isinstance(entry, dict):
            errors.append(f"log[{idx}]:not_object")
            continue
        env = entry.get("environment")
        if env not in ("local", "ci"):
            errors.append(f"log[{idx}]:invalid_environment:{env}")
        if not str(entry.get("command") or "").strip():
            errors.append(f"log[{idx}]:missing_command")
        if entry.get("exit_code") != 0:
            errors.append(f"log[{idx}]:nonzero_exit_code:{entry.get('exit_code')}")
        elif env == "ci":
            has_passing_ci = True

    desc = str(data.get("pr_description") or "")
    if CI_CLAIM_RE.search(desc) and not has_passing_ci:
        errors.append("false_ci_pass_claim_without_ci_log")

    changed_set = {str(p) for p in changed}
    claims = data.get("claims") or []
    for idx, claim in enumerate(claims):
        if not isinstance(claim, dict):
            errors.append(f"claim[{idx}]:not_object")
            continue
        if claim.get("scope_bound") not in VALID_SCOPES:
            errors.append(f"claim[{idx}]:invalid_scope_bound")
        ev = str(claim.get("evidence_file") or "")
        if ev not in changed_set:
            errors.append(f"claim[{idx}]:evidence_file_not_in_diff:{ev}")

    return {
        "ok": len(errors) == 0,
        "files_checked": len(changed),
        "claims_checked": len(claims),
        "errors": errors,
    }


def self_test() -> dict[str, Any]:
    base = Path(__file__).resolve().parent / "examples"
    p = verify_pr(json.loads((base / "pass_pr.json").read_text(encoding="utf-8")))
    f = verify_pr(json.loads((base / "fail_pr.json").read_text(encoding="utf-8")))
    passed = int(p["ok"]) + int(
        (not f["ok"])
        and "false_ci_pass_claim_without_ci_log" in f["errors"]
        and "out_of_scope_file:unrelated/script.py" in f["errors"]
    )
    failed = 2 - passed
    return {"ok": failed == 0, "passed": passed, "failed": failed}


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        res = self_test()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["ok"] else 1
    if len(argv) < 2:
        print(json.dumps({"ok": False, "error": "Usage: verify.py <pr_audit.json> | --self-test"}))
        return 1
    res = verify_pr(json.loads(Path(argv[1]).read_text(encoding="utf-8")))
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
