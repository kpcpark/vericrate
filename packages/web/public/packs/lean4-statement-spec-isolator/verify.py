"""Deterministic verifier for lean4-statement-spec-isolator."""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

ALLOWED_IMPORTS = ("Mathlib", "Std", "Init", "Batteries", "Aesop", "Qq")
BANNED_PROOF_TOKENS = [
    ("sorry", re.compile(r"\bsorry\b")),
    ("custom_axiom", re.compile(r"(?:^|\n)\s*(?:private\s+|protected\s+)?axiom\s+")),
    ("native_decide", re.compile(r"\bnative_decide\b")),
    ("unsafe", re.compile(r"(?:^|\n)\s*unsafe\s+")),
    ("implemented_by", re.compile(r"@\[[^\]]*\bimplemented_by\b")),
    ("extern", re.compile(r"@\[[^\]]*\bextern\b")),
    ("csimp", re.compile(r"@\[[^\]]*\bcsimp\b")),
]
HEX64_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")


def _strip_comments(src: str) -> str:
    out: list[str] = []
    i, n, depth = 0, len(src), 0
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if depth > 0:
            if ch == "/" and nxt == "-":
                depth += 1
                i += 2
            elif ch == "-" and nxt == "/":
                depth -= 1
                i += 2
            else:
                out.append("\n" if ch == "\n" else " ")
                i += 1
        elif ch == "-" and nxt == "-":
            while i < n and src[i] != "\n":
                i += 1
        elif ch == "/" and nxt == "-":
            depth = 1
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def verify_spec_bundle(data: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    stmt_raw = str(data.get("statement_source") or "")
    proof_raw = str(data.get("proof_source") or "")
    guide_raw = str(data.get("review_guide_md") or "")

    if not stmt_raw.strip():
        return {"ok": False, "errors": ["empty_statement_source"]}

    stmt_clean = _strip_comments(stmt_raw)
    proof_clean = _strip_comments(proof_raw)

    if re.search(r":=\s*by\b", stmt_clean):
        errors.append("statement_contains_tactic_proof")

    for line in stmt_clean.splitlines():
        s = line.strip()
        if s.startswith("import "):
            mod = s[len("import ") :].strip().split()[0]
            if not mod.startswith(ALLOWED_IMPORTS):
                errors.append(f"statement_non_mathlib_import:{mod}")

    for label, text in (("statement", stmt_clean), ("proof", proof_clean)):
        for code, pat in BANNED_PROOF_TOKENS:
            if pat.search(text):
                errors.append(f"{label}_forbidden_token:{code}")

    stmt_lf = stmt_raw.replace("\r\n", "\n").encode("utf-8")
    actual_sha = hashlib.sha256(stmt_lf).hexdigest()
    guide_hashes = {m.group(0).lower() for m in HEX64_RE.finditer(guide_raw)}
    if not guide_hashes:
        errors.append("review_guide_missing_sha256")
    elif actual_sha not in guide_hashes:
        errors.append("review_guide_sha256_mismatch")

    return {
        "ok": len(errors) == 0,
        "statement_sha256": actual_sha,
        "errors": errors,
    }


def self_test() -> dict[str, Any]:
    base = Path(__file__).resolve().parent / "examples"
    p = verify_spec_bundle(json.loads((base / "pass_spec.json").read_text(encoding="utf-8")))
    f = verify_spec_bundle(json.loads((base / "fail_spec.json").read_text(encoding="utf-8")))
    passed = int(p["ok"]) + int(
        (not f["ok"])
        and "statement_contains_tactic_proof" in f["errors"]
        and "proof_forbidden_token:sorry" in f["errors"]
    )
    failed = 2 - passed
    return {"ok": failed == 0, "passed": passed, "failed": failed}


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        res = self_test()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["ok"] else 1
    if len(argv) < 2:
        print(json.dumps({"ok": False, "error": "Usage: verify.py <spec_bundle.json> | --self-test"}))
        return 1
    res = verify_spec_bundle(json.loads(Path(argv[1]).read_text(encoding="utf-8")))
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
