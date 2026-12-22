"""Deterministic Lean 4 / Palomar pre-flight verifier for palomar-submission-preflight.

Supports both:
  1. Legacy/structured submission JSON (`submission.json`)
  2. Real Lean 4 repository directories (`./my-palomar-repo/`) containing
     `lean-toolchain`, `formalization.yaml`, `Challenge.lean`, and `Solution.lean`.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

VALID_RELATIONSHIPS: frozenset[str] = frozenset(
    {
        "exact",
        "equivalent",
        "generalizes",
        "generalized",
        "specializes",
        "restricted",
        "partial",
        "counterexample",
        "formalizes",
        "extends",
        "open",
    }
)

IGNORED_DIRS: frozenset[str] = frozenset({".lake", ".git", "build", "node_modules", "__pycache__"})
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
DOI_OR_ARXIV_RE = re.compile(r"^(?:10\.\d{4,9}/\S+|[0-9]{4}\.[0-9]{4,5}(?:v[0-9]+)?)$")
TOOLCHAIN_RE = re.compile(r"^leanprover/lean4:[A-Za-z0-9._+-]+$")

TRUST_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("sorry", re.compile(r"\bsorry\b")),
    ("custom_axiom", re.compile(r"(?:^|\n)\s*(?:private\s+|protected\s+)?axiom\s+")),
    ("native_decide", re.compile(r"\bnative_decide\b")),
    ("unsafe", re.compile(r"(?:^|\n)\s*unsafe\s+")),
    ("implemented_by", re.compile(r"@\[[^\]]*\bimplemented_by\b")),
    ("extern_attr", re.compile(r"@\[[^\]]*\bextern\b")),
    ("csimp_attr", re.compile(r"@\[[^\]]*\bcsimp\b")),
    ("partial_def", re.compile(r"(?:^|\n)\s*(?:private\s+|protected\s+)?partial\s+def\b")),
    ("io_call", re.compile(r"\bIO\.")),
    ("run_cmd", re.compile(r"(?:^|\n)\s*run_cmd\b")),
]

IMPORT_SOLUTION_RE = re.compile(r"(?:^|\n)\s*import\s+\S*Solution\b")
THEOREM_SIG_RE = re.compile(
    r"^\s*(?:@\[[^\]]*\]\s*)*(?:protected\s+)?(theorem|lemma)\s+([A-Za-z_][A-Za-z0-9_.']*)\b([^:\n]*:[^\n:=]+)"
)
PLACEHOLDER_VALUES: frozenset[str] = frozenset({"tbd", "todo", "xxx", "placeholder", "none", "null", "n/a"})

HIDDEN_UNICODE_RANGES: tuple[tuple[int, int], ...] = (
    (0x202A, 0x202E),
    (0x2066, 0x2069),
    (0x200B, 0x200F),
    (0x2060, 0x2064),
)
HIDDEN_UNICODE_SINGLES: frozenset[int] = frozenset({0x061C, 0x180E, 0xFEFF})


def _has_hidden_unicode(text: str) -> tuple[int, int] | None:
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if cp == 0xFEFF and idx == 0:
            continue
        if cp in HIDDEN_UNICODE_SINGLES or any(lo <= cp <= hi for lo, hi in HIDDEN_UNICODE_RANGES):
            return text.count("\n", 0, idx) + 1, cp
    return None


def strip_lean_comments_and_strings(source: str) -> str:
    """Strip Lean 4 `--` comments, nested `/- ... -/` comments, and string literals preserving line numbers."""
    out: list[str] = []
    i = 0
    n = len(source)
    block_depth = 0
    in_string = False

    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""

        if block_depth > 0:
            if ch == "/" and nxt == "-":
                block_depth += 1
                out.append("  ")
                i += 2
            elif ch == "-" and nxt == "/":
                block_depth -= 1
                out.append("  ")
                i += 2
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
            continue

        if in_string:
            if ch == "\\" and i + 1 < n:
                out.append("  ")
                i += 2
            elif ch == '"':
                in_string = False
                out.append('"')
                i += 1
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
            continue

        if ch == "-" and nxt == "-":
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "-":
            block_depth = 1
            out.append("  ")
            i += 2
            continue
        if ch == '"':
            in_string = True
            out.append('"')
            i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def _parse_simple_yaml(raw: str) -> dict[str, str]:
    """Parse top-level scalar key: value fields from formalization.yaml using stdlib only."""
    parsed: dict[str, str] = {}
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or stripped.startswith("-"):
            continue
        if line[0].isspace():
            continue
        if ":" not in stripped:
            continue
        key, val = stripped.split(":", 1)
        key_clean = key.strip()
        val_clean = val.strip()
        if "#" in val_clean and not (val_clean.startswith('"') or val_clean.startswith("'")):
            val_clean = val_clean.split("#", 1)[0].strip()
        if len(val_clean) >= 2 and val_clean[0] == val_clean[-1] and val_clean[0] in ("'", '"'):
            val_clean = val_clean[1:-1]
        if key_clean:
            parsed[key_clean] = val_clean.strip()
    return parsed


def _normalize_sig(sig: str) -> str:
    return re.sub(r"\s+", " ", sig.strip())


def _extract_theorem_sigs(cleaned_lean: str) -> dict[str, str]:
    sigs: dict[str, str] = {}
    for line in cleaned_lean.splitlines():
        m = THEOREM_SIG_RE.match(line)
        if m:
            sigs[m.group(2)] = _normalize_sig(m.group(3))
    return sigs


def _scan_lean_trust(
    cleaned: str,
    *,
    allow_sorry: bool,
    rel_file: str,
    code_prefix: str = "",
) -> tuple[list[str], list[dict[str, Any]]]:
    errors: list[str] = []
    findings: list[dict[str, Any]] = []
    for token_code, pattern in TRUST_PATTERNS:
        if token_code == "sorry" and allow_sorry:
            continue
        for m in pattern.finditer(cleaned):
            line_no = cleaned.count("\n", 0, m.start()) + 1
            err_code = f"{code_prefix}{token_code}" if code_prefix else f"lean_{token_code}"
            if err_code not in errors:
                errors.append(err_code)
            findings.append(
                {
                    "severity": "error",
                    "code": err_code,
                    "file": rel_file,
                    "line": line_no,
                    "message": f"Forbidden Lean trust-boundary token '{token_code}' detected outside comments/strings",
                }
            )
    return errors, findings


def verify_submission(data: dict[str, Any]) -> dict[str, Any]:
    """Verify legacy/structured JSON submission payload (100% backward compatible)."""
    errors: list[str] = []
    findings: list[dict[str, Any]] = []
    meta = data.get("formalization_yaml")
    if not isinstance(meta, dict):
        return {
            "ok": False,
            "mode": "json",
            "errors": ["missing_formalization_yaml"],
            "findings": [
                {
                    "severity": "error",
                    "code": "missing_formalization_yaml",
                    "file": "submission.json",
                    "line": 1,
                    "message": "Missing formalization_yaml object",
                }
            ],
        }

    for field in ("id", "title", "theorem_name", "lean_toolchain"):
        val = str(meta.get(field) or "").strip()
        if not val or val.lower() in PLACEHOLDER_VALUES:
            errors.append(f"yaml_missing:{field}")

    tc = str(meta.get("lean_toolchain") or "").strip()
    if tc and not TOOLCHAIN_RE.fullmatch(tc):
        errors.append("invalid_lean_toolchain")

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

    for label, text in (("Challenge.lean", challenge), ("Solution.lean", solution)):
        hidden = _has_hidden_unicode(text)
        if hidden is not None:
            errors.append("hidden_unicode")
            findings.append(
                {
                    "severity": "error",
                    "code": "hidden_unicode",
                    "file": label,
                    "line": hidden[0],
                    "message": f"Hidden Unicode control character U+{hidden[1]:04X} detected",
                }
            )

    if not challenge.strip():
        errors.append("missing_challenge_lean")
    else:
        chal_clean = strip_lean_comments_and_strings(challenge)
        if IMPORT_SOLUTION_RE.search(chal_clean):
            errors.append("challenge_imports_solution")
            findings.append(
                {
                    "severity": "error",
                    "code": "challenge_imports_solution",
                    "file": "Challenge.lean",
                    "line": 1,
                    "message": "Challenge.lean must not import Solution.lean",
                }
            )
        c_errs, c_findings = _scan_lean_trust(
            chal_clean, allow_sorry=True, rel_file="Challenge.lean", code_prefix="challenge_contains_"
        )
        errors.extend(e for e in c_errs if e not in errors)
        findings.extend(c_findings)

    if not solution.strip():
        errors.append("missing_solution_lean")
    else:
        sol_clean = strip_lean_comments_and_strings(solution)
        s_errs, s_findings = _scan_lean_trust(
            sol_clean, allow_sorry=False, rel_file="Solution.lean", code_prefix="solution_contains_"
        )
        errors.extend(e for e in s_errs if e not in errors)
        findings.extend(s_findings)

    return {
        "ok": len(errors) == 0,
        "mode": "json",
        "relationship": rel,
        "errors": errors,
        "findings": findings,
    }


def verify_repo(repo_dir: Path) -> dict[str, Any]:
    """Audit a real Lean 4 / Palomar-compatible repository directory."""
    repo_dir = repo_dir.resolve()
    errors: list[str] = []
    findings: list[dict[str, Any]] = []

    def _add(code: str, rel_file: str, line: int, message: str) -> None:
        if code not in errors:
            errors.append(code)
        findings.append(
            {
                "severity": "error",
                "code": code,
                "file": rel_file,
                "line": line,
                "message": message,
            }
        )

    # 1. Check lean-toolchain presence & format
    tc_path = repo_dir / "lean-toolchain"
    toolchain_value = ""
    if not tc_path.is_file():
        _add("missing_lean_toolchain", "lean-toolchain", 1, "Required lean-toolchain file not found")
    else:
        tc_raw = tc_path.read_text(encoding="utf-8", errors="replace")
        hidden = _has_hidden_unicode(tc_raw)
        if hidden is not None:
            _add("hidden_unicode", "lean-toolchain", hidden[0], f"Hidden Unicode U+{hidden[1]:04X} in lean-toolchain")
        toolchain_value = tc_raw.strip()
        if not TOOLCHAIN_RE.fullmatch(toolchain_value):
            _add(
                "invalid_lean_toolchain",
                "lean-toolchain",
                1,
                f"lean-toolchain must match 'leanprover/lean4:<tag>', got {toolchain_value!r}",
            )

    # 2. Check formalization.yaml presence & required metadata
    yaml_path = repo_dir / "formalization.yaml"
    if not yaml_path.is_file():
        alt_yaml = repo_dir / "formalization.yml"
        yaml_path = alt_yaml if alt_yaml.is_file() else yaml_path

    yaml_meta: dict[str, str] = {}
    relationship = ""
    if not yaml_path.is_file():
        _add("missing_formalization_yaml", "formalization.yaml", 1, "Required formalization.yaml not found")
    else:
        yaml_rel = yaml_path.relative_to(repo_dir).as_posix()
        yaml_raw = yaml_path.read_text(encoding="utf-8", errors="replace")
        hidden = _has_hidden_unicode(yaml_raw)
        if hidden is not None:
            _add("hidden_unicode", yaml_rel, hidden[0], f"Hidden Unicode U+{hidden[1]:04X} in {yaml_rel}")
        yaml_meta = _parse_simple_yaml(yaml_raw)

        for req_field in ("id", "title", "theorem_name"):
            val = yaml_meta.get(req_field, "").strip()
            if not val or val.lower() in PLACEHOLDER_VALUES:
                _add(
                    f"yaml_missing:{req_field}",
                    yaml_rel,
                    1,
                    f"formalization.yaml is missing non-placeholder field '{req_field}'",
                )

        relationship = yaml_meta.get("relationship", "").strip().lower()
        if not relationship:
            _add("yaml_missing:relationship", yaml_rel, 1, "formalization.yaml is missing required 'relationship'")
        elif relationship not in VALID_RELATIONSHIPS:
            _add(
                f"yaml_invalid_relationship:{relationship}",
                yaml_rel,
                1,
                f"Invalid relationship {relationship!r}; allowed: {sorted(VALID_RELATIONSHIPS)}",
            )

        yaml_tc = yaml_meta.get("lean_toolchain", "").strip()
        if yaml_tc and toolchain_value and yaml_tc != toolchain_value:
            _add(
                "toolchain_mismatch",
                yaml_rel,
                1,
                f"formalization.yaml lean_toolchain ({yaml_tc!r}) differs from lean-toolchain ({toolchain_value!r})",
            )

        yaml_sha = yaml_meta.get("commit_sha", "").strip()
        if yaml_sha and not HEX40_RE.fullmatch(yaml_sha):
            _add("invalid_commit_sha", yaml_rel, 1, f"Invalid 40-hex commit_sha in {yaml_rel}: {yaml_sha!r}")

        yaml_src = yaml_meta.get("source_ref", "").strip()
        if yaml_src and not DOI_OR_ARXIV_RE.fullmatch(yaml_src):
            _add("missing_or_invalid_source_ref", yaml_rel, 1, f"Invalid DOI/arXiv source_ref: {yaml_src!r}")

    # 3. Discover Lean files and verify Challenge.lean <-> Solution.lean isolation & trust boundary
    lean_files = [
        p
        for p in sorted(repo_dir.rglob("*.lean"))
        if not any(part in IGNORED_DIRS for part in p.relative_to(repo_dir).parts)
        and p.name != "lakefile.lean"
    ]
    if not lean_files:
        _add("no_lean_files", ".", 1, "No .lean source files found in repository directory")

    challenge_files: list[Path] = []
    solution_files: list[Path] = []
    cleaned_map: dict[Path, str] = {}

    for lf in lean_files:
        rel_posix = lf.relative_to(repo_dir).as_posix()
        raw = lf.read_text(encoding="utf-8", errors="replace")
        hidden = _has_hidden_unicode(raw)
        if hidden is not None:
            _add("hidden_unicode", rel_posix, hidden[0], f"Hidden Unicode U+{hidden[1]:04X} in {rel_posix}")
        cleaned = strip_lean_comments_and_strings(raw)
        cleaned_map[lf] = cleaned

        is_challenge = lf.name == "Challenge.lean" or lf.name.endswith("Challenge.lean")
        is_solution = lf.name == "Solution.lean" or lf.name.endswith("Solution.lean")

        if is_challenge:
            challenge_files.append(lf)
            if IMPORT_SOLUTION_RE.search(cleaned):
                _add("challenge_imports_solution", rel_posix, 1, "Challenge.lean must not import Solution.lean")
            c_errs, c_findings = _scan_lean_trust(
                cleaned, allow_sorry=True, rel_file=rel_posix, code_prefix="challenge_contains_"
            )
            errors.extend(e for e in c_errs if e not in errors)
            findings.extend(c_findings)
        else:
            if is_solution:
                solution_files.append(lf)
            prefix = "solution_contains_" if is_solution else "lean_"
            s_errs, s_findings = _scan_lean_trust(
                cleaned, allow_sorry=False, rel_file=rel_posix, code_prefix=prefix
            )
            errors.extend(e for e in s_errs if e not in errors)
            findings.extend(s_findings)

    if not challenge_files:
        _add("missing_challenge_lean", "Challenge.lean", 1, "Challenge.lean not found in repository")
    if not solution_files:
        _add("missing_solution_lean", "Solution.lean", 1, "Solution.lean not found in repository")

    # 4. Challenge <-> Solution theorem signature parity check
    matched_theorems: list[str] = []
    if challenge_files and solution_files:
        chal_sigs = _extract_theorem_sigs(cleaned_map[challenge_files[0]])
        sol_sigs: dict[str, str] = {}
        for sf in solution_files:
            sol_sigs.update(_extract_theorem_sigs(cleaned_map[sf]))
        sol_rel = solution_files[0].relative_to(repo_dir).as_posix()
        for thm_name, expected_sig in chal_sigs.items():
            if thm_name not in sol_sigs:
                _add(
                    "comparator_signature_mismatch",
                    sol_rel,
                    1,
                    f"Challenge theorem {thm_name!r} is missing from {sol_rel}",
                )
            elif sol_sigs[thm_name] != expected_sig:
                _add(
                    "comparator_signature_mismatch",
                    sol_rel,
                    1,
                    f"Theorem {thm_name!r} signature in {sol_rel} differs from Challenge.lean",
                )
            else:
                matched_theorems.append(thm_name)

    return {
        "ok": len(errors) == 0,
        "mode": "lean-repo",
        "repo_dir": str(repo_dir),
        "toolchain": toolchain_value or None,
        "relationship": relationship or None,
        "metrics": {
            "lean_files": len(lean_files),
            "challenge_files": [p.relative_to(repo_dir).as_posix() for p in challenge_files],
            "solution_files": [p.relative_to(repo_dir).as_posix() for p in solution_files],
            "matched_theorems": matched_theorems,
        },
        "errors": errors,
        "findings": findings,
    }


def verify_target(target: Path) -> dict[str, Any]:
    if target.is_dir():
        return verify_repo(target)
    if target.is_file() and target.suffix.lower() == ".json":
        try:
            raw = target.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError) as exc:
            return {
                "ok": False,
                "mode": "json",
                "errors": ["file_read_error"],
                "findings": [
                    {
                        "severity": "error",
                        "code": "file_read_error",
                        "file": target.name,
                        "line": 1,
                        "message": f"Cannot decode UTF-8 JSON file: {exc}",
                    }
                ],
            }
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            return {
                "ok": False,
                "mode": "json",
                "errors": ["invalid_json"],
                "findings": [
                    {
                        "severity": "error",
                        "code": "invalid_json",
                        "file": target.name,
                        "line": exc.lineno or 1,
                        "message": f"Malformed JSON: {exc.msg}",
                    }
                ],
            }
        if not isinstance(parsed, dict):
            return {
                "ok": False,
                "mode": "json",
                "errors": ["json_root_must_be_object"],
                "findings": [
                    {
                        "severity": "error",
                        "code": "json_root_must_be_object",
                        "file": target.name,
                        "line": 1,
                        "message": "Submission JSON root must be an object",
                    }
                ],
            }
        return verify_submission(parsed)
    return {
        "ok": False,
        "errors": ["unsupported_target"],
        "findings": [
            {
                "severity": "error",
                "code": "unsupported_target",
                "file": str(target),
                "line": 1,
                "message": "Target must be a Lean 4 repository directory or a .json submission manifest",
            }
        ],
    }


def self_test() -> dict[str, Any]:
    base = Path(__file__).resolve().parent / "examples"
    cases: list[dict[str, Any]] = []

    def _run_case(name: str, target: Path, expect_ok: bool, required_errors: tuple[str, ...] = ()) -> None:
        res = verify_target(target)
        ok_match = bool(res["ok"]) == expect_ok
        err_match = all(req in res.get("errors", []) for req in required_errors)
        cases.append(
            {
                "name": name,
                "passed": ok_match and err_match,
                "ok": res["ok"],
                "errors": res.get("errors", []),
            }
        )

    _run_case("pass_submission.json", base / "pass_submission.json", True)
    _run_case(
        "fail_submission.json",
        base / "fail_submission.json",
        False,
        ("challenge_imports_solution", "solution_contains_sorry"),
    )
    _run_case("pass_palomar_repo", base / "pass_palomar_repo", True)
    _run_case(
        "fail_sorry_and_axiom_repo",
        base / "fail_sorry_and_axiom_repo",
        False,
        (
            "solution_contains_sorry",
            "solution_contains_custom_axiom",
            "solution_contains_native_decide",
            "solution_contains_unsafe",
            "solution_contains_implemented_by",
        ),
    )
    _run_case(
        "fail_isolation_leak_repo",
        base / "fail_isolation_leak_repo",
        False,
        ("challenge_imports_solution", "comparator_signature_mismatch"),
    )
    _run_case(
        "fail_missing_metadata_repo",
        base / "fail_missing_metadata_repo",
        False,
        ("missing_lean_toolchain", "yaml_invalid_relationship:kinda-similar"),
    )

    passed = sum(1 for c in cases if c["passed"])
    failed = len(cases) - passed
    return {"ok": failed == 0, "passed": passed, "failed": failed, "cases": cases}


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        res = self_test()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["ok"] else 1
    if len(argv) < 2:
        print(
            json.dumps(
                {"ok": False, "error": "Usage: verify.py <submission.json | lean_repo_dir> | --self-test"}
            )
        )
        return 1
    res = verify_target(Path(argv[1]))
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
