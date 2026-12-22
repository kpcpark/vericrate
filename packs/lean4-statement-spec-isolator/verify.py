"""Deterministic verifier for lean4-statement-spec-isolator.

Audits Lean 4 proof-free `*Statement.lean` specifications, JSON spec bundles,
and repository directories with `REVIEW_GUIDE.md` LF-normalized SHA-256 pins.
Uses Python standard library only and operates strictly read-only.
"""

from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

ALLOWED_IMPORT_PREFIXES: tuple[str, ...] = ("Mathlib", "Std", "Init")
IGNORED_DIRS: frozenset[str] = frozenset(
    {".lake", ".git", "build", "node_modules", "__pycache__", ".venv"}
)

TACTIC_PROOF_RE = re.compile(r":=\s*by\b")
SORRY_RE = re.compile(r"\b(?:sorry|admit)\b")
HEX64_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
IMPORT_LINE_RE = re.compile(
    r"^\s*(?:(?:public|private|meta)\s+)*import\s+(?:all\s+)?([A-Za-z_][A-Za-z0-9_'.]*)",
    re.MULTILINE,
)
DECL_RE = re.compile(
    r"(?:^|\n)\s*(?:@\[[^\]]*\]\s+)*(?:(?:private|protected|noncomputable|scoped|local)\s+)*"
    r"(def|structure|class|inductive|abbrev|theorem)\s+([A-Za-z_][A-Za-z0-9_'.]*)"
)

TRUST_BOUNDARY_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("custom_axiom", re.compile(r"(?:^|\n)\s*(?:(?:private|protected|noncomputable)\s+)*axiom\s+")),
    ("native_decide", re.compile(r"\bnative_decide\b")),
    ("unsafe", re.compile(r"(?:^|\n)\s*(?:(?:private|protected)\s+)*unsafe\s+")),
    ("implemented_by", re.compile(r"@\[[^\]]*\bimplemented_by\b")),
    ("extern", re.compile(r"@\[[^\]]*\bextern\b")),
    ("csimp", re.compile(r"@\[[^\]]*\bcsimp\b")),
    ("partial_def", re.compile(r"(?:^|\n)\s*(?:(?:private|protected|noncomputable)\s+)*partial\s+def\b")),
    ("io_call", re.compile(r"\bIO\.")),
    ("run_cmd", re.compile(r"(?:^|\n)\s*run_cmd\b")),
)


def normalize_lf(text: str) -> str:
    """Normalize CRLF/CR line endings to LF for cross-platform determinism."""
    return text.replace("\r\n", "\n").replace("\r", "\n")


def sha256_lf_text(text: str) -> str:
    """Compute lowercase 64-hex SHA-256 over LF-normalized UTF-8 text."""
    return hashlib.sha256(normalize_lf(text).encode("utf-8")).hexdigest()


def strip_lean_comments_and_strings(source: str) -> str:
    """Strip Lean 4 `--` comments, nested `/- ... -/` block comments, and string/char literals.

    Preserves all newlines so match offsets map accurately to 1-based line numbers.
    """
    src = normalize_lf(source)
    out: list[str] = []
    i = 0
    n = len(src)
    block_depth = 0
    in_string = False

    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""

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
                out.append(" " if nxt != "\n" else "\n")
                out.append(" ")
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
            while i < n and src[i] != "\n":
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

        # Handle Lean character literals (e.g. `'"'` or `'\''`) without breaking primed names like `x'`.
        if ch == "'":
            prev = src[i - 1] if i > 0 else ""
            if not (prev.isalnum() or prev in ("_", "'")):
                if i + 3 < n and nxt == "\\" and src[i + 3] == "'":
                    out.append("    ")
                    i += 4
                    continue
                if i + 2 < n and nxt not in ("\n", "'", "\\") and src[i + 2] == "'":
                    out.append("   ")
                    i += 3
                    continue

        out.append(ch)
        i += 1

    return "".join(out)


def _match_line(text: str, match: re.Match[str]) -> int:
    offset = match.start() + (1 if match.group(0).startswith("\n") else 0)
    return text.count("\n", 0, offset) + 1


def _is_allowed_import(module: str) -> bool:
    return any(module == prefix or module.startswith(prefix + ".") for prefix in ALLOWED_IMPORT_PREFIXES)


def _unique_error_codes(findings: list[dict[str, Any]]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for item in findings:
        code = str(item.get("code", ""))
        if code and code not in seen:
            seen.add(code)
            ordered.append(code)
    return ordered


def audit_statement_text(raw: str, rel_file: str) -> dict[str, Any]:
    """Audit a single proof-free `*Statement.lean` source string."""
    findings: list[dict[str, Any]] = []
    stmt_sha = sha256_lf_text(raw)
    cleaned = strip_lean_comments_and_strings(raw)

    imports: list[str] = []
    for match in IMPORT_LINE_RE.finditer(cleaned):
        mod = match.group(1)
        imports.append(mod)
        if not _is_allowed_import(mod):
            findings.append(
                {
                    "code": "non_mathlib_import",
                    "file": rel_file,
                    "line": _match_line(cleaned, match),
                    "token": mod,
                    "message": (
                        f"Disallowed import {mod!r} in proof-free Statement file; "
                        f"only {', '.join(ALLOWED_IMPORT_PREFIXES)} imports are permitted."
                    ),
                }
            )

    declarations: list[dict[str, Any]] = []
    for match in DECL_RE.finditer(cleaned):
        declarations.append(
            {
                "kind": match.group(1),
                "name": match.group(2),
                "line": _match_line(cleaned, match),
            }
        )

    if not raw.strip() or not declarations:
        findings.append(
            {
                "code": "empty_statement_spec",
                "file": rel_file,
                "line": 1,
                "token": "",
                "message": (
                    "Statement file contains no formal declaration "
                    "(expected at least one def/structure/class/inductive/abbrev/theorem)."
                ),
            }
        )

    for match in TACTIC_PROOF_RE.finditer(cleaned):
        findings.append(
            {
                "code": "statement_contains_proof",
                "file": rel_file,
                "line": _match_line(cleaned, match),
                "token": ":= by",
                "message": "Tactic proof block (`:= by`) is forbidden inside proof-free *Statement.lean.",
            }
        )

    for match in SORRY_RE.finditer(cleaned):
        tok = match.group(0)
        findings.append(
            {
                "code": "statement_contains_sorry",
                "file": rel_file,
                "line": _match_line(cleaned, match),
                "token": tok,
                "message": f"Incomplete proof placeholder ({tok}) is forbidden inside *Statement.lean.",
            }
        )

    for token_name, pattern in TRUST_BOUNDARY_PATTERNS:
        for match in pattern.finditer(cleaned):
            findings.append(
                {
                    "code": "trust_boundary_violation",
                    "file": rel_file,
                    "line": _match_line(cleaned, match),
                    "token": token_name,
                    "message": f"Lean 4 trust-boundary violation ({token_name}) detected in {rel_file}.",
                }
            )

    return {
        "file": rel_file,
        "statement_sha256": stmt_sha,
        "imports": imports,
        "declarations": declarations,
        "findings": findings,
    }


def audit_proof_text(raw: str, rel_file: str, *, allow_sorry: bool = False) -> list[dict[str, Any]]:
    """Audit companion proof code for `sorry`/`admit` and trust-boundary escapes."""
    findings: list[dict[str, Any]] = []
    cleaned = strip_lean_comments_and_strings(raw)

    if not allow_sorry:
        for match in SORRY_RE.finditer(cleaned):
            tok = match.group(0)
            findings.append(
                {
                    "code": "proof_contains_sorry",
                    "file": rel_file,
                    "line": _match_line(cleaned, match),
                    "token": tok,
                    "message": f"Incomplete proof placeholder ({tok}) detected in {rel_file}.",
                }
            )

    for token_name, pattern in TRUST_BOUNDARY_PATTERNS:
        for match in pattern.finditer(cleaned):
            findings.append(
                {
                    "code": "trust_boundary_violation",
                    "file": rel_file,
                    "line": _match_line(cleaned, match),
                    "token": token_name,
                    "message": f"Lean 4 trust-boundary violation ({token_name}) detected in {rel_file}.",
                }
            )

    return findings


def verify_review_guide_hashes(
    guide_raw: str,
    expected_hashes: dict[str, str],
    guide_label: str,
) -> tuple[list[str], list[dict[str, Any]]]:
    """Verify every expected LF-normalized `*Statement.lean` SHA-256 appears in `REVIEW_GUIDE.md`."""
    guide_hashes = sorted({m.group(0).lower() for m in HEX64_RE.finditer(guide_raw)})
    findings: list[dict[str, Any]] = []

    if not guide_hashes:
        findings.append(
            {
                "code": "review_guide_missing_sha256",
                "file": guide_label,
                "line": 1,
                "token": "",
                "message": f"{guide_label} does not contain any 64-hex SHA-256 digest.",
            }
        )
        return guide_hashes, findings

    guide_hash_set = set(guide_hashes)
    for stmt_file, actual_sha in expected_hashes.items():
        if actual_sha.lower() not in guide_hash_set:
            findings.append(
                {
                    "code": "review_guide_sha256_mismatch",
                    "file": guide_label,
                    "line": 1,
                    "token": actual_sha,
                    "message": (
                        f"Computed LF-normalized SHA-256 {actual_sha} for {stmt_file} "
                        f"does not match any digest pinned in {guide_label}."
                    ),
                }
            )

    return guide_hashes, findings


def verify_spec_bundle(data: dict[str, Any], target_label: str = "<json>") -> dict[str, Any]:
    """Verify legacy JSON spec bundle (`statement_source`, `proof_source`, `review_guide_md`)."""
    stmt_raw = str(data.get("statement_source") or "")
    proof_raw = str(data.get("proof_source") or "")
    guide_raw = str(data.get("review_guide_md") or "")

    stmt_report = audit_statement_text(stmt_raw, "statement_source")
    findings: list[dict[str, Any]] = list(stmt_report["findings"])

    if proof_raw.strip():
        findings.extend(audit_proof_text(proof_raw, "proof_source"))

    guide_hashes, guide_findings = verify_review_guide_hashes(
        guide_raw,
        {"statement_source": stmt_report["statement_sha256"]},
        "review_guide_md",
    )
    findings.extend(guide_findings)

    errors = _unique_error_codes(findings)
    return {
        "ok": len(errors) == 0,
        "input_kind": "json",
        "target": target_label,
        "statement_sha256": stmt_report["statement_sha256"],
        "imports": stmt_report["imports"],
        "declarations": stmt_report["declarations"],
        "review_guide_checked": True,
        "review_guide_hashes": guide_hashes,
        "errors": errors,
        "findings": findings,
    }


def verify_statement_file(
    lean_path: Path,
    review_guide_path: Path | None = None,
) -> dict[str, Any]:
    """Verify a standalone `*Statement.lean` file, optionally checking `--review-guide`."""
    raw = lean_path.read_text(encoding="utf-8", errors="replace")
    stmt_report = audit_statement_text(raw, lean_path.name)
    findings: list[dict[str, Any]] = list(stmt_report["findings"])

    review_guide_checked = False
    guide_hashes: list[str] = []
    if review_guide_path is not None:
        review_guide_checked = True
        if not review_guide_path.is_file():
            findings.append(
                {
                    "code": "review_guide_not_found",
                    "file": str(review_guide_path),
                    "line": 1,
                    "token": "",
                    "message": f"Review guide file not found: {review_guide_path}",
                }
            )
        else:
            guide_raw = review_guide_path.read_text(encoding="utf-8", errors="replace")
            guide_hashes, guide_findings = verify_review_guide_hashes(
                guide_raw,
                {lean_path.name: stmt_report["statement_sha256"]},
                review_guide_path.name,
            )
            findings.extend(guide_findings)

    errors = _unique_error_codes(findings)
    return {
        "ok": len(errors) == 0,
        "input_kind": "lean",
        "target": lean_path.as_posix(),
        "statement_sha256": stmt_report["statement_sha256"],
        "imports": stmt_report["imports"],
        "declarations": stmt_report["declarations"],
        "review_guide_checked": review_guide_checked,
        "review_guide_hashes": guide_hashes,
        "errors": errors,
        "findings": findings,
    }


def verify_directory(
    repo_dir: Path,
    review_guide_path: Path | None = None,
) -> dict[str, Any]:
    """Verify all `*Statement.lean` files, companion Lean proofs, and `REVIEW_GUIDE.md` in a directory."""
    resolved_dir = repo_dir.resolve()
    lean_files: list[Path] = []
    for path in sorted(resolved_dir.rglob("*.lean")):
        rel = path.relative_to(resolved_dir)
        if any(part in IGNORED_DIRS for part in rel.parts):
            continue
        lean_files.append(path)

    statement_paths = [p for p in lean_files if p.name.endswith("Statement.lean")]
    companion_paths = [p for p in lean_files if not p.name.endswith("Statement.lean")]

    findings: list[dict[str, Any]] = []
    statement_hashes: dict[str, str] = {}
    statement_summaries: list[dict[str, Any]] = []
    all_imports: list[str] = []
    seen_imports: set[str] = set()
    all_declarations: list[dict[str, Any]] = []

    if not statement_paths:
        findings.append(
            {
                "code": "missing_statement_file",
                "file": ".",
                "line": 1,
                "token": "",
                "message": "No *Statement.lean file found in target directory.",
            }
        )

    for path in statement_paths:
        rel_posix = path.relative_to(resolved_dir).as_posix()
        raw = path.read_text(encoding="utf-8", errors="replace")
        report = audit_statement_text(raw, rel_posix)
        statement_hashes[rel_posix] = report["statement_sha256"]
        statement_summaries.append(
            {
                "file": rel_posix,
                "statement_sha256": report["statement_sha256"],
                "imports": report["imports"],
                "declaration_count": len(report["declarations"]),
            }
        )
        for mod in report["imports"]:
            if mod not in seen_imports:
                seen_imports.add(mod)
                all_imports.append(mod)
        for decl in report["declarations"]:
            all_declarations.append({"file": rel_posix, **decl})
        findings.extend(report["findings"])

    for path in companion_paths:
        rel_posix = path.relative_to(resolved_dir).as_posix()
        raw = path.read_text(encoding="utf-8", errors="replace")
        is_challenge = path.name.endswith("Challenge.lean")
        findings.extend(audit_proof_text(raw, rel_posix, allow_sorry=is_challenge))

    guide_candidate = review_guide_path if review_guide_path is not None else (resolved_dir / "REVIEW_GUIDE.md")
    review_guide_checked = False
    guide_hashes: list[str] = []

    if review_guide_path is not None and not guide_candidate.is_file():
        review_guide_checked = True
        findings.append(
            {
                "code": "review_guide_not_found",
                "file": str(review_guide_path),
                "line": 1,
                "token": "",
                "message": f"Review guide file not found: {review_guide_path}",
            }
        )
    elif guide_candidate.is_file() and statement_hashes:
        review_guide_checked = True
        guide_label = (
            guide_candidate.relative_to(resolved_dir).as_posix()
            if review_guide_path is None
            else guide_candidate.name
        )
        guide_raw = guide_candidate.read_text(encoding="utf-8", errors="replace")
        guide_hashes, guide_findings = verify_review_guide_hashes(
            guide_raw,
            statement_hashes,
            guide_label,
        )
        findings.extend(guide_findings)

    if len(statement_hashes) == 1:
        primary_sha = next(iter(statement_hashes.values()))
    elif len(statement_hashes) > 1:
        canonical = "\n".join(f"{k}:{v}" for k, v in sorted(statement_hashes.items()))
        primary_sha = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    else:
        primary_sha = ""

    errors = _unique_error_codes(findings)
    return {
        "ok": len(errors) == 0,
        "input_kind": "directory",
        "target": repo_dir.as_posix(),
        "statement_sha256": primary_sha,
        "statement_hashes": statement_hashes,
        "statement_files": statement_summaries,
        "imports": all_imports,
        "declarations": all_declarations,
        "review_guide_checked": review_guide_checked,
        "review_guide_hashes": guide_hashes,
        "errors": errors,
        "findings": findings,
    }


def verify_target(target: Path, review_guide_path: Path | None = None) -> dict[str, Any]:
    """Auto-detect input kind (`.json`, `.lean`, or directory) and verify it."""
    if not target.exists():
        return {
            "ok": False,
            "input_kind": "unknown",
            "target": target.as_posix(),
            "statement_sha256": "",
            "imports": [],
            "declarations": [],
            "review_guide_checked": False,
            "review_guide_hashes": [],
            "errors": ["target_not_found"],
            "findings": [
                {
                    "code": "target_not_found",
                    "file": target.as_posix(),
                    "line": 1,
                    "token": "",
                    "message": f"Target path does not exist: {target}",
                }
            ],
        }

    if target.is_dir():
        return verify_directory(target, review_guide_path=review_guide_path)

    suffix = target.suffix.lower()
    if suffix == ".json":
        try:
            raw_json = target.read_text(encoding="utf-8-sig")
        except (OSError, UnicodeDecodeError) as exc:
            return {
                "ok": False,
                "input_kind": "json",
                "target": target.as_posix(),
                "statement_sha256": "",
                "imports": [],
                "declarations": [],
                "review_guide_checked": False,
                "review_guide_hashes": [],
                "errors": ["file_read_error"],
                "findings": [
                    {
                        "code": "file_read_error",
                        "file": target.name,
                        "line": 1,
                        "token": "",
                        "message": f"Failed to decode UTF-8 JSON input: {exc}",
                    }
                ],
            }
        try:
            payload = json.loads(raw_json)
        except json.JSONDecodeError as exc:
            return {
                "ok": False,
                "input_kind": "json",
                "target": target.as_posix(),
                "statement_sha256": "",
                "imports": [],
                "declarations": [],
                "review_guide_checked": False,
                "review_guide_hashes": [],
                "errors": ["invalid_json"],
                "findings": [
                    {
                        "code": "invalid_json",
                        "file": target.name,
                        "line": exc.lineno,
                        "token": "",
                        "message": f"Failed to parse JSON input: {exc.msg}",
                    }
                ],
            }
        if not isinstance(payload, dict):
            return {
                "ok": False,
                "input_kind": "json",
                "target": target.as_posix(),
                "statement_sha256": "",
                "imports": [],
                "declarations": [],
                "review_guide_checked": False,
                "review_guide_hashes": [],
                "errors": ["invalid_json_root"],
                "findings": [
                    {
                        "code": "invalid_json_root",
                        "file": target.name,
                        "line": 1,
                        "token": "",
                        "message": "JSON spec bundle root must be an object.",
                    }
                ],
            }
        return verify_spec_bundle(payload, target_label=target.as_posix())

    if suffix == ".lean":
        return verify_statement_file(target, review_guide_path=review_guide_path)

    return {
        "ok": False,
        "input_kind": "unknown",
        "target": target.as_posix(),
        "statement_sha256": "",
        "imports": [],
        "declarations": [],
        "review_guide_checked": False,
        "review_guide_hashes": [],
        "errors": ["unsupported_input_type"],
        "findings": [
            {
                "code": "unsupported_input_type",
                "file": target.name,
                "line": 1,
                "token": suffix,
                "message": "Expected a .json spec bundle, .lean statement file, or repository directory.",
            }
        ],
    }


def self_test() -> dict[str, Any]:
    """Run all bundled fixtures relative to `verify.py` (independent of cwd)."""
    base = Path(__file__).resolve().parent / "examples"

    checks: list[tuple[str, dict[str, Any], bool, set[str], set[str]]] = [
        (
            "pass_spec.json",
            verify_target(base / "pass_spec.json"),
            True,
            set(),
            set(),
        ),
        (
            "fail_spec.json",
            verify_target(base / "fail_spec.json"),
            False,
            {
                "non_mathlib_import",
                "statement_contains_proof",
                "trust_boundary_violation",
                "proof_contains_sorry",
                "review_guide_sha256_mismatch",
            },
            set(),
        ),
        (
            "pass_clean_statement.lean",
            verify_target(base / "pass_clean_statement.lean"),
            True,
            set(),
            set(),
        ),
        (
            "pass_pinned_bundle",
            verify_target(base / "pass_pinned_bundle"),
            True,
            set(),
            set(),
        ),
        (
            "pass_pinned_bundle/AuctionStatement.lean --review-guide",
            verify_target(
                base / "pass_pinned_bundle" / "AuctionStatement.lean",
                review_guide_path=base / "pass_pinned_bundle" / "REVIEW_GUIDE.md",
            ),
            True,
            set(),
            set(),
        ),
        (
            "fail_proof_and_import.lean",
            verify_target(base / "fail_proof_and_import.lean"),
            False,
            {
                "non_mathlib_import",
                "statement_contains_proof",
                "statement_contains_sorry",
            },
            set(),
        ),
        (
            "fail_hash_mismatch_bundle",
            verify_target(base / "fail_hash_mismatch_bundle"),
            False,
            {"review_guide_sha256_mismatch"},
            set(),
        ),
        (
            "fail_hash_mismatch_bundle/AuctionStatement.lean --review-guide",
            verify_target(
                base / "fail_hash_mismatch_bundle" / "AuctionStatement.lean",
                review_guide_path=base / "fail_hash_mismatch_bundle" / "REVIEW_GUIDE.md",
            ),
            False,
            {"review_guide_sha256_mismatch"},
            set(),
        ),
        (
            "fail_trust_boundary.lean",
            verify_target(base / "fail_trust_boundary.lean"),
            False,
            {"trust_boundary_violation"},
            {
                "custom_axiom",
                "unsafe",
                "implemented_by",
                "extern",
                "csimp",
                "partial_def",
                "io_call",
                "run_cmd",
                "native_decide",
            },
        ),
        (
            "fail_empty_statement.lean",
            verify_target(base / "fail_empty_statement.lean"),
            False,
            {"empty_statement_spec"},
            set(),
        ),
    ]

    cases: list[dict[str, Any]] = []
    passed = 0
    failed = 0
    for name, res, expected_ok, required_codes, required_tokens in checks:
        actual_ok = bool(res.get("ok"))
        actual_codes = set(res.get("errors") or [])
        actual_tokens = {
            str(f.get("token", ""))
            for f in (res.get("findings") or [])
            if isinstance(f, dict)
        }
        codes_ok = required_codes.issubset(actual_codes)
        tokens_ok = required_tokens.issubset(actual_tokens)
        case_passed = (actual_ok == expected_ok) and codes_ok and tokens_ok
        if case_passed:
            passed += 1
        else:
            failed += 1
        cases.append(
            {
                "name": name,
                "input_kind": res.get("input_kind"),
                "expected_ok": expected_ok,
                "actual_ok": actual_ok,
                "passed": case_passed,
                "errors": res.get("errors", []),
            }
        )

    return {
        "ok": failed == 0,
        "passed": passed,
        "failed": failed,
        "cases": cases,
    }


def _parse_cli_args(argv: list[str]) -> tuple[bool, Path | None, Path | None, str | None]:
    """Parse CLI arguments without extra stdlib dependencies."""
    if "--self-test" in argv:
        return True, None, None, None

    target_str: str | None = None
    review_guide_str: str | None = None
    i = 1
    while i < len(argv):
        arg = argv[i]
        if arg == "--review-guide":
            if i + 1 >= len(argv):
                return False, None, None, "Missing path after --review-guide"
            review_guide_str = argv[i + 1]
            i += 2
        elif arg.startswith("--review-guide="):
            review_guide_str = arg[len("--review-guide=") :]
            if not review_guide_str:
                return False, None, None, "Empty path for --review-guide="
            i += 1
        elif arg.startswith("-"):
            return False, None, None, f"Unknown flag: {arg}"
        elif target_str is None:
            target_str = arg
            i += 1
        else:
            return False, None, None, f"Unexpected positional argument: {arg}"

    if target_str is None:
        return (
            False,
            None,
            None,
            "Usage: verify.py <spec.json|MainStatement.lean|repo_dir> [--review-guide REVIEW_GUIDE.md] | --self-test",
        )

    return (
        False,
        Path(target_str),
        Path(review_guide_str) if review_guide_str is not None else None,
        None,
    )


def main(argv: list[str]) -> int:
    run_self_test, target_path, review_guide_path, err = _parse_cli_args(argv)
    if run_self_test:
        res = self_test()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["ok"] else 1

    if err is not None or target_path is None:
        print(json.dumps({"ok": False, "error": err or "Invalid arguments"}, ensure_ascii=False))
        return 1

    res = verify_target(target_path, review_guide_path=review_guide_path)
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
