"""Fast static Lean 4 / Palomar pre-flight checker (`vericrate check lean`)."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import ENGINE_VERSION
from .yaml_lite import parse_yaml_lite

IGNORED_LEAN_DIRS: frozenset[str] = frozenset({".lake", ".git", "build", "node_modules"})

ALLOWED_STATEMENT_IMPORT_PREFIXES: tuple[str, ...] = (
    "Mathlib",
    "Std",
    "Init",
    "Batteries",
    "Aesop",
    "Qq",
)

VALID_PALOMAR_RELATIONSHIPS: frozenset[str] = frozenset(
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

TRUST_BOUNDARY_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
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

TACTIC_PROOF_PATTERN = re.compile(r":=\s*by\b")
HEX64_PATTERN = re.compile(r"\b[0-9a-fA-F]{64}\b")
LEAN_CHAR_LITERAL_RE = re.compile(
    r"'(?:[^'\\\r\n]|\\(?:x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|[^\r\n]))'"
)


def strip_lean_comments_and_strings(source: str) -> str:
    """Strip Lean 4 `--` line comments, nested `/- ... -/` block comments, char literals, and string literals
    while preserving newlines for accurate line numbering."""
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
        if ch == "'" and (i == 0 or (not source[i - 1].isalnum() and source[i - 1] not in ("_", "'"))):
            char_match = LEAN_CHAR_LITERAL_RE.match(source, i)
            if char_match is not None:
                out.append(" " * (char_match.end() - i))
                i = char_match.end()
                continue
        if ch == '"':
            in_string = True
            out.append('"')
            i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def _check_statement_file(rel_posix: str, cleaned: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    # Check proof-free isolation (no `:= by`)
    for match in TACTIC_PROOF_PATTERN.finditer(cleaned):
        line_no = cleaned.count("\n", 0, match.start()) + 1
        findings.append(
            {
                "severity": "error",
                "code": "statement_contains_proof",
                "file": rel_posix,
                "line": line_no,
                "message": "Proof-free Statement file must not contain tactic proof (`:= by`)",
            }
        )
    # Check imports are Mathlib/Std/Init/Batteries only
    for line_no, line in enumerate(cleaned.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("import "):
            mod = stripped[len("import ") :].strip().split()[0]
            if not mod.startswith(ALLOWED_STATEMENT_IMPORT_PREFIXES):
                findings.append(
                    {
                        "severity": "error",
                        "code": "statement_non_mathlib_import",
                        "file": rel_posix,
                        "line": line_no,
                        "message": f"Statement file imports non-standard module {mod!r}; keep Statement.lean Mathlib-only",
                    }
                )
    return findings


def _check_formalization_yaml(yaml_path: Path, repo_dir: Path) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    rel = yaml_path.relative_to(repo_dir).as_posix()
    try:
        data = parse_yaml_lite(yaml_path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        return [
            {
                "severity": "error",
                "code": "formalization_yaml_parse_error",
                "file": rel,
                "line": 1,
                "message": f"Failed to parse formalization.yaml: {exc}",
            }
        ]
    if not isinstance(data, dict):
        return [
            {
                "severity": "error",
                "code": "formalization_yaml_invalid",
                "file": rel,
                "line": 1,
                "message": "formalization.yaml root must be a YAML mapping",
            }
        ]

    has_identity = any(data.get(k) for k in ("id", "name", "title", "theorem"))
    if not has_identity:
        findings.append(
            {
                "severity": "error",
                "code": "formalization_yaml_missing_field",
                "file": rel,
                "line": 1,
                "message": "formalization.yaml must specify at least one of: id, name, title, theorem",
            }
        )

    rel_val = data.get("relationship")
    if rel_val is None:
        findings.append(
            {
                "severity": "error",
                "code": "formalization_yaml_missing_relationship",
                "file": rel,
                "line": 1,
                "message": "formalization.yaml is missing required 'relationship' field",
            }
        )
    elif str(rel_val).strip().lower() not in VALID_PALOMAR_RELATIONSHIPS:
        findings.append(
            {
                "severity": "error",
                "code": "formalization_yaml_invalid_relationship",
                "file": rel,
                "line": 1,
                "message": (
                    f"Invalid relationship {rel_val!r}; allowed values: "
                    f"{sorted(VALID_PALOMAR_RELATIONSHIPS)}"
                ),
            }
        )
    return findings


def _check_review_guide_hashes(
    guide_path: Path,
    statement_files: list[Path],
    repo_dir: Path,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    if not guide_path.is_file() or not statement_files:
        return findings

    guide_text = guide_path.read_text(encoding="utf-8", errors="replace")
    digests_in_guide = {m.group(0).lower() for m in HEX64_PATTERN.finditer(guide_text)}
    if not digests_in_guide:
        return findings

    actual_digests: set[str] = set()
    for stmt in statement_files:
        raw_bytes = stmt.read_bytes()
        lf_bytes = raw_bytes.replace(b"\r\n", b"\n")
        actual_digests.add(hashlib.sha256(raw_bytes).hexdigest().lower())
        actual_digests.add(hashlib.sha256(lf_bytes).hexdigest().lower())

    if not (digests_in_guide & actual_digests):
        findings.append(
            {
                "severity": "error",
                "code": "review_guide_sha256_mismatch",
                "file": guide_path.relative_to(repo_dir).as_posix(),
                "line": 1,
                "message": (
                    "64-hex SHA-256 digest(s) in REVIEW_GUIDE.md do not match any *Statement.lean file"
                ),
            }
        )
    return findings


def check_lean_repo(repo_dir: Path) -> dict[str, Any]:
    """Run fast static Lean 4 / Palomar pre-flight checks on a repository directory."""
    repo_dir = repo_dir.resolve()
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if not repo_dir.is_dir():
        return {
            "ok": False,
            "repo_dir": str(repo_dir),
            "verified_at": now_iso,
            "engine_version": ENGINE_VERSION,
            "error": f"Directory not found: {repo_dir}",
            "findings": [],
        }

    lean_files: list[Path] = []
    for path in sorted(repo_dir.rglob("*.lean")):
        rel = path.relative_to(repo_dir)
        if any(part in IGNORED_LEAN_DIRS for part in rel.parts):
            continue
        lean_files.append(path)

    findings: list[dict[str, Any]] = []
    statement_files: list[Path] = []
    challenge_files: list[Path] = []
    solution_files: list[Path] = []
    total_lines = 0
    sorry_count = 0
    custom_axiom_count = 0
    native_decide_count = 0

    for path in lean_files:
        rel_posix = path.relative_to(repo_dir).as_posix()
        raw = path.read_text(encoding="utf-8-sig", errors="replace")
        total_lines += len(raw.splitlines())
        cleaned = strip_lean_comments_and_strings(raw)

        is_statement = path.name.endswith("Statement.lean")
        is_challenge = path.name == "Challenge.lean" or path.name.endswith("Challenge.lean")
        is_solution = path.name == "Solution.lean" or path.name.endswith("Solution.lean")

        if is_statement:
            statement_files.append(path)
            findings.extend(_check_statement_file(rel_posix, cleaned))
        if is_challenge:
            challenge_files.append(path)
            # Challenge.lean must not import Solution
            if re.search(r"(?:^|\n)\s*import\s+\S*Solution\b", cleaned):
                findings.append(
                    {
                        "severity": "error",
                        "code": "challenge_imports_solution",
                        "file": rel_posix,
                        "line": 1,
                        "message": "Challenge.lean must not import Solution.lean",
                    }
                )
        if is_solution:
            solution_files.append(path)

        for code, pattern in TRUST_BOUNDARY_PATTERNS:
            for match in pattern.finditer(cleaned):
                # Allow `sorry` ONLY inside Challenge.lean template stubs (warn instead of error)
                if code == "sorry" and is_challenge:
                    continue
                line_no = cleaned.count("\n", 0, match.start()) + 1
                if code == "sorry":
                    sorry_count += 1
                elif code == "custom_axiom":
                    custom_axiom_count += 1
                elif code == "native_decide":
                    native_decide_count += 1
                findings.append(
                    {
                        "severity": "error",
                        "code": f"lean_{code}",
                        "file": rel_posix,
                        "line": line_no,
                        "message": f"Forbidden Lean trust-boundary token ({code}) detected",
                    }
                )

    # Check formalization.yaml if present
    formalization_yaml = repo_dir / "formalization.yaml"
    if formalization_yaml.is_file():
        findings.extend(_check_formalization_yaml(formalization_yaml, repo_dir))

    # Check REVIEW_GUIDE.md SHA-256 pinning if present
    review_guide = repo_dir / "REVIEW_GUIDE.md"
    if review_guide.is_file():
        findings.extend(_check_review_guide_hashes(review_guide, statement_files, repo_dir))

    toolchain_file = repo_dir / "lean-toolchain"
    toolchain = (
        toolchain_file.read_text(encoding="utf-8-sig", errors="replace").strip()
        if toolchain_file.is_file()
        else None
    )

    error_count = sum(1 for f in findings if f["severity"] == "error")
    return {
        "ok": error_count == 0 and len(lean_files) > 0,
        "repo_dir": str(repo_dir),
        "verified_at": now_iso,
        "engine_version": ENGINE_VERSION,
        "toolchain": toolchain,
        "metrics": {
            "lean_files": len(lean_files),
            "lean_lines": total_lines,
            "statement_files": [p.relative_to(repo_dir).as_posix() for p in statement_files],
            "challenge_files": [p.relative_to(repo_dir).as_posix() for p in challenge_files],
            "solution_files": [p.relative_to(repo_dir).as_posix() for p in solution_files],
            "has_formalization_yaml": formalization_yaml.is_file(),
            "has_review_guide": review_guide.is_file(),
            "sorry_count": sorry_count,
            "custom_axiom_count": custom_axiom_count,
            "native_decide_count": native_decide_count,
        },
        "findings": findings
        if lean_files
        else [
            {
                "severity": "error",
                "code": "no_lean_files",
                "file": ".",
                "line": 1,
                "message": "No .lean files found in repository directory",
            }
        ],
    }
