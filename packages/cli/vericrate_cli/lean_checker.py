"""Fast static Lean 4 / Palomar pre-flight checker (`vericrate check lean`)."""

from __future__ import annotations

import hashlib
import os
import re
from dataclasses import dataclass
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

_LEAN_DECL_PREFIX = (
    r"(?m)^[ \t]*"
    r"(?:(?:open|set_option|variable|universe)\b[^\n]*\bin[ \t]+)?"
    r"(?:@\[[^\]]*\][ \t]*|(?:private|protected|noncomputable|local|scoped|meta)[ \t]+)*"
)

TRUST_BOUNDARY_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("sorry", re.compile(r"\b(?:sorry|sorryAx)\b")),
    ("custom_axiom", re.compile(rf"{_LEAN_DECL_PREFIX}axiom\s+")),
    ("native_decide", re.compile(r"\bnative_decide\b")),
    ("unsafe", re.compile(rf"{_LEAN_DECL_PREFIX}(?:partial\s+)?unsafe\s+")),
    ("implemented_by", re.compile(r"(?:@|\battribute\s+)\[[^\]]*\bimplemented_by\b")),
    ("extern_attr", re.compile(r"(?:@|\battribute\s+)\[[^\]]*\bextern\b")),
    ("csimp_attr", re.compile(r"(?:@|\battribute\s+)\[[^\]]*\bcsimp\b")),
    ("partial_def", re.compile(rf"{_LEAN_DECL_PREFIX}(?:unsafe\s+)?partial\s+def\b")),
    ("io_call", re.compile(r"\bIO\.")),
    ("run_cmd", re.compile(rf"{_LEAN_DECL_PREFIX}(?:run_cmd|run_elab|run_meta)\b")),
    (
        "interpolated_str_syntax",
        re.compile(r"\b(?:interpolatedStr|interpolatedStrNoAntiquot|interpolatedStrFn)\b"),
    ),
]

TACTIC_PROOF_PATTERN = re.compile(r":=\s*by\b")
STATEMENT_IMPORT_RE = re.compile(
    r"^(?:(?:public|meta)\s+)*import(?:\s+all)?\s+(\S+)"
)
_HEADER_IMPORT_SCAN_RE = re.compile(
    r"\b(?:(?:public|meta)\s+)*import(?:\s+all)?\s+(\S+)"
)
_IDENT_BOUNDARY_PREV_CHARS: frozenset[str] = frozenset({"_", "'", "!", "?", ".", "»", "`"})
_ALWAYS_INTERP_PREFIXES: tuple[str, ...] = ("println!", "s!", "f!")
_LEAN_M_INTERP_MODULES: frozenset[str] = frozenset(
    {
        "Lean",
        "Lean.Message",
        "Lean.Exception",
        "Lean.Log",
        "Lean.CoreM",
        "Lean.Meta",
        "Lean.Elab",
        "Lean.Parser",
        "Lean.Linter",
        "Lean.Server",
        "Lean.Widget",
        "Lean.PrettyPrinter",
        "Lean.Util.Trace",
        "Lean.Compiler",
    }
)
_HEADER_PARTIAL_IMPORT_PREFIXES: frozenset[str] = frozenset(
    {
        "public",
        "meta",
        "import",
        "public import",
        "meta import",
        "import all",
        "public import all",
        "meta import all",
    }
)
HEX64_PATTERN = re.compile(r"\b[0-9a-fA-F]{64}\b")
LEAN_CHAR_LITERAL_RE = re.compile(
    r"'(?:[^'\\\r\n]|\\(?:x[0-9A-Fa-f]{2}|u[0-9A-Fa-f]{4}|[^\r\n]))'"
)


def _is_within_root(path: Path, root: Path) -> bool:
    """Return True iff `path` resolves inside `root` without escaping via symlinks or symlink loops."""
    try:
        resolved_root = root.resolve(strict=False)
        resolved_loose = path.resolve(strict=False)
    except (OSError, RuntimeError):
        return False
    if not resolved_loose.is_relative_to(resolved_root):
        return False
    try:
        resolved_strict = path.resolve(strict=True)
    except FileNotFoundError:
        try:
            cur = path
            while True:
                if cur.is_symlink():
                    try:
                        cur_target = cur.resolve(strict=True)
                    except (OSError, RuntimeError):
                        return False
                    if not cur_target.is_relative_to(resolved_root):
                        return False
                if cur == root or cur == resolved_root or cur.parent == cur:
                    break
                cur = cur.parent
            return True
        except (OSError, RuntimeError):
            return False
    except (OSError, RuntimeError):
        return False
    return resolved_strict.is_relative_to(resolved_root)


def _walk_repo_lean_entries(
    repo_dir: Path,
) -> tuple[list[Path], list[Path], list[tuple[Path, str]]]:
    """Walk `repo_dir` without following directory symlinks (skipping `IGNORED_LEAN_DIRS`).

    Returns `(lean_files, internal_symlink_dirs, escaping_symlinks)` sorted deterministically:
      - `lean_files`: regular or in-root symlinked `.lean` file paths inside `repo_dir`
      - `internal_symlink_dirs`: symlinked directories resolving safely inside `repo_dir`
      - `escaping_symlinks`: `(path, reason)` for escaping, dangling, cyclic, or unreadable symlinks/entries
    """
    resolved_root = repo_dir.resolve()
    lean_files: list[Path] = []
    internal_symlink_dirs: list[Path] = []
    escaping_symlinks: list[tuple[Path, str]] = []

    stack: list[Path] = [resolved_root]
    while stack:
        cur_dir = stack.pop()
        try:
            with os.scandir(cur_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            escaping_symlinks.append((cur_dir, "Unable to scan directory safely inside repository root"))
            continue

        subdirs: list[Path] = []
        for entry in entries:
            if entry.name in IGNORED_LEAN_DIRS:
                continue
            entry_path = Path(entry.path)
            try:
                is_link = entry.is_symlink() or entry_path.is_symlink()
            except OSError:
                escaping_symlinks.append((entry_path, "Unable to inspect path safely inside repository root"))
                continue

            if is_link:
                if not _is_within_root(entry_path, resolved_root):
                    escaping_symlinks.append(
                        (
                            entry_path,
                            "resolves outside repository root, is dangling, or forms a loop (fail-closed)",
                        )
                    )
                    continue
                try:
                    is_dir_target = entry_path.is_dir()
                except OSError:
                    escaping_symlinks.append(
                        (entry_path, "Unable to inspect symlink target safely inside repository root")
                    )
                    continue
                if is_dir_target:
                    try:
                        resolved_target = entry_path.resolve(strict=True)
                        if cur_dir.resolve(strict=False).is_relative_to(resolved_target):
                            escaping_symlinks.append(
                                (entry_path, "forms a directory symlink cycle inside repository root (fail-closed)")
                            )
                            continue
                    except (OSError, RuntimeError):
                        escaping_symlinks.append(
                            (entry_path, "forms a symlink loop or unreadable directory target (fail-closed)")
                        )
                        continue
                    internal_symlink_dirs.append(entry_path)
                elif entry.name.endswith(".lean"):
                    lean_files.append(entry_path)
                continue

            try:
                is_dir = entry.is_dir(follow_symlinks=False)
            except OSError:
                escaping_symlinks.append((entry_path, "Unable to inspect path safely inside repository root"))
                continue

            if is_dir:
                subdirs.append(entry_path)
            elif entry.name.endswith(".lean"):
                lean_files.append(entry_path)

        # Push in reverse order so DFS visits alphabetically
        for sd in reversed(subdirs):
            stack.append(sd)

    lean_files.sort(key=lambda p: p.relative_to(resolved_root).as_posix())
    internal_symlink_dirs.sort(key=lambda p: p.relative_to(resolved_root).as_posix())
    escaping_symlinks.sort(key=lambda item: item[0].relative_to(resolved_root).as_posix())
    return lean_files, internal_symlink_dirs, escaping_symlinks


def _is_token_start(source: str, idx: int) -> bool:
    """Return True iff `source[idx]` is not continuing a preceding identifier, dotted projection,
    guillemet identifier, or backtick Name literal."""
    if idx <= 0:
        return True
    prev = source[idx - 1]
    return not prev.isalnum() and prev not in _IDENT_BOUNDARY_PREV_CHARS


def _match_builtin_interp_prefix(source: str, idx: int, *, allow_m: bool) -> int:
    """Return length of a built-in Lean 4 `interpolatedStr` prefix (`s!`, `f!`, `println!`,
    or `m!` when a Lean message-syntax module is imported) at `idx`, or 0 otherwise."""
    if not _is_token_start(source, idx):
        return 0
    prefixes = (*_ALWAYS_INTERP_PREFIXES, "m!") if allow_m else _ALWAYS_INTERP_PREFIXES
    n = len(source)
    for prefix in prefixes:
        end = idx + len(prefix)
        if end <= n and source[idx:end] == prefix:
            if end < n:
                after = source[end]
                if after == '"' or after.isspace():
                    return len(prefix)
                if after == "-" and end + 1 < n and source[end + 1] == "-":
                    return len(prefix)
                if after == "/" and end + 1 < n and source[end + 1] == "-":
                    return len(prefix)
            return 0
    return 0


def _normalize_import_module(raw_mod: str) -> str:
    return ".".join(part.strip("«»") for part in raw_mod.split("."))


@dataclass(frozen=True)
class LeanLexResult:
    """Result of lexing Lean 4 source for comments, strings, raw strings, interpolations, and guillemets."""

    text: str
    unclosed_comment: bool = False
    unclosed_string: bool = False
    unclosed_guillemet: bool = False
    unclosed_comment_line: int = 1
    unclosed_string_line: int = 1
    unclosed_guillemet_line: int = 1

    @property
    def has_unclosed(self) -> bool:
        return self.unclosed_comment or self.unclosed_string or self.unclosed_guillemet


def lex_lean_source(source: str, *, strip_strings: bool = True) -> LeanLexResult:
    """Lex Lean 4 source, stripping `--` line comments and nested `/- ... -/` block comments
    (and optionally string/raw-string/char literals) while:
      - treating `«...»` guillemet-escaped identifiers atomically,
      - supporting `r#*"..."#*` raw string literals (without backslash escaping),
      - keeping live `{...}` expressions strictly inside Lean 4's built-in interpolated string
        prefixes (`s!`, `f!`, `println!`, and `m!` only when Lean message syntax is imported),
      - preserving line numbers across `\\` + newline continuations,
      - reporting any unclosed comment, string, or guillemet at EOF for fail-closed handling.
    """
    out: list[str] = []
    i = 0
    n = len(source)
    line = 1
    block_depth = 0
    block_start_line = 1
    string_mode: str | None = None  # "plain" or "interp"
    raw_hash_count: int | None = None
    string_start_line = 1
    interp_stack: list[tuple[int, int]] = []  # (brace_depth, interp_start_line)
    expect_interp_str = False
    in_header = True
    header_line_buf: list[str] = []
    has_lean_m_import = False
    unclosed_guillemet = False
    guillemet_start_line = 1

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
                if block_depth == 0 and in_header:
                    header_line_buf.append(" ")
                out.append("  ")
                i += 2
            elif ch == "\n":
                line += 1
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
            continue

        if raw_hash_count is not None:
            close_end = i + 1 + raw_hash_count
            if ch == '"' and (
                raw_hash_count == 0
                or (
                    close_end <= n
                    and source[i + 1 : close_end] == "#" * raw_hash_count
                )
            ):
                if strip_strings:
                    out.append('"' + (" " * raw_hash_count))
                else:
                    out.append(source[i:close_end])
                i = close_end
                raw_hash_count = None
            elif ch == "\n":
                line += 1
                out.append("\n")
                i += 1
            else:
                out.append(" " if strip_strings else ch)
                i += 1
            continue

        if string_mode is not None:
            if ch == "\\" and i + 1 < n:
                if nxt == "\n":
                    line += 1
                    out.append(" \n" if strip_strings else "\\\n")
                    i += 2
                elif nxt == "\r" and i + 2 < n and source[i + 2] == "\n":
                    line += 1
                    out.append("  \n" if strip_strings else "\\\r\n")
                    i += 3
                else:
                    out.append("  " if strip_strings else (ch + nxt))
                    i += 2
            elif ch == '"':
                string_mode = None
                out.append('"')
                i += 1
            elif string_mode == "interp" and ch == "{":
                interp_stack.append((0, string_start_line))
                string_mode = None
                out.append("{")
                i += 1
            elif ch == "\n":
                line += 1
                out.append("\n")
                i += 1
            else:
                out.append(" " if strip_strings else ch)
                i += 1
            continue

        # Normal Lean code — handle guillemet identifiers and raw strings atomically first
        if ch == "«":
            expect_interp_str = False
            guillemet_start_line = line
            end_idx = source.find("»", i + 1)
            if end_idx == -1:
                unclosed_guillemet = True
                in_header = False
                out.append(source[i:])
                line += source.count("\n", i)
                i = n
                break
            seg = source[i : end_idx + 1]
            if in_header:
                if "\n" in seg:
                    in_header = False
                else:
                    header_line_buf.append(seg)
            out.append(seg)
            line += seg.count("\n")
            i = end_idx + 1
            continue

        if ch == "r" and _is_token_start(source, i):
            j = i + 1
            while j < n and source[j] == "#":
                j += 1
            if j < n and source[j] == '"':
                expect_interp_str = False
                in_header = False
                raw_hash_count = j - (i + 1)
                string_start_line = line
                if strip_strings:
                    out.append(" " * (j - i) + '"')
                else:
                    out.append(source[i : j + 1])
                i = j + 1
                continue

        interp_prefix_len = _match_builtin_interp_prefix(source, i, allow_m=has_lean_m_import)
        if interp_prefix_len > 0:
            expect_interp_str = True
            in_header = False
            out.append(source[i : i + interp_prefix_len])
            i += interp_prefix_len
            continue

        if interp_stack:
            if ch == "{":
                expect_interp_str = False
                depth, sline = interp_stack[-1]
                interp_stack[-1] = (depth + 1, sline)
                out.append("{")
                i += 1
                continue
            if ch == "}":
                expect_interp_str = False
                depth, sline = interp_stack[-1]
                if depth == 0:
                    interp_stack.pop()
                    string_mode = "interp"
                    string_start_line = sline
                else:
                    interp_stack[-1] = (depth - 1, sline)
                out.append("}")
                i += 1
                continue

        if ch == "-" and nxt == "-":
            while i < n and source[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "-":
            block_depth = 1
            block_start_line = line
            out.append("  ")
            i += 2
            continue
        if ch == "'" and (
            i == 0
            or (
                not source[i - 1].isalnum()
                and source[i - 1] not in ("_", "'", "!", "?")
            )
        ):
            char_match = LEAN_CHAR_LITERAL_RE.match(source, i)
            if char_match is not None:
                expect_interp_str = False
                in_header = False
                if strip_strings:
                    out.append(" " * (char_match.end() - i))
                else:
                    out.append(source[i : char_match.end()])
                i = char_match.end()
                continue
        if ch == '"':
            string_mode = "interp" if expect_interp_str else "plain"
            expect_interp_str = False
            in_header = False
            string_start_line = line
            out.append('"')
            i += 1
            continue

        if ch == "\n":
            line += 1
            if in_header:
                header_line = " ".join("".join(header_line_buf).lstrip("\ufeff").split())
                if not header_line or header_line in ("module", "prelude"):
                    header_line_buf.clear()
                elif header_line in _HEADER_PARTIAL_IMPORT_PREFIXES:
                    header_line_buf.append(" ")
                elif STATEMENT_IMPORT_RE.match(header_line):
                    for imp_m in _HEADER_IMPORT_SCAN_RE.finditer(header_line):
                        if _normalize_import_module(imp_m.group(1)) in _LEAN_M_INTERP_MODULES:
                            has_lean_m_import = True
                    header_line_buf.clear()
                else:
                    header_line_buf.clear()
                    in_header = False
        else:
            if not ch.isspace():
                expect_interp_str = False
            if in_header:
                header_line_buf.append(ch)
        out.append(ch)
        i += 1

    unclosed_str = (
        (string_mode is not None)
        or (raw_hash_count is not None)
        or bool(interp_stack)
    )
    final_str_line = (
        string_start_line
        if (string_mode is not None or raw_hash_count is not None)
        else (interp_stack[-1][1] if interp_stack else 1)
    )
    return LeanLexResult(
        text="".join(out),
        unclosed_comment=block_depth > 0,
        unclosed_string=unclosed_str,
        unclosed_guillemet=unclosed_guillemet,
        unclosed_comment_line=block_start_line,
        unclosed_string_line=final_str_line,
        unclosed_guillemet_line=guillemet_start_line,
    )


def strip_lean_comments_and_strings(source: str) -> str:
    """Strip Lean 4 `--` line comments, nested `/- ... -/` block comments, char literals, and string/raw-string
    literals while preserving live interpolated `{...}` expressions and newlines."""
    return lex_lean_source(source, strip_strings=True).text


def strip_lean_comments_only(source: str) -> str:
    """Strip Lean 4 `--` line comments and nested `/- ... -/` block comments while preserving string literals."""
    return lex_lean_source(source, strip_strings=False).text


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
    # Check imports are Mathlib/Std/Init/Batteries/Aesop/Qq only (incl. Lean 4 `module` import forms)
    for line_no, line in enumerate(cleaned.splitlines(), start=1):
        stripped = line.strip()
        imp_match = STATEMENT_IMPORT_RE.match(stripped)
        if imp_match:
            mod = imp_match.group(1)
            if not any(
                mod == prefix or mod.startswith(prefix + ".")
                for prefix in ALLOWED_STATEMENT_IMPORT_PREFIXES
            ):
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


def _check_safe_repo_file(
    file_path: Path,
    repo_dir: Path,
    findings: list[dict[str, Any]],
    *,
    flagged_paths: set[str] | None = None,
) -> bool:
    """Return True iff `file_path` is a safe regular file resolving inside `repo_dir`.

    Emits a fail-closed `symlink_escape` error finding before any read if `file_path`
    is a symlink escaping `repo_dir`, dangling, or forming a symlink loop.
    """
    rel = file_path.relative_to(repo_dir).as_posix()
    try:
        is_link = file_path.is_symlink()
    except OSError:
        is_link = False

    if is_link:
        if not _is_within_root(file_path, repo_dir):
            if flagged_paths is None or rel not in flagged_paths:
                if flagged_paths is not None:
                    flagged_paths.add(rel)
                findings.append(
                    {
                        "severity": "error",
                        "code": "symlink_escape",
                        "file": rel,
                        "line": 1,
                        "message": (
                            f"Symlink {rel!r} resolves outside repository root, is dangling, or forms a loop (fail-closed)"
                        ),
                    }
                )
            return False

    try:
        if not file_path.is_file():
            return False
    except OSError:
        if flagged_paths is None or rel not in flagged_paths:
            if flagged_paths is not None:
                flagged_paths.add(rel)
            findings.append(
                {
                    "severity": "error",
                    "code": "symlink_escape",
                    "file": rel,
                    "line": 1,
                    "message": f"Unable to inspect path {rel!r} safely inside repository root (fail-closed)",
                }
            )
        return False

    if not _is_within_root(file_path, repo_dir):
        if flagged_paths is None or rel not in flagged_paths:
            if flagged_paths is not None:
                flagged_paths.add(rel)
            findings.append(
                {
                    "severity": "error",
                    "code": "symlink_escape",
                    "file": rel,
                    "line": 1,
                    "message": f"Path {rel!r} resolves outside repository root (fail-closed)",
                }
            )
        return False

    return True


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

    findings: list[dict[str, Any]] = []
    flagged_symlinks: set[str] = set()
    walked_lean, _, escaping_symlinks = _walk_repo_lean_entries(repo_dir)
    for esc_path, reason in escaping_symlinks:
        rel_esc = esc_path.relative_to(repo_dir).as_posix()
        if rel_esc not in flagged_symlinks:
            flagged_symlinks.add(rel_esc)
            findings.append(
                {
                    "severity": "error",
                    "code": "symlink_escape",
                    "file": rel_esc,
                    "line": 1,
                    "message": f"Symlink {rel_esc!r} {reason}",
                }
            )
    lean_files: list[Path] = []
    for path in walked_lean:
        if not _check_safe_repo_file(path, repo_dir, findings, flagged_paths=flagged_symlinks):
            continue
        lean_files.append(path)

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
        lex_res = lex_lean_source(raw, strip_strings=True)
        cleaned = lex_res.text

        if lex_res.unclosed_comment:
            findings.append(
                {
                    "severity": "error",
                    "code": "lean_unclosed_comment",
                    "file": rel_posix,
                    "line": lex_res.unclosed_comment_line,
                    "message": "Unclosed Lean block comment (`/- ... -/`) at EOF (fail-closed)",
                }
            )
        if lex_res.unclosed_string:
            findings.append(
                {
                    "severity": "error",
                    "code": "lean_unclosed_string",
                    "file": rel_posix,
                    "line": lex_res.unclosed_string_line,
                    "message": "Unclosed Lean string literal at EOF (fail-closed)",
                }
            )
        if lex_res.unclosed_guillemet:
            findings.append(
                {
                    "severity": "error",
                    "code": "lean_unclosed_guillemet",
                    "file": rel_posix,
                    "line": lex_res.unclosed_guillemet_line,
                    "message": "Unclosed Lean guillemet-escaped identifier (`«...»`) at EOF (fail-closed)",
                }
            )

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

    # Guard Lake manifest files against symlink escapes before any downstream reader touches them
    _check_safe_repo_file(repo_dir / "lakefile.lean", repo_dir, findings, flagged_paths=flagged_symlinks)
    _check_safe_repo_file(repo_dir / "lakefile.toml", repo_dir, findings, flagged_paths=flagged_symlinks)

    # Check formalization.yaml if present and safely inside repo_dir
    formalization_yaml = repo_dir / "formalization.yaml"
    has_formalization_yaml = _check_safe_repo_file(
        formalization_yaml, repo_dir, findings, flagged_paths=flagged_symlinks
    )
    if has_formalization_yaml:
        findings.extend(_check_formalization_yaml(formalization_yaml, repo_dir))

    # Check REVIEW_GUIDE.md SHA-256 pinning if present and safely inside repo_dir
    review_guide = repo_dir / "REVIEW_GUIDE.md"
    has_review_guide = _check_safe_repo_file(
        review_guide, repo_dir, findings, flagged_paths=flagged_symlinks
    )
    if has_review_guide:
        findings.extend(_check_review_guide_hashes(review_guide, statement_files, repo_dir))

    toolchain_file = repo_dir / "lean-toolchain"
    toolchain: str | None = None
    if _check_safe_repo_file(toolchain_file, repo_dir, findings, flagged_paths=flagged_symlinks):
        toolchain = toolchain_file.read_text(encoding="utf-8-sig", errors="replace").strip()

    if not lean_files and not any(f["code"] == "symlink_escape" for f in findings):
        findings.append(
            {
                "severity": "error",
                "code": "no_lean_files",
                "file": ".",
                "line": 1,
                "message": "No .lean files found in repository directory",
            }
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
            "has_formalization_yaml": has_formalization_yaml,
            "has_review_guide": has_review_guide,
            "sorry_count": sorry_count,
            "custom_axiom_count": custom_axiom_count,
            "native_decide_count": native_decide_count,
        },
        "findings": findings,
    }
