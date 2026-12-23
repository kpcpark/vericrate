"""Tier 2 Lean 4 kernel & axiom verifier with OIDC provenance receipt (`vericrate check lean-kernel`).

Executes a Fail-Closed machine verification pipeline:
  1. Tier 1 static pre-flight (`check_lean_repo`) + Lake project manifest check
  2. Real `lake build` compilation
  3. Kernel & axiom audit via `lean4checker` and/or `#print axioms` strictly allowing
     ONLY standard Lean 4 axioms (`propext`, `Classical.choice`, `Quot.sound`)
  4. Comparator integration when both `Challenge.lean` and `Solution.lean` exist
  5. Deterministic Tier 2 JSON verification receipt compatible with GitHub Actions
     OIDC attestation (`actions/attest-build-provenance`).
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
import time
import tomllib
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from . import ENGINE_VERSION
from .lean_checker import (
    IGNORED_LEAN_DIRS,
    _LEAN_COMMAND_STARTERS,
    _collect_repo_custom_tokens,
    _is_lean_id_first,
    _is_lean_id_rest,
    _is_within_root,
    _resolve_transitive_lean_m_files,
    _walk_repo_lean_entries,
    check_lean_repo,
    lex_lean_source,
    strip_lean_comments_and_strings,
)

ALLOWED_STANDARD_AXIOMS: frozenset[str] = frozenset(
    {"propext", "Classical.choice", "Quot.sound"}
)

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")

LEAN_IDENT_SEGMENT = r"[^\W\d][\w'!?]*"
LEAN_IDENT_PATTERN = rf"{LEAN_IDENT_SEGMENT}(?:\.{LEAN_IDENT_SEGMENT})*"
LEAN_IDENT_FULL_RE = re.compile(rf"^{LEAN_IDENT_PATTERN}$")
LAKE_PKG_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")

# Matches `#print axioms` output lines from Lean 4 (including primed, Unicode, and multi-line wrapped lists):
#   'Demo.main_thm' depends on axioms: [propext, Classical.choice, Quot.sound]
#   'Demo.foo'' does not depend on any axioms
AXIOMS_ENTRY_RE = re.compile(
    r"^[ \t]*(?:'([^\r\n]+)'|(\S+))[ \t]+(?:"
    r"depends[ \t]+on[ \t]+axioms:[ \t]*\[([^\]]*)\]"
    r"|"
    r"(does[ \t]+not[ \t]+depend[ \t]+on[ \t]+any[ \t]+axioms)"
    r")[ \t]*$",
    re.MULTILINE,
)

CHALLENGE_DECL_SIG_RE = re.compile(
    rf"^\s*(?:@\[[^\]]*\]\s*)*(?:(?:protected|noncomputable)\s+)*(?:theorem|lemma|def)\s+({LEAN_IDENT_PATTERN})(?=$|[\s:({{\[⦃<]|\.\{{)([^:\n]*:[^\n:=]+)"
)
LAKEFILE_TARGET_DECL_RE = re.compile(
    r"(?<![.\w'!?«`])(package|lean_lib|lean_exe)\b(?!\s*(?::=|:|,|\)|\]|\}|\.|=>))"
)
LAKEFILE_OTHER_DECL_RE = re.compile(
    r"(?m)^([ \t]*)(?:@\[[^\]]*\]\s*)*(?:(?:private|protected|local|scoped|noncomputable|partial|unsafe)\s+)*"
    r"(require|script|target|extern_lib|input_file|input_dir|"
    r"module_facet|package_facet|library_facet|test_driver|lint_driver|post_update|"
    r"def|abbrev|structure|inductive|class|instance|theorem|lemma|meta|macro|syntax|elab|"
    r"open|import|namespace|section|end|variable|set_option)\b"
)
LAKEFILE_RAW_INTERNAL_ATTR_RE = re.compile(
    r"(?:@|\battribute\s+)\[[^\]]*(?:«(?:package|lean_lib|lean_exe|target)»|\b(?:package|lean_lib|lean_exe|target)\b)"
)
LAKEFILE_SRCDIR_ASSIGN_RE = re.compile(r"(?:\bsrcDir\b|«srcDir»)\s*:=")
WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def _is_variation_selector(ch: str) -> bool:
    cp = ord(ch)
    return (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF)


def _is_valid_lean_ident(name: str) -> bool:
    """Return True iff `name` is a safe dotted Lean 4 identifier (blocks Lean code injection)."""
    if not name or not LEAN_IDENT_FULL_RE.fullmatch(name):
        return False
    for ch in name:
        if unicodedata.category(ch)[0] in ("C", "Z") or _is_variation_selector(ch):
            return False
    return all(seg[0] == "_" or seg[0].isalpha() for seg in name.split("."))


def _is_valid_lake_target(target: str) -> bool:
    """Return True iff `target` is a safe Lake build target (blocks CLI flag/shell injection)."""
    if not isinstance(target, str):
        return False
    cleaned = target.strip()
    if not cleaned or cleaned != target or cleaned.startswith("-") or ".." in cleaned:
        return False
    for ch in cleaned:
        if unicodedata.category(ch)[0] in ("C", "Z") or _is_variation_selector(ch):
            return False

    main_part = cleaned
    if ":" in main_part:
        parts = main_part.split(":")
        if len(parts) != 2 or not parts[0] or not _is_valid_lean_ident(parts[1]):
            return False
        main_part = parts[0]

    if "/" in main_part:
        pkg_parts = main_part.split("/")
        if len(pkg_parts) != 2:
            return False
        pkg_name, mod_target = pkg_parts
        return bool(LAKE_PKG_NAME_RE.fullmatch(pkg_name)) and _is_valid_lean_ident(mod_target)

    return _is_valid_lean_ident(main_part)


def _normalize_theorem_name(raw: str) -> str:
    name = raw.strip()
    while name.startswith("_root_."):
        name = name[len("_root_.") :]
    return name


@dataclass(frozen=True)
class CommandResult:
    """Structured result from executing an external Lean/Lake verification command."""

    cmd: list[str]
    returncode: int
    stdout: str
    stderr: str
    duration_ms: int = 0
    timed_out: bool = False
    not_found: bool = False


CommandRunner = Callable[[list[str], Path, int], CommandResult]


def default_command_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
    """Execute a subprocess command with strict timeout and UTF-8 decoding."""
    start = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(cwd),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
        )
        elapsed_ms = int((time.monotonic() - start) * 1000)
        return CommandResult(
            cmd=list(cmd),
            returncode=proc.returncode,
            stdout=proc.stdout,
            stderr=proc.stderr,
            duration_ms=elapsed_ms,
        )
    except FileNotFoundError:
        elapsed_ms = int((time.monotonic() - start) * 1000)
        return CommandResult(
            cmd=list(cmd),
            returncode=127,
            stdout="",
            stderr=f"Command not found: {cmd[0]}",
            duration_ms=elapsed_ms,
            not_found=True,
        )
    except subprocess.TimeoutExpired as exc:
        elapsed_ms = int((time.monotonic() - start) * 1000)
        out = exc.stdout.decode("utf-8", errors="replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
        err = exc.stderr.decode("utf-8", errors="replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
        return CommandResult(
            cmd=list(cmd),
            returncode=124,
            stdout=out,
            stderr=err or f"Command timed out after {timeout_sec}s",
            duration_ms=elapsed_ms,
            timed_out=True,
        )


def _record_command(name: str, res: CommandResult) -> dict[str, Any]:
    return {
        "name": name,
        "cmd": list(res.cmd),
        "returncode": res.returncode,
        "ok": res.returncode == 0 and not res.timed_out and not res.not_found,
        "duration_ms": res.duration_ms,
        "timed_out": res.timed_out,
        "not_found": res.not_found,
        "stdout_excerpt": res.stdout.strip()[:1200],
        "stderr_excerpt": res.stderr.strip()[:1200],
    }


def detect_git_commit_sha(
    repo_dir: Path,
    env: dict[str, str] | None = None,
) -> str | None:
    """Resolve 40-hex commit SHA from GitHub env or local `.git` metadata without subprocess."""
    environ = env if env is not None else os.environ
    gh_sha = (environ.get("GITHUB_SHA") or "").strip().lower()
    if HEX40_RE.fullmatch(gh_sha):
        return gh_sha

    try:
        resolved_repo = repo_dir.resolve()
        git_dir: Path | None = None
        for candidate_root in (resolved_repo, *resolved_repo.parents):
            git_entry = candidate_root / ".git"
            if git_entry.is_dir():
                git_dir = git_entry
                break
            if git_entry.is_file():
                content = git_entry.read_text(encoding="utf-8", errors="replace").strip()
                if content.startswith("gitdir:"):
                    raw_dir = content.split(":", 1)[1].strip()
                    candidate = Path(raw_dir)
                    git_dir = (
                        candidate if candidate.is_absolute() else (candidate_root / candidate).resolve()
                    )
                    break

        if git_dir is None or not git_dir.is_dir():
            return None

        head_file = git_dir / "HEAD"
        if not head_file.is_file():
            return None
        head_text = head_file.read_text(encoding="utf-8", errors="replace").strip()
        if HEX40_RE.fullmatch(head_text.lower()):
            return head_text.lower()
        if head_text.startswith("ref:"):
            ref_rel = head_text.split(":", 1)[1].strip()
            ref_path = git_dir / Path(*ref_rel.split("/"))
            if ref_path.is_file():
                sha = ref_path.read_text(encoding="utf-8", errors="replace").strip().lower()
                if HEX40_RE.fullmatch(sha):
                    return sha
            packed = git_dir / "packed-refs"
            if packed.is_file():
                for line in packed.read_text(encoding="utf-8", errors="replace").splitlines():
                    if not line or line.startswith(("#", "^")):
                        continue
                    parts = line.strip().split(" ", 1)
                    if len(parts) == 2 and parts[1].strip() == ref_rel and HEX40_RE.fullmatch(parts[0].lower()):
                        return parts[0].lower()
    except OSError:
        return None
    return None


def _decode_lean_string_literal(raw_inner: str, *, is_raw: bool) -> str | None:
    """Decode a Lean 4 string literal's escape sequences (returning None on malformed escapes)."""
    if is_raw:
        return raw_inner
    out: list[str] = []
    i = 0
    n = len(raw_inner)
    while i < n:
        ch = raw_inner[i]
        if ch != "\\":
            out.append(ch)
            i += 1
            continue
        if i + 1 >= n:
            return None
        esc = raw_inner[i + 1]
        if esc in ("\\", '"', "'"):
            out.append(esc)
            i += 2
        elif esc == "n":
            out.append("\n")
            i += 2
        elif esc == "r":
            out.append("\r")
            i += 2
        elif esc == "t":
            out.append("\t")
            i += 2
        elif esc == "x" and i + 3 < n:
            hex2 = raw_inner[i + 2 : i + 4]
            if all(c in "0123456789abcdefABCDEF" for c in hex2):
                out.append(chr(int(hex2, 16)))
                i += 4
            else:
                return None
        elif esc == "u" and i + 5 < n:
            hex4 = raw_inner[i + 2 : i + 6]
            if all(c in "0123456789abcdefABCDEF" for c in hex4):
                out.append(chr(int(hex4, 16)))
                i += 6
            else:
                return None
        else:
            return None
    return "".join(out)


def _parse_lakefile_srcdir_rhs(block: str, start_idx: int) -> str | None:
    """Parse a static Lean 4 `srcDir` RHS expression (string/raw-string/`/`-joined literals).

    Returns None on any dynamic expression, interpolated string, or invalid escape so callers fail closed.
    """
    n = len(block)
    i = start_idx

    def _skip_ws(pos: int, *, allow_nl: bool = False) -> int:
        chars = " \t\r\n" if allow_nl else " \t"
        while pos < n and block[pos] in chars:
            pos += 1
        return pos

    i = _skip_ws(i, allow_nl=True)
    paren_depth = 0
    angle_depth = 0

    def _consume_wrappers(pos: int) -> int:
        nonlocal paren_depth, angle_depth
        while pos < n:
            pos = _skip_ws(pos)
            if pos < n and block[pos] == "(":
                paren_depth += 1
                pos += 1
                continue
            if pos < n and block[pos] == "⟨":
                angle_depth += 1
                pos += 1
                continue
            mk_match = re.match(r"(?:System\.)?FilePath\.mk(?=\s|\(|⟨|\"|r#*\"|$)", block[pos:])
            if mk_match:
                pos += mk_match.end()
                continue
            break
        return pos

    segments: list[str] = []
    while True:
        i = _consume_wrappers(i)
        if i >= n:
            return None

        # Parse either a Lean raw string `r#*"..."#*` or plain string `"..."`
        decoded: str | None = None
        if block[i] == "r":
            j = i + 1
            while j < n and block[j] == "#":
                j += 1
            if j >= n or block[j] != '"':
                return None
            hashes = j - (i + 1)
            k = j + 1
            found_close = False
            while k < n:
                if block[k] in ("\r", "\n"):
                    return None
                close_end = k + 1 + hashes
                if block[k] == '"' and (
                    hashes == 0 or (close_end <= n and block[k + 1 : close_end] == "#" * hashes)
                ):
                    decoded = _decode_lean_string_literal(block[j + 1 : k], is_raw=True)
                    i = close_end
                    found_close = True
                    break
                k += 1
            if not found_close or decoded is None:
                return None
        elif block[i] == '"':
            k = i + 1
            found_close = False
            while k < n:
                ch = block[k]
                if ch in ("\r", "\n"):
                    return None
                if ch == "\\":
                    if k + 1 >= n or block[k + 1] in ("\r", "\n"):
                        return None
                    k += 2
                    continue
                if ch == '"':
                    decoded = _decode_lean_string_literal(block[i + 1 : k], is_raw=False)
                    i = k + 1
                    found_close = True
                    break
                k += 1
            if not found_close or decoded is None:
                return None
        else:
            return None

        segments.append(decoded)

        # Consume optional type ascription and closing delimiters `)` / `⟩`
        while i < n:
            i = _skip_ws(i)
            if i < n and block[i] == ":" and paren_depth > 0:
                type_match = re.match(r":\s*(?:System\.)?FilePath\b", block[i:])
                if not type_match:
                    return None
                i += type_match.end()
                continue
            if i < n and block[i] == ")" and paren_depth > 0:
                paren_depth -= 1
                i += 1
                continue
            if i < n and block[i] == "⟩" and angle_depth > 0:
                angle_depth -= 1
                i += 1
                continue
            break

        i = _skip_ws(i)
        if i < n and block[i] == "/":
            i += 1
            i = _skip_ws(i, allow_nl=True)
            continue
        break

    if paren_depth != 0 or angle_depth != 0:
        return None

    # Ensure no trailing unparsed expression tokens remain on the same line (e.g. `++ ...`, `/ var`)
    i = _skip_ws(i)
    if i < n and block[i] not in ("\n", "\r", ",", "}", ";"):
        return None

    if not segments:
        return None
    if len(segments) == 1:
        seg = segments[0]
        if any(unicodedata.category(ch)[0] == "C" or _is_variation_selector(ch) for ch in seg):
            return seg
        return "." if not seg.strip() else seg.strip()

    cleaned_segs: list[str] = []
    for idx, seg in enumerate(segments):
        if any(unicodedata.category(ch)[0] == "C" or _is_variation_selector(ch) for ch in seg):
            return seg
        stripped = seg.strip()
        if not stripped:
            return None
        if idx > 0 and (
            stripped.startswith(("/", "\\")) or WINDOWS_DRIVE_RE.match(stripped)
        ):
            return None
        cleaned_segs.append(stripped)
    return "/".join(cleaned_segs)


def _extract_lakefile_srcdir(block: str, stripped_block: str | None = None) -> tuple[bool, str | None]:
    """Inspect a comment-stripped `lakefile.lean` block for `srcDir := ...` (or `«srcDir» := ...`).

    Returns `(has_srcdir_assignment, parsed_value)`. When `has_srcdir_assignment` is True
    and `parsed_value` is None, the assignment was dynamic, duplicated, or unparseable
    and must fail closed.
    """
    stripped = stripped_block if stripped_block is not None else strip_lean_comments_and_strings(block)
    matches = list(LAKEFILE_SRCDIR_ASSIGN_RE.finditer(stripped))
    if not matches:
        return False, None
    if len(matches) > 1:
        return True, None
    return True, _parse_lakefile_srcdir_rhs(block, matches[0].end())


def _split_lakefile_target_blocks(cleaned: str, stripped: str) -> list[tuple[str, str, str]]:
    """Split a `lakefile.lean` into `(kind, cleaned_block, stripped_block)` slices for every
    `package`, `lean_lib`, and `lean_exe` declaration, using string-stripped offsets so multiline
    strings cannot split blocks, nested delimiters (`{}`, `()`, `[]`, `⟨⟩`) prevent inner clauses
    from prematurely ending blocks, and indented/comment-prefixed/same-line declarations are captured."""
    events: list[tuple[int, bool, str, int]] = []  # (start, is_target, kind, indent)

    # Precompute delimiter nesting depth at every character offset in `stripped`
    # (guillemet identifiers are skipped atomically so brackets inside `«...»` never skew depth).
    n = len(stripped)
    delim_depth = [0] * (n + 1)
    cur_depth = 0
    idx = 0
    while idx < n:
        ch = stripped[idx]
        delim_depth[idx] = cur_depth
        if ch == "«":
            end_g = stripped.find("»", idx + 1)
            if end_g == -1:
                for k in range(idx + 1, n):
                    delim_depth[k] = cur_depth
                break
            for k in range(idx + 1, end_g + 1):
                delim_depth[k] = cur_depth
            idx = end_g + 1
            continue
        if ch in ("{", "(", "[", "⟨"):
            cur_depth += 1
        elif ch in ("}", ")", "]", "⟩") and cur_depth > 0:
            cur_depth -= 1
        idx += 1
    delim_depth[n] = cur_depth

    for m in LAKEFILE_TARGET_DECL_RE.finditer(stripped):
        start = m.start()
        prefix_before = stripped[max(0, start - 32) : start].rstrip(" \t")
        if prefix_before.endswith("post_update"):
            continue
        line_start = stripped.rfind("\n", 0, start) + 1
        indent = 0
        p = line_start
        while p < start and stripped[p] in (" ", "\t"):
            indent += 1
            p += 1
        events.append((start, True, m.group(1), indent))

    for m in LAKEFILE_OTHER_DECL_RE.finditer(stripped):
        events.append((m.start(), False, m.group(2), len(m.group(1))))

    # Sort by offset; if a target and non-target ever share an offset, prefer target
    events.sort(key=lambda e: (e[0], 0 if e[1] else 1))

    blocks: list[tuple[str, str, str]] = []
    active: tuple[str, int, int] | None = None  # (kind, start, indent)
    for start, is_target, kind, indent in events:
        if is_target:
            if active is not None:
                a_kind, a_start, _ = active
                blocks.append((a_kind, cleaned[a_start:start], stripped[a_start:start]))
            active = (kind, start, indent)
        else:
            if active is not None:
                a_kind, a_start, a_indent = active
                if start > a_start and indent <= a_indent and delim_depth[start] == 0:
                    blocks.append((a_kind, cleaned[a_start:start], stripped[a_start:start]))
                    active = None

    if active is not None:
        a_kind, a_start, _ = active
        blocks.append((a_kind, cleaned[a_start:], stripped[a_start:]))
    return blocks


def _collect_toml_target_entries(section: dict[str, Any]) -> list[dict[str, Any]]:
    """Collect target tables from a TOML `[lean_lib]` / `[lean_exe]` dict (including nested tables)."""
    out: list[dict[str, Any]] = []
    child_dicts = [v for v in section.values() if isinstance(v, dict)]
    if "srcDir" in section or not child_dicts:
        out.append(section)
    for child in child_dicts:
        out.extend(_collect_toml_target_entries(child))
    return out


def _safe_resolve_subdir(base_dir: Path, raw_subdir: str, repo_root: Path) -> Path | None:
    """Resolve a Lake `srcDir` value safely within `repo_root`, rejecting absolute, control-char,
    ignored-directory (`build`, `.lake`, `.git`, `node_modules`), or escaping paths."""
    if not isinstance(raw_subdir, str):
        return None
    if any(unicodedata.category(ch)[0] == "C" or _is_variation_selector(ch) for ch in raw_subdir):
        return None
    cleaned = raw_subdir.strip()
    try:
        resolved_repo = repo_root.resolve(strict=False)
        if not cleaned or cleaned == ".":
            if not _is_within_root(base_dir, resolved_repo):
                return None
            candidate = base_dir.resolve(strict=False)
            if not candidate.is_relative_to(resolved_repo):
                return None
            if any(part in IGNORED_LEAN_DIRS for part in candidate.relative_to(resolved_repo).parts):
                return None
            return candidate

        norm = cleaned.replace("\\", "/")
        if norm.startswith("/") or WINDOWS_DRIVE_RE.match(norm) or Path(norm).is_absolute():
            return None

        raw_candidate = base_dir / norm
        if not _is_within_root(raw_candidate, resolved_repo):
            return None
        candidate = raw_candidate.resolve(strict=False)
        if not candidate.is_relative_to(resolved_repo):
            return None
        if any(part in IGNORED_LEAN_DIRS for part in candidate.relative_to(resolved_repo).parts):
            return None
        return candidate
    except (OSError, RuntimeError, ValueError):
        return None


def _finalize_src_roots(
    pkg_root: Path,
    target_roots: list[Path],
    *,
    has_targets: bool,
    any_target_inherits_pkg: bool,
) -> list[Path]:
    roots: set[Path] = set(target_roots)
    if (not has_targets) or any_target_inherits_pkg or (not target_roots):
        roots.add(pkg_root)
    return sorted(roots, key=lambda p: (-len(p.parts), p.as_posix()))


def discover_lake_src_dirs(
    repo_dir: Path,
    *,
    errors: list[dict[str, Any]] | None = None,
) -> list[Path]:
    """Discover Lake source root directories from `lakefile.lean` or `lakefile.toml` (deepest first).

    When `errors` is provided, records structured fail-closed error findings for escaping/invalid
    `srcDir` entries, symlink escapes, or manifest parse failures instead of silently falling back.
    """
    repo_root = repo_dir.resolve()
    lake_lean = repo_root / "lakefile.lean"
    lake_toml = repo_root / "lakefile.toml"

    def _add_error(code: str, filename: str, message: str, line: int = 1) -> None:
        if errors is not None:
            errors.append(
                {
                    "severity": "error",
                    "code": code,
                    "file": filename,
                    "line": line,
                    "message": message,
                }
            )

    if lake_lean.is_symlink() or lake_lean.is_file():
        if not _is_within_root(lake_lean, repo_root):
            _add_error(
                "symlink_escape",
                "lakefile.lean",
                "Symlink 'lakefile.lean' resolves outside repository root or forms a loop (fail-closed)",
            )
            return [repo_root]
        if not lake_lean.is_file():
            return [repo_root]

        raw = lake_lean.read_text(encoding="utf-8-sig", errors="replace")
        lex_res = lex_lean_source(raw, strip_strings=False)
        lex_stripped = lex_lean_source(raw, strip_strings=True)
        if lex_res.has_unclosed:
            _add_error(
                "lakefile_parse_error",
                "lakefile.lean",
                "Unclosed comment, string, or guillemet identifier in lakefile.lean (fail-closed)",
            )
        cleaned = lex_res.text
        stripped_text = lex_stripped.text
        if LAKEFILE_RAW_INTERNAL_ATTR_RE.search(stripped_text):
            _add_error(
                "invalid_lake_srcdir",
                "lakefile.lean",
                "Raw Lake internal declaration attribute (@[package]/@[lean_lib]/@[lean_exe]/@[target]) in lakefile.lean rejected (fail-closed)",
            )
        blocks = _split_lakefile_target_blocks(cleaned, stripped_text)

        pkg_root = repo_root
        pkg_count = 0
        for kind, block, sblock in blocks:
            if kind == "package":
                pkg_count += 1
                if pkg_count > 1:
                    _add_error(
                        "invalid_lake_srcdir",
                        "lakefile.lean",
                        "Duplicate Lake package declaration in lakefile.lean rejected (fail-closed)",
                    )
                    continue
                has_src, raw_src = _extract_lakefile_srcdir(block, sblock)
                if has_src:
                    if raw_src is None:
                        _add_error(
                            "invalid_lake_srcdir",
                            "lakefile.lean",
                            "Dynamic, duplicate, or unparseable Lake package srcDir expression rejected (fail-closed)",
                        )
                    else:
                        resolved = _safe_resolve_subdir(repo_root, raw_src, repo_root)
                        if resolved is not None:
                            pkg_root = resolved
                        else:
                            _add_error(
                                "invalid_lake_srcdir",
                                "lakefile.lean",
                                f"Unsafe, ignored-directory, or escaping Lake package srcDir {raw_src!r} rejected (fail-closed)",
                            )

        target_roots: list[Path] = []
        has_targets = False
        any_target_inherits_pkg = False
        for kind, block, sblock in blocks:
            if kind in ("lean_lib", "lean_exe"):
                has_targets = True
                has_src, raw_src = _extract_lakefile_srcdir(block, sblock)
                if has_src:
                    if raw_src is None:
                        _add_error(
                            "invalid_lake_srcdir",
                            "lakefile.lean",
                            f"Dynamic, duplicate, or unparseable Lake {kind} srcDir expression rejected (fail-closed)",
                        )
                    else:
                        resolved = _safe_resolve_subdir(pkg_root, raw_src, repo_root)
                        if resolved is not None:
                            target_roots.append(resolved)
                        else:
                            _add_error(
                                "invalid_lake_srcdir",
                                "lakefile.lean",
                                f"Unsafe, ignored-directory, or escaping Lake {kind} srcDir {raw_src!r} rejected (fail-closed)",
                            )
                else:
                    any_target_inherits_pkg = True

        return _finalize_src_roots(
            pkg_root,
            target_roots,
            has_targets=has_targets,
            any_target_inherits_pkg=any_target_inherits_pkg,
        )

    if lake_toml.is_symlink() or lake_toml.is_file():
        if not _is_within_root(lake_toml, repo_root):
            _add_error(
                "symlink_escape",
                "lakefile.toml",
                "Symlink 'lakefile.toml' resolves outside repository root or forms a loop (fail-closed)",
            )
            return [repo_root]
        if not lake_toml.is_file():
            return [repo_root]

        raw = lake_toml.read_text(encoding="utf-8-sig", errors="replace")
        try:
            data = tomllib.loads(raw)
        except tomllib.TOMLDecodeError as exc:
            _add_error(
                "lakefile_toml_parse_error",
                "lakefile.toml",
                f"Failed to parse lakefile.toml: {exc}",
            )
            return [repo_root]

        pkg_root = repo_root
        if "srcDir" in data and data.get("srcDir") is not None:
            pkg_raw = data.get("srcDir")
            if not isinstance(pkg_raw, str):
                _add_error(
                    "invalid_lake_srcdir",
                    "lakefile.toml",
                    f"Invalid non-string Lake package srcDir {pkg_raw!r} rejected (fail-closed)",
                )
            elif pkg_raw.strip() or any(
                unicodedata.category(ch)[0] == "C" or _is_variation_selector(ch) for ch in pkg_raw
            ):
                resolved = _safe_resolve_subdir(repo_root, pkg_raw, repo_root)
                if resolved is not None:
                    pkg_root = resolved
                else:
                    _add_error(
                        "invalid_lake_srcdir",
                        "lakefile.toml",
                        f"Unsafe or escaping Lake package srcDir {pkg_raw!r} rejected (fail-closed)",
                    )

        target_roots = []
        has_targets = False
        any_target_inherits_pkg = False
        for section_key in ("lean_lib", "lean_exe"):
            section = data.get(section_key)
            if section is None:
                continue
            entries: list[dict[str, Any]] = []
            if isinstance(section, list):
                for item in section:
                    if isinstance(item, dict):
                        entries.append(item)
                    else:
                        _add_error(
                            "lakefile_toml_parse_error",
                            "lakefile.toml",
                            f"Invalid non-table entry in Lake {section_key} array rejected (fail-closed)",
                        )
            elif isinstance(section, dict):
                entries.extend(_collect_toml_target_entries(section))
            else:
                _add_error(
                    "lakefile_toml_parse_error",
                    "lakefile.toml",
                    f"Invalid Lake {section_key} section type {type(section).__name__} rejected (fail-closed)",
                )

            for entry in entries:
                has_targets = True
                t_raw = entry.get("srcDir")
                if t_raw is not None:
                    if not isinstance(t_raw, str):
                        _add_error(
                            "invalid_lake_srcdir",
                            "lakefile.toml",
                            f"Invalid non-string Lake {section_key} srcDir {t_raw!r} rejected (fail-closed)",
                        )
                    elif t_raw.strip() or any(
                        unicodedata.category(ch)[0] == "C" or _is_variation_selector(ch)
                        for ch in t_raw
                    ):
                        resolved = _safe_resolve_subdir(pkg_root, t_raw, repo_root)
                        if resolved is not None:
                            target_roots.append(resolved)
                        else:
                            _add_error(
                                "invalid_lake_srcdir",
                                "lakefile.toml",
                                f"Unsafe or escaping Lake {section_key} srcDir {t_raw!r} rejected (fail-closed)",
                            )
                    else:
                        any_target_inherits_pkg = True
                else:
                    any_target_inherits_pkg = True

        return _finalize_src_roots(
            pkg_root,
            target_roots,
            has_targets=has_targets,
            any_target_inherits_pkg=any_target_inherits_pkg,
        )

    return [repo_root]


def _resolve_module_name(lean_file: Path, src_roots: list[Path]) -> str | None:
    try:
        resolved_file = lean_file.resolve(strict=True)
    except (OSError, RuntimeError):
        return None
    for root in src_roots:
        try:
            if resolved_file.is_relative_to(root):
                rel = resolved_file.relative_to(root).with_suffix("")
                if rel.parts and all(part for part in rel.parts):
                    mod_name = ".".join(rel.parts)
                    return mod_name if _is_valid_lean_ident(mod_name) else None
        except ValueError:
            continue
    return None


def _module_name_for_lean_file(
    lean_file: Path,
    repo_dir: Path,
    src_roots: list[Path] | None = None,
) -> str | None:
    """Resolve a validated Lean module identifier for `lean_file` within `repo_dir`, or None if invalid/escaping."""
    if not _is_within_root(lean_file, repo_dir):
        return None
    roots = src_roots if src_roots is not None else discover_lake_src_dirs(repo_dir)
    resolved = _resolve_module_name(lean_file, roots)
    if resolved is not None:
        return resolved
    try:
        resolved_repo = repo_dir.resolve(strict=False)
        resolved_file = lean_file.resolve(strict=True)
        if not resolved_file.is_relative_to(resolved_repo):
            return None
        rel = resolved_file.relative_to(resolved_repo).with_suffix("")
    except (OSError, RuntimeError, ValueError):
        return None
    if not rel.parts or not all(part for part in rel.parts):
        return None
    mod_name = ".".join(rel.parts)
    return mod_name if _is_valid_lean_ident(mod_name) else None


def _check_srcdir_symlinks(repo_dir: Path, src_roots: list[Path]) -> list[dict[str, Any]]:
    """Pre-check that no `.lean` file or directory lexically inside a Lake `srcDir` escapes via symlinks."""
    repo_root = repo_dir.resolve()
    findings: list[dict[str, Any]] = []
    flagged: set[str] = set()

    lean_files, internal_symlink_dirs, escaping_symlinks = _walk_repo_lean_entries(repo_root)

    for esc_path, reason in escaping_symlinks:
        rel_posix = esc_path.relative_to(repo_root).as_posix()
        if rel_posix not in flagged:
            flagged.add(rel_posix)
            findings.append(
                {
                    "severity": "error",
                    "code": "symlink_escape",
                    "file": rel_posix,
                    "line": 1,
                    "message": f"Symlink {rel_posix!r} {reason}",
                }
            )

    for sym_dir in internal_symlink_dirs:
        rel_posix = sym_dir.relative_to(repo_root).as_posix()
        for root in src_roots:
            if sym_dir.is_relative_to(root):
                if rel_posix not in flagged:
                    flagged.add(rel_posix)
                    findings.append(
                        {
                            "severity": "error",
                            "code": "symlink_escape",
                            "file": rel_posix,
                            "line": 1,
                            "message": (
                                f"Symlinked directory {rel_posix!r} inside Lake srcDir is rejected (fail-closed)"
                            ),
                        }
                    )
                break

    for path in lean_files:
        rel = path.relative_to(repo_root)
        rel_posix = rel.as_posix()
        if rel.parts == ("lakefile.lean",):
            continue

        lexical_root: Path | None = None
        for root in src_roots:
            if path.is_relative_to(root):
                lexical_root = root
                break

        if not _is_within_root(path, repo_root):
            if rel_posix not in flagged:
                flagged.add(rel_posix)
                findings.append(
                    {
                        "severity": "error",
                        "code": "symlink_escape",
                        "file": rel_posix,
                        "line": 1,
                        "message": f"Symlink {rel_posix!r} resolves outside repository root (fail-closed)",
                    }
                )
            continue
        if lexical_root is not None and not _is_within_root(path, lexical_root):
            if rel_posix not in flagged:
                flagged.add(rel_posix)
                findings.append(
                    {
                        "severity": "error",
                        "code": "symlink_escape",
                        "file": rel_posix,
                        "line": 1,
                        "message": (
                            f"Symlinked Lean file {rel_posix!r} inside Lake srcDir resolves outside its source root (fail-closed)"
                        ),
                    }
                )
    return findings


_DECL_MODIFIERS: frozenset[str] = frozenset(
    {"private", "protected", "public", "noncomputable", "local", "scoped", "meta"}
)
_LEMMA_CMD_BOUNDARY_TOKS: frozenset[str] = (
    frozenset({"", "\n", "]", "in", "section", "namespace", "mutual", "end"}) | _DECL_MODIFIERS
)
_SCOPE_NON_NAME_KEYWORDS: frozenset[str] = _LEAN_COMMAND_STARTERS | frozenset(
    {"where", "in", "by", "do", "match", "with", "fun", "let", "have", "show", "if", "then", "else"}
)


def _extract_theorems_from_cleaned_lean(cleaned: str) -> list[str]:
    """Scan comment/string-stripped Lean 4 source at delimiter depth 0 to extract all public
    `theorem`/`lemma` names with namespace/section/mutual scope tracking (handling same-line
    commands like `def x := 1 theorem t` or `namespace Foo theorem t end Foo` and multiline
    `@[...]` attributes cleanly)."""
    n = len(cleaned)
    i = 0
    delim_depth = 0
    scope_stack: list[tuple[str, str | None]] = []
    pending_mods: list[str] = []
    prev_top_tok = "\n"
    found: list[str] = []

    def _read_dotted_ident(pos: int) -> tuple[str, int] | None:
        if pos >= n or not _is_lean_id_first(cleaned[pos]):
            return None
        j = pos
        parts: list[str] = []
        while True:
            if j >= n or not _is_lean_id_first(cleaned[j]):
                return None
            seg_start = j
            j += 1
            while j < n and _is_lean_id_rest(cleaned[j]):
                j += 1
            parts.append(cleaned[seg_start:j])
            if j + 1 < n and cleaned[j] == "." and _is_lean_id_first(cleaned[j + 1]):
                parts.append(".")
                j += 1
                continue
            break
        return "".join(parts), j

    def _skip_same_line_ws(pos: int) -> int:
        while pos < n and cleaned[pos] in (" ", "\t", "\r", "\ufeff"):
            pos += 1
        return pos

    def _skip_any_ws(pos: int) -> int:
        while pos < n and (cleaned[pos].isspace() or cleaned[pos] == "\ufeff"):
            pos += 1
        return pos

    while i < n:
        ch = cleaned[i]
        if ch == "«":
            end_g = cleaned.find("»", i + 1)
            if end_g == -1:
                break
            if delim_depth == 0:
                pending_mods.clear()
                prev_top_tok = "»"
            i = end_g + 1
            continue

        if ch in ("(", "[", "{", "⟨"):
            delim_depth += 1
            i += 1
            continue
        if ch in (")", "]", "}", "⟩"):
            if delim_depth > 0:
                delim_depth -= 1
            if delim_depth == 0:
                if ch != "]":
                    pending_mods.clear()
                prev_top_tok = ch
            i += 1
            continue

        if delim_depth > 0:
            i += 1
            continue

        if ch == "\n":
            prev_top_tok = "\n"
            i += 1
            continue
        if ch.isspace() or ch == "\ufeff":
            i += 1
            continue

        if _is_lean_id_first(ch) and (i == 0 or cleaned[i - 1] not in (".", "`")):
            tok_res = _read_dotted_ident(i)
            if tok_res is None:
                pending_mods.clear()
                prev_top_tok = ch
                i += 1
                continue
            word, j = tok_res

            if word == "namespace":
                pending_mods.clear()
                k = _skip_any_ws(j)
                ns_res = _read_dotted_ident(k)
                if ns_res is not None and ns_res[0] not in _SCOPE_NON_NAME_KEYWORDS:
                    ns_name, ns_end = ns_res
                    if _is_valid_lean_ident(ns_name):
                        for part in ns_name.split("."):
                            scope_stack.append(("namespace", part))
                    i = ns_end
                else:
                    i = j
                prev_top_tok = "namespace"
                continue

            if word == "section":
                pending_mods.clear()
                k = _skip_same_line_ws(j)
                sec_res = _read_dotted_ident(k)
                if (
                    sec_res is not None
                    and sec_res[0] not in _SCOPE_NON_NAME_KEYWORDS
                    and _is_valid_lean_ident(sec_res[0])
                ):
                    for part in sec_res[0].split("."):
                        scope_stack.append(("section", part))
                    i = sec_res[1]
                else:
                    scope_stack.append(("section", None))
                    i = j
                prev_top_tok = "section"
                continue

            if word == "mutual":
                pending_mods.clear()
                scope_stack.append(("mutual", None))
                prev_top_tok = "mutual"
                i = j
                continue

            if word == "end":
                pending_mods.clear()
                k = _skip_same_line_ws(j)
                end_res = _read_dotted_ident(k)
                if (
                    end_res is not None
                    and end_res[0] not in _SCOPE_NON_NAME_KEYWORDS
                    and _is_valid_lean_ident(end_res[0])
                ):
                    closing_parts = end_res[0].split(".")
                    if scope_stack:
                        if (
                            len(closing_parts) == 1
                            and scope_stack[-1][0] in ("namespace", "section")
                            and scope_stack[-1][1] == closing_parts[0]
                        ):
                            scope_stack.pop()
                        elif (
                            len(closing_parts) > 1
                            and len(scope_stack) >= len(closing_parts)
                            and all(
                                scope_stack[-len(closing_parts) + idx][0] in ("namespace", "section")
                                and scope_stack[-len(closing_parts) + idx][1] == closing_parts[idx]
                                for idx in range(len(closing_parts))
                            )
                        ):
                            for _ in closing_parts:
                                scope_stack.pop()
                    i = end_res[1]
                else:
                    if scope_stack:
                        scope_stack.pop()
                    i = j
                prev_top_tok = "end"
                continue

            if word in _DECL_MODIFIERS:
                pending_mods.append(word)
                prev_top_tok = word
                i = j
                continue

            if word == "theorem" or (word == "lemma" and prev_top_tok in _LEMMA_CMD_BOUNDARY_TOKS):
                is_private = "private" in pending_mods
                pending_mods.clear()
                k = _skip_any_ws(j)
                name_res = _read_dotted_ident(k)
                if name_res is not None:
                    raw_name, name_end = name_res
                    after = cleaned[name_end : name_end + 2]
                    valid_boundary = (
                        name_end == n
                        or cleaned[name_end].isspace()
                        or cleaned[name_end] in (":", "(", "{", "[", "⦃", "<")
                        or after == ".{"
                    )
                    if valid_boundary and not is_private:
                        if raw_name.startswith("_root_."):
                            full_name = _normalize_theorem_name(raw_name)
                        else:
                            active_ns = [
                                name for kind, name in scope_stack if kind == "namespace" and name
                            ]
                            full_name = f"{'.'.join(active_ns)}.{raw_name}" if active_ns else raw_name
                        if _is_valid_lean_ident(full_name):
                            found.append(full_name)
                    i = name_end
                    prev_top_tok = raw_name
                    continue
                prev_top_tok = word
                i = j
                continue

            pending_mods.clear()
            prev_top_tok = word
            i = j
            continue

        if ch != "@":
            pending_mods.clear()
        prev_top_tok = ch
        i += 1

    return found


def discover_lean_theorems(
    repo_dir: Path,
    *,
    src_roots: list[Path] | None = None,
    errors: list[dict[str, Any]] | None = None,
) -> tuple[list[str], list[tuple[str, str]]]:
    """Discover importable Lean modules and public theorem/lemma names across a repository."""
    repo_root = repo_dir.resolve()
    roots = src_roots if src_roots is not None else discover_lake_src_dirs(repo_root)
    modules: list[str] = []
    seen_modules: set[str] = set()
    theorems: list[tuple[str, str]] = []
    seen_theorems: set[tuple[str, str]] = set()
    flagged_symlinks: set[str] = set()

    lean_files, internal_symlink_dirs, escaping_symlinks = _walk_repo_lean_entries(repo_root)

    if errors is not None:
        for esc_path, reason in escaping_symlinks:
            rel_posix = esc_path.relative_to(repo_root).as_posix()
            if rel_posix not in flagged_symlinks:
                flagged_symlinks.add(rel_posix)
                errors.append(
                    {
                        "severity": "error",
                        "code": "symlink_escape",
                        "file": rel_posix,
                        "line": 1,
                        "message": f"Symlink {rel_posix!r} {reason}",
                    }
                )
        for sym_dir in internal_symlink_dirs:
            rel_posix = sym_dir.relative_to(repo_root).as_posix()
            for root in roots:
                if sym_dir.is_relative_to(root):
                    if rel_posix not in flagged_symlinks:
                        flagged_symlinks.add(rel_posix)
                        errors.append(
                            {
                                "severity": "error",
                                "code": "symlink_escape",
                                "file": rel_posix,
                                "line": 1,
                                "message": (
                                    f"Symlinked directory {rel_posix!r} inside Lake srcDir is rejected (fail-closed)"
                                ),
                            }
                        )
                    break

    safe_raw_by_rel: list[tuple[str, str]] = []
    candidate_files: list[tuple[Path, str, str]] = []
    for path in lean_files:
        rel = path.relative_to(repo_root)
        rel_posix = rel.as_posix()

        lexical_root: Path | None = None
        for root in roots:
            if path.is_relative_to(root):
                lexical_root = root
                break

        if not _is_within_root(path, repo_root):
            if errors is not None and rel_posix not in flagged_symlinks:
                flagged_symlinks.add(rel_posix)
                errors.append(
                    {
                        "severity": "error",
                        "code": "symlink_escape",
                        "file": rel_posix,
                        "line": 1,
                        "message": f"Symlink {rel_posix!r} resolves outside repository root (fail-closed)",
                    }
                )
            continue

        if lexical_root is not None and not _is_within_root(path, lexical_root):
            if errors is not None and rel_posix not in flagged_symlinks:
                flagged_symlinks.add(rel_posix)
                errors.append(
                    {
                        "severity": "error",
                        "code": "symlink_escape",
                        "file": rel_posix,
                        "line": 1,
                        "message": (
                            f"Symlinked Lean file {rel_posix!r} inside Lake srcDir resolves outside its source root (fail-closed)"
                        ),
                    }
                )
            continue

        try:
            if not path.is_file():
                continue
            raw = path.read_text(encoding="utf-8-sig", errors="replace")
        except OSError:
            continue

        safe_raw_by_rel.append((rel_posix, raw))
        if rel.parts == ("lakefile.lean",):
            continue
        if path.name == "Challenge.lean" or path.name.endswith("Challenge.lean"):
            continue
        candidate_files.append((path, rel_posix, raw))

    transitive_m_files = _resolve_transitive_lean_m_files(safe_raw_by_rel)
    frozen_repo_tokens = _collect_repo_custom_tokens(
        repo_root, raw_by_rel=safe_raw_by_rel, m_files=transitive_m_files
    )

    for path, rel_posix, raw in candidate_files:
        mod_name = _resolve_module_name(path, roots)
        if mod_name is None:
            continue
        if mod_name not in seen_modules:
            seen_modules.add(mod_name)
            modules.append(mod_name)

        file_has_m = rel_posix in transitive_m_files
        cleaned = lex_lean_source(
            raw,
            strip_strings=True,
            extra_custom_tokens=frozen_repo_tokens,
            extra_allow_m=file_has_m,
        ).text
        cleaned_variants: list[str] = [cleaned]
        if frozen_repo_tokens:
            cleaned_std = lex_lean_source(
                raw,
                strip_strings=True,
                extra_custom_tokens=frozenset(),
                use_local_custom_tokens=False,
                extra_allow_m=file_has_m,
            ).text
            if cleaned_std != cleaned:
                cleaned_variants.append(cleaned_std)

        for variant in cleaned_variants:
            for full_name in _extract_theorems_from_cleaned_lean(variant):
                entry = (mod_name, full_name)
                if entry not in seen_theorems:
                    seen_theorems.add(entry)
                    theorems.append(entry)

    return modules, theorems


def parse_print_axioms_output(
    stdout: str,
    *,
    conflicts: list[str] | None = None,
) -> dict[str, list[str]]:
    """Parse Lean 4 `#print axioms` output into `{theorem_name: [axiom, ...]}` (including multi-line wrapped lists).

    Never overwrites or erases previously observed axioms on duplicate theorem output
    (unions axioms in encounter order and optionally records conflicting duplicates).
    """
    parsed: dict[str, list[str]] = {}
    first_seen: dict[str, frozenset[str]] = {}
    seen_conflicts: set[str] = set()
    clean_out = ANSI_ESCAPE_RE.sub("", stdout)
    for match in AXIOMS_ENTRY_RE.finditer(clean_out):
        thm = (match.group(1) or match.group(2)).strip()
        if match.group(4) is not None:
            axioms: list[str] = []
        else:
            raw_list = (match.group(3) or "").strip()
            axioms = [a.strip() for a in raw_list.split(",") if a.strip()] if raw_list else []
        current_set = frozenset(axioms)
        if thm in first_seen:
            if first_seen[thm] != current_set and thm not in seen_conflicts:
                seen_conflicts.add(thm)
                if conflicts is not None:
                    conflicts.append(thm)
        else:
            first_seen[thm] = current_set
        existing = parsed.setdefault(thm, [])
        for ax in axioms:
            if ax not in existing:
                existing.append(ax)
    return parsed


def _is_missing_lake_executable(res: CommandResult, *, exe_name: str = "") -> bool:
    if res.timed_out:
        return False
    if res.returncode == 0:
        return False
    if res.not_found:
        return True
    stderr_clean = ANSI_ESCAPE_RE.sub("", res.stderr).lower()
    stdout_clean = ANSI_ESCAPE_RE.sub("", res.stdout).lower()
    combined = stderr_clean + "\n" + stdout_clean
    exe_esc = re.escape(exe_name.lower()) if exe_name else ""

    if any(
        needle in combined
        for needle in (
            "unknown executable",
            "no such executable",
            "could not find executable",
            "command not found",
            "is not recognized",
        )
    ):
        return True

    # Lean 4 POSIX runtime (`src/runtime/process.cpp`): execvp failure prints only to stderr with empty stdout.
    # Never fall through to generic `no such file or directory` matching if a DIFFERENT binary failed.
    if re.search(r"(?m)^(?:error:\s*)?could not execute external process\b", combined):
        if stdout_clean.strip():
            return False
        if exe_esc:
            return bool(
                re.search(
                    rf"(?m)^(?:error:\s*)?could not execute external process\s+['\"](?:[^'\"]*[/\\])?{exe_esc}(?:\.exe)?['\"](?::[^\r\n]*)?\s*$",
                    stderr_clean,
                )
            )
        return bool(
            re.search(r"(?m)^(?:error:\s*)?could not execute external process\b", stderr_clean)
        )

    # Scoped `failed to execute` check: fail closed if a different helper binary failed inside an installed tool.
    if "failed to execute" in combined:
        if stdout_clean.strip():
            return False
        if exe_esc:
            return bool(
                re.search(
                    rf"failed to execute\s+['\"`]?(?:[^'\"`\s]*[/\\])?{exe_esc}(?:\.exe)?['\"`]?(?=[\s:,]|$)",
                    stderr_clean,
                )
            )
        return "failed to execute" in stderr_clean

    if any(needle in combined for needle in ("no such file or directory", "cannot find the file")):
        # Never misclassify a real missing `.olean`/`.lean` verification failure as missing binary
        if ".olean" in combined or ".ilean" in combined or ".lean" in combined:
            return False
        if res.returncode == 127:
            return True
        if exe_esc and not stdout_clean.strip():
            if re.search(
                rf"['\"`]?(?:[^'\"`\s]*[/\\])?{exe_esc}(?:\.exe)?['\"`]?\s*:\s*(?:no such file or directory|cannot find the file)",
                stderr_clean,
            ):
                return True
    return False


def _is_unknown_option_error(res: CommandResult) -> bool:
    if res.returncode == 0 or res.not_found or res.timed_out:
        return False
    combined = (res.stderr + "\n" + res.stdout).lower()
    return any(
        needle in combined
        for needle in (
            "unknown option",
            "unrecognized option",
            "invalid option",
            "unexpected option",
            "unknown flag",
            "only valid when specifying a single module",
        )
    )


def _hash_normalized_text_file(path: Path) -> str:
    text = path.read_text(encoding="utf-8-sig")
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def compute_toolchain_binding(
    repo_dir: Path,
    toolchain: str | None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Compute canonical SHA-256 hash bindings for Lean toolchain, Lakefile, and lake-manifest.json."""
    resolved_repo = repo_dir.resolve()
    errors: list[dict[str, Any]] = []
    hashed_files: dict[str, str] = {}
    dependencies: list[dict[str, Any]] = []
    manifest_locked = False
    declared_requires = False

    if resolved_repo.is_dir():
        for fname in ("lean-toolchain", "lakefile.toml", "lakefile.lean", "lake-manifest.json"):
            fpath = resolved_repo / fname
            if fpath.is_symlink() or fpath.exists():
                if not _is_within_root(fpath, resolved_repo):
                    errors.append(
                        {
                            "severity": "error",
                            "code": "symlink_escape",
                            "file": fname,
                            "line": 1,
                            "message": f"Symlink {fname!r} resolves outside repository root or forms a loop (fail-closed)",
                        }
                    )
                    continue
                if not fpath.is_file():
                    continue
                try:
                    hashed_files[fname] = _hash_normalized_text_file(fpath)
                except (OSError, UnicodeDecodeError) as exc:
                    errors.append(
                        {
                            "severity": "error",
                            "code": "toolchain_file_read_error",
                            "file": fname,
                            "line": 1,
                            "message": f"Unable to hash {fname!r}: {exc}",
                        }
                    )
                    continue

                if fname == "lake-manifest.json":
                    manifest_locked = True
                    try:
                        mdata = json.loads(fpath.read_text(encoding="utf-8-sig"))
                    except Exception as exc:
                        errors.append(
                            {
                                "severity": "error",
                                "code": "lake_manifest_parse_error",
                                "file": fname,
                                "line": 1,
                                "message": f"Malformed lake-manifest.json rejected (fail-closed): {exc}",
                            }
                        )
                    else:
                        if not isinstance(mdata, dict):
                            errors.append(
                                {
                                    "severity": "error",
                                    "code": "lake_manifest_parse_error",
                                    "file": fname,
                                    "line": 1,
                                    "message": "lake-manifest.json root must be a JSON object (fail-closed)",
                                }
                            )
                        else:
                            raw_pkgs = mdata.get("packages", [])
                            if not isinstance(raw_pkgs, list):
                                errors.append(
                                    {
                                        "severity": "error",
                                        "code": "lake_manifest_parse_error",
                                        "file": fname,
                                        "line": 1,
                                        "message": "lake-manifest.json 'packages' field must be a list (fail-closed)",
                                    }
                                )
                            else:
                                for pkg in raw_pkgs:
                                    if not isinstance(pkg, dict):
                                        errors.append(
                                            {
                                                "severity": "error",
                                                "code": "lake_manifest_parse_error",
                                                "file": fname,
                                                "line": 1,
                                                "message": "lake-manifest.json 'packages' entries must be JSON objects (fail-closed)",
                                            }
                                        )
                                        continue
                                    entry: dict[str, Any] = {}
                                    for key in ("name", "type", "rev", "url", "dir", "subDir"):
                                        val = pkg.get(key)
                                        if val is not None:
                                            entry[key] = val
                                    if entry:
                                        dependencies.append(entry)
                                dependencies.sort(
                                    key=lambda item: (
                                        str(item.get("name", "")),
                                        str(item.get("rev", "")),
                                    )
                                )
                elif fname == "lakefile.toml":
                    try:
                        tdata = tomllib.loads(fpath.read_text(encoding="utf-8-sig", errors="replace"))
                        req_val = tdata.get("require")
                        if (isinstance(req_val, list) and len(req_val) > 0) or (
                            isinstance(req_val, dict) and len(req_val) > 0
                        ):
                            declared_requires = True
                    except tomllib.TOMLDecodeError:
                        pass
                elif fname == "lakefile.lean":
                    raw_lf = fpath.read_text(encoding="utf-8-sig", errors="replace")
                    stripped_lf = strip_lean_comments_and_strings(raw_lf)
                    if re.search(r"(?m)(?:^\s*|\bthen\s+)require\s+\S+", stripped_lf):
                        declared_requires = True

    canonical_input = {
        "schema_version": "1.0",
        "toolchain": toolchain,
        "files": hashed_files,
    }
    toolchain_sha256 = hashlib.sha256(
        json.dumps(canonical_input, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()

    has_external_deps = bool(dependencies or declared_requires)
    binding: dict[str, Any] = {
        "schema_version": "1.0",
        "toolchain": toolchain,
        "toolchain_sha256": toolchain_sha256,
        "files": hashed_files,
        "dependencies": dependencies,
        "has_external_dependencies": has_external_deps,
        "manifest_locked": manifest_locked,
    }
    return binding, errors


def _normalize_sig(sig: str) -> str:
    return re.sub(r"\s+", " ", sig.strip())


def _structural_comparator_check(
    challenge_path: Path,
    solution_path: Path,
    repo_dir: Path,
) -> list[dict[str, Any]]:
    """Fallback deterministic structural signature match between Challenge.lean and Solution.lean."""
    findings: list[dict[str, Any]] = []
    resolved_repo = repo_dir.resolve()
    for label, target_path in (("Challenge", challenge_path), ("Solution", solution_path)):
        if not _is_within_root(target_path, resolved_repo) or not target_path.is_file():
            try:
                rel_name = target_path.relative_to(resolved_repo).as_posix()
            except ValueError:
                rel_name = target_path.name
            findings.append(
                {
                    "severity": "error",
                    "code": "symlink_escape",
                    "file": rel_name,
                    "line": 1,
                    "message": f"{label} file {rel_name!r} resolves outside repository root or is unreadable (fail-closed)",
                }
            )
    if findings:
        return findings

    lean_files, _, _ = _walk_repo_lean_entries(resolved_repo)
    safe_raw_by_rel: list[tuple[str, str]] = []
    for path in lean_files:
        if not _is_within_root(path, resolved_repo):
            continue
        try:
            if not path.is_file():
                continue
            safe_raw_by_rel.append(
                (
                    path.relative_to(resolved_repo).as_posix(),
                    path.read_text(encoding="utf-8-sig", errors="replace"),
                )
            )
        except OSError:
            continue
    transitive_m_files = _resolve_transitive_lean_m_files(safe_raw_by_rel)
    frozen_repo_tokens = _collect_repo_custom_tokens(
        resolved_repo, raw_by_rel=safe_raw_by_rel, m_files=transitive_m_files
    )

    raw_by_rel_map = dict(safe_raw_by_rel)
    chal_rel = challenge_path.relative_to(resolved_repo).as_posix()
    sol_rel = solution_path.relative_to(resolved_repo).as_posix()
    chal_raw = raw_by_rel_map.get(chal_rel)
    if chal_raw is None:
        chal_raw = challenge_path.read_text(encoding="utf-8-sig", errors="replace")
    sol_raw = raw_by_rel_map.get(sol_rel)
    if sol_raw is None:
        sol_raw = solution_path.read_text(encoding="utf-8-sig", errors="replace")

    def _extract_sigs(cleaned_src: str) -> dict[str, str]:
        sigs: dict[str, str] = {}
        for line in cleaned_src.splitlines():
            m = CHALLENGE_DECL_SIG_RE.match(line)
            if m:
                sigs[m.group(1)] = _normalize_sig(m.group(2))
        return sigs

    chal_has_m = chal_rel in transitive_m_files
    sol_has_m = sol_rel in transitive_m_files
    chal_clean = lex_lean_source(
        chal_raw,
        strip_strings=True,
        extra_custom_tokens=frozen_repo_tokens,
        extra_allow_m=chal_has_m,
    ).text
    sol_clean = lex_lean_source(
        sol_raw,
        strip_strings=True,
        extra_custom_tokens=frozen_repo_tokens,
        extra_allow_m=sol_has_m,
    ).text

    pairs: list[tuple[dict[str, str], dict[str, str]]] = [
        (_extract_sigs(chal_clean), _extract_sigs(sol_clean))
    ]
    if frozen_repo_tokens:
        chal_std = lex_lean_source(
            chal_raw,
            strip_strings=True,
            extra_custom_tokens=frozenset(),
            use_local_custom_tokens=False,
            extra_allow_m=chal_has_m,
        ).text
        sol_std = lex_lean_source(
            sol_raw,
            strip_strings=True,
            extra_custom_tokens=frozenset(),
            use_local_custom_tokens=False,
            extra_allow_m=sol_has_m,
        ).text
        if chal_std != chal_clean or sol_std != sol_clean:
            pairs.append((_extract_sigs(chal_std), _extract_sigs(sol_std)))

    if not any(chal_sigs for chal_sigs, _ in pairs):
        findings.append(
            {
                "severity": "error",
                "code": "comparator_no_challenge_declarations",
                "file": chal_rel,
                "line": 1,
                "message": (
                    f"Could not extract any Challenge declaration signatures from {chal_rel} "
                    "for structural comparator fallback (fail-closed)"
                ),
            }
        )
        return findings

    reported_mismatch_names: set[str] = set()
    for chal_sigs, sol_sigs in pairs:
        for name, expected_sig in chal_sigs.items():
            if name in reported_mismatch_names:
                continue
            if name not in sol_sigs:
                reported_mismatch_names.add(name)
                findings.append(
                    {
                        "severity": "error",
                        "code": "comparator_signature_mismatch",
                        "file": sol_rel,
                        "line": 1,
                        "message": f"Challenge declaration {name!r} is missing from {sol_rel}",
                    }
                )
            elif sol_sigs[name] != expected_sig:
                reported_mismatch_names.add(name)
                findings.append(
                    {
                        "severity": "error",
                        "code": "comparator_signature_mismatch",
                        "file": sol_rel,
                        "line": 1,
                        "message": (
                            f"Declaration {name!r} signature in {sol_rel} does not match Challenge specification"
                        ),
                    }
                )
    return findings


def _build_oidc_attestation(
    *,
    ok: bool,
    commit_sha: str | None,
    toolchain: str | None,
    toolchain_sha256: str | None,
    lean4checker_mode: str,
    checks: dict[str, Any],
    axioms_by_theorem: dict[str, list[str]],
    env: dict[str, str],
) -> dict[str, Any]:
    in_gh_actions = (env.get("GITHUB_ACTIONS") or "").strip().lower() == "true"
    oidc_token_url = bool((env.get("ACTIONS_ID_TOKEN_REQUEST_URL") or "").strip())
    oidc_available = in_gh_actions and oidc_token_url
    explicit_attested = (env.get("VERICRATE_OIDC_ATTESTED") or "").strip().lower() in (
        "1",
        "true",
        "yes",
    )
    oidc_attested = bool(ok and oidc_available and explicit_attested)

    checks_snapshot = dict(checks)
    checks_snapshot["oidc_attested"] = oidc_attested

    digest_payload = {
        "ok": ok,
        "commit_sha": commit_sha,
        "toolchain": toolchain,
        "checks": checks_snapshot,
        "axioms_by_theorem": axioms_by_theorem,
    }
    digest = hashlib.sha256(
        json.dumps(digest_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    bound_payload = {
        "ok": ok,
        "commit_sha": commit_sha,
        "toolchain": toolchain,
        "toolchain_sha256": toolchain_sha256,
        "lean4checker_mode": lean4checker_mode,
        "checks": checks_snapshot,
        "axioms_by_theorem": axioms_by_theorem,
    }
    bound_digest = hashlib.sha256(
        json.dumps(bound_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()

    return {
        "oidc_available": oidc_available,
        "oidc_attested": oidc_attested,
        "predicate_type": "https://vericrate.dev/attestations/lean-kernel-v1",
        "subject_commit_sha": commit_sha,
        "receipt_digest_sha256": digest,
        "toolchain_sha256": toolchain_sha256,
        "bound_receipt_digest_sha256": bound_digest,
        "github_repository": env.get("GITHUB_REPOSITORY") or None,
        "github_run_id": env.get("GITHUB_RUN_ID") or None,
        "github_run_attempt": env.get("GITHUB_RUN_ATTEMPT") or None,
        "github_workflow_ref": env.get("GITHUB_WORKFLOW_REF") or None,
        "compatible_action": "actions/attest-build-provenance@v2",
    }


def check_lean_kernel(
    repo_dir: Path,
    *,
    runner: CommandRunner | None = None,
    target_theorems: list[str] | None = None,
    lake_build_targets: list[str] | None = None,
    use_lean4checker: bool = True,
    require_lean4checker: bool = False,
    use_comparator: bool = True,
    timeout_sec: int = 600,
    commit_sha: str | None = None,
    oidc_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Run Tier 2 Lean 4 kernel compilation, axiom auditing, comparator, and OIDC receipt generation."""
    repo_dir = repo_dir.resolve()
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    exec_cmd = runner or default_command_runner
    env = dict(oidc_env) if oidc_env is not None else dict(os.environ)

    resolved_sha = commit_sha or detect_git_commit_sha(repo_dir, env=env)

    # 1. Static Tier 1 pre-flight
    static_report = check_lean_repo(repo_dir)
    static_error = static_report.get("error")
    toolchain = static_report.get("toolchain")
    static_metrics = dict(static_report.get("metrics") or {})
    findings: list[dict[str, Any]] = list(static_report.get("findings") or [])
    if static_error:
        findings.append(
            {
                "severity": "error",
                "code": "repo_dir_not_found",
                "file": ".",
                "line": 1,
                "message": str(static_error),
            }
        )
    commands: list[dict[str, Any]] = []
    axioms_by_theorem: dict[str, list[str]] = {}
    disallowed_axioms: list[dict[str, str]] = []

    checks: dict[str, Any] = {
        "static_preflight": "pass" if static_report.get("ok") else "fail",
        "lake_build": "not_applicable",
        "kernel_check": "fail",
        "axiom_audit": "not_applicable",
        "comparator_check": "not_applicable",
        "oidc_attested": False,
    }
    comparator_mode = "not_applicable"
    lean4checker_mode = "not_run"
    src_dir_errors: list[dict[str, Any]] = []
    if repo_dir.is_dir():
        src_roots = discover_lake_src_dirs(repo_dir, errors=src_dir_errors)
        src_dir_rels = sorted(
            {
                "." if root == repo_dir else root.relative_to(repo_dir).as_posix()
                for root in src_roots
            }
        )
    else:
        src_roots = []
        src_dir_rels = []
    toolchain_binding, toolchain_binding_errors = compute_toolchain_binding(repo_dir, toolchain)
    toolchain_sha256 = toolchain_binding["toolchain_sha256"]
    has_external_deps = bool(toolchain_binding["has_external_dependencies"])
    audited_modules: list[str] = []

    def _finalize(ok: bool) -> dict[str, Any]:
        attestation = _build_oidc_attestation(
            ok=ok,
            commit_sha=resolved_sha,
            toolchain=toolchain,
            toolchain_sha256=toolchain_sha256,
            lean4checker_mode=lean4checker_mode,
            checks=checks,
            axioms_by_theorem=axioms_by_theorem,
            env=env,
        )
        checks["oidc_attested"] = attestation["oidc_attested"]
        tier_reached = 2 if ok else 0
        metrics = dict(static_metrics)
        metrics["theorems_audited"] = len(axioms_by_theorem)
        metrics["disallowed_axiom_count"] = len(disallowed_axioms)
        metrics["lean4checker_mode"] = lean4checker_mode
        metrics["require_lean4checker"] = bool(require_lean4checker)
        metrics["comparator_mode"] = comparator_mode
        metrics["src_dirs"] = src_dir_rels
        metrics["audited_modules"] = list(audited_modules)
        metrics["toolchain_sha256"] = toolchain_sha256
        metrics["has_external_dependencies"] = has_external_deps
        receipt: dict[str, Any] = {
            "schema_version": "1.0",
            "receipt_type": "lean-kernel-tier2",
            "ok": ok,
            "tier_reached": tier_reached,
            "repo_dir": str(repo_dir),
            "commit_sha": resolved_sha,
            "toolchain": toolchain,
            "toolchain_sha256": toolchain_sha256,
            "toolchain_binding": toolchain_binding,
            "verified_at": now_iso,
            "engine_version": ENGINE_VERSION,
            "allowed_axioms": sorted(ALLOWED_STANDARD_AXIOMS),
            "checks": checks,
            "axioms_by_theorem": axioms_by_theorem,
            "disallowed_axioms": disallowed_axioms,
            "commands": commands,
            "metrics": metrics,
            "attestation": attestation,
            "findings": findings,
        }
        if static_error:
            receipt["error"] = str(static_error)
        return receipt

    if not static_report.get("ok"):
        return _finalize(False)

    # Fail closed on symlink escape / parse error in lake-manifest.json or toolchain files BEFORE `lake build`
    if toolchain_binding_errors:
        findings.extend(toolchain_binding_errors)
        return _finalize(False)

    if has_external_deps and not toolchain_binding["manifest_locked"]:
        findings.append(
            {
                "severity": "warning",
                "code": "unpinned_lake_dependencies",
                "file": "lake-manifest.json",
                "line": 1,
                "message": (
                    "Lake dependencies declared in lakefile without lake-manifest.json; "
                    "commit lake-manifest.json to bind dependency revisions into toolchain_sha256"
                ),
            }
        )

    # Verify Lake project manifest exists safely inside repo_dir
    lake_lean_path = repo_dir / "lakefile.lean"
    lake_toml_path = repo_dir / "lakefile.toml"
    has_lakefile = (
        (lake_lean_path.is_file() and _is_within_root(lake_lean_path, repo_dir))
        or (lake_toml_path.is_file() and _is_within_root(lake_toml_path, repo_dir))
    )
    if not has_lakefile:
        findings.append(
            {
                "severity": "error",
                "code": "missing_lakefile",
                "file": ".",
                "line": 1,
                "message": "Lean 4 Lake project manifest (lakefile.lean or lakefile.toml) not found",
            }
        )
        return _finalize(False)

    # Fail closed on invalid/escaping Lake srcDir entries or manifest parse errors BEFORE running `lake build`
    if src_dir_errors:
        findings.extend(src_dir_errors)
        return _finalize(False)

    # Fail closed on symlinked .lean files inside a Lake srcDir escaping their source root BEFORE `lake build`
    srcdir_symlink_errors = _check_srcdir_symlinks(repo_dir, src_roots)
    if srcdir_symlink_errors:
        findings.extend(srcdir_symlink_errors)
        return _finalize(False)

    # Validate explicit `lake build` targets BEFORE executing `lake build` (blocks CLI flag injection)
    validated_build_targets: list[str] = []
    if lake_build_targets is not None:
        invalid_build_targets: list[str] = []
        for raw_target in lake_build_targets:
            if not _is_valid_lake_target(raw_target):
                invalid_build_targets.append(str(raw_target))
            else:
                validated_build_targets.append(raw_target)
        if invalid_build_targets:
            checks["lake_build"] = "fail"
            for bad_target in invalid_build_targets:
                findings.append(
                    {
                        "severity": "error",
                        "code": "invalid_lake_target",
                        "file": ".",
                        "line": 1,
                        "message": (
                            f"Invalid Lake build target {bad_target!r}; refusing to invoke `lake build` (fail-closed)"
                        ),
                    }
                )
            return _finalize(False)

    # 2. Real `lake build`
    build_cmd = ["lake", "build", *validated_build_targets]
    build_res = exec_cmd(build_cmd, repo_dir, timeout_sec)
    commands.append(_record_command("lake_build", build_res))

    if build_res.not_found:
        checks["lake_build"] = "fail"
        findings.append(
            {
                "severity": "error",
                "code": "lean_toolchain_unavailable",
                "file": "lean-toolchain" if (repo_dir / "lean-toolchain").is_file() else ".",
                "line": 1,
                "message": "`lake` executable not found on PATH; cannot complete Tier 2 kernel verification",
            }
        )
        return _finalize(False)

    if build_res.timed_out:
        checks["lake_build"] = "fail"
        findings.append(
            {
                "severity": "error",
                "code": "lake_build_timeout",
                "file": ".",
                "line": 1,
                "message": f"`lake build` timed out after {timeout_sec}s",
            }
        )
        return _finalize(False)

    if build_res.returncode != 0:
        checks["lake_build"] = "fail"
        findings.append(
            {
                "severity": "error",
                "code": "lake_build_failed",
                "file": ".",
                "line": 1,
                "message": f"`lake build` failed with exit code {build_res.returncode}",
            }
        )
        return _finalize(False)

    checks["lake_build"] = "pass"

    # Discover & validate importable modules and target theorems BEFORE running lean4checker / #print axioms
    discovery_errors: list[dict[str, Any]] = []
    modules, discovered = discover_lean_theorems(
        repo_dir, src_roots=src_roots, errors=discovery_errors
    )
    if discovery_errors:
        findings.extend(discovery_errors)

    normalized_targets = [
        raw_t.strip()
        for raw_t in (target_theorems or [])
        if isinstance(raw_t, str) and raw_t.strip()
    ]
    invalid_theorems: list[str] = []
    if normalized_targets:
        theorems_to_audit: list[str] = []
        seen_targets: set[str] = set()
        for stripped_t in normalized_targets:
            cleaned_t = _normalize_theorem_name(stripped_t)
            if not cleaned_t or not _is_valid_lean_ident(cleaned_t):
                invalid_theorems.append(stripped_t)
                continue
            if cleaned_t not in seen_targets:
                seen_targets.add(cleaned_t)
                theorems_to_audit.append(cleaned_t)

        discovered_mods_by_thm: dict[str, list[str]] = {}
        for mod, full_name in discovered:
            discovered_mods_by_thm.setdefault(full_name, []).append(mod)
        if theorems_to_audit and all(t in discovered_mods_by_thm for t in theorems_to_audit):
            modules_to_import = list(
                dict.fromkeys(
                    mod
                    for t in theorems_to_audit
                    for mod in discovered_mods_by_thm[t]
                )
            )
        else:
            modules_to_import = list(modules)
    else:
        theorems_to_audit = list(dict.fromkeys(full_name for _, full_name in discovered))
        modules_to_import = list(dict.fromkeys(mod for mod, _ in discovered))

    invalid_modules = [mod for mod in modules_to_import if not _is_valid_lean_ident(mod)]
    audited_modules = list(modules_to_import)

    # 3a. Independent kernel replay via `lean4checker` / Lean 4.28+ `leanchecker` (dependency-environment aware)
    lean4checker_passed = False
    lean4checker_failed = False
    if use_lean4checker and not discovery_errors and not invalid_modules:
        valid_l4c_modules = list(modules_to_import)
        # Real `lean4checker`/`leanchecker` `--fresh` only accepts a SINGLE leaf module at a time.
        # For multi-module or umbrella/prefix modules (e.g. `Demo` when `Demo.Sub` exists),
        # omit `--fresh` and check all audited modules under `lake env`.
        use_fresh = (
            has_external_deps
            and len(valid_l4c_modules) == 1
            and not any(m.startswith(valid_l4c_modules[0] + ".") for m in modules)
        )

        def _run_checker_with_fresh_fallback(
            base_cmd: list[str],
            *,
            exe_name: str,
            pass_modules: bool,
        ) -> tuple[CommandResult, bool]:
            if use_fresh:
                cmd = [*base_cmd, "--fresh", valid_l4c_modules[0]]
                res = exec_cmd(cmd, repo_dir, timeout_sec)
                if not _is_missing_lake_executable(res, exe_name=exe_name) and _is_unknown_option_error(res):
                    retry_cmd = [*base_cmd, valid_l4c_modules[0]]
                    return exec_cmd(retry_cmd, repo_dir, timeout_sec), False
                return res, True
            cmd = [*base_cmd, *valid_l4c_modules] if (pass_modules and valid_l4c_modules) else list(base_cmd)
            return exec_cmd(cmd, repo_dir, timeout_sec), False

        # Priority 1: project-local `lake exe lean4checker` (already inherits Lake dependency LEAN_PATH)
        l4c_res, used_fresh_exe = _run_checker_with_fresh_fallback(
            ["lake", "exe", "lean4checker"],
            exe_name="lean4checker",
            pass_modules=has_external_deps,
        )

        if not _is_missing_lake_executable(l4c_res, exe_name="lean4checker"):
            commands.append(_record_command("lean4checker", l4c_res))
            lean4checker_mode = "lake-exe-lean4checker-fresh" if used_fresh_exe else "lake-exe-lean4checker"
            if l4c_res.returncode == 0 and not l4c_res.timed_out:
                lean4checker_passed = True
            else:
                lean4checker_failed = True
        else:
            # Priority 2: PATH `lean4checker` inside `lake env` (injects full dependency LEAN_PATH for Mathlib/deps)
            l4c_env, used_fresh_env = _run_checker_with_fresh_fallback(
                ["lake", "env", "lean4checker"],
                exe_name="lean4checker",
                pass_modules=True,
            )
            if not _is_missing_lake_executable(l4c_env, exe_name="lean4checker"):
                l4c_res = l4c_env
                commands.append(_record_command("lean4checker", l4c_res))
                lean4checker_mode = (
                    "lake-env-lean4checker-fresh" if used_fresh_env else "lake-env-lean4checker"
                )
                if l4c_res.returncode == 0 and not l4c_res.timed_out:
                    lean4checker_passed = True
                else:
                    lean4checker_failed = True
            else:
                # Priority 3: Lean 4.28+ built-in toolchain `leanchecker` inside `lake env`
                l4c_builtin, used_fresh_builtin = _run_checker_with_fresh_fallback(
                    ["lake", "env", "leanchecker"],
                    exe_name="leanchecker",
                    pass_modules=True,
                )
                if not _is_missing_lake_executable(l4c_builtin, exe_name="leanchecker"):
                    l4c_res = l4c_builtin
                    commands.append(_record_command("lean4checker", l4c_res))
                    lean4checker_mode = (
                        "lake-env-leanchecker-fresh" if used_fresh_builtin else "lake-env-leanchecker"
                    )
                    if l4c_res.returncode == 0 and not l4c_res.timed_out:
                        lean4checker_passed = True
                    else:
                        lean4checker_failed = True
                elif not has_external_deps:
                    # Priority 4: bare PATH `lean4checker` ONLY for 0-dependency repos (cannot resolve Lake dep LEAN_PATH)
                    l4c_fallback = exec_cmd(["lean4checker"], repo_dir, timeout_sec)
                    if not _is_missing_lake_executable(l4c_fallback, exe_name="lean4checker"):
                        l4c_res = l4c_fallback
                        commands.append(_record_command("lean4checker", l4c_res))
                        lean4checker_mode = "path-lean4checker"
                        if l4c_res.returncode == 0 and not l4c_res.timed_out:
                            lean4checker_passed = True
                        else:
                            lean4checker_failed = True
                    else:
                        lean4checker_mode = "unavailable"
                else:
                    lean4checker_mode = "unavailable"

        if lean4checker_failed:
            findings.append(
                {
                    "severity": "error",
                    "code": "lean4checker_failed",
                    "file": ".",
                    "line": 1,
                    "message": f"`lean4checker` rejected kernel replay (exit code {l4c_res.returncode})",
                }
            )
        elif not lean4checker_passed and has_external_deps and not require_lean4checker:
            findings.append(
                {
                    "severity": "warning",
                    "code": "lean4checker_unavailable",
                    "file": ".",
                    "line": 1,
                    "message": (
                        "External Lake dependencies detected but `lean4checker` / Lean 4.28+ `leanchecker` "
                        "is unavailable via `lake exe lean4checker`, `lake env lean4checker`, or "
                        "`lake env leanchecker`; install `lean4checker` (or upgrade to Lean 4.28+) "
                        "or pass `--require-lean4checker` to enforce fail-closed independent kernel replay"
                    ),
                }
            )

    if require_lean4checker and not lean4checker_passed and not lean4checker_failed:
        findings.append(
            {
                "severity": "error",
                "code": "lean4checker_required_unavailable",
                "file": ".",
                "line": 1,
                "message": (
                    "`--require-lean4checker` is enabled but `lean4checker` could not run "
                    f"(use_lean4checker={use_lean4checker}, mode={lean4checker_mode!r}); failing closed"
                ),
            }
        )

    # 3b. `#print axioms` audit strictly permitting ONLY propext / Classical.choice / Quot.sound

    axiom_audit_ok = False
    if discovery_errors or invalid_theorems or invalid_modules:
        checks["axiom_audit"] = "fail"
        for bad_thm in invalid_theorems:
            findings.append(
                {
                    "severity": "error",
                    "code": "invalid_theorem_name",
                    "file": ".",
                    "line": 1,
                    "message": (
                        f"Invalid Lean theorem identifier {bad_thm!r}; refusing to generate `#print axioms` harness (fail-closed)"
                    ),
                }
            )
        for bad_mod in invalid_modules:
            findings.append(
                {
                    "severity": "error",
                    "code": "invalid_module_name",
                    "file": ".",
                    "line": 1,
                    "message": (
                        f"Invalid Lean module identifier {bad_mod!r}; refusing to generate `#print axioms` harness (fail-closed)"
                    ),
                }
            )
    elif theorems_to_audit:
        audit_lines = [f"import {mod}" for mod in modules_to_import]
        audit_lines.extend(f"#print axioms {thm}" for thm in theorems_to_audit)
        audit_source = "\n".join(audit_lines) + "\n"

        with tempfile.TemporaryDirectory(prefix="vericrate-axioms-") as tmp_dir:
            audit_file = Path(tmp_dir) / "VeriCrateAxiomAudit.lean"
            audit_file.write_text(audit_source, encoding="utf-8")
            ax_res = exec_cmd(["lake", "env", "lean", str(audit_file)], repo_dir, timeout_sec)
            commands.append(_record_command("print_axioms", ax_res))

        if ax_res.not_found or ax_res.timed_out or ax_res.returncode != 0:
            checks["axiom_audit"] = "fail"
            findings.append(
                {
                    "severity": "error",
                    "code": "axiom_audit_failed",
                    "file": ".",
                    "line": 1,
                    "message": f"`lake env lean` axiom audit failed (exit code {ax_res.returncode})",
                }
            )
        else:
            axiom_conflicts: list[str] = []
            axioms_by_theorem = parse_print_axioms_output(ax_res.stdout, conflicts=axiom_conflicts)
            missing_theorems = [thm for thm in theorems_to_audit if thm not in axioms_by_theorem]
            if not axioms_by_theorem:
                checks["axiom_audit"] = "fail"
                findings.append(
                    {
                        "severity": "error",
                        "code": "axiom_audit_unparsed",
                        "file": ".",
                        "line": 1,
                        "message": "Could not parse any `#print axioms` entries from Lean output (fail-closed)",
                    }
                )
            else:
                for thm_name, used_axioms in axioms_by_theorem.items():
                    for ax in used_axioms:
                        if ax not in ALLOWED_STANDARD_AXIOMS:
                            disallowed_axioms.append({"theorem": thm_name, "axiom": ax})
                            findings.append(
                                {
                                    "severity": "error",
                                    "code": "disallowed_axiom",
                                    "file": ".",
                                    "line": 1,
                                    "message": (
                                        f"Theorem {thm_name!r} depends on non-standard axiom {ax!r}; "
                                        f"allowed axioms: {sorted(ALLOWED_STANDARD_AXIOMS)}"
                                    ),
                                }
                            )
                for conflict_thm in axiom_conflicts:
                    findings.append(
                        {
                            "severity": "error",
                            "code": "axiom_audit_conflict",
                            "file": ".",
                            "line": 1,
                            "message": (
                                f"Conflicting duplicate `#print axioms` entries emitted for theorem {conflict_thm!r} "
                                "(fail-closed)"
                            ),
                        }
                    )
                if missing_theorems:
                    findings.append(
                        {
                            "severity": "error",
                            "code": "axiom_audit_incomplete",
                            "file": ".",
                            "line": 1,
                            "message": (
                                f"Missing `#print axioms` output for requested theorem(s): {', '.join(missing_theorems)} "
                                "(fail-closed)"
                            ),
                        }
                    )
                if not disallowed_axioms and not missing_theorems and not axiom_conflicts:
                    checks["axiom_audit"] = "pass"
                    axiom_audit_ok = True
                else:
                    checks["axiom_audit"] = "fail"
    else:
        checks["axiom_audit"] = "fail"
        findings.append(
            {
                "severity": "error",
                "code": "no_theorems_audited",
                "file": ".",
                "line": 1,
                "message": (
                    "No public theorems/lemmas discovered for `#print axioms` standard-axiom audit "
                    "(fail-closed; `lean4checker` replays kernel type-checking but does not reject "
                    "`sorryAx` or custom axioms — pass `--theorem` (CLI) or `theorems` (Action input) "
                    "if declarations are macro-generated)"
                ),
            }
        )

    # 4. Comparator check when Challenge.lean and Solution.lean both exist
    challenge_rels = list(static_metrics.get("challenge_files") or [])
    solution_rels = list(static_metrics.get("solution_files") or [])
    if use_comparator and challenge_rels and solution_rels:
        if len(challenge_rels) > 1 or len(solution_rels) > 1:
            checks["comparator_check"] = "fail"
            comparator_mode = "ambiguous"
            findings.append(
                {
                    "severity": "error",
                    "code": "ambiguous_comparator_files",
                    "file": challenge_rels[0] if len(challenge_rels) > 1 else solution_rels[0],
                    "line": 1,
                    "message": (
                        f"Multiple Challenge/Solution files detected "
                        f"(challenges={challenge_rels}, solutions={solution_rels}); "
                        "refusing to compare only the first pair (fail-closed)"
                    ),
                }
            )
        else:
            chal_path = repo_dir / challenge_rels[0]
            sol_path = repo_dir / solution_rels[0]

            if not _is_within_root(chal_path, repo_dir) or not _is_within_root(sol_path, repo_dir):
                checks["comparator_check"] = "fail"
                findings.append(
                    {
                        "severity": "error",
                        "code": "symlink_escape",
                        "file": challenge_rels[0] if not _is_within_root(chal_path, repo_dir) else solution_rels[0],
                        "line": 1,
                        "message": "Challenge or Solution file resolves outside repository root (fail-closed)",
                    }
                )
            else:
                chal_mod = _module_name_for_lean_file(chal_path, repo_dir, src_roots=src_roots)
                sol_mod = _module_name_for_lean_file(sol_path, repo_dir, src_roots=src_roots)

                if chal_mod is None or sol_mod is None:
                    checks["comparator_check"] = "fail"
                    bad_rel = challenge_rels[0] if chal_mod is None else solution_rels[0]
                    findings.append(
                        {
                            "severity": "error",
                            "code": "invalid_module_name",
                            "file": bad_rel,
                            "line": 1,
                            "message": (
                                f"Invalid Lean module identifier derived for {bad_rel!r}; "
                                "refusing to invoke comparator (fail-closed)"
                            ),
                        }
                    )
                else:
                    comp_res = exec_cmd(["lake", "exe", "comparator", chal_mod, sol_mod], repo_dir, timeout_sec)
                    if _is_missing_lake_executable(comp_res, exe_name="comparator"):
                        comp_fallback = exec_cmd(["comparator", chal_mod, sol_mod], repo_dir, timeout_sec)
                        if not _is_missing_lake_executable(comp_fallback, exe_name="comparator"):
                            comp_res = comp_fallback
                            commands.append(_record_command("comparator", comp_res))
                            comparator_mode = "path-comparator"
                        else:
                            comparator_mode = "structural-fallback"
                            sig_findings = _structural_comparator_check(chal_path, sol_path, repo_dir)
                            findings.extend(sig_findings)
                            if sig_findings:
                                checks["comparator_check"] = "fail"
                            else:
                                checks["comparator_check"] = "pass"
                                findings.append(
                                    {
                                        "severity": "warning",
                                        "code": "comparator_unavailable",
                                        "file": challenge_rels[0],
                                        "line": 1,
                                        "message": (
                                            "External Lean comparator binary not installed; verified theorem signatures structurally"
                                        ),
                                    }
                                )
                    else:
                        commands.append(_record_command("comparator", comp_res))
                        comparator_mode = "lake-exe-comparator"

                    if comparator_mode in ("lake-exe-comparator", "path-comparator"):
                        if comp_res.returncode == 0 and not comp_res.timed_out:
                            checks["comparator_check"] = "pass"
                        else:
                            checks["comparator_check"] = "fail"
                            findings.append(
                                {
                                    "severity": "error",
                                    "code": "comparator_failed",
                                    "file": solution_rels[0],
                                    "line": 1,
                                    "message": f"Comparator rejected Challenge/Solution equivalence (exit code {comp_res.returncode})",
                                }
                            )

    has_error = any(f["severity"] == "error" for f in findings)
    kernel_verified = (
        checks["lake_build"] == "pass"
        and not lean4checker_failed
        and (lean4checker_passed or not require_lean4checker)
        and axiom_audit_ok
        and checks["comparator_check"] in ("pass", "not_applicable")
        and not has_error
    )
    checks["kernel_check"] = "pass" if kernel_verified else "fail"
    return _finalize(kernel_verified)
