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
import tempfile
import tomllib
import unicodedata
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from . import ENGINE_VERSION
from .lake_policy import (
    LAKE_REQUIRE_HEAD_RE,
    LAKEFILE_OTHER_DECL_RE,
    LAKEFILE_RAW_INTERNAL_ATTR_RE,
    LAKEFILE_SRCDIR_ASSIGN_RE,
    LAKEFILE_TARGET_DECL_RE,
    decode_lean_string_literal as _decode_lean_string_literal,
    extract_lakefile_srcdir as _extract_lakefile_srcdir_canonical,
    parse_static_string_literal_rhs as _parse_lakefile_srcdir_rhs,
    split_target_blocks as _split_lakefile_target_blocks,
)
from .lean_common import (
    ALLOWED_STANDARD_AXIOMS,
    LAKE_NAME_RE as LAKE_PKG_NAME_RE,
    LEAN_IDENT_FULL_RE,
    LEAN_IDENT_PATTERN,
    LEAN_IDENT_SEGMENT,
    WINDOWS_DRIVE_RE,
    is_variation_selector as _is_variation_selector,
)
from .lean_export_replay import (
    run_command_captured as _run_command_captured,
    run_command_to_file as _run_command_to_file,
)
from .lean_kernel_replay import (
    VALID_LEAN4CHECKER_FRESH_POLICIES,
    normalize_fresh_policy,
    run_lean4checker_replay,
)
from .lean_meta_scripts import is_scripts_module_name, validate_library_build_targets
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

ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")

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
        return bool(LAKE_PKG_NAME_RE.fullmatch(pkg_name)) and (
            _is_valid_lean_ident(mod_target) or bool(LAKE_PKG_NAME_RE.fullmatch(mod_target))
        )

    return _is_valid_lean_ident(main_part) or bool(LAKE_PKG_NAME_RE.fullmatch(main_part))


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
    """Execute a subprocess command with process-tree timeout termination and UTF-8 decoding."""
    res = _run_command_captured(cmd, cwd, timeout_sec)
    return CommandResult(
        cmd=res.cmd,
        returncode=res.returncode,
        stdout=res.stdout,
        stderr=res.stderr,
        duration_ms=res.duration_ms,
        timed_out=res.timed_out,
        not_found=res.not_found,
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


def _extract_lakefile_srcdir(block: str, stripped_block: str | None = None) -> tuple[bool, str | None]:
    """Inspect a comment-stripped `lakefile.lean` block for `srcDir := ...` (or `«srcDir» := ...`)."""
    return _extract_lakefile_srcdir_canonical(
        block, stripped_block, strip_fn=strip_lean_comments_and_strings
    )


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
        blocks = _split_lakefile_target_blocks(cleaned, stripped_text, raw=raw)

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
    excluded_rel_paths: frozenset[str] = frozenset(),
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

        if rel_posix in excluded_rel_paths:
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

    # Lean 4 Windows `lake env <exe>` runtime (`IO.Process.spawn` Win32 ERROR_FILE_NOT_FOUND = 2):
    # Lake prints a single localized `error: ... (error code: 2)` line with empty stdout and no `file:` clause.
    if (
        len(res.cmd) >= 3
        and res.returncode in (1, 127, 255)
        and re.split(r"[/\\]", res.cmd[0])[-1].lower() in ("lake", "lake.exe")
        and res.cmd[1].lower() == "env"
        and (not exe_name or re.split(r"[/\\]", res.cmd[2])[-1].lower().removesuffix(".exe") == exe_name.lower())
        and not stdout_clean.strip()
        and "file:" not in stderr_clean
        and not any(ext in stderr_clean for ext in (".olean", ".ilean", ".lean", ".ndjson", ".json"))
        and re.fullmatch(r"error:\s+[^\r\n]+\(error code:\s*2\)", stderr_clean.strip())
    ):
        return True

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
                    if LAKE_REQUIRE_HEAD_RE.search(stripped_lf):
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
    *,
    excluded_rel_paths: frozenset[str] = frozenset(),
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
            rel_p = path.relative_to(resolved_repo).as_posix()
            if rel_p in excluded_rel_paths:
                continue
            safe_raw_by_rel.append(
                (
                    rel_p,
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
    lean4checker_fresh: str = "auto",
    allow_meta_scripts: bool = False,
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
    fresh_policy = normalize_fresh_policy(lean4checker_fresh)

    resolved_sha = commit_sha or detect_git_commit_sha(repo_dir, env=env)

    # 1. Static Tier 1 pre-flight
    static_report = check_lean_repo(repo_dir, allow_meta_scripts=allow_meta_scripts)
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
    transitive_fresh_replay = False
    export_axioms_list: list[str] = []
    export_extra_standard_axioms: list[str] = []
    export_axiom_dual_verified = False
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
        metrics["lean4checker_fresh_policy"] = fresh_policy
        metrics["transitive_fresh_replay"] = bool(transitive_fresh_replay)
        metrics["export_axioms"] = list(export_axioms_list)
        metrics["export_extra_standard_axioms"] = list(export_extra_standard_axioms)
        metrics["export_axiom_dual_verified"] = bool(export_axiom_dual_verified)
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

    if fresh_policy not in VALID_LEAN4CHECKER_FRESH_POLICIES:
        findings.append(
            {
                "severity": "error",
                "code": "invalid_lean4checker_fresh_mode",
                "file": ".",
                "line": 1,
                "message": f"Invalid lean4checker_fresh policy {lean4checker_fresh!r}; expected one of: {sorted(VALID_LEAN4CHECKER_FRESH_POLICIES)}",
            }
        )
        return _finalize(False)

    if fresh_policy == "always" and not use_lean4checker:
        findings.append(
            {
                "severity": "error",
                "code": "lean4checker_fresh_incompatible",
                "file": ".",
                "line": 1,
                "message": "`--lean4checker-fresh always` cannot be combined with `--skip-lean4checker` (fail-closed)",
            }
        )
        return _finalize(False)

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

    if allow_meta_scripts:
        declared_libs = list(static_metrics.get("declared_lake_libraries") or [])
        declared_pkg = static_metrics.get("declared_lake_package")
        validated_build_targets, lib_tgt_errors = validate_library_build_targets(
            validated_build_targets if lake_build_targets is not None else None,
            declared_libs,
            package_name=declared_pkg if isinstance(declared_pkg, str) else None,
        )
        if lib_tgt_errors:
            checks["lake_build"] = "fail"
            findings.extend(lib_tgt_errors)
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
    isolated_script_rels = frozenset(static_metrics.get("isolated_meta_scripts") or ())
    discovery_errors: list[dict[str, Any]] = []
    modules, discovered = discover_lean_theorems(
        repo_dir,
        src_roots=src_roots,
        errors=discovery_errors,
        excluded_rel_paths=isolated_script_rels,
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

    invalid_modules = list(
        dict.fromkeys(
            mod
            for mod in (*modules_to_import, *modules)
            if not _is_valid_lean_ident(mod) or (allow_meta_scripts and is_scripts_module_name(mod))
        )
    )
    audited_modules = list(modules_to_import)

    # 3a. Independent kernel replay via `lean4checker`, Lean 4.35+ `leanexport` + `leanchecker --from-export`, or legacy `leanchecker`
    replay = run_lean4checker_replay(
        repo_dir,
        exec_cmd=exec_cmd,
        exec_cmd_to_file=_run_command_to_file if runner is None else None,
        record_command=_record_command,
        is_missing_exe=_is_missing_lake_executable,
        is_unknown_opt=_is_unknown_option_error,
        valid_modules=list(modules_to_import),
        all_modules=modules,
        has_external_deps=has_external_deps,
        use_lean4checker=use_lean4checker,
        require_lean4checker=require_lean4checker,
        fresh_policy=fresh_policy,
        timeout_sec=timeout_sec,
        can_run=not discovery_errors and not invalid_modules and not invalid_theorems,
        audited_theorems=list(theorems_to_audit),
    )
    lean4checker_mode = replay.mode
    lean4checker_passed = replay.passed
    lean4checker_failed = replay.failed
    transitive_fresh_replay = replay.transitive_fresh_replay
    export_axioms_list = list(replay.exported_axioms)
    for exp_bad_ax in replay.export_disallowed_axioms:
        disallowed_axioms.append({"theorem": "<leanexport>", "axiom": exp_bad_ax})
    commands.extend(replay.commands)
    findings.extend(replay.findings)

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
                if axiom_audit_ok and lean4checker_mode == "lake-env-leanchecker-export" and lean4checker_passed:
                    print_axioms_set = {ax for axs in axioms_by_theorem.values() for ax in axs}
                    export_axioms_set = set(export_axioms_list)
                    missing_in_export = sorted(print_axioms_set - export_axioms_set)
                    unexpected_in_export = sorted(export_axioms_set - ALLOWED_STANDARD_AXIOMS)
                    if missing_in_export:
                        checks["axiom_audit"] = "fail"
                        axiom_audit_ok = False
                        findings.append(
                            {
                                "severity": "error",
                                "code": "export_axiom_mismatch",
                                "file": ".",
                                "line": 1,
                                "message": (
                                    "`#print axioms` reported axiom(s) missing from `leanexport` NDJSON: "
                                    f"{', '.join(missing_in_export)} (fail-closed)"
                                ),
                            }
                        )
                    for bad_ax in unexpected_in_export:
                        checks["axiom_audit"] = "fail"
                        axiom_audit_ok = False
                        disallowed_axioms.append({"theorem": "<leanexport>", "axiom": bad_ax})
                        findings.append(
                            {
                                "severity": "error",
                                "code": "disallowed_export_axiom",
                                "file": ".",
                                "line": 1,
                                "message": f"`leanexport` NDJSON contains non-standard axiom {bad_ax!r} (fail-closed)",
                            }
                        )
                    if axiom_audit_ok:
                        export_extra_standard_axioms = sorted(export_axioms_set - print_axioms_set)
                        export_axiom_dual_verified = True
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
                            sig_findings = _structural_comparator_check(
                                chal_path,
                                sol_path,
                                repo_dir,
                                excluded_rel_paths=isolated_script_rels,
                            )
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
