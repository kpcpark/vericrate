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
    LEAN_CHAR_LITERAL_RE,
    check_lean_repo,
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

# Matches `#print axioms` output lines from Lean 4 (including primed & Unicode names):
#   'Demo.main_thm' depends on axioms: [propext, Classical.choice, Quot.sound]
#   'Demo.foo'' does not depend on any axioms
AXIOMS_DEPENDS_RE = re.compile(
    r"^\s*(?:'([^\r\n]+)'|(\S+))\s+depends\s+on\s+axioms:\s*\[([^\]]*)\]\s*$"
)
AXIOMS_NONE_RE = re.compile(
    r"^\s*(?:'([^\r\n]+)'|(\S+))\s+does\s+not\s+depend\s+on\s+any\s+axioms\s*$"
)

THEOREM_DECL_RE = re.compile(
    rf"^\s*(?:@\[[^\]]*\]\s*)*(?:(?:protected|noncomputable)\s+)*(theorem|lemma)\s+({LEAN_IDENT_PATTERN})(?=$|[\s:({{\[⦃<]|\.\{{)"
)
PRIVATE_THEOREM_RE = re.compile(
    r"^\s*(?:@\[[^\]]*\]\s*)*(?:noncomputable\s+)?private\s+(?:noncomputable\s+)?(?:theorem|lemma)\b"
)
NAMESPACE_OPEN_RE = re.compile(rf"^\s*namespace\s+({LEAN_IDENT_PATTERN})(?=$|\s)")
SECTION_OPEN_RE = re.compile(rf"^\s*(?:noncomputable\s+)?section(?:\s+({LEAN_IDENT_PATTERN}))?\s*$")
MUTUAL_OPEN_RE = re.compile(r"^\s*mutual\s*$")
NAMESPACE_END_RE = re.compile(rf"^\s*end(?:\s+({LEAN_IDENT_PATTERN}))?\s*$")
CHALLENGE_DECL_SIG_RE = re.compile(
    rf"^\s*(?:@\[[^\]]*\]\s*)*(?:(?:protected|noncomputable)\s+)*(?:theorem|lemma|def)\s+({LEAN_IDENT_PATTERN})(?=$|[\s:({{\[⦃<]|\.\{{)([^:\n]*:[^\n:=]+)"
)
LAKEFILE_TOPLEVEL_DECL_RE = re.compile(
    r"(?m)^(?:@\[[^\]]*\]\s*)*(?:(?:private|protected|local|scoped|noncomputable|partial|unsafe)\s+)*"
    r"(package|lean_lib|lean_exe|require|script|target|extern_lib|input_file|input_dir|"
    r"module_facet|package_facet|library_facet|test_driver|lint_driver|"
    r"def|abbrev|structure|inductive|class|instance|theorem|lemma|meta|macro|syntax|elab|"
    r"open|import|namespace|section|end|variable|set_option)\b"
)
LAKEFILE_SRCDIR_EXPR_RE = re.compile(
    r'\bsrcDir\s*:=\s*'
    r'(?:\(\s*)*'
    r'(?:(?:System\.)?FilePath\.mk\s+(?:\(\s*)*|⟨\s*)?'
    r'("([^"\r\n]+)"(?:\s*/\s*"([^"\r\n]+)")*)'
    r'(?![ \t]*/)'
)
WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


def _is_valid_lean_ident(name: str) -> bool:
    """Return True iff `name` is a safe dotted Lean 4 identifier (blocks Lean code injection)."""
    if not name or not LEAN_IDENT_FULL_RE.fullmatch(name):
        return False
    for ch in name:
        if unicodedata.category(ch)[0] in ("C", "Z"):
            return False
    return all(seg[0] == "_" or seg[0].isalpha() for seg in name.split("."))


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
    return None


def _strip_lean_comments_only(source: str) -> str:
    """Strip Lean `--` line comments and nested `/- ... -/` block comments while preserving string literals."""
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
                out.append(ch)
                out.append(nxt)
                i += 2
            elif ch == '"':
                in_string = False
                out.append(ch)
                i += 1
            else:
                out.append(ch)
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
                out.append(source[i : char_match.end()])
                i = char_match.end()
                continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
            continue

        out.append(ch)
        i += 1

    return "".join(out)


def _extract_lakefile_srcdir(block: str) -> str | None:
    """Extract a static string or `/` path-joined `srcDir` expression from a `lakefile.lean` block."""
    match = LAKEFILE_SRCDIR_EXPR_RE.search(block)
    if not match:
        return None
    segments = [seg.strip() for seg in re.findall(r'"([^"\r\n]+)"', match.group(1)) if seg.strip()]
    if not segments:
        return None
    return "/".join(segments)


def _safe_resolve_subdir(base_dir: Path, raw_subdir: str, repo_root: Path) -> Path | None:
    """Resolve a Lake `srcDir` value safely within `repo_root`, rejecting absolute, control-char, or escaping paths."""
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in raw_subdir):
        return None
    cleaned = raw_subdir.strip()
    if not cleaned or cleaned == ".":
        candidate = base_dir.resolve()
        return candidate if candidate.is_relative_to(repo_root) else None

    norm = cleaned.replace("\\", "/")
    if norm.startswith("/") or WINDOWS_DRIVE_RE.match(norm) or Path(norm).is_absolute():
        return None

    candidate = (base_dir / norm).resolve()
    if not candidate.is_relative_to(repo_root):
        return None
    return candidate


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


def discover_lake_src_dirs(repo_dir: Path) -> list[Path]:
    """Discover Lake source root directories from `lakefile.lean` or `lakefile.toml` (deepest first)."""
    repo_root = repo_dir.resolve()
    lake_lean = repo_root / "lakefile.lean"
    lake_toml = repo_root / "lakefile.toml"

    if lake_lean.is_file():
        raw = lake_lean.read_text(encoding="utf-8-sig", errors="replace")
        cleaned = _strip_lean_comments_only(raw)
        matches = list(LAKEFILE_TOPLEVEL_DECL_RE.finditer(cleaned))
        blocks: list[tuple[str, str]] = []
        for idx, match in enumerate(matches):
            start = match.start()
            end = matches[idx + 1].start() if idx + 1 < len(matches) else len(cleaned)
            blocks.append((match.group(1), cleaned[start:end]))

        pkg_root = repo_root
        for kind, block in blocks:
            if kind == "package":
                raw_src = _extract_lakefile_srcdir(block)
                if raw_src is not None:
                    resolved = _safe_resolve_subdir(repo_root, raw_src, repo_root)
                    if resolved is not None:
                        pkg_root = resolved

        target_roots: list[Path] = []
        has_targets = False
        any_target_inherits_pkg = False
        for kind, block in blocks:
            if kind in ("lean_lib", "lean_exe"):
                has_targets = True
                raw_src = _extract_lakefile_srcdir(block)
                if raw_src is not None:
                    resolved = _safe_resolve_subdir(pkg_root, raw_src, repo_root)
                    if resolved is not None:
                        target_roots.append(resolved)
                else:
                    any_target_inherits_pkg = True

        return _finalize_src_roots(
            pkg_root,
            target_roots,
            has_targets=has_targets,
            any_target_inherits_pkg=any_target_inherits_pkg,
        )

    if lake_toml.is_file():
        raw = lake_toml.read_text(encoding="utf-8-sig", errors="replace")
        try:
            data = tomllib.loads(raw)
        except tomllib.TOMLDecodeError:
            return [repo_root]

        pkg_root = repo_root
        pkg_raw = data.get("srcDir")
        if isinstance(pkg_raw, str) and pkg_raw.strip():
            resolved = _safe_resolve_subdir(repo_root, pkg_raw, repo_root)
            if resolved is not None:
                pkg_root = resolved

        target_roots = []
        has_targets = False
        any_target_inherits_pkg = False
        for section_key in ("lean_lib", "lean_exe"):
            section = data.get(section_key)
            entries: list[dict[str, Any]] = []
            if isinstance(section, list):
                entries = [e for e in section if isinstance(e, dict)]
            elif isinstance(section, dict):
                entries = [v for v in section.values() if isinstance(v, dict)]

            for entry in entries:
                has_targets = True
                t_raw = entry.get("srcDir")
                if isinstance(t_raw, str) and t_raw.strip():
                    resolved = _safe_resolve_subdir(pkg_root, t_raw, repo_root)
                    if resolved is not None:
                        target_roots.append(resolved)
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
    resolved_file = lean_file.resolve()
    for root in src_roots:
        if resolved_file.is_relative_to(root):
            rel = resolved_file.relative_to(root).with_suffix("")
            if rel.parts and all(part for part in rel.parts):
                mod_name = ".".join(rel.parts)
                return mod_name if _is_valid_lean_ident(mod_name) else None
    return None


def _module_name_for_lean_file(
    lean_file: Path,
    repo_dir: Path,
    src_roots: list[Path] | None = None,
) -> str:
    roots = src_roots if src_roots is not None else discover_lake_src_dirs(repo_dir)
    resolved = _resolve_module_name(lean_file, roots)
    if resolved is not None:
        return resolved
    rel = lean_file.resolve().relative_to(repo_dir.resolve()).with_suffix("")
    return ".".join(rel.parts)


def discover_lean_theorems(
    repo_dir: Path,
    *,
    src_roots: list[Path] | None = None,
) -> tuple[list[str], list[tuple[str, str]]]:
    """Discover importable Lean modules and public theorem/lemma names across a repository."""
    repo_root = repo_dir.resolve()
    roots = src_roots if src_roots is not None else discover_lake_src_dirs(repo_root)
    modules: list[str] = []
    seen_modules: set[str] = set()
    theorems: list[tuple[str, str]] = []
    seen_theorems: set[tuple[str, str]] = set()

    for path in sorted(
        repo_root.rglob("*.lean"),
        key=lambda p: p.relative_to(repo_root).as_posix(),
    ):
        rel = path.relative_to(repo_root)
        if any(part in IGNORED_LEAN_DIRS for part in rel.parts):
            continue
        if rel.parts == ("lakefile.lean",):
            continue
        if path.name == "Challenge.lean" or path.name.endswith("Challenge.lean"):
            continue

        mod_name = _resolve_module_name(path, roots)
        if mod_name is None:
            continue
        if mod_name not in seen_modules:
            seen_modules.add(mod_name)
            modules.append(mod_name)

        raw = path.read_text(encoding="utf-8-sig", errors="replace")
        cleaned = strip_lean_comments_and_strings(raw)

        scope_stack: list[tuple[str, str | None]] = []
        for line in cleaned.splitlines():
            ns_open = NAMESPACE_OPEN_RE.match(line)
            if ns_open:
                for part in ns_open.group(1).split("."):
                    scope_stack.append(("namespace", part))
                continue
            sec_open = SECTION_OPEN_RE.match(line)
            if sec_open:
                scope_stack.append(("section", sec_open.group(1)))
                continue
            if MUTUAL_OPEN_RE.match(line):
                scope_stack.append(("mutual", None))
                continue
            ns_end = NAMESPACE_END_RE.match(line)
            if ns_end and scope_stack:
                closing = ns_end.group(1)
                if closing is None:
                    scope_stack.pop()
                else:
                    closing_parts = closing.split(".")
                    if (
                        len(closing_parts) == 1
                        and scope_stack[-1][1] == closing_parts[0]
                    ):
                        scope_stack.pop()
                    elif (
                        len(closing_parts) > 1
                        and len(scope_stack) >= len(closing_parts)
                        and all(
                            scope_stack[-len(closing_parts) + i] == ("namespace", closing_parts[i])
                            for i in range(len(closing_parts))
                        )
                    ):
                        for _ in closing_parts:
                            scope_stack.pop()
                continue
            if PRIVATE_THEOREM_RE.match(line):
                continue
            m = THEOREM_DECL_RE.match(line)
            if m:
                raw_name = m.group(2)
                if raw_name.startswith("_root_."):
                    full_name = _normalize_theorem_name(raw_name)
                else:
                    active_ns = [name for kind, name in scope_stack if kind == "namespace" and name]
                    full_name = f"{'.'.join(active_ns)}.{raw_name}" if active_ns else raw_name
                if not _is_valid_lean_ident(full_name):
                    continue
                entry = (mod_name, full_name)
                if entry not in seen_theorems:
                    seen_theorems.add(entry)
                    theorems.append(entry)

    return modules, theorems


def parse_print_axioms_output(stdout: str) -> dict[str, list[str]]:
    """Parse Lean 4 `#print axioms` output into `{theorem_name: [axiom, ...]}`."""
    parsed: dict[str, list[str]] = {}
    clean_out = ANSI_ESCAPE_RE.sub("", stdout)
    for line in clean_out.splitlines():
        m_dep = AXIOMS_DEPENDS_RE.match(line)
        if m_dep:
            thm = (m_dep.group(1) or m_dep.group(2)).strip()
            raw_list = m_dep.group(3).strip()
            axioms = [a.strip() for a in raw_list.split(",") if a.strip()] if raw_list else []
            parsed[thm] = axioms
            continue
        m_none = AXIOMS_NONE_RE.match(line)
        if m_none:
            thm = (m_none.group(1) or m_none.group(2)).strip()
            parsed[thm] = []
    return parsed


def _is_missing_lake_executable(res: CommandResult) -> bool:
    if res.not_found:
        return True
    combined = (res.stderr + "\n" + res.stdout).lower()
    return any(
        needle in combined
        for needle in (
            "unknown executable",
            "no such executable",
            "could not find executable",
            "command not found",
            "is not recognized",
        )
    )


def _normalize_sig(sig: str) -> str:
    return re.sub(r"\s+", " ", sig.strip())


def _structural_comparator_check(
    challenge_path: Path,
    solution_path: Path,
    repo_dir: Path,
) -> list[dict[str, Any]]:
    """Fallback deterministic structural signature match between Challenge.lean and Solution.lean."""
    findings: list[dict[str, Any]] = []
    chal_clean = strip_lean_comments_and_strings(
        challenge_path.read_text(encoding="utf-8-sig", errors="replace")
    )
    sol_clean = strip_lean_comments_and_strings(
        solution_path.read_text(encoding="utf-8-sig", errors="replace")
    )

    chal_sigs: dict[str, str] = {}
    for line in chal_clean.splitlines():
        m = CHALLENGE_DECL_SIG_RE.match(line)
        if m:
            chal_sigs[m.group(1)] = _normalize_sig(m.group(2))

    sol_sigs: dict[str, str] = {}
    for line in sol_clean.splitlines():
        m = CHALLENGE_DECL_SIG_RE.match(line)
        if m:
            sol_sigs[m.group(1)] = _normalize_sig(m.group(2))

    sol_rel = solution_path.relative_to(repo_dir).as_posix()
    for name, expected_sig in chal_sigs.items():
        if name not in sol_sigs:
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

    return {
        "oidc_available": oidc_available,
        "oidc_attested": oidc_attested,
        "predicate_type": "https://vericrate.dev/attestations/lean-kernel-v1",
        "subject_commit_sha": commit_sha,
        "receipt_digest_sha256": digest,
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
    toolchain = static_report.get("toolchain")
    static_metrics = dict(static_report.get("metrics") or {})
    findings: list[dict[str, Any]] = list(static_report.get("findings") or [])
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
    src_roots = discover_lake_src_dirs(repo_dir)
    src_dir_rels = sorted(
        {
            "." if root == repo_dir else root.relative_to(repo_dir).as_posix()
            for root in src_roots
        }
    )
    audited_modules: list[str] = []

    def _finalize(ok: bool) -> dict[str, Any]:
        attestation = _build_oidc_attestation(
            ok=ok,
            commit_sha=resolved_sha,
            toolchain=toolchain,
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
        metrics["comparator_mode"] = comparator_mode
        metrics["src_dirs"] = src_dir_rels
        metrics["audited_modules"] = list(audited_modules)
        return {
            "schema_version": "1.0",
            "receipt_type": "lean-kernel-tier2",
            "ok": ok,
            "tier_reached": tier_reached,
            "repo_dir": str(repo_dir),
            "commit_sha": resolved_sha,
            "toolchain": toolchain,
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

    if not static_report.get("ok"):
        return _finalize(False)

    # Verify Lake project manifest exists
    has_lakefile = (repo_dir / "lakefile.lean").is_file() or (repo_dir / "lakefile.toml").is_file()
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

    # 2. Real `lake build`
    build_cmd = ["lake", "build", *(lake_build_targets or [])]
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

    # 3a. Independent kernel replay via `lean4checker` (optional fallback to #print axioms if unavailable)
    lean4checker_passed = False
    lean4checker_failed = False
    if use_lean4checker:
        l4c_res = exec_cmd(["lake", "exe", "lean4checker"], repo_dir, timeout_sec)
        if _is_missing_lake_executable(l4c_res):
            l4c_fallback = exec_cmd(["lean4checker"], repo_dir, timeout_sec)
            if not _is_missing_lake_executable(l4c_fallback):
                l4c_res = l4c_fallback
                commands.append(_record_command("lean4checker", l4c_res))
                if l4c_res.returncode == 0 and not l4c_res.timed_out:
                    lean4checker_passed = True
                    lean4checker_mode = "path-lean4checker"
                else:
                    lean4checker_failed = True
                    lean4checker_mode = "path-lean4checker"
            else:
                lean4checker_mode = "unavailable"
        else:
            commands.append(_record_command("lean4checker", l4c_res))
            if l4c_res.returncode == 0 and not l4c_res.timed_out:
                lean4checker_passed = True
                lean4checker_mode = "lake-exe-lean4checker"
            else:
                lean4checker_failed = True
                lean4checker_mode = "lake-exe-lean4checker"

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

    # 3b. `#print axioms` audit strictly permitting ONLY propext / Classical.choice / Quot.sound
    modules, discovered = discover_lean_theorems(repo_dir, src_roots=src_roots)
    invalid_theorems: list[str] = []
    if target_theorems:
        theorems_to_audit: list[str] = []
        seen_targets: set[str] = set()
        for raw_t in target_theorems:
            stripped_t = raw_t.strip()
            if not stripped_t:
                continue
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

    axiom_audit_ok = False
    if invalid_theorems or invalid_modules:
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
            axioms_by_theorem = parse_print_axioms_output(ax_res.stdout)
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
                if not disallowed_axioms and not missing_theorems:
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
                    "`sorryAx` or custom axioms — pass `--theorems` if declarations are macro-generated)"
                ),
            }
        )

    # 4. Comparator check when Challenge.lean and Solution.lean both exist
    challenge_rels = list(static_metrics.get("challenge_files") or [])
    solution_rels = list(static_metrics.get("solution_files") or [])
    if use_comparator and challenge_rels and solution_rels:
        chal_path = repo_dir / challenge_rels[0]
        sol_path = repo_dir / solution_rels[0]
        chal_mod = _module_name_for_lean_file(chal_path, repo_dir, src_roots=src_roots)
        sol_mod = _module_name_for_lean_file(sol_path, repo_dir, src_roots=src_roots)

        comp_res = exec_cmd(["lake", "exe", "comparator", chal_mod, sol_mod], repo_dir, timeout_sec)
        if _is_missing_lake_executable(comp_res):
            comp_fallback = exec_cmd(["comparator", chal_mod, sol_mod], repo_dir, timeout_sec)
            if not _is_missing_lake_executable(comp_fallback):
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
        and axiom_audit_ok
        and checks["comparator_check"] in ("pass", "not_applicable")
        and not has_error
    )
    checks["kernel_check"] = "pass" if kernel_verified else "fail"
    return _finalize(kernel_verified)
