"""Palomar-standard `comparator.json` loader and Lean 4 Challenge/Solution comparator runner.

Enforces fail-closed `comparator.json` validation (blocking symlinks/NTFS junctions,
path traversal, flag injection, unknown keys, vacuous `theorem_names`, and non-standard
axioms), runs the external `comparator` cascade, explicitly isolates structural fallback
(`comparator_mode="structural-fallback"`, `checks["comparator_check"]="structural_fallback"`),
and enforces `--require-comparator` fail-closed.

Fail-closed Tier 1 boundary: `lean_checker.py` only exempts `*Challenge.lean` from
`lean_sorry`; non-`*Challenge.lean` challenge modules declared in `comparator.json` must
remain sorry-free (e.g., specification/statement modules or completed challenge proofs).
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import json
import os
import re
import stat
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .lean_common import (
    ALLOWED_STANDARD_AXIOMS,
    IGNORED_LEAN_DIRS,
    WINDOWS_DRIVE_RE,
    find_hidden_or_control_char,
    is_scripts_module_name,
    is_within_root,
)
from .lean_comparator_structural import (
    CHALLENGE_DECL_SIG_RE,
    _err,
    _has_linked_segment_within,
    _is_link_or_ntfs_junction,
    _is_valid_lean_ident,
    _normalize_decl_name,
    _normalize_sig,
    _structural_comparator_check,
)
from .lean_export_replay import has_lean_panic

__all__ = [
    "CHALLENGE_DECL_SIG_RE",
    "COMPARATOR_JSON_ALLOWED_KEYS",
    "MAX_COMPARATOR_JSON_BYTES",
    "ComparatorConfig",
    "ComparatorOutcome",
    "_has_linked_segment_within",
    "_normalize_sig",
    "_structural_comparator_check",
    "load_comparator_config",
    "run_lean_comparator",
]

MAX_COMPARATOR_JSON_BYTES = 262_144
MAX_COMPARATOR_DECL_COUNT = 500
MAX_COMPARATOR_AXIOM_COUNT = 16
MAX_COMPARATOR_MODULE_LEN = 256
COMPARATOR_JSON_ALLOWED_KEYS: frozenset[str] = frozenset(
    {"challenge_module", "solution_module", "theorem_names", "definition_names", "permitted_axioms", "enable_nanoda"}
)

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_MISSING_LAKE_SUBCMD_RE = re.compile(r"unknown\s+(?:sub)?command\b[^\r\n]*\bcomparator\b", re.IGNORECASE)
_COMPARATOR_REJECT_RE = re.compile(
    r"(?:rejects\s+the\s+solution|declaration\s+uses\s+'sorry'|\bsorryAx\b)", re.IGNORECASE
)
_IGNORED_DIRS_LOWER: frozenset[str] = frozenset(d.lower() for d in IGNORED_LEAN_DIRS)


@dataclass(frozen=True)
class ComparatorConfig:
    """Validated Palomar-standard `comparator.json` configuration."""

    challenge_module: str
    solution_module: str
    challenge_path: Path
    solution_path: Path
    theorem_names: tuple[str, ...]
    definition_names: tuple[str, ...] = ()
    permitted_axioms: tuple[str, ...] = tuple(sorted(ALLOWED_STANDARD_AXIOMS))
    enable_nanoda: bool | None = None
    config_path: Path | None = None
    config_sha256: str = ""


@dataclass(frozen=True)
class ComparatorOutcome:
    """Structured result from Tier 2 comparator verification."""

    check_status: str
    mode: str
    source: str | None = None
    theorems: tuple[str, ...] = ()
    commands: tuple[dict[str, Any], ...] = ()
    findings: tuple[dict[str, Any], ...] = ()


def _warn(code: str, message: str, rel: str = "comparator.json", line: int = 1) -> dict[str, Any]:
    return {"severity": "warning", "code": code, "file": rel, "line": line, "message": message}


def _has_linked_ancestor(path: Path) -> bool:
    if _is_link_or_ntfs_junction(path):
        return True
    darwin_sys = {"/var", "/tmp", "/etc"} if sys.platform == "darwin" else set()

    def _walk(start: Path) -> bool:
        cur = start
        while True:
            if str(cur) not in darwin_sys and _is_link_or_ntfs_junction(cur):
                return True
            if cur == cur.parent:
                break
            cur = cur.parent
        return False

    if path.parent != path and _walk(path.parent):
        return True
    if not path.is_absolute() and _walk(Path.cwd() / path):
        return True
    try:
        resolved_parent = path.parent.resolve(strict=False)
    except OSError:
        resolved_parent = None
    return resolved_parent is not None and _walk(resolved_parent)


def _no_dup_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON object key {k!r} (fail-closed)")
        out[k] = v
    return out


def _reject_non_finite_constant(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant {token!r} is disallowed (fail-closed)")


def _scan_decoded_json_unicode(obj: Any, findings: list[dict[str, Any]], path: str = "$") -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and (bad := find_hidden_or_control_char(k, allow_whitespace=False, allow_leading_bom=False)):
                findings.append(_err("comparator_config_parse_error", f"Decoded JSON key at {path} has hidden/control U+{bad[1]:04X}"))
            _scan_decoded_json_unicode(v, findings, f"{path}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _scan_decoded_json_unicode(item, findings, f"{path}[{idx}]")
    elif isinstance(obj, str) and (bad := find_hidden_or_control_char(obj, allow_whitespace=False, allow_leading_bom=False)):
        findings.append(_err("comparator_config_parse_error", f"Decoded JSON string at {path} has hidden/control U+{bad[1]:04X}"))


def _read_regular_file_bytes_strict(
    cfg_path: Path, repo_root: Path, findings: list[dict[str, Any]]
) -> tuple[bool, bytes | None]:
    def _fail(code: str, msg: str, line: int = 1) -> tuple[bool, None]:
        findings.append(_err(code, msg, line=line))
        return True, None

    try:
        lstat_res = os.lstat(cfg_path)
    except FileNotFoundError:
        return False, None
    except OSError as exc:
        return _fail("comparator_config_parse_error", f"Cannot stat comparator.json: {exc}")

    if stat.S_ISLNK(lstat_res.st_mode) or _has_linked_ancestor(cfg_path) or not is_within_root(cfg_path, repo_root):
        return _fail("symlink_escape", "Symlink or NTFS junction rejected for comparator.json or parent path (fail-closed)")
    if not stat.S_ISREG(lstat_res.st_mode):
        return _fail("comparator_config_invalid", "comparator.json must be a regular file")
    if lstat_res.st_size > MAX_COMPARATOR_JSON_BYTES:
        return _fail("comparator_config_parse_error", f"comparator.json exceeds {MAX_COMPARATOR_JSON_BYTES} bytes")

    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd: int | None = None
    try:
        try:
            fd = os.open(str(cfg_path), flags)
        except OSError as exc:
            code = "symlink_escape" if getattr(exc, "errno", None) == getattr(errno, "ELOOP", -1) else "comparator_config_parse_error"
            return _fail(code, f"Cannot open comparator.json: {exc}")
        fstat_res = os.fstat(fd)
        if not stat.S_ISREG(fstat_res.st_mode):
            return _fail("comparator_config_invalid", "comparator.json is not a regular file")
        if (fstat_res.st_dev, fstat_res.st_ino) != (lstat_res.st_dev, lstat_res.st_ino):
            return _fail("comparator_config_parse_error", "comparator.json changed concurrently during read (TOCTOU fail-closed)")
        if fstat_res.st_size > MAX_COMPARATOR_JSON_BYTES:
            return _fail("comparator_config_parse_error", f"comparator.json exceeds {MAX_COMPARATOR_JSON_BYTES} bytes")
        chunks, total = [], 0
        while chunk := os.read(fd, 65536):
            total += len(chunk)
            if total > MAX_COMPARATOR_JSON_BYTES:
                return _fail("comparator_config_parse_error", f"comparator.json exceeds {MAX_COMPARATOR_JSON_BYTES} bytes")
            chunks.append(chunk)
        return True, b"".join(chunks)
    finally:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)


def _read_comparator_json_strict(
    cfg_path: Path, repo_root: Path, findings: list[dict[str, Any]]
) -> tuple[bool, dict[str, Any] | None, str]:
    def _fail(code: str, msg: str, line: int = 1) -> tuple[bool, None, str]:
        findings.append(_err(code, msg, line=line))
        return True, None, ""

    present, raw_bytes = _read_regular_file_bytes_strict(cfg_path, repo_root, findings)
    if not present:
        return False, None, ""
    if raw_bytes is None:
        return True, None, ""
    config_sha256 = hashlib.sha256(raw_bytes).hexdigest()

    if b"\x00" in raw_bytes:
        return _fail("comparator_config_parse_error", "NUL byte rejected in comparator.json")
    try:
        raw_text = raw_bytes.decode("utf-8-sig", errors="strict")
    except UnicodeDecodeError as exc:
        return _fail("comparator_config_parse_error", f"Invalid UTF-8 in comparator.json: {exc}")
    if bad_raw := find_hidden_or_control_char(raw_text, allow_whitespace=True, allow_leading_bom=False):
        return _fail("comparator_config_parse_error", f"Hidden/control char U+{bad_raw[1]:04X} rejected in comparator.json", line=bad_raw[0])
    try:
        parsed = json.loads(raw_text, object_pairs_hook=_no_dup_pairs_hook, parse_constant=_reject_non_finite_constant)
    except Exception as exc:
        return _fail("comparator_config_parse_error", f"Invalid JSON in comparator.json: {exc}")

    before = len(findings)
    _scan_decoded_json_unicode(parsed, findings)
    if len(findings) > before:
        return True, None, ""
    if not isinstance(parsed, dict):
        return _fail("comparator_config_invalid", "comparator.json root must be a JSON object")
    return True, parsed, config_sha256


def _validate_module_field(data: dict[str, Any], field: str, findings: list[dict[str, Any]]) -> str | None:
    if field not in data:
        findings.append(_err("comparator_config_invalid", f"Missing required field {field!r}"))
        return None
    val = data[field]
    if not isinstance(val, str) or not val or len(val) > MAX_COMPARATOR_MODULE_LEN or val != val.strip():
        findings.append(_err("comparator_config_invalid", f"Field {field!r} must be a non-empty string (1..{MAX_COMPARATOR_MODULE_LEN} chars)"))
        return None
    if val.startswith("-"):
        findings.append(_err("comparator_flag_injection", f"Field {field!r} value {val!r} starts with '-' (flag injection rejected)"))
        return None
    low_val = val.lower()
    if (
        "/" in val
        or "\\" in val
        or ".." in val
        or WINDOWS_DRIVE_RE.match(val)
        or is_scripts_module_name(val)
        or any(s.lower() in _IGNORED_DIRS_LOWER for s in val.split("."))
        or any(low_val == d or low_val.startswith(f"{d}.") or f".{d}." in low_val for d in _IGNORED_DIRS_LOWER)
    ):
        findings.append(_err("comparator_path_traversal", f"Field {field!r} value {val!r} contains disallowed path/scripts/ignored dir"))
        return None
    if not _is_valid_lean_ident(val):
        findings.append(_err("comparator_config_invalid", f"Invalid Lean module identifier {val!r} in {field!r}"))
        return None
    return val


def _validate_decl_name_list(
    data: dict[str, Any], field: str, *, required: bool, findings: list[dict[str, Any]]
) -> tuple[str, ...] | None:
    if field not in data:
        if required:
            findings.append(_err("comparator_config_invalid", f"Missing required field {field!r}"))
            return None
        return ()
    raw = data[field]
    if not isinstance(raw, list) or len(raw) > MAX_COMPARATOR_DECL_COUNT:
        findings.append(_err("comparator_config_invalid", f"Field {field!r} must be a list of <= {MAX_COMPARATOR_DECL_COUNT} entries"))
        return None
    out: list[str] = []
    seen_norm: set[str] = set()
    for item in raw:
        if not isinstance(item, str) or not item or item != item.strip():
            findings.append(_err("comparator_config_invalid", f"Invalid entry {item!r} in {field!r}"))
        elif item.startswith("-"):
            findings.append(_err("comparator_flag_injection", f"Entry {item!r} in {field!r} starts with '-' (flag injection rejected)"))
        elif not _is_valid_lean_ident(item):
            findings.append(_err("comparator_config_invalid", f"Invalid Lean identifier {item!r} in {field!r}"))
        elif (norm := _normalize_decl_name(item)) in seen_norm:
            findings.append(_err("comparator_config_invalid", f"Duplicate entry {item!r} in {field!r}"))
        else:
            seen_norm.add(norm)
            out.append(item)
    return tuple(out)


def _resolve_module_file(
    mod_name: str, repo_root: Path, src_roots: list[Path], findings: list[dict[str, Any]]
) -> Path | None:
    def _fail(code: str, msg: str) -> None:
        findings.append(_err(code, msg))
        return None

    parts = mod_name.split(".")
    matches: dict[tuple[int, int] | Path, Path] = {}
    seen_roots: set[Path] = set()
    for raw_root in src_roots:
        if _has_linked_segment_within(raw_root, repo_root) or not is_within_root(raw_root, repo_root):
            return _fail("symlink_escape", f"Symlink/junction or escaping Lake srcDir rejected while resolving module {mod_name!r}")
        root = raw_root.resolve(strict=False)
        if root in seen_roots:
            continue
        seen_roots.add(root)
        cur = root
        for seg in parts[:-1]:
            cur = cur / seg
            if _is_link_or_ntfs_junction(cur):
                return _fail("symlink_escape", f"Symlink/junction encountered while resolving module {mod_name!r}")
        cand = cur / f"{parts[-1]}.lean"
        if _is_link_or_ntfs_junction(cand):
            return _fail("symlink_escape", f"Symlink/junction rejected for module {mod_name!r}")
        try:
            st = os.lstat(cand)
        except FileNotFoundError:
            continue
        except OSError as exc:
            return _fail("comparator_config_invalid", f"Cannot stat module {mod_name!r}: {exc}")
        if stat.S_ISLNK(st.st_mode):
            return _fail("symlink_escape", f"Symlink rejected for module {mod_name!r}")
        if not stat.S_ISREG(st.st_mode):
            return _fail("comparator_config_invalid", f"Module {mod_name!r} is not a regular file")
        if not is_within_root(cand, repo_root) or not is_within_root(cand, root):
            return _fail("comparator_path_traversal", f"Module {mod_name!r} resolves outside repo or Lake srcDir")
        try:
            real = cand.resolve(strict=True)
        except OSError as exc:
            return _fail("comparator_config_invalid", f"Cannot resolve module {mod_name!r}: {exc}")
        rel = real.relative_to(repo_root)
        if any(p.lower() in _IGNORED_DIRS_LOWER for p in rel.parts) or (rel.parts and rel.parts[0].lower() == "scripts"):
            return _fail("comparator_path_traversal", f"Module {mod_name!r} resolves into ignored/scripts dir ({rel.as_posix()!r})")
        matches.setdefault((st.st_dev, st.st_ino) if (st.st_dev or st.st_ino) else real, cand)

    if not matches:
        return _fail("comparator_missing_module_file", f"Backing .lean file for module {mod_name!r} not found under Lake srcDirs")
    if len(matches) > 1:
        return _fail("comparator_ambiguous_module", f"Module {mod_name!r} matches multiple distinct files across Lake srcDirs (fail-closed)")
    return next(iter(matches.values()))


def load_comparator_config(
    repo_dir: Path,
    src_roots: list[Path],
    *,
    allowed_axioms: frozenset[str] = ALLOWED_STANDARD_AXIOMS,
) -> tuple[ComparatorConfig | None, list[dict[str, Any]]]:
    """Load and strictly validate `comparator.json` BEFORE `lake build`."""
    raw_repo = Path(repo_dir)
    repo_root = raw_repo.resolve(strict=False)
    cfg_path = raw_repo / "comparator.json"
    findings: list[dict[str, Any]] = []

    present, data, config_sha256 = _read_comparator_json_strict(cfg_path, repo_root, findings)
    if not present:
        return None, []
    if data is None:
        return None, findings

    if unknown := sorted(set(data.keys()) - COMPARATOR_JSON_ALLOWED_KEYS):
        findings.append(_err("comparator_config_invalid", f"Disallowed key(s) in comparator.json: {unknown}"))

    chal_mod = _validate_module_field(data, "challenge_module", findings)
    sol_mod = _validate_module_field(data, "solution_module", findings)
    if chal_mod and sol_mod and chal_mod == sol_mod:
        findings.append(_err("comparator_config_invalid", f"solution_module must differ from challenge_module ({chal_mod!r})"))

    thm_names = _validate_decl_name_list(data, "theorem_names", required=True, findings=findings)
    def_names = _validate_decl_name_list(data, "definition_names", required=False, findings=findings)
    if thm_names is not None and len(thm_names) < 1:
        findings.append(_err("comparator_config_invalid", "comparator.json requires >= 1 entry in theorem_names (vacuous theorem_names rejected fail-closed)"))

    permitted: tuple[str, ...] = tuple(sorted(allowed_axioms))
    if "permitted_axioms" in data:
        raw_ax = data["permitted_axioms"]
        if not isinstance(raw_ax, list) or len(raw_ax) > MAX_COMPARATOR_AXIOM_COUNT:
            findings.append(_err("comparator_config_invalid", f"permitted_axioms must be a list of <= {MAX_COMPARATOR_AXIOM_COUNT} entries"))
        else:
            seen_ax, valid_ax = set(), []
            for ax in raw_ax:
                if not isinstance(ax, str) or not ax or ax != ax.strip():
                    findings.append(_err("comparator_config_invalid", f"Invalid axiom entry {ax!r}"))
                elif ax.startswith("-"):
                    findings.append(_err("comparator_flag_injection", f"Axiom entry {ax!r} starts with '-' (flag injection rejected)"))
                elif ax in seen_ax:
                    findings.append(_err("comparator_config_invalid", f"Duplicate permitted_axioms entry {ax!r}"))
                elif ax not in allowed_axioms:
                    findings.append(_err("comparator_disallowed_axiom", f"Non-standard axiom {ax!r} disallowed (allowed: {sorted(allowed_axioms)})"))
                else:
                    seen_ax.add(ax)
                    valid_ax.append(ax)
            permitted = tuple(valid_ax)

    enable_nanoda: bool | None = None
    if "enable_nanoda" in data:
        if not isinstance(data["enable_nanoda"], bool):
            findings.append(_err("comparator_config_invalid", f"enable_nanoda must be boolean, got {type(data['enable_nanoda']).__name__}"))
        else:
            enable_nanoda = data["enable_nanoda"]

    chal_path = _resolve_module_file(chal_mod, repo_root, src_roots, findings) if chal_mod else None
    sol_path = _resolve_module_file(sol_mod, repo_root, src_roots, findings) if sol_mod else None
    if sol_path is not None:
        sol_resolved_name = sol_path.resolve(strict=False).name
        if sol_path.name.lower().endswith("challenge.lean") or sol_resolved_name.lower().endswith("challenge.lean"):
            findings.append(_err("comparator_config_invalid", f"solution_module cannot resolve to *Challenge.lean ({sol_resolved_name!r})"))
    if chal_path is not None and sol_path is not None:
        same = False
        with contextlib.suppress(OSError):
            same = os.path.samefile(chal_path, sol_path)
        if same or chal_path.resolve(strict=False) == sol_path.resolve(strict=False):
            findings.append(_err("comparator_config_invalid", "challenge_module and solution_module must not resolve to the same file"))

    if findings or not (chal_mod and sol_mod and chal_path and sol_path) or thm_names is None or def_names is None:
        return None, findings
    return ComparatorConfig(
        chal_mod, sol_mod, chal_path, sol_path, thm_names, def_names, permitted, enable_nanoda, cfg_path, config_sha256
    ), []


def _is_missing_lake_comparator_subcommand(res: Any) -> bool:
    if getattr(res, "returncode", 0) == 0 or getattr(res, "timed_out", False):
        return False
    if getattr(res, "not_found", False):
        return True
    if _ANSI_ESCAPE_RE.sub("", str(getattr(res, "stdout", "") or "")).strip():
        return False
    stderr_clean = _ANSI_ESCAPE_RE.sub("", str(getattr(res, "stderr", "") or ""))
    return not (has_lean_panic(res, check_stdout=True) or _COMPARATOR_REJECT_RE.search(stderr_clean)) and bool(
        _MISSING_LAKE_SUBCMD_RE.search(stderr_clean)
    )


def _has_comparator_rejection(res: Any) -> bool:
    combined = _ANSI_ESCAPE_RE.sub("", f"{getattr(res, 'stdout', '') or ''}\n{getattr(res, 'stderr', '') or ''}")
    return bool(_COMPARATOR_REJECT_RE.search(combined))


def _run_external_cascade(
    candidates: tuple[tuple[list[str], str], ...],
    repo_root: Path,
    timeout_sec: int,
    *,
    exec_cmd: Callable[[list[str], Path, int], Any],
    is_missing_exe: Callable[..., bool],
) -> tuple[Any, str]:
    for cmd, mode_label in candidates:
        res = exec_cmd(cmd, repo_root, timeout_sec)
        stdout_nonempty = bool(_ANSI_ESCAPE_RE.sub("", str(getattr(res, "stdout", "") or "")).strip())
        if (
            has_lean_panic(res, check_stdout=True)
            or _has_comparator_rejection(res)
            or (getattr(res, "returncode", 0) != 0 and stdout_nonempty)
            or not is_missing_exe(res, exe_name="comparator")
        ):
            return res, mode_label
    return None, "not_applicable"


def run_lean_comparator(
    repo_dir: Path,
    *,
    exec_cmd: Callable[[list[str], Path, int], Any],
    record_command: Callable[[str, Any], dict[str, Any]],
    is_missing_exe: Callable[..., bool],
    is_unknown_opt: Callable[[Any], bool],
    resolve_module_name: Callable[[Path, Path, list[Path]], str | None],
    src_roots: list[Path],
    config: ComparatorConfig | None,
    challenge_rels: list[str],
    solution_rels: list[str],
    use_comparator: bool,
    require_comparator: bool,
    timeout_sec: int,
    excluded_rel_paths: frozenset[str] = frozenset(),
    collect_repo_custom_tokens: Callable[..., frozenset[str]] | None = None,
) -> ComparatorOutcome:
    """Execute Tier 2 Challenge/Solution comparator with explicit structural-fallback isolation."""
    repo_root = repo_dir.resolve()
    if not use_comparator:
        if require_comparator:
            return ComparatorOutcome(
                "fail",
                "not_applicable",
                findings=(_err("comparator_required_incompatible", "`--require-comparator` cannot be combined with `--skip-comparator` (fail-closed)", "."),),
            )
        return ComparatorOutcome("not_applicable", "not_applicable")

    chosen_res: Any = None
    chosen_mode = "not_applicable"
    source: str | None = None
    theorems_metric: tuple[str, ...] = ()
    required_decls: tuple[str, ...] | None = None

    if config is not None:
        source, chal_path, sol_path, chal_rel = "comparator.json", config.challenge_path, config.solution_path, "comparator.json"
        theorems_metric = config.theorem_names
        required_decls = tuple(dict.fromkeys((*config.theorem_names, *config.definition_names)))
        guard_paths = [p for p in (config.config_path, chal_path, sol_path) if p is not None]
        if any(_has_linked_segment_within(p, repo_root) or not is_within_root(p, repo_root) for p in guard_paths):
            return ComparatorOutcome(
                "fail",
                "not_applicable",
                source=source,
                theorems=theorems_metric,
                findings=(_err("symlink_escape", "comparator.json or module target became a symlink/junction or escaped repository root (fail-closed)", chal_rel),),
            )
        if config.config_path is not None:
            tamper_findings: list[dict[str, Any]] = []
            present, cur_bytes = _read_regular_file_bytes_strict(config.config_path, repo_root, tamper_findings)
            if not present or cur_bytes is None:
                if not tamper_findings:
                    tamper_findings.append(_err("comparator_config_tampered", "comparator.json was removed after pre-flight validation (TOCTOU fail-closed)"))
                return ComparatorOutcome("fail", "not_applicable", source=source, theorems=theorems_metric, findings=tuple(tamper_findings))
            if not config.config_sha256 or hashlib.sha256(cur_bytes).hexdigest() != config.config_sha256:
                return ComparatorOutcome(
                    "fail",
                    "not_applicable",
                    source=source,
                    theorems=theorems_metric,
                    findings=(_err("comparator_config_tampered", "comparator.json changed after pre-flight validation (TOCTOU fail-closed)"),),
                )
        sol_rel = sol_path.resolve(strict=False).relative_to(repo_root).as_posix()

        res_sub = exec_cmd(["lake", "comparator", "--config", "comparator.json"], repo_root, timeout_sec)
        if not _is_missing_lake_comparator_subcommand(res_sub):
            if (
                not getattr(res_sub, "timed_out", False)
                and not has_lean_panic(res_sub, check_stdout=True)
                and not _has_comparator_rejection(res_sub)
                and is_unknown_opt(res_sub)
            ):
                res_retry = exec_cmd(["lake", "comparator", "comparator.json"], repo_root, timeout_sec)
                if not _is_missing_lake_comparator_subcommand(res_retry):
                    chosen_res, chosen_mode = res_retry, "lake-comparator"
            else:
                chosen_res, chosen_mode = res_sub, "lake-comparator"
        if chosen_res is None:
            chosen_res, chosen_mode = _run_external_cascade(
                (
                    (["lake", "exe", "comparator", "comparator.json"], "lake-exe-comparator"),
                    (["lake", "env", "comparator", "comparator.json"], "lake-env-comparator"),
                    (["comparator", "comparator.json"], "path-comparator"),
                ),
                repo_root,
                timeout_sec,
                exec_cmd=exec_cmd,
                is_missing_exe=is_missing_exe,
            )
    elif challenge_rels and solution_rels:
        source = "auto-detect"
        if len(challenge_rels) > 1 or len(solution_rels) > 1:
            bad_f = challenge_rels[0] if len(challenge_rels) > 1 else solution_rels[0]
            return ComparatorOutcome(
                "fail",
                "ambiguous",
                source=source,
                findings=(
                    _err(
                        "ambiguous_comparator_files",
                        f"Multiple Challenge/Solution files detected (challenges={challenge_rels}, solutions={solution_rels}); refusing to compare only the first pair (fail-closed)",
                        bad_f,
                    ),
                ),
            )
        chal_rel, sol_rel = challenge_rels[0], solution_rels[0]
        chal_path, sol_path = repo_root / chal_rel, repo_root / sol_rel
        if (
            _has_linked_segment_within(chal_path, repo_root)
            or _has_linked_segment_within(sol_path, repo_root)
            or not is_within_root(chal_path, repo_root)
            or not is_within_root(sol_path, repo_root)
        ):
            bad_f = chal_rel if (_has_linked_segment_within(chal_path, repo_root) or not is_within_root(chal_path, repo_root)) else sol_rel
            return ComparatorOutcome("fail", "not_applicable", source=source, findings=(_err("symlink_escape", "Challenge or Solution file resolves outside repository root (fail-closed)", bad_f),))
        chal_mod, sol_mod = resolve_module_name(chal_path, repo_root, src_roots), resolve_module_name(sol_path, repo_root, src_roots)
        if chal_mod is None or sol_mod is None:
            bad_f = chal_rel if chal_mod is None else sol_rel
            return ComparatorOutcome(
                "fail",
                "not_applicable",
                source=source,
                findings=(_err("invalid_module_name", f"Invalid Lean module identifier derived for {bad_f!r}; refusing to invoke comparator (fail-closed)", bad_f),),
            )
        chosen_res, chosen_mode = _run_external_cascade(
            (
                (["lake", "exe", "comparator", chal_mod, sol_mod], "lake-exe-comparator"),
                (["lake", "env", "comparator", chal_mod, sol_mod], "lake-env-comparator"),
                (["comparator", chal_mod, sol_mod], "path-comparator"),
            ),
            repo_root,
            timeout_sec,
            exec_cmd=exec_cmd,
            is_missing_exe=is_missing_exe,
        )
    else:
        if require_comparator:
            return ComparatorOutcome(
                "fail",
                "unavailable",
                findings=(_err("comparator_required_no_target", "`--require-comparator` is enabled but neither comparator.json nor a Challenge.lean/Solution.lean pair was found (fail-closed)", "."),),
            )
        return ComparatorOutcome("not_applicable", "not_applicable")

    if chosen_res is not None:
        cmds = (record_command("comparator", chosen_res),)
        rejected, panicked = _has_comparator_rejection(chosen_res), has_lean_panic(chosen_res, check_stdout=True)
        if chosen_res.returncode == 0 and not chosen_res.timed_out and not chosen_res.not_found and not panicked and not rejected:
            return ComparatorOutcome("pass", chosen_mode, source=source, theorems=theorems_metric, commands=cmds)
        hint = (
            f" (timed out after {timeout_sec}s)"
            if chosen_res.timed_out
            else (" (Lean panic emitted)" if panicked else (" (comparator rejected solution/sorry)" if rejected else ""))
        )
        return ComparatorOutcome(
            "fail",
            chosen_mode,
            source=source,
            theorems=theorems_metric,
            commands=cmds,
            findings=(_err("comparator_failed", f"Comparator rejected Challenge/Solution equivalence (exit code {chosen_res.returncode}){hint}", sol_rel),),
        )

    if require_comparator:
        return ComparatorOutcome(
            "fail",
            "unavailable",
            source=source,
            theorems=theorems_metric,
            findings=(_err("comparator_required_unavailable", "`--require-comparator` is enabled but no external Lean comparator binary is installed (refusing structural-fallback; fail-closed)", chal_rel),),
        )

    sig_findings = _structural_comparator_check(
        chal_path,
        sol_path,
        repo_root,
        excluded_rel_paths=excluded_rel_paths,
        required_decls=required_decls,
        collect_repo_custom_tokens=collect_repo_custom_tokens,
    )
    if sig_findings:
        return ComparatorOutcome("fail", "structural-fallback", source=source, theorems=theorems_metric, findings=tuple(sig_findings))
    return ComparatorOutcome(
        "structural_fallback",
        "structural-fallback",
        source=source,
        theorems=theorems_metric,
        findings=(
            _warn(
                "comparator_unavailable",
                "External Lean comparator binary not installed; verified theorem signatures structurally "
                "(comparator_mode='structural-fallback', NOT kernel-verified equivalence; pass `--require-comparator` to fail closed)",
                chal_rel,
            ),
        ),
    )
