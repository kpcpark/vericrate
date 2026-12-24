"""Lean 4.35+ `leanexport` + `leanchecker --from-export` Tier 2 kernel replay engine.

Streams `lake env leanexport` NDJSON output directly to a temporary file, validates
header/panic/declaration/theorem completeness fail-closed in O(1) memory for expression
graphs, and replays the dependency-closed export into a fresh empty kernel environment
via `lake env leanchecker --from-export`.

Mitigates:
  - `leanprover/lean4#17082` (non-fresh `.olean` `leanchecker` SIGSEGV exit 139 on large
    Mathlib closures in Lean 4.36.0)
  - `leanprover/lean4#16690` (removal of legacy `.olean` replay modes from `leanchecker`,
    leaving `--from-export` as the sole supported kernel replay interface)
"""

from __future__ import annotations

import json
import os
import re
import signal
import subprocess
import tempfile
import time
import unicodedata
from dataclasses import dataclass
from pathlib import Path, PurePath
from typing import Any, Callable


@dataclass(frozen=True)
class ExportCommandResult:
    """Minimal CommandResult-compatible record returned by streaming file execution."""

    cmd: list[str]
    returncode: int
    stdout: str
    stderr: str
    duration_ms: int = 0
    timed_out: bool = False
    not_found: bool = False


def _normalize_newlines(raw: bytes | str | None) -> str:
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else (raw or "")
    return text.replace("\r\n", "\n").replace("\r", "\n")


def _terminate_process_tree(proc: subprocess.Popen[Any]) -> None:
    """Terminate a timed-out subprocess and all descendants (POSIX process group / Windows taskkill)."""
    if proc.returncode is not None:
        return
    if os.name == "nt":
        if proc.poll() is not None:
            return
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/PID", str(proc.pid)],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
                check=False,
            )
        except Exception:
            pass
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass
    if proc.poll() is None:
        try:
            proc.kill()
        except OSError:
            pass


def _popen_group_kwargs(cwd: Path) -> dict[str, Any]:
    kwargs: dict[str, Any] = {"cwd": str(cwd)}
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
    else:
        kwargs["start_new_session"] = True
    return kwargs


def _drain_after_kill(
    proc: subprocess.Popen[Any], initial_out: bytes | str | None, initial_err: bytes | str | None
) -> tuple[str, str]:
    out_buf: bytes | str = initial_out or b""
    err_buf: bytes | str = initial_err or b""
    try:
        tail_out, tail_err = proc.communicate(timeout=2)
        if tail_out:
            out_buf = (out_buf + tail_out) if (isinstance(out_buf, bytes) and isinstance(tail_out, bytes)) else (
                _normalize_newlines(out_buf) + _normalize_newlines(tail_out)
            )
        if tail_err:
            err_buf = (err_buf + tail_err) if (isinstance(err_buf, bytes) and isinstance(tail_err, bytes)) else (
                _normalize_newlines(err_buf) + _normalize_newlines(tail_err)
            )
    except subprocess.TimeoutExpired:
        for pipe in (proc.stdout, proc.stderr):
            if pipe is not None:
                try:
                    pipe.close()
                except OSError:
                    pass
        try:
            proc.wait(timeout=1)
        except subprocess.TimeoutExpired:
            pass
    return _normalize_newlines(out_buf), _normalize_newlines(err_buf)


def run_command_captured(
    cmd: list[str], cwd: Path, timeout_sec: int
) -> ExportCommandResult:
    """Execute a subprocess capturing UTF-8 stdout/stderr with full process-tree kill on timeout."""
    start = time.monotonic()
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            **_popen_group_kwargs(cwd),
        )
        try:
            raw_out, raw_err = proc.communicate(timeout=timeout_sec)
        except subprocess.TimeoutExpired as exc:
            _terminate_process_tree(proc)
            out_text, err_text = _drain_after_kill(proc, exc.stdout, exc.stderr)
            elapsed_ms = int((time.monotonic() - start) * 1000)
            return ExportCommandResult(
                cmd=list(cmd),
                returncode=124,
                stdout=out_text,
                stderr=err_text or f"Command timed out after {timeout_sec}s",
                duration_ms=elapsed_ms,
                timed_out=True,
            )
        elapsed_ms = int((time.monotonic() - start) * 1000)
        return ExportCommandResult(
            cmd=list(cmd),
            returncode=proc.returncode,
            stdout=_normalize_newlines(raw_out),
            stderr=_normalize_newlines(raw_err),
            duration_ms=elapsed_ms,
        )
    except FileNotFoundError:
        elapsed_ms = int((time.monotonic() - start) * 1000)
        return ExportCommandResult(
            cmd=list(cmd),
            returncode=127,
            stdout="",
            stderr=f"Command not found: {cmd[0]}",
            duration_ms=elapsed_ms,
            not_found=True,
        )


def run_command_to_file(
    cmd: list[str], cwd: Path, timeout_sec: int, stdout_path: Path
) -> ExportCommandResult:
    """Execute a subprocess streaming stdout directly to `stdout_path` (O(1) Python RAM).

    Terminates the full process tree on timeout so child tools spawned by `lake env`
    cannot deadlock pipe draining or leave `stdout_path` locked on Windows.
    """
    start = time.monotonic()
    if stdout_path.is_symlink():
        raise OSError(f"Refusing to write stdout through symlink: {stdout_path}")
    no_follow = getattr(os, "O_NOFOLLOW", 0)
    if no_follow:
        fd = os.open(stdout_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | no_follow, 0o600)
        try:
            out_cm = os.fdopen(fd, "wb")
        except Exception:
            os.close(fd)
            raise
    else:
        out_cm = stdout_path.open("wb")
    with out_cm as out_fh:
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=out_fh,
                stderr=subprocess.PIPE,
                **_popen_group_kwargs(cwd),
            )
            try:
                _, raw_err = proc.communicate(timeout=timeout_sec)
            except subprocess.TimeoutExpired as exc:
                _terminate_process_tree(proc)
                _, err_text = _drain_after_kill(proc, b"", exc.stderr)
                elapsed_ms = int((time.monotonic() - start) * 1000)
                return ExportCommandResult(
                    cmd=list(cmd),
                    returncode=124,
                    stdout="",
                    stderr=err_text or f"Command timed out after {timeout_sec}s",
                    duration_ms=elapsed_ms,
                    timed_out=True,
                )
        except FileNotFoundError:
            elapsed_ms = int((time.monotonic() - start) * 1000)
            return ExportCommandResult(
                cmd=list(cmd),
                returncode=127,
                stdout="",
                stderr=f"Command not found: {cmd[0]}",
                duration_ms=elapsed_ms,
                not_found=True,
            )
    elapsed_ms = int((time.monotonic() - start) * 1000)
    return ExportCommandResult(
        cmd=list(cmd),
        returncode=proc.returncode,
        stdout="",
        stderr=_normalize_newlines(raw_err),
        duration_ms=elapsed_ms,
    )

_ANSI_ESCAPE_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_LEAN_PANIC_RE = re.compile(r"(?im)(?:^|error:\s*)(?:internal\s+)?panic(?:\s+at\b|:)")
_EXPORT_DECL_SCALAR_KEYS: tuple[str, ...] = ("thm", "def", "axiom", "opaque", "quot")
_EXPORT_DECL_JSON_TOKENS: tuple[str, ...] = (
    '"thm"',
    '"def"',
    '"axiom"',
    '"opaque"',
    '"quot"',
    '"inductive"',
)


def is_safe_export_arg(name: Any) -> bool:
    """Reject empty, whitespace/control, variation-selector, or option-like (`-...`) export args."""
    if not isinstance(name, str) or not name or name != name.strip() or name.startswith("-"):
        return False
    for ch in name:
        cp = ord(ch)
        if unicodedata.category(ch)[0] in ("C", "Z") or (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF):
            return False
    return True


def has_lean_panic(res: Any, *, check_stdout: bool = False) -> bool:
    """Detect Lean 4 `PANIC at` / `INTERNAL PANIC:` messages (which may still exit 0)."""
    stderr_clean = _ANSI_ESCAPE_RE.sub("", str(getattr(res, "stderr", "") or ""))
    if _LEAN_PANIC_RE.search(stderr_clean):
        return True
    if check_stdout:
        stdout_clean = _ANSI_ESCAPE_RE.sub("", str(getattr(res, "stdout", "") or ""))
        if _LEAN_PANIC_RE.search(stdout_clean):
            return True
    return False


def is_segfault_exit(res: Any) -> bool:
    """Return True iff the process terminated with SIGSEGV (POSIX 139 or negative signal -11)."""
    return getattr(res, "returncode", None) in (139, -11)


def is_removed_olean_mode_error(res: Any) -> bool:
    """Return True iff post-`#16690` `leanchecker` rejected legacy `.olean` args with usage error."""
    if getattr(res, "returncode", 0) == 0 or getattr(res, "timed_out", False) or getattr(res, "not_found", False):
        return False
    combined = _ANSI_ESCAPE_RE.sub(
        "", f"{getattr(res, 'stderr', '') or ''}\n{getattr(res, 'stdout', '') or ''}"
    ).lower()
    return "usage: leanchecker" in combined and "--from-export" in combined


def is_unsupported_from_export_error(
    res: Any,
    *,
    export_path: PurePath,
    is_unknown_opt: Callable[[Any], bool],
) -> bool:
    """Return True iff a pre-v4.35 `leanchecker` rejected `--from-export` as unsupported.

    Never returns True when `leanchecker` actually evaluated the export and rejected a proof.
    """
    if getattr(res, "returncode", 0) == 0 or getattr(res, "timed_out", False) or getattr(res, "not_found", False):
        return False
    stdout_clean = _ANSI_ESCAPE_RE.sub("", str(getattr(res, "stdout", "") or "")).lower()
    stderr_clean = _ANSI_ESCAPE_RE.sub("", str(getattr(res, "stderr", "") or "")).lower()
    combined = stderr_clean + "\n" + stdout_clean
    if "rejects the solution" in combined or "quotient post-check" in combined or has_lean_panic(res, check_stdout=True):
        return False
    if is_unknown_opt(res):
        return True
    if not stdout_clean.strip() and (
        "could not find any oleans for:" in stderr_clean
        or "could not resolve module:" in stderr_clean
    ):
        path_markers = {
            export_path.name.lower(),
            str(export_path).lower(),
            export_path.as_posix().lower(),
        }
        for raw_p in (str(export_path), export_path.as_posix()):
            path_markers.add(".".join(p if p.isidentifier() else f"«{p}»" for p in raw_p.split(".")).lower())
        if export_path.stem:
            path_markers.update(
                {
                    f"«{export_path.stem}»{export_path.suffix}".lower(),
                    f"/{export_path.stem}»{export_path.suffix}".lower(),
                    f"\\{export_path.stem}»{export_path.suffix}".lower(),
                }
            )
        return any(marker and marker in stderr_clean for marker in path_markers)
    return False


def validate_ndjson_export(
    export_path: Path,
    *,
    expected_theorems: list[str],
) -> tuple[bool, str | None, int]:
    """Stream-validate Lean 4 NDJSON export integrity, non-emptiness, and theorem coverage.

    Skips expression (`ie`) and level (`il`) lines without full-file buffering while reconstructing
    `in` name tables and verifying that every expected audited theorem appears as an exported declaration.
    """
    try:
        if export_path.is_symlink() or not export_path.is_file():
            return False, "leanexport NDJSON file missing or symlinked (fail-closed)", 0
        if export_path.stat().st_size <= 0:
            return False, "leanexport produced an empty NDJSON export (fail-closed)", 0
    except OSError as exc:
        return False, f"unable to stat leanexport NDJSON file: {exc}", 0

    has_meta = False
    decl_count = 0
    name_map: dict[int, str] = {0: ""}
    exported_decls: set[str] = set()
    first_seen = False

    def _is_strict_int(val: Any) -> bool:
        return isinstance(val, int) and not isinstance(val, bool)

    try:
        with export_path.open("r", encoding="utf-8", errors="strict") as fh:
            for line_no, raw_line in enumerate(fh, start=1):
                stripped = raw_line.strip()
                if not first_seen:
                    first_seen = True
                    if not stripped:
                        return False, "leanexport NDJSON line 1 is blank; expected leading `meta` header (fail-closed)", 0
                    try:
                        header = json.loads(stripped)
                    except json.JSONDecodeError as exc:
                        return False, f"leanexport header line {line_no} is not valid JSON: {exc}", 0
                    if not isinstance(header, dict) or not isinstance(header.get("meta"), dict):
                        return False, "leanexport NDJSON missing leading `meta` object header (fail-closed)", 0
                    has_meta = True
                    continue

                if not stripped:
                    continue

                # Sound O(1) fast-skip for expression (`ie`) and level (`il`) records:
                # never skips `"in"` name records, declaration records, or truncated lines.
                if (
                    stripped.startswith("{")
                    and stripped.endswith("}")
                    and '"in"' not in stripped
                    and not any(tok in stripped for tok in _EXPORT_DECL_JSON_TOKENS)
                    and ('"ie"' in stripped or '"il"' in stripped)
                ):
                    continue

                try:
                    obj = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    return False, f"leanexport NDJSON parse error on line {line_no}: {exc}", decl_count
                if not isinstance(obj, dict):
                    return False, f"leanexport NDJSON line {line_no} is not a JSON object", decl_count

                if "ie" in obj or "il" in obj:
                    continue

                if "in" in obj:
                    idx = obj.get("in")
                    if not _is_strict_int(idx) or idx <= 0:
                        return False, f"leanexport NDJSON line {line_no} has invalid name index {idx!r}", decl_count
                    if idx in name_map:
                        return False, f"leanexport NDJSON line {line_no} binds duplicate name index {idx}", decl_count
                    str_part = obj.get("str")
                    num_part = obj.get("num")
                    if isinstance(str_part, dict):
                        pre = str_part.get("pre")
                        seg = str_part.get("str")
                        if _is_strict_int(pre) and isinstance(seg, str) and pre in name_map:
                            parent = name_map[pre]
                            name_map[idx] = f"{parent}.{seg}" if parent else seg
                            continue
                    elif isinstance(num_part, dict):
                        pre = num_part.get("pre")
                        num_i = num_part.get("i")
                        if _is_strict_int(pre) and _is_strict_int(num_i) and num_i >= 0 and pre in name_map:
                            parent = name_map[pre]
                            name_map[idx] = f"{parent}.{num_i}" if parent else str(num_i)
                            continue
                    return False, f"leanexport NDJSON line {line_no} has malformed `in` name record", decl_count

                matched_decl = False
                for dk in _EXPORT_DECL_SCALAR_KEYS:
                    if dk in obj:
                        entry = obj.get(dk)
                        if not isinstance(entry, dict):
                            return False, f"leanexport NDJSON line {line_no} has invalid `{dk}` declaration", decl_count
                        n_idx = entry.get("name")
                        if not (_is_strict_int(n_idx) and n_idx in name_map and name_map[n_idx]):
                            return False, f"leanexport NDJSON line {line_no} `{dk}` references unknown name index {n_idx!r}", decl_count
                        decl_count += 1
                        exported_decls.add(name_map[n_idx])
                        matched_decl = True
                        break
                if matched_decl:
                    continue

                if "inductive" in obj:
                    ind = obj.get("inductive")
                    if not isinstance(ind, dict):
                        return False, f"leanexport NDJSON line {line_no} has invalid `inductive` record", decl_count
                    types_list = ind.get("types")
                    if not isinstance(types_list, list) or not types_list:
                        return False, f"leanexport NDJSON line {line_no} `inductive` record has empty `types`", decl_count
                    for subk in ("types", "ctors", "recs"):
                        items = ind.get(subk)
                        if items is None:
                            continue
                        if not isinstance(items, list):
                            return False, f"leanexport NDJSON line {line_no} `inductive.{subk}` must be a list", decl_count
                        for item in items:
                            if not isinstance(item, dict):
                                return False, f"leanexport NDJSON line {line_no} `inductive.{subk}` entry invalid", decl_count
                            n_idx = item.get("name")
                            if not (_is_strict_int(n_idx) and n_idx in name_map and name_map[n_idx]):
                                return False, f"leanexport NDJSON line {line_no} `inductive.{subk}` references unknown name {n_idx!r}", decl_count
                            exported_decls.add(name_map[n_idx])
                    decl_count += 1
                    continue

                return (
                    False,
                    f"leanexport NDJSON line {line_no} has unrecognized record keys {sorted(obj.keys())}",
                    decl_count,
                )
    except UnicodeDecodeError as exc:
        return False, f"leanexport NDJSON contains invalid UTF-8: {exc}", decl_count
    except OSError as exc:
        return False, f"unable to read leanexport NDJSON file: {exc}", decl_count

    if not has_meta:
        return False, "leanexport NDJSON missing `meta` header (fail-closed)", 0
    if decl_count == 0:
        return False, "leanexport produced zero declarations (empty export rejected fail-closed)", 0
    if expected_theorems:
        missing = [thm for thm in expected_theorems if thm not in exported_decls]
        if missing:
            preview = ", ".join(missing[:5]) + (f" (+{len(missing) - 5} more)" if len(missing) > 5 else "")
            return (
                False,
                f"leanexport NDJSON output missing audited theorem(s): {preview} (fail-closed)",
                decl_count,
            )
    return True, None, decl_count


def chunk_theorems_for_cli(
    base_cmd: list[str],
    theorems: list[str],
    *,
    max_chars: int | None = None,
) -> list[list[str]]:
    """Batch theorem arguments only if a single command line would exceed safe OS CLI limits."""
    if not theorems:
        return []
    limit = max_chars if max_chars is not None else (24_000 if os.name == "nt" else 128_000)
    base_len = sum(len(arg) + 1 for arg in base_cmd) + 4
    chunks: list[list[str]] = []
    cur: list[str] = []
    cur_len = base_len
    for thm in theorems:
        step = len(thm) + 1
        if cur and (cur_len + step > limit):
            chunks.append(cur)
            cur = [thm]
            cur_len = base_len + step
        else:
            cur.append(thm)
            cur_len += step
    if cur:
        chunks.append(cur)
    return chunks


def run_export_replay(
    repo_dir: Path,
    *,
    exec_cmd: Callable[[list[str], Path, int], Any],
    exec_cmd_to_file: Callable[[list[str], Path, int, Path], Any] | None,
    record_command: Callable[[str, Any], dict[str, Any]],
    is_missing_exe: Callable[..., bool],
    is_unknown_opt: Callable[[Any], bool],
    export_modules: list[str],
    export_theorems: list[str],
    timeout_sec: int,
) -> tuple[str, list[dict[str, Any]], list[dict[str, Any]]]:
    """Run Lean 4.35+ `lake env leanexport` + `lake env leanchecker --from-export` replay.

    Returns `(status, commands, findings)` where `status` is `'passed'`, `'failed'`, or `'unavailable'`.
    """
    if not export_modules:
        return "unavailable", [], []

    bad_args = [x for x in (*export_modules, *export_theorems) if not is_safe_export_arg(x)]
    if bad_args:
        return (
            "failed",
            [],
            [
                {
                    "severity": "error",
                    "code": "lean4checker_failed",
                    "file": ".",
                    "line": 1,
                    "message": (
                        f"Refusing to invoke `leanexport` with unsafe argument(s): {bad_args[:3]!r} (fail-closed)"
                    ),
                }
            ],
        )

    # Never run unscoped `leanexport <mods>` without target theorems: even on 0-dep repos,
    # `LeanExport.dumpEnv env none` dumps all of Lean `Init` (348+ MB, >60s), and Step 3b
    # already fails closed with `no_theorems_audited` when zero public theorems exist.
    if not export_theorems:
        return "unavailable", [], []

    base_export_cmd = ["lake", "env", "leanexport", *export_modules]
    batches = [
        ([*base_export_cmd, "--", *chunk], chunk)
        for chunk in chunk_theorems_for_cli(base_export_cmd, export_theorems)
    ]

    commands: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []

    try:
        with tempfile.TemporaryDirectory(prefix="vericrate-leanexport-") as tmp_dir:
            # Resolve to an absolute path so `leanchecker` (`args.partition (·.startsWith "-")`)
            # can never misparse a relative `-...` TMPDIR export file path as a CLI flag.
            export_dir = Path(tmp_dir).resolve()
            for batch_idx, (export_cmd, batch_theorems) in enumerate(batches):
                export_path = export_dir / f"export-{batch_idx}.ndjson"
                try:
                    if exec_cmd_to_file is not None:
                        export_res = exec_cmd_to_file(export_cmd, repo_dir, timeout_sec, export_path)
                        try:
                            wrote_bytes = (
                                export_path.is_file()
                                and not export_path.is_symlink()
                                and export_path.stat().st_size > 0
                            )
                        except OSError:
                            wrote_bytes = False
                    else:
                        export_res = exec_cmd(export_cmd, repo_dir, timeout_sec)
                        raw_out = str(getattr(export_res, "stdout", "") or "")
                        wrote_bytes = bool(raw_out)
                        if export_res.returncode == 0 and not export_res.timed_out and not export_res.not_found:
                            export_path.write_text(raw_out, encoding="utf-8")
                            wrote_bytes = export_path.is_file() and export_path.stat().st_size > 0

                    if batch_idx == 0 and not wrote_bytes and is_missing_exe(export_res, exe_name="leanexport"):
                        return "unavailable", [], []

                    commands.append(record_command("leanexport", export_res))

                    if export_res.timed_out:
                        findings.append(
                            {
                                "severity": "error",
                                "code": "lean4checker_failed",
                                "file": ".",
                                "line": 1,
                                "message": f"`leanexport` timed out after {timeout_sec}s during Tier 2 kernel export",
                            }
                        )
                        return "failed", commands, findings

                    if export_res.not_found or export_res.returncode != 0:
                        hint = " (executable not found)" if export_res.not_found else ""
                        findings.append(
                            {
                                "severity": "error",
                                "code": "lean4checker_failed",
                                "file": ".",
                                "line": 1,
                                "message": f"`leanexport` failed during Tier 2 kernel export (exit code {export_res.returncode}){hint}",
                            }
                        )
                        return "failed", commands, findings

                    if has_lean_panic(export_res):
                        findings.append(
                            {
                                "severity": "error",
                                "code": "lean4checker_failed",
                                "file": ".",
                                "line": 1,
                                "message": "`leanexport` emitted a Lean panic during Tier 2 kernel export (fail-closed)",
                            }
                        )
                        return "failed", commands, findings

                    valid_export, validation_err, _ = validate_ndjson_export(
                        export_path, expected_theorems=batch_theorems
                    )
                    if not valid_export:
                        findings.append(
                            {
                                "severity": "error",
                                "code": "lean4checker_failed",
                                "file": ".",
                                "line": 1,
                                "message": str(validation_err),
                            }
                        )
                        return "failed", commands, findings

                    check_cmd = ["lake", "env", "leanchecker", "--from-export", str(export_path)]
                    check_res = exec_cmd(check_cmd, repo_dir, timeout_sec)

                    if batch_idx == 0 and (
                        is_missing_exe(check_res, exe_name="leanchecker")
                        or is_unsupported_from_export_error(
                            check_res, export_path=export_path, is_unknown_opt=is_unknown_opt
                        )
                    ):
                        return "unavailable", [], []

                    commands.append(record_command("lean4checker", check_res))

                    if check_res.not_found or check_res.timed_out or check_res.returncode != 0:
                        hint = (
                            f" (timed out after {timeout_sec}s)"
                            if check_res.timed_out
                            else (" (executable not found)" if check_res.not_found else "")
                        )
                        findings.append(
                            {
                                "severity": "error",
                                "code": "lean4checker_failed",
                                "file": ".",
                                "line": 1,
                                "message": (
                                    f"`leanchecker --from-export` rejected kernel replay "
                                    f"(exit code {check_res.returncode}){hint}"
                                ),
                            }
                        )
                        return "failed", commands, findings

                    if has_lean_panic(check_res, check_stdout=True):
                        findings.append(
                            {
                                "severity": "error",
                                "code": "lean4checker_failed",
                                "file": ".",
                                "line": 1,
                                "message": "`leanchecker --from-export` emitted a Lean panic during kernel replay (fail-closed)",
                            }
                        )
                        return "failed", commands, findings
                finally:
                    try:
                        export_path.unlink(missing_ok=True)
                    except OSError:
                        pass
    except OSError as exc:
        findings.append(
            {
                "severity": "error",
                "code": "lean4checker_failed",
                "file": ".",
                "line": 1,
                "message": f"I/O failure during `leanexport` / `leanchecker --from-export` replay: {exc}",
            }
        )
        return "failed", commands, findings

    return "passed", commands, findings
