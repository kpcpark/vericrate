"""Canonical `lakefile.lean` syntax primitives & Lake build/require security policies.

Shared by `lean_kernel_checker.py`, `lake_lean_scan.py`, and `lean_meta_scripts.py` so
string decoding, `srcDir` parsing, block splitting, `require` detection, compiler-arg
allowlisting, and git-require URL/subDir checks have a single fail-closed implementation.
"""

from __future__ import annotations

import re
from typing import Any, Callable

from .lean_common import (
    IGNORED_LEAN_DIRS,
    WINDOWS_DRIVE_RE,
    has_disallowed_control_or_vs,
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
    r"(?:@\s*|\battribute\s+)\[[^\]]*(?:«(?:package|lean_lib|lean_exe|target)»|\b(?:package|lean_lib|lean_exe|target)\b)"
)
LAKEFILE_SRCDIR_ASSIGN_RE = re.compile(r"(?:\bsrcDir\b|«srcDir»)\s*:=")
LAKE_REQUIRE_HEAD_RE = re.compile(
    r"(?<![.\w'!?«`])require\b(?!\s*(?::=|:|,|\)|\]|\}|\.|=>))"
)

_LEAN_D_ARG_RE = re.compile(
    r"^-D([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*)=([^\s]+)$"
)
_LEAN_OPTION_KEY_RE = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)*$"
)
_SAFE_OPT_STR_VAL_RE = re.compile(r"^[A-Za-z0-9_.:-]*$")
_HTTPS_GIT_URL_RE = re.compile(r"^https://[A-Za-z0-9._-]+(?::[0-9]+)?(?:/[^\s]*)?$")
_OPEN_IN_WORD_RE = re.compile(r"(?<![.\w'!?«`])in(?![.\w'!?«`])")
_FIELD_ASSIGN_START_RE = re.compile(r"(?:«[^»\n]+»|[^\W\d][\w'!?]*)[ \t]*:=")
_ATTR_LINE_START_RE = re.compile(r"@\s*\[")
_LEADING_ATTR_LINE_RE = re.compile(r"^[ \t]*@\s*\[[^\]]*\][ \t]*$")
_IN_SCAN_STOP_RE = re.compile(
    r":=|(?<![.\w'!?«`])(?:package|lean_lib|lean_exe|require|script|target|extern_lib|"
    r"def|abbrev|structure|inductive|class|instance|theorem|lemma|import|namespace|section|end)\b"
)

SAFE_LEAN_OPTION_EXACT: frozenset[str] = frozenset(
    {
        "autoImplicit",
        "relaxedAutoImplicit",
        "warningAsError",
        "maxHeartbeats",
        "maxRecDepth",
        "maxSynthPendingDepth",
        "Elab.async",
        "experimental.module",
    }
)
SAFE_LEAN_OPTION_PREFIXES: tuple[str, ...] = (
    "pp.",
    "linter.",
    "synthInstance.",
    "backward.",
    "format.",
    "doc.",
    "tactic.",
    "grind.",
    "mathlib.",
)
FORBIDDEN_OPTION_SUBSTRINGS: tuple[str, ...] = (
    "trustcompiler",
    "skipkerneltc",
    "scripts",
    "plugin",
    "dynlib",
    "unsafe",
    "extern",
    "ffi",
    "shell",
    "proc",
)
FORBIDDEN_NONEMPTY_BUILD_FIELDS: tuple[str, ...] = (
    "moreLeancArgs",
    "weakLeancArgs",
    "moreLinkArgs",
    "weakLinkArgs",
    "moreServerArgs",
    "moreGlobalServerArgs",
    "moreLinkObjs",
    "moreLinkLibs",
    "plugins",
    "dynlibs",
    "defaultFacets",
    "nativeFacets",
)


def decode_lean_string_literal(raw_inner: str, *, is_raw: bool) -> str | None:
    """Decode Lean 4 string escapes (returning None on malformed/unknown escapes)."""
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


def parse_single_lean_string_literal(block: str, start_idx: int) -> tuple[str, int] | None:
    """Parse one static Lean 4 plain or raw string literal starting at `start_idx`."""
    n = len(block)
    i = start_idx
    while i < n and block[i] in " \t\r\n":
        i += 1
    if i >= n:
        return None
    if block[i] == "r":
        j = i + 1
        while j < n and block[j] == "#":
            j += 1
        if j >= n or block[j] != '"':
            return None
        hashes = j - (i + 1)
        k = j + 1
        while k < n:
            if block[k] in ("\r", "\n"):
                return None
            ce = k + 1 + hashes
            if block[k] == '"' and (hashes == 0 or (ce <= n and block[k + 1 : ce] == "#" * hashes)):
                decoded = decode_lean_string_literal(block[j + 1 : k], is_raw=True)
                if decoded is None or has_disallowed_control_or_vs(decoded):
                    return None
                return decoded, ce
            k += 1
        return None
    if block[i] == '"':
        k = i + 1
        while k < n:
            if block[k] in ("\r", "\n"):
                return None
            if block[k] == "\\":
                if k + 1 >= n or block[k + 1] in ("\r", "\n"):
                    return None
                k += 2
                continue
            if block[k] == '"':
                decoded = decode_lean_string_literal(block[i + 1 : k], is_raw=False)
                if decoded is None or has_disallowed_control_or_vs(decoded):
                    return None
                return decoded, k + 1
            k += 1
        return None
    return None


def is_clean_lake_rhs_tail(
    block: str,
    pos: int,
    *,
    allow_trailing_with: bool = False,
    allow_trailing_where_or_brace: bool = False,
) -> bool:
    """Return True iff no dynamic same-line or multiline continuation expression follows `pos`."""
    n = len(block)
    i = pos
    while i < n and block[i] in " \t":
        i += 1
    if i >= n or block[i] in (",", "}", ";"):
        return True
    if block[i] not in ("\n", "\r"):
        if allow_trailing_with and re.match(r"(?:with|else)\b", block[i:]):
            return True
        if allow_trailing_where_or_brace and (block[i] == "{" or re.match(r"where\b", block[i:])):
            return True
        return False
    while i < n and block[i] in " \t\r\n":
        i += 1
    if i >= n or block[i] in (",", "}", ";"):
        return True
    if allow_trailing_with and re.match(r"(?:with|else)\b", block[i:]):
        return True
    if allow_trailing_where_or_brace and (block[i] == "{" or re.match(r"where\b", block[i:])):
        return True
    if _ATTR_LINE_START_RE.match(block[i:]) or _FIELD_ASSIGN_START_RE.match(block[i:]):
        return True
    return False


def trim_leading_decl_attrs(stripped: str, decl_start: int) -> int:
    """Walk back over preceding `@[...]` attribute line(s) belonging to `decl_start`."""
    cut = decl_start
    line_start = stripped.rfind("\n", 0, decl_start) + 1
    same_line_prefix = stripped[line_start:decl_start]
    if same_line_prefix.strip() and _LEADING_ATTR_LINE_RE.match(same_line_prefix):
        cut = line_start
    pos = line_start
    while pos > 0:
        prev_nl = stripped.rfind("\n", 0, pos - 1)
        prev_start = prev_nl + 1
        prev_line = stripped[prev_start : pos - 1]
        if not prev_line.strip():
            pos = prev_start
            continue
        if _LEADING_ATTR_LINE_RE.match(prev_line):
            cut = prev_start
            pos = prev_start
            continue
        break
    return cut


def parse_static_string_literal_rhs(
    block: str,
    start_idx: int,
    *,
    allow_trailing_with: bool = False,
    allow_trailing_where_or_brace: bool = False,
) -> str | None:
    """Parse a static single or `/`-joined string/raw-string/`FilePath` literal in `lakefile.lean`.

    Fails closed on dynamic expressions, Unicode control/variation-selector characters (checked
    before `.strip()`), and absolute or Windows-drive RHS segments in `/` path joins.
    """
    n = len(block)
    i = start_idx
    while i < n and block[i] in " \t\r\n":
        i += 1
    paren_depth = 0
    angle_depth = 0
    segments: list[str] = []
    while True:
        while i < n:
            while i < n and block[i] in " \t":
                i += 1
            if i < n and block[i] == "(":
                paren_depth += 1
                i += 1
                continue
            if i < n and block[i] == "⟨":
                angle_depth += 1
                i += 1
                continue
            mk_m = re.match(r"(?:System\.)?FilePath\.mk(?=\s|\(|⟨|\"|r#*\"|$)", block[i:])
            if mk_m:
                i += mk_m.end()
                continue
            break
        if i >= n:
            return None
        parsed = parse_single_lean_string_literal(block, i)
        if parsed is None:
            return None
        decoded, i = parsed
        segments.append(decoded)
        while i < n:
            while i < n and block[i] in " \t":
                i += 1
            if i < n and block[i] == ":" and paren_depth > 0:
                tm = re.match(r":\s*(?:System\.)?FilePath\b", block[i:])
                if not tm:
                    return None
                i += tm.end()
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
        slash_probe = i
        while slash_probe < n and block[slash_probe] in " \t\r\n":
            slash_probe += 1
        if slash_probe < n and block[slash_probe] == "/":
            i = slash_probe + 1
            while i < n and block[i] in " \t\r\n":
                i += 1
            continue
        break

    if paren_depth != 0 or angle_depth != 0 or not segments:
        return None
    if not is_clean_lake_rhs_tail(
        block,
        i,
        allow_trailing_with=allow_trailing_with,
        allow_trailing_where_or_brace=allow_trailing_where_or_brace,
    ):
        return None

    if len(segments) == 1:
        seg = segments[0]
        if has_disallowed_control_or_vs(seg):
            return None
        return "." if not seg.strip() else seg.strip()

    cleaned_segs: list[str] = []
    for idx, seg in enumerate(segments):
        if has_disallowed_control_or_vs(seg):
            return None
        stripped = seg.strip()
        if not stripped:
            return None
        if idx > 0 and (
            stripped.startswith(("/", "\\")) or WINDOWS_DRIVE_RE.match(stripped)
        ):
            return None
        cleaned_segs.append(stripped)
    return "/".join(cleaned_segs)


def extract_lakefile_srcdir(
    block: str,
    stripped_block: str | None = None,
    *,
    strip_fn: Callable[[str], str] | None = None,
) -> tuple[bool, str | None]:
    """Inspect a comment-stripped `lakefile.lean` block for `srcDir := ...` (or `«srcDir» := ...`)."""
    if stripped_block is not None:
        stripped = stripped_block
    elif strip_fn is not None:
        stripped = strip_fn(block)
    else:
        stripped = block
    matches = list(LAKEFILE_SRCDIR_ASSIGN_RE.finditer(stripped))
    if not matches:
        return False, None
    if len(matches) > 1:
        return True, None
    return True, parse_static_string_literal_rhs(block, matches[0].end())


def _is_expression_in_combinator(stripped: str, kw_end: int) -> bool:
    """Return True iff an `open` / `set_option` match is a term-level `... in` combinator."""
    stop_m = _IN_SCAN_STOP_RE.search(stripped, kw_end)
    scan_end = stop_m.start() if stop_m is not None else len(stripped)
    window = stripped[kw_end:scan_end]
    return bool(_OPEN_IN_WORD_RE.search(window))


def split_target_blocks(
    cleaned: str,
    stripped: str,
    raw: str | None = None,
) -> list[tuple[str, str, str]]:
    """Split a `lakefile.lean` into `(kind, cleaned_block, stripped_block)` slices.

    Computes block indentation strictly from the leading whitespace of the raw source line
    (avoiding inflation from `@[default_target]` or comment-masked spaces), excludes leading
    `@[...]` lines of the next declaration from the preceding block, and avoids letting
    expression-level `open ... in` or `set_option ... in` prematurely terminate an active block.
    """
    n = len(stripped)
    delim_depth = [0] * (n + 1)
    cur = 0
    idx = 0
    while idx < n:
        ch = stripped[idx]
        delim_depth[idx] = cur
        if ch == "«":
            eg = stripped.find("»", idx + 1)
            end_k = n if eg == -1 else eg + 1
            for k in range(idx + 1, end_k):
                delim_depth[k] = cur
            idx = end_k
            continue
        if ch in ("{", "(", "[", "⟨"):
            cur += 1
        elif ch in ("}", ")", "]", "⟩") and cur > 0:
            cur -= 1
        idx += 1
    delim_depth[n] = cur

    raw_lines = raw.replace("\r\n", "\n").replace("\r", "\n").split("\n") if raw is not None else None

    def _raw_line_indent(offset: int) -> int:
        if raw_lines is not None:
            line_idx = stripped.count("\n", 0, offset)
            if 0 <= line_idx < len(raw_lines):
                rline = raw_lines[line_idx]
                return len(rline) - len(rline.lstrip(" \t"))
        ls = stripped.rfind("\n", 0, offset) + 1
        p = ls
        while p < offset and stripped[p] in (" ", "\t"):
            p += 1
        return p - ls

    events: list[tuple[int, bool, str, int]] = []
    for m in LAKEFILE_TARGET_DECL_RE.finditer(stripped):
        start = m.start()
        if stripped[max(0, start - 32) : start].rstrip(" \t").endswith("post_update"):
            continue
        events.append((start, True, m.group(1), _raw_line_indent(start)))
    for m in LAKEFILE_OTHER_DECL_RE.finditer(stripped):
        kind = m.group(2)
        if kind in ("open", "set_option") and _is_expression_in_combinator(stripped, m.end()):
            continue
        events.append((m.start(), False, kind, _raw_line_indent(m.start())))
    events.sort(key=lambda e: (e[0], 0 if e[1] else 1))

    blocks: list[tuple[str, str, str]] = []
    active: tuple[str, int, int] | None = None
    for start, is_tgt, kind, indent in events:
        if is_tgt:
            if active is not None:
                cut = max(active[1], trim_leading_decl_attrs(stripped, start))
                blocks.append((active[0], cleaned[active[1] : cut], stripped[active[1] : cut]))
            active = (kind, start, indent)
        elif active is not None and start > active[1] and indent <= active[2] and delim_depth[start] == 0:
            cut = max(active[1], trim_leading_decl_attrs(stripped, start))
            blocks.append((active[0], cleaned[active[1] : cut], stripped[active[1] : cut]))
            active = None
    if active is not None:
        blocks.append((active[0], cleaned[active[1] :], stripped[active[1] :]))
    return blocks


def validate_lean_option_pair(opt_name: str, opt_val: Any) -> str | None:
    """Validate a static Lean compiler option `(name, value)` against the safe allowlist."""
    if not isinstance(opt_name, str) or not opt_name or has_disallowed_control_or_vs(opt_name):
        return f"Invalid Lean option name {opt_name!r}"
    if not _LEAN_OPTION_KEY_RE.fullmatch(opt_name):
        return f"Malformed Lean option name {opt_name!r}"
    low_name = opt_name.lower()
    if any(bad in low_name for bad in FORBIDDEN_OPTION_SUBSTRINGS):
        return f"Forbidden Lean option {opt_name!r}"
    core = opt_name[5:] if opt_name.startswith("weak.") else opt_name
    if core not in SAFE_LEAN_OPTION_EXACT and not core.startswith(SAFE_LEAN_OPTION_PREFIXES):
        return f"Lean option {opt_name!r} is outside the safe static allowlist"

    if isinstance(opt_val, bool):
        return None
    if isinstance(opt_val, int):
        if opt_val < 0:
            return f"Negative Lean option value {opt_val!r} for {opt_name!r}"
        return None
    if isinstance(opt_val, str):
        if has_disallowed_control_or_vs(opt_val):
            return f"Control/hidden char in Lean option value for {opt_name!r}"
        low_val = opt_val.lower()
        if "scripts" in low_val or "/" in opt_val or "\\" in opt_val:
            return f"Unsafe path/scripts value {opt_val!r} for Lean option {opt_name!r}"
        if not _SAFE_OPT_STR_VAL_RE.fullmatch(opt_val):
            return f"Unsupported string value {opt_val!r} for Lean option {opt_name!r}"
        return None
    return f"Unsupported value type {type(opt_val).__name__} for Lean option {opt_name!r}"


def validate_lean_arg(arg: Any) -> str | None:
    """Validate a single `moreLeanArgs`/`weakLeanArgs` entry (strict `-D<safe_opt>=<val>` only)."""
    if not isinstance(arg, str) or not arg or has_disallowed_control_or_vs(arg):
        return f"Invalid Lean compiler arg {arg!r}"
    if "scripts" in arg.lower():
        return f"Lean compiler arg {arg!r} references scripts/"
    m = _LEAN_D_ARG_RE.fullmatch(arg)
    if not m:
        return f"Disallowed non--D Lean compiler flag {arg!r} (fail-closed)"
    opt_name, raw_val = m.group(1), m.group(2)
    typed_val: Any
    if raw_val == "true":
        typed_val = True
    elif raw_val == "false":
        typed_val = False
    elif raw_val.isdigit():
        typed_val = int(raw_val)
    else:
        typed_val = raw_val
    return validate_lean_option_pair(opt_name, typed_val)


def _flatten_toml_lean_options(
    obj: dict[str, Any], prefix: str = ""
) -> tuple[list[tuple[str, Any]], str | None]:
    pairs: list[tuple[str, Any]] = []
    for k, v in obj.items():
        if not isinstance(k, str) or not k:
            return [], f"Invalid leanOptions key {k!r}"
        full_k = f"{prefix}.{k}" if prefix else k
        if isinstance(v, dict):
            sub_pairs, err = _flatten_toml_lean_options(v, full_k)
            if err:
                return [], err
            pairs.extend(sub_pairs)
        else:
            pairs.append((full_k, v))
    return pairs, None


def validate_lake_toml_build_config(
    entry: dict[str, Any],
    owner: str,
    manifest_file: str,
    findings: list[dict[str, Any]],
) -> None:
    """Fail-closed validation of compiler args, leanOptions, and dangerous build fields in TOML."""
    def _err(code: str, msg: str) -> None:
        findings.append(
            {"severity": "error", "code": code, "file": manifest_file, "line": 1, "message": msg}
        )

    for arg_key in ("moreLeanArgs", "weakLeanArgs"):
        if arg_key not in entry or entry[arg_key] is None:
            continue
        val = entry[arg_key]
        if not isinstance(val, list):
            _err("meta_scripts_unsafe_lake_config", f"{owner}.{arg_key} must be a list of safe -D flags")
            continue
        for item in val:
            err = validate_lean_arg(item)
            if err:
                _err("meta_scripts_unsafe_lake_config", f"{owner}.{arg_key}: {err}")

    for opt_field in ("leanOptions", "moreServerOptions"):
        if opt_field in entry and entry[opt_field] is not None:
            opts = entry[opt_field]
            if not isinstance(opts, dict):
                _err("meta_scripts_unsafe_lake_config", f"{owner}.{opt_field} must be a TOML table")
            else:
                pairs, flat_err = _flatten_toml_lean_options(opts)
                if flat_err:
                    _err("meta_scripts_unsafe_lake_config", f"{owner}.{opt_field}: {flat_err}")
                else:
                    for opt_k, opt_v in pairs:
                        err = validate_lean_option_pair(opt_k, opt_v)
                        if err:
                            _err("meta_scripts_unsafe_lake_config", f"{owner}.{opt_field}: {err}")

    for field in FORBIDDEN_NONEMPTY_BUILD_FIELDS:
        if field not in entry or entry[field] is None:
            continue
        val = entry[field]
        if not isinstance(val, list) or len(val) > 0:
            _err(
                "meta_scripts_unsafe_lake_config",
                f"{owner}.{field} must be empty or omitted under meta-script isolation (fail-closed)",
            )

    for bool_field in ("precompileModules", "supportInterpreter"):
        if bool_field in entry and entry[bool_field] is not None:
            if entry[bool_field] is not False:
                _err(
                    "meta_scripts_unsafe_lake_config",
                    f"{owner}.{bool_field} must be false or omitted under meta-script isolation (fail-closed)",
                )


def validate_git_require_url(raw_url: Any) -> str | None:
    """Return error reason iff `raw_url` is not a strict `https://` git URL."""
    if not isinstance(raw_url, str) or has_disallowed_control_or_vs(raw_url):
        return f"Invalid non-string or control-char git URL {raw_url!r}"
    url = raw_url.strip()
    if not _HTTPS_GIT_URL_RE.fullmatch(url):
        return f"Lake git require URL {raw_url!r} must be an https:// URL (local/file/non-https rejected)"
    path_part = url[len("https://") :]
    if ".." in path_part.split("/"):
        return f"Lake git require URL {raw_url!r} contains path traversal segment '..'"
    return None


def validate_git_require_subdir(raw_subdir: Any) -> tuple[str | None, str | None]:
    """Validate a git dependency `subDir` against path traversal, ignored dirs, and `scripts/`."""
    if not isinstance(raw_subdir, str) or has_disallowed_control_or_vs(raw_subdir):
        return "invalid_lake_srcdir", f"Invalid git require subDir {raw_subdir!r}"
    norm = raw_subdir.strip().replace("\\", "/")
    if not norm or norm == ".":
        return None, None
    if norm.startswith("/") or WINDOWS_DRIVE_RE.match(norm):
        return "invalid_lake_srcdir", f"Absolute git require subDir {raw_subdir!r} rejected"
    parts = [p for p in norm.split("/") if p]
    if ".." in parts or "." in parts or any(p in IGNORED_LEAN_DIRS for p in parts):
        return "invalid_lake_srcdir", f"Unsafe git require subDir {raw_subdir!r} rejected"
    if parts and parts[0].lower() == "scripts":
        return "meta_scripts_in_lake_target", f"Lake git require subDir {raw_subdir!r} targets scripts/"
    return None, None
