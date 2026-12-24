"""Static Lean 4 array, option, and struct-literal scanners for `lakefile.lean`."""

from __future__ import annotations

import re
from typing import Any

from .lake_policy import (
    FORBIDDEN_NONEMPTY_BUILD_FIELDS,
    is_clean_lake_rhs_tail,
    parse_single_lean_string_literal,
    validate_lean_arg,
    validate_lean_option_pair,
)
from .lean_common import LAKE_NAME_RE, LEAN_IDENT_FULL_RE

_LEAN_NAME_TOKEN_RE = re.compile(
    r"^(?:«([^»\n]+)»|([^\W\d][\w'!?]*))(?:\.(?:«([^»\n]+)»|([^\W\d][\w'!?]*)))*"
)
_LEAN_ARGS_RE = re.compile(r"(?:\b(moreLeanArgs|weakLeanArgs)\b|«(moreLeanArgs|weakLeanArgs)»)\s*:=")
_LEAN_OPTIONS_RE = re.compile(
    r"(?:\b(leanOptions|moreServerOptions)\b|«(leanOptions|moreServerOptions)»)\s*:="
)
_FALSE_ONLY_BOOL_RE = re.compile(
    r"(?:\b(precompileModules|supportInterpreter)\b|«(precompileModules|supportInterpreter)»)\s*:="
)
_FORBIDDEN_BUILD_FIELD_RE = re.compile(
    r"(?:\b("
    + "|".join(FORBIDDEN_NONEMPTY_BUILD_FIELDS)
    + r")\b|«("
    + "|".join(FORBIDDEN_NONEMPTY_BUILD_FIELDS)
    + r")»)\s*:="
)
_BARE_IDENT_LINE_RE = re.compile(r"^[ \t]*(?:«[^»\n]+»|[^\W\d][\w'!?]*)[ \t]*$")
_STRUCT_WITH_RE = re.compile(r"(?<![.\w'!?«`])with\b(?!\s*(?::=|:|,|\)|\]|\}|\.|=>))")


def _err(code: str, message: str, line: int = 1) -> dict[str, Any]:
    return {"severity": "error", "code": code, "file": "lakefile.lean", "line": line, "message": message}


def normalize_lean_dotted(raw: str) -> str:
    return ".".join(seg.strip("«»") for seg in raw.strip().split("."))


def read_lean_name_at(text: str, pos: int, *, allow_exe_name: bool = False) -> tuple[str, int] | None:
    n = len(text)
    while pos < n and text[pos].isspace():
        pos += 1
    if pos >= n:
        return None
    m = _LEAN_NAME_TOKEN_RE.match(text[pos:])
    if not m:
        return None
    norm = normalize_lean_dotted(m.group(0))
    if not norm:
        return None
    if LEAN_IDENT_FULL_RE.fullmatch(norm) or (allow_exe_name and LAKE_NAME_RE.fullmatch(norm)):
        return norm, pos + m.end()
    return None


def extract_bracket_array(block: str, start_idx: int) -> tuple[str, int] | None:
    """Extract inner text of a static Lean `#[...]` / `[...]` literal with trailing-token guard."""
    n = len(block)
    i = start_idx
    while i < n and block[i].isspace():
        i += 1
    if i < n and block[i] == "#":
        i += 1
    if i >= n or block[i] != "[":
        return None
    i += 1
    depth = 1
    k = i
    end_idx = -1
    while k < n:
        ch = block[k]
        if ch == "«":
            eg = block.find("»", k + 1)
            if eg == -1:
                return None
            k = eg + 1
            continue
        if ch == '"':
            parsed = parse_single_lean_string_literal(block, k)
            if parsed is None:
                return None
            k = parsed[1]
            continue
        if ch == "r" and k + 1 < n and block[k + 1] in ('"', "#"):
            parsed = parse_single_lean_string_literal(block, k)
            if parsed is not None:
                k = parsed[1]
                continue
        if ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                end_idx = k
                break
        k += 1
    if end_idx == -1:
        return None
    if not is_clean_lake_rhs_tail(block, end_idx + 1):
        return None
    return block[i:end_idx], end_idx + 1


def split_top_level_commas(text: str, *, also_semicolon: bool = False) -> list[str] | None:
    parts: list[str] = []
    cur: list[str] = []
    depth = 0
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "«":
            eg = text.find("»", i + 1)
            if eg == -1:
                return None
            cur.append(text[i : eg + 1])
            i = eg + 1
            continue
        if ch == '"':
            parsed = parse_single_lean_string_literal(text, i)
            if parsed is None:
                return None
            cur.append(text[i : parsed[1]])
            i = parsed[1]
            continue
        if ch == "r" and i + 1 < n and text[i + 1] in ('"', "#"):
            parsed = parse_single_lean_string_literal(text, i)
            if parsed is not None:
                cur.append(text[i : parsed[1]])
                i = parsed[1]
                continue
        if ch in "([{⟨":
            depth += 1
        elif ch in ")]}⟩":
            depth -= 1
            if depth < 0:
                return None
        elif depth == 0 and (ch == "," or (also_semicolon and ch == ";")):
            parts.append("".join(cur).strip())
            cur = []
            i += 1
            continue
        cur.append(ch)
        i += 1
    if depth != 0:
        return None
    tail = "".join(cur).strip()
    if tail:
        parts.append(tail)
    return parts


def parse_lean_name_array(
    block: str, start_idx: int, *, allow_globs: bool, allow_exe_names: bool = False
) -> list[str] | None:
    """Parse a static Lean array literal `#[`A, `B]` (or glob entries) returning module names."""
    extracted = extract_bracket_array(block, start_idx)
    if extracted is None:
        return None
    inner = extracted[0].strip()
    if not inner:
        return []
    raw_items = split_top_level_commas(inner)
    if raw_items is None:
        return None
    mods: list[str] = []
    for item in raw_items:
        if not item:
            continue
        if item.startswith("(") and item.endswith(")"):
            item = item[1:-1].strip()
        if allow_globs:
            gm = re.match(r"^(?:(?:Lake\.)?Glob\.|\.)?(?:one|submodules|andSubmodules)\s+`(.+)$", item)
            if gm:
                item = "`" + gm.group(1).strip()
        if not item.startswith("`"):
            return None
        parsed = read_lean_name_at(item, 1, allow_exe_name=allow_exe_names)
        if parsed is None or parsed[1] != len(item):
            return None
        mods.append(parsed[0])
    return mods


def parse_lean_string_array(block: str, start_idx: int) -> list[str] | None:
    extracted = extract_bracket_array(block, start_idx)
    if extracted is None:
        return None
    inner = extracted[0].strip()
    if not inner:
        return []
    raw_items = split_top_level_commas(inner)
    if raw_items is None:
        return None
    out: list[str] = []
    for item in raw_items:
        if not item:
            continue
        parsed = parse_single_lean_string_literal(item, 0)
        if parsed is None or item[parsed[1] :].strip():
            return None
        out.append(parsed[0])
    return out


def parse_lean_options_array(block: str, start_idx: int) -> list[tuple[str, Any]] | None:
    extracted = extract_bracket_array(block, start_idx)
    if extracted is None:
        return None
    inner = extracted[0].strip()
    if not inner:
        return []
    raw_items = split_top_level_commas(inner)
    if raw_items is None:
        return None
    pairs: list[tuple[str, Any]] = []
    for item in raw_items:
        if not item:
            continue
        if (item.startswith("⟨") and item.endswith("⟩")) or (
            item.startswith("(") and item.endswith(")")
        ):
            pair_inner = item[1:-1].strip()
        else:
            return None
        pair_parts = split_top_level_commas(pair_inner)
        if pair_parts is None or len(pair_parts) != 2:
            return None
        k_raw, v_raw = pair_parts
        if not k_raw.startswith("`"):
            return None
        k_parsed = read_lean_name_at(k_raw, 1)
        if k_parsed is None or k_parsed[1] != len(k_raw):
            return None
        v_clean = re.sub(
            r"^(?:(?:Lean\.)?OptionValue\.|\.)(?:ofBool|ofNat|ofString)\s+", "", v_raw
        ).strip()
        if v_clean == "true":
            opt_val: Any = True
        elif v_clean == "false":
            opt_val = False
        elif v_clean.isdigit():
            opt_val = int(v_clean)
        else:
            s_parsed = parse_single_lean_string_literal(v_clean, 0)
            if s_parsed is None or v_clean[s_parsed[1] :].strip():
                return None
            opt_val = s_parsed[0]
        pairs.append((k_parsed[0], opt_val))
    return pairs


def inspect_block_struct_and_build_config(
    block: str, sblock: str, owner: str, findings: list[dict[str, Any]]
) -> None:
    """Reject struct-update `{ ... with ... }`, field punning `{ srcDir }`, and unsafe build flags."""
    n = len(sblock)
    i = 0
    while i < n:
        ch = sblock[i]
        if ch == "«":
            eg = sblock.find("»", i + 1)
            i = n if eg == -1 else eg + 1
            continue
        if ch == "{":
            depth = 1
            k = i + 1
            while k < n and depth > 0:
                if sblock[k] == "«":
                    eg = sblock.find("»", k + 1)
                    k = n if eg == -1 else eg + 1
                    continue
                if sblock[k] == "{":
                    depth += 1
                elif sblock[k] == "}":
                    depth -= 1
                k += 1
            inner = sblock[i + 1 : k - 1] if depth == 0 else sblock[i + 1 :]
            if _STRUCT_WITH_RE.search(inner):
                findings.append(
                    _err(
                        "meta_scripts_unparseable_lake_target",
                        f"Struct-update `{{ ... with ... }}` in {owner} rejected under meta-script isolation (fail-closed)",
                    )
                )
            elif inner.strip():
                chunks = split_top_level_commas(inner, also_semicolon=True)
                if chunks is None:
                    findings.append(
                        _err(
                            "meta_scripts_unparseable_lake_target",
                            f"Unparseable struct literal in {owner} rejected (fail-closed)",
                        )
                    )
                else:
                    for chunk in chunks:
                        if not chunk:
                            continue
                        non_empty_lines = [ln for ln in chunk.splitlines() if ln.strip()]
                        if ":=" not in chunk or (non_empty_lines and ":=" not in non_empty_lines[0]):
                            findings.append(
                                _err(
                                    "meta_scripts_unparseable_lake_target",
                                    f"Struct field punning or shorthand field without `:=` in {owner} rejected (fail-closed)",
                                )
                            )
                            break
                        bdepth = 0
                        prev_ended_assign = False
                        for ln in non_empty_lines:
                            if bdepth == 0 and not prev_ended_assign and ":=" not in ln and _BARE_IDENT_LINE_RE.fullmatch(ln):
                                findings.append(
                                    _err(
                                        "meta_scripts_unparseable_lake_target",
                                        f"Struct field punning `{ln.strip()}` without `:=` in {owner} rejected (fail-closed)",
                                    )
                                )
                                break
                            prev_ended_assign = ln.rstrip().endswith(":=")
                            for c in ln:
                                if c in "([{⟨":
                                    bdepth += 1
                                elif c in ")]}⟩" and bdepth > 0:
                                    bdepth -= 1
            i = k
            continue
        i += 1

    for am in _LEAN_ARGS_RE.finditer(sblock):
        field = am.group(1) or am.group(2)
        parsed_args = parse_lean_string_array(block, am.end())
        if parsed_args is None:
            findings.append(
                _err(
                    "meta_scripts_unsafe_lake_config",
                    f"Dynamic or unparseable {owner}.{field} in lakefile.lean rejected (fail-closed)",
                )
            )
        else:
            for arg in parsed_args:
                err = validate_lean_arg(arg)
                if err:
                    findings.append(_err("meta_scripts_unsafe_lake_config", f"{owner}.{field}: {err}"))

    for om in _LEAN_OPTIONS_RE.finditer(sblock):
        opt_field = om.group(1) or om.group(2)
        parsed_opts = parse_lean_options_array(block, om.end())
        if parsed_opts is None:
            findings.append(
                _err(
                    "meta_scripts_unsafe_lake_config",
                    f"Dynamic or unparseable {owner}.{opt_field} in lakefile.lean rejected (fail-closed)",
                )
            )
        else:
            for opt_k, opt_v in parsed_opts:
                err = validate_lean_option_pair(opt_k, opt_v)
                if err:
                    findings.append(_err("meta_scripts_unsafe_lake_config", f"{owner}.{opt_field}: {err}"))

    for fm in _FORBIDDEN_BUILD_FIELD_RE.finditer(sblock):
        field = fm.group(1) or fm.group(2)
        extracted = extract_bracket_array(block, fm.end())
        if extracted is None or extracted[0].strip() != "":
            findings.append(
                _err(
                    "meta_scripts_unsafe_lake_config",
                    f"{owner}.{field} must be empty or omitted under meta-script isolation (fail-closed)",
                )
            )

    for pm in _FALSE_ONLY_BOOL_RE.finditer(sblock):
        bfield = pm.group(1) or pm.group(2)
        fm_bool = re.match(r"[ \t\r\n]*false\b", block[pm.end() :])
        if fm_bool is None or not is_clean_lake_rhs_tail(block, pm.end() + fm_bool.end()):
            findings.append(
                _err(
                    "meta_scripts_unsafe_lake_config",
                    f"{owner}.{bfield} must be false or omitted under meta-script isolation (fail-closed)",
                )
            )
