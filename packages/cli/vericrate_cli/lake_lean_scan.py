"""Fail-closed static `lakefile.lean` parser for VeriCrate meta-script isolation."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Callable

from .lake_lean_blocks import (
    inspect_block_struct_and_build_config,
    parse_lean_name_array,
    parse_lean_string_array,
    read_lean_name_at,
)
from .lake_policy import (
    LAKE_REQUIRE_HEAD_RE,
    LAKEFILE_OTHER_DECL_RE,
    LAKEFILE_SRCDIR_ASSIGN_RE,
    LAKEFILE_TARGET_DECL_RE,
    is_clean_lake_rhs_tail,
    parse_single_lean_string_literal,
    parse_static_string_literal_rhs,
    split_target_blocks,
    trim_leading_decl_attrs,
    validate_git_require_subdir,
    validate_git_require_url,
)
from .lean_common import LAKE_NAME_RE, LEAN_IDENT_FULL_RE

_IDENT_RE = LEAN_IDENT_FULL_RE
_EXE_NAME_RE = LAKE_NAME_RE
_TARGET_DECL_RE = LAKEFILE_TARGET_DECL_RE
_OTHER_DECL_RE = LAKEFILE_OTHER_DECL_RE
_FORBIDDEN_LAKE_DSL_RE = re.compile(
    r"(?<![.\w'!?«`])"
    r"(script|target|extern_lib|input_file|input_dir|library_facet|module_facet|package_facet|"
    r"post_update|test_driver|lint_driver|macro|elab|syntax)\b"
    r"(?!\s*(?::=|:|,|\)|\]|\}|\.|=>))"
    r"|(?<![.\w'!?«`])(initialize|builtin_initialize|macro_rules|elab_rules|declare_syntax_cat|"
    r"builtin_macro|builtin_elab|builtin_syntax)\b(?!\s*(?:,|\)|\]|\}|\.|=>))"
    r"|(?<![.\w'!?«`])(meta\s+if)\b"
    r"|(?<![\w'!?«`])(#eval)\b"
)
_FORBIDDEN_LAKE_ATTR_RE = re.compile(
    r"(?:@\s*|\battribute\s+)\[[^\]]*"
    r"(?:«(?:package|lean_lib|lean_exe|target|script|extern_lib|library_facet|module_facet|package_facet|post_update|test_driver|lint_driver)»"
    r"|\b(?:package|lean_lib|lean_exe|target|script|extern_lib|library_facet|module_facet|package_facet|post_update|test_driver|lint_driver)\b)"
)
_FORBIDDEN_LAKE_IO_RE = re.compile(
    r"(?:(?<![\w'!?«`])|\.)(?:Lake\.proc|IO\.Process|rawProc|captureProc'?|testProc|"
    r"compileO|compileStaticLib|compileSharedLib|compileLeanModule)\b"
    r"|(?<![.\w'!?«`])proc\s*[\{\(]"
    r"|(?<![.\w'!?«`])open\b(?:\s+(?!package\b|lean_lib\b|lean_exe\b|require\b|where\b|import\b|def\b)"
    r"(?:scoped\s+|«[^»\n]+»|[^\W\d][\w'!?]*(?:\.[^\W\d][\w'!?]*)*|\([^)]*\)))*?\s+IO\b"
)
_FORBIDDEN_CONFIG_CONV_RE = re.compile(
    r"(?<![.\w'!?«`])(?:toLeanLibConfig|toPackageConfig|toLeanConfig)\b"
)
_SRCDIR_RE = LAKEFILE_SRCDIR_ASSIGN_RE
_ROOTS_RE = re.compile(r"(?:\broots\b|«roots»)\s*:=")
_GLOBS_RE = re.compile(r"(?:\bglobs\b|«globs»)\s*:=")
_EXTRA_DEP_RE = re.compile(r"(?:\bextraDepTargets\b|«extraDepTargets»|\bneeds\b|«needs»)\s*:=")
_DEFAULT_TARGETS_RE = re.compile(r"(?:\bdefaultTargets\b|«defaultTargets»)\s*:=")
_EXE_ROOT_RE = re.compile(r"(?:\broot\b|«root»)\s*:=")
_LAKE_REQUIRE_HEAD_RE = LAKE_REQUIRE_HEAD_RE
_LAKE_FROM_RE = re.compile(r"(?<![.\w'!?«`])from\b")
_parse_static_string_literal_rhs = parse_static_string_literal_rhs
_split_target_blocks = split_target_blocks
_read_lean_name_at = read_lean_name_at
_parse_lean_name_array = parse_lean_name_array


def _err(code: str, file_rel: str, message: str, line: int = 1) -> dict[str, Any]:
    return {"severity": "error", "code": code, "file": file_rel, "line": line, "message": message}


def _inspect_lakefile_lean_requires(
    cleaned: str,
    stripped: str,
    repo_root: Path,
    findings: list[dict[str, Any]],
    *,
    resolve_subdir_fn: Callable[[Path, str, Path], tuple[Path | None, bool]],
) -> None:
    """Fail-closed scanner for local and git `require ... from` clauses in `lakefile.lean`."""
    req_matches = list(_LAKE_REQUIRE_HEAD_RE.finditer(stripped))
    if not req_matches:
        return
    boundaries: list[int] = sorted(
        {
            *(trim_leading_decl_attrs(stripped, m.start()) for m in _TARGET_DECL_RE.finditer(stripped)),
            *(trim_leading_decl_attrs(stripped, m.start()) for m in _OTHER_DECL_RE.finditer(stripped) if not m.group(1)),
            *(trim_leading_decl_attrs(stripped, m.start()) for m in req_matches),
            len(stripped),
        }
    )
    for rm in req_matches:
        req_kw_pos = rm.start()
        end_pos = len(stripped)
        for b in boundaries:
            if b > req_kw_pos:
                end_pos = b
                break
        fm = _LAKE_FROM_RE.search(stripped, req_kw_pos + len("require"), end_pos)
        if fm is None:
            continue
        rhs_pos = fm.end()
        while rhs_pos < end_pos and cleaned[rhs_pos].isspace():
            rhs_pos += 1
        git_m = re.match(r"git\b", stripped[rhs_pos:end_pos])
        if git_m:
            after_git = rhs_pos + git_m.end()
            url_res = parse_single_lean_string_literal(cleaned[:end_pos], after_git)
            if url_res is None:
                findings.append(
                    _err(
                        "meta_scripts_unparseable_lake_target",
                        "lakefile.lean",
                        "Dynamic or unparseable git URL in `require ... from git` (fail-closed)",
                    )
                )
                continue
            url_str, pos = url_res
            url_err = validate_git_require_url(url_str)
            if url_err:
                code = "meta_scripts_in_lake_target" if "scripts" in url_str.lower() else "invalid_lake_srcdir"
                findings.append(_err(code, "lakefile.lean", url_err))
            while pos < end_pos and cleaned[pos].isspace():
                pos += 1
            if pos < end_pos and cleaned[pos] == "@" and not re.match(r"@\s*\[", cleaned[pos:end_pos]):
                pos += 1
                while pos < end_pos and cleaned[pos].isspace():
                    pos += 1
                g2 = re.match(r"git\b", stripped[pos:end_pos])
                if g2:
                    pos += g2.end()
                    while pos < end_pos and cleaned[pos].isspace():
                        pos += 1
                rev_res = parse_single_lean_string_literal(cleaned[:end_pos], pos)
                if rev_res is None:
                    findings.append(
                        _err(
                            "meta_scripts_unparseable_lake_target",
                            "lakefile.lean",
                            "Dynamic or unparseable git revision in `require ... from git ... @` (fail-closed)",
                        )
                    )
                    continue
                pos = rev_res[1]
                while pos < end_pos and cleaned[pos].isspace():
                    pos += 1
            if pos < end_pos and cleaned[pos] == "/":
                pos += 1
                sub_dir = _parse_static_string_literal_rhs(
                    cleaned[:end_pos], pos, allow_trailing_with=True
                )
                if sub_dir is None:
                    findings.append(
                        _err(
                            "meta_scripts_unparseable_lake_target",
                            "lakefile.lean",
                            "Dynamic or unparseable git subDir in `require ... from git` (fail-closed)",
                        )
                    )
                else:
                    sub_code, sub_msg = validate_git_require_subdir(sub_dir)
                    if sub_code and sub_msg:
                        findings.append(_err(sub_code, "lakefile.lean", sub_msg))
            elif pos < end_pos:
                tail = stripped[pos:end_pos].strip()
                if tail and not re.match(r"^(?:with|else)\b", tail):
                    findings.append(
                        _err(
                            "meta_scripts_unparseable_lake_target",
                            "lakefile.lean",
                            "Unexpected trailing expression in `require ... from git` (fail-closed)",
                        )
                    )
            continue
        raw_path = _parse_static_string_literal_rhs(
            cleaned[:end_pos], rhs_pos, allow_trailing_with=True
        )
        if raw_path is None:
            findings.append(
                _err(
                    "meta_scripts_unparseable_lake_target",
                    "lakefile.lean",
                    "Dynamic or unparseable local `require ... from` path in lakefile.lean (fail-closed)",
                )
            )
            continue
        resolved, touches = resolve_subdir_fn(repo_root, raw_path, repo_root)
        if resolved is None:
            findings.append(_err("invalid_lake_srcdir", "lakefile.lean", f"Unsafe require path {raw_path!r}"))
        elif touches:
            findings.append(_err("meta_scripts_in_lake_target", "lakefile.lean", f"Lake require path {raw_path!r} resolves into scripts/"))


def inspect_lakefile_lean(
    lean_path: Path,
    repo_root: Path,
    *,
    lex_fn: Callable[..., Any],
    imports_fn: Callable[[str], list[tuple[int, str]]],
    is_within_root_fn: Callable[[Path, Path], bool],
    is_scripts_mod_fn: Callable[[str], bool],
    resolve_subdir_fn: Callable[[Path, str, Path], tuple[Path | None, bool]],
    validate_extra_deps_fn: Callable[[list[tuple[str, str]], list[str], str, list[dict[str, Any]]], None],
) -> tuple[list[str], str | None, list[dict[str, Any]]]:
    """Statically inspect `lakefile.lean` for library targets and scripts/ isolation."""
    findings: list[dict[str, Any]] = []
    libs: list[str] = []
    extra_dep_refs: list[tuple[str, str]] = []
    pkg_name: str | None = None
    if not is_within_root_fn(lean_path, repo_root):
        return [], None, [_err("symlink_escape", "lakefile.lean", "Symlink 'lakefile.lean' escapes repository root")]
    raw = lean_path.read_text(encoding="utf-8-sig", errors="replace")
    lex_clean = lex_fn(raw, strip_strings=False)
    lex_strip = lex_fn(raw, strip_strings=True)
    if lex_clean.has_unclosed:
        return [], None, [_err("lakefile_parse_error", "lakefile.lean", "Unclosed comment/string/guillemet in lakefile.lean")]
    cleaned, stripped = lex_clean.text, lex_strip.text

    for line_no, mod in imports_fn(cleaned):
        if is_scripts_mod_fn(mod):
            findings.append(_err("meta_script_imported_by_lakefile", "lakefile.lean", f"lakefile.lean imports scripts module {mod!r}", line=line_no))

    if _FORBIDDEN_LAKE_ATTR_RE.search(stripped):
        findings.append(_err("meta_scripts_unparseable_lake_target", "lakefile.lean", "Forbidden Lake internal/hook attribute rejected under meta-script isolation"))

    for dm in _FORBIDDEN_LAKE_DSL_RE.finditer(stripped):
        kw = dm.group(1) or dm.group(2) or dm.group(3) or dm.group(4) or dm.group(0)
        findings.append(
            _err(
                "meta_scripts_unsafe_lake_config",
                "lakefile.lean",
                f"Executable/hook/meta Lake construct {kw!r} in lakefile.lean rejected under meta-script isolation (fail-closed)",
                line=stripped.count("\n", 0, dm.start()) + 1,
            )
        )

    for im in _FORBIDDEN_LAKE_IO_RE.finditer(stripped):
        findings.append(
            _err(
                "meta_scripts_unsafe_lake_config",
                "lakefile.lean",
                f"Forbidden IO/process construct {im.group(0).strip()!r} in lakefile.lean rejected under meta-script isolation (fail-closed)",
                line=stripped.count("\n", 0, im.start()) + 1,
            )
        )

    for cm in _FORBIDDEN_CONFIG_CONV_RE.finditer(stripped):
        findings.append(
            _err(
                "meta_scripts_unparseable_lake_target",
                "lakefile.lean",
                f"Dynamic config helper {cm.group(0)!r} in lakefile.lean rejected under meta-script isolation (fail-closed)",
                line=stripped.count("\n", 0, cm.start()) + 1,
            )
        )

    _inspect_lakefile_lean_requires(cleaned, stripped, repo_root, findings, resolve_subdir_fn=resolve_subdir_fn)

    blocks = _split_target_blocks(cleaned, stripped, raw=raw)
    pkg_root = repo_root
    pkg_count = 0
    default_target_refs: list[str] = []
    declared_exes: list[str] = []
    for kind, block, sblock in blocks:
        if kind != "package":
            continue
        pkg_count += 1
        if pkg_count > 1:
            findings.append(_err("meta_scripts_unparseable_lake_target", "lakefile.lean", "Duplicate Lake package declaration in lakefile.lean rejected (fail-closed)"))
            continue
        parsed_pkg = _read_lean_name_at(sblock, len(kind), allow_exe_name=True)
        if parsed_pkg is not None:
            pkg_name = parsed_pkg[0]
        else:
            quoted_pkg = _parse_static_string_literal_rhs(
                block, len(kind), allow_trailing_where_or_brace=True
            )
            if quoted_pkg and quoted_pkg != ".":
                pkg_name = quoted_pkg
        inspect_block_struct_and_build_config(block, sblock, "package", findings)
        for em in _EXTRA_DEP_RE.finditer(sblock):
            parsed_deps = _parse_lean_name_array(block, em.end(), allow_globs=False, allow_exe_names=True)
            if parsed_deps is None:
                findings.append(_err("meta_scripts_unparseable_lake_target", "lakefile.lean", "Dynamic or unparseable package extraDepTargets/needs in lakefile.lean"))
            else:
                for dp in parsed_deps:
                    extra_dep_refs.append(("package.extraDepTargets", dp))
        for dtm in _DEFAULT_TARGETS_RE.finditer(sblock):
            parsed_dt = _parse_lean_name_array(block, dtm.end(), allow_globs=False, allow_exe_names=True)
            if parsed_dt is None:
                parsed_dt = parse_lean_string_array(block, dtm.end())
            if parsed_dt is None:
                findings.append(_err("meta_scripts_unparseable_lake_target", "lakefile.lean", "Dynamic or unparseable package defaultTargets in lakefile.lean"))
            else:
                for dt in parsed_dt:
                    default_target_refs.append(dt)
        ms = list(_SRCDIR_RE.finditer(sblock))
        if len(ms) > 1:
            findings.append(_err("invalid_lake_srcdir", "lakefile.lean", "Duplicate package srcDir in lakefile.lean"))
        elif len(ms) == 1:
            raw_src = _parse_static_string_literal_rhs(block, ms[0].end())
            if raw_src is None:
                findings.append(_err("meta_scripts_unparseable_lake_target", "lakefile.lean", "Dynamic or unparseable package srcDir in lakefile.lean"))
            else:
                resolved, touches = resolve_subdir_fn(repo_root, raw_src, repo_root)
                if resolved is None:
                    findings.append(_err("invalid_lake_srcdir", "lakefile.lean", f"Unsafe package srcDir {raw_src!r}"))
                elif touches:
                    findings.append(_err("meta_scripts_in_lake_target", "lakefile.lean", "Lake package srcDir points into scripts/"))
                else:
                    pkg_root = resolved

    for kind, block, sblock in blocks:
        if kind not in ("lean_lib", "lean_exe"):
            continue
        parsed_name = _read_lean_name_at(sblock, len(kind), allow_exe_name=True)
        if parsed_name is not None:
            tgt_name = parsed_name[0]
        else:
            quoted_tgt = _parse_static_string_literal_rhs(
                block, len(kind), allow_trailing_where_or_brace=True
            )
            if quoted_tgt and (_IDENT_RE.fullmatch(quoted_tgt) or _EXE_NAME_RE.fullmatch(quoted_tgt)):
                tgt_name = quoted_tgt
            else:
                findings.append(_err("meta_scripts_unparseable_lake_target", "lakefile.lean", f"Unable to parse static {kind} target name in lakefile.lean"))
                continue
        if is_scripts_mod_fn(tgt_name):
            findings.append(_err("meta_scripts_in_lake_target", "lakefile.lean", f"{kind} {tgt_name!r} targets scripts/"))

        inspect_block_struct_and_build_config(block, sblock, f"{kind} {tgt_name!r}", findings)

        ms = list(_SRCDIR_RE.finditer(sblock))
        if len(ms) > 1:
            findings.append(_err("invalid_lake_srcdir", "lakefile.lean", f"Duplicate {kind} {tgt_name!r} srcDir"))
        elif len(ms) == 1:
            raw_src = _parse_static_string_literal_rhs(block, ms[0].end())
            if raw_src is None:
                findings.append(_err("meta_scripts_unparseable_lake_target", "lakefile.lean", f"Dynamic or unparseable {kind} {tgt_name!r} srcDir"))
            else:
                resolved, touches = resolve_subdir_fn(pkg_root, raw_src, repo_root)
                if resolved is None:
                    findings.append(_err("invalid_lake_srcdir", "lakefile.lean", f"Unsafe {kind} {tgt_name!r} srcDir {raw_src!r}"))
                elif touches:
                    findings.append(_err("meta_scripts_in_lake_target", "lakefile.lean", f"{kind} {tgt_name!r} srcDir points into scripts/"))

        if kind == "lean_lib":
            for rm in _ROOTS_RE.finditer(sblock):
                parsed_roots = _parse_lean_name_array(block, rm.end(), allow_globs=False)
                if parsed_roots is None:
                    findings.append(_err("meta_scripts_unparseable_lake_target", "lakefile.lean", f"Dynamic or unparseable roots in lean_lib {tgt_name!r}"))
                else:
                    for r in parsed_roots:
                        if is_scripts_mod_fn(r):
                            findings.append(_err("meta_scripts_in_lake_target", "lakefile.lean", f"lean_lib {tgt_name!r} root {r!r} targets scripts/"))
            for gm in _GLOBS_RE.finditer(sblock):
                parsed_globs = _parse_lean_name_array(block, gm.end(), allow_globs=True)
                if parsed_globs is None:
                    findings.append(_err("meta_scripts_unparseable_lake_target", "lakefile.lean", f"Dynamic or unparseable globs in lean_lib {tgt_name!r}"))
                else:
                    for g in parsed_globs:
                        if is_scripts_mod_fn(g):
                            findings.append(_err("meta_scripts_in_lake_target", "lakefile.lean", f"lean_lib {tgt_name!r} glob {g!r} targets scripts/"))
            for dm in _EXTRA_DEP_RE.finditer(sblock):
                parsed_deps = _parse_lean_name_array(block, dm.end(), allow_globs=False, allow_exe_names=True)
                if parsed_deps is None:
                    findings.append(_err("meta_scripts_unparseable_lake_target", "lakefile.lean", f"Dynamic or unparseable extraDepTargets/needs in lean_lib {tgt_name!r}"))
                else:
                    for dp in parsed_deps:
                        extra_dep_refs.append((f"lean_lib {tgt_name!r}", dp))
            if tgt_name not in libs:
                libs.append(tgt_name)
        else:
            if tgt_name not in declared_exes:
                declared_exes.append(tgt_name)
            for em in _EXE_ROOT_RE.finditer(sblock):
                rest = block[em.end() :].lstrip()
                if not rest.startswith("`"):
                    findings.append(_err("meta_scripts_unparseable_lake_target", "lakefile.lean", f"Dynamic or unparseable root in lean_exe {tgt_name!r}"))
                else:
                    root_p = _read_lean_name_at(rest, 1)
                    if root_p is None:
                        findings.append(_err("meta_scripts_unparseable_lake_target", "lakefile.lean", f"Invalid root in lean_exe {tgt_name!r}"))
                    else:
                        if not is_clean_lake_rhs_tail(rest, root_p[1]):
                            findings.append(
                                _err(
                                    "meta_scripts_unparseable_lake_target",
                                    "lakefile.lean",
                                    f"Dynamic trailing expression after root in lean_exe {tgt_name!r} rejected (fail-closed)",
                                )
                            )
                        elif is_scripts_mod_fn(root_p[0]):
                            findings.append(_err("meta_scripts_in_lake_target", "lakefile.lean", f"lean_exe {tgt_name!r} root {root_p[0]!r} targets scripts/"))
            for dm in _EXTRA_DEP_RE.finditer(sblock):
                parsed_deps = _parse_lean_name_array(block, dm.end(), allow_globs=False, allow_exe_names=True)
                if parsed_deps is None:
                    findings.append(_err("meta_scripts_unparseable_lake_target", "lakefile.lean", f"Dynamic or unparseable extraDepTargets/needs in lean_exe {tgt_name!r}"))
                else:
                    for dp in parsed_deps:
                        extra_dep_refs.append((f"lean_exe {tgt_name!r}", dp))

    known_targets = set(libs) | set(declared_exes)
    for dt in default_target_refs:
        if is_scripts_mod_fn(dt) or (
            known_targets and not any(dt == t or dt.startswith(t + ".") for t in known_targets)
        ):
            findings.append(
                _err(
                    "meta_scripts_in_lake_target",
                    "lakefile.lean",
                    f"package defaultTargets entry {dt!r} targets scripts/ or undeclared target (fail-closed)",
                )
            )

    validate_extra_deps_fn(extra_dep_refs, libs, "lakefile.lean", findings)
    return libs, pkg_name, findings
