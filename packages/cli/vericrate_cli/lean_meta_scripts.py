"""Fail-closed non-library `scripts/*.lean` isolation & `--fresh` policy helpers.

Enforces an explicit opt-in isolation contract for non-library Lean 4 meta/audit
scripts (`scripts/*.lean`) without ever blindly exempting `IO.` on untrusted repos:
  1. Valid statically parseable Lake manifest (`lakefile.toml` or `lakefile.lean`)
     declaring >= 1 `lean_lib` target, with zero Lake targets (`package.srcDir`,
     `lean_lib`, `lean_exe`, `defaultTargets`, `roots`, `globs`, `script`) referencing
     or resolving into `scripts/` (case-insensitive).
  2. Zero non-script `.lean` files (and `lakefile.lean`) import `scripts` or `scripts.*`.
  3. Zero symlinks on `scripts/` or `scripts/*.lean`, zero non-script files resolving
     into `scripts/`, and zero `*Statement.lean`/`*Challenge.lean`/`*Solution.lean`
     exemption.
  4. `check lean-kernel` builds strictly declared `lean_lib` targets and excludes
     isolated `scripts/*.lean` from module/theorem discovery and `#print axioms`.
"""

from __future__ import annotations

import re
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .lake_lean_scan import inspect_lakefile_lean
from .lake_policy import (
    validate_git_require_subdir,
    validate_git_require_url,
    validate_lake_toml_build_config,
)
from .lean_common import (
    IGNORED_LEAN_DIRS,
    LAKE_NAME_RE,
    LEAN_IDENT_FULL_RE,
    WINDOWS_DRIVE_RE,
    has_disallowed_control_or_vs,
    is_scripts_module_name,
    is_scripts_rel_path,
    is_within_root,
)

_IGNORED_DIRS = IGNORED_LEAN_DIRS
_WINDOWS_DRIVE_RE = WINDOWS_DRIVE_RE
_IDENT_RE = LEAN_IDENT_FULL_RE
_EXE_NAME_RE = LAKE_NAME_RE
_TOML_GLOB_RE = re.compile(r"^[^\W\d][\w'!?]*(?:\.[^\W\d][\w'!?]*)*(?:\.(?:\+|\*))?$")
_FORBIDDEN_TOML_SECTIONS: tuple[str, ...] = (
    "script",
    "lean_script",
    "target",
    "extern_lib",
    "library_facet",
    "module_facet",
    "package_facet",
    "post_update",
    "test_driver",
    "lint_driver",
)
_TOML_TARGET_OPTION_SUBTABLE_KEYS: frozenset[str] = frozenset({"leanOptions", "moreServerOptions"})
_TOML_TARGET_IDENTITY_KEYS: frozenset[str] = frozenset(
    {"name", "srcDir", "roots", "globs", "root", "path", "git", "subDir", "moreLeanArgs", "weakLeanArgs", "precompileModules"}
)
_TOML_REQUIRE_SOURCE_KEYS: frozenset[str] = frozenset({"git", "path", "rev", "scope", "version"})
_TOML_ALLOWED_LIST_KEYS: frozenset[str] = frozenset(
    {
        "roots",
        "globs",
        "extraDepTargets",
        "needs",
        "moreLeanArgs",
        "weakLeanArgs",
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
    }
)
ALLOWED_SAFE_LIBRARY_FACETS: frozenset[str] = frozenset({"default", "olean", "leanArts"})


@dataclass(frozen=True)
class MetaScriptIsolationResult:
    ok: bool
    declared_libraries: tuple[str, ...]
    isolated_scripts: frozenset[str]
    findings: tuple[dict[str, Any], ...]
    package_name: str | None = None


def _err(code: str, file_rel: str, message: str, line: int = 1) -> dict[str, Any]:
    return {"severity": "error", "code": code, "file": file_rel, "line": line, "message": message}


def is_eligible_meta_script_rel(rel_posix: str) -> bool:
    """Return True iff `rel_posix` is a direct `scripts/*.lean` non-spec/non-challenge file."""
    parts = rel_posix.split("/")
    if len(parts) != 2 or parts[0] != "scripts":
        return False
    name = parts[1]
    if not name.endswith(".lean"):
        return False
    if name.lower().endswith(("statement.lean", "challenge.lean", "solution.lean")):
        return False
    return True


def _resolve_subdir_safe(base_dir: Path, raw_subdir: str, repo_root: Path) -> tuple[Path | None, bool]:
    """Return `(resolved_path, touches_scripts)` or `(None, False)` if unsafe/escaping."""
    if not isinstance(raw_subdir, str) or has_disallowed_control_or_vs(raw_subdir):
        return None, False
    cleaned = raw_subdir.strip()
    try:
        r_root = repo_root.resolve(strict=False)
        if not cleaned or cleaned == ".":
            if not is_within_root(base_dir, r_root):
                return None, False
            cand = base_dir.resolve(strict=False)
        else:
            norm = cleaned.replace("\\", "/")
            if norm.startswith("/") or _WINDOWS_DRIVE_RE.match(norm) or Path(norm).is_absolute():
                return None, False
            raw_cand = base_dir / norm
            if not is_within_root(raw_cand, r_root):
                return None, False
            cand = raw_cand.resolve(strict=False)
        if not cand.is_relative_to(r_root):
            return None, False
        rel = cand.relative_to(r_root)
        if any(part in _IGNORED_DIRS for part in rel.parts):
            return None, False
        return cand, is_scripts_rel_path(rel)
    except (OSError, RuntimeError, ValueError):
        return None, False


def _validate_extra_deps_against_libs(
    refs: list[tuple[str, str]],
    libs: list[str],
    manifest_file: str,
    findings: list[dict[str, Any]],
) -> None:
    lib_set = set(libs)
    for owner, dep_name in refs:
        if is_scripts_module_name(dep_name) or dep_name not in lib_set:
            findings.append(
                _err(
                    "meta_scripts_in_lake_target",
                    manifest_file,
                    f"{owner} declares extraDepTargets/needs target {dep_name!r} outside declared lean_lib targets {libs} (fail-closed)",
                )
            )


def _collect_toml_nested_entries(
    sec: Any,
    section_key: str,
    findings: list[dict[str, Any]],
    *,
    is_require: bool = False,
) -> list[tuple[str | None, dict[str, Any]]]:
    """Recursively collect all target/require tables without short-circuiting on parent keys."""
    if sec is None:
        return []
    if isinstance(sec, list):
        out: list[tuple[str | None, dict[str, Any]]] = []
        for item in sec:
            if isinstance(item, dict):
                out.append((item.get("name"), item))
            else:
                findings.append(_err("meta_scripts_unparseable_lake_target", "lakefile.toml", f"Invalid non-table {section_key} entry"))
        return out
    if not isinstance(sec, dict):
        findings.append(_err("meta_scripts_unparseable_lake_target", "lakefile.toml", f"Invalid {section_key} section type"))
        return []

    out_entries: list[tuple[str | None, dict[str, Any]]] = []

    def _is_config_subtable(tbl: dict[str, Any], key: str, val: dict[str, Any], depth: int) -> bool:
        if is_require:
            if key != "options":
                return False
            if depth == 0 and not any(rk in tbl for rk in _TOML_REQUIRE_SOURCE_KEYS):
                return False
            if any(badk in val for badk in ("path", "git", "subDir", "srcDir")):
                return False
            return True
        if key not in _TOML_TARGET_OPTION_SUBTABLE_KEYS:
            return False
        if depth == 0 and "name" not in tbl:
            return False
        if any(tk in val for tk in _TOML_TARGET_IDENTITY_KEYS):
            return False
        return True

    def _walk(tbl: dict[str, Any], implicit_name: str | None, depth: int) -> None:
        child_tables: list[tuple[str, dict[str, Any]]] = []
        non_subtable_keys: list[str] = []
        for k, v in tbl.items():
            if isinstance(v, dict) and not _is_config_subtable(tbl, k, v, depth):
                child_tables.append((k, v))
            elif isinstance(v, list) and not is_require and k not in _TOML_ALLOWED_LIST_KEYS:
                # Reject nested list-of-tables smuggling inside dict section
                findings.append(_err("meta_scripts_unparseable_lake_target", "lakefile.toml", f"Unexpected list field {section_key}.{k}"))
            else:
                non_subtable_keys.append(k)
        if non_subtable_keys or not child_tables:
            entry_name = tbl["name"] if "name" in tbl else implicit_name
            out_entries.append((entry_name, tbl))
        for ck, cv in child_tables:
            _walk(cv, ck, depth + 1)

    _walk(sec, None, 0)
    return out_entries


def _inspect_lakefile_toml(
    toml_path: Path, repo_root: Path
) -> tuple[list[str], str | None, list[dict[str, Any]]]:
    findings: list[dict[str, Any]] = []
    libs: list[str] = []
    exes: list[str] = []
    extra_dep_refs: list[tuple[str, str]] = []
    if not is_within_root(toml_path, repo_root):
        return [], None, [_err("symlink_escape", "lakefile.toml", "Symlink 'lakefile.toml' escapes repository root")]
    try:
        data = tomllib.loads(toml_path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        return [], None, [_err("lakefile_toml_parse_error", "lakefile.toml", f"Failed to parse lakefile.toml: {exc}")]

    raw_pkg_name = data.get("name")
    pkg_name = raw_pkg_name.strip() if isinstance(raw_pkg_name, str) and raw_pkg_name.strip() else None

    validate_lake_toml_build_config(data, "package", "lakefile.toml", findings)

    pkg_root = repo_root
    if "srcDir" in data and data.get("srcDir") is not None:
        resolved, touches = _resolve_subdir_safe(repo_root, data["srcDir"], repo_root)
        if resolved is None:
            findings.append(_err("invalid_lake_srcdir", "lakefile.toml", f"Unsafe package srcDir {data['srcDir']!r}"))
        elif touches:
            findings.append(_err("meta_scripts_in_lake_target", "lakefile.toml", "Lake package srcDir points into scripts/ (fail-closed)"))
        else:
            pkg_root = resolved

    for dep_key in ("extraDepTargets", "needs"):
        dep_val = data.get(dep_key)
        if dep_val is not None:
            if not isinstance(dep_val, list) or not all(isinstance(t, str) and t.strip() for t in dep_val):
                findings.append(_err("meta_scripts_unparseable_lake_target", "lakefile.toml", f"package {dep_key} must be a list of non-empty strings"))
            else:
                for dt in dep_val:
                    extra_dep_refs.append((f"package.{dep_key}", dt.strip()))

    def_targets = data.get("defaultTargets")
    if def_targets is not None:
        if not isinstance(def_targets, list) or not all(isinstance(t, str) and t.strip() for t in def_targets):
            findings.append(_err("meta_scripts_unparseable_lake_target", "lakefile.toml", "defaultTargets must be a list of non-empty strings"))
        else:
            for dt in def_targets:
                if is_scripts_module_name(dt):
                    findings.append(_err("meta_scripts_in_lake_target", "lakefile.toml", f"defaultTargets includes scripts target {dt!r}"))

    for bad_key in _FORBIDDEN_TOML_SECTIONS:
        if bad_key in data:
            findings.append(_err("meta_scripts_in_lake_target", "lakefile.toml", f"Lake manifest declares '{bad_key}' section; refusing meta-script exemption"))

    for _, req in _collect_toml_nested_entries(data.get("require"), "require", findings, is_require=True):
        if "path" in req and req["path"] is not None:
            resolved, touches = _resolve_subdir_safe(repo_root, req["path"], repo_root)
            if resolved is None:
                findings.append(_err("invalid_lake_srcdir", "lakefile.toml", f"Unsafe require path {req['path']!r}"))
            elif touches:
                findings.append(_err("meta_scripts_in_lake_target", "lakefile.toml", f"Lake require path {req['path']!r} resolves into scripts/"))
        if "git" in req and req["git"] is not None:
            git_err = validate_git_require_url(req["git"])
            if git_err:
                code = "meta_scripts_in_lake_target" if isinstance(req["git"], str) and "scripts" in req["git"].lower() else "invalid_lake_srcdir"
                findings.append(_err(code, "lakefile.toml", git_err))
        if "subDir" in req and req["subDir"] is not None:
            sub_code, sub_msg = validate_git_require_subdir(req["subDir"])
            if sub_code and sub_msg:
                findings.append(_err(sub_code, "lakefile.toml", sub_msg))
        req_opts = req.get("options")
        if req_opts is not None:
            if not isinstance(req_opts, dict):
                findings.append(_err("meta_scripts_unsafe_lake_config", "lakefile.toml", "require.options must be a TOML table"))
            else:
                for ok_k, ok_v in req_opts.items():
                    if isinstance(ok_v, dict) or (isinstance(ok_v, str) and "scripts" in ok_v.lower()):
                        findings.append(
                            _err(
                                "meta_scripts_unsafe_lake_config",
                                "lakefile.toml",
                                f"Unsafe require.options.{ok_k} value rejected under meta-script isolation (fail-closed)",
                            )
                        )

    for name, entry in _collect_toml_nested_entries(data.get("lean_lib"), "lean_lib", findings):
        if not isinstance(name, str) or not (
            _IDENT_RE.fullmatch(name.strip()) or _EXE_NAME_RE.fullmatch(name.strip())
        ):
            findings.append(_err("meta_scripts_unparseable_lake_target", "lakefile.toml", f"Invalid lean_lib name {name!r}"))
            continue
        lib_name = name.strip()
        if is_scripts_module_name(lib_name):
            findings.append(_err("meta_scripts_in_lake_target", "lakefile.toml", f"lean_lib {lib_name!r} targets scripts/"))
        validate_lake_toml_build_config(entry, f"lean_lib {lib_name!r}", "lakefile.toml", findings)
        if entry.get("srcDir") is not None:
            resolved, touches = _resolve_subdir_safe(pkg_root, entry["srcDir"], repo_root)
            if resolved is None:
                findings.append(_err("invalid_lake_srcdir", "lakefile.toml", f"Unsafe lean_lib {lib_name!r} srcDir {entry['srcDir']!r}"))
            elif touches:
                findings.append(_err("meta_scripts_in_lake_target", "lakefile.toml", f"lean_lib {lib_name!r} srcDir resolves into scripts/"))
        roots = entry.get("roots")
        if roots is not None:
            if not isinstance(roots, list) or not all(isinstance(r, str) and _IDENT_RE.fullmatch(r.strip()) for r in roots):
                findings.append(_err("meta_scripts_unparseable_lake_target", "lakefile.toml", f"Invalid lean_lib {lib_name!r} roots"))
            else:
                for r in roots:
                    if is_scripts_module_name(r):
                        findings.append(_err("meta_scripts_in_lake_target", "lakefile.toml", f"lean_lib {lib_name!r} root {r!r} targets scripts/"))
        globs = entry.get("globs")
        if globs is not None:
            if not isinstance(globs, list) or not all(isinstance(g, str) and _TOML_GLOB_RE.fullmatch(g.strip()) for g in globs):
                findings.append(_err("meta_scripts_unparseable_lake_target", "lakefile.toml", f"Unsafe or unparseable lean_lib {lib_name!r} globs"))
            else:
                for g in globs:
                    if is_scripts_module_name(g.rstrip("+*.")):
                        findings.append(_err("meta_scripts_in_lake_target", "lakefile.toml", f"lean_lib {lib_name!r} glob {g!r} targets scripts/"))
        for dep_key in ("extraDepTargets", "needs"):
            dep_val = entry.get(dep_key)
            if dep_val is not None:
                if not isinstance(dep_val, list) or not all(isinstance(t, str) and t.strip() for t in dep_val):
                    findings.append(_err("meta_scripts_unparseable_lake_target", "lakefile.toml", f"Invalid lean_lib {lib_name!r} {dep_key}"))
                else:
                    for dt in dep_val:
                        extra_dep_refs.append((f"lean_lib {lib_name!r}.{dep_key}", dt.strip()))
        if lib_name not in libs:
            libs.append(lib_name)

    for name, entry in _collect_toml_nested_entries(data.get("lean_exe"), "lean_exe", findings):
        if name is not None:
            if not isinstance(name, str) or not (
                _IDENT_RE.fullmatch(name.strip()) or _EXE_NAME_RE.fullmatch(name.strip())
            ):
                findings.append(_err("meta_scripts_unparseable_lake_target", "lakefile.toml", f"Invalid lean_exe name {name!r}"))
            elif is_scripts_module_name(name):
                findings.append(_err("meta_scripts_in_lake_target", "lakefile.toml", f"lean_exe name {name!r} targets scripts/"))
            else:
                exes.append(name.strip())
        validate_lake_toml_build_config(entry, f"lean_exe {name!r}", "lakefile.toml", findings)
        root_val = entry.get("root")
        if root_val is not None:
            if not isinstance(root_val, str) or not _IDENT_RE.fullmatch(root_val.strip()):
                findings.append(_err("meta_scripts_unparseable_lake_target", "lakefile.toml", f"Invalid lean_exe root {root_val!r}"))
            elif is_scripts_module_name(root_val):
                findings.append(_err("meta_scripts_in_lake_target", "lakefile.toml", f"lean_exe root {root_val!r} targets scripts/"))
        if entry.get("srcDir") is not None:
            resolved, touches = _resolve_subdir_safe(pkg_root, entry["srcDir"], repo_root)
            if resolved is None:
                findings.append(_err("invalid_lake_srcdir", "lakefile.toml", f"Unsafe lean_exe srcDir {entry['srcDir']!r}"))
            elif touches:
                findings.append(_err("meta_scripts_in_lake_target", "lakefile.toml", "lean_exe srcDir resolves into scripts/"))
        for dep_key in ("extraDepTargets", "needs"):
            dep_val = entry.get(dep_key)
            if dep_val is not None:
                if not isinstance(dep_val, list) or not all(isinstance(t, str) and t.strip() for t in dep_val):
                    findings.append(_err("meta_scripts_unparseable_lake_target", "lakefile.toml", f"Invalid lean_exe {name!r} {dep_key}"))
                else:
                    for dt in dep_val:
                        extra_dep_refs.append((f"lean_exe {name!r}.{dep_key}", dt.strip()))

    known_targets = set(libs) | set(exes)
    if isinstance(def_targets, list):
        for dt in def_targets:
            if isinstance(dt, str) and dt.strip() and not is_scripts_module_name(dt):
                dt_clean = dt.strip()
                if known_targets and not any(
                    dt_clean == t or dt_clean.startswith(t + ".") for t in known_targets
                ):
                    findings.append(
                        _err(
                            "meta_scripts_in_lake_target",
                            "lakefile.toml",
                            f"defaultTargets entry {dt_clean!r} is outside declared lean_lib/lean_exe targets (fail-closed)",
                        )
                    )

    _validate_extra_deps_against_libs(extra_dep_refs, libs, "lakefile.toml", findings)
    return libs, pkg_name, findings


def verify_meta_scripts_isolation(
    repo_dir: Path,
    lean_files: list[Path],
    non_script_imports_by_rel: list[tuple[str, list[tuple[int, str]]]],
    *,
    lex_fn: Callable[..., Any],
    imports_fn: Callable[[str], list[tuple[int, str]]],
    internal_symlink_dirs: list[Path] | tuple[Path, ...] = (),
) -> MetaScriptIsolationResult:
    """Verify the fail-closed non-library `scripts/*.lean` isolation contract."""
    repo_root = repo_dir.resolve()
    findings: list[dict[str, Any]] = []

    scripts_dir = repo_root / "scripts"
    if scripts_dir.is_symlink():
        findings.append(_err("meta_script_symlink_rejected", "scripts", "Symlinked scripts/ directory is rejected under meta-script isolation"))

    for sym_dir in internal_symlink_dirs:
        try:
            rel_sym = sym_dir.relative_to(repo_root).as_posix()
        except ValueError:
            rel_sym = sym_dir.name
        findings.append(
            _err(
                "meta_script_symlink_rejected",
                rel_sym,
                f"Symlinked directory {rel_sym!r} inside repository is rejected under meta-script isolation (fail-closed)",
            )
        )

    candidate_scripts: set[str] = set()
    for lf in lean_files:
        rel = lf.relative_to(repo_root)
        rel_posix = rel.as_posix()
        has_parent_symlink = any(
            (repo_root / Path(*rel.parts[:idx])).is_symlink()
            for idx in range(1, len(rel.parts))
        )
        if is_eligible_meta_script_rel(rel_posix):
            if lf.is_symlink() or has_parent_symlink:
                findings.append(_err("meta_script_symlink_rejected", rel_posix, f"Symlinked meta script {rel_posix!r} is rejected (fail-closed)"))
            else:
                candidate_scripts.add(rel_posix)
        else:
            try:
                resolved_rel = lf.resolve(strict=True).relative_to(repo_root)
                if is_scripts_rel_path(resolved_rel) and not is_scripts_rel_path(rel):
                    findings.append(_err("meta_script_symlink_rejected", rel_posix, f"Non-script file {rel_posix!r} resolves into scripts/ (fail-closed)"))
            except (OSError, RuntimeError, ValueError):
                findings.append(_err("meta_script_symlink_rejected", rel_posix, f"Unable to safely resolve non-script file {rel_posix!r} inside repo root (fail-closed)"))

    lake_lean = repo_root / "lakefile.lean"
    lake_toml = repo_root / "lakefile.toml"
    has_lean = lake_lean.is_symlink() or lake_lean.is_file()
    has_toml = lake_toml.is_symlink() or lake_toml.is_file()
    if not has_lean and not has_toml:
        findings.append(_err("meta_scripts_missing_lakefile", ".", "Cannot isolate scripts/*.lean without lakefile.toml or lakefile.lean (fail-closed)"))
        return MetaScriptIsolationResult(False, (), frozenset(), tuple(findings))

    active_libs: list[str] = []
    active_pkg: str | None = None
    if has_lean:
        lean_libs, lean_pkg, lean_errs = inspect_lakefile_lean(
            lake_lean,
            repo_root,
            lex_fn=lex_fn,
            imports_fn=imports_fn,
            is_within_root_fn=is_within_root,
            is_scripts_mod_fn=is_scripts_module_name,
            resolve_subdir_fn=_resolve_subdir_safe,
            validate_extra_deps_fn=_validate_extra_deps_against_libs,
        )
        findings.extend(lean_errs)
        active_libs = lean_libs
        active_pkg = lean_pkg
    if has_toml:
        toml_libs, toml_pkg, toml_errs = _inspect_lakefile_toml(lake_toml, repo_root)
        findings.extend(toml_errs)
        if not has_lean:
            active_libs = toml_libs
            active_pkg = toml_pkg

    if not active_libs:
        findings.append(_err("meta_scripts_no_library_targets", ".", "Lake manifest declares zero lean_lib targets; cannot isolate scripts/*.lean (fail-closed)"))

    for rel_posix, imp_entries in non_script_imports_by_rel:
        for line_no, mod in imp_entries:
            if is_scripts_module_name(mod):
                findings.append(
                    _err(
                        "meta_script_imported_by_library",
                        rel_posix,
                        f"Non-script file {rel_posix!r} imports scripts module {mod!r}; meta-script isolation rejected (fail-closed)",
                        line=line_no,
                    )
                )

    ok = not findings
    return MetaScriptIsolationResult(
        ok=ok,
        declared_libraries=tuple(active_libs),
        isolated_scripts=frozenset(candidate_scripts) if ok else frozenset(),
        findings=tuple(findings),
        package_name=active_pkg,
    )


def validate_library_build_targets(
    explicit_targets: list[str] | None,
    declared_libraries: list[str] | tuple[str, ...],
    *,
    package_name: str | None = None,
) -> tuple[list[str], list[dict[str, Any]]]:
    """Resolve `lake build` targets strictly within declared `lean_lib` targets when isolating meta scripts."""
    libs = list(declared_libraries)
    if not libs:
        return [], [_err("meta_scripts_no_library_targets", ".", "No declared lean_lib targets available for isolated lake build (fail-closed)")]
    if explicit_targets is None:
        return libs, []
    if not explicit_targets:
        return [], [_err("meta_scripts_non_library_build_target", ".", "Empty lake build target list would build non-library targets (fail-closed)")]

    findings: list[dict[str, Any]] = []
    lib_set = set(libs)
    for raw_t in explicit_targets:
        if ":" in raw_t:
            main_part, facet = raw_t.split(":", 1)
            if facet not in ALLOWED_SAFE_LIBRARY_FACETS:
                findings.append(
                    _err(
                        "meta_scripts_non_library_build_target",
                        ".",
                        f"Disallowed Lake build facet {facet!r} in target {raw_t!r}; allowed facets: {sorted(ALLOWED_SAFE_LIBRARY_FACETS)} (fail-closed)",
                    )
                )
                continue
        else:
            main_part = raw_t
        if "/" in main_part:
            pkg_part, mod_part = main_part.split("/", 1)
            if not package_name or pkg_part != package_name:
                findings.append(
                    _err(
                        "meta_scripts_non_library_build_target",
                        ".",
                        f"Build target {raw_t!r} references external or mismatched package {pkg_part!r} (expected {package_name!r}; fail-closed)",
                    )
                )
                continue
        else:
            mod_part = main_part
        if is_scripts_module_name(mod_part):
            findings.append(_err("meta_scripts_in_build_target", ".", f"Refusing to build scripts target {raw_t!r} under meta-script isolation"))
            continue
        if not (_IDENT_RE.fullmatch(mod_part) or _EXE_NAME_RE.fullmatch(mod_part)):
            findings.append(
                _err(
                    "meta_scripts_non_library_build_target",
                    ".",
                    f"Invalid Lake build target module {raw_t!r} (fail-closed)",
                )
            )
            continue
        if not any(mod_part == lib or mod_part.startswith(lib + ".") for lib in lib_set):
            findings.append(
                _err(
                    "meta_scripts_non_library_build_target",
                    ".",
                    f"Build target {raw_t!r} is outside declared Lake library targets {libs} (fail-closed)",
                )
            )
    return ([] if findings else list(explicit_targets)), findings
