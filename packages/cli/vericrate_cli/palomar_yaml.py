"""Fail-closed Palomar `formalization.yaml` validator (v0.4 + legacy compatibility)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .lean_common import (
    ALLOWED_STANDARD_AXIOMS,
    IGNORED_LEAN_DIRS,
    LEAN_IDENT_FULL_RE,
    WINDOWS_DRIVE_RE,
    find_hidden_or_control_char,
    is_within_root,
)
from .yaml_lite import parse_yaml_lite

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

PALOMAR_V04_VERSION = "v0.4"

PALOMAR_V04_SOURCE_RELATIONSHIPS: frozenset[str] = frozenset(
    {"formalizes", "adapts", "independently-proves", "background", "other"}
)
PALOMAR_V04_AUTHOR_ENDORSEMENTS: frozenset[str] = frozenset(
    {"participated", "endorsed", "no-response", "not-contacted", "declined", "n/a", "other"}
)
PALOMAR_V04_RELATED_RELATIONSHIPS: frozenset[str] = frozenset(
    {"builds-on", "adapts", "independent", "supersedes", "other"}
)
PALOMAR_V04_REPOSITORY_ROLES: frozenset[str] = frozenset(
    {"substantive-development", "thin-wrapper"}
)
PALOMAR_V04_AUTOMATION_METHODS: frozenset[str] = frozenset(
    {"manual", "copilot", "agent", "autonomous", "other"}
)
PALOMAR_V04_REVIEW_STATUSES: frozenset[str] = frozenset(
    {"unchecked", "agent-reviewed", "self-assessed", "peer-reviewed", "author-verified", "other"}
)
PALOMAR_V04_ALIGNMENT_STATUSES: frozenset[str] = frozenset(
    {
        "proved",
        "proved-conditionally",
        "partial",
        "in-progress",
        "stated-only",
        "open",
        "counterexample",
    }
)

_V04_STRUCTURAL_KEYS: frozenset[str] = frozenset(
    {
        "project",
        "sources",
        "status",
        "automation",
        "review",
        "alignment",
        "main_results",
        "related_formalizations",
    }
)
_V04_DICT_STRUCTURAL_KEYS: frozenset[str] = frozenset({"repository", "classification"})
_PLACEHOLDER_EXACT: frozenset[str] = frozenset(
    {"tbd", "todo", "xxx", "placeholder", "none", "null", "n/a"}
)
_WINDOWS_DRIVE_RE = WINDOWS_DRIVE_RE
_LEAN_DECL_IDENT_RE = LEAN_IDENT_FULL_RE


def _err_item(code: str, rel: str, message: str, line: int = 1) -> dict[str, Any]:
    return {"severity": "error", "code": code, "file": rel, "line": line, "message": message}


def _has_inline_ws_control(val: str) -> bool:
    return any(ch in ("\n", "\r", "\t") for ch in val)


def _scan_decoded_unicode(obj: Any, rel: str, findings: list[dict[str, Any]], path: str = "$") -> None:
    """Recursively reject hidden Unicode/control chars in decoded YAML keys and string values."""
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                bad = find_hidden_or_control_char(k, allow_whitespace=False, allow_leading_bom=False)
                if bad is not None:
                    findings.append(
                        _err_item(
                            "formalization_yaml_hidden_unicode",
                            rel,
                            f"Decoded YAML key at {path} contains hidden or disallowed Unicode/control char U+{bad[1]:04X} (fail-closed)",
                        )
                    )
            _scan_decoded_unicode(v, rel, findings, f"{path}.{k}")
    elif isinstance(obj, list):
        for idx, item in enumerate(obj):
            _scan_decoded_unicode(item, rel, findings, f"{path}[{idx}]")
    elif isinstance(obj, str):
        bad = find_hidden_or_control_char(obj, allow_whitespace=True, allow_leading_bom=False)
        if bad is not None:
            findings.append(
                _err_item(
                    "formalization_yaml_hidden_unicode",
                    rel,
                    f"Decoded YAML string at {path} contains hidden or disallowed Unicode/control char U+{bad[1]:04X} (fail-closed)",
                )
            )


def _is_nonempty_real_str(val: Any, *, allow_multiline: bool = True) -> bool:
    if not isinstance(val, str):
        return False
    if not allow_multiline and _has_inline_ws_control(val):
        return False
    stripped = val.strip()
    if not stripped:
        return False
    low = stripped.lower()
    return not (low.startswith("template:") or low in _PLACEHOLDER_EXACT)


def _is_exact_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _validate_person_list(
    raw: Any, field_name: str, rel: str, findings: list[dict[str, Any]], *, required: bool
) -> None:
    if raw is None:
        if required:
            findings.append(
                _err_item(
                    "formalization_yaml_missing_field",
                    rel,
                    f"formalization.yaml v0.4 requires non-empty '{field_name}' list",
                )
            )
        return
    if not isinstance(raw, list) or (required and not raw):
        findings.append(
            _err_item(
                "formalization_yaml_invalid_field",
                rel,
                f"formalization.yaml v0.4 '{field_name}' must be a non-empty list",
            )
        )
        return
    for idx, entry in enumerate(raw):
        ok_item = _is_nonempty_real_str(entry) or (
            isinstance(entry, dict) and _is_nonempty_real_str(entry.get("name"))
        )
        if not ok_item:
            findings.append(
                _err_item(
                    "formalization_yaml_invalid_field",
                    rel,
                    f"formalization.yaml v0.4 '{field_name}[{idx}]' must be a non-placeholder string or mapping with non-empty 'name'",
                )
            )


def _validate_safe_lean_relpath(
    raw: Any,
    field_name: str,
    rel: str,
    repo_dir: Path,
    findings: list[dict[str, Any]],
    *,
    require_exists: bool,
) -> None:
    if not _is_nonempty_real_str(raw, allow_multiline=False):
        findings.append(
            _err_item(
                "formalization_yaml_invalid_field",
                rel,
                f"formalization.yaml v0.4 '{field_name}' must be a non-empty single-line relative .lean path",
            )
        )
        return
    norm = str(raw).strip().replace("\\", "/")
    parts = [p for p in norm.split("/") if p]
    if (
        norm.startswith("/")
        or _WINDOWS_DRIVE_RE.match(norm)
        or "." in parts
        or ".." in parts
        or any(p in IGNORED_LEAN_DIRS for p in parts)
        or not norm.endswith(".lean")
        or (parts and parts[0].lower() == "scripts")
    ):
        findings.append(
            _err_item(
                "formalization_yaml_invalid_path",
                rel,
                f"formalization.yaml v0.4 '{field_name}' must be a safe non-script repo-relative .lean path, got {raw!r}",
            )
        )
        return
    if require_exists:
        target = repo_dir / norm
        has_symlink_component = target.is_symlink() or any(
            (repo_dir / Path(*parts[:idx])).is_symlink() for idx in range(1, len(parts))
        )
        if has_symlink_component and not is_within_root(target, repo_dir):
            findings.append(
                _err_item(
                    "symlink_escape",
                    rel,
                    f"formalization.yaml v0.4 '{field_name}' ({norm!r}) escapes repository root via symlink",
                )
            )
            return
        if not is_within_root(target, repo_dir) or not target.is_file():
            findings.append(
                _err_item(
                    "formalization_yaml_missing_file",
                    rel,
                    f"formalization.yaml v0.4 '{field_name}' references missing Lean file {norm!r}",
                )
            )
            return
        try:
            resolved_rel = target.resolve(strict=True).relative_to(repo_dir.resolve())
            if any(p in IGNORED_LEAN_DIRS for p in resolved_rel.parts) or (
                resolved_rel.parts and resolved_rel.parts[0].lower() == "scripts"
            ):
                findings.append(
                    _err_item(
                        "formalization_yaml_invalid_path",
                        rel,
                        f"formalization.yaml v0.4 '{field_name}' ({norm!r}) resolves into non-library scripts/ or ignored directory",
                    )
                )
        except (OSError, RuntimeError, ValueError) as exc:
            findings.append(
                _err_item(
                    "formalization_yaml_invalid_path",
                    rel,
                    f"formalization.yaml v0.4 '{field_name}' ({norm!r}) could not be safely resolved inside repository root: {exc}",
                )
            )


def _validate_axioms_list(
    raw: Any, field_name: str, rel: str, findings: list[dict[str, Any]]
) -> None:
    if raw is None:
        return
    if not isinstance(raw, list):
        findings.append(
            _err_item(
                "formalization_yaml_invalid_field",
                rel,
                f"formalization.yaml v0.4 '{field_name}' must be a list of axiom names",
            )
        )
        return
    for idx, ax in enumerate(raw):
        if not isinstance(ax, str) or _has_inline_ws_control(ax) or not ax.strip():
            findings.append(
                _err_item(
                    "formalization_yaml_invalid_field",
                    rel,
                    f"formalization.yaml v0.4 '{field_name}[{idx}]' must be a non-empty single-line string",
                )
            )
        elif ax.strip() not in ALLOWED_STANDARD_AXIOMS:
            findings.append(
                _err_item(
                    "formalization_yaml_disallowed_axiom",
                    rel,
                    f"formalization.yaml v0.4 '{field_name}[{idx}]' declares non-standard axiom {ax!r}; allowed: {sorted(ALLOWED_STANDARD_AXIOMS)}",
                )
            )


def _validate_zero_sorry(
    raw: Any, field_name: str, rel: str, findings: list[dict[str, Any]], *, required: bool
) -> None:
    if raw is None:
        if required:
            findings.append(
                _err_item(
                    "formalization_yaml_missing_field",
                    rel,
                    f"formalization.yaml requires '{field_name}: 0'",
                )
            )
        return
    if not _is_exact_int(raw):
        findings.append(
            _err_item(
                "formalization_yaml_invalid_field",
                rel,
                f"formalization.yaml '{field_name}' must be an exact integer (0), got {raw!r}",
            )
        )
    elif raw != 0:
        findings.append(
            _err_item(
                "formalization_yaml_nonzero_sorry",
                rel,
                f"formalization.yaml '{field_name}' must be 0, got {raw}",
            )
        )


def _validate_legacy_formalization_yaml(data: dict[str, Any], rel: str) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    has_identity = any(
        isinstance(data.get(k), str) and bool(str(data.get(k)).strip())
        for k in ("id", "name", "title", "theorem")
    )
    if not has_identity:
        findings.append(
            _err_item(
                "formalization_yaml_missing_field",
                rel,
                "formalization.yaml must specify at least one of: id, name, title, theorem",
            )
        )

    rel_val = data.get("relationship")
    if rel_val is None:
        findings.append(
            _err_item(
                "formalization_yaml_missing_relationship",
                rel,
                "formalization.yaml is missing required 'relationship' field",
            )
        )
    elif (
        not isinstance(rel_val, str)
        or _has_inline_ws_control(rel_val)
        or rel_val.strip().lower() not in VALID_PALOMAR_RELATIONSHIPS
    ):
        findings.append(
            _err_item(
                "formalization_yaml_invalid_relationship",
                rel,
                f"Invalid relationship {rel_val!r}; allowed values: {sorted(VALID_PALOMAR_RELATIONSHIPS)}",
            )
        )

    if "sorry_count" in data and data["sorry_count"] is not None:
        _validate_zero_sorry(data["sorry_count"], "sorry_count", rel, findings, required=False)
    return findings


def _validate_v04_formalization_yaml(
    data: dict[str, Any], rel: str, repo_dir: Path, *, check_files: bool = True
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []

    def _err(code: str, msg: str) -> None:
        findings.append(_err_item(code, rel, msg))

    if "version" not in data:
        _err("formalization_yaml_missing_version", 'formalization.yaml v0.4 requires explicit version: "v0.4"')
    elif data["version"] != PALOMAR_V04_VERSION:
        _err(
            "formalization_yaml_unsupported_version",
            f"Unsupported formalization.yaml version {data['version']!r}; expected {PALOMAR_V04_VERSION!r}",
        )

    is_thin_wrapper = False
    repo_meta = data.get("repository")
    if repo_meta is not None:
        if not isinstance(repo_meta, dict):
            _err("formalization_yaml_invalid_field", "formalization.yaml v0.4 'repository' must be a mapping")
        else:
            role = repo_meta.get("role")
            if role is not None:
                if not isinstance(role, str) or role not in PALOMAR_V04_REPOSITORY_ROLES:
                    _err(
                        "formalization_yaml_invalid_vocabulary",
                        f"Invalid repository.role {role!r}; allowed: {sorted(PALOMAR_V04_REPOSITORY_ROLES)}",
                    )
                elif role == "thin-wrapper":
                    is_thin_wrapper = True
            sub_f = repo_meta.get("substantive_formalization")
            if is_thin_wrapper:
                if not isinstance(sub_f, dict) or not _is_nonempty_real_str(sub_f.get("id"), allow_multiline=False):
                    _err(
                        "formalization_yaml_missing_field",
                        "repository.role 'thin-wrapper' requires repository.substantive_formalization.id",
                    )
            elif role == "substantive-development" and sub_f is not None:
                _err(
                    "formalization_yaml_invalid_field",
                    "repository.role 'substantive-development' must not declare substantive_formalization",
                )

    require_local_files = check_files and not is_thin_wrapper

    proj = data.get("project")
    if not isinstance(proj, dict):
        _err("formalization_yaml_missing_field", "formalization.yaml v0.4 requires 'project' mapping")
    else:
        if not _is_nonempty_real_str(proj.get("name"), allow_multiline=False):
            _err("formalization_yaml_missing_field", "formalization.yaml v0.4 requires non-placeholder 'project.name'")
        if not _is_nonempty_real_str(proj.get("license"), allow_multiline=False):
            _err("formalization_yaml_missing_field", "formalization.yaml v0.4 requires non-placeholder 'project.license'")
        if "description" in proj and not _is_nonempty_real_str(proj.get("description")):
            _err("formalization_yaml_invalid_field", "formalization.yaml v0.4 'project.description' cannot be empty/placeholder")
        _validate_person_list(proj.get("authors"), "project.authors", rel, findings, required=True)
        _validate_person_list(
            proj.get("responsible_maintainers"), "project.responsible_maintainers", rel, findings, required=False
        )

    sources = data.get("sources")
    if not isinstance(sources, list) or not sources:
        _err("formalization_yaml_missing_field", "formalization.yaml v0.4 requires non-empty 'sources' list")
    else:
        for idx, src in enumerate(sources):
            if not isinstance(src, dict):
                _err("formalization_yaml_invalid_field", f"formalization.yaml v0.4 'sources[{idx}]' must be a mapping")
                continue
            if not _is_nonempty_real_str(src.get("title")):
                _err("formalization_yaml_missing_field", f"formalization.yaml v0.4 'sources[{idx}].title' is required")
            s_rel = src.get("relationship")
            if s_rel is None:
                _err("formalization_yaml_missing_relationship", f"formalization.yaml v0.4 'sources[{idx}].relationship' is required")
            elif not isinstance(s_rel, str) or s_rel not in PALOMAR_V04_SOURCE_RELATIONSHIPS:
                _err(
                    "formalization_yaml_invalid_relationship",
                    f"Invalid sources[{idx}].relationship {s_rel!r}; allowed: {sorted(PALOMAR_V04_SOURCE_RELATIONSHIPS)}",
                )
            end_val = src.get("author_endorsement")
            if end_val is not None and (not isinstance(end_val, str) or end_val not in PALOMAR_V04_AUTHOR_ENDORSEMENTS):
                _err(
                    "formalization_yaml_invalid_vocabulary",
                    f"Invalid sources[{idx}].author_endorsement {end_val!r}; allowed: {sorted(PALOMAR_V04_AUTHOR_ENDORSEMENTS)}",
                )
            if "authors" in src:
                _validate_person_list(src.get("authors"), f"sources[{idx}].authors", rel, findings, required=False)

    related = data.get("related_formalizations")
    if related is not None:
        if not isinstance(related, list):
            _err("formalization_yaml_invalid_field", "formalization.yaml v0.4 'related_formalizations' must be a list")
        else:
            for idx, item in enumerate(related):
                if not isinstance(item, dict) or not _is_nonempty_real_str(item.get("id"), allow_multiline=False):
                    _err(
                        "formalization_yaml_invalid_field",
                        f"formalization.yaml v0.4 'related_formalizations[{idx}]' must be a mapping with non-empty 'id'",
                    )
                    continue
                r_rel = item.get("relationship")
                if r_rel is not None and (not isinstance(r_rel, str) or r_rel not in PALOMAR_V04_RELATED_RELATIONSHIPS):
                    _err(
                        "formalization_yaml_invalid_vocabulary",
                        f"Invalid related_formalizations[{idx}].relationship {r_rel!r}; allowed: {sorted(PALOMAR_V04_RELATED_RELATIONSHIPS)}",
                    )

    if "sorry_count" in data:
        _validate_zero_sorry(data.get("sorry_count"), "sorry_count", rel, findings, required=False)

    classification = data.get("classification")
    if classification is not None:
        if not isinstance(classification, dict):
            _err("formalization_yaml_invalid_field", "formalization.yaml v0.4 'classification' must be a mapping")
        else:
            for ckey in ("arxiv", "msc2020"):
                cval = classification.get(ckey)
                if cval is not None and (
                    not isinstance(cval, list) or not all(_is_nonempty_real_str(x) for x in cval)
                ):
                    _err(
                        "formalization_yaml_invalid_field",
                        f"formalization.yaml v0.4 'classification.{ckey}' must be a list of non-placeholder strings",
                    )

    status = data.get("status")
    if not isinstance(status, dict):
        _err("formalization_yaml_missing_field", "formalization.yaml v0.4 requires 'status' mapping with sorry_count: 0 and main_results[]")
    else:
        _validate_zero_sorry(status.get("sorry_count"), "status.sorry_count", rel, findings, required=True)
        _validate_zero_sorry(status.get("sorry_in_definitions"), "status.sorry_in_definitions", rel, findings, required=False)
        _validate_axioms_list(status.get("axioms"), "status.axioms", rel, findings)

        main_results = status.get("main_results")
        if not isinstance(main_results, list) or not main_results:
            _err("formalization_yaml_missing_field", "formalization.yaml v0.4 requires non-empty 'status.main_results' list")
        else:
            for idx, mr in enumerate(main_results):
                if not isinstance(mr, dict):
                    _err("formalization_yaml_invalid_field", f"formalization.yaml v0.4 'status.main_results[{idx}]' must be a mapping")
                    continue
                decl = mr.get("declaration")
                if not _is_nonempty_real_str(decl, allow_multiline=False) or not _LEAN_DECL_IDENT_RE.fullmatch(str(decl).strip()):
                    _err(
                        "formalization_yaml_invalid_field",
                        f"formalization.yaml v0.4 'status.main_results[{idx}].declaration' must be a valid Lean declaration name, got {decl!r}",
                    )
                _validate_safe_lean_relpath(
                    mr.get("file"), f"status.main_results[{idx}].file", rel, repo_dir, findings, require_exists=require_local_files
                )
                _validate_zero_sorry(mr.get("sorry_count"), f"status.main_results[{idx}].sorry_count", rel, findings, required=False)
                _validate_axioms_list(mr.get("axioms"), f"status.main_results[{idx}].axioms", rel, findings)

    auto = data.get("automation")
    if not isinstance(auto, dict):
        _err("formalization_yaml_missing_field", "formalization.yaml v0.4 requires 'automation' mapping")
    else:
        methods = auto.get("methods")
        if not isinstance(methods, list) or not methods:
            _err("formalization_yaml_missing_field", "formalization.yaml v0.4 requires non-empty 'automation.methods' list")
        else:
            for idx, item in enumerate(methods):
                if not isinstance(item, dict):
                    _err("formalization_yaml_invalid_field", f"formalization.yaml v0.4 'automation.methods[{idx}]' must be a mapping")
                    continue
                meth = item.get("method")
                if not isinstance(meth, str) or meth not in PALOMAR_V04_AUTOMATION_METHODS:
                    _err(
                        "formalization_yaml_invalid_vocabulary",
                        f"Invalid automation.methods[{idx}].method {meth!r}; allowed: {sorted(PALOMAR_V04_AUTOMATION_METHODS)}",
                    )

    review = data.get("review")
    if not isinstance(review, dict):
        _err("formalization_yaml_missing_field", "formalization.yaml v0.4 requires 'review' mapping")
    else:
        r_status = review.get("status")
        if not isinstance(r_status, str) or r_status not in PALOMAR_V04_REVIEW_STATUSES:
            _err(
                "formalization_yaml_invalid_vocabulary",
                f"Invalid review.status {r_status!r}; allowed: {sorted(PALOMAR_V04_REVIEW_STATUSES)}",
            )
        if "reviewers" in review:
            _validate_person_list(review.get("reviewers"), "review.reviewers", rel, findings, required=False)

    alignment = data.get("alignment")
    if not isinstance(alignment, dict):
        _err("formalization_yaml_missing_field", "formalization.yaml v0.4 requires 'alignment' mapping with statements[]")
    else:
        for opt_file_key in ("statement_file", "master_file"):
            if alignment.get(opt_file_key) is not None:
                _validate_safe_lean_relpath(
                    alignment.get(opt_file_key), f"alignment.{opt_file_key}", rel, repo_dir, findings, require_exists=require_local_files
                )
        stmts = alignment.get("statements")
        if not isinstance(stmts, list) or not stmts:
            _err("formalization_yaml_missing_field", "formalization.yaml v0.4 requires non-empty 'alignment.statements' list")
        else:
            for idx, st in enumerate(stmts):
                if not isinstance(st, dict):
                    _err("formalization_yaml_invalid_field", f"formalization.yaml v0.4 'alignment.statements[{idx}]' must be a mapping")
                    continue
                if not _is_nonempty_real_str(st.get("source")):
                    _err("formalization_yaml_missing_field", f"formalization.yaml v0.4 'alignment.statements[{idx}].source' is required")
                st_status = st.get("status")
                if not isinstance(st_status, str) or st_status not in PALOMAR_V04_ALIGNMENT_STATUSES:
                    _err(
                        "formalization_yaml_invalid_vocabulary",
                        f"Invalid alignment.statements[{idx}].status {st_status!r}; allowed: {sorted(PALOMAR_V04_ALIGNMENT_STATUSES)}",
                    )
                lean_ref = st.get("lean")
                lean_ok = (
                    _is_nonempty_real_str(lean_ref, allow_multiline=False)
                    or (
                        isinstance(lean_ref, list)
                        and bool(lean_ref)
                        and all(_is_nonempty_real_str(x, allow_multiline=False) for x in lean_ref)
                    )
                    or (lean_ref is None and st_status == "open")
                )
                if not lean_ok:
                    _err("formalization_yaml_missing_field", f"formalization.yaml v0.4 'alignment.statements[{idx}].lean' is required")
                mod_val = st.get("module")
                if mod_val is not None:
                    if isinstance(mod_val, str) and mod_val.strip().endswith(".lean"):
                        _validate_safe_lean_relpath(
                            mod_val, f"alignment.statements[{idx}].module", rel, repo_dir, findings, require_exists=require_local_files
                        )
                    elif not _is_nonempty_real_str(mod_val, allow_multiline=False) or not _LEAN_DECL_IDENT_RE.fullmatch(str(mod_val).strip()):
                        _err(
                            "formalization_yaml_invalid_field",
                            f"formalization.yaml v0.4 'alignment.statements[{idx}].module' must be a safe .lean path or Lean module identifier, got {mod_val!r}",
                        )
                    elif str(mod_val).strip().split(".", 1)[0].lower() == "scripts":
                        _err(
                            "formalization_yaml_invalid_path",
                            f"formalization.yaml v0.4 'alignment.statements[{idx}].module' must not reference non-library scripts/ module {mod_val!r}",
                        )

    return findings


def validate_formalization_yaml(
    yaml_path: Path, repo_dir: Path, *, check_files: bool = True
) -> tuple[str | None, list[dict[str, Any]]]:
    """Validate `formalization.yaml` (Palomar v0.4 fail-closed or legacy backward-compatible)."""
    try:
        rel = yaml_path.relative_to(repo_dir).as_posix()
    except ValueError:
        rel = yaml_path.name
    if not is_within_root(yaml_path, repo_dir):
        return None, [_err_item("symlink_escape", rel, f"Symlink {rel!r} escapes repository root (fail-closed)")]
    try:
        raw = yaml_path.read_text(encoding="utf-8-sig")
    except Exception as exc:
        return None, [_err_item("formalization_yaml_parse_error", rel, f"Failed to read formalization.yaml: {exc}")]

    hidden = find_hidden_or_control_char(raw)
    if hidden is not None:
        return None, [
            _err_item(
                "formalization_yaml_hidden_unicode",
                rel,
                f"Hidden or disallowed Unicode/control character U+{hidden[1]:04X} in formalization.yaml (fail-closed)",
                line=hidden[0],
            )
        ]

    try:
        data = parse_yaml_lite(raw, reject_duplicate_keys=True)
    except Exception as exc:
        return None, [_err_item("formalization_yaml_parse_error", rel, f"Failed to parse formalization.yaml: {exc}")]

    if not isinstance(data, dict):
        return None, [_err_item("formalization_yaml_invalid", rel, "formalization.yaml root must be a YAML mapping")]

    decoded_uni_findings: list[dict[str, Any]] = []
    _scan_decoded_unicode(data, rel, decoded_uni_findings)
    if decoded_uni_findings:
        return None, decoded_uni_findings

    if "version" in data:
        if data["version"] == PALOMAR_V04_VERSION:
            return PALOMAR_V04_VERSION, _validate_v04_formalization_yaml(data, rel, repo_dir, check_files=check_files)
        return None, [
            _err_item(
                "formalization_yaml_unsupported_version",
                rel,
                f"Unsupported formalization.yaml version {data['version']!r}; expected {PALOMAR_V04_VERSION!r}",
            )
        ]

    if any(k in data for k in _V04_STRUCTURAL_KEYS) or any(
        isinstance(data.get(k), dict) for k in _V04_DICT_STRUCTURAL_KEYS
    ):
        return PALOMAR_V04_VERSION, _validate_v04_formalization_yaml(data, rel, repo_dir, check_files=check_files)

    return "legacy", _validate_legacy_formalization_yaml(data, rel)
