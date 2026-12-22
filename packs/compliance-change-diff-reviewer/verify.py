"""Deterministic read-only verifier for compliance-change-diff-reviewer (JSON & Markdown)."""

from __future__ import annotations

from datetime import date
import json
import re
import sys
from pathlib import Path
from typing import Any

VALID_TYPES = {"added", "modified", "removed"}
HIGH_IMPACT_DIRECTIONS = {"strictened", "new_obligation", "breaking"}
VALID_DIRECTIONS = HIGH_IMPACT_DIRECTIONS | {"neutral", "relaxed"}

ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
KV_LINE_RE = re.compile(
    r"^\s*(?:[-*+]\s+)?(?:\*{1,2}|_{1,2}|`)?([A-Za-z][A-Za-z0-9 _/-]{1,40})"
    r"(?::(?:\*{1,2}|_{1,2}|`)|(?:\*{1,2}|_{1,2}|`)?:)\s*(.*)$"
)
HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
TABLE_SEP_RE = re.compile(r"^\s*\|?(?:\s*:?-{2,}:?\s*\|)+\s*:?-{2,}:?\s*\|?\s*$")
CHANGE_ID_PREFIX_RE = re.compile(r"^(?:change\s*id\s*:\s*)?([A-Z]{2,10}-\d+[A-Za-z0-9-]*)\b", re.IGNORECASE)

PLACEHOLDER_VALUES = {
    "",
    "-",
    "--",
    "n/a",
    "na",
    "none",
    "null",
    "tbd",
    "tba",
    "todo",
    "unknown",
    "unassigned",
    "missing",
    "(none)",
    "(empty)",
}

INVALID_SIGNOFF_VALUES = PLACEHOLDER_VALUES | {
    "pending",
    "rejected",
    "declined",
    "denied",
    "unsigned",
    "no",
}

DOC_KEY_MAP = {
    "policy name": "policy_name",
    "policy": "policy_name",
    "document": "policy_name",
    "sop": "policy_name",
    "baseline version": "baseline_version",
    "baseline": "baseline_version",
    "from version": "baseline_version",
    "previous version": "baseline_version",
    "target version": "target_version",
    "target": "target_version",
    "to version": "target_version",
    "new version": "target_version",
    "effective date": "effective_date",
    "effective": "effective_date",
}

CHANGE_KEY_MAP = {
    "change id": "change_id",
    "change_id": "change_id",
    "id": "change_id",
    "clause id": "clause_ref",
    "clause_id": "clause_ref",
    "clause ref": "clause_ref",
    "clause_ref": "clause_ref",
    "clause": "clause_ref",
    "section": "clause_ref",
    "section ref": "clause_ref",
    "change type": "change_type",
    "change_type": "change_type",
    "type": "change_type",
    "action": "change_type",
    "before": "before_text",
    "before text": "before_text",
    "before_text": "before_text",
    "previous text": "before_text",
    "old text": "before_text",
    "after": "after_text",
    "after text": "after_text",
    "after_text": "after_text",
    "proposed text": "after_text",
    "new text": "after_text",
    "impact": "impact_direction",
    "direction": "impact_direction",
    "impact direction": "impact_direction",
    "impact_direction": "impact_direction",
    "severity": "impact_direction",
    "affected controls": "affected_controls",
    "affected_controls": "affected_controls",
    "controls": "affected_controls",
    "control ids": "affected_controls",
    "control_ids": "affected_controls",
    "owner": "owner_role",
    "owner role": "owner_role",
    "owner_role": "owner_role",
    "control owner": "owner_role",
    "due date": "remediation_due",
    "due_date": "remediation_due",
    "remediation due": "remediation_due",
    "remediation_due": "remediation_due",
    "deadline": "remediation_due",
    "sign-off": "sign_off",
    "sign off": "sign_off",
    "sign_off": "sign_off",
    "signoff": "sign_off",
    "approval": "sign_off",
    "approver": "sign_off",
    "evidence ref": "evidence_ref",
    "evidence_ref": "evidence_ref",
    "evidence": "evidence_ref",
    "approval ref": "evidence_ref",
    "ticket": "evidence_ref",
}


def _clean_str(val: Any) -> str:
    if val is None:
        return ""
    return str(val).strip()


def _strip_md_inline(val: str) -> str:
    s = val.strip()
    if len(s) >= 2 and s[0] == "`" and s[-1] == "`":
        s = s[1:-1].strip()
    return s


def _is_placeholder(val: str) -> bool:
    return val.strip().casefold() in PLACEHOLDER_VALUES


def _is_invalid_signoff(val: str) -> bool:
    return val.strip().casefold() in INVALID_SIGNOFF_VALUES


def _norm_text(val: str) -> str:
    return " ".join(val.split()).casefold()


def _is_valid_iso_date(val: str) -> bool:
    if not ISO_DATE_RE.fullmatch(val):
        return False
    try:
        date.fromisoformat(val)
    except ValueError:
        return False
    return True


def _normalize_direction(val: Any) -> str:
    raw = _clean_str(val).lower().replace("-", "_").replace(" ", "_")
    while "__" in raw:
        raw = raw.replace("__", "_")
    return raw


def _normalize_change_type(val: Any) -> str:
    return _clean_str(val).lower()


def _split_md_table_row(line: str) -> list[str]:
    stripped = line.strip()
    if stripped.startswith("|"):
        stripped = stripped[1:]
    if stripped.endswith("|"):
        stripped = stripped[:-1]
    return [_strip_md_inline(cell) for cell in stripped.split("|")]


def _normalize_key(raw_key: str) -> str:
    return " ".join(raw_key.strip().lower().split())


def _parse_controls_str(raw: str) -> list[str]:
    cleaned = raw.strip()
    if _is_placeholder(cleaned):
        return []
    parts = re.split(r"[,;]+", cleaned)
    return [_strip_md_inline(p) for p in parts if p.strip()]


def _finalize_md_change(entry: dict[str, Any]) -> dict[str, Any]:
    out = dict(entry)
    heading_id = out.pop("_heading_id", "")
    if not _clean_str(out.get("change_id")) and heading_id:
        out["change_id"] = heading_id
    if isinstance(out.get("affected_controls"), str):
        out["affected_controls"] = _parse_controls_str(out["affected_controls"])
    before = _clean_str(out.get("before_text"))
    after = _clean_str(out.get("after_text"))
    ctype = _normalize_change_type(out.get("change_type"))
    if not ctype:
        before_empty = _is_placeholder(before)
        after_empty = _is_placeholder(after)
        if before_empty and not after_empty:
            out["change_type"] = "added"
        elif not before_empty and after_empty:
            out["change_type"] = "removed"
        elif not before_empty and not after_empty:
            out["change_type"] = "modified"
    return out


def parse_markdown_diff(text: str) -> dict[str, Any]:
    """Parse a Markdown policy change log into the canonical compliance diff structure."""
    data: dict[str, Any] = {
        "policy_name": "",
        "baseline_version": "",
        "target_version": "",
        "changes": [],
        "signoff_matrix": [],
    }
    section = "header"
    current_change: dict[str, Any] | None = None
    last_field: str | None = None
    table_headers: list[str] | None = None
    table_kind: str | None = None

    def flush_change() -> None:
        nonlocal current_change, last_field
        if current_change is not None:
            data["changes"].append(_finalize_md_change(current_change))
            current_change = None
            last_field = None

    lines = text.splitlines()
    for line in lines:
        stripped = line.strip()

        heading_match = HEADING_RE.match(stripped)
        if heading_match:
            hashes, title = heading_match.group(1), heading_match.group(2).strip()
            level = len(hashes)
            title_low = title.lower()
            table_headers = None
            table_kind = None
            last_field = None

            if level == 1:
                if not data["policy_name"]:
                    data["policy_name"] = title
                continue

            if level == 2:
                flush_change()
                if any(tok in title_low for tok in ("sign-off", "sign off", "signoff", "approval matrix")):
                    section = "signoff_matrix"
                elif any(tok in title_low for tok in ("change", "diff", "delta", "revision")):
                    section = "changes"
                else:
                    id_match = CHANGE_ID_PREFIX_RE.match(title)
                    if id_match:
                        section = "changes"
                        current_change = {"_heading_id": id_match.group(1)}
                    else:
                        section = "other"
                continue

            if level >= 3 and section in ("header", "changes"):
                flush_change()
                section = "changes"
                current_change = {}
                id_match = CHANGE_ID_PREFIX_RE.match(title)
                if id_match:
                    current_change["_heading_id"] = id_match.group(1)
                continue

        if not stripped:
            table_headers = None
            table_kind = None
            continue

        # Markdown table handling (for ## Sign-off Matrix or ## Changes tables)
        if stripped.startswith("|") and "|" in stripped[1:]:
            if TABLE_SEP_RE.match(stripped):
                continue
            cells = _split_md_table_row(stripped)
            if table_headers is None:
                norm_cells = [_normalize_key(c) for c in cells]
                if section == "signoff_matrix" or ("role" in norm_cells and "status" in norm_cells):
                    table_headers = norm_cells
                    table_kind = "signoff_matrix"
                    continue
                mapped_cols = [CHANGE_KEY_MAP.get(c, "") for c in norm_cells]
                if "change_id" in mapped_cols or ("before_text" in mapped_cols and "after_text" in mapped_cols):
                    flush_change()
                    table_headers = mapped_cols
                    table_kind = "changes"
                    continue
            else:
                if table_kind == "signoff_matrix":
                    row_obj: dict[str, Any] = {}
                    for col_name, cell_val in zip(table_headers, cells):
                        if col_name in ("role", "owner", "approver"):
                            row_obj["role"] = cell_val
                        elif col_name == "status":
                            row_obj["status"] = cell_val
                        elif col_name in ("evidence ref", "evidence_ref", "evidence", "ticket"):
                            row_obj["evidence_ref"] = cell_val
                    if row_obj:
                        data["signoff_matrix"].append(row_obj)
                    continue
                if table_kind == "changes":
                    ch_obj: dict[str, Any] = {}
                    for col_name, cell_val in zip(table_headers, cells):
                        if col_name:
                            ch_obj[col_name] = cell_val
                    if ch_obj:
                        data["changes"].append(_finalize_md_change(ch_obj))
                    continue

        table_headers = None
        table_kind = None

        kv_match = KV_LINE_RE.match(line)
        if kv_match:
            raw_key = _normalize_key(kv_match.group(1))
            raw_val = _strip_md_inline(kv_match.group(2))

            if section == "signoff_matrix":
                role_label = kv_match.group(1).strip()
                if role_label and raw_key not in ("http", "https"):
                    data["signoff_matrix"].append({"role": role_label, "status": raw_val})
                continue

            if current_change is None and raw_key in DOC_KEY_MAP:
                data[DOC_KEY_MAP[raw_key]] = raw_val
                last_field = None
                continue

            if raw_key in CHANGE_KEY_MAP:
                if current_change is None:
                    current_change = {}
                    section = "changes"
                mapped_key = CHANGE_KEY_MAP[raw_key]
                # If we encounter a second change_id in the same block without a new heading, split block cleanly
                if mapped_key == "change_id" and "change_id" in current_change:
                    flush_change()
                    current_change = {}
                current_change[mapped_key] = raw_val
                last_field = mapped_key
                continue

        # Multi-line continuation for Before / After clauses (blockquote or indented text)
        if current_change is not None and last_field in ("before_text", "after_text"):
            if stripped.startswith(">"):
                extra = stripped.lstrip(">").strip()
            elif line.startswith(("  ", "\t")):
                extra = stripped
            else:
                extra = ""
            if extra:
                prev = _clean_str(current_change.get(last_field))
                current_change[last_field] = f"{prev} {extra}".strip()

    flush_change()
    return data


def verify_compliance_diff(
    data: dict[str, Any],
    *,
    input_format: str = "json",
) -> dict[str, Any]:
    """Validate compliance change diff manifest (JSON or parsed Markdown)."""
    errors: list[str] = []

    base_v = _clean_str(data.get("baseline_version"))
    target_v = _clean_str(data.get("target_version"))
    if not base_v or not target_v or _is_placeholder(base_v) or _is_placeholder(target_v):
        errors.append("missing_version_bounds")
    elif base_v == target_v:
        errors.append("identical_baseline_and_target_version")

    effective_date = _clean_str(data.get("effective_date"))
    if effective_date and not _is_placeholder(effective_date):
        if not _is_valid_iso_date(effective_date):
            errors.append("invalid_effective_date")

    signoffs = data.get("signoff_matrix")
    signoff_matrix_present = isinstance(signoffs, list) and len(signoffs) > 0
    signoff_map: dict[str, dict[str, Any]] = {}

    if not signoff_matrix_present:
        if input_format == "json":
            errors.append("missing_signoff_matrix")
    else:
        for s_idx, entry in enumerate(signoffs):
            if not isinstance(entry, dict):
                errors.append(f"signoff_matrix[{s_idx}]:not_object")
                continue
            role = _clean_str(entry.get("role"))
            if not role or _is_placeholder(role):
                errors.append(f"signoff_matrix[{s_idx}]:missing_role")
                continue
            status = _clean_str(entry.get("status"))
            ev_ref = _clean_str(entry.get("evidence_ref"))
            status_valid = bool(status) and not _is_invalid_signoff(status)
            if not status_valid:
                errors.append(f"invalid_signoff_matrix_status:{role}")
            if "evidence_ref" in entry and (not ev_ref or _is_placeholder(ev_ref)):
                errors.append(f"invalid_signoff_matrix_evidence:{role}")
            signoff_map[role.casefold()] = {
                "role": role,
                "status": status,
                "evidence_ref": ev_ref,
                "_valid": status_valid,
            }

    changes = data.get("changes")
    if not isinstance(changes, list) or not changes:
        return {
            "ok": False,
            "input_format": input_format,
            "changes_checked": 0,
            "strictened_count": 0,
            "high_impact_count": 0,
            "errors": errors + ["missing_changes"],
        }

    strictened_count = 0
    high_impact_count = 0
    seen_change_ids: set[str] = set()
    seen_clause_ids: set[str] = set()

    for idx, ch in enumerate(changes):
        if not isinstance(ch, dict):
            errors.append(f"change[{idx}]:not_object")
            continue

        raw_cid = _clean_str(ch.get("change_id"))
        if not raw_cid or _is_placeholder(raw_cid):
            cid = f"CHG-{idx + 1}"
            errors.append(f"change[{idx}]:missing_change_id")
        else:
            cid = raw_cid
            cid_key = cid.casefold()
            if cid_key in seen_change_ids:
                errors.append(f"{cid}:duplicate_change_id")
            seen_change_ids.add(cid_key)

        raw_clause = ch.get("clause_ref") if ch.get("clause_ref") is not None else ch.get("clause_id")
        clause = _clean_str(raw_clause)
        if not clause or _is_placeholder(clause):
            errors.append(f"{cid}:missing_clause_ref")
        else:
            clause_key = _norm_text(clause)
            if clause_key in seen_clause_ids:
                errors.append(f"{cid}:duplicate_clause_id:{clause}")
            seen_clause_ids.add(clause_key)

        ctype = _normalize_change_type(ch.get("change_type"))
        raw_dir = (
            ch.get("impact_direction")
            if ch.get("impact_direction") is not None
            else (ch.get("impact") if ch.get("impact") is not None else ch.get("direction"))
        )
        direction = _normalize_direction(raw_dir)

        raw_before = ch.get("before_text") if ch.get("before_text") is not None else ch.get("before")
        raw_after = ch.get("after_text") if ch.get("after_text") is not None else ch.get("after")
        before = _clean_str(raw_before)
        after = _clean_str(raw_after)
        before_valid = bool(before) and not _is_placeholder(before)
        after_valid = bool(after) and not _is_placeholder(after)

        if ctype not in VALID_TYPES:
            errors.append(f"{cid}:invalid_change_type")
        if direction not in VALID_DIRECTIONS:
            errors.append(f"{cid}:invalid_impact_direction")

        if ctype == "modified":
            if not before_valid or not after_valid or _norm_text(before) == _norm_text(after):
                errors.append(f"{cid}:modified_requires_distinct_before_and_after")
        elif ctype == "added":
            if not after_valid:
                errors.append(f"{cid}:added_requires_after_text")
            elif before_valid and _norm_text(before) == _norm_text(after):
                errors.append(f"{cid}:noop_before_and_after_identical")
        elif ctype == "removed":
            if not before_valid:
                errors.append(f"{cid}:removed_requires_before_text")
            elif after_valid and _norm_text(before) == _norm_text(after):
                errors.append(f"{cid}:noop_before_and_after_identical")
        else:
            if before_valid and after_valid and _norm_text(before) == _norm_text(after):
                errors.append(f"{cid}:noop_before_and_after_identical")

        controls = ch.get("affected_controls")
        if not isinstance(controls, list) or not controls:
            errors.append(f"{cid}:missing_affected_controls")
        else:
            invalid_ctrl = any(
                not isinstance(c, str) or _is_placeholder(c)
                for c in controls
            )
            if invalid_ctrl:
                errors.append(f"{cid}:invalid_affected_control")

        owner = _clean_str(ch.get("owner_role") if ch.get("owner_role") is not None else ch.get("owner"))
        due = _clean_str(
            ch.get("remediation_due") if ch.get("remediation_due") is not None else ch.get("due_date")
        )
        has_signoff_key = ("sign_off" in ch) or ("signoff" in ch)
        sign_off = _clean_str(ch.get("sign_off") if "sign_off" in ch else ch.get("signoff"))
        has_evidence_key = ("evidence_ref" in ch) or ("evidence" in ch)
        evidence_ref = _clean_str(ch.get("evidence_ref") if "evidence_ref" in ch else ch.get("evidence"))

        if direction in HIGH_IMPACT_DIRECTIONS:
            high_impact_count += 1
            if direction == "strictened":
                strictened_count += 1

            if not owner or _is_placeholder(owner):
                errors.append(f"{cid}:{direction}_missing_owner_role")
            elif signoff_matrix_present and owner.casefold() not in signoff_map:
                errors.append(f"{cid}:owner_missing_from_signoff_matrix:{owner}")

            if not _is_valid_iso_date(due):
                errors.append(f"{cid}:{direction}_invalid_remediation_due")

            valid_explicit_signoff = bool(sign_off) and not _is_invalid_signoff(sign_off)
            valid_explicit_evidence = bool(evidence_ref) and not _is_placeholder(evidence_ref)
            matrix_entry = signoff_map.get(owner.casefold()) if (owner and signoff_matrix_present) else None
            valid_matrix_signoff = bool(matrix_entry and matrix_entry.get("_valid"))

            if has_signoff_key and not valid_explicit_signoff:
                errors.append(f"{cid}:{direction}_invalid_sign_off")
            if has_evidence_key and not valid_explicit_evidence:
                errors.append(f"{cid}:{direction}_invalid_evidence_ref")

            if input_format == "markdown":
                if not valid_explicit_signoff and not has_signoff_key:
                    errors.append(f"{cid}:{direction}_missing_sign_off")
            else:
                if not valid_matrix_signoff and not valid_explicit_signoff and not valid_explicit_evidence:
                    if not has_signoff_key and not has_evidence_key:
                        errors.append(f"{cid}:{direction}_missing_sign_off_or_evidence")
                elif direction in ("new_obligation", "breaking"):
                    matrix_ev = _clean_str(matrix_entry.get("evidence_ref")) if matrix_entry else ""
                    matrix_has_ev = bool(matrix_ev) and not _is_placeholder(matrix_ev)
                    if not (valid_explicit_signoff or valid_explicit_evidence or matrix_has_ev):
                        if not has_signoff_key and not has_evidence_key:
                            errors.append(f"{cid}:{direction}_missing_sign_off_or_evidence")
        else:
            if due and not _is_placeholder(due) and not _is_valid_iso_date(due):
                errors.append(f"{cid}:invalid_remediation_due")

    return {
        "ok": len(errors) == 0,
        "input_format": input_format,
        "changes_checked": len(changes),
        "strictened_count": strictened_count,
        "high_impact_count": high_impact_count,
        "errors": errors,
    }


def verify_file(file_path: Path) -> dict[str, Any]:
    """Load and verify a JSON or Markdown compliance change diff file."""
    if not file_path.is_file():
        return {"ok": False, "errors": [f"file_not_found:{file_path.name}"]}
    suffix = file_path.suffix.lower()
    try:
        text = file_path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        return {"ok": False, "errors": [f"file_read_error:{exc}"]}
    if suffix == ".json":
        try:
            payload = json.loads(text)
        except json.JSONDecodeError as exc:
            return {"ok": False, "input_format": "json", "errors": [f"invalid_json:line_{exc.lineno}"]}
        if not isinstance(payload, dict):
            return {"ok": False, "input_format": "json", "errors": ["json_root_not_object"]}
        return verify_compliance_diff(payload, input_format="json")
    if suffix in (".md", ".txt"):
        payload = parse_markdown_diff(text)
        return verify_compliance_diff(payload, input_format="markdown")
    return {"ok": False, "errors": [f"unsupported_file_extension:{suffix}"]}


def self_test() -> dict[str, Any]:
    """Run deterministic self-tests across all pass and fail fixtures in examples/."""
    base = Path(__file__).resolve().parent / "examples"
    cases: list[tuple[str, bool, list[str]]] = [
        ("pass_diff.json", True, []),
        (
            "fail_diff.json",
            False,
            [
                "identical_baseline_and_target_version",
                "CHG-1:modified_requires_distinct_before_and_after",
                "CHG-1:missing_affected_controls",
                "CHG-1:owner_missing_from_signoff_matrix:Unlisted Owner",
                "CHG-1:strictened_invalid_remediation_due",
            ],
        ),
        ("pass_relaxation_and_breaking.json", True, []),
        (
            "fail_missing_deadline_and_dup.json",
            False,
            [
                "invalid_signoff_matrix_status:Privacy Officer",
                "CHG-1:new_obligation_invalid_remediation_due",
                "CHG-1:duplicate_change_id",
                "CHG-1:duplicate_clause_id:Section 3.1",
                "CHG-2:breaking_missing_owner_role",
                "CHG-2:breaking_invalid_evidence_ref",
                "CHG-3:modified_requires_distinct_before_and_after",
            ],
        ),
        ("pass_policy_diff.md", True, []),
        (
            "fail_policy_diff_missing_signoff.md",
            False,
            [
                "CHG-1:breaking_missing_sign_off",
                "CHG-2:strictened_invalid_remediation_due",
                "CHG-2:strictened_invalid_sign_off",
                "CHG-3:duplicate_clause_id:Section 4.1",
                "CHG-3:modified_requires_distinct_before_and_after",
            ],
        ),
    ]

    passed = 0
    failed = 0
    fixture_results: list[dict[str, Any]] = []

    for filename, expect_ok, required_errors in cases:
        res = verify_file(base / filename)
        actual_errors = res.get("errors", [])
        missing_expected = [err for err in required_errors if err not in actual_errors]
        case_ok = (res.get("ok") is expect_ok) and (len(missing_expected) == 0)
        if case_ok:
            passed += 1
        else:
            failed += 1
        fixture_results.append(
            {
                "fixture": filename,
                "expected_ok": expect_ok,
                "actual_ok": res.get("ok"),
                "passed": case_ok,
                "missing_expected_errors": missing_expected,
            }
        )

    return {
        "ok": failed == 0,
        "passed": passed,
        "failed": failed,
        "fixtures": fixture_results,
    }


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        res = self_test()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["ok"] else 1
    if len(argv) < 2:
        print(json.dumps({"ok": False, "error": "Usage: verify.py <diff.json|diff.md> | --self-test"}))
        return 1
    res = verify_file(Path(argv[1]))
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
