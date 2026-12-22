"""Deterministic verifier for b2b-vendor-security-triage (JSON & CSV questionnaires)."""

from __future__ import annotations

import csv
import datetime
import json
import re
import sys
from pathlib import Path
from typing import Any

ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
VALID_ANSWERS = {"yes", "partial", "no", "na", "unknown"}
VALID_RISK_LEVELS = {"low", "medium", "high", "critical"}
VALID_STATUSES = {
    "verified",
    "mitigated",
    "escalated",
    "blocker",
    "needs_review",
    "open",
    "waived",
    "rejected",
    "na",
}
VALID_DECISIONS = {"approve", "conditional_approve", "hold", "escalate", "reject"}
PLACEHOLDER_REFS = {"", "n/a", "na", "none", "tbd", "pending", "-", "null", "unknown"}
TIME_BOUND_EVIDENCE_RE = re.compile(
    r"\b(soc\s*2|soc2|iso\s*27001|iso27001|pentest|pen\s*test|penetration|audit|pci|hipaa|certification|certificate|attestation)\b",
    re.IGNORECASE,
)
REQUIRED_CSV_COLUMNS = (
    "control_id",
    "domain",
    "question",
    "answer",
    "evidence_ref",
    "evidence_expires",
    "risk_level",
    "status",
)
MANDATORY_DOMAINS = (
    "encryption",
    "mfa_sso",
    "incident_sla",
    "subprocessor_dpa",
)
SELF_TEST_REVIEW_DATE = "2026-12-22"


def _parse_iso_date(value: str) -> datetime.date | None:
    s = value.strip()
    if not ISO_DATE_RE.fullmatch(s):
        return None
    try:
        return datetime.date.fromisoformat(s)
    except ValueError:
        return None


def _normalize_domain(raw_domain: str) -> str | None:
    token = re.sub(r"[^a-z0-9]+", "_", raw_domain.strip().lower()).strip("_")
    if not token:
        return None
    parts = set(token.split("_"))
    if (
        parts & {"subprocessor", "subprocessors", "dpa", "gdpr", "privacy"}
        or "subprocessor" in token
        or "data_processing" in token
    ):
        return "subprocessor_dpa"
    if (
        parts & {"encryption", "cryptography", "crypto", "tls", "kms", "cipher"}
        or "encrypt" in token
    ):
        return "encryption"
    if (
        parts & {"mfa", "sso", "iam", "identity", "authentication", "authn", "auth"}
        or "access_control" in token
    ):
        return "mfa_sso"
    if (
        parts & {"incident", "incidents", "breach", "ir"}
        or "incident" in token
        or "breach" in token
        or "notification_sla" in token
    ):
        return "incident_sla"
    return None


def _is_placeholder_ref(val: str) -> bool:
    return val.strip().lower() in PLACEHOLDER_REFS


def verify_triage(
    data: dict[str, Any],
    *,
    default_review_date: str | None = None,
    override_decision: str | None = None,
) -> dict[str, Any]:
    errors: list[str] = []
    source_format = str(data.get("_source_format") or "json")
    is_csv = source_format == "csv"

    raw_eval = str(data.get("evaluation_date") or "").strip()
    raw_review = str(data.get("review_date") or "").strip()
    if not raw_eval and not raw_review and default_review_date:
        raw_review = default_review_date.strip()

    eval_dt: datetime.date | None = None
    review_dt: datetime.date | None = None

    if raw_eval:
        eval_dt = _parse_iso_date(raw_eval)
        if eval_dt is None:
            errors.append("invalid_evaluation_date")
    if raw_review:
        review_dt = _parse_iso_date(raw_review)
        if review_dt is None:
            errors.append("invalid_review_date")
    if not raw_eval and not raw_review:
        errors.append("invalid_evaluation_date")

    ref_dt: datetime.date | None = None
    if eval_dt and review_dt:
        ref_dt = max(eval_dt, review_dt)
    elif review_dt:
        ref_dt = review_dt
    elif eval_dt:
        ref_dt = eval_dt

    raw_decision = (
        override_decision
        if override_decision is not None
        else str(data.get("decision") or "")
    ).strip().lower()
    if raw_decision and raw_decision not in VALID_DECISIONS:
        errors.append(f"invalid_decision:{raw_decision}")

    answers = data.get("answers")
    if answers is None and "controls" in data:
        answers = data.get("controls")

    has_catalog_key = "evidence_catalog" in data
    uses_catalog_refs = isinstance(answers, list) and any(
        isinstance(a, dict) and isinstance(a.get("evidence_refs"), list)
        for a in answers
    )

    evidence_map: dict[str, dict[str, Any]] = {}
    if has_catalog_key or (not is_csv and (uses_catalog_refs or not answers)):
        catalog = data.get("evidence_catalog")
        if not isinstance(catalog, list) or not catalog:
            errors.append("missing_evidence_catalog")
            catalog = []
        for idx, doc in enumerate(catalog):
            if not isinstance(doc, dict):
                errors.append(f"evidence[{idx}]:not_object")
                continue
            did = str(doc.get("doc_id") or "").strip()
            valid_until = str(
                doc.get("valid_until")
                or doc.get("expires_on")
                or doc.get("evidence_expires")
                or ""
            ).strip()
            if not did:
                errors.append(f"evidence[{idx}]:missing_doc_id")
                continue
            if did in evidence_map:
                errors.append(f"evidence[{did}]:duplicate_doc_id")
            vu_dt = _parse_iso_date(valid_until)
            if vu_dt is None:
                errors.append(f"evidence[{did}]:invalid_valid_until")
            elif doc.get("required") is True and ref_dt is not None and vu_dt < ref_dt:
                errors.append(f"evidence[{did}]:expired_required_evidence")
            evidence_map[did] = doc

    # Optional certifications[] validation (SOC 2, ISO 27001, pentest, DPA attestations)
    certifications = data.get("certifications")
    if certifications is not None:
        if not isinstance(certifications, list):
            errors.append("invalid_certifications_list")
        else:
            seen_certs: set[str] = set()
            for idx, cert in enumerate(certifications):
                if not isinstance(cert, dict):
                    errors.append(f"cert[{idx}]:not_object")
                    continue
                cid = str(
                    cert.get("cert_id")
                    or cert.get("name")
                    or cert.get("type")
                    or f"CERT-{idx + 1}"
                ).strip()
                norm_cert = cid.upper()
                if norm_cert in seen_certs:
                    errors.append(f"cert[{cid}]:duplicate_cert_id")
                seen_certs.add(norm_cert)
                raw_exp = str(
                    cert.get("valid_until")
                    or cert.get("expires_on")
                    or cert.get("expiry_date")
                    or cert.get("evidence_expires")
                    or ""
                ).strip()
                exp_dt = _parse_iso_date(raw_exp)
                cert_status = str(cert.get("status") or "").strip().lower()
                if exp_dt is None:
                    errors.append(f"cert[{cid}]:missing_or_invalid_expiry")
                elif ref_dt is not None and exp_dt < ref_dt:
                    has_waiver = cert_status == "waived" and bool(
                        str(cert.get("compensating_control") or "").strip()
                    )
                    if not has_waiver:
                        errors.append(f"cert[{cid}]:expired_certification")

    if not isinstance(answers, list) or not answers:
        return {
            "ok": False,
            "format": source_format,
            "review_date": ref_dt.isoformat() if ref_dt else None,
            "answers_checked": 0,
            "evidence_anchored": 0,
            "unresolved_blockers": [],
            "errors": errors + ["missing_answers"],
        }

    enforce_mandatory_domains = (
        is_csv
        or data.get("require_mandatory_domains") is True
        or bool(raw_decision)
        or any(
            isinstance(a, dict) and bool(str(a.get("domain") or "").strip())
            for a in answers
        )
    )

    seen_ids: set[str] = set()
    covered_domains: set[str] = set()
    unresolved_blockers: list[str] = []
    critical_blockers: list[str] = []
    anchored_count = 0

    for idx, ans in enumerate(answers):
        if not isinstance(ans, dict):
            errors.append(f"answer[{idx}]:not_object")
            continue

        raw_cid = str(ans.get("control_id") or ans.get("question_id") or "").strip()
        if not raw_cid:
            errors.append(f"answer[{idx}]:missing_control_id")
            cid = f"Q{idx + 1}"
        else:
            cid = raw_cid

        norm_cid = cid.upper()
        if norm_cid in seen_ids:
            errors.append(f"{cid}:duplicate_control_id")
        else:
            seen_ids.add(norm_cid)

        raw_domain = str(ans.get("domain") or "").strip()
        canonical_domain = _normalize_domain(raw_domain)
        if canonical_domain:
            covered_domains.add(canonical_domain)

        raw_val = ans.get("answer")
        val = raw_val.strip().lower() if isinstance(raw_val, str) else ""
        if val not in VALID_ANSWERS:
            errors.append(f"{cid}:invalid_answer:{raw_val}")
            continue

        raw_risk = str(ans.get("risk_level") or "").strip().lower()
        if raw_risk and raw_risk not in VALID_RISK_LEVELS:
            errors.append(f"{cid}:invalid_risk_level:{raw_risk}")
        elif is_csv and not raw_risk:
            errors.append(f"{cid}:missing_risk_level")

        raw_status = str(ans.get("status") or "").strip().lower()
        if raw_status and raw_status not in VALID_STATUSES:
            errors.append(f"{cid}:invalid_status:{raw_status}")
        elif is_csv and not raw_status:
            errors.append(f"{cid}:missing_status")

        refs = ans.get("evidence_refs")
        has_catalog_refs = isinstance(refs, list) and len(refs) > 0
        flat_ref = str(ans.get("evidence_ref") or "").strip()
        has_flat_ref = not _is_placeholder_ref(flat_ref)
        raw_row_exp = str(
            ans.get("evidence_expires") or ans.get("valid_until") or ""
        ).strip()
        question_text = str(ans.get("question") or "")
        context_text = f"{raw_domain} {question_text} {flat_ref}"

        row_evidence_error = False

        if val in ("yes", "partial"):
            if has_catalog_refs:
                anchored_count += 1
                for ref in refs:
                    if not isinstance(ref, dict):
                        errors.append(f"{cid}:malformed_evidence_ref")
                        row_evidence_error = True
                        continue
                    did = str(ref.get("doc_id") or "").strip()
                    anchor = str(ref.get("section_anchor") or "").strip()
                    if did not in evidence_map:
                        errors.append(f"{cid}:unknown_doc_id:{did}")
                        row_evidence_error = True
                    else:
                        doc_vu = str(
                            evidence_map[did].get("valid_until")
                            or evidence_map[did].get("expires_on")
                            or ""
                        ).strip()
                        vu_dt = _parse_iso_date(doc_vu)
                        if ref_dt is not None and vu_dt is not None and vu_dt < ref_dt:
                            errors.append(f"{cid}:expired_evidence:{did}")
                            row_evidence_error = True
                    if not anchor:
                        errors.append(f"{cid}:missing_section_anchor")
                        row_evidence_error = True
                    ref_exp = str(
                        ref.get("evidence_expires") or ref.get("valid_until") or ""
                    ).strip()
                    if ref_exp:
                        ref_exp_dt = _parse_iso_date(ref_exp)
                        if ref_exp_dt is None:
                            errors.append(f"{cid}:invalid_evidence_expires")
                            row_evidence_error = True
                        elif ref_dt is not None and ref_exp_dt < ref_dt:
                            errors.append(f"{cid}:expired_evidence:{did or anchor}")
                            row_evidence_error = True
                if raw_row_exp:
                    row_exp_dt = _parse_iso_date(raw_row_exp)
                    if row_exp_dt is None:
                        errors.append(f"{cid}:invalid_evidence_expires")
                        row_evidence_error = True
                    elif ref_dt is not None and row_exp_dt < ref_dt:
                        errors.append(f"{cid}:expired_evidence:{cid}")
                        row_evidence_error = True
            elif has_flat_ref:
                anchored_count += 1
                backed_by_catalog = flat_ref in evidence_map
                if backed_by_catalog:
                    doc_vu = str(
                        evidence_map[flat_ref].get("valid_until")
                        or evidence_map[flat_ref].get("expires_on")
                        or ""
                    ).strip()
                    vu_dt = _parse_iso_date(doc_vu)
                    if ref_dt is not None and vu_dt is not None and vu_dt < ref_dt:
                        errors.append(f"{cid}:expired_evidence:{flat_ref}")
                        row_evidence_error = True
                if raw_row_exp:
                    row_exp_dt = _parse_iso_date(raw_row_exp)
                    if row_exp_dt is None:
                        errors.append(f"{cid}:invalid_evidence_expires")
                        row_evidence_error = True
                    elif ref_dt is not None and row_exp_dt < ref_dt:
                        errors.append(f"{cid}:expired_evidence:{flat_ref}")
                        row_evidence_error = True
                elif not backed_by_catalog and (
                    is_csv or TIME_BOUND_EVIDENCE_RE.search(context_text)
                ):
                    errors.append(f"{cid}:missing_evidence_expiry")
                    row_evidence_error = True
            else:
                errors.append(f"{cid}:unsupported_affirmative_without_evidence")
                row_evidence_error = True
        elif raw_row_exp:
            if _parse_iso_date(raw_row_exp) is None:
                errors.append(f"{cid}:invalid_evidence_expires")

        has_comp = bool(str(ans.get("compensating_control") or "").strip())
        flagged = ans.get("requires_human_review") is True

        # Contradictory answer/status/risk combinations
        if val in ("no", "unknown") and raw_status in ("verified", "na"):
            errors.append(f"{cid}:contradictory_status_for_answer:{val}:{raw_status}")
        elif val == "partial" and raw_status in ("verified", "na"):
            errors.append(f"{cid}:contradictory_status_for_answer:partial:{raw_status}")
        elif val == "yes" and raw_status == "na":
            errors.append(f"{cid}:contradictory_status_for_answer:yes:na")
        elif val == "na" and raw_status in ("verified", "blocker"):
            errors.append(f"{cid}:contradictory_status_for_answer:na:{raw_status}")

        if (
            val == "na"
            and raw_risk in ("high", "critical")
            and not (
                raw_status in ("needs_review", "escalated", "waived", "mitigated")
                or flagged
                or has_comp
                or has_flat_ref
            )
        ):
            errors.append(f"{cid}:high_risk_na_requires_review")

        if (
            val in ("partial", "no", "unknown")
            and raw_status in ("mitigated", "waived")
            and not (has_comp or has_flat_ref or has_catalog_refs)
        ):
            errors.append(f"{cid}:mitigated_without_compensating_control")

        if val in ("partial", "no", "unknown"):
            gap_acknowledged = raw_status in (
                "escalated",
                "blocker",
                "needs_review",
                "rejected",
                "open",
                "mitigated",
                "waived",
            )
            if not has_comp and not flagged and not gap_acknowledged:
                errors.append(f"{cid}:gap_requires_compensating_control_or_human_review")

        # Track unresolved high/critical blockers
        is_explicit_blocker = raw_status in ("blocker", "rejected") or (
            ans.get("is_blocker") is True
        )
        is_high_risk = raw_risk in ("high", "critical")
        is_unresolved_gap = (
            val in ("no", "unknown") and raw_status not in ("mitigated", "waived")
        ) or (
            val == "partial"
            and raw_status in ("blocker", "open", "escalated", "needs_review", "rejected", "")
        )
        if is_explicit_blocker or (is_high_risk and (is_unresolved_gap or row_evidence_error)):
            if cid not in unresolved_blockers:
                unresolved_blockers.append(cid)
            if (raw_risk == "critical" or is_explicit_blocker) and cid not in critical_blockers:
                critical_blockers.append(cid)

    # Mandatory high-risk security domain coverage check
    missing_domains: list[str] = []
    if enforce_mandatory_domains:
        for dom in MANDATORY_DOMAINS:
            if dom not in covered_domains:
                missing_domains.append(dom)
                errors.append(f"missing_mandatory_domain:{dom}")

    # Decision / approval gating against unresolved blockers
    if raw_decision == "approve" and unresolved_blockers:
        errors.append("contradictory_decision_approve_with_unresolved_blockers")
        for bcid in unresolved_blockers:
            errors.append(f"{bcid}:unresolved_high_risk_blocker")
    elif raw_decision == "conditional_approve" and critical_blockers:
        errors.append("contradictory_decision_conditional_approve_with_critical_blockers")
        for bcid in critical_blockers:
            errors.append(f"{bcid}:unresolved_critical_blocker")
    elif not raw_decision and unresolved_blockers:
        for bcid in unresolved_blockers:
            errors.append(f"{bcid}:unresolved_high_risk_blocker")

    result: dict[str, Any] = {
        "ok": len(errors) == 0,
        "format": source_format,
        "review_date": ref_dt.isoformat() if ref_dt else None,
        "answers_checked": len(answers),
        "evidence_anchored": anchored_count,
        "unresolved_blockers": unresolved_blockers,
        "errors": errors,
    }
    if raw_decision:
        result["decision"] = raw_decision
    if enforce_mandatory_domains:
        result["mandatory_domains_covered"] = sorted(covered_domains)
        result["mandatory_domains_missing"] = missing_domains
    return result


def parse_csv_questionnaire(
    text: str,
    *,
    review_date: str | None = None,
    decision: str | None = None,
) -> dict[str, Any]:
    cleaned = text.lstrip("\ufeff")
    metadata: dict[str, str] = {}
    csv_lines: list[str] = []
    in_header_comments = True

    for line in cleaned.splitlines():
        stripped = line.strip()
        if in_header_comments and stripped.startswith("#"):
            body = stripped[1:].strip()
            if ":" in body:
                k, v = body.split(":", 1)
                metadata[k.strip().lower()] = v.strip()
            continue
        if in_header_comments and not stripped:
            continue
        in_header_comments = False
        csv_lines.append(line)

    if not csv_lines:
        return {
            "_source_format": "csv",
            "review_date": review_date or metadata.get("review_date") or datetime.date.today().isoformat(),
            "answers": [],
            "_csv_error": "empty_csv",
        }

    reader = csv.DictReader(csv_lines)
    raw_fields = reader.fieldnames or []
    field_map = {f.strip().lower(): f for f in raw_fields if isinstance(f, str)}
    missing_cols = [col for col in REQUIRED_CSV_COLUMNS if col not in field_map]
    if missing_cols:
        return {
            "_source_format": "csv",
            "review_date": review_date or metadata.get("review_date") or datetime.date.today().isoformat(),
            "answers": [],
            "_csv_error": f"csv:missing_required_columns:{','.join(missing_cols)}",
        }

    rows: list[dict[str, Any]] = []
    inferred_review_date: str | None = None
    for raw_row in reader:
        normalized = {
            (k.strip().lower() if isinstance(k, str) else ""): (
                v.strip() if isinstance(v, str) else ""
            )
            for k, v in raw_row.items()
            if k is not None
        }
        if not any(normalized.values()):
            continue
        if not inferred_review_date and normalized.get("review_date"):
            inferred_review_date = normalized["review_date"]
        row_obj: dict[str, Any] = {
            "control_id": normalized.get("control_id", ""),
            "domain": normalized.get("domain", ""),
            "question": normalized.get("question", ""),
            "answer": normalized.get("answer", ""),
            "evidence_ref": normalized.get("evidence_ref", ""),
            "evidence_expires": normalized.get("evidence_expires", ""),
            "risk_level": normalized.get("risk_level", ""),
            "status": normalized.get("status", ""),
        }
        if normalized.get("compensating_control"):
            row_obj["compensating_control"] = normalized["compensating_control"]
        if normalized.get("requires_human_review", "").lower() in ("true", "1", "yes"):
            row_obj["requires_human_review"] = True
        rows.append(row_obj)

    effective_review_date = (
        review_date
        or metadata.get("review_date")
        or metadata.get("evaluation_date")
        or inferred_review_date
        or datetime.date.today().isoformat()
    )
    payload: dict[str, Any] = {
        "_source_format": "csv",
        "review_date": effective_review_date,
        "require_mandatory_domains": True,
        "answers": rows,
    }
    if metadata.get("vendor_name"):
        payload["vendor_name"] = metadata["vendor_name"]
    effective_decision = decision if decision is not None else metadata.get("decision")
    if effective_decision:
        payload["decision"] = effective_decision
    return payload


def verify_file(
    path: Path,
    *,
    review_date: str | None = None,
    decision: str | None = None,
) -> dict[str, Any]:
    if not path.is_file():
        return {"ok": False, "errors": [f"file_not_found:{path.name}"]}
    try:
        raw_text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        return {"ok": False, "errors": [f"file_read_error:{exc}"]}
    suffix = path.suffix.lower()
    if suffix == ".csv":
        parsed = parse_csv_questionnaire(
            raw_text,
            review_date=review_date,
            decision=decision,
        )
        if "_csv_error" in parsed:
            return {
                "ok": False,
                "format": "csv",
                "answers_checked": 0,
                "evidence_anchored": 0,
                "unresolved_blockers": [],
                "errors": [parsed["_csv_error"]],
            }
        return verify_triage(
            parsed,
            default_review_date=review_date,
            override_decision=decision,
        )
    if suffix == ".json":
        try:
            data = json.loads(raw_text.lstrip("\ufeff"))
        except json.JSONDecodeError as exc:
            return {"ok": False, "format": "json", "errors": [f"invalid_json:{exc.msg}"]}
        if not isinstance(data, dict):
            return {"ok": False, "format": "json", "errors": ["json_root_must_be_object"]}
        return verify_triage(
            data,
            default_review_date=review_date,
            override_decision=decision,
        )
    return {"ok": False, "errors": [f"unsupported_file_format:{suffix or 'none'}"]}


def self_test() -> dict[str, Any]:
    base = Path(__file__).resolve().parent / "examples"
    cases: list[dict[str, Any]] = []

    def _record(name: str, ok: bool, detail: list[str] | None = None) -> None:
        entry: dict[str, Any] = {"fixture": name, "passed": ok}
        if detail:
            entry["errors"] = detail
        cases.append(entry)

    # 1. Legacy pass_triage.json (backward compatibility)
    p_json = verify_file(base / "pass_triage.json")
    _record(
        "pass_triage.json",
        bool(p_json["ok"])
        and p_json["answers_checked"] == 3
        and p_json["evidence_anchored"] == 2,
        p_json.get("errors"),
    )

    # 2. Legacy fail_triage.json (backward compatibility)
    f_json = verify_file(base / "fail_triage.json")
    _record(
        "fail_triage.json",
        (not f_json["ok"])
        and "Q1:unsupported_affirmative_without_evidence" in f_json["errors"]
        and "Q2:expired_evidence:EV-OLD" in f_json["errors"]
        and "Q2:missing_section_anchor" in f_json["errors"]
        and "Q3:gap_requires_compensating_control_or_human_review" in f_json["errors"],
        f_json.get("errors"),
    )

    # 3. CSV pass fixture with all 4 mandatory domains and valid non-expired evidence
    p_csv = verify_file(
        base / "pass_vendor_questionnaire.csv",
        review_date=SELF_TEST_REVIEW_DATE,
    )
    _record(
        "pass_vendor_questionnaire.csv",
        bool(p_csv["ok"])
        and p_csv["format"] == "csv"
        and p_csv["answers_checked"] == 6
        and p_csv["evidence_anchored"] == 6
        and p_csv.get("mandatory_domains_missing") == [],
        p_csv.get("errors"),
    )

    # 4. CSV fail fixture: expired SOC 2, critical blocker, unsupported yes, missing expiry, duplicate ID, contradictory status, missing domain
    f_csv = verify_file(
        base / "fail_expired_soc2_and_blocker.csv",
        review_date=SELF_TEST_REVIEW_DATE,
    )
    f_csv_errs = set(f_csv["errors"])
    _record(
        "fail_expired_soc2_and_blocker.csv",
        (not f_csv["ok"])
        and "CTRL-01:expired_evidence:SOC2-2024 Type II CC6.7" in f_csv_errs
        and "CTRL-02:unresolved_high_risk_blocker" in f_csv_errs
        and "CTRL-03:unsupported_affirmative_without_evidence" in f_csv_errs
        and "CTRL-04:missing_evidence_expiry" in f_csv_errs
        and "CTRL-04:duplicate_control_id" in f_csv_errs
        and "CTRL-04:contradictory_status_for_answer:no:verified" in f_csv_errs
        and "missing_mandatory_domain:subprocessor_dpa" in f_csv_errs,
        f_csv.get("errors"),
    )

    # 5. JSON fail fixture: contradictory approval with unresolved blocker, expired cert, missing cert expiry, duplicate ID, contradictory status
    f_contra = verify_file(base / "fail_contradictory_approval.json")
    f_contra_errs = set(f_contra["errors"])
    _record(
        "fail_contradictory_approval.json",
        (not f_contra["ok"])
        and "cert[ISO27001-2023]:expired_certification" in f_contra_errs
        and "cert[PENTEST-2026]:missing_or_invalid_expiry" in f_contra_errs
        and "contradictory_decision_approve_with_unresolved_blockers" in f_contra_errs
        and "SEC-02:unresolved_high_risk_blocker" in f_contra_errs
        and "SEC-03:unsupported_affirmative_without_evidence" in f_contra_errs
        and "SEC-03:duplicate_control_id" in f_contra_errs
        and "SEC-03:contradictory_status_for_answer:partial:verified" in f_contra_errs,
        f_contra.get("errors"),
    )

    passed = sum(1 for c in cases if c["passed"])
    failed = len(cases) - passed
    return {
        "ok": failed == 0,
        "passed": passed,
        "failed": failed,
        "fixtures": [c["fixture"] for c in cases],
    }


def _parse_cli_args(argv: list[str]) -> tuple[str | None, str | None, str | None, str | None]:
    target: str | None = None
    review_date: str | None = None
    decision: str | None = None
    idx = 1
    while idx < len(argv):
        arg = argv[idx]
        if arg == "--review-date":
            if idx + 1 >= len(argv):
                return None, None, None, "missing_value_for_--review-date"
            review_date = argv[idx + 1]
            idx += 2
        elif arg.startswith("--review-date="):
            review_date = arg.split("=", 1)[1]
            idx += 1
        elif arg == "--decision":
            if idx + 1 >= len(argv):
                return None, None, None, "missing_value_for_--decision"
            decision = argv[idx + 1]
            idx += 2
        elif arg.startswith("--decision="):
            decision = arg.split("=", 1)[1]
            idx += 1
        elif arg.startswith("--"):
            return None, None, None, f"unknown_option:{arg}"
        elif target is None:
            target = arg
            idx += 1
        else:
            return None, None, None, f"unexpected_argument:{arg}"
    return target, review_date, decision, None


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        res = self_test()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["ok"] else 1

    target, review_date, decision, err = _parse_cli_args(argv)
    if err or not target:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error": err
                    or "Usage: verify.py <questionnaire.json|questionnaire.csv> [--review-date YYYY-MM-DD] [--decision <mode>] | --self-test",
                },
                ensure_ascii=False,
            )
        )
        return 1

    res = verify_file(Path(target), review_date=review_date, decision=decision)
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
