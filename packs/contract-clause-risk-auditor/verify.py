"""Deterministic verifier for contract-clause-risk-auditor.

Supports:
1. Structured contract review JSON (*.json) with 6-category coverage and escalation rules.
2. Direct commercial contract text files (*.md, *.txt) with section/clause
   extraction, mandatory baseline clause checks, and toxic-clause detection with
   verbatim quote anchors and safe-negation handling.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

REQUIRED_CATEGORIES = {
    "liability_cap",
    "indemnification",
    "ip_ownership",
    "data_protection",
    "termination_renewal",
    "governing_law",
}
VALID_RISKS = {"low", "medium", "high"}

CONTRACT_EXTENSIONS = {".md", ".txt"}

# Heading extraction patterns (Markdown, Section/Article/Clause, numbered headings)
RE_MD_HEADING = re.compile(r"^\s*#{1,6}\s+(.+?)\s*$")
RE_EN_SECTION_HEADING = re.compile(
    r"^\s*(?:\*{1,2})?((?:Section|Article|Clause)\s+(?:\d+(?:\.\d+)*|[IVXLC]+)\b"
    r"(?:\s*[.:–—\-]\s*[^\n]{1,80})?)(?:\*{1,2})?\s*$",
    re.IGNORECASE,
)
RE_NUM_TITLE_HEADING = re.compile(
    r"^\s*(\d+\.\s+[A-Z][^\n]{1,65})\s*$"
)

# Sentence/sub-clause boundary splitting inside a section
RE_BLOCK_SPLIT = re.compile(
    r"(?:\r?\n\s*\r?\n+|\r?\n(?=\s*(?:[-*•]\s+|\d+(?:\.\d+)*\.?\s+|\(\d+\)\s*)))"
)
RE_SENTENCE_BOUNDARY = re.compile(
    r"(?<!\bInc)(?<!\bLtd)(?<!\bCorp)(?<!\bNo)(?<!\bSec)(?<!\bArt)"
    r"(?<!\bU\.S)(?<!\be\.g)(?<!\bi\.e)(?<!\bvs)"
    r"(?<=[.!?])\s+(?=[A-Z\"'“(0-9])"
)

# Mandatory baseline clause definitions for .md & .txt contracts
MANDATORY_CLAUSES: tuple[dict[str, Any], ...] = (
    {
        "key": "confidentiality",
        "label": "Confidentiality",
        "heading_re": re.compile(
            r"\b(?:confidentiality|confidential\s+information|non[\-\s]?disclosure)\b",
            re.IGNORECASE,
        ),
        "body_re": re.compile(
            r"\b(?:confidential\s+information|non[\-\s]?disclosure|keep\s+confidential|hold\s+in\s+strict\s+confidence)\b",
            re.IGNORECASE,
        ),
        "remediation": (
            "Add a mutual Confidentiality clause defining confidential information, "
            "permitted disclosures, standard exclusions, and survival period (typically 3-5 years)."
        ),
    },
    {
        "key": "intellectual_property",
        "label": "Intellectual Property",
        "heading_re": re.compile(
            r"\b(?:intellectual\s+property|ip\s+(?:ownership|rights?)|ownership\s+of\s+deliverables)\b",
            re.IGNORECASE,
        ),
        "body_re": re.compile(
            r"\b(?:intellectual\s+property|pre[\-\s]?existing\s+ip|background\s+ip|ip\s+rights?|work\s+product|deliverables?\s+(?:ownership|rights?))\b",
            re.IGNORECASE,
        ),
        "remediation": (
            "Add an Intellectual Property clause distinguishing pre-existing/background IP "
            "(retained by each owning party) from project deliverables and license scope."
        ),
    },
    {
        "key": "limitation_of_liability",
        "label": "Limitation of Liability",
        "heading_re": re.compile(
            r"\b(?:limitation\s+of\s+liability|liability(?:\s+cap)?|damages\s+and\s+liability)\b",
            re.IGNORECASE,
        ),
        "body_re": re.compile(
            r"\b(?:limitation\s+of\s+liability|aggregate\s+liability|total\s+liability|maximum\s+liability|"
            r"liability\s+cap|unlimited\s+liability|uncapped\s+(?:liability|damages)|"
            r"liability\s+shall\s+not\s+exceed|in\s+no\s+event\s+shall\s+.{0,40}\s+be\s+liable)\b",
            re.IGNORECASE,
        ),
        "remediation": (
            "Add a Limitation of Liability clause capping aggregate liability "
            "(e.g., 12 months of fees paid) and excluding indirect or consequential damages."
        ),
    },
    {
        "key": "termination",
        "label": "Termination",
        "heading_re": re.compile(
            r"\b(?:term\s+and\s+termination|termination|cancellation|term,?\s+renewal,?\s+and\s+termination)\b",
            re.IGNORECASE,
        ),
        "body_re": re.compile(
            r"\b(?:terminate\s+this\s+agreement|right\s+to\s+terminate|termination\s+for\s+(?:cause|convenience)|"
            r"upon\s+termination|written\s+notice\s+of\s+termination)\b",
            re.IGNORECASE,
        ),
        "remediation": (
            "Add a Termination clause specifying notice period (e.g., 30 days' prior written notice), "
            "material breach cure period, and post-termination data return/refund obligations."
        ),
    },
    {
        "key": "governing_law",
        "label": "Governing Law & Dispute Resolution",
        "heading_re": re.compile(
            r"\b(?:governing\s+law|dispute\s+resolution|jurisdiction|arbitration|choice\s+of\s+law|venue)\b",
            re.IGNORECASE,
        ),
        "body_re": re.compile(
            r"\b(?:governed\s+by\s+(?:and\s+construed\s+in\s+accordance\s+with\s+)?the\s+laws?\s+of|"
            r"exclusive\s+jurisdiction|binding\s+arbitration|disputes?\s+arising\s+(?:out\s+of|under))\b",
            re.IGNORECASE,
        ),
        "remediation": (
            "Add a Governing Law & Dispute Resolution clause specifying applicable law, "
            "exclusive venue or arbitration forum, and pre-litigation escalation."
        ),
    },
)

# Toxic clause detection rules with explicit safe/negation exclusions
TOXIC_RULES: tuple[dict[str, Any], ...] = (
    {
        "code": "toxic_unlimited_liability",
        "severity": "high",
        "safe_re": re.compile(
            r"(?:"
            r"\b(?:aggregate|total|maximum|cumulative|each\s+party'?s|neither\s+party'?s)?\s*liability\s+shall\s+not\s+exceed\b|"
            r"\b(?:not|no|never)\s+(?:be\s+)?(?:subject\s+to\s+|assume\s+|incur\s+)?(?:unlimited|uncapped)\s+(?:liability|damages)\b|"
            r"\b(?:excluding|except\s+for)\s+(?:fraud|willful\s+misconduct|gross\s+negligence|bodily\s+injury)\b"
            r")",
            re.IGNORECASE,
        ),
        "toxic_re": re.compile(
            r"(?:"
            r"\bunlimited\s+(?:and\s+uncapped\s+)?(?:liability|damages|indemnity)\b|"
            r"\buncapped\s+(?:liability|damages)\b|"
            r"\bno\s+(?:limit|limitation|cap|maximum)\s+(?:on|to|as\s+to)\s+(?:its\s+|total\s+|aggregate\s+)?(?:liability|damages)\b|"
            r"\bwithout\s+(?:any\s+)?(?:limit|limitation|cap)\s+(?:on|to|as\s+to)?\s*(?:its\s+|total\s+|aggregate\s+)?(?:liability|damages)\b|"
            r"\bwaives?\s+(?:any|all)\s+limitation(?:s)?\s+of\s+liability\b|"
            r"\bliab(?:le|ility)\s+for\s+all\s+(?:direct,?\s+)?(?:indirect|consequential|incidental|special|punitive).{0,45}without\s+(?:any\s+)?(?:cap|limit)\b"
            r")",
            re.IGNORECASE,
        ),
        "remediation": (
            "Cap aggregate liability at a defined commercial limit (e.g., 12 months of fees paid or contract value) "
            "and exclude indirect/consequential damages except for narrow statutory carve-outs (fraud, willful misconduct)."
        ),
    },
    {
        "code": "toxic_unilateral_termination",
        "severity": "high",
        "safe_re": re.compile(
            r"(?:"
            r"\b(?:shall|may|will)\s+not\s+(?:unilaterally\s+)?terminate\b|"
            r"\b(?:may|shall)\s+not\s+terminate\s+without\s+(?:prior\s+)?(?:written\s+)?notice\b|"
            r"\b(?:bankruptcy|insolvency|receivership|assignment\s+for\s+the\s+benefit\s+of\s+creditors)\b"
            r")",
            re.IGNORECASE,
        ),
        "toxic_re": re.compile(
            r"(?:"
            r"\bunilateral(?:ly)?\s+(?:and\s+)?immediate(?:ly)?\s+terminat(?:e|ion)\b|"
            r"\bterminate\s+(?:this\s+agreement|the\s+services?|customer'?s\s+access)\s+(?:and\s+suspend\s+\w+\s+)?(?:immediately\s+)?(?:at\s+any\s+time\s+)?(?:for\s+any\s+reason(?:\s+or\s+no\s+reason)?|without\s+cause|for\s+convenience|in\s+its\s+sole\s+discretion)\s*,?\s*(?:and\s+)?(?:immediately|without\s+(?:prior\s+|advance\s+)?(?:written\s+)?notice)\b|"
            r"\bterminate\s+(?:this\s+agreement|the\s+services?)\s+(?:and\s+suspend\s+[\w\s]{0,25})?(?:immediately\s+)?without\s+(?:cause\s+or\s+)?(?:prior\s+|advance\s+)?(?:written\s+)?notice\b|"
            r"\bimmediately\s+terminate\s+(?:this\s+agreement|the\s+services?)\s+(?:at\s+any\s+time\s+)?(?:without\s+(?:cause|notice|prior\s+notice)|for\s+any\s+reason|in\s+its\s+sole\s+discretion)\b|"
            r"\bunilaterally\s+terminate\s+(?:this\s+agreement|the\s+services?).{0,60}(?:immediately|without\s+(?:prior\s+|advance\s+)?(?:written\s+)?notice|without\s+cause)\b"
            r")",
            re.IGNORECASE,
        ),
        "remediation": (
            "Replace unilateral immediate termination with mutual termination rights requiring at least "
            "30 days' prior written notice, a 15-30 day cure period for material breach, "
            "and pro-rata refund of prepaid unearned fees."
        ),
    },
    {
        "code": "toxic_auto_renewal_trap",
        "severity": "high",
        "safe_re": re.compile(
            r"(?:"
            r"\b(?:shall|will|does)\s+not\s+automatically\s+renew\b|"
            r"\bno\s+automatic\s+renewal\b"
            r")",
            re.IGNORECASE,
        ),
        "toxic_re": re.compile(
            r"(?:"
            r"\b(?:automatically|auto[\-\s]?)\s*renew(?:s|ed|al)?\b.{0,120}\b(?:without\s+(?:prior\s+|advance\s+)?(?:written\s+)?(?:notice|reminder)|no\s+(?:prior\s+)?(?:notice|reminder)|unilateral(?:ly)?\s+(?:fee|price|rate)|sole\s+discretion)\b|"
            r"\b(?:without\s+(?:prior\s+|advance\s+)?(?:written\s+)?notice)\b.{0,80}\b(?:automatically|auto[\-\s]?)\s*renew(?:s|ed|al)?\b|"
            r"\bunilateral(?:ly)?\s+(?:increase|raise|adjust|modify)\s+(?:any\s+|the\s+|subscription\s+|service\s+)?(?:fees?|pric(?:e|es|ing)|rates?)\b|"
            r"\b(?:increase|raise|adjust)\s+(?:any\s+|the\s+|subscription\s+|service\s+)?(?:fees?|pric(?:e|es|ing)|rates?)\s+(?:upon\s+renewal\s+)?(?:at\s+any\s+time\s+)?(?:in\s+its\s+sole\s+discretion|without\s+(?:prior\s+)?(?:written\s+)?(?:notice|consent)|without\s+(?:any\s+)?cap)\b"
            r")",
            re.IGNORECASE,
        ),
        "remediation": (
            "Require affirmative written renewal or an explicit 30-day advance written opt-out notice window "
            "with mandatory renewal reminder, and cap renewal price adjustments (e.g., CPI or <=5%) with mutual written consent."
        ),
    },
    {
        "code": "toxic_overbroad_ip_assignment",
        "severity": "high",
        "safe_re": re.compile(
            r"(?:"
            r"\b(?:each\s+party|provider|vendor|customer|client|contractor)\s+(?:shall\s+)?retains?\s+(?:all\s+)?(?:right|title|ownership|interest).{0,60}(?:pre[\-\s]?existing|background)\b|"
            r"\b(?:pre[\-\s]?existing|background)\s+(?:intellectual\s+property|ip\b|technology|materials?).{0,50}(?:shall\s+)?(?:remain(?:s)?|be\s+retained|belong(?:s)?)\s+(?:with\s+|to\s+|the\s+(?:sole\s+|exclusive\s+)?property\s+of\s+)?(?:its\s+(?:respective\s+)?owner|the\s+owning\s+party|each\s+party|such\s+party)\b|"
            r"\b(?:nothing\s+in\s+this\s+agreement|neither\s+party)\s+(?:shall\s+)?(?:assigns?|transfers?).{0,50}(?:pre[\-\s]?existing|background)\b"
            r")",
            re.IGNORECASE,
        ),
        "toxic_re": re.compile(
            r"(?:"
            r"\b(?:irrevocably\s+)?(?:assigns?|transfers?|conveys?)\s+(?:and\s+(?:transfers?|conveys?)\s+)?(?:to\s+(?:provider|vendor|company|client|customer)\s+)?(?:all\s+(?:right,?\s*title,?\s*(?:and\s+)?interest\s+in\s+(?:and\s+to\s+)?)?)?(?:all\s+|any\s+)?(?:pre[\-\s]?existing|background|prior)\s+(?:intellectual\s+property|ip\b|technology|tools?|materials?|inventions?)\b|"
            r"\b(?:pre[\-\s]?existing|background)\s+(?:intellectual\s+property|ip\b|technology|materials?)\s+(?:of\s+(?:customer|client|contractor)\s+)?(?:shall\s+(?:be\s+)?(?:assigned|transferred|vest\s+in|become\s+the\s+(?:sole\s+|exclusive\s+)?property\s+of)|(?:is|are)\s+(?:hereby\s+)?(?:assigned|transferred))\b|"
            r"\b(?:all|any)\s+(?:customer|client|contractor)\s+(?:pre[\-\s]?existing|background)\s+(?:ip\b|intellectual\s+property).{0,50}(?:assigned|transferred|owned\s+exclusively\s+by)\b"
            r")",
            re.IGNORECASE,
        ),
        "remediation": (
            "Carve out pre-existing / background IP so each party retains sole ownership of its pre-existing IP, "
            "granting only a narrow non-exclusive license as strictly necessary to use the deliverables."
        ),
    },
    {
        "code": "toxic_unilateral_modification",
        "severity": "high",
        "safe_re": re.compile(
            r"(?:"
            r"\bonly\s+(?:be\s+)?(?:amended|modified|changed)\s+(?:in\s+writing|by\s+a\s+written\s+instrument).{0,50}(?:signed\s+by\s+both|mutual\s+written)\b|"
            r"\bno\s+(?:modification|amendment).{0,45}(?:effective|valid)\s+unless\s+(?:in\s+writing|signed\s+by\s+both)\b|"
            r"\b(?:shall|may)\s+not\s+(?:unilaterally\s+)?(?:modify|amend|change)\b"
            r")",
            re.IGNORECASE,
        ),
        "toxic_re": re.compile(
            r"(?:"
            r"\bunilateral(?:ly)?\s+(?:modify|amend|change|alter|revise)\s+(?:this\s+agreement|the\s+contract|(?:pricing|fees)\s+and\s+terms?|any\s+terms?(?:\s+of\s+this\s+agreement)?|these\s+terms?)\b|"
            r"\b(?:modify|amend|change|alter|revise)\s+(?:this\s+agreement|any\s+terms?(?:\s+of\s+this\s+agreement)?|the\s+terms?(?:\s+and\s+conditions?)?)\s+(?:at\s+any\s+time\s+)?(?:in\s+its\s+sole\s+discretion|without\s+(?:prior\s+)?(?:written\s+)?(?:consent|agreement|notice)|unilaterally)\b|"
            r"\breserves?\s+the\s+right\s+to\s+(?:unilaterally\s+)?(?:modify|amend|change|alter)\s+(?:this\s+agreement|these\s+terms?|any\s+terms?).{0,60}(?:without\s+(?:[\w'’]+\s+){0,2}(?:prior\s+)?(?:written\s+)?(?:consent|agreement|notice)|at\s+any\s+time|sole\s+discretion)\b"
            r")",
            re.IGNORECASE,
        ),
        "remediation": (
            "Require mutual written consent signed by authorized representatives of both parties "
            "for any modification or amendment to contract terms."
        ),
    },
)

RE_AUTO_RENEWAL_MENTION = re.compile(
    r"\b(?:automatically|auto[\-\s]?)\s*renew(?:s|ed|al)?\b",
    re.IGNORECASE,
)
RE_OPT_OUT_WINDOW = re.compile(
    r"(?:"
    r"\b(?:\d+|fifteen|thirty|forty[\-\s]?five|sixty)\s*(?:\(\d+\)\s*)?days?['’]?\s*(?:prior\s+|advance\s+)?(?:written\s+)?notice\b|"
    r"\bopt[\-\s]?out\b.{0,40}\b(?:notice|days?)\b|"
    r"\bwritten\s+notice\s+of\s+non[\-\s]?renewal\b"
    r")",
    re.IGNORECASE,
)


def verify_contract_review(data: dict[str, Any]) -> dict[str, Any]:
    """Verify structured JSON contract review payloads (backward-compatible schema)."""
    errors: list[str] = []
    if data.get("not_legal_advice_disclaimer") is not True:
        errors.append("missing_human_counsel_disclaimer")
    if not isinstance(data.get("document_name"), str) or not data["document_name"].strip():
        errors.append("missing_document_name")

    clauses = data.get("clauses")
    if not isinstance(clauses, list) or not clauses:
        return {"ok": False, "errors": errors + ["missing_clauses"]}

    seen_categories: set[str] = set()
    high_risk_count = 0

    for idx, clause in enumerate(clauses):
        if not isinstance(clause, dict):
            errors.append(f"clause[{idx}]:not_object")
            continue
        cat = str(clause.get("category") or "")
        seen_categories.add(cat)
        present = clause.get("present")
        risk = clause.get("risk_level")
        if risk not in VALID_RISKS:
            errors.append(f"clause[{cat or idx}]:invalid_risk_level")
        if not isinstance(present, bool):
            errors.append(f"clause[{cat or idx}]:missing_present_bool")
        elif present:
            if not str(clause.get("section_ref") or "").strip():
                errors.append(f"clause[{cat}]:missing_section_ref")
            if not str(clause.get("excerpt_anchor") or "").strip():
                errors.append(f"clause[{cat}]:missing_excerpt_anchor")
        else:
            if risk != "high":
                errors.append(f"clause[{cat}]:omitted_required_clause_must_be_high_risk")

        if risk == "high":
            high_risk_count += 1
            if not str(clause.get("redline_proposal") or "").strip():
                errors.append(f"clause[{cat}]:high_risk_missing_redline")
            if not str(clause.get("escalation_role") or "").strip():
                errors.append(f"clause[{cat}]:high_risk_missing_escalation_role")

    missing = sorted(REQUIRED_CATEGORIES - seen_categories)
    for m in missing:
        errors.append(f"omitted_category:{m}")

    return {
        "ok": len(errors) == 0,
        "categories_covered": len(REQUIRED_CATEGORIES & seen_categories),
        "high_risk_count": high_risk_count,
        "errors": errors,
    }


def _parse_heading(line: str) -> str | None:
    stripped = line.strip()
    if not stripped:
        return None

    m_md = RE_MD_HEADING.match(stripped)
    if m_md:
        title = m_md.group(1).strip().strip("*").strip()
        return title or None

    m_en = RE_EN_SECTION_HEADING.match(stripped)
    if m_en:
        candidate = m_en.group(1).strip().strip("*").strip()
        words = candidate.split()
        # Avoid matching body prose like "Section 4 applies to all affiliates..."
        has_sep = bool(re.match(r"^(?:Section|Article|Clause)\s+(?:\d+(?:\.\d+)*|[IVXLC]+)\s*[.:–—\-]", candidate, re.IGNORECASE))
        is_bare = len(words) == 2
        if is_bare or (has_sep and len(words) <= 12 and not candidate.endswith(".")):
            return candidate

    m_num = RE_NUM_TITLE_HEADING.match(stripped)
    if m_num:
        candidate = m_num.group(1).strip()
        if not candidate.endswith(".") and not candidate.endswith(";") and len(candidate.split()) <= 10:
            return candidate

    return None


def extract_sections(text: str) -> list[dict[str, Any]]:
    """Extract contract clauses/sections with exact 1-based line numbers and offsets."""
    sections: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    offset = 0
    lines = text.splitlines(keepends=True)

    for idx, raw_line in enumerate(lines, start=1):
        line_clean = raw_line.rstrip("\r\n")
        heading = _parse_heading(line_clean)
        if heading is not None:
            if current is not None:
                current["end_line"] = idx - 1
                current["end_offset"] = offset
                sections.append(current)
            current = {
                "clause_ref": heading,
                "start_line": idx,
                "end_line": idx,
                "start_offset": offset,
                "body_start_offset": offset + len(raw_line),
                "end_offset": offset + len(raw_line),
                "heading_line": line_clean.strip(),
            }
        else:
            if current is None and line_clean.strip():
                current = {
                    "clause_ref": "Preamble",
                    "start_line": idx,
                    "end_line": idx,
                    "start_offset": offset,
                    "body_start_offset": offset,
                    "end_offset": offset + len(raw_line),
                    "heading_line": "",
                }
            elif current is not None:
                current["end_line"] = idx
                current["end_offset"] = offset + len(raw_line)
        offset += len(raw_line)

    if current is not None:
        sections.append(current)

    for sec in sections:
        sec["text"] = text[sec["start_offset"] : sec["end_offset"]]
        sec["body_text"] = text[sec["body_start_offset"] : sec["end_offset"]]

    return sections


def _split_section_units(sec_text: str, sec_start_offset: int) -> list[tuple[int, str]]:
    """Split a section into sentence/sub-clause units preserving exact file offsets."""
    units: list[tuple[int, str]] = []
    block_pos = 0
    for block_sep in RE_BLOCK_SPLIT.finditer(sec_text):
        block = sec_text[block_pos : block_sep.start()]
        units.extend(_split_block_sentences(block, sec_start_offset + block_pos))
        block_pos = block_sep.end()
    if block_pos < len(sec_text):
        units.extend(_split_block_sentences(sec_text[block_pos:], sec_start_offset + block_pos))
    return units


def _split_block_sentences(block: str, block_offset: int) -> list[tuple[int, str]]:
    if not block.strip():
        return []
    out: list[tuple[int, str]] = []
    pos = 0
    for m in RE_SENTENCE_BOUNDARY.finditer(block):
        seg = block[pos : m.start()]
        if seg.strip():
            out.append((block_offset + pos, seg))
        pos = m.end()
    tail = block[pos:]
    if tail.strip():
        out.append((block_offset + pos, tail))
    return out


def _verbatim_quote(full_text: str, abs_start: int, abs_end: int, max_len: int = 240) -> str:
    """Return an exact verbatim substring from full_text covering [abs_start, abs_end)."""
    line_start = full_text.rfind("\n", 0, abs_start)
    line_start = 0 if line_start == -1 else line_start + 1
    line_end = full_text.find("\n", max(abs_start, abs_end - 1))
    if line_end == -1:
        line_end = len(full_text)

    raw_span = full_text[line_start:line_end].strip("\r\n ")
    if len(raw_span) <= max_len:
        return raw_span

    # Fall back to a verbatim window centered around the matched token
    rel_start = max(0, abs_start - line_start)
    rel_end = max(rel_start + 1, abs_end - line_start)
    pad = max(20, (max_len - (rel_end - rel_start)) // 2)
    win_start = max(0, rel_start - pad)
    win_end = min(len(raw_span), win_start + max_len)
    return raw_span[win_start:win_end].strip()


def _first_non_empty_line(text: str) -> str:
    for line in text.splitlines():
        s = line.strip()
        if s:
            return s[:240]
    return ""


def verify_contract_text(text: str, filename: str = "<contract>") -> dict[str, Any]:
    """Deterministically audit a .md or .txt commercial contract for omissions and toxic clauses."""
    sections = extract_sections(text)
    findings: list[dict[str, Any]] = []
    seen_finding_keys: set[tuple[str, int]] = set()

    def _add_finding(
        code: str,
        severity: str,
        clause_ref: str,
        line: int,
        quote: str,
        remediation: str,
    ) -> None:
        dedup_key = (code, line)
        if dedup_key in seen_finding_keys:
            return
        seen_finding_keys.add(dedup_key)
        findings.append(
            {
                "code": code,
                "severity": severity,
                "clause_ref": clause_ref,
                "line": line,
                "quote": quote,
                "remediation": remediation,
            }
        )

    # 1. Mandatory baseline clauses presence check
    mandatory_status: dict[str, dict[str, Any]] = {}
    doc_anchor = _first_non_empty_line(text)

    for clause_spec in MANDATORY_CLAUSES:
        key = clause_spec["key"]
        heading_re = clause_spec["heading_re"]
        body_re = clause_spec["body_re"]
        matched_sec: dict[str, Any] | None = None

        # Prefer explicit heading match first, then body match
        for sec in sections:
            if heading_re.search(sec["clause_ref"]):
                matched_sec = sec
                break
        if matched_sec is None:
            for sec in sections:
                flat_sec = sec["text"].replace("\r", " ").replace("\n", " ")
                if body_re.search(flat_sec):
                    matched_sec = sec
                    break

        if matched_sec is not None:
            mandatory_status[key] = {
                "present": True,
                "clause_ref": matched_sec["clause_ref"],
                "line": matched_sec["start_line"],
            }
        else:
            mandatory_status[key] = {
                "present": False,
                "clause_ref": None,
                "line": None,
            }
            _add_finding(
                code=f"missing_mandatory_clause:{key}",
                severity="high",
                clause_ref="Document-wide (Missing Clause)",
                line=1,
                quote=doc_anchor or filename,
                remediation=clause_spec["remediation"],
            )

    # 2. Toxic clause detection with sentence-level negation guards
    auto_renewal_rule = next(r for r in TOXIC_RULES if r["code"] == "toxic_auto_renewal_trap")

    for sec in sections:
        sec_ref = sec["clause_ref"]
        body_text = sec["body_text"]
        if not body_text.strip():
            continue
        sec_flat = body_text.replace("\r", " ").replace("\n", " ")
        sec_has_opt_out = bool(RE_OPT_OUT_WINDOW.search(sec_flat))
        units = _split_section_units(body_text, sec["body_start_offset"])

        for unit_offset, unit_raw in units:
            unit_flat = unit_raw.replace("\r", " ").replace("\n", " ")

            for rule in TOXIC_RULES:
                if rule["safe_re"].search(unit_flat):
                    continue
                m = rule["toxic_re"].search(unit_flat)
                if m:
                    abs_start = unit_offset + m.start()
                    abs_end = unit_offset + m.end()
                    line_no = text.count("\n", 0, abs_start) + 1
                    quote = _verbatim_quote(text, abs_start, abs_end)
                    _add_finding(
                        code=rule["code"],
                        severity=rule["severity"],
                        clause_ref=sec_ref,
                        line=line_no,
                        quote=quote,
                        remediation=rule["remediation"],
                    )

            # Clause-level check: automatic renewal present without any opt-out notice window
            if not auto_renewal_rule["safe_re"].search(unit_flat):
                m_auto = RE_AUTO_RENEWAL_MENTION.search(unit_flat)
                if m_auto and not sec_has_opt_out:
                    abs_start = unit_offset + m_auto.start()
                    abs_end = unit_offset + m_auto.end()
                    line_no = text.count("\n", 0, abs_start) + 1
                    quote = _verbatim_quote(text, abs_start, abs_end)
                    _add_finding(
                        code="toxic_auto_renewal_trap",
                        severity="high",
                        clause_ref=sec_ref,
                        line=line_no,
                        quote=quote,
                        remediation=auto_renewal_rule["remediation"],
                    )

    missing_count = sum(1 for f in findings if f["code"].startswith("missing_mandatory_clause:"))
    toxic_count = sum(1 for f in findings if f["code"].startswith("toxic_"))
    high_count = sum(1 for f in findings if f["severity"] == "high")

    return {
        "ok": len(findings) == 0,
        "mode": "contract_text",
        "file": filename,
        "language_profile": "en",
        "clauses_extracted": len(sections),
        "mandatory_clauses": mandatory_status,
        "summary": {
            "total_findings": len(findings),
            "high_severity": high_count,
            "missing_mandatory_count": missing_count,
            "toxic_clause_count": toxic_count,
        },
        "findings": findings,
        "disclaimer": (
            "Automated pre-screening only; not formal legal advice. "
            "Escalate all high-severity findings to qualified legal counsel before execution."
        ),
    }


def verify_file(path: Path) -> dict[str, Any]:
    """Auto-detect format by file extension (.json, .md, .txt) and run deterministic audit."""
    if not path.is_file():
        return {"ok": False, "error": f"File not found: {path}"}

    ext = path.suffix.lower()
    try:
        raw = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        return {"ok": False, "error": f"Cannot read UTF-8 file: {exc}"}

    if ext == ".json":
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            return {"ok": False, "error": f"Invalid JSON: {exc.msg} (line {exc.lineno})"}
        if not isinstance(data, dict):
            return {"ok": False, "error": "JSON root must be an object"}
        return verify_contract_review(data)

    if ext in CONTRACT_EXTENSIONS:
        return verify_contract_text(raw, filename=path.name)

    return {
        "ok": False,
        "error": f"Unsupported file extension {ext!r}; supported: .json, .md, .txt",
    }


def _findings_valid(findings: list[dict[str, Any]], raw_text: str) -> bool:
    required_keys = {"code", "severity", "clause_ref", "line", "quote", "remediation"}
    for f in findings:
        if not required_keys.issubset(f.keys()):
            return False
        if not isinstance(f["line"], int) or f["line"] < 1:
            return False
        if not isinstance(f["quote"], str) or not f["quote"].strip():
            return False
        if f["quote"] not in raw_text:
            return False
        if not isinstance(f["clause_ref"], str) or not f["clause_ref"].strip():
            return False
        if not isinstance(f["remediation"], str) or not f["remediation"].strip():
            return False
    return True


def self_test() -> dict[str, Any]:
    """Run all deterministic pass/fail fixtures relative to this script's examples/ folder."""
    base = Path(__file__).resolve().parent / "examples"
    cases: list[dict[str, Any]] = []

    def _run_case(name: str, passed: bool, detail: str) -> None:
        cases.append({"name": name, "passed": passed, "detail": detail})

    # 1. Existing JSON pass fixture
    p_json_path = base / "pass_review.json"
    p_json = verify_file(p_json_path)
    _run_case(
        "pass_review.json",
        bool(p_json.get("ok") is True and p_json.get("categories_covered") == 6),
        f"ok={p_json.get('ok')}, categories={p_json.get('categories_covered')}",
    )

    # 2. Existing JSON fail fixture
    f_json_path = base / "fail_review.json"
    f_json = verify_file(f_json_path)
    f_errors = f_json.get("errors", [])
    _run_case(
        "fail_review.json",
        bool(
            f_json.get("ok") is False
            and "omitted_category:data_protection" in f_errors
            and "missing_human_counsel_disclaimer" in f_errors
        ),
        f"ok={f_json.get('ok')}, errors={len(f_errors)}",
    )

    # 3. Clean Master Services Agreement (.md)
    p_msa_path = base / "pass_msa.md"
    p_msa = verify_file(p_msa_path)
    p_msa_all_mand = all(v.get("present") for v in p_msa.get("mandatory_clauses", {}).values())
    _run_case(
        "pass_msa.md",
        bool(p_msa.get("ok") is True and p_msa_all_mand and p_msa.get("clauses_extracted", 0) >= 6),
        f"ok={p_msa.get('ok')}, clauses={p_msa.get('clauses_extracted')}, findings={len(p_msa.get('findings', []))}",
    )

    # 4. Toxic SaaS contract (.md)
    f_saas_path = base / "fail_toxic_saas.md"
    f_saas_raw = f_saas_path.read_text(encoding="utf-8")
    f_saas = verify_file(f_saas_path)
    f_saas_codes = {f["code"] for f in f_saas.get("findings", [])}
    expected_saas = {
        "toxic_unlimited_liability",
        "toxic_unilateral_termination",
        "toxic_auto_renewal_trap",
        "toxic_overbroad_ip_assignment",
        "toxic_unilateral_modification",
    }
    _run_case(
        "fail_toxic_saas.md",
        bool(
            f_saas.get("ok") is False
            and expected_saas.issubset(f_saas_codes)
            and _findings_valid(f_saas.get("findings", []), f_saas_raw)
        ),
        f"ok={f_saas.get('ok')}, codes={sorted(f_saas_codes)}",
    )

    # 5. Clean Plain-Text Service Agreement (.txt)
    p_svc_path = base / "pass_service_agreement.txt"
    p_svc = verify_file(p_svc_path)
    p_svc_all_mand = all(v.get("present") for v in p_svc.get("mandatory_clauses", {}).values())
    _run_case(
        "pass_service_agreement.txt",
        bool(p_svc.get("ok") is True and p_svc_all_mand and p_svc.get("clauses_extracted", 0) >= 7),
        f"ok={p_svc.get('ok')}, clauses={p_svc.get('clauses_extracted')}, findings={len(p_svc.get('findings', []))}",
    )

    # 6. Toxic Vendor Contract (.md) with missing confidentiality clause
    f_contract_path = base / "fail_toxic_contract.md"
    f_contract_raw = f_contract_path.read_text(encoding="utf-8")
    f_contract = verify_file(f_contract_path)
    f_contract_codes = {f["code"] for f in f_contract.get("findings", [])}
    expected_contract = {
        "missing_mandatory_clause:confidentiality",
        "toxic_unlimited_liability",
        "toxic_unilateral_termination",
        "toxic_overbroad_ip_assignment",
        "toxic_unilateral_modification",
        "toxic_auto_renewal_trap",
    }
    _run_case(
        "fail_toxic_contract.md",
        bool(
            f_contract.get("ok") is False
            and expected_contract.issubset(f_contract_codes)
            and _findings_valid(f_contract.get("findings", []), f_contract_raw)
        ),
        f"ok={f_contract.get('ok')}, codes={sorted(f_contract_codes)}",
    )

    passed = sum(1 for c in cases if c["passed"])
    failed = len(cases) - passed
    return {
        "ok": failed == 0,
        "passed": passed,
        "failed": failed,
        "cases": cases,
    }


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        res = self_test()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["ok"] else 1
    if len(argv) < 2:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error": "Usage: verify.py <review.json|contract.md|contract.txt> | --self-test",
                }
            )
        )
        return 1
    res = verify_file(Path(argv[1]))
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res.get("ok") else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
