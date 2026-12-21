"""Deterministic verifier for citation-verified-research-brief (JSON & Markdown, optional --live)."""

from __future__ import annotations

import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

# Strict format patterns
ARXIV_NEW_RE = re.compile(r"^(\d{2})(\d{2})\.(\d{4,5})(?:v([1-9]\d*))?$")
ARXIV_OLD_RE = re.compile(r"^([a-z-]+(?:\.[A-Z]{2})?)/(\d{2})(\d{2})(\d{3})(?:v([1-9]\d*))?$")
DOI_STRICT_RE = re.compile(r"^10\.\d{4,9}/[-._;()/:A-Za-z0-9]+$")
VALID_CONFIDENCE = {"high", "medium", "caveated"}

# Allowlisted public scholarly API hosts for optional --live verification
ALLOWED_LIVE_HOSTS = frozenset({"export.arxiv.org", "api.crossref.org", "api.datacite.org"})

# Scholarly identifier URL hosts accepted without an additional DOI/arXiv anchor
SCHOLARLY_URL_HOSTS = frozenset(
    {
        "arxiv.org",
        "export.arxiv.org",
        "doi.org",
        "dx.doi.org",
        "zenodo.org",
        "orcid.org",
        "api.crossref.org",
        "api.datacite.org",
    }
)

# Markdown extraction patterns
FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
REF_HEADING_RE = re.compile(
    r"^(#{1,3})\s+(?:References|Bibliography|참고\s*문헌)\s*$",
    re.IGNORECASE,
)
REF_ENTRY_RE = re.compile(r"^\s*(?:[-*]\s*)?\[(\d+)\]\s*(.+?)\s*$")
INLINE_CITE_RE = re.compile(r"(?<!\[)\[(\d+(?:\s*(?:[-–]\s*\d+|,\s*\d+))*)\](?!:)")
INLINE_PLACEHOLDER_RE = re.compile(
    r"\[(?:TBD|TODO|TBA|FIXME|\?|citation\s+needed|source\s+needed|출처\s*필요)\]",
    re.IGNORECASE,
)
WORD_PLACEHOLDER_RE = re.compile(r"\b(?:TBD|TODO|TBA|FIXME)\b", re.IGNORECASE)
INLINE_CODE_RE = re.compile(r"`[^`]*`")
URL_RE = re.compile(r"https?://[A-Za-z0-9\-._~:/?#@!$&*+,;=%]+", re.IGNORECASE)
ARXIV_CANDIDATE_RE = re.compile(
    r"(?:arXiv\s*:\s?|https?://arxiv\.org/(?:abs|pdf)/)([A-Za-z0-9._/\-]+)",
    re.IGNORECASE,
)
DOI_PREFIX_CANDIDATE_RE = re.compile(
    r"(?:\bdoi\s*:\s?|https?://(?:dx\.)?doi\.org/)([A-Za-z0-9\-._;()/:+~=?#%&@!]+)",
    re.IGNORECASE,
)
BARE_DOI_CANDIDATE_RE = re.compile(
    r"(?<![A-Za-z0-9./])(10\.\d{1,9}/[A-Za-z0-9\-._;()/:+~=?#%&@!]*)"
)

# Claim detection patterns (EN + KO)
QUANTITATIVE_CLAIM_RE = re.compile(
    r"(?:"
    r"(?<!\w)\d+(?:[.,]\d+)?\s*(?:%p|%|percent(?:age)?|퍼센트)"
    r"|(?:\$\s*\d+(?:[.,]\d+)?(?:\s*[KMBT])?|\d+(?:[.,]\d+)?\s*(?:USD|EUR|KRW|억원|만원|조원|달러)\b)"
    r"|(?<!0)(?<!\w)\d+(?:[.,]\d+)?\s*(?:x|×|배)(?![A-Za-z0-9_])"
    r"|(?<!\w)\d+(?:[.,]\d+)?\s*(?:ms|us|µs|ns|GB|MB|KB|TB|GiB|MiB|Gbps|Mbps|QPS|RPS|TPS|TFLOPS|FLOPS|tok/s|tokens/s|밀리초)(?![A-Za-z0-9_])"
    r")",
    re.IGNORECASE,
)
EMPIRICAL_VERB_EN_RE = re.compile(
    r"\b(?:outperforms?|outperformed|reduces?|reduced|reducing|increases?|increased|increasing"
    r"|achieves?|achieved|proves?|proved|proven|demonstrates?|demonstrated"
    r"|improves?|improved|accelerates?|accelerated|eliminates?|eliminated"
    r"|lowers?|lowered|doubles?|triples?|cuts?)\b",
    re.IGNORECASE,
)
EMPIRICAL_VERB_KO_RE = re.compile(
    r"(?:감소|증가|향상|입증|달성|능가|단축|절감|증명)(?:했|하|시|됨|되|한|된|입|합|\b|\s|[.,])"
)
METADATA_LINE_RE = re.compile(
    r"^\s*(?:[-*]\s*)?(?:\*\*)?(?:date|author|authors|prepared\s+by|owner|audience|"
    r"decision\s+scope|scope|status|version|review\s+date|"
    r"작성일|작성자|대상|결정\s*범위|검토\s*범위|상태|버전)(?:\*\*)?\s*[:：]",
    re.IGNORECASE,
)
TABLE_SEP_RE = re.compile(r"^\s*\|?\s*:?-{3,}:?\s*(?:\|\s*:?-{3,}:?\s*)+\|?\s*$")
LIST_ITEM_RE = re.compile(r"^\s*(?:[-*+]|\d+\.)\s+(.+)$")

PLACEHOLDER_TOKENS = frozenset({"TBD", "TODO", "TBA", "FIXME", "PENDING", "N/A", "NONE", "XXX", "XXXX"})
PLACEHOLDER_DOI_PREFIXES = ("10.9999/", "10.0000/", "10.xxxx/")


def _clean_token(raw: str) -> str:
    tok = raw.strip().rstrip(".,;:]}>\"'`")
    while tok.endswith(")") and tok.count("(") < tok.count(")"):
        tok = tok[:-1]
    return tok


def _validate_arxiv_id(raw_token: str) -> tuple[str | None, str]:
    """Validate an arXiv identifier. Returns (error_code_or_None, normalized_id)."""
    tok = _clean_token(raw_token)
    if tok.lower().endswith(".pdf"):
        tok = tok[:-4]
    upper = tok.upper()
    if (
        not tok
        or upper in PLACEHOLDER_TOKENS
        or any(p in upper for p in ("TBD", "TODO", "XXXX", "FAKE", "PLACEHOLDER"))
        or tok.startswith(("0000.", "9999."))
        or re.fullmatch(r"\d{4}\.0+(?:v\d+)?", tok)
    ):
        return "placeholder_citation", tok

    m_new = ARXIV_NEW_RE.fullmatch(tok)
    if m_new:
        yy = int(m_new.group(1))
        mm = int(m_new.group(2))
        seq = m_new.group(3)
        if not (1 <= mm <= 12) or yy == 99 or yy < 7 or (yy == 7 and mm < 4) or int(seq) == 0:
            return "malformed_arxiv_id", tok
        return None, tok

    m_old = ARXIV_OLD_RE.fullmatch(tok)
    if m_old:
        yy = int(m_old.group(2))
        mm = int(m_old.group(3))
        seq = m_old.group(4)
        if not (1 <= mm <= 12) or (7 < yy < 91) or int(seq) == 0:
            return "malformed_arxiv_id", tok
        return None, tok

    return "malformed_arxiv_id", tok


def _validate_doi(raw_token: str) -> tuple[str | None, str]:
    """Validate a DOI identifier. Returns (error_code_or_None, normalized_doi)."""
    tok = _clean_token(raw_token)
    lower = tok.lower()
    upper = tok.upper()
    if (
        not tok
        or upper in PLACEHOLDER_TOKENS
        or lower.startswith(PLACEHOLDER_DOI_PREFIXES)
        or any(p in upper for p in ("TBD", "TODO", "XXXX", "FAKE", "PLACEHOLDER"))
    ):
        return "placeholder_citation", tok

    if not DOI_STRICT_RE.fullmatch(tok):
        return "malformed_doi", tok

    suffix = tok.split("/", 1)[1]
    if len(suffix) < 2 or not any(ch.isalnum() for ch in suffix):
        return "malformed_doi", tok

    return None, tok


def _is_scholarly_host(host: str) -> bool:
    h = host.lower().strip()
    return h in SCHOLARLY_URL_HOSTS or any(h.endswith("." + allowed) for allowed in SCHOLARLY_URL_HOSTS)


def _live_get(url: str) -> tuple[int, str]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in ALLOWED_LIVE_HOSTS:
        return 0, ""
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": "VeriCrate-BriefVerifier/1.1",
            "Accept": "application/json, application/atom+xml, */*;q=0.5",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            return int(resp.status), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as err:
        return int(err.code), ""
    except Exception:
        return 0, ""


def _live_check_arxiv(arxiv_id: str) -> bool:
    url = f"https://export.arxiv.org/api/query?id_list={urllib.parse.quote(arxiv_id)}"
    status, body = _live_get(url)
    return status == 200 and "<entry>" in body and "<author>" in body


def _live_check_doi(doi: str) -> bool:
    enc = urllib.parse.quote(doi, safe="")
    prefer_datacite = doi.lower().startswith(("10.5281/", "10.6084/", "10.48550/"))
    urls = (
        [f"https://api.datacite.org/dois/{enc}", f"https://api.crossref.org/works/{enc}"]
        if prefer_datacite
        else [f"https://api.crossref.org/works/{enc}", f"https://api.datacite.org/dois/{enc}"]
    )
    for url in urls:
        status, _ = _live_get(url)
        if status == 200:
            return True
    return False


def verify_brief(data: dict[str, Any], *, live: bool = False) -> dict[str, Any]:
    """Verify structured JSON research brief format (backward-compatible schema)."""
    errors: list[str] = []
    if not isinstance(data.get("title"), str) or len(data["title"].strip()) < 6:
        errors.append("missing_or_short_title")
    if not isinstance(data.get("decision_scope"), str) or len(data["decision_scope"].strip()) < 10:
        errors.append("missing_decision_scope")

    refs = data.get("references")
    if not isinstance(refs, list) or not refs:
        errors.append("missing_references")
        refs = []

    ref_ids: set[str] = set()
    for idx, ref in enumerate(refs):
        if not isinstance(ref, dict):
            errors.append(f"ref[{idx}]:not_object")
            continue
        rid = ref.get("id")
        if not isinstance(rid, str) or not rid.strip():
            errors.append(f"ref[{idx}]:missing_id")
            continue
        if rid in ref_ids:
            errors.append(f"ref[{idx}]:duplicate_id:{rid}")
        ref_ids.add(rid)

        arxiv_id = ref.get("arxiv_id")
        doi = ref.get("doi")
        if not arxiv_id and not doi:
            errors.append(f"ref[{rid}]:missing_arxiv_or_doi")

        arxiv_valid = False
        if arxiv_id:
            err_code, norm_arxiv = _validate_arxiv_id(str(arxiv_id))
            if err_code is not None:
                errors.append(f"ref[{rid}]:invalid_arxiv_format")
            else:
                arxiv_valid = True
                if live and not _live_check_arxiv(norm_arxiv):
                    errors.append(f"ref[{rid}]:arxiv_live_check_failed")

        doi_valid = False
        if doi:
            err_code, norm_doi = _validate_doi(str(doi))
            if err_code is not None:
                errors.append(f"ref[{rid}]:invalid_doi_format")
            else:
                doi_valid = True
                if live and not _live_check_doi(norm_doi):
                    errors.append(f"ref[{rid}]:doi_live_check_failed")

        if not ref.get("authors") or not isinstance(ref.get("authors"), list):
            errors.append(f"ref[{rid}]:missing_authors")

        _ = (arxiv_valid, doi_valid)

    claims = data.get("claims")
    if not isinstance(claims, list) or not claims:
        errors.append("missing_claims")
        claims = []

    for idx, claim in enumerate(claims):
        if not isinstance(claim, dict):
            errors.append(f"claim[{idx}]:not_object")
            continue
        cid = claim.get("id", f"C{idx + 1}")
        stmt = claim.get("statement")
        if not isinstance(stmt, str) or len(stmt.strip()) < 10:
            errors.append(f"claim[{cid}]:missing_statement")
        sids = claim.get("source_ids")
        if not isinstance(sids, list) or not sids:
            errors.append(f"claim[{cid}]:uncited_claim")
        else:
            for sid in sids:
                if sid not in ref_ids:
                    errors.append(f"claim[{cid}]:dangling_source_id:{sid}")
        if not isinstance(claim.get("scope_note"), str) or len(claim["scope_note"].strip()) < 8:
            errors.append(f"claim[{cid}]:missing_scope_note")
        if claim.get("confidence") not in VALID_CONFIDENCE:
            errors.append(f"claim[{cid}]:invalid_confidence")

    return {
        "ok": len(errors) == 0,
        "format": "json",
        "references_checked": len(refs),
        "claims_checked": len(claims),
        "errors": errors,
    }


def _expand_numeric_citations(expr: str) -> list[int]:
    """Expand '1', '1, 2', '1-3', '1, 3-5' into sorted citation numbers."""
    nums: list[int] = []
    for part in expr.split(","):
        piece = part.strip()
        if not piece:
            continue
        if "-" in piece or "–" in piece:
            bounds = re.split(r"[-–]", piece, maxsplit=1)
            if len(bounds) == 2 and bounds[0].strip().isdigit() and bounds[1].strip().isdigit():
                start = int(bounds[0].strip())
                end = int(bounds[1].strip())
                if 1 <= start <= end and (end - start) <= 50:
                    nums.extend(range(start, end + 1))
        elif piece.isdigit():
            val = int(piece)
            if val >= 1:
                nums.append(val)
    return nums


def _extract_identifiers_from_line(
    text: str,
    line_no: int,
) -> tuple[list[str], list[str], list[dict[str, Any]]]:
    """Extract valid arXiv IDs, valid DOIs, and malformed/placeholder findings from text."""
    valid_arxiv: list[str] = []
    valid_doi: list[str] = []
    findings: list[dict[str, Any]] = []
    seen_arxiv: set[str] = set()
    seen_doi: set[str] = set()

    for match in ARXIV_CANDIDATE_RE.finditer(text):
        err_code, norm = _validate_arxiv_id(match.group(1))
        key = norm.lower()
        if key in seen_arxiv:
            continue
        seen_arxiv.add(key)
        if err_code is not None:
            findings.append(
                {
                    "code": err_code,
                    "line": line_no,
                    "detail": norm,
                    "message": f"Invalid or placeholder arXiv identifier '{norm}'",
                }
            )
        else:
            valid_arxiv.append(norm)

    for match in DOI_PREFIX_CANDIDATE_RE.finditer(text):
        err_code, norm = _validate_doi(match.group(1))
        key = norm.lower()
        if key in seen_doi:
            continue
        seen_doi.add(key)
        if err_code is not None:
            findings.append(
                {
                    "code": err_code,
                    "line": line_no,
                    "detail": norm,
                    "message": f"Invalid or placeholder DOI '{norm}'",
                }
            )
        else:
            valid_doi.append(norm)

    for match in BARE_DOI_CANDIDATE_RE.finditer(text):
        err_code, norm = _validate_doi(match.group(1))
        key = norm.lower()
        if key in seen_doi:
            continue
        seen_doi.add(key)
        if err_code is not None:
            findings.append(
                {
                    "code": err_code,
                    "line": line_no,
                    "detail": norm,
                    "message": f"Invalid or placeholder DOI '{norm}'",
                }
            )
        else:
            valid_doi.append(norm)

    return valid_arxiv, valid_doi, findings


def _split_sentences(block: str) -> list[str]:
    """Split a paragraph block into sentences without breaking DOIs, URLs, arXiv IDs, or decimals."""
    masks: list[str] = []

    def _mask(match: re.Match[str]) -> str:
        masks.append(match.group(0))
        return f"@@M{len(masks) - 1}@@"

    protected = re.sub(
        r"https?://[A-Za-z0-9\-._~:/?#@!$&*+,;=%]+(?<![.!?])|10\.\d{1,9}/[A-Za-z0-9\-._;()/:+~=?#%&@!]+(?<![.!?])|arXiv\s*:\s*[A-Za-z0-9._/\-]+(?<!\.)|\b(?:e\.g\.|i\.e\.|et\s+al\.|vs\.|Fig\.|Eq\.|Sec\.|Ref\.|No\.|Dr\.)|\bv?\d+(?:\.\d+)+",
        _mask,
        block,
        flags=re.IGNORECASE,
    )
    parts = re.split(r"(?<=[.!?。])\s+", protected.strip())
    restored: list[str] = []
    for part in parts:
        sent = part.strip()
        if not sent:
            continue
        for idx, original in enumerate(masks):
            sent = sent.replace(f"@@M{idx}@@", original)
        restored.append(sent)
    return restored


def _sentence_has_citation(sentence: str) -> bool:
    no_code = INLINE_CODE_RE.sub("", sentence)
    if INLINE_CITE_RE.search(no_code):
        return True
    arxiv_ids, dois, _ = _extract_identifiers_from_line(sentence, 0)
    return bool(arxiv_ids or dois)


def _is_factual_claim_sentence(sentence: str) -> bool:
    stripped = sentence.strip()
    if len(stripped) < 12 or stripped.endswith("?"):
        return False
    if METADATA_LINE_RE.match(stripped):
        return False
    cleaned = INLINE_CODE_RE.sub("", stripped)
    # Remove URLs so digits in URLs do not trigger quantitative detectors
    cleaned = URL_RE.sub("", cleaned)
    if QUANTITATIVE_CLAIM_RE.search(cleaned):
        return True
    # Avoid flagging neutral scope questions ("evaluating whether...", "... 여부")
    if re.search(r"\bwhether\b|여부", cleaned, re.IGNORECASE):
        return False
    if EMPIRICAL_VERB_EN_RE.search(cleaned):
        return True
    if EMPIRICAL_VERB_KO_RE.search(cleaned):
        return True
    return False


def _extract_body_units(body_lines: list[tuple[int, str]]) -> list[tuple[int, str]]:
    """Group Markdown body lines into logical sentences and table data rows."""
    units: list[tuple[int, str]] = []
    para_lines: list[str] = []
    para_start = 0

    def _flush_para() -> None:
        nonlocal para_lines, para_start
        if para_lines:
            joined = " ".join(para_lines).strip()
            for sent in _split_sentences(joined):
                units.append((para_start, sent))
            para_lines = []
            para_start = 0

    total = len(body_lines)
    idx = 0
    while idx < total:
        line_no, raw = body_lines[idx]
        stripped = raw.strip()

        if not stripped or stripped in ("---", "***", "___"):
            _flush_para()
            idx += 1
            continue

        if HEADING_RE.match(stripped):
            _flush_para()
            idx += 1
            continue

        # Markdown table handling: skip header row + separator row, audit data rows individually
        if stripped.startswith("|") or (
            "|" in stripped and idx + 1 < total and TABLE_SEP_RE.match(body_lines[idx + 1][1].strip())
        ):
            _flush_para()
            if TABLE_SEP_RE.match(stripped):
                idx += 1
                continue
            if idx + 1 < total and TABLE_SEP_RE.match(body_lines[idx + 1][1].strip()):
                idx += 2
                continue
            row_text = " ".join(cell.strip() for cell in stripped.strip("|").split("|") if cell.strip())
            if row_text:
                units.append((line_no, row_text))
            idx += 1
            continue

        # Strip blockquote prefix
        if stripped.startswith(">"):
            stripped = stripped.lstrip(">").strip()
            if not stripped:
                _flush_para()
                idx += 1
                continue

        # Bullet / numbered list item
        m_list = LIST_ITEM_RE.match(stripped)
        if m_list:
            _flush_para()
            item_text = m_list.group(1).strip()
            if METADATA_LINE_RE.match(item_text):
                idx += 1
                continue
            item_parts = [item_text]
            item_start = line_no
            idx += 1
            while idx < total:
                next_raw = body_lines[idx][1]
                next_strip = next_raw.strip()
                if (
                    not next_strip
                    or HEADING_RE.match(next_strip)
                    or LIST_ITEM_RE.match(next_strip)
                    or next_strip.startswith("|")
                    or next_strip.startswith(">")
                ):
                    break
                if next_raw.startswith(("  ", "\t")):
                    item_parts.append(next_strip)
                    idx += 1
                else:
                    break
            for sent in _split_sentences(" ".join(item_parts)):
                units.append((item_start, sent))
            continue

        if METADATA_LINE_RE.match(stripped):
            _flush_para()
            idx += 1
            continue

        if not para_lines:
            para_start = line_no
        para_lines.append(stripped)
        idx += 1

    _flush_para()
    return units


def verify_markdown_brief(text: str, *, live: bool = False) -> dict[str, Any]:
    """Deterministically audit a Markdown research brief (.md)."""
    lines = text.splitlines()
    findings: list[dict[str, Any]] = []
    errors: list[str] = []

    def _add(code: str, line_no: int, detail: str, message: str) -> None:
        errors.append(f"{code}:{detail}" if detail else code)
        findings.append({"code": code, "line": line_no, "detail": detail, "message": message})

    # Pass 1: Separate code fences, body lines, and ## References / ## 참고문헌 section
    in_fence = False
    fence_char = ""
    fence_len = 0
    in_refs = False
    ref_heading_level = 0
    has_ref_section = False
    body_lines: list[tuple[int, str]] = []
    ref_lines: list[tuple[int, str]] = []

    for line_no, raw in enumerate(lines, start=1):
        m_fence = FENCE_RE.match(raw)
        if m_fence:
            marker = m_fence.group(1)
            if not in_fence:
                in_fence = True
                fence_char = marker[0]
                fence_len = len(marker)
            elif marker[0] == fence_char and len(marker) >= fence_len:
                in_fence = False
            continue
        if in_fence:
            continue

        m_ref_head = REF_HEADING_RE.match(raw.strip())
        if m_ref_head:
            has_ref_section = True
            in_refs = True
            ref_heading_level = len(m_ref_head.group(1))
            continue

        m_head = HEADING_RE.match(raw.strip())
        if in_refs and m_head and len(m_head.group(1)) <= ref_heading_level:
            in_refs = False

        if in_refs:
            ref_lines.append((line_no, raw))
        else:
            body_lines.append((line_no, raw))

    # Pass 2: Parse numbered entries [N] inside References section
    ref_map: dict[int, dict[str, Any]] = {}
    current_ref_id: int | None = None
    for line_no, raw in ref_lines:
        stripped = raw.strip()
        if not stripped:
            current_ref_id = None
            continue
        m_entry = REF_ENTRY_RE.match(raw)
        if m_entry:
            rid = int(m_entry.group(1))
            entry_text = m_entry.group(2).strip()
            if rid in ref_map:
                _add(
                    "duplicate_reference_id",
                    line_no,
                    f"[{rid}]",
                    f"Duplicate reference entry [{rid}] in References section",
                )
            ref_map[rid] = {
                "id": rid,
                "line": line_no,
                "raw": entry_text,
                "arxiv_ids": [],
                "dois": [],
                "urls": [],
            }
            current_ref_id = rid
        elif current_ref_id is not None:
            ref_map[current_ref_id]["raw"] += " " + stripped

    # Check 1: missing_references_section
    if not has_ref_section or 1 not in ref_map:
        _add(
            "missing_references_section",
            1,
            "",
            "Brief must contain a '## References' (or '## 참고문헌') section with at least entry [1]",
        )

    # Pass 3: Inspect each reference entry for arXiv IDs, DOIs, placeholders, and raw external URLs
    all_valid_arxiv: list[str] = []
    all_valid_dois: list[str] = []
    seen_all_arxiv: set[str] = set()
    seen_all_dois: set[str] = set()

    for rid in sorted(ref_map):
        entry = ref_map[rid]
        r_line = entry["line"]
        r_text = entry["raw"]
        r_arxiv, r_dois, id_findings = _extract_identifiers_from_line(r_text, r_line)
        entry["arxiv_ids"] = r_arxiv
        entry["dois"] = r_dois
        for a in r_arxiv:
            if a.lower() not in seen_all_arxiv:
                seen_all_arxiv.add(a.lower())
                all_valid_arxiv.append(a)
        for d in r_dois:
            if d.lower() not in seen_all_dois:
                seen_all_dois.add(d.lower())
                all_valid_dois.append(d)

        has_id_error = False
        for f in id_findings:
            has_id_error = True
            _add(f["code"], f["line"], f["detail"], f["message"])

        if WORD_PLACEHOLDER_RE.search(r_text) or INLINE_PLACEHOLDER_RE.search(r_text):
            if not any(f["code"] == "placeholder_citation" and f["line"] == r_line for f in findings):
                _add(
                    "placeholder_citation",
                    r_line,
                    f"[{rid}]",
                    f"Reference [{rid}] contains placeholder token (TBD/TODO)",
                )
            has_id_error = True

        has_scholarly_id = bool(r_arxiv or r_dois)
        urls_in_ref: list[str] = []
        has_unverified_url = False
        for um in URL_RE.finditer(r_text):
            raw_url = _clean_token(um.group(0))
            urls_in_ref.append(raw_url)
            host = (urllib.parse.urlparse(raw_url).hostname or "").lower()
            if host and not _is_scholarly_host(host) and not has_scholarly_id:
                has_unverified_url = True
                _add(
                    "unverified_external_url",
                    r_line,
                    raw_url,
                    f"Reference [{rid}] uses non-scholarly URL '{raw_url}' without a valid arXiv ID or DOI",
                )
        entry["urls"] = urls_in_ref

        if not has_scholarly_id and not has_id_error and not has_unverified_url:
            _add(
                "reference_missing_identifier",
                r_line,
                f"[{rid}]",
                f"Reference [{rid}] lacks a valid arXiv ID or DOI",
            )

    # Pass 4: Scan body lines for inline numeric citations, arXiv/DOIs, placeholders, and raw external URLs
    cited_ids: set[int] = set()
    cited_first_line: dict[int, int] = {}

    for line_no, raw in body_lines:
        if HEADING_RE.match(raw.strip()):
            continue

        # Inline placeholders like [TBD], [citation needed]
        for pm in INLINE_PLACEHOLDER_RE.finditer(raw):
            _add(
                "placeholder_citation",
                line_no,
                pm.group(0),
                f"Placeholder citation marker '{pm.group(0)}' found in brief body",
            )

        # Inline numeric citations [1], [1, 2], [1-3] (ignoring inline code spans)
        no_code = INLINE_CODE_RE.sub("", raw)
        for cm in INLINE_CITE_RE.finditer(no_code):
            for num in _expand_numeric_citations(cm.group(1)):
                cited_ids.add(num)
                cited_first_line.setdefault(num, line_no)

        # Inline arXiv IDs & DOIs
        b_arxiv, b_dois, b_id_findings = _extract_identifiers_from_line(raw, line_no)
        for a in b_arxiv:
            if a.lower() not in seen_all_arxiv:
                seen_all_arxiv.add(a.lower())
                all_valid_arxiv.append(a)
        for d in b_dois:
            if d.lower() not in seen_all_dois:
                seen_all_dois.add(d.lower())
                all_valid_dois.append(d)
        for f in b_id_findings:
            _add(f["code"], f["line"], f["detail"], f["message"])

        # Raw non-scholarly external URLs in body
        for um in URL_RE.finditer(no_code):
            raw_url = _clean_token(um.group(0))
            host = (urllib.parse.urlparse(raw_url).hostname or "").lower()
            if host and not _is_scholarly_host(host):
                _add(
                    "unverified_external_url",
                    line_no,
                    raw_url,
                    f"Raw non-scholarly external URL '{raw_url}' in body; move to References with arXiv/DOI",
                )

    # Check 2: dangling_citation
    for cid in sorted(cited_ids):
        if cid not in ref_map:
            _add(
                "dangling_citation",
                cited_first_line.get(cid, 1),
                f"[{cid}]",
                f"Inline citation [{cid}] has no matching entry in References",
            )

    # Check 3: orphan_reference
    for rid in sorted(ref_map):
        if rid not in cited_ids:
            _add(
                "orphan_reference",
                ref_map[rid]["line"],
                f"[{rid}]",
                f"Reference [{rid}] is listed in References but never cited in the brief body",
            )

    # Check 5: uncited_factual_claim
    body_units = _extract_body_units(body_lines)
    claims_checked = 0
    for line_no, sent in body_units:
        if _is_factual_claim_sentence(sent):
            claims_checked += 1
            if not _sentence_has_citation(sent):
                preview = sent if len(sent) <= 100 else sent[:97] + "..."
                _add(
                    "uncited_factual_claim",
                    line_no,
                    f"L{line_no}",
                    f"Uncited factual/quantitative claim at line {line_no}: {preview}",
                )

    # Optional --live verification against allowlisted scholarly APIs
    if live:
        for aid in all_valid_arxiv:
            if not _live_check_arxiv(aid):
                _add(
                    "arxiv_live_check_failed",
                    1,
                    aid,
                    f"Live arXiv metadata check failed for '{aid}'",
                )
        for doi in all_valid_dois:
            if not _live_check_doi(doi):
                _add(
                    "doi_live_check_failed",
                    1,
                    doi,
                    f"Live CrossRef/DataCite metadata check failed for '{doi}'",
                )

    return {
        "ok": len(errors) == 0,
        "format": "markdown",
        "references_found": len(ref_map),
        "inline_citations_found": sorted(cited_ids),
        "arxiv_ids": all_valid_arxiv,
        "dois": all_valid_dois,
        "claims_checked": claims_checked,
        "errors": errors,
        "findings": findings,
    }


def verify_file(path: Path, *, live: bool = False) -> dict[str, Any]:
    """Auto-detect JSON vs Markdown brief and run deterministic verification."""
    text = path.read_text(encoding="utf-8")
    suffix = path.suffix.lower()
    if suffix == ".json" or (suffix not in (".md", ".markdown", ".txt") and text.lstrip().startswith("{")):
        try:
            data = json.loads(text)
        except json.JSONDecodeError as exc:
            return {
                "ok": False,
                "format": "json",
                "references_checked": 0,
                "claims_checked": 0,
                "errors": [f"invalid_json:{exc.msg}"],
            }
        if not isinstance(data, dict):
            return {
                "ok": False,
                "format": "json",
                "references_checked": 0,
                "claims_checked": 0,
                "errors": ["json_root_not_object"],
            }
        return verify_brief(data, live=live)
    return verify_markdown_brief(text, live=live)


def self_test() -> dict[str, Any]:
    """Run all offline deterministic pass/fail fixtures relative to this script."""
    base = Path(__file__).resolve().parent / "examples"
    specs: list[tuple[str, bool, list[str]]] = [
        ("pass_brief.json", True, []),
        ("fail_brief.json", False, ["claim[C1]:uncited_claim", "ref[R1]:invalid_doi_format"]),
        ("pass_research_brief_en.md", True, []),
        ("pass_research_brief_ko.md", True, []),
        ("fail_uncited_claim.md", False, ["uncited_factual_claim", "orphan_reference"]),
        (
            "fail_dangling_and_bad_doi.md",
            False,
            ["dangling_citation", "malformed_doi", "placeholder_citation", "unverified_external_url"],
        ),
        (
            "fail_missing_references.md",
            False,
            ["missing_references_section", "malformed_arxiv_id", "placeholder_citation", "uncited_factual_claim"],
        ),
    ]

    passed = 0
    failed = 0
    cases: list[dict[str, Any]] = []

    for filename, expect_ok, expected_codes in specs:
        fpath = base / filename
        if not fpath.is_file():
            failed += 1
            cases.append({"file": filename, "expected_ok": expect_ok, "matched": False, "error": "missing_fixture"})
            continue

        res = verify_file(fpath, live=False)
        actual_ok = bool(res.get("ok"))
        err_list = list(res.get("errors") or [])
        finding_codes = {f.get("code", "") for f in (res.get("findings") or []) if isinstance(f, dict)}
        all_signals = set(err_list) | finding_codes

        codes_matched = all(
            (code in all_signals) or any(e == code or e.startswith(code + ":") for e in err_list)
            for code in expected_codes
        )
        matched = (actual_ok == expect_ok) and codes_matched
        if matched:
            passed += 1
        else:
            failed += 1

        cases.append(
            {
                "file": filename,
                "format": res.get("format"),
                "expected_ok": expect_ok,
                "actual_ok": actual_ok,
                "matched": matched,
                "errors": err_list,
            }
        )

    return {"ok": failed == 0, "passed": passed, "failed": failed, "cases": cases}


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        res = self_test()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["ok"] else 1
    args = [a for a in argv[1:] if a != "--live"]
    live = "--live" in argv[1:]
    if not args:
        print(json.dumps({"ok": False, "error": "Usage: verify.py <brief.json|brief.md> [--live] | --self-test"}))
        return 1
    target = Path(args[0])
    if not target.is_file():
        print(json.dumps({"ok": False, "error": f"File not found: {target}"}))
        return 1
    res = verify_file(target, live=live)
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
