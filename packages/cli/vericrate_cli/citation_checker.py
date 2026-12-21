"""Live arXiv / CrossRef / DataCite citation & scope auditor (`vericrate check citations`)."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from . import ENGINE_VERSION, __version__

ALLOWED_CITATION_HOSTS: frozenset[str] = frozenset(
    {
        "export.arxiv.org",
        "api.crossref.org",
        "api.datacite.org",
    }
)

USER_AGENT = f"VeriCrate-CitationAuditor/{__version__} (+https://vericrate.dev; {ENGINE_VERSION})"

ARXIV_REGEX = re.compile(
    r"(?:arXiv:|https?://arxiv\.org/(?:abs|pdf)/)([0-9]{4}\.[0-9]{4,5}(?:v[0-9]+)?|[a-z-]+(?:\.[A-Z]{2})?/[0-9]{7}(?:v[0-9]+)?)",
    re.IGNORECASE,
)

DOI_REGEX = re.compile(
    r"\b(10\.\d{4,9}/[-._;()/:A-Za-z0-9]+)",
)

Fetcher = Callable[[str], tuple[int, str]]


def _assert_allowed_url(url: str) -> None:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(f"Only HTTPS requests are permitted; got {parsed.scheme!r}")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_CITATION_HOSTS:
        raise ValueError(f"Host {host!r} is not in allowed citation API hosts {sorted(ALLOWED_CITATION_HOSTS)}")


def default_http_get(url: str, timeout: int = 15) -> tuple[int, str]:
    """Strict allowlisted HTTPS GET using Python stdlib only."""
    _assert_allowed_url(url)
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/json, application/atom+xml, */*;q=0.5",
        },
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as err:
        body = ""
        try:
            body = err.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        return int(err.code), body


def extract_citations(text: str) -> list[dict[str, Any]]:
    """Extract unique arXiv IDs and DOIs with line numbers and surrounding context."""
    items: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()
    lines = text.splitlines()

    for line_idx, line in enumerate(lines, start=1):
        for match in ARXIV_REGEX.finditer(line):
            raw_id = match.group(1).rstrip(".,;)]}>\"'")
            norm_id = raw_id
            key = ("arxiv", norm_id.lower())
            if key not in seen:
                seen.add(key)
                items.append(
                    {
                        "kind": "arxiv",
                        "identifier": norm_id,
                        "line": line_idx,
                        "context": line.strip()[:300],
                    }
                )
        for match in DOI_REGEX.finditer(line):
            raw_doi = match.group(1).rstrip(".,;)]}>\"'`")
            # Trim unmatched trailing ')' if DOI isn't balanced
            while raw_doi.endswith(")") and raw_doi.count("(") < raw_doi.count(")"):
                raw_doi = raw_doi[:-1]
            key = ("doi", raw_doi.lower())
            if key not in seen:
                seen.add(key)
                items.append(
                    {
                        "kind": "doi",
                        "identifier": raw_doi,
                        "line": line_idx,
                        "context": line.strip()[:300],
                    }
                )
    return items


def _tokenize(text: str) -> set[str]:
    return {w for w in re.findall(r"[a-z0-9]{3,}", text.lower())}


def _verify_arxiv(arxiv_id: str, fetcher: Fetcher) -> dict[str, Any]:
    url = f"https://export.arxiv.org/api/query?id_list={urllib.parse.quote(arxiv_id)}"
    status, body = fetcher(url)
    if status != 200:
        return {"found": False, "source": "arxiv", "http_status": status, "error": f"HTTP {status}"}

    try:
        root = ET.fromstring(body)
    except ET.ParseError as exc:
        return {"found": False, "source": "arxiv", "http_status": status, "error": f"XML parse error: {exc}"}

    ns = {"atom": "http://www.w3.org/2005/Atom"}
    entry = root.find("atom:entry", ns)
    if entry is None:
        return {"found": False, "source": "arxiv", "http_status": status, "error": "No Atom entry returned"}

    title_el = entry.find("atom:title", ns)
    summary_el = entry.find("atom:summary", ns)
    id_el = entry.find("atom:id", ns)
    authors = [
        (a.findtext("atom:name", default="", namespaces=ns) or "").strip()
        for a in entry.findall("atom:author", ns)
    ]
    authors = [a for a in authors if a]
    title = re.sub(r"\s+", " ", (title_el.text if title_el is not None and title_el.text else "")).strip()
    summary = re.sub(r"\s+", " ", (summary_el.text if summary_el is not None and summary_el.text else "")).strip()

    if not title or title.lower() == "error" or not authors:
        return {
            "found": False,
            "source": "arxiv",
            "http_status": status,
            "error": f"arXiv record missing or invalid for {arxiv_id}",
        }

    return {
        "found": True,
        "source": "arxiv",
        "http_status": status,
        "url": (id_el.text or "").strip() if id_el is not None else f"https://arxiv.org/abs/{arxiv_id}",
        "title": title,
        "authors": authors,
        "abstract": summary[:600],
    }


def _verify_doi(doi: str, fetcher: Fetcher) -> dict[str, Any]:
    encoded = urllib.parse.quote(doi, safe="")
    # Query DataCite first for Zenodo/Figshare/DataCite DOIs, otherwise CrossRef first with fallback
    prefer_datacite = doi.lower().startswith(("10.5281/", "10.6084/", "10.48550/"))
    order = ("datacite", "crossref") if prefer_datacite else ("crossref", "datacite")

    last_err = "Not found"
    for provider in order:
        if provider == "crossref":
            url = f"https://api.crossref.org/works/{encoded}"
            status, body = fetcher(url)
            if status == 200:
                try:
                    data = json.loads(body)
                    msg = data.get("message", {})
                    titles = msg.get("title") or []
                    title = titles[0] if titles else ""
                    authors: list[str] = []
                    for a in msg.get("author") or []:
                        full = " ".join(
                            part for part in (a.get("given", ""), a.get("family", "")) if part
                        ).strip()
                        if full:
                            authors.append(full)
                    if title:
                        return {
                            "found": True,
                            "source": "crossref",
                            "http_status": 200,
                            "url": f"https://doi.org/{doi}",
                            "title": title,
                            "authors": authors,
                            "abstract": re.sub(r"<[^>]+>", " ", str(msg.get("abstract") or ""))[:600],
                        }
                except json.JSONDecodeError as exc:
                    last_err = f"CrossRef JSON decode error: {exc}"
            else:
                last_err = f"CrossRef HTTP {status}"
        else:
            url = f"https://api.datacite.org/dois/{encoded}"
            status, body = fetcher(url)
            if status == 200:
                try:
                    data = json.loads(body)
                    attrs = (data.get("data") or {}).get("attributes") or {}
                    titles = attrs.get("titles") or []
                    title = titles[0].get("title", "") if titles and isinstance(titles[0], dict) else ""
                    authors = [
                        c.get("name", "").strip()
                        for c in (attrs.get("creators") or [])
                        if isinstance(c, dict) and c.get("name")
                    ]
                    descriptions = attrs.get("descriptions") or []
                    abstract = ""
                    if descriptions and isinstance(descriptions[0], dict):
                        abstract = str(descriptions[0].get("description") or "")
                    if title:
                        return {
                            "found": True,
                            "source": "datacite",
                            "http_status": 200,
                            "url": f"https://doi.org/{doi}",
                            "title": title,
                            "authors": authors,
                            "abstract": abstract[:600],
                        }
                except json.JSONDecodeError as exc:
                    last_err = f"DataCite JSON decode error: {exc}"
            else:
                last_err = f"DataCite HTTP {status}"

    return {"found": False, "source": "crossref/datacite", "http_status": 404, "error": last_err}


def check_citations(
    target_file: Path,
    *,
    scope_terms: list[str] | None = None,
    offline: bool = False,
    fetcher: Fetcher | None = None,
) -> dict[str, Any]:
    """Audit all arXiv and DOI citations in a Markdown, LaTeX, or Lean file."""
    target_file = target_file.resolve()
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    if not target_file.is_file():
        return {
            "ok": False,
            "file": str(target_file),
            "verified_at": now_iso,
            "engine_version": ENGINE_VERSION,
            "error": f"File not found: {target_file}",
            "citations": [],
        }

    text = target_file.read_text(encoding="utf-8", errors="replace")
    extracted = extract_citations(text)
    http_get = fetcher or default_http_get
    norm_scope = [t.strip().lower() for t in (scope_terms or []) if t.strip()]

    results: list[dict[str, Any]] = []
    verified_count = 0
    failed_count = 0

    for item in extracted:
        entry: dict[str, Any] = dict(item)
        if offline and fetcher is None:
            entry["status"] = "extracted_offline"
            entry["found"] = None
            results.append(entry)
            continue

        try:
            if item["kind"] == "arxiv":
                meta = _verify_arxiv(item["identifier"], http_get)
            else:
                meta = _verify_doi(item["identifier"], http_get)
        except Exception as exc:
            meta = {"found": False, "error": str(exc)}

        entry.update(meta)
        if meta.get("found"):
            verified_count += 1
            entry["status"] = "verified"

            # Check author & title context signals
            context_lower = item["context"].lower()
            surnames = [
                a.split(",")[-1].strip().split()[-1].lower()
                if "," not in a
                else a.split(",")[0].strip().lower()
                for a in meta.get("authors", [])
                if a.strip()
            ]
            matched_authors = [s for s in surnames if len(s) >= 3 and s in context_lower]
            entry["context_author_match"] = bool(matched_authors)
            title_tokens = _tokenize(meta.get("title", ""))
            ctx_tokens = _tokenize(item["context"])
            overlap = sorted(title_tokens & ctx_tokens)
            entry["title_token_overlap"] = len(overlap)

            if norm_scope:
                corpus = f"{meta.get('title', '')} {meta.get('abstract', '')}".lower()
                matched_scope = [t for t in norm_scope if t in corpus]
                entry["scope_terms_matched"] = matched_scope
                entry["scope_overlap_ratio"] = round(len(matched_scope) / len(norm_scope), 3)
        else:
            failed_count += 1
            entry["status"] = "failed"

        results.append(entry)

    return {
        "ok": failed_count == 0,
        "file": str(target_file),
        "verified_at": now_iso,
        "engine_version": ENGINE_VERSION,
        "offline": offline and fetcher is None,
        "total_extracted": len(extracted),
        "verified_count": verified_count,
        "failed_count": failed_count,
        "allowed_hosts": sorted(ALLOWED_CITATION_HOSTS),
        "citations": results,
    }
