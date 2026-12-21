"""Deterministic verifier for citation-verified-research-brief (optional --live public API check)."""

from __future__ import annotations

import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

ARXIV_RE = re.compile(r"^(?:[0-9]{4}\.[0-9]{4,5}(?:v[0-9]+)?|[a-z-]+(?:\.[A-Z]{2})?/[0-9]{7}(?:v[0-9]+)?)$")
DOI_RE = re.compile(r"^10\.\d{4,9}/[-._;()/:A-Za-z0-9]+$")
VALID_CONFIDENCE = {"high", "medium", "caveated"}
ALLOWED_LIVE_HOSTS = {"export.arxiv.org", "api.crossref.org", "api.datacite.org"}


def _live_head(url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() not in ALLOWED_LIVE_HOSTS:
        return False
    req = urllib.request.Request(url, headers={"User-Agent": "VeriCrate-BriefVerifier/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=12) as resp:
            return int(resp.status) == 200
    except Exception:
        return False


def verify_brief(data: dict[str, Any], *, live: bool = False) -> dict[str, Any]:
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
        if arxiv_id and not ARXIV_RE.fullmatch(str(arxiv_id).strip()):
            errors.append(f"ref[{rid}]:invalid_arxiv_format")
        if doi and not DOI_RE.fullmatch(str(doi).strip()):
            errors.append(f"ref[{rid}]:invalid_doi_format")
        if not ref.get("authors") or not isinstance(ref.get("authors"), list):
            errors.append(f"ref[{rid}]:missing_authors")

        if live and arxiv_id and ARXIV_RE.fullmatch(str(arxiv_id).strip()):
            ok_live = _live_head(f"https://export.arxiv.org/api/query?id_list={urllib.parse.quote(str(arxiv_id))}")
            if not ok_live:
                errors.append(f"ref[{rid}]:arxiv_live_check_failed")
        if live and doi and DOI_RE.fullmatch(str(doi).strip()):
            enc = urllib.parse.quote(str(doi), safe="")
            api = "https://api.datacite.org/dois/" if str(doi).startswith("10.5281/") else "https://api.crossref.org/works/"
            if not _live_head(api + enc):
                errors.append(f"ref[{rid}]:doi_live_check_failed")

    claims = data.get("claims")
    if not isinstance(claims, list) or not claims:
        errors.append("missing_claims")
        claims = []

    for idx, claim in enumerate(claims):
        if not isinstance(claim, dict):
            errors.append(f"claim[{idx}]:not_object")
            continue
        cid = claim.get("id", f"C{idx+1}")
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
        "references_checked": len(refs),
        "claims_checked": len(claims),
        "errors": errors,
    }


def self_test() -> dict[str, Any]:
    base = Path(__file__).resolve().parent / "examples"
    pass_res = verify_brief(json.loads((base / "pass_brief.json").read_text(encoding="utf-8")))
    fail_res = verify_brief(json.loads((base / "fail_brief.json").read_text(encoding="utf-8")))
    passed = 0
    failed = 0
    if pass_res["ok"]:
        passed += 1
    else:
        failed += 1
    if not fail_res["ok"] and "claim[C1]:uncited_claim" in fail_res["errors"]:
        passed += 1
    else:
        failed += 1
    return {"ok": failed == 0, "passed": passed, "failed": failed}


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        res = self_test()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["ok"] else 1
    if len(argv) < 2:
        print(json.dumps({"ok": False, "error": "Usage: verify.py <brief.json> [--live] | --self-test"}))
        return 1
    live = "--live" in argv
    data = json.loads(Path(argv[1]).read_text(encoding="utf-8"))
    res = verify_brief(data, live=live)
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
