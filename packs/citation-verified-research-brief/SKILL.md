# Citation-Verified Research & Executive Brief (`citation-verified-research-brief`)

> **EN:** Produce audit-ready executive and literature briefs where every quantitative or factual claim binds to a verified arXiv ID or DOI.
> **KO:** 모든 정량적·사실적 주장이 검증된 arXiv ID 또는 DOI에 1:1로 연결된 감사 대응형 리서치·경영진 브리프를 작성합니다.

## Mandatory Workflow

1. **Collect Primary References First:** Never cite papers from memory. Record each reference with an exact `id`, `title`, `authors`, and either `arxiv_id` (`YYMM.NNNNN`) or `doi` (`10.<prefix>/<suffix>`).
2. **Anchor Every Claim:** Every entry in `claims[]` MUST specify `statement`, `source_ids` (non-empty list pointing to declared `references[].id`), `scope_note`, and `confidence` (`high`, `medium`, `caveated`).
3. **Preserve Scope Fidelity:** Never broaden a paper's finite or conditional theorem into an unconditional executive claim; record exact caveats in `scope_note`.
4. **Verify Before Delivery:** Run `python verify.py <brief.json>` (and `python verify.py <brief.json> --live` or `vericrate check citations <brief.md>` when network access to `export.arxiv.org`, `api.crossref.org`, and `api.datacite.org` is available). Deliver ONLY when `ok == true`.

## Output Schema

```json
{
  "title": "Executive Brief Title",
  "decision_scope": "Exact scope and audience",
  "references": [
    { "id": "R1", "title": "...", "authors": ["..."], "arxiv_id": "2611.23622", "doi": "10.5281/zenodo.24657386" }
  ],
  "claims": [
    { "id": "C1", "statement": "...", "source_ids": ["R1"], "scope_note": "...", "confidence": "high" }
  ]
}
```
