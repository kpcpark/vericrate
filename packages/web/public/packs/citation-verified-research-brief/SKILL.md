# Citation-Verified Research & Executive Brief (`citation-verified-research-brief`)

> **EN:** Production SOP for drafting audit-ready research and executive briefs where every factual or quantitative claim binds to a verified arXiv ID or DOI before delivery.
> **KO:** 모든 사실적·정량적 주장이 검증된 arXiv ID 또는 DOI에 1:1로 연결된 감사 대응형 리서치·경영진 브리프 작성용 실무 SOP입니다.

## 1. When to Use / 적용 시점

- **Use (적용):** Technical research memos, executive decision briefs, literature syntheses, architecture trade-off reports, and policy/compliance analyses that cite papers, benchmarks, or formal artifacts.
- **Skip (비적용):** Informal brainstorm notes, creative drafts, or pure internal status logs containing no external literature claims.
- **Delivery Gate (출고 관문):** Never deliver a brief until offline structural verification (`verify.py`) exits `0` (`ok == true`) and, when online, live citation auditing confirms every arXiv ID and DOI resolves.

## 2. Supported Input Formats / 지원 입력 포맷

1. **Markdown Research Brief (`.md`) — Daily Practitioner Format (실무 기본 포맷):**
   - Narrative brief with inline numeric citations (`[1]`, `[2]`, `[1, 2]`, `[1-3]`), inline `arXiv:YYMM.NNNNN` IDs, or inline DOIs (`10.xxxx/...`).
   - Must include a `## References` (or `## 참고문헌`) section with numbered entries starting at `[1]`, each anchored to a valid arXiv ID or DOI.
2. **Structured Brief JSON (`.json`) — Machine-Readable Pipeline Format (파이프라인 포맷):**
   - JSON object with `title`, `decision_scope`, `references[]` (`id`, `title`, `authors`, `arxiv_id`/`doi`), and `claims[]` (`id`, `statement`, `source_ids`, `scope_note`, `confidence` in `high | medium | caveated`).

## 3. Step-by-Step Verification Protocol / 단계별 검증 프로토콜

1. **Gather Primary Sources First (1차 원문 확보):** Record exact `arXiv` ID (`YYMM.NNNNN[vN]`) or `DOI` (`10.<prefix>/<suffix>`) from retrieved metadata—never from model memory.
2. **Draft with Explicit Scope & Inline Anchors (범위 명시 및 인라인 인용 작성):**
   - State `Decision Scope` / `결정 범위` upfront so readers know the exact boundary of conclusions.
   - Attach `[N]`, `arXiv:...`, or `DOI` directly to every sentence containing metrics (`%`, `$`, `x`/`배`, `ms`/`GB`) or empirical assertions (`outperforms`, `reduces`, `increases`, `achieves`, `proves`, `감소`, `증가`, `향상`, `입증`).
3. **Run Offline Deterministic Gate (오프라인 결정론 검증):**
   ```bash
   python verify.py brief.md
   python verify.py brief.json
   ```
   Confirm exit code `0` and `"ok": true`. Every check runs locally with Python stdlib only and zero secret access.
4. **Run Live Citation & Scope Audit (라이브 인용·스코프 감사):**
   When network access to `export.arxiv.org`, `api.crossref.org`, and `api.datacite.org` is permitted, verify live bibliographic existence and topic scope alignment:
   ```bash
   uvx vericrate check citations brief.md --scope-terms "retrieval,verification,lean"
   python verify.py brief.md --live
   ```
   Confirm `failed_count == 0`, author/title context match, and non-zero scope term overlap before final sign-off.

## 4. Failure-Code Self-Repair Loop / 실패 코드 자가 복구 루프

When `verify.py` exits `1`, inspect `findings[]` / `errors[]`, apply the exact repair below, and re-run until `ok == true`:

| Failure Code | Root Cause (원인) | Deterministic Repair Action (복구 조치) |
| --- | --- | --- |
| `missing_references_section` | Missing `## References` / `## 참고문헌` or no `[1]` entry | Add `## References` (or `## 참고문헌`) with numbered `[1]`..`[N]` scholarly entries. |
| `dangling_citation` | Inline `[N]` points to a missing reference ID | Add the verified `[N]` entry to References or fix the citation index typo. |
| `orphan_reference` | Reference `[N]` is never cited in the body | Cite `[N]` on the specific supporting claim sentence or remove the unused entry. |
| `malformed_arxiv_id` | Invalid arXiv `YYMM` (e.g., month `13`) or syntax | Re-fetch the exact identifier from `https://arxiv.org/abs/...` and replace. |
| `malformed_doi` | Broken `10.xxxx/...` prefix/suffix syntax | Copy canonical DOI directly from `https://doi.org/...` metadata. |
| `placeholder_citation` | Draft token (`TBD`, `TODO`, `10.9999/`, `arXiv:9999.`) | Replace with a real verified source or delete the unsupported claim. |
| `uncited_factual_claim` | Quantitative or empirical sentence lacks inline anchor | Attach verified `[N]` / `arXiv:` / `DOI` directly to that sentence, or qualify/remove it. |
| `unverified_external_url` | Raw non-scholarly URL without arXiv/DOI backing | Replace with scholarly arXiv/DOI link, or pair the URL in References with a valid DOI/arXiv ID. |
| `reference_missing_identifier` | Reference entry lists title only without arXiv/DOI | Append the canonical `arXiv:` ID or `DOI:` to the reference entry. |
| `claim[C]:uncited_claim` | JSON claim has empty `source_ids` | Bind `source_ids` to declared `references[].id` and fill `scope_note` + `confidence`. |

## 5. Output Brief Template / 출력 브리프 템플릿

```markdown
# Research Brief: <Concise Decision Title>

- **Decision Scope:** <Exact technical/business boundary and target audience>
- **Date:** YYYY-MM-DD

## Executive Summary
- <Core finding anchored with exact scope caveat> [1].
- <Secondary empirical comparison or formal guarantee> [2].

## Evidence & Quantitative Findings
<Focused analysis where every quantitative or empirical sentence carries [1], [2], or [1, 2].>

| Dimension | Verified Evidence | Source |
| --- | --- | --- |
| Grounding | Retrieval-augmented generation exposes source passages for verification. | [1] |

## Scope Limits & Caveats
- <Finite-sample, benchmark, or toolchain constraints stated explicitly> [1, 2].

## References
[1] Author A, Author B (2020). Paper Title. arXiv:2005.11401 (https://arxiv.org/abs/2005.11401). DOI: 10.48550/arXiv.2005.11401
[2] Author C (2021). Paper Title. DOI: 10.1007/978-3-030-79876-5_37 (https://doi.org/10.1007/978-3-030-79876-5_37)
```

For automated JSON pipelines, emit `{title, decision_scope, references: [{id, title, authors, arxiv_id|doi}], claims: [{id, statement, source_ids, scope_note, confidence}]}` and verify with `python verify.py brief.json`.

## 6. Hard Prohibitions / 절대 금지 사항

1. **No Fabricated Identifiers (식별자 날조 금지):** Never invent, guess, or complete a DOI or arXiv ID from memory. If no verified source exists, state the gap explicitly instead of fabricating a citation.
2. **No Abstract-Only Overclaiming (초록만으로 본문 입증 과장 금지):** Never cite an unread abstract or paper title as full-text proof of a theorem, benchmark margin, or production SLA.
3. **No Scope Inflation (범위 과대 해석 금지):** Never generalize a conditional theorem, narrow benchmark, or pinned-toolchain result into an unconditional universal claim.
4. **No Raw Unbacked Web Links (미검증 단독 URL 금지):** Do not substantiate empirical claims with bare non-scholarly links (such as `https://example.com/blog`) lacking an arXiv ID or DOI anchor.
5. **No Gate Bypass (검증 우회 금지):** Never strip metrics, weaken wording solely to evade detection, or deliver a brief whose `verify.py` or `vericrate check citations` exit status is non-zero.
