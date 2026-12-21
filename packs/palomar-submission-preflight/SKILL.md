# Palomar Registry Submission Pre-Flight Auditor (`palomar-submission-preflight`)

> **EN:** Pre-flight formalization repositories for public formal-math registries by verifying `formalization.yaml`, `Challenge.lean` vs `Solution.lean` hygiene, and commit/DOI provenance.
> **KO:** 형식 수학 레지스트리(Palomar 호환) 제출 전 `formalization.yaml` 필수 필드·관계(relationship) 값, `Challenge.lean`/`Solution.lean` 분리 위생, 커밋 SHA 및 아카이브 출처를 사전 점검합니다.

## Pre-Flight Checklist

1. **`formalization.yaml` Hygiene:** Require `id`, `title`, `theorem_name`, `lean_toolchain`, and a valid closed `relationship` (`exact`, `equivalent`, `generalizes`, `specializes`, `partial`, `counterexample`, `formalizes`).
2. **`Challenge.lean` vs `Solution.lean` Boundary:**
   - `Challenge.lean` MUST NOT import `Solution`.
   - `Solution.lean` MUST contain zero `sorry`, zero custom `axiom`, and zero `native_decide`.
3. **Immutable Provenance:** Pin a valid 40-hex `commit_sha` and at least one public source identifier (`arxiv_id` or `doi`).
4. **Independent Notice:** This pack is an independent community pre-flight tool and implies no official endorsement by any external registry.
5. **Run Verification:** Execute `python verify.py <submission.json>` and confirm `ok == true`.
