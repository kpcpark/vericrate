# Palomar Registry Submission Pre-Flight Auditor (`palomar-submission-preflight`)

> **EN:** Production pre-flight auditor for Lean 4 formalization repositories targeting public formal-math registries. Validates `formalization.yaml`, `lean-toolchain`, `Challenge.lean` ↔ `Solution.lean` isolation, theorem signature parity, and trust-boundary hygiene (`sorry`, custom `axiom`, `native_decide`, `unsafe`, `@[implemented_by]`) after stripping Lean 4 comments and strings.
> **KO:** 공개 형식 수학 레지스트리(Palomar 호환) 제출용 Lean 4 저장소를 사전 감사하는 실전 매뉴얼입니다. Lean 4 주석(`--`, 중첩 `/- ... -/`)과 문자열을 제거한 뒤 `formalization.yaml`, `lean-toolchain`, `Challenge.lean` ↔ `Solution.lean` 격리, 정리 시그니처 일치 여부 및 신뢰 경계 위반을 결정론적으로 점검합니다.

---

## 1. When to Use / 적용 시점

- Before opening a PR or submitting a Lean 4 formalization repository to a public registry.
- After modifying `formalization.yaml`, `lean-toolchain`, `Challenge.lean`, or `Solution.lean`.
- In CI pipelines as a zero-rebuild pre-flight gate before running full `lake build` and `lean4checker`.
- **Independent Notice:** This pack is an independent community pre-flight tool and implies no official endorsement by or affiliation with any external registry or university.

## 2. Supported Input Formats / 지원 입력 형식

| Input Mode | Command | What Is Audited |
|---|---|---|
| **Lean 4 Repo Directory** | `python verify.py ./my-lean4-repo` | `lean-toolchain`, `formalization.yaml`, `Challenge.lean`, `Solution.lean`, all `*.lean` trust boundaries, theorem signature parity, hidden Unicode |
| **Submission JSON** | `python verify.py submission.json` | `formalization_yaml`, 40-hex `commit_sha`, DOI/arXiv `source_ref`, `challenge_lean`, `solution_lean` |
| **Built-In Self-Test** | `python verify.py --self-test` | Runs all bundled JSON and real Lean 4 repo fixtures deterministically |

---

## 3. Step-by-Step Verification Protocol / 단계별 검증 프로토콜

1. **Pin Toolchain & Metadata (`lean-toolchain` + `formalization.yaml`)**
   - Confirm `lean-toolchain` exists at repository root and matches `leanprover/lean4:<tag>` (e.g. `leanprover/lean4:v4.36.0`).
   - Confirm `formalization.yaml` declares non-placeholder `id`, `title`, `theorem_name`, and a closed `relationship` (`exact`, `equivalent`, `generalizes`, `generalized`, `specializes`, `restricted`, `partial`, `counterexample`, `formalizes`, `extends`, `open`).
   - If `lean_toolchain` is also present in `formalization.yaml`, keep it byte-for-byte identical to `lean-toolchain`.
2. **Enforce `Challenge.lean` ↔ `Solution.lean` Isolation**
   - `Challenge.lean` declares the target theorem statement (stub `:= by sorry` permitted ONLY in `Challenge.lean`) and **MUST NEVER** import `Solution` or declare custom axioms/unsafe helpers.
   - `Solution.lean` (and all helper `.lean` files) **MUST** preserve the exact target theorem name and type signature declared in `Challenge.lean`, with **zero** `sorry`.
3. **Strip Comments & Audit Lean Trust Boundary**
   - Run `python verify.py <repo_dir_or_json>` to strip line comments (`--`), nested block comments (`/- ... -/`), and string literals before scanning for `sorry`, custom `axiom`, `native_decide`, `unsafe`, `@[implemented_by]`, `@[extern]`, `@[csimp]`, `partial def`, `IO.`, and `run_cmd`.
4. **Escalate to Tier 2 Kernel & Tier 3 Semantic Gates (Recommended)**
   - Tier 1 static repo check: `uvx vericrate check lean <repo_dir>`
   - Tier 2 real `lake build` + `lean4checker` / `#print axioms` + Comparator + OIDC receipt:
     `uvx vericrate check lean-kernel <repo_dir> --receipt-out tier2-receipt.json`
   - Tier 3 BYOK semantic scope check against Open Rubric v1:
     `uvx vericrate check semantic <repo_dir> --provider openai --dry-run`
5. **Confirm Zero Errors:** Never report submission readiness until `verify.py` outputs `"ok": true` with `"errors": []`.

---

## 4. Failure-Code Self-Repair Loop / 실패 코드별 자가 수정 루프

When `verify.py` exits with code `1`, apply the exact fix below and re-run until `"ok": true`:

| Error Code | Root Cause | Concrete Fix |
|---|---|---|
| `missing_lean_toolchain` / `invalid_lean_toolchain` | Missing or malformed `lean-toolchain` | Write exact `leanprover/lean4:v4.x.y` tag to `lean-toolchain`. |
| `toolchain_mismatch` | `formalization.yaml` disagrees with `lean-toolchain` | Synchronize both files to the exact tested Lean 4 version. |
| `yaml_missing:<field>` | Missing or placeholder (`TBD`/`TODO`) YAML field | Populate `id`, `title`, `theorem_name`, and `relationship`. |
| `yaml_invalid_relationship:<val>` | Free-text relationship label | Replace with one of the closed allowed relationship labels. |
| `challenge_imports_solution` | `Challenge.lean` imports `Solution` | Remove `import Solution` from `Challenge.lean`; keep statements self-contained. |
| `comparator_signature_mismatch` | Theorem missing or type altered in `Solution.lean` | Restore exact theorem name and normalized type signature from `Challenge.lean`. |
| `solution_contains_sorry` | Unfinished `sorry` in `Solution.lean` | Complete the proof or narrow the claim honestly before submitting. |
| `solution_contains_custom_axiom` | Custom `axiom` declaration | Prove the lemma from Mathlib/Lean standard axioms (`propext`, `Classical.choice`, `Quot.sound`) only. |
| `solution_contains_native_decide` | Compiler-trusted `native_decide` | Replace with kernel-checked `decide`, `norm_num`, or explicit proof terms. |
| `solution_contains_unsafe` / `implemented_by` | Unverified FFI or compiler override | Remove `unsafe`, `@[implemented_by]`, `@[extern]`, and `@[csimp]`. |
| `invalid_commit_sha` / `missing_or_invalid_source_ref` | Mutable branch ref or missing DOI/arXiv | Pin full 40-hex `commit_sha` and valid arXiv ID or DOI. |
| `hidden_unicode` | Trojan Source bidi / zero-width char | Strip invisible control characters and re-verify file encoding. |

---

## 5. Structured Output Template / 출력 보고서 템플릿

```markdown
## Palomar Pre-Flight Audit Summary
- **Target:** `<repo_dir or submission.json>`
- **Toolchain:** `<leanprover/lean4:v...>`
- **Relationship:** `<exact | generalizes | ...>`
- **Matched Theorems:** `<list of Challenge <-> Solution theorem names>`
- **Verifier Status:** `PASS (0 errors)` / `FAIL (<N> errors)`

### Findings & Remediation
| File | Line | Code | Action Taken |
|---|---:|---|---|
| `Solution.lean` | 14 | `solution_contains_sorry` | Replaced stub with kernel-checked proof |
```

---

## 6. Hard Prohibitions / 금지 사항

- **Never** mask `sorry`, custom `axiom`, `native_decide`, or `unsafe` behind macros, compiler attributes, or altered `Challenge.lean` signatures.
- **Never** claim Tier 2 kernel verification without actually running `lake build` and `#print axioms` / `lean4checker`.
- **Never** skip `python verify.py <target>` or present unverified prose as a passing pre-flight receipt.
- **Never** imply official endorsement by or formal affiliation with Palomar or any university.
