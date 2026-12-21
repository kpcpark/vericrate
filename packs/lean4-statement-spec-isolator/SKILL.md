# Lean 4 Statement.lean Spec Isolator & Axiom Guard (`lean4-statement-spec-isolator`)

> **EN:** Isolate proof-free Lean 4 theorem statements (`*Statement.lean`) from proof implementations, enforce Mathlib/Std/Init-only imports and zero trust-boundary escapes, and pin LF-normalized SHA-256 digests in `REVIEW_GUIDE.md`.
> **KO:** Lean 4 형식화 저장소에서 정리 명세(`*Statement.lean`)를 증명 코드와 완전히 격리하고, Mathlib/Std/Init 전용 임포트·신뢰 경계 차단·`REVIEW_GUIDE.md` LF 정규화 SHA-256 고정을 강제하는 실전 감사 매뉴얼입니다.

---

## 1. When to Use / 적용 시점

- **EN:** Activate whenever preparing a Lean 4 formalization repository for journal peer review, public registry submission, or AI-assisted theorem proving where a human referee must inspect only a compact specification file rather than thousands of tactic lines.
- **KO:** 저널 심사, 공개 형식 명세 레지스트리 제출, 또는 AI 에이전트 보조 증명 과정에서 심사자가 수천 줄의 증명 전술 대신 컴팩트한 `*Statement.lean` 한 파일만 검토하고 신뢰할 수 있어야 할 때 즉시 적용합니다.
- **Scope:** Applies to every `*Statement.lean` file, companion proof modules (`*Proof.lean`, `Solution.lean`), and `REVIEW_GUIDE.md`. Operates strictly read-only (`network: none`, `filesystem: read-only`, `secrets_access: false`).

---

## 2. Supported Inputs / 지원 입력 형식

`verify.py` auto-detects three input formats and strips Lean 4 `--` line comments, nested `/- ... -/` block comments, and string literals before scanning:

1. **JSON Spec Bundle (`<spec.json>`):** Backward-compatible JSON object with `statement_source`, optional `proof_source`, and `review_guide_md`.
   ```bash
   python verify.py examples/pass_spec.json
   ```
2. **Single `*Statement.lean` File (+ optional `--review-guide`):** Audits one proof-free Lean 4 statement file and optionally checks its LF-normalized SHA-256 against a guide file.
   ```bash
   python verify.py path/to/MainStatement.lean --review-guide path/to/REVIEW_GUIDE.md
   ```
3. **Repository Directory (`<repo_dir>`):** Recursively scans all `*Statement.lean` files, checks companion `.lean` proof modules for `sorry`/`admit` and trust-boundary escapes, and validates every `*Statement.lean` digest against `<repo_dir>/REVIEW_GUIDE.md`.
   ```bash
   python verify.py path/to/lean_repo/
   ```
4. **Deterministic Self-Test:** Runs all bundled pass/fail fixtures relative to `verify.py` (independent of working directory).
   ```bash
   python verify.py --self-test
   ```

---

## 3. Step-by-Step Isolation & SHA-256 Pinning Protocol / 단계별 격리 및 고정 프로토콜

1. **Split Spec from Proof / 명세와 증명 물리 분리:**
   - Place ONLY data structures, definitions, and theorem statements (`def`, `structure`, `class`, `inductive`, `abbrev`, `theorem` signatures) inside `*Statement.lean`.
   - Restrict imports in `*Statement.lean` strictly to `Mathlib`, `Std`, or `Init` (`import Mathlib...`, `import Std...`, `import Init...`). Never import local proof modules or `Solution`.
2. **Move All Tactics Out / 모든 전술 블록 외부 이동:**
   - Keep `:= by` tactic blocks strictly inside companion proof files (e.g., `AuctionProof.lean` or `Solution.lean`) that `import ...Statement`.
   - Ensure zero `sorry`, `admit`, custom `axiom`, `native_decide`, `unsafe`, `@[implemented_by]`, `@[extern]`, `@[csimp]`, `partial def`, `IO.`, or `run_cmd` across statement and proof modules.
3. **Compute & Pin LF-Normalized SHA-256 / LF 정규화 SHA-256 계산 및 고정:**
   - Run `python verify.py path/to/MainStatement.lean` and copy the reported `statement_sha256` (computed over `text.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")` so Windows and Linux match identically).
   - Paste the exact 64-hex lowercase digest into `REVIEW_GUIDE.md` using the template in Section 5.
4. **Tier 1 Static Isolation Pre-Flight / 1단계 정적 격리 사전진단:**
   - Run `python verify.py <repo_dir>` and confirm `"ok": true` and `"errors": []`.
   - Optionally run `uvx vericrate check lean <repo_dir>` to verify repository-wide Palomar/Lean hygiene.
5. **Tier 2 Lean 4 Kernel & Axiom Verification / 2단계 커널·공리 검증:**
   - Run full `lake build`, `lean4checker` replay, `#print axioms` audit, and `Challenge`/`Solution` comparator check:
     ```bash
     uvx vericrate check lean-kernel <repo_dir> --receipt-out tier2-receipt.json
     ```
   - Confirm only standard Lean/Mathlib axioms (`propext`, `Classical.choice`, `Quot.sound`) appear.
6. **Tier 3 Semantic Scope Audit / 3단계 의미론적 정합성 감사 (BYOK):**
   - Inspect the open rubric offline (`--dry-run`) or run a model-neutral BYOK semantic check to confirm theorem statements faithfully match the paper's informal claims without weakened hypotheses:
     ```bash
     uvx vericrate check semantic <repo_dir> --dry-run
     uvx vericrate check semantic <repo_dir> --provider openai --receipt-out tier3-receipt.json
     ```

---

## 4. Failure-Code Self-Repair Loop / 실패 코드별 자가 복구 루프

When `verify.py` exits with code `1`, inspect `errors` and `findings` (`file`, `line`, `token`), apply the targeted fix below, and re-run until `"ok": true` and `"errors": []`:

| Failure Code | Root Cause / 원인 | Required Repair / 필수 조치 |
| --- | --- | --- |
| `statement_contains_proof` | `:= by` tactic block found inside `*Statement.lean` | Extract theorem type as a `def ... : Prop` (or signature) and move `:= by ...` into a companion `*Proof.lean` file. |
| `statement_contains_sorry` | `sorry` or `admit` found in `*Statement.lean` | Remove placeholders; `*Statement.lean` defines propositions/types without unfinished proof bodies. |
| `proof_contains_sorry` | `sorry` or `admit` found in proof code | Complete all proof obligations before release (zero unresolved goals). |
| `non_mathlib_import` | Import outside `Mathlib`/`Std`/`Init` in `*Statement.lean` | Inline minimal spec definitions into `*Statement.lean` or replace with standard `Mathlib`/`Std`/`Init` imports. |
| `trust_boundary_violation` | Custom `axiom`, `native_decide`, `unsafe`, `@[implemented_by]`, `@[extern]`, `@[csimp]`, `partial def`, `IO.`, or `run_cmd` | Eliminate all kernel/compiler bypasses; replace `native_decide` with kernel-checked `decide` or explicit proofs. |
| `empty_statement_spec` | No `def`/`structure`/`class`/`inductive`/`abbrev`/`theorem` found | Add the formal definitions and theorem statement declarations required for audit. |
| `missing_statement_file` | Directory has no `*Statement.lean` file | Create `<Domain>Statement.lean` containing the isolated specification. |
| `review_guide_missing_sha256` | `REVIEW_GUIDE.md` has no 64-hex SHA-256 pin | Run `python verify.py <Statement.lean>` and paste `statement_sha256` into `REVIEW_GUIDE.md`. |
| `review_guide_sha256_mismatch` | Statement changed after `REVIEW_GUIDE.md` was signed | Review the statement diff with a human reviewer, document the change, then update the 64-hex pin. |

---

## 5. `REVIEW_GUIDE.md` Pin Template / 리뷰 가이드 고정 템플릿

```markdown
# Review Guide — Isolated Specification Audit

Referees audit ONLY the proof-free `*Statement.lean` file(s) below.

| Statement File | Allowed Imports | LF-Normalized SHA-256 (64-hex) |
| --- | --- | --- |
| `MainStatement.lean` | `Mathlib.*`, `Std.*`, `Init.*` | `<paste-64-hex-statement_sha256-here>` |

## Verification Commands
1. `python verify.py .`
2. `uvx vericrate check lean-kernel .`
```

---

## 6. Prohibitions / 금지 사항

- **No Silent Spec Weakening / 명세 무단 약화 금지:** Never alter hypotheses, edge cases, or types inside `*Statement.lean` merely to make an agent's proof pass; any statement edit requires explicit diff documentation before refreshing `REVIEW_GUIDE.md`.
- **No Trust-Boundary Bypasses / 신뢰 경계 우회 금지:** Never disguise custom axioms, `sorry`, `admit`, `native_decide`, `unsafe`, or compiler-override attributes behind local helper modules or macro shims.
- **No Blind Hash Overwrites / 무검토 해시 덮어쓰기 금지:** Never regenerate and overwrite `REVIEW_GUIDE.md` SHA-256 pins automatically without verifying that the statement semantics remain intact.
- **No Privileged Side Effects / 권한 일탈 금지:** Keep auditing strictly read-only and offline; never invoke arbitrary shell pipelines, network requests, or credential reads while running this verifier.
