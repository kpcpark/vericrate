# Zero-Float Algorithm Crossover & Exact Benchmark Auditor (`zero-float-algorithm-benchmark`)

> **EN:** Audit algorithm crossover claims, competitive ratios, and DP/online-algorithm optimality tables using exact `fractions.Fraction` and `decimal.Decimal` arithmetic with zero floating-point drift.
> **KO:** 알고리즘 교차점(crossover), 경쟁비(competitive ratio), DP·온라인 알고리즘 최적성 벤치마크를 부동소수점 오차 없는 정확한 유리수(`Fraction`)·십진수(`Decimal`) 연산으로 검증합니다.

## When to Apply / 적용 대상

- **Algorithm Crossover Audits (교차점 검증):** Comparing exact operation counts (`baseline_ops` vs. `candidate_ops`) across measured input sizes `n` to verify persistent crossover thresholds and maximum speedup claims.
- **Competitive Ratio & Online Algorithms (경쟁비·온라인 알고리즘):** Checking exact `alg_cost / opt_cost` ratios (e.g., Ski Rental, Greedy Set Cover, Paging) against theoretical upper bounds without IEEE-754 rounding.
- **DP & Combinatorial Optimality Tables (DP·조합 최적화 비교):** Auditing exact integer or rational cost tables where claiming `optimal` requires `alg_cost == opt_cost` on every single tested instance.
- **Pre-Publication Artifact Gate (논문·리포트 발행 전 게이트):** Verifying JSON or CSV benchmark tables before placing claims into papers, READMEs, or automated regression suites.

## Supported Input Formats / 지원 입력 형식

1. **Crossover Benchmark JSON (`.json`):** Top-level `seed`, `hardware_profile`, `trials[]` (`n`, `baseline_ops`, `candidate_ops`), plus optional `claimed_crossover_n` and `claimed_max_speedup`.
2. **Competitive-Ratio Benchmark JSON (`.json`):** Top-level `seed`, `hardware_profile`, `instances[]` (`instance_id`, `alg_cost`, `opt_cost`, optional `declared_ratio`, `upper_bound`), plus optional `claimed_competitive_ratio` and `claimed_optimal`.
3. **Exact Rational CSV Table (`.csv`):** Required headers `instance_id,alg_cost,opt_cost` with optional `declared_ratio,upper_bound,seed,claimed_optimal`. Accepts exact fractions (`7/5`, `19/10`), integers (`19`), and exact base-10 decimals (`1.4`, `1.9`), parsed losslessly via `Fraction(Decimal(...))`.

## Step-by-Step Zero-Float Protocol / 단계별 무부동소수점 검증 절차

1. **Encode Exact Inputs (정확한 입력 인코딩):** Store all JSON costs, ratios, and bounds as exact integers (`4096`) or exact rational strings (`"16/5"`, `"19/10"`). Never emit raw JSON floating-point literals (`3.2`, `1.3333333`) or `NaN`/`Infinity`.
2. **Bind Reproducibility Metadata (재현성 메타데이터 고정):** Include a deterministic `seed` (integer or non-empty string) and `hardware_profile` in JSON artifacts, and ensure every `n` or `instance_id` is unique and non-empty.
3. **Compute Exact Arithmetic (정확한 유리수 연산):** Convert every integer, `"p/q"` string, or CSV decimal into `fractions.Fraction` with zero `float` intermediates; reject any `opt_cost <= 0`, `alg_cost < 0`, or zero denominator immediately.
4. **Verify Bounds & Claims (상한·교차점·최적성 검증):**
   - **Crossover mode:** `claimed_crossover_n` MUST equal the smallest tested `n` inside `[min_n, max_n]` from which `candidate_ops <= baseline_ops` persists for all larger tested `n`; `claimed_max_speedup` MUST equal exact `max(baseline_ops / candidate_ops)`.
   - **Ratio / CSV mode:** Every row MUST satisfy `declared_ratio == alg_cost / opt_cost`, `exact_ratio <= upper_bound`, and (when `claimed_optimal: true`) `exact_ratio == 1`.
5. **Run Deterministic Verifier (결정론적 검증기 실행):** Run `python verify.py <artifact.json|table.csv>` (or `python verify.py --self-test`) and require `"ok": true` before publishing any benchmark result.

## Failure-Code Self-Repair Loop / 오류 코드별 자가 수정 루프

If `verify.py` exits non-zero, repair every reported code and re-run until `"ok": true` and `"errors": []`:

| Error Code Prefix | Root Cause / 원인 | Required Self-Repair Action / 수정 조치 |
| :--- | :--- | :--- |
| `float_literal_rejected` | Raw JSON float (`1.5`, `4.0`) detected | Replace float with exact integer or rational string (`"3/2"`, `"4"`). |
| `non_finite_value` | `NaN`, `Inf`, or `-Infinity` token present | Remove non-finite entries and recompute exact finite rational values. |
| `non_positive_opt_cost` / `zero_denominator` | `opt_cost <= 0` or `p/0` denominator | Fix degenerate instance or exclude invalid zero-OPT division from ratio claims. |
| `ratio_mismatch` / `max_speedup_mismatch` | Declared ratio differs from exact `p/q` | Replace rounded decimal (`1.3333333`) with exact reduced fraction (`"4/3"`). |
| `upper_bound_violated` / `competitive_ratio_bound_violated` | Instance ratio exceeds claimed upper bound | Tighten algorithm or update claimed bound to exact `exact_max_ratio`. |
| `optimality_claim_violated` | `claimed_optimal: true` with `alg != opt` | Set `claimed_optimal: false` or resolve suboptimal instance. |
| `crossover_mismatch` / `crossover_out_of_measured_range` | Claimed `n` disagrees with measured persistence | Set `claimed_crossover_n` to `exact_crossover_n` or expand tested range. |
| `missing_deterministic_seed` / `duplicate_instance_id` | Missing seed/ID or duplicated key | Add deterministic `seed`/`hardware_profile` and deduplicate IDs or `n`. |

## Benchmark Table Output Template / 벤치마크 결과 보고 템플릿

```markdown
### Exact Benchmark Verification Summary (`seed=<SEED>`, `<HARDWARE_PROFILE>`)

| Instance / `n` | Candidate / `ALG` | Baseline / `OPT` | Exact Ratio or Speedup (`p/q`) | Bound / Crossover Status |
| :--- | ---: | ---: | ---: | :--- |
| `ski-b10-d10-worst` | `19` | `10` | `19/10` | `<= 19/10` (PASS) |
| `n=128` | `655360` | `2097152` | `16/5` | persistent `n >= 32` (PASS) |

- **Verifier Command:** `python verify.py <artifact.json|table.csv>`
- **Verifier Verdict:** `ok=true` | `exact_max_ratio` / `exact_max_speedup`: `<p/q>` | `errors=[]`
```

## Mandatory Prohibitions / 절대 금지 사항

- **No Float Rounding (부동소수점 근사 금지):** Never round `4/3` to `1.3333`, never use `abs(a - b) < 1e-6` tolerances, and never cast `Fraction` to `float` during comparison.
- **No Unmeasured Extrapolation (미측정 구간 외삽 금지):** Never claim a crossover `n` outside the empirically measured `[min_n, max_n]` set or ignore reversals at larger `n`.
- **No Silent Filtering (실패 인스턴스 은폐 금지):** Never drop worst-case rows, duplicate IDs, or `opt_cost <= 0` anomalies to force a pass.
- **No Unverified Claims (미검증 수치 게시 금지):** Never publish speedup, optimality, or competitive-ratio claims without passing `verify.py`.
