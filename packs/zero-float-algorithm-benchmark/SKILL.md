# Zero-Float Algorithm Crossover & Exact Benchmark Auditor (`zero-float-algorithm-benchmark`)

> **EN:** Verify theory-to-code algorithm benchmarks and crossover claims using exact `fractions.Fraction` arithmetic with zero floating-point ambiguity.
> **KO:** 알고리즘 복잡도·교차점(crossover) 벤치마크 주장을 부동소수점 오차 없는 정확한 유리수(`Fraction`) 연산으로 검증하여 과장된 성능 보고를 차단합니다.

## Mandatory Benchmark Rules

1. **Exact Rational Measurements:** Store all operation counts or exact rational cost metrics as integer or rational strings (`"320"`, `"15/4"`).
2. **Honest Crossover Verification:** `claimed_crossover_n` MUST be the smallest tested size `n` in `trials[]` from which `candidate_ops <= baseline_ops` holds for every tested size `>= n` (and MUST lie inside the measured `[min_n, max_n]` range).
3. **Exact Speedup Binding:** `claimed_max_speedup` MUST equal the exact rational maximum `max(baseline_ops / candidate_ops)` across `trials[]`.
4. **Reproducible Environment Metadata:** Include `seed` and `hardware_profile` for every benchmark artifact.
5. **Verify Deterministically:** Execute `python verify.py <bench.json>` before publishing any benchmark table or paper claim.
