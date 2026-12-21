# Exact Rational Incentive Mechanism & Contract Sanity Checker (`incentive-mechanism-sanity-checker`)

> **EN:** Stress-test finite principal-agent contracts, delegated-agent payment schedules, and audit budgets with exact `Fraction` arithmetic before proving theorems or deploying incentives.
> **KO:** 유한 계약·에이전트 위임·감사 메커니즘의 유인양립성(IC), 참여조건(IR), 유한책임(LL), 감사 예산 제약을 부동소수점 오차 없는 정확한 유리수(`Fraction`)로 검증합니다.

## Mathematical Constraints Checked Exactly

1. **Distribution Validity:** For every action `a`, outcome probabilities `probs[o] >= 0` and `sum(probs.values()) == 1`.
2. **Limited Liability (LL):** When `limited_liability: true`, every outcome transfer `transfers[o] >= 0`.
3. **Individual Rationality (IR):** Target action expected utility `E[t(o) - penalty(o)*audit_prob(o) | a*] - cost(a*) >= reserve_utility`.
4. **Incentive Compatibility (IC):** For every alternative action `a'`, `U(a*) >= U(a')` with exact rational comparison (no epsilon fudge!).
5. **Audit Budget Constraint:** Under `target_action`, `sum_o P(o | a*) * audit_prob(o) * audit_cost <= audit_budget`.
6. **Run Verifier:** Execute `python verify.py <mechanism.json>` and confirm `ok == true`.
