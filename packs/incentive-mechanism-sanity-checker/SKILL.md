# Exact Rational Incentive Mechanism & Contract Sanity Checker (`incentive-mechanism-sanity-checker`)

> **EN:** Deterministically audit finite mechanisms, auctions, bilateral trade schedules, principal-agent contracts, and scoring rules using exact `fractions.Fraction` arithmetic—eliminating floating-point drift on IC, IR, Budget Balance, Allocation, and Coalition checks.
> **KO:** 유한 메커니즘, 경매(VCG/Myerson), 양자 거래, 주인-대리인 계약, 감사 스케줄 및 점수 규칙의 유인양립성(IC), 참여조건(IR), 예산균형, 배분 실현가능성, 담합(결탁) 이탈을 부동소수점 오차 없는 정확한 유리수(`Fraction`)로 검증합니다.

## 1. When to Apply / 적용 시점

- **EN:** Run before drafting formal proofs (Lean 4 / LaTeX), launching AI-agent delegation incentives, pricing compute/resource auctions, or deploying audit/penalty contracts where a `1/6` or `1/1000` rounding slip hides a profitable misreport.
- **KO:** 형식 증명(Lean 4/LaTeX) 착수 전, AI 에이전트 위임 보상표·경매 지불 규칙·감사 패널티 계약 배포 전에 부동소수점 반올림으로 가려지는 미세한 이탈 유인을 사전 차단할 때 적용합니다.

## 2. Supported Input Formats / 지원 입력 형식

1. **Contract / Audit JSON (`.json` with `outcomes` & `actions`):**
   - Required: `outcomes[]`, `actions[]` (`name`, `cost`, `triggers_audit_penalty`, `probs{}`), `target_action`.
   - Core fields: `transfers{}`, `audit_probs{}`, `audit_penalties{}`, `audit_cost`, `audit_budget`, `reserve_utility`, `limited_liability` (default `true`).
   - Optional extensions: `transfer_budget`, `budget_rule` (`none|no_deficit|weak|exact|strong`), `outcome_revenues{}`, `ex_post_budget_balance`, `allocations{}`, `coalitions[]`.
2. **Direct-Revelation / Multi-Agent JSON (`.json` with `rows`):**
   - Fields: `rows[]` (`profile`, `agent`, `true_type`, `reported_type`, `allocation`, `transfer`, `valuation`, `outside_option`), `budget_rule`, `allocation_sum_cap` (default `"1"`), `transfer_sign` (`to_agent` default or `from_agent`), `limited_liability` (default `false`), optional `coalitions[]`.
3. **Tabular Mechanism Matrix CSV (`.csv`):**
   - Required header: `true_type,reported_type,allocation,transfer,valuation,outside_option` (optional columns: `agent`, `profile`, `budget_rule`).
   - **Sign Convention / 부호 규약:** Default `transfer_sign = to_agent`: `utility = allocation * valuation + transfer`. Negative `transfer` is an agent payment to the mechanism; `sum(transfer) <= 0` satisfies `no_deficit` (`weak`), and `sum(transfer) == 0` satisfies `exact` (`strong`). Pass `--transfer-sign from_agent` when positive numbers denote payments from agents.

## 3. Step-by-Step Verification Protocol / 단계별 검증 프로토콜

1. **Exact Rational Encoding / 정확한 유리수 인코딩:** Write every probability, valuation, cost, and transfer as an exact fraction string (`"1/3"`, `"-7/3"`, `"5/16"`), never a rounded decimal approximation.
2. **Execute Verifier / 검증기 실행:**
   - JSON contract or multi-agent spec: `python verify.py <mechanism.json>`
   - Tabular CSV matrix: `python verify.py <schedule.csv> --budget-rule no_deficit`
   - Built-in regression check: `python -I verify.py --self-test` (must emit `"ok": true` and `"failed": 0`).
3. **Audit All Exact Gates / 전 항목 정밀 검사:**
   - **Distribution & Allocation Feasibility:** Every probability/allocation lies in `[0, 1]`; contract action probabilities sum to exact `1`; multi-agent profile allocations satisfy `sum(allocation) <= allocation_sum_cap`.
   - **Individual Rationality (IR) & Limited Liability (LL):** Truthful utility `u(theta, theta) >= outside_option` (or `reserve_utility`); when `limited_liability: true`, transfers never fall below `0`.
   - **Incentive Compatibility (IC):** For every action or misreport `theta' != theta`, `u(theta, theta) >= u(theta, theta')` with zero epsilon tolerance; inspect `profitable_deviations` for exact `(true_type -> reported_type, gain)`.
   - **Budget Balance & Audit Budget:** Transfers satisfy declared `budget_rule` (`no_deficit`/`weak` or `exact`/`strong`) and `expected_audit_cost <= audit_budget`.
   - **Coalition / Collusion Proofness (Optional):** For each entry in `coalitions`, joint deviation utility satisfies `sum_i u_i(dev) <= sum_i u_i(truthful)`.

## 4. Failure-Code Self-Repair Loop / 실패 코드 자가 수정 루프

| Failure Code Prefix | Exact Diagnosis / 원인 | Repair Action / 수정 절차 |
|---|---|---|
| `ic_violation` | Misreport/action yields strictly higher exact utility (`gain > 0`). | Adjust marginal transfer slope (Myerson envelope), raise audit penalty, or tighten bonus spread; re-run `verify.py`. |
| `ir_violation` | Truthful utility falls below `outside_option` / `reserve_utility`. | Reduce participation payment or add lump-sum transfer so `deficit == 0` without breaking IC or budget. |
| `ll_violation` | Negative transfer under `limited_liability: true`. | Floor transfers at `"0"` and shift incentives to high-outcome bonuses or audit penalties. |
| `budget_balance_violation` / `audit_budget_exceeded` | Mechanism runs a deficit or expected audit cost exceeds cap. | Lower rebates/subsidies, trim audit probabilities on low-leverage outcomes, or adjust reserve prices. |
| `allocation_out_of_bounds` / `allocation_sum_exceeded` | Allocation outside `[0, 1]` or multi-agent sum exceeds capacity. | Normalize tie-breaking lotteries (e.g. `"1/2"` each) so exact profile sum `<= cap`. |
| `coalition_violation` | Coalition joint deviation beats truthful joint utility. | Raise reserve price or decouple payments from opponent bids; re-verify all `coalitions`. |
| `unnormalized_distribution` / `inconsistent_mechanism_outcome` | Probabilities do not sum to `1`, or outcome leaks private `true_type`. | Fix probability simplex sum to `"1"`, and ensure `(allocation, transfer)` depends only on `reported_type`. |

## 5. Mechanism Verification Report Template / 검증 보고서 템플릿

```markdown
### Mechanism Sanity Receipt / 메커니즘 검증 영수증
- **Mechanism & Format:** `<name>` (`contract_json` | `direct_json` | `csv_table`)
- **Arithmetic Mode:** Exact `fractions.Fraction` (zero float tolerance)
- **Gate Results:** IC=`PASS/FAIL`, IR=`PASS/FAIL`, LL=`PASS/FAIL`, Budget=`PASS/FAIL`, Allocation=`PASS/FAIL`, Coalition=`PASS/FAIL`
- **Truthful Utilities & Surplus:** `<exact fractions>`
- **Profitable / Coalition Deviations:** `none` (or exact `(agent/type, deviation, gain)`)
- **Verdict:** `PASS (ok=true)` or `FAIL — repair required`
```

## 6. Prohibitions / 금지 사항

- **No Float Fudging / 부동소수점 완화 금지:** Never override an `ic_violation`, `ir_violation`, or `budget_balance_violation` with an epsilon tolerance (`1e-6`) or rounded decimals (`0.3333`).
- **No Type Leakage / 비공개 유형 누설 금지:** Never make direct-revelation `(allocation, transfer)` depend on unobserved `true_type`.
- **No Unverified Claims / 미실행 합격 선언 금지:** Never report a mechanism as incentive-compatible without running `verify.py` and confirming `"ok": true`.
- **Read-Only Offline Boundary / 읽기 전용·오프라인 경계:** Never modify files, invoke external shells, inspect environment variables or credentials, or perform network requests during verification.
