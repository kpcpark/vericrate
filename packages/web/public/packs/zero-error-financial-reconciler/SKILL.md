# Zero-Error Financial & KPI Table Reconciler (`zero-error-financial-reconciler`)

> **EN:** Enforce exact `Decimal` reconciliation across P&L tables, subtotals, KPI ratios, and executive narrative figures before publishing any financial report.
> **KO:** 재무제표·KPI 표의 합계, 이익률, 증감률 및 본문 서술 수치를 정확한 `Decimal` 연산으로 대조하여 단 1원의 불일치도 차단합니다.

## Mandatory Protocol

1. **Represent All Currency Values as Exact Decimal Strings:** Never rely on IEEE-754 floats when summing revenues, COGS, or operating expenses.
2. **Declare Every Computed Total & Ratio:** Specify `revenue_items`, `cogs_items`, `opex_items`, `declared_totals` (`total_revenue`, `total_cogs`, `gross_profit`, `total_opex`, `operating_income`), and `declared_ratios` (`gross_margin_pct`, `operating_margin_pct`).
3. **Bind Narrative Figures to Table Keys:** Every headline number quoted in executive prose MUST be listed in `narrative_claims[]` referencing its exact `metric_key` and `quoted_value`.
4. **Run Exact Reconciliation:** Execute `python verify.py <ledger.json>` and resolve every discrepancy until `ok == true`.
