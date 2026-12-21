# Zero-Error Financial & KPI Table Reconciler (`zero-error-financial-reconciler`)

> **EN:** Deterministic `decimal.Decimal` (`ROUND_HALF_UP`) reconciliation across financial ledgers (JSON/CSV) and Markdown P&L reports, verifying line-item subtotals, margin ratios, YoY deltas, currency homogeneity, and executive prose agreement before release.
> **KO:** JSON·CSV 원장과 Markdown 손익계산서(P&L)의 합계, 이익률, YoY 증감률, 통화 일관성 및 본문 수치를 Python `Decimal`(`ROUND_HALF_UP`)으로 결정론적 대조하여 1원 오차도 차단합니다.

## 1. When to Use

Invoke this pack before publishing or sharing ANY executive, board, or audit-facing financial artifact:
- Quarterly/monthly P&L memos, board decks, and investor updates.
- ERP, accounting, or spreadsheet CSV exports requiring subtotal, margin, YoY, and currency checks.
- Agent-drafted English or bilingual (EN/KO) financial narratives quoting headline KPIs from an underlying table.
- Loss-making or contra-revenue income statements using accounting parentheses notation like `$(125,000.00)` or `(14.71%)`.

## 2. Supported Input Formats

`verify.py` auto-detects format by file extension (`.json`, `.md`, `.csv`) using read-only Python stdlib only:

1. **Structured JSON Ledger (`.json`)**
   - Required keys: `revenue_items[]`, `cogs_items[]`, `opex_items[]`, `declared_totals` (`total_revenue`, `total_cogs`, `gross_profit`, `total_opex`, `operating_income`).
   - Optional keys: `currency`, `period`, `prior_totals`, `declared_ratios` (`gross_margin_pct`, `operating_margin_pct`, `yoy_revenue_growth_pct`, `yoy_operating_income_growth_pct`), `narrative_claims[]`.
2. **Real Markdown Financial Report (`.md`)**
   - Parses 2-column (`| Line Item | Amount |`) and multi-column (`Category | Line Item | Current | Prior | YoY (%)`) GFM pipe tables.
   - Supports `$`, `₩`, `€`, `£`, `¥`, ISO codes (`USD`/`KRW`/`EUR`/`GBP`/`JPY`), thousands commas, accounting parentheses (`$(125,000.00)`, `(14.71%)`), and Unicode minus (`−`).
   - Extracts executive narrative prose claims above and below the table (EN & KO, including `"operating loss of $X"` / `"영업손실 $X"`) and audits exact agreement with reconciled table metrics.
3. **Structured CSV Ledger (`.csv`)**
   - Required columns: `section` (or `category`) in `{revenue, cogs, opex, declared_total, declared_ratio, narrative_claim}`, `item` (or `metric`), and `amount` (or `value`).
   - Optional columns: `currency`, `prior_amount`, `yoy_pct`. Reconciles subtotals, prior-period totals, margins, YoY deltas, currency uniformity (`USD`, `EUR`, `GBP`, `KRW`, `JPY`), and narrative claims.

### Canonical Layout Quick Reference

```csv
section,item,amount,prior_amount,currency,yoy_pct
revenue,Enterprise Subscriptions,1200000.00,1000000.00,USD,+20.00%
cogs,Cloud Hosting & Compute,240000.00,210000.00,USD,+14.29%
opex,R&D Payroll,480000.00,420000.00,USD,+14.29%
declared_total,total_revenue,1200000.00,1000000.00,USD,+20.00%
declared_total,total_cogs,240000.00,210000.00,USD,+14.29%
declared_total,gross_profit,960000.00,790000.00,USD,+21.52%
declared_total,total_opex,480000.00,420000.00,USD,+14.29%
declared_total,operating_income,480000.00,370000.00,USD,+29.73%
declared_ratio,gross_margin_pct,80.00%,,%,
declared_ratio,operating_margin_pct,40.00%,,%,
narrative_claim,operating_income,480000.00,,USD,
```

## 3. Accounting Sign & Bilingual Conventions

- **Expense Sign Modes:** Both positive-expense tables (`Total COGS: $300,000.00`) and outflow-negative tables (`Total COGS: $(300,000.00)`) are reconciled automatically. Contra-revenue rows (e.g., `Sales Discounts: $(15,000.00)`) reduce `total_revenue` directly.
- **Operating Loss Prose:** Phrases like `"operating loss of $125,000.00"` or `"영업손실 $125,000.00"` map to `-125000.00` without double-negating `$(125,000.00)`.
- **Bilingual Labels:** Recognizes both EN (`Total Revenue`, `Gross Profit`, `Gross Margin (%)`, `Operating Income`, `Operating Margin (%)`) and KO (`총매출액`, `매출원가 합계`, `매출총이익`, `매출총이익률`, `판관비 합계`, `영업이익`, `영업이익률`), with full support for `USD`, `EUR`, `GBP`, `KRW`, and `JPY`.

## 4. Step-by-Step Verification Protocol

1. **Preserve Source Line Items:** Copy raw revenue, COGS, and OpEx items verbatim as exact decimal strings; never coerce currency amounts into floating-point numbers.
2. **Apply Exact `0.01%` `ROUND_HALF_UP` Formulas:**
   - `gross_profit = total_revenue - abs(total_cogs)` and `operating_income = gross_profit - abs(total_opex)`
   - `gross_margin_pct = ((gross_profit / total_revenue) * 100).quantize("0.01", ROUND_HALF_UP)`
   - `operating_margin_pct = ((operating_income / total_revenue) * 100).quantize("0.01", ROUND_HALF_UP)`
   - `yoy_pct = (((current - prior) / abs(prior)) * 100).quantize("0.01", ROUND_HALF_UP)`
3. **Run the Deterministic Verifier:**
   ```bash
   python verify.py <report.md | ledger.csv | ledger.json>
   python verify.py --self-test
   ```
4. **Gate Release on Exit Code 0:** Confirm `"ok": true` and `"errors": []`. On exit code `1`, execute the Self-Repair Loop below and re-run `verify.py` until zero findings remain.
5. **Attach Audit Receipt:** Emit the Audit Output Template below alongside the finalized report.

## 5. Failure-Code Self-Repair Loop

Inspect every entry in `findings[]` (`code`, `metric`, `location`, `declared`, `expected`) and apply the deterministic fix—never guess or eyeball repairs:

| Error Code | Root Cause | Deterministic Repair Action |
| :--- | :--- | :--- |
| `total_mismatch` | Declared subtotal differs from exact `Decimal` sum/difference | Update the declared subtotal cell to `expected`; never alter source line items to fit a wrong subtotal. |
| `ratio_mismatch` | Margin or YoY % drifts from `ROUND_HALF_UP` `0.01%` | Recompute from reconciled totals using `Decimal` and update the declared `%` cell to exact `expected`. |
| `narrative_mismatch` | Executive prose quotes a figure contradicting the table | Update the prose number to `expected` (or verify with the owner if the underlying table is outdated). |
| `currency_mismatch` | Multiple currencies mixed in one ledger/report without FX conversion | Isolate foreign-currency rows, convert using an explicit auditable FX rate, and unify to one reporting currency. |
| `invalid_decimal` | Malformed numeric cell (bad commas, stray text, double sign) | Normalize formatting to strict numeric/accounting syntax (`$1,200.50`, `$(125,000.00)`, `80.00%`) without altering magnitude. |
| `missing_declared_total` | Required P&L subtotal row omitted | Add the missing subtotal (`total_revenue`, `total_cogs`, `gross_profit`, `total_opex`, or `operating_income`). |
| `missing_items` | Empty `revenue`, `cogs`, or `opex` section | Check section headers/category labels and restore missing line items from the source ledger. |
| `missing_financial_table` | No recognizable Markdown P&L pipe table found | Format P&L data as a valid GFM pipe table with header and separator rows (`\| --- \| ---: \|`). |
| `unknown_section` / `unknown_metric_key` | Unrecognized CSV section or metric label | Map to canonical names (`revenue`, `cogs`, `opex`, `declared_total`, `declared_ratio`, `narrative_claim`, `gross_profit`, etc.). |

## 6. Audit Output Template

Always attach this compact verification receipt to finalized deliverables:

```markdown
### Financial Reconciliation Receipt
- **Status:** PASS (`ok: true`, exit `0`) | **Format:** `<json|markdown|csv>` | **Currency:** `<USD|EUR|KRW>`
- **Reconciled Totals:** Revenue `<val>` | COGS `<val>` | Gross Profit `<val>` (`<gm>%`) | OpEx `<val>` | Operating Income `<val>` (`<om>%`)
- **Checks Executed:** `ratios_checked=<N>`, `narrative_claims_checked=<M>`, `errors=0`
- **Verifier Command:** `python verify.py <target_file>`
```

## 7. Strict Prohibitions

- **NEVER** use IEEE-754 `float`, JavaScript `Number`, or mental arithmetic for currency sums, margins, or YoY percentages.
- **NEVER** skip running `verify.py` or fabricate a passing receipt without executing the verifier against the saved artifact.
- **NEVER** alter, plug, or back-solve underlying revenue, COGS, or OpEx source line items to mask a subtotal or narrative discrepancy.
- **NEVER** aggregate mixed currencies (e.g., USD + EUR) without explicit FX conversion to a single reporting currency.
- **NEVER** round line items inconsistently or publish executive prose figures that deviate from reconciled table cells.
