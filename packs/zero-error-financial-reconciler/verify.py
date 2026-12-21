"""Deterministic exact-Decimal verifier for zero-error-financial-reconciler.

Supports:
  - Structured JSON ledgers (.json) — 100% backward-compatible schema
  - Real Markdown P&L financial reports (.md) — tables + executive narrative prose audit
  - Structured CSV ledgers (.csv) — line items, declared totals, ratios, YoY, currency checks

Uses Python stdlib only, read-only filesystem access, and exact Decimal (ROUND_HALF_UP).
"""

from __future__ import annotations

import csv
import json
import re
import sys
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any

Q_RATIO = Decimal("0.01")
HUNDRED = Decimal("100")
ZERO = Decimal("0")

CURRENCY_SYMBOLS: dict[str, str] = {
    "$": "USD",
    "₩": "KRW",
    "€": "EUR",
    "£": "GBP",
    "¥": "JPY",
}

CURRENCY_CODES: frozenset[str] = frozenset({"USD", "KRW", "EUR", "GBP", "JPY"})

SCALE_SUFFIXES: dict[str, Decimal] = {
    "K": Decimal("1000"),
    "M": Decimal("1000000"),
    "B": Decimal("1000000000"),
}

CORE_TOTAL_KEYS: tuple[str, ...] = (
    "total_revenue",
    "total_cogs",
    "gross_profit",
    "total_opex",
    "operating_income",
)

# Valid numeric core: either comma-grouped thousands or plain digits, with optional decimals.
_NUM_CORE_RE = re.compile(r"^(?:\d{1,3}(?:,\d{3})+|\d+)(?:\.\d+)?$")
_MD_STYLE_RE = re.compile(r"(?:\*\*|__|`)")
_MD_TABLE_SEP_RE = re.compile(r"^\s*\|?\s*:?-{3,}:?\s*(?:\|\s*:?-{3,}:?\s*)+\|?\s*$")

# Money & percentage tokens for Markdown executive narrative prose extraction.
# Money token requires a currency symbol/code so plain years or counts are never misread as currency.
_MONEY_PROSE_PAT = (
    r"(?:"
    r"\(\s*[$\u20a9\u20ac\u00a3\u00a5]\s*\d[\d,]*(?:\.\d+)?(?:\s*[KMBkmb])?\s*\)"
    r"|[$\u20a9\u20ac\u00a3\u00a5]\s*\(\s*\d[\d,]*(?:\.\d+)?(?:\s*[KMBkmb])?\s*\)"
    r"|[+\-\u2212]?\s*[$\u20a9\u20ac\u00a3\u00a5]\s*\d[\d,]*(?:\.\d+)?(?:\s*[KMBkmb])?"
    r"|[$\u20a9\u20ac\u00a3\u00a5]\s*[+\-\u2212]\s*\d[\d,]*(?:\.\d+)?(?:\s*[KMBkmb])?"
    r"|(?:USD|KRW|EUR|GBP|JPY)\s*[+\-\u2212]?\s*\d[\d,]*(?:\.\d+)?(?:\s*[KMBkmb])?"
    r"|[+\-\u2212]?\d[\d,]*(?:\.\d+)?(?:\s*[KMBkmb])?\s*(?:USD|KRW|EUR|GBP|JPY)\b"
    r")"
)
_PCT_PROSE_PAT = (
    r"(?:"
    r"\(\s*\d[\d,]*(?:\.\d+)?\s*%\s*\)"
    r"|[+\-\u2212]?\s*\d[\d,]*(?:\.\d+)?\s*%"
    r")"
)

_EN_CONN = r"(?:\s*(?:of|was|were|is|to|reached|hit|totaled|totalled|closed\s+at|stood\s+at|came\s+in\s+at|at|remained\s+at|:|\u2014|-)\s*)"
_KO_CONN = r"(?:\s*(?:은|는|이|가|:|\u2014)?\s*)"

_PROSE_RULES: list[tuple[str, str, re.Pattern[str], bool]] = [
    # (metric_key, value_kind, compiled_regex, negate_positive_loss)
    (
        "total_revenue",
        "money",
        re.compile(
            r"\b(?:total|net)?\s*revenue(?!\s+(?:growth|yoy|year-over-year|margin))"
            + _EN_CONN
            + r"(?P<val>"
            + _MONEY_PROSE_PAT
            + r")(?!\s*%)",
            re.IGNORECASE,
        ),
        False,
    ),
    (
        "total_revenue",
        "money",
        re.compile(
            r"(?:총\s*)?매출(?:액)?(?!\s*(?:총이익|원가|성장률|전년))"
            + _KO_CONN
            + r"(?P<val>"
            + _MONEY_PROSE_PAT
            + r")",
            re.IGNORECASE,
        ),
        False,
    ),
    (
        "total_cogs",
        "money",
        re.compile(
            r"\b(?:total\s+)?(?:cogs|cost\s+of\s+goods\s+sold|cost\s+of\s+revenue)"
            + _EN_CONN
            + r"(?P<val>"
            + _MONEY_PROSE_PAT
            + r")(?!\s*%)",
            re.IGNORECASE,
        ),
        False,
    ),
    (
        "total_cogs",
        "money",
        re.compile(
            r"(?:총\s*)?매출원가" + _KO_CONN + r"(?P<val>" + _MONEY_PROSE_PAT + r")",
            re.IGNORECASE,
        ),
        False,
    ),
    (
        "gross_profit",
        "money",
        re.compile(
            r"\bgross\s+profit(?!\s+margin)"
            + _EN_CONN
            + r"(?P<val>"
            + _MONEY_PROSE_PAT
            + r")(?!\s*%)",
            re.IGNORECASE,
        ),
        False,
    ),
    (
        "gross_profit",
        "money",
        re.compile(
            r"매출총이익(?!률)" + _KO_CONN + r"(?P<val>" + _MONEY_PROSE_PAT + r")",
            re.IGNORECASE,
        ),
        False,
    ),
    (
        "gross_margin_pct",
        "pct",
        re.compile(
            r"\bgross\s+(?:profit\s+)?margin" + _EN_CONN + r"(?P<val>" + _PCT_PROSE_PAT + r")",
            re.IGNORECASE,
        ),
        False,
    ),
    (
        "gross_margin_pct",
        "pct",
        re.compile(
            r"매출총이익률" + _KO_CONN + r"(?P<val>" + _PCT_PROSE_PAT + r")",
            re.IGNORECASE,
        ),
        False,
    ),
    (
        "total_opex",
        "money",
        re.compile(
            r"\b(?:total\s+)?(?:opex|operating\s+expenses?)"
            + _EN_CONN
            + r"(?P<val>"
            + _MONEY_PROSE_PAT
            + r")(?!\s*%)",
            re.IGNORECASE,
        ),
        False,
    ),
    (
        "total_opex",
        "money",
        re.compile(
            r"(?:총\s*)?(?:판관비|영업비용)" + _KO_CONN + r"(?P<val>" + _MONEY_PROSE_PAT + r")",
            re.IGNORECASE,
        ),
        False,
    ),
    (
        "operating_income",
        "money",
        re.compile(
            r"\boperating\s+(?:income|profit)(?!\s+(?:growth|yoy|year-over-year|margin))"
            + _EN_CONN
            + r"(?P<val>"
            + _MONEY_PROSE_PAT
            + r")(?!\s*%)",
            re.IGNORECASE,
        ),
        False,
    ),
    (
        "operating_income",
        "money",
        re.compile(
            r"\boperating\s+loss" + _EN_CONN + r"(?P<val>" + _MONEY_PROSE_PAT + r")(?!\s*%)",
            re.IGNORECASE,
        ),
        True,
    ),
    (
        "operating_income",
        "money",
        re.compile(
            r"영업이익(?!률)" + _KO_CONN + r"(?P<val>" + _MONEY_PROSE_PAT + r")",
            re.IGNORECASE,
        ),
        False,
    ),
    (
        "operating_income",
        "money",
        re.compile(
            r"영업손실" + _KO_CONN + r"(?P<val>" + _MONEY_PROSE_PAT + r")",
            re.IGNORECASE,
        ),
        True,
    ),
    (
        "operating_margin_pct",
        "pct",
        re.compile(
            r"\boperating\s+(?:profit\s+)?margin"
            + _EN_CONN
            + r"(?P<val>"
            + _PCT_PROSE_PAT
            + r")",
            re.IGNORECASE,
        ),
        False,
    ),
    (
        "operating_margin_pct",
        "pct",
        re.compile(
            r"영업이익률" + _KO_CONN + r"(?P<val>" + _PCT_PROSE_PAT + r")",
            re.IGNORECASE,
        ),
        False,
    ),
    (
        "yoy_revenue_growth_pct",
        "yoy",
        re.compile(
            r"\b(?:total|net)?\s*revenue\s+[^.\n]{0,65}?\b(?P<dir>up|grew|increased|rose|down|declined|fell|dropped)?\s*(?:by\s+)?(?P<val>"
            + _PCT_PROSE_PAT
            + r")\s*(?:yoy|year-over-year)\b",
            re.IGNORECASE,
        ),
        False,
    ),
    (
        "yoy_revenue_growth_pct",
        "pct",
        re.compile(
            r"\b(?:yoy\s+)?revenue\s+growth" + _EN_CONN + r"(?P<val>" + _PCT_PROSE_PAT + r")",
            re.IGNORECASE,
        ),
        False,
    ),
    (
        "yoy_operating_income_growth_pct",
        "yoy",
        re.compile(
            r"\boperating\s+(?:income|profit)\s+[^.\n]{0,85}?(?:\(\s*)?(?P<dir>up|grew|increased|rose|down|declined|fell|dropped)?\s*(?:by\s+)?(?P<val>"
            + _PCT_PROSE_PAT
            + r")\s*(?:yoy|year-over-year)\b",
            re.IGNORECASE,
        ),
        False,
    ),
    (
        "yoy_operating_income_growth_pct",
        "pct",
        re.compile(
            r"\b(?:yoy\s+)?operating\s+(?:income|profit)\s+growth"
            + _EN_CONN
            + r"(?P<val>"
            + _PCT_PROSE_PAT
            + r")",
            re.IGNORECASE,
        ),
        False,
    ),
]


def _add_finding(
    errors: list[str],
    findings: list[dict[str, Any]],
    *,
    code: str,
    message: str,
    metric: str | None = None,
    location: str | None = None,
    declared: str | None = None,
    expected: str | None = None,
) -> None:
    errors.append(message)
    entry: dict[str, Any] = {
        "severity": "error",
        "code": code,
        "message": message,
    }
    if metric is not None:
        entry["metric"] = metric
    if location is not None:
        entry["location"] = location
    if declared is not None:
        entry["declared"] = declared
    if expected is not None:
        entry["expected"] = expected
    findings.append(entry)


def _strip_md(text: str) -> str:
    cleaned = _MD_STYLE_RE.sub("", text)
    # Strip single-asterisk italic wrapping like *text* without touching bare asterisks inside math
    cleaned = re.sub(r"(?<!\*)\*([^*\n]+)\*(?!\*)", r"\1", cleaned)
    return cleaned.strip()


def _detect_currency_from_text(text: str) -> str | None:
    for sym, code in CURRENCY_SYMBOLS.items():
        if sym in text:
            return code
    upper = text.upper()
    for code in sorted(CURRENCY_CODES):
        if re.search(rf"\b{code}\b", upper):
            return code
    return None


def _detect_scale_from_header(header: str) -> Decimal:
    low = header.lower()
    if any(tok in low for tok in ("in billions", "$b", "usd b", "십억")):
        return Decimal("1000000000")
    if any(tok in low for tok in ("in millions", "$m", "usd m", "백만원")):
        return Decimal("1000000")
    if any(tok in low for tok in ("in thousands", "$k", "usd k", "천원")):
        return Decimal("1000")
    return Decimal("1")


def _parse_money(raw: Any, default_scale: Decimal = Decimal("1")) -> tuple[Decimal | None, str | None, str | None]:
    """Parse exact financial currency value supporting $, ₩, €, £, ¥, commas, (negatives), K/M/B."""
    text = _strip_md(str(raw)).replace("\u2212", "-").strip()
    if not text:
        return None, None, "empty"

    negative = False
    currency: str | None = None

    # Handle accounting parentheses: ($1,200.50), $(1,200.50), (1,200.50), USD (1,200.50)
    if text.startswith("(") and text.endswith(")"):
        negative = True
        text = text[1:-1].strip()
    else:
        for sym, code in CURRENCY_SYMBOLS.items():
            if text.startswith(sym) and text[len(sym) :].strip().startswith("(") and text.endswith(")"):
                currency = code
                negative = True
                text = text[len(sym) :].strip()[1:-1].strip()
                break

    # Leading sign
    if text.startswith("-"):
        if negative:
            return None, currency, "double_negative"
        negative = True
        text = text[1:].strip()
    elif text.startswith("+"):
        if negative:
            return None, currency, "sign_conflict"
        text = text[1:].strip()

    # Currency symbols (leading or trailing)
    for sym, code in CURRENCY_SYMBOLS.items():
        if text.startswith(sym):
            if currency and currency != code:
                return None, currency, "conflicting_currency_symbol"
            currency = code
            text = text[len(sym) :].strip()
            break
        if text.endswith(sym):
            if currency and currency != code:
                return None, currency, "conflicting_currency_symbol"
            currency = code
            text = text[: -len(sym)].strip()
            break

    # Leading or trailing ISO currency code
    m_lead = re.match(r"^(USD|KRW|EUR|GBP|JPY)\b\s*(.+)$", text, re.IGNORECASE)
    if m_lead:
        code = m_lead.group(1).upper()
        if currency and currency != code:
            return None, currency, "conflicting_currency_code"
        currency = code
        text = m_lead.group(2).strip()
    else:
        m_trail = re.match(r"^(.+?)\s*\b(USD|KRW|EUR|GBP|JPY)$", text, re.IGNORECASE)
        if m_trail:
            code = m_trail.group(2).upper()
            if currency and currency != code:
                return None, currency, "conflicting_currency_code"
            currency = code
            text = m_trail.group(1).strip()

    # Sign after currency symbol (e.g. $-1,200.50)
    if text.startswith("-"):
        if negative:
            return None, currency, "double_negative"
        negative = True
        text = text[1:].strip()
    elif text.startswith("+"):
        text = text[1:].strip()

    # Parentheses after currency code (e.g. USD (1,200.50))
    if text.startswith("(") and text.endswith(")"):
        if negative:
            return None, currency, "double_negative"
        negative = True
        text = text[1:-1].strip()

    # Optional scale suffix (K / M / B)
    scale = default_scale
    if text and text[-1].upper() in SCALE_SUFFIXES and len(text) > 1 and text[-2].isdigit():
        scale = SCALE_SUFFIXES[text[-1].upper()]
        text = text[:-1].strip()

    if not _NUM_CORE_RE.match(text):
        return None, currency, "invalid_number_format"

    try:
        val = Decimal(text.replace(",", "")) * scale
    except (InvalidOperation, ValueError):
        return None, currency, "invalid_decimal"

    if negative:
        val = -val
    return val, currency, None


def _parse_percent(raw: Any) -> tuple[Decimal | None, str | None]:
    """Parse exact percentage points supporting %, +, -, Unicode minus, and (accounting negatives)."""
    text = _strip_md(str(raw)).replace("\u2212", "-").strip()
    if not text:
        return None, "empty"

    negative = False
    if text.startswith("(") and text.endswith(")"):
        negative = True
        text = text[1:-1].strip()

    if text.endswith("%"):
        text = text[:-1].strip()

    if text.startswith("(") and text.endswith(")"):
        if negative:
            return None, "double_negative"
        negative = True
        text = text[1:-1].strip()

    if text.startswith("-"):
        if negative:
            return None, "double_negative"
        negative = True
        text = text[1:].strip()
    elif text.startswith("+"):
        if negative:
            return None, "sign_conflict"
        text = text[1:].strip()

    if not _NUM_CORE_RE.match(text):
        return None, "invalid_percent_format"

    try:
        val = Decimal(text.replace(",", ""))
    except (InvalidOperation, ValueError):
        return None, "invalid_decimal"

    if negative:
        val = -val
    return val, None


def _quantize_ratio(val: Decimal) -> Decimal:
    return val.quantize(Q_RATIO, rounding=ROUND_HALF_UP)


def _compute_yoy(current: Decimal, prior: Decimal) -> Decimal | None:
    if prior == ZERO:
        return None
    return _quantize_ratio(((current - prior) / abs(prior)) * HUNDRED)


def _normalize_label(text: str) -> str:
    cleaned = _strip_md(text).lower()
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned


def _canonical_total_key(label: str) -> str | None:
    norm = _normalize_label(label)
    compact = re.sub(r"[^a-z0-9가-힣]+", "_", norm).strip("_")
    exact_map: dict[str, str] = {
        "total_revenue": "total_revenue",
        "net_revenue": "total_revenue",
        "revenue_subtotal": "total_revenue",
        "total_sales": "total_revenue",
        "매출_합계": "total_revenue",
        "매출액_합계": "total_revenue",
        "총매출": "total_revenue",
        "총매출액": "total_revenue",
        "total_cogs": "total_cogs",
        "cogs_subtotal": "total_cogs",
        "total_cost_of_goods_sold": "total_cogs",
        "total_cost_of_revenue": "total_cogs",
        "total_cost_of_sales": "total_cogs",
        "매출원가_합계": "total_cogs",
        "총매출원가": "total_cogs",
        "gross_profit": "gross_profit",
        "gross_profit_loss": "gross_profit",
        "gross_income": "gross_profit",
        "매출총이익": "gross_profit",
        "total_opex": "total_opex",
        "opex_subtotal": "total_opex",
        "total_operating_expenses": "total_opex",
        "total_operating_expense": "total_opex",
        "판관비_합계": "total_opex",
        "영업비용_합계": "total_opex",
        "operating_income": "operating_income",
        "operating_income_loss": "operating_income",
        "operating_profit": "operating_income",
        "operating_profit_loss": "operating_income",
        "operating_loss": "operating_income",
        "ebit": "operating_income",
        "영업이익": "operating_income",
        "영업손익": "operating_income",
    }
    return exact_map.get(compact)


def _canonical_ratio_key(label: str) -> str | None:
    norm = _normalize_label(label)
    compact = re.sub(r"[^a-z0-9가-힣]+", "_", norm).strip("_")
    exact_map: dict[str, str] = {
        "gross_margin": "gross_margin_pct",
        "gross_margin_pct": "gross_margin_pct",
        "gross_profit_margin": "gross_margin_pct",
        "매출총이익률": "gross_margin_pct",
        "operating_margin": "operating_margin_pct",
        "operating_margin_pct": "operating_margin_pct",
        "operating_profit_margin": "operating_margin_pct",
        "ebit_margin": "operating_margin_pct",
        "영업이익률": "operating_margin_pct",
        "yoy_revenue_growth": "yoy_revenue_growth_pct",
        "yoy_revenue_growth_pct": "yoy_revenue_growth_pct",
        "revenue_yoy": "yoy_revenue_growth_pct",
        "revenue_growth_yoy": "yoy_revenue_growth_pct",
        "매출_성장률": "yoy_revenue_growth_pct",
        "yoy_operating_income_growth": "yoy_operating_income_growth_pct",
        "yoy_operating_income_growth_pct": "yoy_operating_income_growth_pct",
        "operating_income_yoy": "yoy_operating_income_growth_pct",
        "operating_income_growth_yoy": "yoy_operating_income_growth_pct",
        "영업이익_증감률": "yoy_operating_income_growth_pct",
    }
    return exact_map.get(compact)


def _canonical_section(label: str) -> str | None:
    norm = _normalize_label(label)
    compact = re.sub(r"[^a-z0-9가-힣]+", "_", norm).strip("_")
    if compact in {"revenue", "rev", "revenues", "sales", "매출", "매출액", "수익"}:
        return "revenue"
    if compact in {
        "cogs",
        "cost_of_goods_sold",
        "cost_of_goods_sold_cogs",
        "cost_of_revenue",
        "cost_of_sales",
        "매출원가",
    }:
        return "cogs"
    if compact in {
        "opex",
        "operating_expense",
        "operating_expenses",
        "operating_expenses_opex",
        "sga",
        "sg_a",
        "판관비",
        "영업비용",
    }:
        return "opex"
    if compact in {"declared_total", "declared_totals", "total", "subtotal", "합계", "소계"}:
        return "declared_total"
    if compact in {"declared_ratio", "declared_ratios", "ratio", "kpi", "비율", "지표"}:
        return "declared_ratio"
    if compact in {"narrative_claim", "narrative_claims", "narrative", "claim", "prose_claim", "서술"}:
        return "narrative_claim"
    return None


def _canonical_metric_key(label: str) -> str | None:
    return _canonical_total_key(label) or _canonical_ratio_key(label)


# ---------------------------------------------------------------------------
# 1. JSON Ledger Verifier (100% backward compatible)
# ---------------------------------------------------------------------------

def _dec(val: Any, label: str, errors: list[str], findings: list[dict[str, Any]]) -> Decimal:
    try:
        return Decimal(str(val))
    except (InvalidOperation, ValueError):
        _add_finding(
            errors,
            findings,
            code="invalid_decimal",
            message=f"invalid_decimal:{label}",
            location=label,
            declared=str(val),
        )
        return ZERO


def _sum_json_items(
    items: Any,
    label: str,
    expected_currency: str | None,
    errors: list[str],
    findings: list[dict[str, Any]],
) -> Decimal:
    if not isinstance(items, list) or not items:
        _add_finding(
            errors,
            findings,
            code="missing_items",
            message=f"missing_items:{label}",
            location=label,
        )
        return ZERO
    total = ZERO
    for idx, row in enumerate(items):
        if not isinstance(row, dict) or "amount" not in row:
            _add_finding(
                errors,
                findings,
                code="malformed_row",
                message=f"malformed_row:{label}[{idx}]",
                location=f"{label}[{idx}]",
            )
            continue
        row_ccy = row.get("currency")
        if expected_currency and row_ccy and str(row_ccy).upper() != expected_currency:
            _add_finding(
                errors,
                findings,
                code="currency_mismatch",
                message=f"currency_mismatch:{label}[{idx}]:expected={expected_currency}:got={str(row_ccy).upper()}",
                location=f"{label}[{idx}].currency",
                declared=str(row_ccy).upper(),
                expected=expected_currency,
            )
        total += _dec(row["amount"], f"{label}[{idx}].amount", errors, findings)
    return total


def verify_ledger(data: dict[str, Any]) -> dict[str, Any]:
    """Verify structured JSON financial ledger (exact Decimal, backward compatible)."""
    errors: list[str] = []
    findings: list[dict[str, Any]] = []

    currency = str(data.get("currency")).upper() if data.get("currency") else None

    rev = _sum_json_items(data.get("revenue_items"), "revenue_items", currency, errors, findings)
    cogs = _sum_json_items(data.get("cogs_items"), "cogs_items", currency, errors, findings)
    opex = _sum_json_items(data.get("opex_items"), "opex_items", currency, errors, findings)

    gross_profit = rev - cogs
    operating_income = gross_profit - opex

    computed: dict[str, Decimal] = {
        "total_revenue": rev,
        "total_cogs": cogs,
        "gross_profit": gross_profit,
        "total_opex": opex,
        "operating_income": operating_income,
    }

    declared = data.get("declared_totals")
    if not isinstance(declared, dict):
        _add_finding(
            errors,
            findings,
            code="missing_declared_totals",
            message="missing_declared_totals",
            location="declared_totals",
        )
        declared = {}
    else:
        for key, expected in computed.items():
            if key not in declared:
                _add_finding(
                    errors,
                    findings,
                    code="missing_declared_total",
                    message=f"missing_declared_total:{key}",
                    metric=key,
                    location=f"declared_totals.{key}",
                    expected=str(expected),
                )
            else:
                got = _dec(declared[key], f"declared_totals.{key}", errors, findings)
                if got != expected:
                    _add_finding(
                        errors,
                        findings,
                        code="total_mismatch",
                        message=f"total_mismatch:{key}:declared={got}:expected={expected}",
                        metric=key,
                        location=f"declared_totals.{key}",
                        declared=str(got),
                        expected=str(expected),
                    )

    # Optional prior_totals YoY support
    prior_totals = data.get("prior_totals")
    if isinstance(prior_totals, dict):
        if "total_revenue" in prior_totals:
            prior_rev = _dec(prior_totals["total_revenue"], "prior_totals.total_revenue", errors, findings)
            yoy_rev = _compute_yoy(rev, prior_rev)
            if yoy_rev is not None:
                computed["yoy_revenue_growth_pct"] = yoy_rev
        if "operating_income" in prior_totals:
            prior_op = _dec(prior_totals["operating_income"], "prior_totals.operating_income", errors, findings)
            yoy_op = _compute_yoy(operating_income, prior_op)
            if yoy_op is not None:
                computed["yoy_operating_income_growth_pct"] = yoy_op

    ratios = data.get("declared_ratios") or {}
    ratios_checked = 0
    if rev > ZERO:
        computed["gross_margin_pct"] = _quantize_ratio((gross_profit / rev) * HUNDRED)
        computed["operating_margin_pct"] = _quantize_ratio((operating_income / rev) * HUNDRED)

    if isinstance(ratios, dict):
        for rkey in (
            "gross_margin_pct",
            "operating_margin_pct",
            "yoy_revenue_growth_pct",
            "yoy_operating_income_growth_pct",
        ):
            if rkey in ratios and rkey in computed:
                ratios_checked += 1
                got_r = _quantize_ratio(_dec(ratios[rkey], f"declared_ratios.{rkey}", errors, findings))
                exp = computed[rkey]
                if got_r != exp:
                    _add_finding(
                        errors,
                        findings,
                        code="ratio_mismatch",
                        message=f"ratio_mismatch:{rkey}:declared={got_r}:expected={exp}",
                        metric=rkey,
                        location=f"declared_ratios.{rkey}",
                        declared=str(got_r),
                        expected=str(exp),
                    )

    narrative = data.get("narrative_claims") or []
    for idx, claim in enumerate(narrative):
        if not isinstance(claim, dict):
            _add_finding(
                errors,
                findings,
                code="malformed_narrative",
                message=f"narrative[{idx}]:not_object",
                location=f"narrative_claims[{idx}]",
            )
            continue
        mkey = str(claim.get("metric_key") or "")
        if mkey not in computed:
            _add_finding(
                errors,
                findings,
                code="unknown_metric_key",
                message=f"narrative[{idx}]:unknown_metric_key:{mkey}",
                metric=mkey,
                location=f"narrative_claims[{idx}].metric_key",
            )
            continue
        quoted = _dec(claim.get("quoted_value"), f"narrative[{idx}].quoted_value", errors, findings)
        expected_val = computed[mkey]
        if mkey.endswith("_pct"):
            quoted = _quantize_ratio(quoted)
        if quoted != expected_val:
            _add_finding(
                errors,
                findings,
                code="narrative_mismatch",
                message=f"narrative_mismatch:{mkey}:quoted={quoted}:reconciled={expected_val}",
                metric=mkey,
                location=f"narrative_claims[{idx}].quoted_value",
                declared=str(quoted),
                expected=str(expected_val),
            )

    return {
        "ok": len(errors) == 0,
        "format": "json",
        "currency": currency,
        "computed": {k: str(v) for k, v in computed.items()},
        "ratios_checked": ratios_checked,
        "narrative_claims_checked": len(narrative),
        "errors": errors,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# 2. Markdown P&L Report + Executive Narrative Prose Verifier (.md)
# ---------------------------------------------------------------------------

def _split_md_row(line: str) -> list[str]:
    stripped = line.strip()
    if stripped.startswith("|"):
        stripped = stripped[1:]
    if stripped.endswith("|"):
        stripped = stripped[:-1]
    return [cell.strip() for cell in stripped.split("|")]


def _extract_markdown_tables(lines: list[str]) -> tuple[list[dict[str, Any]], list[tuple[int, str]]]:
    """Extract all GFM pipe tables and separate non-table prose lines with 1-based line numbers."""
    tables: list[dict[str, Any]] = []
    prose_lines: list[tuple[int, str]] = []
    in_fence = False
    i = 0
    n = len(lines)

    while i < n:
        line = lines[i]
        stripped = line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
            i += 1
            continue
        if in_fence:
            i += 1
            continue

        if "|" in line and i + 1 < n and _MD_TABLE_SEP_RE.match(lines[i + 1]):
            header_cells = _split_md_row(line)
            start_line = i + 1
            rows: list[tuple[int, list[str]]] = []
            i += 2
            while i < n and "|" in lines[i] and lines[i].strip():
                rows.append((i + 1, _split_md_row(lines[i])))
                i += 1
            tables.append({"start_line": start_line, "headers": header_cells, "rows": rows})
            continue

        prose_lines.append((i + 1, line))
        i += 1

    return tables, prose_lines


def _infer_md_columns(headers: list[str]) -> dict[str, int | None]:
    norm_headers = [_normalize_label(h) for h in headers]
    cat_idx: int | None = None
    item_idx: int | None = None
    yoy_idx: int | None = None
    amount_candidates: list[int] = []

    for idx, h in enumerate(norm_headers):
        if cat_idx is None and any(tok in h for tok in ("category", "section", "group", "구분", "분류")):
            cat_idx = idx
        elif item_idx is None and any(
            tok in h for tok in ("line item", "item", "account", "metric", "description", "계정", "항목")
        ):
            item_idx = idx
        elif yoy_idx is None and any(tok in h for tok in ("yoy", "growth", "change", "delta", "var", "증감", "전년비")):
            yoy_idx = idx
        else:
            amount_candidates.append(idx)

    if item_idx is None:
        for idx in range(len(norm_headers)):
            if idx != cat_idx and idx != yoy_idx:
                item_idx = idx
                if idx in amount_candidates:
                    amount_candidates.remove(idx)
                break

    cur_idx = amount_candidates[0] if len(amount_candidates) >= 1 else None
    prior_idx = amount_candidates[1] if len(amount_candidates) >= 2 else None
    return {
        "category": cat_idx,
        "item": item_idx,
        "current": cur_idx,
        "prior": prior_idx,
        "yoy": yoy_idx,
    }


def _reconcile_section_totals(
    rev_vals: list[Decimal],
    cogs_vals: list[Decimal],
    opex_vals: list[Decimal],
) -> tuple[dict[str, Decimal], bool, bool]:
    """Compute canonical P&L totals supporting both positive-expense and outflow-negative notation."""
    rev = sum(rev_vals, ZERO)
    raw_cogs = sum(cogs_vals, ZERO)
    raw_opex = sum(opex_vals, ZERO)

    cogs_neg = raw_cogs < ZERO
    opex_neg = raw_opex < ZERO
    cogs_cost = -raw_cogs if cogs_neg else raw_cogs
    opex_cost = -raw_opex if opex_neg else raw_opex

    gross_profit = rev - cogs_cost
    operating_income = gross_profit - opex_cost

    totals: dict[str, Decimal] = {
        "total_revenue": rev,
        "total_cogs": raw_cogs,
        "gross_profit": gross_profit,
        "total_opex": raw_opex,
        "operating_income": operating_income,
    }
    return totals, cogs_neg, opex_neg


def _extract_prose_claims(
    prose_lines: list[tuple[int, str]],
    default_scale: Decimal,
) -> list[dict[str, Any]]:
    claims: list[dict[str, Any]] = []
    seen_spans: set[tuple[int, str, int, int]] = set()

    for line_no, raw_line in prose_lines:
        clean_line = _strip_md(raw_line)
        if not clean_line or clean_line.startswith("#"):
            continue
        for metric_key, value_kind, pattern, negate_loss in _PROSE_RULES:
            for match in pattern.finditer(clean_line):
                span_key = (line_no, metric_key, match.start("val"), match.end("val"))
                if span_key in seen_spans:
                    continue
                seen_spans.add(span_key)
                raw_val = match.group("val").strip()
                if value_kind == "money":
                    val, ccy, err = _parse_money(raw_val, default_scale=default_scale)
                    if err is None and val is not None and negate_loss and val > ZERO:
                        val = -val
                    claims.append(
                        {
                            "line": line_no,
                            "metric_key": metric_key,
                            "kind": "money",
                            "raw": raw_val,
                            "value": val,
                            "currency": ccy,
                            "parse_error": err,
                        }
                    )
                else:
                    val, err = _parse_percent(raw_val)
                    if err is None and val is not None and value_kind == "yoy":
                        direction = (match.groupdict().get("dir") or "").lower()
                        if direction in ("down", "declined", "fell", "dropped") and val > ZERO:
                            val = -val
                    claims.append(
                        {
                            "line": line_no,
                            "metric_key": metric_key,
                            "kind": "pct",
                            "raw": raw_val,
                            "value": _quantize_ratio(val) if val is not None else None,
                            "currency": None,
                            "parse_error": err,
                        }
                    )
    return claims


def verify_markdown(text: str) -> dict[str, Any]:
    """Verify a Markdown financial P&L report (tables + executive narrative prose)."""
    errors: list[str] = []
    findings: list[dict[str, Any]] = []

    lines = text.splitlines()
    tables, prose_lines = _extract_markdown_tables(lines)

    # Detect declared document currency from header/metadata prose if present
    doc_currency: str | None = None
    for _, pline in prose_lines[:20]:
        if re.search(r"(?:currency|통화)", pline, re.IGNORECASE):
            found = _detect_currency_from_text(pline)
            if found:
                doc_currency = found
                break

    selected_table: dict[str, Any] | None = None
    selected_cols: dict[str, int | None] | None = None
    for tbl in tables:
        cols = _infer_md_columns(tbl["headers"])
        if cols["item"] is None or cols["current"] is None:
            continue
        # Confirm this table actually contains recognizable financial P&L rows
        has_fin_row = False
        for _, rcells in tbl["rows"]:
            if cols["item"] < len(rcells) and _canonical_metric_key(rcells[cols["item"]]) is not None:
                has_fin_row = True
                break
            if cols["category"] is not None and cols["category"] < len(rcells):
                if _canonical_section(rcells[cols["category"]]) in ("revenue", "cogs", "opex"):
                    has_fin_row = True
                    break
        if has_fin_row:
            selected_table = tbl
            selected_cols = cols
            break

    if selected_table is None or selected_cols is None:
        _add_finding(
            errors,
            findings,
            code="missing_financial_table",
            message="missing_financial_table:no_pnl_table_found",
            location="markdown",
        )
        return {
            "ok": False,
            "format": "markdown",
            "currency": doc_currency,
            "computed": {},
            "ratios_checked": 0,
            "narrative_claims_checked": 0,
            "errors": errors,
            "findings": findings,
        }

    cur_idx = selected_cols["current"]
    prior_idx = selected_cols["prior"]
    cat_idx = selected_cols["category"]
    item_idx = selected_cols["item"]
    yoy_idx = selected_cols["yoy"]
    assert cur_idx is not None and item_idx is not None

    cur_header = selected_table["headers"][cur_idx]
    table_scale = _detect_scale_from_header(cur_header)
    header_currency = _detect_currency_from_text(cur_header)
    primary_currency: str | None = doc_currency or header_currency

    if doc_currency and header_currency and doc_currency != header_currency:
        _add_finding(
            errors,
            findings,
            code="currency_mismatch",
            message=f"currency_mismatch:table_header:expected={doc_currency}:got={header_currency}",
            location=f"line:{selected_table['start_line']}",
            declared=header_currency,
            expected=doc_currency,
        )

    cur_sections: dict[str, list[Decimal]] = {"revenue": [], "cogs": [], "opex": []}
    prior_sections: dict[str, list[Decimal]] = {"revenue": [], "cogs": [], "opex": []}
    declared_totals: dict[str, tuple[Decimal, int]] = {}
    prior_declared_totals: dict[str, tuple[Decimal, int]] = {}
    declared_ratios: dict[str, tuple[Decimal, int]] = {}
    prior_declared_ratios: dict[str, tuple[Decimal, int]] = {}
    yoy_checks: list[tuple[int, str, Decimal, Decimal, Decimal]] = []

    active_section: str | None = None

    def _check_currency(ccy: str | None, loc: str) -> None:
        nonlocal primary_currency
        if ccy is None:
            return
        if primary_currency is None:
            primary_currency = ccy
        elif ccy != primary_currency:
            _add_finding(
                errors,
                findings,
                code="currency_mismatch",
                message=f"currency_mismatch:{loc}:expected={primary_currency}:got={ccy}",
                location=loc.replace("_", ":", 1),
                declared=ccy,
                expected=primary_currency,
            )

    for line_no, cells in selected_table["rows"]:
        item_raw = cells[item_idx] if item_idx < len(cells) else ""
        cat_raw = cells[cat_idx] if (cat_idx is not None and cat_idx < len(cells)) else ""
        cur_raw = cells[cur_idx] if cur_idx < len(cells) else ""
        prior_raw = cells[prior_idx] if (prior_idx is not None and prior_idx < len(cells)) else ""
        yoy_raw = cells[yoy_idx] if (yoy_idx is not None and yoy_idx < len(cells)) else ""

        item_clean = _strip_md(item_raw)
        cat_clean = _strip_md(cat_raw)
        cur_clean = _strip_md(cur_raw)
        prior_clean = _strip_md(prior_raw)
        yoy_clean = _strip_md(yoy_raw)

        # 2-column section header row (empty amount cell)
        if not cur_clean or cur_clean in ("-", "—", "N/A"):
            sec_hdr = _canonical_section(item_clean) or _canonical_section(cat_clean)
            if sec_hdr in ("revenue", "cogs", "opex"):
                active_section = sec_hdr
            continue

        total_key = _canonical_total_key(item_clean)
        ratio_key = _canonical_ratio_key(item_clean)
        cat_sec = _canonical_section(cat_clean) if cat_clean else None

        if ratio_key is not None or cat_sec == "declared_ratio":
            rkey = ratio_key or _canonical_ratio_key(item_clean)
            if rkey is None:
                _add_finding(
                    errors,
                    findings,
                    code="unknown_metric_key",
                    message=f"unknown_metric_key:line_{line_no}:{item_clean}",
                    location=f"line:{line_no}",
                )
                continue
            rval, rerr = _parse_percent(cur_clean)
            if rerr or rval is None:
                _add_finding(
                    errors,
                    findings,
                    code="invalid_decimal",
                    message=f"invalid_decimal:line_{line_no}.{rkey}",
                    metric=rkey,
                    location=f"line:{line_no}",
                    declared=cur_clean,
                )
            else:
                declared_ratios[rkey] = (_quantize_ratio(rval), line_no)

            if prior_clean and prior_clean not in ("-", "—", "N/A"):
                pval, perr = _parse_percent(prior_clean)
                if perr or pval is None:
                    _add_finding(
                        errors,
                        findings,
                        code="invalid_decimal",
                        message=f"invalid_decimal:line_{line_no}.prior_{rkey}",
                        metric=f"prior_{rkey}",
                        location=f"line:{line_no}",
                        declared=prior_clean,
                    )
                else:
                    prior_declared_ratios[rkey] = (_quantize_ratio(pval), line_no)
            continue

        # Monetary row (either declared total or section line item)
        val, ccy, merr = _parse_money(cur_clean, default_scale=table_scale)
        if merr or val is None:
            _add_finding(
                errors,
                findings,
                code="invalid_decimal",
                message=f"invalid_decimal:line_{line_no}:{item_clean}",
                location=f"line:{line_no}",
                declared=cur_clean,
            )
            continue
        _check_currency(ccy, f"line_{line_no}")

        prior_val: Decimal | None = None
        if prior_clean and prior_clean not in ("-", "—", "N/A"):
            pv, pccy, pmerr = _parse_money(prior_clean, default_scale=table_scale)
            if pmerr or pv is None:
                _add_finding(
                    errors,
                    findings,
                    code="invalid_decimal",
                    message=f"invalid_decimal:line_{line_no}.prior:{item_clean}",
                    location=f"line:{line_no}",
                    declared=prior_clean,
                )
            else:
                _check_currency(pccy, f"line_{line_no}.prior")
                prior_val = pv

        if yoy_clean and yoy_clean not in ("-", "—", "N/A") and prior_val is not None:
            yval, yerr = _parse_percent(yoy_clean)
            if yerr or yval is None:
                _add_finding(
                    errors,
                    findings,
                    code="invalid_decimal",
                    message=f"invalid_decimal:line_{line_no}.yoy:{item_clean}",
                    location=f"line:{line_no}",
                    declared=yoy_clean,
                )
            else:
                row_label = total_key or item_clean
                yoy_checks.append((line_no, row_label, val, prior_val, _quantize_ratio(yval)))

        if total_key is not None or cat_sec == "declared_total":
            tkey = total_key
            if tkey is None:
                _add_finding(
                    errors,
                    findings,
                    code="unknown_metric_key",
                    message=f"unknown_metric_key:line_{line_no}:{item_clean}",
                    location=f"line:{line_no}",
                )
                continue
            declared_totals[tkey] = (val, line_no)
            if prior_val is not None:
                prior_declared_totals[tkey] = (prior_val, line_no)
            continue

        sec = cat_sec if cat_sec in ("revenue", "cogs", "opex") else active_section
        if sec in ("revenue", "cogs", "opex"):
            cur_sections[sec].append(val)
            if prior_val is not None:
                prior_sections[sec].append(prior_val)
        else:
            _add_finding(
                errors,
                findings,
                code="unknown_section",
                message=f"unknown_section:line_{line_no}:{item_clean}",
                location=f"line:{line_no}",
            )

    # Ensure core sections exist
    for sec_name in ("revenue", "cogs", "opex"):
        if not cur_sections[sec_name]:
            _add_finding(
                errors,
                findings,
                code="missing_items",
                message=f"missing_items:{sec_name}",
                location=f"table.{sec_name}",
            )

    computed, cogs_neg, opex_neg = _reconcile_section_totals(
        cur_sections["revenue"], cur_sections["cogs"], cur_sections["opex"]
    )

    for key in CORE_TOTAL_KEYS:
        expected = computed[key]
        if key not in declared_totals:
            _add_finding(
                errors,
                findings,
                code="missing_declared_total",
                message=f"missing_declared_total:{key}",
                metric=key,
                location=f"table.{key}",
                expected=str(expected),
            )
        else:
            got, lno = declared_totals[key]
            if got != expected:
                _add_finding(
                    errors,
                    findings,
                    code="total_mismatch",
                    message=f"total_mismatch:{key}:declared={got}:expected={expected}",
                    metric=key,
                    location=f"line:{lno}",
                    declared=str(got),
                    expected=str(expected),
                )

    # Prior period reconciliation when prior line items exist
    has_prior = all(len(prior_sections[s]) > 0 for s in ("revenue", "cogs", "opex"))
    if has_prior:
        prior_computed, _, _ = _reconcile_section_totals(
            prior_sections["revenue"], prior_sections["cogs"], prior_sections["opex"]
        )
        for key in CORE_TOTAL_KEYS:
            if key in prior_declared_totals:
                got_p, lno = prior_declared_totals[key]
                exp_p = prior_computed[key]
                if got_p != exp_p:
                    _add_finding(
                        errors,
                        findings,
                        code="total_mismatch",
                        message=f"total_mismatch:prior_{key}:declared={got_p}:expected={exp_p}",
                        metric=f"prior_{key}",
                        location=f"line:{lno}",
                        declared=str(got_p),
                        expected=str(exp_p),
                    )
        yoy_rev = _compute_yoy(computed["total_revenue"], prior_computed["total_revenue"])
        if yoy_rev is not None:
            computed["yoy_revenue_growth_pct"] = yoy_rev
        yoy_op = _compute_yoy(computed["operating_income"], prior_computed["operating_income"])
        if yoy_op is not None:
            computed["yoy_operating_income_growth_pct"] = yoy_op

        if prior_computed["total_revenue"] > ZERO:
            prior_gm = _quantize_ratio((prior_computed["gross_profit"] / prior_computed["total_revenue"]) * HUNDRED)
            prior_om = _quantize_ratio((prior_computed["operating_income"] / prior_computed["total_revenue"]) * HUNDRED)
            for rkey, exp_pr in (("gross_margin_pct", prior_gm), ("operating_margin_pct", prior_om)):
                if rkey in prior_declared_ratios:
                    got_pr, lno = prior_declared_ratios[rkey]
                    if got_pr != exp_pr:
                        _add_finding(
                            errors,
                            findings,
                            code="ratio_mismatch",
                            message=f"ratio_mismatch:prior_{rkey}:declared={got_pr}:expected={exp_pr}",
                            metric=f"prior_{rkey}",
                            location=f"line:{lno}",
                            declared=str(got_pr),
                            expected=str(exp_pr),
                        )

    # Current margin ratios
    ratios_checked = 0
    if computed["total_revenue"] > ZERO:
        computed["gross_margin_pct"] = _quantize_ratio(
            (computed["gross_profit"] / computed["total_revenue"]) * HUNDRED
        )
        computed["operating_margin_pct"] = _quantize_ratio(
            (computed["operating_income"] / computed["total_revenue"]) * HUNDRED
        )

    for rkey, (got_r, lno) in declared_ratios.items():
        if rkey in computed:
            ratios_checked += 1
            exp_r = computed[rkey]
            if got_r != exp_r:
                _add_finding(
                    errors,
                    findings,
                    code="ratio_mismatch",
                    message=f"ratio_mismatch:{rkey}:declared={got_r}:expected={exp_r}",
                    metric=rkey,
                    location=f"line:{lno}",
                    declared=str(got_r),
                    expected=str(exp_r),
                )

    # Row-level YoY column checks
    for lno, row_label, cur_v, prior_v, got_yoy in yoy_checks:
        exp_yoy = _compute_yoy(cur_v, prior_v)
        if exp_yoy is not None:
            ratios_checked += 1
            if got_yoy != exp_yoy:
                _add_finding(
                    errors,
                    findings,
                    code="ratio_mismatch",
                    message=f"ratio_mismatch:yoy:{row_label}:declared={got_yoy}:expected={exp_yoy}",
                    metric=f"yoy:{row_label}",
                    location=f"line:{lno}",
                    declared=str(got_yoy),
                    expected=str(exp_yoy),
                )

    # Executive narrative prose vs reconciled table audit
    prose_claims = _extract_prose_claims(prose_lines, default_scale=Decimal("1"))
    for claim in prose_claims:
        mkey = claim["metric_key"]
        lno = claim["line"]
        if claim["parse_error"] or claim["value"] is None:
            _add_finding(
                errors,
                findings,
                code="invalid_decimal",
                message=f"invalid_decimal:prose_line_{lno}:{mkey}",
                metric=mkey,
                location=f"line:{lno}",
                declared=claim["raw"],
            )
            continue
        if claim["currency"]:
            _check_currency(claim["currency"], f"prose_line_{lno}")
        if mkey not in computed:
            continue
        quoted: Decimal = claim["value"]
        reconciled = computed[mkey]
        # In prose, executives quote COGS/OpEx as positive magnitudes even when tables use (outflow) notation
        if mkey == "total_cogs" and cogs_neg and quoted > ZERO:
            reconciled = abs(reconciled)
        elif mkey == "total_opex" and opex_neg and quoted > ZERO:
            reconciled = abs(reconciled)
        if quoted != reconciled:
            _add_finding(
                errors,
                findings,
                code="narrative_mismatch",
                message=f"narrative_mismatch:{mkey}:quoted={quoted}:reconciled={reconciled}",
                metric=mkey,
                location=f"line:{lno}",
                declared=str(quoted),
                expected=str(reconciled),
            )

    return {
        "ok": len(errors) == 0,
        "format": "markdown",
        "currency": primary_currency,
        "computed": {k: str(v) for k, v in computed.items()},
        "ratios_checked": ratios_checked,
        "narrative_claims_checked": len(prose_claims),
        "errors": errors,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# 3. Structured CSV Ledger Verifier (.csv)
# ---------------------------------------------------------------------------

def _pick_csv_col(field_map: dict[str, str], aliases: tuple[str, ...]) -> str | None:
    for alias in aliases:
        if alias in field_map:
            return field_map[alias]
    return None


def verify_csv(text: str) -> dict[str, Any]:
    """Verify a structured CSV financial ledger."""
    errors: list[str] = []
    findings: list[dict[str, Any]] = []

    rows_iter = list(csv.DictReader(text.splitlines()))
    if not rows_iter:
        _add_finding(
            errors,
            findings,
            code="empty_csv",
            message="empty_csv:no_rows",
            location="csv",
        )
        return {
            "ok": False,
            "format": "csv",
            "currency": None,
            "computed": {},
            "ratios_checked": 0,
            "narrative_claims_checked": 0,
            "errors": errors,
            "findings": findings,
        }

    raw_headers = [h for h in rows_iter[0].keys() if h is not None]
    field_map = {re.sub(r"[\s\-]+", "_", h.strip().lower()): h for h in raw_headers}

    sec_col = _pick_csv_col(field_map, ("section", "category", "type", "row_type", "group"))
    item_col = _pick_csv_col(field_map, ("item", "metric", "line_item", "metric_key", "account", "name"))
    amt_col = _pick_csv_col(field_map, ("amount", "value", "current_amount", "current", "actual"))
    ccy_col = _pick_csv_col(field_map, ("currency", "ccy"))
    prior_col = _pick_csv_col(field_map, ("prior_amount", "prior", "previous_amount", "prior_value"))
    yoy_col = _pick_csv_col(field_map, ("yoy_pct", "yoy", "yoy_growth_pct", "change_pct"))

    if not sec_col or not item_col or not amt_col:
        _add_finding(
            errors,
            findings,
            code="missing_required_columns",
            message="missing_required_columns:requires_section_item_amount",
            location="csv.header",
        )
        return {
            "ok": False,
            "format": "csv",
            "currency": None,
            "computed": {},
            "ratios_checked": 0,
            "narrative_claims_checked": 0,
            "errors": errors,
            "findings": findings,
        }

    cur_sections: dict[str, list[Decimal]] = {"revenue": [], "cogs": [], "opex": []}
    prior_sections: dict[str, list[Decimal]] = {"revenue": [], "cogs": [], "opex": []}
    declared_totals: dict[str, tuple[Decimal, int]] = {}
    prior_declared_totals: dict[str, tuple[Decimal, int]] = {}
    declared_ratios: dict[str, tuple[Decimal, int]] = {}
    narrative_claims: list[tuple[int, str, str, str | None]] = []
    yoy_checks: list[tuple[int, str, Decimal, Decimal, Decimal]] = []

    primary_currency: str | None = None

    def _check_ccy(ccy: str | None, loc: str) -> None:
        nonlocal primary_currency
        if not ccy or ccy in ("%", "PCT", "PERCENT"):
            return
        code = ccy.upper()
        if code in CURRENCY_SYMBOLS:
            code = CURRENCY_SYMBOLS[code]
        if primary_currency is None:
            primary_currency = code
        elif code != primary_currency:
            _add_finding(
                errors,
                findings,
                code="currency_mismatch",
                message=f"currency_mismatch:{loc}:expected={primary_currency}:got={code}",
                location=loc.replace("_", ":", 1),
                declared=code,
                expected=primary_currency,
            )

    for idx, row in enumerate(rows_iter, start=2):
        sec_raw = (row.get(sec_col) or "").strip()
        item_raw = (row.get(item_col) or "").strip()
        amt_raw = (row.get(amt_col) or "").strip()
        ccy_raw = (row.get(ccy_col) or "").strip() if ccy_col else ""
        prior_raw = (row.get(prior_col) or "").strip() if prior_col else ""
        yoy_raw = (row.get(yoy_col) or "").strip() if yoy_col else ""

        if not sec_raw and not item_raw and not amt_raw:
            continue

        sec = _canonical_section(sec_raw)
        if sec is None:
            _add_finding(
                errors,
                findings,
                code="unknown_section",
                message=f"unknown_section:row_{idx}:{sec_raw}",
                location=f"row:{idx}",
                declared=sec_raw,
            )
            continue

        if sec == "narrative_claim":
            narrative_claims.append((idx, item_raw, amt_raw, ccy_raw or None))
            continue

        if sec == "declared_ratio":
            rkey = _canonical_ratio_key(item_raw)
            if rkey is None:
                _add_finding(
                    errors,
                    findings,
                    code="unknown_metric_key",
                    message=f"unknown_metric_key:row_{idx}:{item_raw}",
                    location=f"row:{idx}",
                    declared=item_raw,
                )
                continue
            rval, rerr = _parse_percent(amt_raw)
            if rerr or rval is None:
                _add_finding(
                    errors,
                    findings,
                    code="invalid_decimal",
                    message=f"invalid_decimal:row_{idx}.{rkey}",
                    metric=rkey,
                    location=f"row:{idx}",
                    declared=amt_raw,
                )
            else:
                declared_ratios[rkey] = (_quantize_ratio(rval), idx)
            continue

        # Monetary row: revenue, cogs, opex, or declared_total
        val, sym_ccy, merr = _parse_money(amt_raw)
        if merr or val is None:
            _add_finding(
                errors,
                findings,
                code="invalid_decimal",
                message=f"invalid_decimal:row_{idx}:{item_raw}",
                location=f"row:{idx}",
                declared=amt_raw,
            )
            continue

        if ccy_raw:
            _check_ccy(ccy_raw, f"row_{idx}")
        if sym_ccy:
            _check_ccy(sym_ccy, f"row_{idx}")

        prior_val: Decimal | None = None
        if prior_raw and prior_raw not in ("-", "—", "N/A"):
            pv, pccy, pmerr = _parse_money(prior_raw)
            if pmerr or pv is None:
                _add_finding(
                    errors,
                    findings,
                    code="invalid_decimal",
                    message=f"invalid_decimal:row_{idx}.prior_amount:{item_raw}",
                    location=f"row:{idx}",
                    declared=prior_raw,
                )
            else:
                if pccy:
                    _check_ccy(pccy, f"row_{idx}.prior_amount")
                prior_val = pv

        if yoy_raw and yoy_raw not in ("-", "—", "N/A") and prior_val is not None:
            yval, yerr = _parse_percent(yoy_raw)
            if yerr or yval is None:
                _add_finding(
                    errors,
                    findings,
                    code="invalid_decimal",
                    message=f"invalid_decimal:row_{idx}.yoy_pct:{item_raw}",
                    location=f"row:{idx}",
                    declared=yoy_raw,
                )
            else:
                yoy_checks.append((idx, item_raw, val, prior_val, _quantize_ratio(yval)))

        if sec == "declared_total":
            tkey = _canonical_total_key(item_raw)
            if tkey is None:
                _add_finding(
                    errors,
                    findings,
                    code="unknown_metric_key",
                    message=f"unknown_metric_key:row_{idx}:{item_raw}",
                    location=f"row:{idx}",
                    declared=item_raw,
                )
                continue
            declared_totals[tkey] = (val, idx)
            if prior_val is not None:
                prior_declared_totals[tkey] = (prior_val, idx)
        else:
            cur_sections[sec].append(val)
            if prior_val is not None:
                prior_sections[sec].append(prior_val)

    for sec_name in ("revenue", "cogs", "opex"):
        if not cur_sections[sec_name]:
            _add_finding(
                errors,
                findings,
                code="missing_items",
                message=f"missing_items:{sec_name}",
                location=f"csv.{sec_name}",
            )

    computed, _, _ = _reconcile_section_totals(
        cur_sections["revenue"], cur_sections["cogs"], cur_sections["opex"]
    )

    for key in CORE_TOTAL_KEYS:
        expected = computed[key]
        if key not in declared_totals:
            _add_finding(
                errors,
                findings,
                code="missing_declared_total",
                message=f"missing_declared_total:{key}",
                metric=key,
                location=f"csv.{key}",
                expected=str(expected),
            )
        else:
            got, rno = declared_totals[key]
            if got != expected:
                _add_finding(
                    errors,
                    findings,
                    code="total_mismatch",
                    message=f"total_mismatch:{key}:declared={got}:expected={expected}",
                    metric=key,
                    location=f"row:{rno}",
                    declared=str(got),
                    expected=str(expected),
                )

    has_prior = all(len(prior_sections[s]) > 0 for s in ("revenue", "cogs", "opex"))
    if has_prior:
        prior_computed, _, _ = _reconcile_section_totals(
            prior_sections["revenue"], prior_sections["cogs"], prior_sections["opex"]
        )
        for key in CORE_TOTAL_KEYS:
            if key in prior_declared_totals:
                got_p, rno = prior_declared_totals[key]
                exp_p = prior_computed[key]
                if got_p != exp_p:
                    _add_finding(
                        errors,
                        findings,
                        code="total_mismatch",
                        message=f"total_mismatch:prior_{key}:declared={got_p}:expected={exp_p}",
                        metric=f"prior_{key}",
                        location=f"row:{rno}",
                        declared=str(got_p),
                        expected=str(exp_p),
                    )
        yoy_rev = _compute_yoy(computed["total_revenue"], prior_computed["total_revenue"])
        if yoy_rev is not None:
            computed["yoy_revenue_growth_pct"] = yoy_rev
        yoy_op = _compute_yoy(computed["operating_income"], prior_computed["operating_income"])
        if yoy_op is not None:
            computed["yoy_operating_income_growth_pct"] = yoy_op

    ratios_checked = 0
    if computed["total_revenue"] > ZERO:
        computed["gross_margin_pct"] = _quantize_ratio(
            (computed["gross_profit"] / computed["total_revenue"]) * HUNDRED
        )
        computed["operating_margin_pct"] = _quantize_ratio(
            (computed["operating_income"] / computed["total_revenue"]) * HUNDRED
        )

    for rkey, (got_r, rno) in declared_ratios.items():
        if rkey in computed:
            ratios_checked += 1
            exp_r = computed[rkey]
            if got_r != exp_r:
                _add_finding(
                    errors,
                    findings,
                    code="ratio_mismatch",
                    message=f"ratio_mismatch:{rkey}:declared={got_r}:expected={exp_r}",
                    metric=rkey,
                    location=f"row:{rno}",
                    declared=str(got_r),
                    expected=str(exp_r),
                )

    for rno, row_label, cur_v, prior_v, got_yoy in yoy_checks:
        exp_yoy = _compute_yoy(cur_v, prior_v)
        if exp_yoy is not None:
            ratios_checked += 1
            if got_yoy != exp_yoy:
                _add_finding(
                    errors,
                    findings,
                    code="ratio_mismatch",
                    message=f"ratio_mismatch:yoy:{row_label}:declared={got_yoy}:expected={exp_yoy}",
                    metric=f"yoy:{row_label}",
                    location=f"row:{rno}",
                    declared=str(got_yoy),
                    expected=str(exp_yoy),
                )

    for rno, raw_key, raw_val, raw_ccy in narrative_claims:
        mkey = _canonical_metric_key(raw_key)
        if mkey is None or mkey not in computed:
            _add_finding(
                errors,
                findings,
                code="unknown_metric_key",
                message=f"narrative[row_{rno}]:unknown_metric_key:{raw_key}",
                metric=raw_key,
                location=f"row:{rno}",
            )
            continue
        if mkey.endswith("_pct"):
            qval, qerr = _parse_percent(raw_val)
            if qerr or qval is None:
                _add_finding(
                    errors,
                    findings,
                    code="invalid_decimal",
                    message=f"invalid_decimal:row_{rno}.{mkey}",
                    metric=mkey,
                    location=f"row:{rno}",
                    declared=raw_val,
                )
                continue
            quoted = _quantize_ratio(qval)
        else:
            qval, sym_ccy, qerr = _parse_money(raw_val)
            if qerr or qval is None:
                _add_finding(
                    errors,
                    findings,
                    code="invalid_decimal",
                    message=f"invalid_decimal:row_{rno}.{mkey}",
                    metric=mkey,
                    location=f"row:{rno}",
                    declared=raw_val,
                )
                continue
            if raw_ccy:
                _check_ccy(raw_ccy, f"row_{rno}")
            if sym_ccy:
                _check_ccy(sym_ccy, f"row_{rno}")
            quoted = qval

        if quoted != computed[mkey]:
            _add_finding(
                errors,
                findings,
                code="narrative_mismatch",
                message=f"narrative_mismatch:{mkey}:quoted={quoted}:reconciled={computed[mkey]}",
                metric=mkey,
                location=f"row:{rno}",
                declared=str(quoted),
                expected=str(computed[mkey]),
            )

    return {
        "ok": len(errors) == 0,
        "format": "csv",
        "currency": primary_currency,
        "computed": {k: str(v) for k, v in computed.items()},
        "ratios_checked": ratios_checked,
        "narrative_claims_checked": len(narrative_claims),
        "errors": errors,
        "findings": findings,
    }


# ---------------------------------------------------------------------------
# 4. File Dispatcher & Self-Test Suite
# ---------------------------------------------------------------------------

def verify_file(path: Path) -> dict[str, Any]:
    """Auto-detect input format (.json, .md, .csv) and run exact Decimal audit."""
    if not path.is_file():
        return {
            "ok": False,
            "format": "unknown",
            "computed": {},
            "errors": [f"file_not_found:{path.name}"],
            "findings": [
                {
                    "severity": "error",
                    "code": "file_not_found",
                    "message": f"file_not_found:{path.name}",
                }
            ],
        }

    suffix = path.suffix.lower()
    raw = path.read_text(encoding="utf-8-sig")

    if suffix == ".json":
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            msg = f"invalid_json:{exc.msg}"
            return {
                "ok": False,
                "format": "json",
                "computed": {},
                "errors": [msg],
                "findings": [{"severity": "error", "code": "invalid_json", "message": msg}],
            }
        if not isinstance(data, dict):
            msg = "invalid_json:root_must_be_object"
            return {
                "ok": False,
                "format": "json",
                "computed": {},
                "errors": [msg],
                "findings": [{"severity": "error", "code": "invalid_json", "message": msg}],
            }
        return verify_ledger(data)

    if suffix == ".md":
        return verify_markdown(raw)

    if suffix == ".csv":
        return verify_csv(raw)

    msg = f"unsupported_format:{suffix or 'none'}"
    return {
        "ok": False,
        "format": suffix.lstrip(".") or "unknown",
        "computed": {},
        "errors": [msg],
        "findings": [{"severity": "error", "code": "unsupported_format", "message": msg}],
    }


def self_test() -> dict[str, Any]:
    """Run all pass and fail fixtures across JSON, Markdown, and CSV formats."""
    base = Path(__file__).resolve().parent / "examples"
    suite: list[tuple[str, bool, tuple[str, ...]]] = [
        ("pass_ledger.json", True, ()),
        (
            "fail_ledger.json",
            False,
            (
                "total_mismatch:gross_profit",
                "ratio_mismatch:gross_margin_pct",
                "narrative_mismatch:operating_income",
            ),
        ),
        ("pass_pnl_report.md", True, ()),
        (
            "fail_pnl_narrative_drift.md",
            False,
            (
                "narrative_mismatch:total_revenue",
                "narrative_mismatch:gross_margin_pct",
                "narrative_mismatch:operating_income",
            ),
        ),
        ("pass_loss_making_pnl.md", True, ()),
        ("pass_ledger.csv", True, ()),
        (
            "fail_ledger_subtotal.csv",
            False,
            (
                "currency_mismatch:",
                "total_mismatch:total_cogs",
                "total_mismatch:gross_profit",
                "ratio_mismatch:gross_margin_pct",
            ),
        ),
    ]

    cases: list[dict[str, Any]] = []
    passed = 0
    failed = 0

    for filename, expect_ok, expected_prefixes in suite:
        res = verify_file(base / filename)
        if expect_ok:
            case_ok = bool(res["ok"]) and len(res["errors"]) == 0
        else:
            case_ok = (not res["ok"]) and all(
                any(err.startswith(prefix) for err in res["errors"])
                for prefix in expected_prefixes
            )

        if case_ok:
            passed += 1
        else:
            failed += 1

        cases.append(
            {
                "file": filename,
                "format": res.get("format"),
                "expected": "pass" if expect_ok else "fail",
                "ok": case_ok,
                "error_count": len(res.get("errors", [])),
            }
        )

    return {
        "ok": failed == 0,
        "passed": passed,
        "failed": failed,
        "cases": cases,
    }


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        res = self_test()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["ok"] else 1
    if len(argv) < 2:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error": "Usage: verify.py <file.json|file.md|file.csv> | --self-test",
                }
            )
        )
        return 1
    res = verify_file(Path(argv[1]))
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
