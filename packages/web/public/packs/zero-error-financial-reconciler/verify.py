"""Deterministic exact-Decimal verifier for zero-error-financial-reconciler."""

from __future__ import annotations

import json
import sys
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any


def _dec(val: Any, label: str, errors: list[str]) -> Decimal:
    try:
        return Decimal(str(val))
    except (InvalidOperation, ValueError):
        errors.append(f"invalid_decimal:{label}")
        return Decimal("0")


def _sum_items(items: Any, label: str, errors: list[str]) -> Decimal:
    if not isinstance(items, list) or not items:
        errors.append(f"missing_items:{label}")
        return Decimal("0")
    total = Decimal("0")
    for idx, row in enumerate(items):
        if not isinstance(row, dict) or "amount" not in row:
            errors.append(f"malformed_row:{label}[{idx}]")
            continue
        total += _dec(row["amount"], f"{label}[{idx}].amount", errors)
    return total


def verify_ledger(data: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    rev = _sum_items(data.get("revenue_items"), "revenue_items", errors)
    cogs = _sum_items(data.get("cogs_items"), "cogs_items", errors)
    opex = _sum_items(data.get("opex_items"), "opex_items", errors)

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
        errors.append("missing_declared_totals")
        declared = {}
    else:
        for key, expected in computed.items():
            if key not in declared:
                errors.append(f"missing_declared_total:{key}")
            else:
                got = _dec(declared[key], f"declared_totals.{key}", errors)
                if got != expected:
                    errors.append(f"total_mismatch:{key}:declared={got}:expected={expected}")

    ratios = data.get("declared_ratios") or {}
    ratios_checked = 0
    if rev > Decimal("0") and isinstance(ratios, dict):
        expected_gm = ((gross_profit / rev) * Decimal("100")).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        expected_om = ((operating_income / rev) * Decimal("100")).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)
        computed["gross_margin_pct"] = expected_gm
        computed["operating_margin_pct"] = expected_om
        for rkey, exp in (("gross_margin_pct", expected_gm), ("operating_margin_pct", expected_om)):
            if rkey in ratios:
                ratios_checked += 1
                got_r = _dec(ratios[rkey], f"declared_ratios.{rkey}", errors).quantize(
                    Decimal("0.01"), rounding=ROUND_HALF_UP
                )
                if got_r != exp:
                    errors.append(f"ratio_mismatch:{rkey}:declared={got_r}:expected={exp}")

    narrative = data.get("narrative_claims") or []
    for idx, claim in enumerate(narrative):
        if not isinstance(claim, dict):
            errors.append(f"narrative[{idx}]:not_object")
            continue
        mkey = str(claim.get("metric_key") or "")
        if mkey not in computed:
            errors.append(f"narrative[{idx}]:unknown_metric_key:{mkey}")
            continue
        quoted = _dec(claim.get("quoted_value"), f"narrative[{idx}].quoted_value", errors)
        if quoted != computed[mkey]:
            errors.append(f"narrative_mismatch:{mkey}:quoted={quoted}:reconciled={computed[mkey]}")

    return {
        "ok": len(errors) == 0,
        "computed": {k: str(v) for k, v in computed.items()},
        "ratios_checked": ratios_checked,
        "narrative_claims_checked": len(narrative),
        "errors": errors,
    }


def self_test() -> dict[str, Any]:
    base = Path(__file__).resolve().parent / "examples"
    p = verify_ledger(json.loads((base / "pass_ledger.json").read_text(encoding="utf-8")))
    f = verify_ledger(json.loads((base / "fail_ledger.json").read_text(encoding="utf-8")))
    passed = int(p["ok"]) + int((not f["ok"]) and any(e.startswith("total_mismatch:gross_profit") for e in f["errors"]))
    failed = 2 - passed
    return {"ok": failed == 0, "passed": passed, "failed": failed}


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        res = self_test()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["ok"] else 1
    if len(argv) < 2:
        print(json.dumps({"ok": False, "error": "Usage: verify.py <ledger.json> | --self-test"}))
        return 1
    res = verify_ledger(json.loads(Path(argv[1]).read_text(encoding="utf-8")))
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
