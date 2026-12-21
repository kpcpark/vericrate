"""Deterministic exact-Fraction IC/IR/LL/audit-budget verifier for finite mechanisms."""

from __future__ import annotations

import json
import sys
from fractions import Fraction
from pathlib import Path
from typing import Any


def _frac(val: Any, label: str, errors: list[str]) -> Fraction:
    try:
        return Fraction(str(val))
    except (ValueError, ZeroDivisionError):
        errors.append(f"invalid_rational:{label}")
        return Fraction(0)


def verify_mechanism(data: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    outcomes = data.get("outcomes")
    actions = data.get("actions")
    if not isinstance(outcomes, list) or not outcomes:
        return {"ok": False, "errors": ["missing_outcomes"]}
    if not isinstance(actions, list) or not actions:
        return {"ok": False, "errors": ["missing_actions"]}

    outcome_set = [str(o) for o in outcomes]
    transfers_raw = data.get("transfers") or {}
    audit_probs_raw = data.get("audit_probs") or {}
    penalties_raw = data.get("audit_penalties") or {}
    limited_liability = bool(data.get("limited_liability", True))

    transfers: dict[str, Fraction] = {}
    audit_probs: dict[str, Fraction] = {}
    penalties: dict[str, Fraction] = {}
    for o in outcome_set:
        t = _frac(transfers_raw.get(o, "0"), f"transfers.{o}", errors)
        ap = _frac(audit_probs_raw.get(o, "0"), f"audit_probs.{o}", errors)
        pen = _frac(penalties_raw.get(o, "0"), f"audit_penalties.{o}", errors)
        if limited_liability and t < 0:
            errors.append(f"ll_violation:{o}:transfer={t}")
        if ap < 0 or ap > 1:
            errors.append(f"invalid_audit_prob:{o}:{ap}")
        if pen < 0:
            errors.append(f"negative_penalty:{o}:{pen}")
        transfers[o] = t
        audit_probs[o] = ap
        penalties[o] = pen

    reserve_u = _frac(data.get("reserve_utility", "0"), "reserve_utility", errors)
    audit_cost = _frac(data.get("audit_cost", "0"), "audit_cost", errors)
    audit_budget = _frac(data.get("audit_budget", "0"), "audit_budget", errors)
    target_name = str(data.get("target_action") or "")

    utilities: dict[str, Fraction] = {}
    action_probs: dict[str, dict[str, Fraction]] = {}
    for idx, act in enumerate(actions):
        if not isinstance(act, dict):
            errors.append(f"action[{idx}]:not_object")
            continue
        name = str(act.get("name") or f"a{idx}")
        cost = _frac(act.get("cost", "0"), f"action.{name}.cost", errors)
        probs_raw = act.get("probs") or {}
        probs: dict[str, Fraction] = {}
        total_p = Fraction(0)
        for o in outcome_set:
            p = _frac(probs_raw.get(o, "0"), f"action.{name}.probs.{o}", errors)
            if p < 0:
                errors.append(f"negative_prob:{name}:{o}")
            probs[o] = p
            total_p += p
        if total_p != Fraction(1):
            errors.append(f"unnormalized_distribution:{name}:sum={total_p}")

        is_misreport = bool(act.get("triggers_audit_penalty", False))
        expected_pay = sum(
            probs[o] * (transfers[o] - (audit_probs[o] * penalties[o] if is_misreport else Fraction(0)))
            for o in outcome_set
        )
        utilities[name] = expected_pay - cost
        action_probs[name] = probs

    if target_name not in utilities:
        return {"ok": False, "errors": errors + [f"unknown_target_action:{target_name}"]}

    target_u = utilities[target_name]
    if target_u < reserve_u:
        errors.append(f"ir_violation:target_u={target_u}<reserve={reserve_u}")

    for name, u in utilities.items():
        if name != target_name and u > target_u:
            errors.append(f"ic_violation:{name}:u={u}>target_u={target_u}")

    expected_audit_cost = sum(
        action_probs[target_name][o] * audit_probs[o] * audit_cost for o in outcome_set
    )
    if expected_audit_cost > audit_budget:
        errors.append(
            f"audit_budget_exceeded:expected={expected_audit_cost}>budget={audit_budget}"
        )

    return {
        "ok": len(errors) == 0,
        "target_action": target_name,
        "target_utility": str(target_u),
        "all_utilities": {k: str(v) for k, v in utilities.items()},
        "expected_audit_cost": str(expected_audit_cost),
        "errors": errors,
    }


def self_test() -> dict[str, Any]:
    base = Path(__file__).resolve().parent / "examples"
    p = verify_mechanism(json.loads((base / "pass_mechanism.json").read_text(encoding="utf-8")))
    f = verify_mechanism(json.loads((base / "fail_mechanism.json").read_text(encoding="utf-8")))
    passed = int(p["ok"]) + int(
        (not f["ok"])
        and any(e.startswith("ic_violation:shirk") for e in f["errors"])
        and any(e.startswith("audit_budget_exceeded") for e in f["errors"])
    )
    failed = 2 - passed
    return {"ok": failed == 0, "passed": passed, "failed": failed}


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        res = self_test()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["ok"] else 1
    if len(argv) < 2:
        print(json.dumps({"ok": False, "error": "Usage: verify.py <mechanism.json> | --self-test"}))
        return 1
    res = verify_mechanism(json.loads(Path(argv[1]).read_text(encoding="utf-8")))
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
