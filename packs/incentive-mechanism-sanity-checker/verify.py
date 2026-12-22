"""Deterministic exact-Fraction IC/IR/LL/budget/allocation/coalition verifier."""

from __future__ import annotations

import csv
import json
import sys
from fractions import Fraction
from pathlib import Path
from typing import Any

REQUIRED_CSV_COLUMNS: tuple[str, ...] = (
    "true_type",
    "reported_type",
    "allocation",
    "transfer",
    "valuation",
    "outside_option",
)

VALID_BUDGET_RULES: frozenset[str] = frozenset(
    {"none", "weak", "no_deficit", "strong", "exact"}
)

VALID_TRANSFER_SIGNS: frozenset[str] = frozenset({"to_agent", "from_agent"})


def _frac(val: Any, label: str, errors: list[str]) -> Fraction:
    if isinstance(val, bool) or val is None:
        errors.append(f"invalid_rational:{label}")
        return Fraction(0)
    raw = str(val).strip()
    if not raw or raw.lower() in {"nan", "inf", "+inf", "-inf", "infinity", "-infinity"}:
        errors.append(f"invalid_rational:{label}")
        return Fraction(0)
    try:
        return Fraction(raw)
    except (ValueError, ZeroDivisionError):
        errors.append(f"invalid_rational:{label}")
        return Fraction(0)


def _utility(
    allocation: Fraction,
    valuation: Fraction,
    transfer: Fraction,
    transfer_sign: str,
) -> Fraction:
    if transfer_sign == "from_agent":
        return allocation * valuation - transfer
    return allocation * valuation + transfer


def _check_budget_balance(
    total_transfer: Fraction,
    budget_rule: str,
    transfer_sign: str,
    label: str,
    errors: list[str],
) -> bool:
    if budget_rule == "none":
        return True
    if transfer_sign == "from_agent":
        if budget_rule in {"weak", "no_deficit"} and total_transfer < 0:
            errors.append(
                f"budget_balance_violation:{label}:sum_payment={total_transfer}<0"
            )
            return False
        if budget_rule in {"strong", "exact"} and total_transfer != 0:
            errors.append(
                f"budget_balance_violation:{label}:sum_payment={total_transfer}!=0"
            )
            return False
        return True

    # Default transfer_sign == "to_agent": mechanism surplus is -total_transfer.
    if budget_rule in {"weak", "no_deficit"} and total_transfer > 0:
        errors.append(
            f"budget_balance_violation:{label}:sum_transfer={total_transfer}>0"
        )
        return False
    if budget_rule in {"strong", "exact"} and total_transfer != 0:
        errors.append(
            f"budget_balance_violation:{label}:sum_transfer={total_transfer}!=0"
        )
        return False
    return True


def verify_contract_mechanism(data: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    outcomes = data.get("outcomes")
    actions = data.get("actions")
    if not isinstance(outcomes, list) or not outcomes:
        return {"ok": False, "format": "contract_json", "errors": ["missing_outcomes"]}
    if not isinstance(actions, list) or not actions:
        return {"ok": False, "format": "contract_json", "errors": ["missing_actions"]}

    outcome_set: list[str] = []
    seen_outcomes: set[str] = set()
    for o in outcomes:
        o_str = str(o)
        if o_str in seen_outcomes:
            errors.append(f"duplicate_outcome:{o_str}")
        seen_outcomes.add(o_str)
        outcome_set.append(o_str)

    transfers_raw = data.get("transfers") or {}
    audit_probs_raw = data.get("audit_probs") or {}
    penalties_raw = data.get("audit_penalties") or {}
    limited_liability = bool(data.get("limited_liability", True))

    transfers: dict[str, Fraction] = {}
    audit_probs: dict[str, Fraction] = {}
    penalties: dict[str, Fraction] = {}
    ll_ok = True
    for o in outcome_set:
        t = _frac(transfers_raw.get(o, "0"), f"transfers.{o}", errors)
        ap = _frac(audit_probs_raw.get(o, "0"), f"audit_probs.{o}", errors)
        pen = _frac(penalties_raw.get(o, "0"), f"audit_penalties.{o}", errors)
        if limited_liability and t < 0:
            errors.append(f"ll_violation:{o}:transfer={t}")
            ll_ok = False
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
    if audit_cost < 0:
        errors.append(f"negative_audit_cost:{audit_cost}")
    target_name = str(data.get("target_action") or "")

    utilities: dict[str, Fraction] = {}
    action_probs: dict[str, dict[str, Fraction]] = {}
    dist_ok = True
    for idx, act in enumerate(actions):
        if not isinstance(act, dict):
            errors.append(f"action[{idx}]:not_object")
            dist_ok = False
            continue
        name = str(act.get("name") or f"a{idx}")
        if name in utilities:
            errors.append(f"duplicate_action:{name}")
        cost = _frac(act.get("cost", "0"), f"action.{name}.cost", errors)
        probs_raw = act.get("probs") or {}
        if isinstance(probs_raw, dict):
            for k in probs_raw:
                if str(k) not in seen_outcomes:
                    errors.append(f"unknown_outcome_in_probs:{name}:{k}")
                    dist_ok = False
        probs: dict[str, Fraction] = {}
        total_p = Fraction(0)
        for o in outcome_set:
            p = _frac(probs_raw.get(o, "0"), f"action.{name}.probs.{o}", errors)
            if p < 0 or p > 1:
                errors.append(f"negative_prob:{name}:{o}")
                dist_ok = False
            probs[o] = p
            total_p += p
        if total_p != Fraction(1):
            errors.append(f"unnormalized_distribution:{name}:sum={total_p}")
            dist_ok = False

        is_misreport = bool(act.get("triggers_audit_penalty", False))
        expected_pay = sum(
            (
                probs[o]
                * (
                    transfers[o]
                    - (audit_probs[o] * penalties[o] if is_misreport else Fraction(0))
                )
                for o in outcome_set
            ),
            Fraction(0),
        )
        utilities[name] = expected_pay - cost
        action_probs[name] = probs

    if target_name not in utilities:
        return {
            "ok": False,
            "format": "contract_json",
            "errors": errors + [f"unknown_target_action:{target_name}"],
        }

    target_u = utilities[target_name]
    ir_ok = True
    if target_u < reserve_u:
        deficit = reserve_u - target_u
        errors.append(
            f"ir_violation:target_u={target_u}<reserve={reserve_u}:deficit={deficit}"
        )
        ir_ok = False

    ic_ok = True
    profitable_deviations: list[dict[str, str]] = []
    for name, u in utilities.items():
        if name != target_name and u > target_u:
            gain = u - target_u
            errors.append(f"ic_violation:{name}:u={u}>target_u={target_u}:gain={gain}")
            profitable_deviations.append(
                {
                    "target_action": target_name,
                    "deviation_action": name,
                    "truthful_utility": str(target_u),
                    "deviation_utility": str(u),
                    "gain": str(gain),
                }
            )
            ic_ok = False

    expected_audit_cost = sum(
        (action_probs[target_name][o] * audit_probs[o] * audit_cost for o in outcome_set),
        Fraction(0),
    )
    audit_budget_ok = True
    if expected_audit_cost > audit_budget:
        errors.append(
            f"audit_budget_exceeded:expected={expected_audit_cost}>budget={audit_budget}"
        )
        audit_budget_ok = False

    expected_transfer = sum(
        (action_probs[target_name][o] * transfers[o] for o in outcome_set),
        Fraction(0),
    )
    budget_ok = True
    if "transfer_budget" in data and data["transfer_budget"] is not None:
        t_budget = _frac(data["transfer_budget"], "transfer_budget", errors)
        if expected_transfer > t_budget:
            errors.append(
                f"transfer_budget_exceeded:expected={expected_transfer}>budget={t_budget}"
            )
            budget_ok = False

    budget_rule = str(data.get("budget_rule") or "none").strip().lower()
    if budget_rule not in VALID_BUDGET_RULES:
        errors.append(f"invalid_budget_rule:{budget_rule}")
        budget_ok = False
    elif budget_rule != "none":
        revs_raw = data.get("outcome_revenues") or {}
        revs = {
            o: _frac(revs_raw.get(o, "0"), f"outcome_revenues.{o}", errors)
            for o in outcome_set
        }
        expected_surplus = sum(
            (
                action_probs[target_name][o]
                * (revs[o] - transfers[o] - audit_probs[o] * audit_cost)
                for o in outcome_set
            ),
            Fraction(0),
        )
        if budget_rule in {"weak", "no_deficit"} and expected_surplus < 0:
            errors.append(
                f"budget_balance_violation:expected_surplus={expected_surplus}<0"
            )
            budget_ok = False
        elif budget_rule in {"strong", "exact"} and expected_surplus != 0:
            errors.append(
                f"budget_balance_violation:expected_surplus={expected_surplus}!=0"
            )
            budget_ok = False
        if bool(data.get("ex_post_budget_balance", False)):
            for o in outcome_set:
                ex_post_s = revs[o] - transfers[o] - audit_probs[o] * audit_cost
                if budget_rule in {"weak", "no_deficit"} and ex_post_s < 0:
                    errors.append(
                        f"budget_balance_violation:ex_post:{o}:surplus={ex_post_s}<0"
                    )
                    budget_ok = False
                elif budget_rule in {"strong", "exact"} and ex_post_s != 0:
                    errors.append(
                        f"budget_balance_violation:ex_post:{o}:surplus={ex_post_s}!=0"
                    )
                    budget_ok = False

    alloc_ok = True
    alloc_cap = _frac(data.get("allocation_sum_cap", "1"), "allocation_sum_cap", errors)
    allocs_raw = data.get("allocations")
    if isinstance(allocs_raw, dict):
        for o, alloc_val in allocs_raw.items():
            if isinstance(alloc_val, dict):
                o_sum = Fraction(0)
                for agent_id, prob_val in alloc_val.items():
                    p = _frac(prob_val, f"allocations.{o}.{agent_id}", errors)
                    if p < 0 or p > 1:
                        errors.append(f"allocation_out_of_bounds:{o}:{agent_id}:{p}")
                        alloc_ok = False
                    o_sum += p
                if o_sum > alloc_cap:
                    errors.append(
                        f"allocation_sum_exceeded:{o}:sum={o_sum}>cap={alloc_cap}"
                    )
                    alloc_ok = False
            else:
                p = _frac(alloc_val, f"allocations.{o}", errors)
                if p < 0 or p > 1:
                    errors.append(f"allocation_out_of_bounds:{o}:{p}")
                    alloc_ok = False

    coalition_ok = True
    coalition_deviations: list[dict[str, str]] = []
    coalitions_raw = data.get("coalitions")
    if isinstance(coalitions_raw, list):
        for idx, coal in enumerate(coalitions_raw):
            if not isinstance(coal, dict):
                errors.append(f"coalition[{idx}]:not_object")
                coalition_ok = False
                continue
            cname = str(coal.get("name") or f"coalition_{idx}")
            truth_u = _frac(
                coal.get("truthful_joint_utility"),
                f"coalitions.{cname}.truthful_joint_utility",
                errors,
            )
            dev_u = _frac(
                coal.get("deviation_joint_utility"),
                f"coalitions.{cname}.deviation_joint_utility",
                errors,
            )
            if dev_u > truth_u:
                gain = dev_u - truth_u
                errors.append(
                    f"coalition_violation:{cname}:joint_u={dev_u}>truthful_joint_u={truth_u}:gain={gain}"
                )
                coalition_deviations.append(
                    {
                        "coalition": cname,
                        "truthful_joint_utility": str(truth_u),
                        "deviation_joint_utility": str(dev_u),
                        "gain": str(gain),
                    }
                )
                coalition_ok = False

    return {
        "ok": len(errors) == 0,
        "format": "contract_json",
        "mechanism_name": str(data.get("mechanism_name") or ""),
        "target_action": target_name,
        "target_utility": str(target_u),
        "reserve_utility": str(reserve_u),
        "all_utilities": {k: str(v) for k, v in utilities.items()},
        "expected_audit_cost": str(expected_audit_cost),
        "expected_transfer": str(expected_transfer),
        "profitable_deviations": profitable_deviations,
        "coalition_deviations": coalition_deviations,
        "checks": {
            "distribution_valid": dist_ok,
            "limited_liability": ll_ok,
            "individual_rationality": ir_ok,
            "incentive_compatibility": ic_ok,
            "audit_budget": audit_budget_ok,
            "budget_balance": budget_ok,
            "allocation_feasibility": alloc_ok,
            "coalition_proof": coalition_ok,
        },
        "errors": errors,
    }


def verify_direct_mechanism(
    data: dict[str, Any], *, default_format: str = "direct_json"
) -> dict[str, Any]:
    errors: list[str] = []
    rows_raw = data.get("rows")
    if not isinstance(rows_raw, list) or not rows_raw:
        return {"ok": False, "format": default_format, "errors": ["missing_rows"]}

    transfer_sign = str(data.get("transfer_sign") or "to_agent").strip().lower()
    if transfer_sign not in VALID_TRANSFER_SIGNS:
        errors.append(f"invalid_transfer_sign:{transfer_sign}")
        transfer_sign = "to_agent"

    budget_rule = str(data.get("budget_rule") or "none").strip().lower()
    if budget_rule not in VALID_BUDGET_RULES:
        errors.append(f"invalid_budget_rule:{budget_rule}")
        budget_rule = "none"

    alloc_cap = _frac(data.get("allocation_sum_cap", "1"), "allocation_sum_cap", errors)
    if alloc_cap < 0:
        errors.append(f"invalid_allocation_sum_cap:{alloc_cap}")
    limited_liability = bool(data.get("limited_liability", False))

    parsed_rows: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, str, str]] = set()
    alloc_ok = True
    ll_ok = True
    budget_ok = True

    for idx, row in enumerate(rows_raw):
        if not isinstance(row, dict):
            errors.append(f"row[{idx}]:not_object")
            continue
        profile = str(row.get("profile") or "default").strip() or "default"
        agent = str(row.get("agent") or "agent_1").strip() or "agent_1"
        true_type = str(row.get("true_type") if row.get("true_type") is not None else "").strip()
        reported_type = str(
            row.get("reported_type") if row.get("reported_type") is not None else ""
        ).strip()
        if not true_type:
            errors.append(f"row[{idx}]:missing_true_type")
            continue
        if not reported_type:
            errors.append(f"row[{idx}]:missing_reported_type")
            continue

        row_key = (profile, agent, true_type, reported_type)
        if row_key in seen_keys:
            errors.append(
                f"duplicate_row:{profile}:{agent}:{true_type}:{reported_type}"
            )
            continue
        seen_keys.add(row_key)

        alloc = _frac(row.get("allocation"), f"row[{idx}].allocation", errors)
        trans = _frac(row.get("transfer"), f"row[{idx}].transfer", errors)
        val = _frac(row.get("valuation"), f"row[{idx}].valuation", errors)
        out_opt = _frac(row.get("outside_option", "0"), f"row[{idx}].outside_option", errors)

        row_rule_raw = str(row.get("budget_rule") or "").strip().lower()
        row_rule = row_rule_raw if row_rule_raw else budget_rule
        if row_rule not in VALID_BUDGET_RULES:
            errors.append(f"invalid_budget_rule:row[{idx}]:{row_rule}")
            budget_ok = False
            row_rule = "none"

        if alloc < 0 or alloc > 1:
            errors.append(
                f"allocation_out_of_bounds:{profile}:{agent}:{true_type}->{reported_type}:{alloc}"
            )
            alloc_ok = False

        if limited_liability:
            if transfer_sign == "to_agent" and trans < 0:
                errors.append(
                    f"ll_violation:{profile}:{agent}:{true_type}->{reported_type}:transfer={trans}"
                )
                ll_ok = False
            elif transfer_sign == "from_agent" and trans > 0:
                errors.append(
                    f"ll_violation:{profile}:{agent}:{true_type}->{reported_type}:payment={trans}"
                )
                ll_ok = False

        u = _utility(alloc, val, trans, transfer_sign)
        parsed_rows.append(
            {
                "profile": profile,
                "agent": agent,
                "true_type": true_type,
                "reported_type": reported_type,
                "allocation": alloc,
                "transfer": trans,
                "valuation": val,
                "outside_option": out_opt,
                "utility": u,
                "budget_rule": row_rule,
            }
        )

    distinct_agents = {r["agent"] for r in parsed_rows}
    distinct_profiles = {r["profile"] for r in parsed_rows}
    single_agent_menu = len(distinct_agents) == 1 and distinct_profiles == {"default"}

    # In a single-agent direct-revelation table, outcomes cannot depend on private true_type.
    consistency_ok = True
    if single_agent_menu:
        report_outcomes: dict[str, tuple[Fraction, Fraction]] = {}
        for r in parsed_rows:
            rep = r["reported_type"]
            pair = (r["allocation"], r["transfer"])
            if rep in report_outcomes and report_outcomes[rep] != pair:
                errors.append(f"inconsistent_mechanism_outcome:report={rep}")
                consistency_ok = False
            else:
                report_outcomes[rep] = pair

    # Group rows by (profile, agent, true_type) to check IR and IC.
    grouped: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
    for r in parsed_rows:
        gkey = (r["profile"], r["agent"], r["true_type"])
        grouped.setdefault(gkey, []).append(r)

    def _label(profile: str, agent: str, true_type: str) -> str:
        if single_agent_menu:
            return true_type
        return f"{profile}:{agent}:{true_type}"

    ir_ok = True
    ic_ok = True
    truthful_utilities: dict[str, str] = {}
    truthful_lookup: dict[tuple[str, str], dict[str, Any]] = {}
    truthful_by_profile: dict[str, list[dict[str, Any]]] = {}
    profitable_deviations: list[dict[str, str]] = []

    for (profile, agent, true_type), group_rows in grouped.items():
        lbl = _label(profile, agent, true_type)
        truth_rows = [r for r in group_rows if r["reported_type"] == true_type]
        if not truth_rows:
            errors.append(f"missing_truthful_row:{lbl}")
            ir_ok = False
            ic_ok = False
            continue
        t_row = truth_rows[0]
        t_u: Fraction = t_row["utility"]
        out_opt: Fraction = t_row["outside_option"]
        truthful_utilities[lbl] = str(t_u)
        truthful_by_profile.setdefault(profile, []).append(t_row)
        if (profile, agent) not in truthful_lookup:
            truthful_lookup[(profile, agent)] = t_row

        if t_u < out_opt:
            deficit = out_opt - t_u
            errors.append(
                f"ir_violation:{lbl}:u={t_u}<outside_option={out_opt}:deficit={deficit}"
            )
            ir_ok = False

        for r in group_rows:
            if r["reported_type"] == true_type:
                continue
            dev_u: Fraction = r["utility"]
            if dev_u > t_u:
                gain = dev_u - t_u
                errors.append(
                    f"ic_violation:{lbl}:report={r['reported_type']}:u={dev_u}>truthful_u={t_u}:gain={gain}"
                )
                profitable_deviations.append(
                    {
                        "profile": profile,
                        "agent": agent,
                        "true_type": true_type,
                        "reported_type": r["reported_type"],
                        "truthful_utility": str(t_u),
                        "deviation_utility": str(dev_u),
                        "gain": str(gain),
                    }
                )
                ic_ok = False

    # Profile-level allocation sum and budget balance checks on truthful outcomes.
    profile_summaries: dict[str, dict[str, Any]] = {}
    for profile, p_rows in truthful_by_profile.items():
        p_agents = {r["agent"] for r in p_rows}
        if len(p_agents) > 1:
            alloc_sum = sum((r["allocation"] for r in p_rows), Fraction(0))
            trans_sum = sum((r["transfer"] for r in p_rows), Fraction(0))
            surplus = trans_sum if transfer_sign == "from_agent" else -trans_sum
            if alloc_sum > alloc_cap:
                errors.append(
                    f"allocation_sum_exceeded:{profile}:sum={alloc_sum}>cap={alloc_cap}"
                )
                alloc_ok = False
            active_rules = {r["budget_rule"] for r in p_rows if r["budget_rule"] != "none"}
            for rule in sorted(active_rules):
                if not _check_budget_balance(
                    trans_sum, rule, transfer_sign, profile, errors
                ):
                    budget_ok = False
            profile_summaries[profile] = {
                "agents": sorted(p_agents),
                "allocation_sum": str(alloc_sum),
                "transfer_sum": str(trans_sum),
                "mechanism_surplus": str(surplus),
            }
        else:
            for r in p_rows:
                lbl = _label(profile, r["agent"], r["true_type"])
                if r["allocation"] > alloc_cap:
                    errors.append(
                        f"allocation_sum_exceeded:{lbl}:sum={r['allocation']}>cap={alloc_cap}"
                    )
                    alloc_ok = False
                if not _check_budget_balance(
                    r["transfer"], r["budget_rule"], transfer_sign, lbl, errors
                ):
                    budget_ok = False
                surplus = (
                    r["transfer"]
                    if transfer_sign == "from_agent"
                    else -r["transfer"]
                )
                profile_summaries[lbl] = {
                    "agents": [r["agent"]],
                    "allocation_sum": str(r["allocation"]),
                    "transfer_sum": str(r["transfer"]),
                    "mechanism_surplus": str(surplus),
                }

    # Optional coalition / collusion checks.
    coalition_ok = True
    coalition_deviations: list[dict[str, str]] = []
    coalitions_raw = data.get("coalitions")
    if isinstance(coalitions_raw, list):
        for idx, coal in enumerate(coalitions_raw):
            if not isinstance(coal, dict):
                errors.append(f"coalition[{idx}]:not_object")
                coalition_ok = False
                continue
            cname = str(coal.get("name") or f"coalition_{idx}")
            if "truthful_profile" in coal and "deviation_outcomes" in coal:
                t_prof = str(coal["truthful_profile"]).strip()
                members = coal.get("members")
                dev_outcomes = coal.get("deviation_outcomes")
                if not isinstance(members, list) or not members:
                    errors.append(f"coalition_invalid:{cname}:missing_members")
                    coalition_ok = False
                    continue
                if not isinstance(dev_outcomes, list) or not dev_outcomes:
                    errors.append(f"coalition_invalid:{cname}:missing_deviation_outcomes")
                    coalition_ok = False
                    continue
                truth_joint = Fraction(0)
                member_true_vals: dict[str, Fraction] = {}
                missing_member = False
                for m in members:
                    m_str = str(m).strip()
                    t_row = truthful_lookup.get((t_prof, m_str))
                    if t_row is None:
                        errors.append(
                            f"coalition_unknown_member:{cname}:{t_prof}:{m_str}"
                        )
                        missing_member = True
                        coalition_ok = False
                        continue
                    truth_joint += t_row["utility"]
                    member_true_vals[m_str] = t_row["valuation"]
                if missing_member:
                    continue

                dev_joint = Fraction(0)
                dev_alloc_sum = Fraction(0)
                for d_idx, item in enumerate(dev_outcomes):
                    if not isinstance(item, dict):
                        errors.append(f"coalition_invalid:{cname}:dev[{d_idx}]")
                        coalition_ok = False
                        continue
                    m_str = str(item.get("agent") or "").strip()
                    d_alloc = _frac(
                        item.get("allocation"),
                        f"coalitions.{cname}.dev[{d_idx}].allocation",
                        errors,
                    )
                    d_trans = _frac(
                        item.get("transfer"),
                        f"coalitions.{cname}.dev[{d_idx}].transfer",
                        errors,
                    )
                    if "valuation" in item and item["valuation"] is not None:
                        d_val = _frac(
                            item["valuation"],
                            f"coalitions.{cname}.dev[{d_idx}].valuation",
                            errors,
                        )
                    elif m_str in member_true_vals:
                        d_val = member_true_vals[m_str]
                    else:
                        errors.append(
                            f"coalition_unknown_member:{cname}:dev_agent={m_str}"
                        )
                        coalition_ok = False
                        continue
                    if d_alloc < 0 or d_alloc > 1:
                        errors.append(
                            f"allocation_out_of_bounds:coalition:{cname}:{m_str}:{d_alloc}"
                        )
                        alloc_ok = False
                    dev_alloc_sum += d_alloc
                    dev_joint += _utility(d_alloc, d_val, d_trans, transfer_sign)

                if len(members) > 1 and dev_alloc_sum > alloc_cap:
                    errors.append(
                        f"allocation_sum_exceeded:coalition:{cname}:sum={dev_alloc_sum}>cap={alloc_cap}"
                    )
                    alloc_ok = False

                if dev_joint > truth_joint:
                    gain = dev_joint - truth_joint
                    errors.append(
                        f"coalition_violation:{cname}:joint_u={dev_joint}>truthful_joint_u={truth_joint}:gain={gain}"
                    )
                    coalition_deviations.append(
                        {
                            "coalition": cname,
                            "truthful_profile": t_prof,
                            "truthful_joint_utility": str(truth_joint),
                            "deviation_joint_utility": str(dev_joint),
                            "gain": str(gain),
                        }
                    )
                    coalition_ok = False
            else:
                truth_joint = _frac(
                    coal.get("truthful_joint_utility"),
                    f"coalitions.{cname}.truthful_joint_utility",
                    errors,
                )
                dev_joint = _frac(
                    coal.get("deviation_joint_utility"),
                    f"coalitions.{cname}.deviation_joint_utility",
                    errors,
                )
                if dev_joint > truth_joint:
                    gain = dev_joint - truth_joint
                    errors.append(
                        f"coalition_violation:{cname}:joint_u={dev_joint}>truthful_joint_u={truth_joint}:gain={gain}"
                    )
                    coalition_deviations.append(
                        {
                            "coalition": cname,
                            "truthful_joint_utility": str(truth_joint),
                            "deviation_joint_utility": str(dev_joint),
                            "gain": str(gain),
                        }
                    )
                    coalition_ok = False

    return {
        "ok": len(errors) == 0,
        "format": default_format,
        "mechanism_name": str(data.get("mechanism_name") or ""),
        "transfer_sign": transfer_sign,
        "budget_rule": budget_rule,
        "rows_checked": len(parsed_rows),
        "truthful_utilities": truthful_utilities,
        "profile_summaries": profile_summaries,
        "profitable_deviations": profitable_deviations,
        "coalition_deviations": coalition_deviations,
        "checks": {
            "mechanism_consistent": consistency_ok,
            "limited_liability": ll_ok,
            "individual_rationality": ir_ok,
            "incentive_compatibility": ic_ok,
            "budget_balance": budget_ok,
            "allocation_feasibility": alloc_ok,
            "coalition_proof": coalition_ok,
        },
        "errors": errors,
    }


def parse_csv_mechanism(
    csv_text: str,
    *,
    budget_rule: str = "none",
    transfer_sign: str = "to_agent",
    allocation_sum_cap: str = "1",
    mechanism_name: str = "",
) -> dict[str, Any]:
    lines = [line for line in csv_text.splitlines() if line.strip()]
    if not lines:
        return {"ok": False, "format": "csv_table", "errors": ["empty_csv"]}

    reader = csv.DictReader(lines)
    if not reader.fieldnames:
        return {"ok": False, "format": "csv_table", "errors": ["missing_csv_header"]}

    cleaned_headers = [h.strip() for h in reader.fieldnames if h is not None]
    missing = [col for col in REQUIRED_CSV_COLUMNS if col not in cleaned_headers]
    if missing:
        return {
            "ok": False,
            "format": "csv_table",
            "errors": [f"missing_required_columns:{','.join(missing)}"],
        }

    rows: list[dict[str, Any]] = []
    for raw_row in reader:
        cleaned: dict[str, Any] = {}
        for k, v in raw_row.items():
            if k is None:
                continue
            cleaned[k.strip()] = (v or "").strip()
        if not any(cleaned.values()):
            continue
        rows.append(cleaned)

    payload: dict[str, Any] = {
        "mechanism_name": mechanism_name,
        "transfer_sign": transfer_sign,
        "budget_rule": budget_rule,
        "allocation_sum_cap": allocation_sum_cap,
        "rows": rows,
    }
    return verify_direct_mechanism(payload, default_format="csv_table")


def verify_mechanism(data: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(data, dict):
        return {"ok": False, "errors": ["mechanism_must_be_object"]}
    if "rows" in data and "outcomes" not in data:
        return verify_direct_mechanism(data, default_format="direct_json")
    return verify_contract_mechanism(data)


def verify_file(
    path: Path,
    *,
    budget_rule: str | None = None,
    transfer_sign: str | None = None,
    allocation_sum_cap: str | None = None,
) -> dict[str, Any]:
    try:
        raw_text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        return {"ok": False, "errors": [f"file_read_error:{exc}"]}

    if path.suffix.lower() == ".csv":
        return parse_csv_mechanism(
            raw_text,
            budget_rule=budget_rule or "none",
            transfer_sign=transfer_sign or "to_agent",
            allocation_sum_cap=allocation_sum_cap or "1",
            mechanism_name=path.stem,
        )

    try:
        data = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        return {"ok": False, "errors": [f"invalid_json:line={exc.lineno}:{exc.msg}"]}

    if not isinstance(data, dict):
        return {"ok": False, "errors": ["mechanism_must_be_object"]}

    merged = dict(data)
    if budget_rule is not None:
        merged["budget_rule"] = budget_rule
    if transfer_sign is not None:
        merged["transfer_sign"] = transfer_sign
    if allocation_sum_cap is not None:
        merged["allocation_sum_cap"] = allocation_sum_cap
    return verify_mechanism(merged)


def self_test() -> dict[str, Any]:
    base = Path(__file__).resolve().parent / "examples"
    results: dict[str, bool] = {}

    p_contract = verify_file(base / "pass_mechanism.json")
    results["pass_mechanism.json"] = (
        p_contract["ok"] is True
        and p_contract.get("target_utility") == "1"
        and p_contract.get("expected_audit_cost") == "5/16"
        and p_contract.get("profitable_deviations") == []
    )

    f_contract = verify_file(base / "fail_mechanism.json")
    results["fail_mechanism.json"] = (
        f_contract["ok"] is False
        and any(
            e.startswith("ic_violation:shirk") and "gain=1/2" in e
            for e in f_contract["errors"]
        )
        and any(e.startswith("audit_budget_exceeded") for e in f_contract["errors"])
    )

    p_csv = verify_file(base / "pass_vcg_schedule.csv")
    p_csv_bb = verify_file(base / "pass_vcg_schedule.csv", budget_rule="no_deficit")
    results["pass_vcg_schedule.csv"] = (
        p_csv["ok"] is True
        and p_csv.get("rows_checked") == 9
        and p_csv_bb["ok"] is True
    )

    f_csv = verify_file(base / "fail_ic_deviation.csv")
    results["fail_ic_deviation.csv"] = (
        f_csv["ok"] is False
        and any(
            e.startswith("ic_violation:high:report=mid") and "gain=1/6" in e
            for e in f_csv["errors"]
        )
        and len(f_csv.get("profitable_deviations") or []) == 1
        and f_csv["profitable_deviations"][0]["gain"] == "1/6"
    )

    p_trade = verify_file(base / "pass_bilateral_trade.json")
    results["pass_bilateral_trade.json"] = (
        p_trade["ok"] is True
        and p_trade.get("budget_rule") == "exact"
        and p_trade.get("checks", {}).get("coalition_proof") is True
    )

    f_multi = verify_file(base / "fail_ir_and_budget.json")
    results["fail_ir_and_budget.json"] = (
        f_multi["ok"] is False
        and any(
            e.startswith("ir_violation:L_L:bidder_1:low") and "deficit=3/2" in e
            for e in f_multi["errors"]
        )
        and any(
            e.startswith("budget_balance_violation:H_L:sum_transfer=3/4>0")
            for e in f_multi["errors"]
        )
        and any(
            e.startswith("allocation_sum_exceeded:H_H:sum=4/3>cap=1")
            for e in f_multi["errors"]
        )
        and any(
            e.startswith("coalition_violation:bidder_ring_H_H") and "gain=7/6" in e
            for e in f_multi["errors"]
        )
    )

    passed = sum(1 for ok in results.values() if ok)
    failed = len(results) - passed
    return {
        "ok": failed == 0,
        "passed": passed,
        "failed": failed,
        "fixtures": results,
    }


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        res = self_test()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["ok"] else 1

    target_path: str | None = None
    budget_rule: str | None = None
    transfer_sign: str | None = None
    allocation_cap: str | None = None

    idx = 1
    while idx < len(argv):
        arg = argv[idx]
        if arg == "--budget-rule" and idx + 1 < len(argv):
            budget_rule = argv[idx + 1]
            idx += 2
        elif arg.startswith("--budget-rule="):
            budget_rule = arg.split("=", 1)[1]
            idx += 1
        elif arg == "--transfer-sign" and idx + 1 < len(argv):
            transfer_sign = argv[idx + 1]
            idx += 2
        elif arg.startswith("--transfer-sign="):
            transfer_sign = arg.split("=", 1)[1]
            idx += 1
        elif arg == "--allocation-cap" and idx + 1 < len(argv):
            allocation_cap = argv[idx + 1]
            idx += 2
        elif arg.startswith("--allocation-cap="):
            allocation_cap = arg.split("=", 1)[1]
            idx += 1
        elif not arg.startswith("-") and target_path is None:
            target_path = arg
            idx += 1
        else:
            print(
                json.dumps(
                    {
                        "ok": False,
                        "error": f"Unknown argument: {arg}",
                        "usage": "verify.py <mechanism.json|table.csv> [--budget-rule RULE] [--transfer-sign SIGN] [--allocation-cap CAP] | --self-test",
                    }
                )
            )
            return 1

    if not target_path:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error": "Usage: verify.py <mechanism.json|table.csv> [--budget-rule RULE] [--transfer-sign SIGN] [--allocation-cap CAP] | --self-test",
                }
            )
        )
        return 1

    res = verify_file(
        Path(target_path),
        budget_rule=budget_rule,
        transfer_sign=transfer_sign,
        allocation_sum_cap=allocation_cap,
    )
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
