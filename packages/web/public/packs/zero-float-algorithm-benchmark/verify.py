"""Deterministic exact-Fraction verifier for zero-float-algorithm-benchmark."""

from __future__ import annotations

import csv
import json
import math
import re
import sys
from decimal import Decimal, InvalidOperation
from fractions import Fraction
from pathlib import Path
from typing import Any

FRACTION_RE = re.compile(r"^\s*([+-]?\d+)\s*/\s*([+-]?\d+)\s*$")
DECIMAL_RE = re.compile(r"^\s*[+-]?(?:\d+(?:\.\d+)?|\.\d+)(?:[eE][+-]?\d+)?\s*$")
NON_FINITE_TOKENS = frozenset(
    {"nan", "+nan", "-nan", "snan", "inf", "+inf", "-inf", "infinity", "+infinity", "-infinity"}
)
MAX_DECIMAL_EXPONENT = 1000


def _parse_exact_rational(
    val: Any,
    label: str,
    errors: list[str],
    *,
    allow_raw_float: bool = False,
) -> Fraction | None:
    """Parse exact int, 'num/den' string, or exact base-10 decimal string into Fraction."""
    if val is None or isinstance(val, bool):
        errors.append(f"invalid_rational:{label}")
        return None

    if isinstance(val, int):
        return Fraction(val)

    if isinstance(val, float):
        if not math.isfinite(val):
            errors.append(f"non_finite_value:{label}")
            return None
        if not allow_raw_float:
            errors.append(f"float_literal_rejected:{label}")
            return None
        return Fraction(Decimal(str(val)))

    if not isinstance(val, str):
        errors.append(f"invalid_rational:{label}")
        return None

    raw = val.strip()
    if not raw:
        errors.append(f"invalid_rational:{label}")
        return None

    if raw.lower() in NON_FINITE_TOKENS:
        errors.append(f"non_finite_value:{label}")
        return None

    frac_match = FRACTION_RE.match(raw)
    if frac_match:
        num = int(frac_match.group(1))
        den = int(frac_match.group(2))
        if den == 0:
            errors.append(f"zero_denominator:{label}")
            return None
        return Fraction(num, den)

    if DECIMAL_RE.match(raw):
        try:
            dec = Decimal(raw)
        except InvalidOperation:
            errors.append(f"invalid_rational:{label}")
            return None
        if not dec.is_finite():
            errors.append(f"non_finite_value:{label}")
            return None
        if not dec.is_zero() and abs(dec.adjusted()) > MAX_DECIMAL_EXPONENT:
            errors.append(f"exponent_out_of_range:{label}")
            return None
        return Fraction(dec)

    errors.append(f"invalid_rational:{label}")
    return None


def _validate_metadata(data: dict[str, Any], errors: list[str]) -> None:
    if not str(data.get("hardware_profile") or "").strip():
        errors.append("missing_hardware_profile")

    if "seed" not in data or data["seed"] is None:
        errors.append("missing_deterministic_seed")
        return

    seed = data["seed"]
    if isinstance(seed, bool):
        errors.append("invalid_seed")
    elif isinstance(seed, float):
        if not math.isfinite(seed):
            errors.append("non_finite_value:seed")
        else:
            errors.append("float_literal_rejected:seed")
    elif isinstance(seed, str):
        if not seed.strip():
            errors.append("missing_deterministic_seed")
    elif not isinstance(seed, int):
        errors.append("invalid_seed")


def _verify_crossover_benchmark(data: dict[str, Any], errors: list[str]) -> dict[str, Any]:
    trials = data.get("trials")
    if not isinstance(trials, list) or len(trials) < 2:
        return {
            "ok": False,
            "mode": "crossover_json",
            "trials_checked": 0,
            "exact_crossover_n": None,
            "exact_max_speedup": None,
            "errors": errors + ["insufficient_trials"],
        }

    parsed: list[tuple[int, Fraction, Fraction]] = []
    seen_instance_ids: set[str] = set()

    for idx, trial in enumerate(trials):
        if not isinstance(trial, dict):
            errors.append(f"trial[{idx}]:not_object")
            continue

        if "instance_id" in trial:
            iid = str(trial.get("instance_id") or "").strip()
            if not iid:
                errors.append(f"trial[{idx}]:missing_instance_id")
            elif iid in seen_instance_ids:
                errors.append(f"duplicate_instance_id:{iid}")
            else:
                seen_instance_ids.add(iid)

        n = trial.get("n")
        if isinstance(n, float):
            if not math.isfinite(n):
                errors.append(f"non_finite_value:trial[{idx}].n")
            else:
                errors.append(f"float_literal_rejected:trial[{idx}].n")
            errors.append(f"trial[{idx}]:invalid_n")
            continue
        if isinstance(n, bool) or not isinstance(n, int) or n <= 0:
            errors.append(f"trial[{idx}]:invalid_n")
            continue

        base = _parse_exact_rational(trial.get("baseline_ops"), f"trial[{idx}].baseline_ops", errors)
        cand = _parse_exact_rational(trial.get("candidate_ops"), f"trial[{idx}].candidate_ops", errors)
        if base is None or cand is None:
            continue
        if base <= 0 or cand <= 0:
            errors.append(f"trial[{idx}]:non_positive_cost")
            continue

        if "declared_speedup" in trial and trial["declared_speedup"] is not None:
            declared_sp = _parse_exact_rational(
                trial["declared_speedup"], f"trial[{idx}].declared_speedup", errors
            )
            exact_sp = base / cand
            if declared_sp is not None and declared_sp != exact_sp:
                errors.append(
                    f"ratio_mismatch:trial[{idx}]:declared={declared_sp}:exact={exact_sp}"
                )

        parsed.append((n, base, cand))

    if len(parsed) < 2:
        return {
            "ok": False,
            "mode": "crossover_json",
            "trials_checked": len(parsed),
            "exact_crossover_n": None,
            "exact_max_speedup": None,
            "errors": errors,
        }

    parsed.sort(key=lambda row: row[0])
    ns = [row[0] for row in parsed]
    if len(set(ns)) != len(ns):
        errors.append("duplicate_n_values")

    # Smallest tested n from which candidate_ops <= baseline_ops holds for all larger tested n
    exact_crossover: int | None = None
    for idx in range(len(parsed)):
        if all(cand <= base for _, base, cand in parsed[idx:]):
            exact_crossover = parsed[idx][0]
            break

    claimed_cross = data.get("claimed_crossover_n")
    if claimed_cross is not None:
        if isinstance(claimed_cross, float):
            if not math.isfinite(claimed_cross):
                errors.append("non_finite_value:claimed_crossover_n")
            else:
                errors.append("float_literal_rejected:claimed_crossover_n")
        elif isinstance(claimed_cross, bool) or not isinstance(claimed_cross, int):
            errors.append("invalid_claimed_crossover_n")
        else:
            if claimed_cross < ns[0] or claimed_cross > ns[-1]:
                errors.append(
                    f"crossover_out_of_measured_range:claimed={claimed_cross}:range=[{ns[0]},{ns[-1]}]"
                )
            if exact_crossover is None:
                errors.append("no_persistent_crossover_observed")
            elif claimed_cross != exact_crossover:
                errors.append(
                    f"crossover_mismatch:claimed={claimed_cross}:exact={exact_crossover}"
                )

    speedups = [base / cand for _, base, cand in parsed]
    exact_max_speedup = max(speedups)
    if "claimed_max_speedup" in data and data["claimed_max_speedup"] is not None:
        claimed_sp = _parse_exact_rational(
            data["claimed_max_speedup"], "claimed_max_speedup", errors
        )
        if claimed_sp is not None and claimed_sp != exact_max_speedup:
            errors.append(
                f"max_speedup_mismatch:claimed={claimed_sp}:exact={exact_max_speedup}"
            )

    return {
        "ok": len(errors) == 0,
        "mode": "crossover_json",
        "trials_checked": len(parsed),
        "exact_crossover_n": exact_crossover,
        "exact_max_speedup": str(exact_max_speedup),
        "errors": errors,
    }


def _verify_competitive_ratio_benchmark(data: dict[str, Any], errors: list[str]) -> dict[str, Any]:
    instances = data.get("instances")
    if not isinstance(instances, list) or len(instances) == 0:
        return {
            "ok": False,
            "mode": "competitive_ratio_json",
            "instances_checked": 0,
            "exact_max_ratio": None,
            "exact_min_ratio": None,
            "errors": errors + ["missing_or_empty_instances"],
        }

    top_bound: Fraction | None = None
    if "upper_bound" in data and data["upper_bound"] is not None:
        top_bound = _parse_exact_rational(data["upper_bound"], "upper_bound", errors)
        if top_bound is not None and top_bound <= 0:
            errors.append("non_positive_upper_bound:upper_bound")
            top_bound = None

    claimed_cr: Fraction | None = None
    if "claimed_competitive_ratio" in data and data["claimed_competitive_ratio"] is not None:
        claimed_cr = _parse_exact_rational(
            data["claimed_competitive_ratio"], "claimed_competitive_ratio", errors
        )
        if claimed_cr is not None and claimed_cr <= 0:
            errors.append("non_positive_upper_bound:claimed_competitive_ratio")
            claimed_cr = None

    claimed_optimal = data.get("claimed_optimal")
    if claimed_optimal is not None and not isinstance(claimed_optimal, bool):
        errors.append("invalid_claimed_optimal")
        claimed_optimal = False

    seen_ids: set[str] = set()
    ratios: list[Fraction] = []
    valid_rows = 0

    for idx, inst in enumerate(instances):
        if not isinstance(inst, dict):
            errors.append(f"instance[{idx}]:not_object")
            continue

        raw_id = inst.get("instance_id")
        iid = raw_id.strip() if isinstance(raw_id, str) else ""
        if not iid:
            errors.append(f"instance[{idx}]:missing_instance_id")
            label_id = f"instance[{idx}]"
        else:
            label_id = iid
            if iid in seen_ids:
                errors.append(f"duplicate_instance_id:{iid}")
            else:
                seen_ids.add(iid)

        alg = _parse_exact_rational(inst.get("alg_cost"), f"instance[{idx}].alg_cost", errors)
        opt = _parse_exact_rational(inst.get("opt_cost"), f"instance[{idx}].opt_cost", errors)

        declared: Fraction | None = None
        has_declared = "declared_ratio" in inst and inst["declared_ratio"] is not None
        if has_declared:
            declared = _parse_exact_rational(
                inst["declared_ratio"], f"instance[{idx}].declared_ratio", errors
            )

        row_bound = top_bound
        if "upper_bound" in inst and inst["upper_bound"] is not None:
            parsed_bound = _parse_exact_rational(
                inst["upper_bound"], f"instance[{idx}].upper_bound", errors
            )
            if parsed_bound is not None:
                if parsed_bound <= 0:
                    errors.append(f"non_positive_upper_bound:{label_id}")
                else:
                    row_bound = parsed_bound

        if alg is not None and alg < 0:
            errors.append(f"negative_alg_cost:{label_id}")
            alg = None
        if opt is not None and opt <= 0:
            errors.append(f"non_positive_opt_cost:{label_id}")
            opt = None

        if alg is None or opt is None:
            continue

        exact_ratio = alg / opt
        ratios.append(exact_ratio)
        valid_rows += 1

        if declared is not None and declared != exact_ratio:
            errors.append(f"ratio_mismatch:{label_id}:declared={declared}:exact={exact_ratio}")

        if row_bound is not None and exact_ratio > row_bound:
            errors.append(
                f"upper_bound_violated:{label_id}:exact={exact_ratio}:bound={row_bound}"
            )

        if claimed_optimal is True and exact_ratio != Fraction(1):
            errors.append(f"optimality_claim_violated:{label_id}:exact_ratio={exact_ratio}")

    exact_max_ratio = max(ratios) if ratios else None
    exact_min_ratio = min(ratios) if ratios else None

    if claimed_cr is not None and exact_max_ratio is not None and exact_max_ratio > claimed_cr:
        errors.append(
            f"competitive_ratio_bound_violated:max_exact={exact_max_ratio}:claimed={claimed_cr}"
        )

    return {
        "ok": len(errors) == 0,
        "mode": "competitive_ratio_json",
        "instances_checked": valid_rows,
        "exact_max_ratio": str(exact_max_ratio) if exact_max_ratio is not None else None,
        "exact_min_ratio": str(exact_min_ratio) if exact_min_ratio is not None else None,
        "errors": errors,
    }


def verify_benchmark(data: dict[str, Any]) -> dict[str, Any]:
    """Verify a JSON algorithm benchmark artifact (crossover or competitive-ratio mode)."""
    if not isinstance(data, dict):
        return {"ok": False, "errors": ["root_not_object"]}

    errors: list[str] = []
    _validate_metadata(data, errors)

    if "instances" in data and "trials" not in data:
        return _verify_competitive_ratio_benchmark(data, errors)
    return _verify_crossover_benchmark(data, errors)


def verify_csv(text: str) -> dict[str, Any]:
    """Verify an exact rational CSV benchmark table with zero floating-point rounding."""
    errors: list[str] = []
    cleaned = text.lstrip("\ufeff")
    raw_lines = cleaned.splitlines()

    metadata: dict[str, str] = {}
    csv_lines: list[str] = []
    header_seen = False

    for line in raw_lines:
        stripped = line.strip()
        if not header_seen:
            if not stripped:
                continue
            if stripped.startswith("#"):
                comment = stripped[1:].strip()
                if ":" in comment:
                    key, val = comment.split(":", 1)
                    metadata[key.strip().lower()] = val.strip()
                continue
            header_seen = True
        csv_lines.append(line)

    if not csv_lines:
        return {
            "ok": False,
            "mode": "exact_csv",
            "rows_checked": 0,
            "exact_max_ratio": None,
            "exact_min_ratio": None,
            "errors": ["empty_benchmark_table"],
        }

    reader = csv.DictReader(csv_lines)
    if not reader.fieldnames:
        return {
            "ok": False,
            "mode": "exact_csv",
            "rows_checked": 0,
            "exact_max_ratio": None,
            "exact_min_ratio": None,
            "errors": ["missing_csv_header"],
        }

    normalized_fields = [f.strip().lower() for f in reader.fieldnames if f is not None]
    required_cols = {"instance_id", "alg_cost", "opt_cost"}
    missing_cols = sorted(required_cols - set(normalized_fields))
    if missing_cols:
        return {
            "ok": False,
            "mode": "exact_csv",
            "rows_checked": 0,
            "exact_max_ratio": None,
            "exact_min_ratio": None,
            "errors": [f"missing_required_columns:{','.join(missing_cols)}"],
        }

    has_seed_col = "seed" in normalized_fields
    if "seed" in metadata and not metadata["seed"]:
        errors.append("missing_deterministic_seed")

    seen_ids: set[str] = set()
    ratios: list[Fraction] = []
    total_data_rows = 0
    valid_rows = 0

    for row_idx, raw_row in enumerate(reader, start=2):
        if None in raw_row:
            errors.append(f"row[{row_idx}]:malformed_csv_columns")

        row: dict[str, str] = {}
        for key, val in raw_row.items():
            if key is None:
                continue
            row[key.strip().lower()] = (val or "").strip()

        if not any(row.values()):
            continue

        total_data_rows += 1

        iid = row.get("instance_id", "")
        if not iid:
            errors.append(f"row[{row_idx}]:missing_instance_id")
            label_id = f"row[{row_idx}]"
        else:
            label_id = iid
            if iid in seen_ids:
                errors.append(f"duplicate_instance_id:{iid}")
            else:
                seen_ids.add(iid)

        if has_seed_col and not row.get("seed", ""):
            errors.append(f"row[{row_idx}]:missing_deterministic_seed")

        alg = _parse_exact_rational(row.get("alg_cost", ""), f"row[{row_idx}].alg_cost", errors)
        opt = _parse_exact_rational(row.get("opt_cost", ""), f"row[{row_idx}].opt_cost", errors)

        declared_raw = row.get("declared_ratio", "")
        declared: Fraction | None = None
        if declared_raw:
            declared = _parse_exact_rational(
                declared_raw, f"row[{row_idx}].declared_ratio", errors
            )

        bound_raw = row.get("upper_bound", "")
        bound: Fraction | None = None
        if bound_raw:
            bound = _parse_exact_rational(bound_raw, f"row[{row_idx}].upper_bound", errors)
            if bound is not None and bound <= 0:
                errors.append(f"non_positive_upper_bound:{label_id}")
                bound = None

        if alg is not None and alg < 0:
            errors.append(f"negative_alg_cost:{label_id}")
            alg = None
        if opt is not None and opt <= 0:
            errors.append(f"non_positive_opt_cost:{label_id}")
            opt = None

        if alg is None or opt is None:
            continue

        exact_ratio = alg / opt
        ratios.append(exact_ratio)
        valid_rows += 1

        if declared is not None and declared != exact_ratio:
            errors.append(f"ratio_mismatch:{label_id}:declared={declared}:exact={exact_ratio}")

        if bound is not None and exact_ratio > bound:
            errors.append(f"upper_bound_violated:{label_id}:exact={exact_ratio}:bound={bound}")

        opt_claim = row.get("claimed_optimal", "").lower()
        if opt_claim in ("true", "yes", "1") and exact_ratio != Fraction(1):
            errors.append(f"optimality_claim_violated:{label_id}:exact_ratio={exact_ratio}")

    if total_data_rows == 0:
        errors.append("empty_benchmark_table")

    exact_max_ratio = max(ratios) if ratios else None
    exact_min_ratio = min(ratios) if ratios else None

    return {
        "ok": len(errors) == 0,
        "mode": "exact_csv",
        "rows_checked": valid_rows,
        "exact_max_ratio": str(exact_max_ratio) if exact_max_ratio is not None else None,
        "exact_min_ratio": str(exact_min_ratio) if exact_min_ratio is not None else None,
        "errors": errors,
    }


def verify_file(path: Path) -> dict[str, Any]:
    """Dispatch exact benchmark verification by file extension (.json or .csv)."""
    if not path.is_file():
        return {"ok": False, "errors": [f"file_not_found:{path.name}"]}

    try:
        raw_text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        return {"ok": False, "errors": [f"file_read_error:{exc}"]}
    suffix = path.suffix.lower()
    if suffix == ".csv":
        return verify_csv(raw_text)
    if suffix == ".json":
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            return {"ok": False, "errors": [f"json_decode_error:{exc.msg}"]}
        return verify_benchmark(parsed)
    return {"ok": False, "errors": [f"unsupported_file_extension:{suffix or '<none>'}"]}


def self_test() -> dict[str, Any]:
    """Run deterministic self-tests against all bundled pass/fail fixtures."""
    base = Path(__file__).resolve().parent / "examples"

    checks: list[tuple[str, bool]] = []

    p_bench = verify_file(base / "pass_bench.json")
    checks.append(
        (
            "pass_bench.json",
            bool(p_bench["ok"])
            and p_bench.get("exact_crossover_n") == 32
            and p_bench.get("exact_max_speedup") == "16/5",
        )
    )

    f_bench = verify_file(base / "fail_bench.json")
    checks.append(
        (
            "fail_bench.json",
            (not f_bench["ok"])
            and any(e.startswith("crossover_mismatch") for e in f_bench["errors"])
            and any(e.startswith("max_speedup_mismatch") for e in f_bench["errors"]),
        )
    )

    p_comp = verify_file(base / "pass_competitive.json")
    checks.append(
        (
            "pass_competitive.json",
            bool(p_comp["ok"])
            and p_comp.get("instances_checked") == 3
            and p_comp.get("exact_max_ratio") == "11/6",
        )
    )

    f_float = verify_file(base / "fail_float_drift.json")
    checks.append(
        (
            "fail_float_drift.json",
            (not f_float["ok"])
            and "missing_deterministic_seed" in f_float["errors"]
            and any(e.startswith("float_literal_rejected") for e in f_float["errors"])
            and any(e.startswith("non_finite_value") for e in f_float["errors"])
            and any(e.startswith("optimality_claim_violated") for e in f_float["errors"])
            and any(e.startswith("duplicate_instance_id") for e in f_float["errors"])
            and any(e.startswith("non_positive_opt_cost") for e in f_float["errors"]),
        )
    )

    p_csv = verify_file(base / "pass_ski_rental.csv")
    checks.append(
        (
            "pass_ski_rental.csv",
            bool(p_csv["ok"])
            and p_csv.get("rows_checked") == 6
            and p_csv.get("exact_max_ratio") == "19/10",
        )
    )

    f_csv = verify_file(base / "fail_bound_violation.csv")
    checks.append(
        (
            "fail_bound_violation.csv",
            (not f_csv["ok"])
            and any(e.startswith("upper_bound_violated") for e in f_csv["errors"])
            and any(e.startswith("ratio_mismatch") for e in f_csv["errors"])
            and any(e.startswith("non_positive_opt_cost") for e in f_csv["errors"])
            and any(e.startswith("non_finite_value") for e in f_csv["errors"])
            and any(e.startswith("duplicate_instance_id") for e in f_csv["errors"]),
        )
    )

    passed = sum(1 for _, ok in checks if ok)
    failed = len(checks) - passed
    return {
        "ok": failed == 0,
        "passed": passed,
        "failed": failed,
        "fixtures": {name: ok for name, ok in checks},
    }


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        res = self_test()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["ok"] else 1
    if len(argv) < 2:
        print(
            json.dumps(
                {"ok": False, "error": "Usage: verify.py <bench.json|table.csv> | --self-test"}
            )
        )
        return 1
    res = verify_file(Path(argv[1]))
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
