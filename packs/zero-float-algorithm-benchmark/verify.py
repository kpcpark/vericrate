"""Deterministic exact-Fraction verifier for zero-float-algorithm-benchmark."""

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


def verify_benchmark(data: dict[str, Any]) -> dict[str, Any]:
    errors: list[str] = []
    if not str(data.get("hardware_profile") or "").strip():
        errors.append("missing_hardware_profile")
    if "seed" not in data:
        errors.append("missing_deterministic_seed")

    trials = data.get("trials")
    if not isinstance(trials, list) or len(trials) < 2:
        return {"ok": False, "errors": errors + ["insufficient_trials"]}

    parsed: list[tuple[int, Fraction, Fraction]] = []
    for idx, t in enumerate(trials):
        if not isinstance(t, dict):
            errors.append(f"trial[{idx}]:not_object")
            continue
        n = t.get("n")
        if not isinstance(n, int) or n <= 0:
            errors.append(f"trial[{idx}]:invalid_n")
            continue
        base = _frac(t.get("baseline_ops"), f"trial[{idx}].baseline_ops", errors)
        cand = _frac(t.get("candidate_ops"), f"trial[{idx}].candidate_ops", errors)
        if base <= 0 or cand <= 0:
            errors.append(f"trial[{idx}]:non_positive_cost")
            continue
        parsed.append((n, base, cand))

    if len(parsed) < 2:
        return {"ok": False, "errors": errors}

    parsed.sort(key=lambda row: row[0])
    ns = [row[0] for row in parsed]
    if len(set(ns)) != len(ns):
        errors.append("duplicate_n_values")

    # Find exact persistent crossover n where candidate_ops <= baseline_ops for all larger tested n
    exact_crossover: int | None = None
    for idx in range(len(parsed)):
        if all(cand <= base for _, base, cand in parsed[idx:]):
            exact_crossover = parsed[idx][0]
            break

    claimed_cross = data.get("claimed_crossover_n")
    if claimed_cross is not None:
        if exact_crossover is None:
            errors.append("no_persistent_crossover_observed")
        elif claimed_cross != exact_crossover:
            errors.append(f"crossover_mismatch:claimed={claimed_cross}:exact={exact_crossover}")

    speedups = [base / cand for _, base, cand in parsed]
    exact_max_speedup = max(speedups)
    if "claimed_max_speedup" in data:
        claimed_sp = _frac(data["claimed_max_speedup"], "claimed_max_speedup", errors)
        if claimed_sp != exact_max_speedup:
            errors.append(
                f"max_speedup_mismatch:claimed={claimed_sp}:exact={exact_max_speedup}"
            )

    return {
        "ok": len(errors) == 0,
        "trials_checked": len(parsed),
        "exact_crossover_n": exact_crossover,
        "exact_max_speedup": str(exact_max_speedup),
        "errors": errors,
    }


def self_test() -> dict[str, Any]:
    base = Path(__file__).resolve().parent / "examples"
    p = verify_benchmark(json.loads((base / "pass_bench.json").read_text(encoding="utf-8")))
    f = verify_benchmark(json.loads((base / "fail_bench.json").read_text(encoding="utf-8")))
    passed = int(p["ok"]) + int(
        (not f["ok"])
        and any(e.startswith("crossover_mismatch") for e in f["errors"])
        and any(e.startswith("max_speedup_mismatch") for e in f["errors"])
    )
    failed = 2 - passed
    return {"ok": failed == 0, "passed": passed, "failed": failed}


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        res = self_test()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["ok"] else 1
    if len(argv) < 2:
        print(json.dumps({"ok": False, "error": "Usage: verify.py <bench.json> | --self-test"}))
        return 1
    res = verify_benchmark(json.loads(Path(argv[1]).read_text(encoding="utf-8")))
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
