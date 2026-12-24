"""Independent Lean 4 kernel replay (`lean4checker` / Lean 4.28+ `leanchecker`) & `--fresh` policy.

Distinguishes Lean 4.28+ built-in `leanchecker` from external `lean4checker` to avoid
single-leaf Mathlib `--fresh` timeouts/OOMs under default `auto` mode while preserving
100% backward compatibility with external `lean4checker --fresh` and providing explicit
`always` / `never` fail-closed controls.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

VALID_LEAN4CHECKER_FRESH_POLICIES: frozenset[str] = frozenset({"auto", "always", "never"})


def normalize_fresh_policy(policy: Any) -> str:
    """Normalize `lean4checker_fresh` policy strings consistently across CLI, Action, and replay."""
    if policy is None:
        return "auto"
    if isinstance(policy, str):
        cleaned = policy.strip().lower()
        return cleaned if cleaned else "auto"
    return str(policy).strip().lower()


@dataclass(frozen=True)
class FreshPolicyDecision:
    use_fresh: bool
    strict_fresh: bool
    error_code: str | None = None
    error_message: str | None = None


@dataclass(frozen=True)
class ReplayOutcome:
    mode: str
    passed: bool
    failed: bool
    transitive_fresh_replay: bool
    commands: tuple[dict[str, Any], ...]
    findings: tuple[dict[str, Any], ...]


def resolve_fresh_policy(
    policy: Any,
    *,
    is_builtin_leanchecker: bool,
    has_external_deps: bool,
    valid_modules: list[str],
    all_modules: list[str],
) -> FreshPolicyDecision:
    """Resolve whether to pass `--fresh` to external `lean4checker` vs built-in `leanchecker`."""
    norm = normalize_fresh_policy(policy)
    if norm not in VALID_LEAN4CHECKER_FRESH_POLICIES:
        return FreshPolicyDecision(
            use_fresh=False,
            strict_fresh=False,
            error_code="invalid_lean4checker_fresh_mode",
            error_message=(
                f"Invalid lean4checker_fresh policy {policy!r}; "
                f"expected one of: {sorted(VALID_LEAN4CHECKER_FRESH_POLICIES)}"
            ),
        )

    is_single_leaf = (
        len(valid_modules) == 1
        and not any(m.startswith(valid_modules[0] + ".") for m in all_modules)
    )

    if norm == "never":
        return FreshPolicyDecision(use_fresh=False, strict_fresh=False)
    if norm == "always":
        if not is_single_leaf:
            return FreshPolicyDecision(
                use_fresh=False,
                strict_fresh=True,
                error_code="lean4checker_fresh_incompatible",
                error_message=(
                    f"`--lean4checker-fresh always` requires a single leaf module, "
                    f"got {len(valid_modules)} module(s): {valid_modules}"
                ),
            )
        return FreshPolicyDecision(use_fresh=True, strict_fresh=True)

    # norm == "auto": omit `--fresh` for built-in Lean 4.28+ `leanchecker` to prevent
    # single-leaf Mathlib full-transitive replay timeouts/OOMs, while preserving 100%
    # backward-compatible single-leaf `--fresh` for external `lean4checker`.
    if is_builtin_leanchecker:
        return FreshPolicyDecision(use_fresh=False, strict_fresh=False)
    return FreshPolicyDecision(use_fresh=(has_external_deps and is_single_leaf), strict_fresh=False)


def run_lean4checker_replay(
    repo_dir: Path,
    *,
    exec_cmd: Callable[[list[str], Path, int], Any],
    record_command: Callable[[str, Any], dict[str, Any]],
    is_missing_exe: Callable[..., bool],
    is_unknown_opt: Callable[[Any], bool],
    valid_modules: list[str],
    all_modules: list[str],
    has_external_deps: bool,
    use_lean4checker: bool,
    require_lean4checker: bool,
    fresh_policy: Any,
    timeout_sec: int,
    can_run: bool,
) -> ReplayOutcome:
    """Execute the Priority 1-4 `lean4checker` / built-in `leanchecker` kernel replay cascade."""
    norm_policy = normalize_fresh_policy(fresh_policy)
    commands: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    mode = "not_run"
    passed = False
    failed = False
    used_fresh_actual = False
    fresh_policy_error = False

    if norm_policy not in VALID_LEAN4CHECKER_FRESH_POLICIES:
        fresh_policy_error = True
        findings.append(
            {
                "severity": "error",
                "code": "invalid_lean4checker_fresh_mode",
                "file": ".",
                "line": 1,
                "message": (
                    f"Invalid lean4checker_fresh policy {fresh_policy!r}; "
                    f"expected one of: {sorted(VALID_LEAN4CHECKER_FRESH_POLICIES)}"
                ),
            }
        )
    elif norm_policy == "always" and not use_lean4checker:
        fresh_policy_error = True
        findings.append(
            {
                "severity": "error",
                "code": "lean4checker_fresh_incompatible",
                "file": ".",
                "line": 1,
                "message": "`--lean4checker-fresh always` cannot be combined with `--skip-lean4checker` (fail-closed)",
            }
        )

    if use_lean4checker and can_run and not fresh_policy_error:
        ext_fresh = resolve_fresh_policy(
            norm_policy,
            is_builtin_leanchecker=False,
            has_external_deps=has_external_deps,
            valid_modules=valid_modules,
            all_modules=all_modules,
        )
        builtin_fresh = resolve_fresh_policy(
            norm_policy,
            is_builtin_leanchecker=True,
            has_external_deps=has_external_deps,
            valid_modules=valid_modules,
            all_modules=all_modules,
        )
        policy_err = (
            (ext_fresh.error_code, ext_fresh.error_message)
            if ext_fresh.error_code
            else (
                (builtin_fresh.error_code, builtin_fresh.error_message)
                if builtin_fresh.error_code
                else None
            )
        )
        if policy_err is not None:
            fresh_policy_error = True
            findings.append(
                {
                    "severity": "error",
                    "code": policy_err[0],
                    "file": ".",
                    "line": 1,
                    "message": str(policy_err[1]),
                }
            )
        else:
            local_replay_modules = list(dict.fromkeys([*valid_modules, *all_modules])) if all_modules else list(valid_modules)

            def _invoke(
                base_cmd: list[str],
                *,
                exe_name: str,
                pass_modules: bool,
                decision: FreshPolicyDecision,
            ) -> tuple[Any, bool]:
                if decision.use_fresh:
                    res = exec_cmd([*base_cmd, "--fresh", valid_modules[0]], repo_dir, timeout_sec)
                    if (
                        not decision.strict_fresh
                        and not is_missing_exe(res, exe_name=exe_name)
                        and is_unknown_opt(res)
                    ):
                        return exec_cmd([*base_cmd, valid_modules[0]], repo_dir, timeout_sec), False
                    return res, True
                replay_all_local = (
                    norm_policy == "never"
                    or (exe_name == "leanchecker" and has_external_deps)
                )
                target_mods = local_replay_modules if replay_all_local else valid_modules
                cmd = [*base_cmd, *target_mods] if (pass_modules and target_mods) else list(base_cmd)
                return exec_cmd(cmd, repo_dir, timeout_sec), False

            candidates: list[tuple[list[str], str, bool, FreshPolicyDecision, str]] = [
                (["lake", "exe", "lean4checker"], "lean4checker", has_external_deps or norm_policy == "never", ext_fresh, "lake-exe-lean4checker"),
                (["lake", "env", "lean4checker"], "lean4checker", True, ext_fresh, "lake-env-lean4checker"),
                (["lake", "env", "leanchecker"], "leanchecker", True, builtin_fresh, "lake-env-leanchecker"),
            ]
            if not has_external_deps:
                candidates.append((["lean4checker"], "lean4checker", False, ext_fresh, "path-lean4checker"))

            chosen_res: Any = None
            for base_cmd, exe_name, pass_mods, decision, base_mode in candidates:
                res, used_fresh = _invoke(
                    base_cmd, exe_name=exe_name, pass_modules=pass_mods, decision=decision
                )
                if not is_missing_exe(res, exe_name=exe_name):
                    chosen_res = res
                    used_fresh_actual = used_fresh
                    commands.append(record_command("lean4checker", res))
                    mode = f"{base_mode}-fresh" if used_fresh else base_mode
                    passed = res.returncode == 0 and not res.timed_out
                    failed = not passed
                    break
            else:
                mode = "unavailable"

            if failed and chosen_res is not None:
                hint = (
                    " (timed out during --fresh replay; retry with `--lean4checker-fresh never`)"
                    if (chosen_res.timed_out and used_fresh_actual)
                    else ""
                )
                findings.append(
                    {
                        "severity": "error",
                        "code": "lean4checker_failed",
                        "file": ".",
                        "line": 1,
                        "message": f"`lean4checker` rejected kernel replay (exit code {chosen_res.returncode}){hint}",
                    }
                )
            elif not passed and norm_policy == "always":
                findings.append(
                    {
                        "severity": "error",
                        "code": "lean4checker_required_unavailable",
                        "file": ".",
                        "line": 1,
                        "message": (
                            "`--lean4checker-fresh always` is enabled but no lean4checker/leanchecker "
                            "binary is available (fail-closed)"
                        ),
                    }
                )
            elif not passed and has_external_deps and not require_lean4checker:
                findings.append(
                    {
                        "severity": "warning",
                        "code": "lean4checker_unavailable",
                        "file": ".",
                        "line": 1,
                        "message": (
                            "External Lake dependencies detected but `lean4checker` / Lean 4.28+ `leanchecker` "
                            "is unavailable via `lake exe lean4checker`, `lake env lean4checker`, or "
                            "`lake env leanchecker`; install `lean4checker` (or upgrade to Lean 4.28+) "
                            "or pass `--require-lean4checker` to enforce fail-closed independent kernel replay"
                        ),
                    }
                )

    if require_lean4checker and not passed and not failed and not fresh_policy_error and not any(
        f["code"] == "lean4checker_required_unavailable" for f in findings
    ):
        findings.append(
            {
                "severity": "error",
                "code": "lean4checker_required_unavailable",
                "file": ".",
                "line": 1,
                "message": (
                    "`--require-lean4checker` is enabled but `lean4checker` could not run "
                    f"(use_lean4checker={use_lean4checker}, mode={mode!r}); failing closed"
                ),
            }
        )

    return ReplayOutcome(
        mode=mode,
        passed=passed,
        failed=failed,
        transitive_fresh_replay=bool(used_fresh_actual and passed),
        commands=tuple(commands),
        findings=tuple(findings),
    )
