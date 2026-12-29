"""Independent Lean 4 kernel replay (`leanexport` + `leanchecker --from-export`, `lean4checker`, and legacy `leanchecker`).

Prefers Lean 4.35+ built-in `leanexport` + `leanchecker --from-export` (dependency-closed,
fresh empty-environment kernel replay) when external `lean4checker` is absent — avoiding
non-fresh `.olean` replay SIGSEGV exit 139 (`leanprover/lean4#17082`) and supporting
post-`leanprover/lean4#16690` toolchains where `.olean` replay modes are removed — while
preserving 100% backward compatibility with external `lean4checker` and Lean 4.28-4.34
built-in `.olean` `leanchecker` under `auto` / `always` / `never` fail-closed controls.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from .lean_export_replay import (
    has_lean_panic,
    is_removed_olean_mode_error,
    is_segfault_exit,
    run_export_replay,
)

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
    exported_axioms: tuple[str, ...] = ()
    export_disallowed_axioms: tuple[str, ...] = ()
    export_meta: dict[str, Any] | None = None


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
    audited_theorems: list[str] | None = None,
    exec_cmd_to_file: Callable[[list[str], Path, int, Path], Any] | None = None,
) -> ReplayOutcome:
    """Execute Tier 2 independent kernel replay cascade.

    Order of precedence:
      1. External `lake exe lean4checker` / `lake env lean4checker` (when compatible with policy)
      2. Lean 4.35+ built-in `lake env leanexport` + `lake env leanchecker --from-export`
         (fresh empty-environment replay; avoids leanprover/lean4#17082 & supports #16690)
      3. Legacy Lean 4.28-4.34 built-in `lake env leanchecker` (.olean replay)
      4. Bare `lean4checker` on PATH (0-external-dependency projects only)
    """
    norm_policy = normalize_fresh_policy(fresh_policy)
    commands: list[dict[str, Any]] = []
    findings: list[dict[str, Any]] = []
    mode = "not_run"
    passed = False
    failed = False
    used_fresh_actual = False
    fresh_policy_error = False
    exported_axioms_set: set[str] = set()
    export_disallowed_set: set[str] = set()
    export_meta_captured: dict[str, Any] = {}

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
        local_replay_modules = list(dict.fromkeys([*valid_modules, *all_modules])) if all_modules else list(valid_modules)
        export_modules = list(dict.fromkeys(valid_modules if valid_modules else all_modules))
        export_theorems = list(dict.fromkeys(audited_theorems or ()))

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

        chosen_res: Any = None
        handled = False

        # Step A (Priority 1-2): External `lean4checker` via Lake
        if ext_fresh.error_code is None:
            ext_candidates: list[tuple[list[str], str, bool, FreshPolicyDecision, str]] = [
                (["lake", "exe", "lean4checker"], "lean4checker", has_external_deps or norm_policy == "never", ext_fresh, "lake-exe-lean4checker"),
                (["lake", "env", "lean4checker"], "lean4checker", True, ext_fresh, "lake-env-lean4checker"),
            ]
            for base_cmd, exe_name, pass_mods, decision, base_mode in ext_candidates:
                res, used_fresh = _invoke(
                    base_cmd, exe_name=exe_name, pass_modules=pass_mods, decision=decision
                )
                if not is_missing_exe(res, exe_name=exe_name):
                    chosen_res = res
                    used_fresh_actual = used_fresh
                    commands.append(record_command("lean4checker", res))
                    mode = f"{base_mode}-fresh" if used_fresh else base_mode
                    passed = (
                        res.returncode == 0
                        and not res.timed_out
                        and not res.not_found
                        and not has_lean_panic(res, check_stdout=True)
                    )
                    failed = not passed
                    handled = True
                    break

        # Step B (Priority 3a): Lean 4.35+ built-in `leanexport` + `leanchecker --from-export`
        if not handled:
            export_status, export_cmds, export_findings = run_export_replay(
                repo_dir,
                exec_cmd=exec_cmd,
                exec_cmd_to_file=exec_cmd_to_file,
                record_command=record_command,
                is_missing_exe=is_missing_exe,
                is_unknown_opt=is_unknown_opt,
                export_modules=export_modules,
                export_theorems=export_theorems,
                timeout_sec=timeout_sec,
                exported_axioms_out=exported_axioms_set,
                disallowed_axioms_out=export_disallowed_set,
                export_meta_out=export_meta_captured,
            )
            if export_status in ("passed", "failed"):
                commands.extend(export_cmds)
                findings.extend(export_findings)
                mode = "lake-env-leanchecker-export"
                passed = export_status == "passed"
                failed = not passed
                used_fresh_actual = passed
                handled = True
            else:
                exported_axioms_set.clear()
                export_disallowed_set.clear()
                export_meta_captured.clear()

        # Step C (Priority 3b-4): Legacy Lean 4.28-4.34 `.olean` `leanchecker` & bare `lean4checker`
        if not handled:
            policy_err = (
                (builtin_fresh.error_code, builtin_fresh.error_message)
                if builtin_fresh.error_code
                else (
                    (ext_fresh.error_code, ext_fresh.error_message)
                    if ext_fresh.error_code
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
            elif audited_theorems is not None and not export_theorems:
                # Zero public theorems discovered (Step 3b already fails closed with `no_theorems_audited`):
                # do not fall through to legacy `.olean` `leanchecker` (avoids `#17082` SIGSEGV / `#16690`).
                mode = "unavailable"
            else:
                fallback_candidates: list[tuple[list[str], str, bool, FreshPolicyDecision, str]] = [
                    (["lake", "env", "leanchecker"], "leanchecker", True, builtin_fresh, "lake-env-leanchecker"),
                ]
                if not has_external_deps:
                    fallback_candidates.append(
                        (["lean4checker"], "lean4checker", False, ext_fresh, "path-lean4checker")
                    )

                for base_cmd, exe_name, pass_mods, decision, base_mode in fallback_candidates:
                    res, used_fresh = _invoke(
                        base_cmd, exe_name=exe_name, pass_modules=pass_mods, decision=decision
                    )
                    if not is_missing_exe(res, exe_name=exe_name):
                        chosen_res = res
                        used_fresh_actual = used_fresh
                        commands.append(record_command("lean4checker", res))
                        mode = f"{base_mode}-fresh" if used_fresh else base_mode
                        passed = (
                            res.returncode == 0
                            and not res.timed_out
                            and not res.not_found
                            and not has_lean_panic(res, check_stdout=True)
                        )
                        failed = not passed
                        break
                else:
                    mode = "unavailable"

        if failed and chosen_res is not None:
            if chosen_res.timed_out and used_fresh_actual:
                hint = " (timed out during --fresh replay; retry with `--lean4checker-fresh never`)"
            elif is_segfault_exit(chosen_res):
                hint = (
                    " (SIGSEGV during .olean replay — leanprover/lean4#17082; "
                    "use Lean 4.35+ `leanexport` + `leanchecker --from-export`)"
                )
            elif is_removed_olean_mode_error(chosen_res):
                hint = (
                    " (`leanchecker` removed .olean replay in leanprover/lean4#16690; "
                    "ensure `leanexport` is available in `lake env` for `--from-export` replay)"
                )
            elif getattr(chosen_res, "not_found", False):
                hint = " (executable not found)"
            elif has_lean_panic(chosen_res, check_stdout=True):
                hint = " (emitted Lean panic during kernel replay; failing closed)"
            else:
                hint = ""
            findings.append(
                {
                    "severity": "error",
                    "code": "lean4checker_failed",
                    "file": ".",
                    "line": 1,
                    "message": f"`lean4checker` rejected kernel replay (exit code {chosen_res.returncode}){hint}",
                }
            )
        elif not passed and not failed and not fresh_policy_error and norm_policy == "always":
            findings.append(
                {
                    "severity": "error",
                    "code": "lean4checker_required_unavailable",
                    "file": ".",
                    "line": 1,
                    "message": (
                        "`--lean4checker-fresh always` is enabled but no lean4checker/leanchecker "
                        "or leanexport binary is available (fail-closed)"
                    ),
                }
            )
        elif not passed and not failed and not fresh_policy_error and has_external_deps and not require_lean4checker:
            findings.append(
                {
                    "severity": "warning",
                    "code": "lean4checker_unavailable",
                    "file": ".",
                    "line": 1,
                    "message": (
                        "External Lake dependencies detected but `lean4checker`, Lean 4.35+ "
                        "`lake env leanexport` + `lake env leanchecker --from-export`, and "
                        "Lean 4.28+ `lake env leanchecker` are unavailable; install `lean4checker` "
                        "(or upgrade to Lean 4.35+) or pass `--require-lean4checker` to enforce "
                        "fail-closed independent kernel replay"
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
        exported_axioms=tuple(sorted(exported_axioms_set)),
        export_disallowed_axioms=tuple(sorted(export_disallowed_set)),
        export_meta=dict(export_meta_captured) if export_meta_captured else None,
    )
