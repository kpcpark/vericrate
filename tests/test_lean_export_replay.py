"""Unit & adversarial security tests for Lean 4.35+ `leanexport` + `leanchecker --from-export` Tier 2 replay."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import time
import unittest
from pathlib import Path, PurePosixPath, PureWindowsPath
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "cli"))

import vericrate_cli.lean_export_replay as lean_export_replay
from vericrate_cli.lean_export_replay import (
    _terminate_process_tree,
    chunk_theorems_for_cli,
    has_lean_panic,
    is_removed_olean_mode_error,
    is_safe_export_arg,
    is_segfault_exit,
    is_unsupported_from_export_error,
    run_command_to_file,
    run_export_replay,
    validate_ndjson_export,
)
from vericrate_cli.lean_kernel_checker import (
    CommandResult,
    _is_missing_lake_executable,
    _is_unknown_option_error,
    _record_command,
    check_lean_kernel,
    default_command_runner,
)
from vericrate_cli.lean_kernel_replay import run_lean4checker_replay


def _build_ndjson_export(
    theorems: list[str],
    *,
    include_meta: bool = True,
    include_expr_noise: bool = True,
    axioms: list[str] | None = None,
    extra_decls: list[tuple[str, str]] | None = None,
) -> str:
    """Construct a realistic Lean 4.35+ NDJSON export stream covering the given declarations."""
    lines: list[str] = []
    if include_meta:
        lines.append(
            json.dumps(
                {
                    "meta": {
                        "exporter": {"name": "lean4export", "version": "3.1.0"},
                        "lean": {"version": "4.36.0", "githash": "0" * 40},
                        "format": {"version": "3.1.0"},
                    }
                },
                separators=(",", ":"),
            )
        )

    name_ids: dict[str, int] = {"": 0}
    next_id = 1

    def _intern_name(dotted: str) -> int:
        nonlocal next_id
        if dotted in name_ids:
            return name_ids[dotted]
        parts = dotted.split(".")
        parent = 0
        prefix = ""
        for seg in parts:
            prefix = f"{prefix}.{seg}" if prefix else seg
            if prefix not in name_ids:
                idx = next_id
                next_id += 1
                name_ids[prefix] = idx
                if seg.isdigit():
                    lines.append(
                        json.dumps({"in": idx, "num": {"i": int(seg), "pre": parent}}, separators=(",", ":"))
                    )
                else:
                    lines.append(
                        json.dumps({"in": idx, "str": {"pre": parent, "str": seg}}, separators=(",", ":"))
                    )
            parent = name_ids[prefix]
        return parent

    if include_expr_noise:
        lines.append('{"il":1,"succ":0}')
        lines.append('{"ie":0,"sort":0}')
        lines.append('{"app":{"arg":0,"fn":0},"ie":1}')

    for ax in axioms or ():
        nidx = _intern_name(ax)
        lines.append(
            json.dumps(
                {"axiom": {"isUnsafe": False, "levelParams": [], "name": nidx, "type": 0}},
                separators=(",", ":"),
            )
        )

    for thm in theorems:
        nidx = _intern_name(thm)
        lines.append(
            json.dumps(
                {"thm": {"all": [nidx], "levelParams": [], "name": nidx, "type": 0, "value": 0}},
                separators=(",", ":"),
            )
        )

    for kind, decl_name in extra_decls or ():
        nidx = _intern_name(decl_name)
        if kind == "inductive":
            lines.append(
                json.dumps(
                    {
                        "inductive": {
                            "types": [{"name": nidx, "type": 0}],
                            "ctors": [],
                            "recs": [],
                        }
                    },
                    separators=(",", ":"),
                )
            )
        else:
            lines.append(json.dumps({kind: {"name": nidx, "type": 0}}, separators=(",", ":")))

    return "\n".join(lines) + "\n"


def _create_multi_module_mathlib_repo(base: Path) -> Path:
    """Create a multi-module Mathlib4 + isolated scripts/ Lean v4.36.0 fixture repository."""
    repo = base / "two-cnf-mathlib-fixture"
    (repo / "TwoCnfAmo").mkdir(parents=True)
    (repo / "scripts").mkdir(parents=True)
    (repo / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n", encoding="utf-8")
    (repo / "lakefile.toml").write_text(
        'name = "two_cnf_amo"\n'
        'defaultTargets = ["TwoCnfAmo"]\n\n'
        '[[require]]\nname = "mathlib"\ngit = "https://github.com/leanprover-community/mathlib4.git"\nrev = "v4.36.0"\n\n'
        '[[lean_lib]]\nname = "TwoCnfAmo"\n',
        encoding="utf-8",
    )
    (repo / "lake-manifest.json").write_text(
        json.dumps(
            {
                "version": "1.3.0",
                "packagesDir": ".lake/packages",
                "packages": [
                    {
                        "type": "git",
                        "name": "mathlib",
                        "rev": "a" * 40,
                        "url": "https://github.com/leanprover-community/mathlib4.git",
                    }
                ],
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (repo / "TwoCnfAmo" / "Model.lean").write_text(
        "import Mathlib.Data.Nat.Basic\n"
        "namespace TwoCnfAmo\n"
        "theorem model_ok : True := trivial\n"
        "end TwoCnfAmo\n",
        encoding="utf-8",
    )
    (repo / "TwoCnfAmo" / "Potential.lean").write_text(
        "import TwoCnfAmo.Model\n"
        "namespace TwoCnfAmo\n"
        "theorem pot_bound : 1 = 1 := rfl\n"
        "end TwoCnfAmo\n",
        encoding="utf-8",
    )
    (repo / "TwoCnfAmo.lean").write_text(
        "import TwoCnfAmo.Model\n"
        "import TwoCnfAmo.Potential\n"
        "namespace TwoCnfAmo\n"
        "theorem main_summary : True := trivial\n"
        "end TwoCnfAmo\n",
        encoding="utf-8",
    )
    (repo / "scripts" / "check_axioms.lean").write_text(
        'import Lean\nimport TwoCnfAmo\ndef main : IO Unit := IO.println "OK"\n',
        encoding="utf-8",
    )
    return repo


class TestLeanExportReplay(unittest.TestCase):
    def test_multi_module_mathlib_export_replay_avoids_sigsegv_17082(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_multi_module_mathlib_repo(Path(tmp))
            seen_cmds: list[list[str]] = []
            export_paths_seen: list[Path] = []
            expected_thms = ["TwoCnfAmo.main_summary", "TwoCnfAmo.model_ok", "TwoCnfAmo.pot_bound"]

            def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                seen_cmds.append(list(cmd))
                if cmd == ["lake", "build", "TwoCnfAmo"]:
                    return CommandResult(cmd, 0, "Build completed successfully.", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"]:
                    return CommandResult(cmd, 1, "", "error: unknown executable `lean4checker`\n")
                if cmd[:3] == ["lake", "env", "lean4checker"]:
                    return CommandResult(cmd, 255, "", "could not execute external process 'lean4checker'\n")
                if cmd[:3] == ["lake", "env", "leanexport"]:
                    sep = cmd.index("--")
                    thms = cmd[sep + 1 :]
                    return CommandResult(cmd, 0, _build_ndjson_export(thms, axioms=["propext"]), "")
                if cmd[:4] == ["lake", "env", "leanchecker", "--from-export"]:
                    ep = Path(cmd[4])
                    export_paths_seen.append(ep)
                    self.assertTrue(ep.is_file() and ep.stat().st_size > 0)
                    return CommandResult(cmd, 0, "Lean default kernel accepts the solution\n", "")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(
                        cmd,
                        0,
                        "'TwoCnfAmo.main_summary' depends on axioms: [propext]\n"
                        "'TwoCnfAmo.model_ok' does not depend on any axioms\n"
                        "'TwoCnfAmo.pot_bound' does not depend on any axioms\n",
                        "",
                    )
                return CommandResult(cmd, 127, "", f"unexpected: {cmd}", not_found=True)

            res = check_lean_kernel(
                repo,
                runner=mock_runner,
                allow_meta_scripts=True,
                require_lean4checker=True,
                lean4checker_fresh="auto",
                oidc_env={"GITHUB_SHA": "1" * 40},
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["tier_reached"], 2)
            self.assertEqual(res["metrics"]["lean4checker_mode"], "lake-env-leanchecker-export")
            self.assertTrue(res["metrics"]["transitive_fresh_replay"])
            self.assertEqual(len(export_paths_seen), 1)
            # Temp export file must be removed after replay finishes
            self.assertFalse(export_paths_seen[0].exists())
            # Must NEVER invoke legacy non-fresh `.olean` leanchecker (leanprover/lean4#17082 & #16690)
            self.assertFalse(
                any(
                    c[:3] == ["lake", "env", "leanchecker"] and "--from-export" not in c
                    for c in seen_cmds
                ),
                seen_cmds,
            )
            export_cmds = [c for c in seen_cmds if c[:3] == ["lake", "env", "leanexport"]]
            self.assertEqual(len(export_cmds), 1)
            self.assertIn("--", export_cmds[0])
            sep_idx = export_cmds[0].index("--")
            self.assertEqual(set(export_cmds[0][3:sep_idx]), {"TwoCnfAmo", "TwoCnfAmo.Model", "TwoCnfAmo.Potential"})
            self.assertEqual(set(export_cmds[0][sep_idx + 1 :]), set(expected_thms))
            cmd_names = [entry["name"] for entry in res["commands"]]
            self.assertIn("leanexport", cmd_names)
            self.assertIn("lean4checker", cmd_names)

    def test_post_16690_always_and_never_policies_succeed_on_multi_module_export_replay(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_multi_module_mathlib_repo(Path(tmp))

            def post_16690_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd == ["lake", "build", "TwoCnfAmo"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"]:
                    return CommandResult(cmd, 1, "", "unknown executable lean4checker")
                if cmd[:3] == ["lake", "env", "lean4checker"]:
                    return CommandResult(cmd, 255, "", "could not execute external process 'lean4checker'\n")
                if cmd[:3] == ["lake", "env", "leanexport"]:
                    sep = cmd.index("--")
                    return CommandResult(cmd, 0, _build_ndjson_export(cmd[sep + 1 :], axioms=["propext"]), "")
                if cmd[:4] == ["lake", "env", "leanchecker", "--from-export"]:
                    return CommandResult(cmd, 0, "Lean default kernel accepts the solution\n", "")
                if cmd[:3] == ["lake", "env", "leanchecker"]:
                    # Simulate post-#16690 leanchecker rejecting legacy .olean calls
                    return CommandResult(cmd, 1, "", "usage: leanchecker [--silent] --from-export FILE\n")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(
                        cmd,
                        0,
                        "'TwoCnfAmo.main_summary' depends on axioms: [propext]\n"
                        "'TwoCnfAmo.model_ok' does not depend on any axioms\n"
                        "'TwoCnfAmo.pot_bound' does not depend on any axioms\n",
                        "",
                    )
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            for policy in ("auto", "always", "never"):
                with self.subTest(policy=policy):
                    res = check_lean_kernel(
                        repo,
                        runner=post_16690_runner,
                        allow_meta_scripts=True,
                        require_lean4checker=True,
                        lean4checker_fresh=policy,
                        oidc_env={},
                    )
                    self.assertTrue(res["ok"], f"policy={policy}: {res}")
                    self.assertEqual(res["metrics"]["lean4checker_mode"], "lake-env-leanchecker-export")
                    self.assertTrue(res["metrics"]["transitive_fresh_replay"])

    def test_showcase_fixture_uses_export_replay_and_binds_mode_in_receipt_digest(self) -> None:
        showcase = ROOT / "examples" / "lean-tier2-showcase"
        seen_export: list[list[str]] = []

        def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
            if cmd[:2] == ["lake", "build"]:
                return CommandResult(cmd, 0, "Build completed successfully.", "")
            if cmd[:3] == ["lake", "exe", "lean4checker"]:
                return CommandResult(cmd, 1, "", "unknown executable lean4checker")
            if cmd[:3] == ["lake", "env", "lean4checker"]:
                return CommandResult(cmd, 255, "", "could not execute external process 'lean4checker'\n")
            if cmd[:3] == ["lake", "env", "leanexport"]:
                seen_export.append(list(cmd))
                sep = cmd.index("--")
                return CommandResult(
                    cmd,
                    0,
                    _build_ndjson_export(cmd[sep + 1 :], axioms=["propext", "Classical.choice", "Quot.sound"]),
                    "",
                )
            if cmd[:4] == ["lake", "env", "leanchecker", "--from-export"]:
                return CommandResult(cmd, 0, "Lean default kernel accepts the solution\n", "")
            if cmd[:3] == ["lake", "env", "lean"]:
                return CommandResult(
                    cmd,
                    0,
                    "'Tier2Showcase.sumUpTo_succ' does not depend on any axioms\n"
                    "'Tier2Showcase.sumUpTo_formula' depends on axioms: [propext]\n"
                    "'Tier2Showcase.reverse_involutive' depends on axioms: [propext]\n"
                    "'Tier2Showcase.classical_witness' depends on axioms: [propext, Classical.choice, Quot.sound]\n",
                    "",
                )
            return CommandResult(cmd, 127, "", f"unexpected: {cmd}", not_found=True)

        res = check_lean_kernel(showcase, runner=mock_runner, oidc_env={"GITHUB_SHA": "d" * 40})
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["metrics"]["lean4checker_mode"], "lake-env-leanchecker-export")
        self.assertTrue(res["metrics"]["transitive_fresh_replay"])
        self.assertEqual(
            seen_export,
            [
                [
                    "lake",
                    "env",
                    "leanexport",
                    "Tier2Showcase.Proof",
                    "--",
                    "Tier2Showcase.sumUpTo_succ",
                    "Tier2Showcase.sumUpTo_formula",
                    "Tier2Showcase.reverse_involutive",
                    "Tier2Showcase.classical_witness",
                ]
            ],
        )
        recomputed_bound = hashlib.sha256(
            json.dumps(
                {
                    "ok": res["ok"],
                    "commit_sha": res["commit_sha"],
                    "toolchain": res["toolchain"],
                    "toolchain_sha256": res["toolchain_sha256"],
                    "lean4checker_mode": "lake-env-leanchecker-export",
                    "checks": res["checks"],
                    "axioms_by_theorem": res["axioms_by_theorem"],
                },
                sort_keys=True,
                separators=(",", ":"),
            ).encode("utf-8")
        ).hexdigest()
        self.assertEqual(res["attestation"]["bound_receipt_digest_sha256"], recomputed_bound)

    def test_fail_closed_on_export_panic_nonzero_timeout_empty_missing_theorem_and_kernel_reject(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_multi_module_mathlib_repo(Path(tmp))
            all_thms = ["TwoCnfAmo.main_summary", "TwoCnfAmo.model_ok", "TwoCnfAmo.pot_bound"]

            cases: list[tuple[str, CommandResult, CommandResult | None, str]] = [
                (
                    "leanexport_panic_exit_0",
                    CommandResult(
                        ["lake", "env", "leanexport"],
                        0,
                        _build_ndjson_export(all_thms),
                        "PANIC at LeanExport.dumpConstant: Constant TwoCnfAmo.main_summary not found in environment.\n",
                    ),
                    None,
                    "panic",
                ),
                (
                    "leanexport_nonzero_exit",
                    CommandResult(["lake", "env", "leanexport"], 1, "", "error: unknown module\n"),
                    None,
                    "exit code 1",
                ),
                (
                    "leanexport_timeout",
                    CommandResult(["lake", "env", "leanexport"], 124, "", "timed out", timed_out=True),
                    None,
                    "timed out",
                ),
                (
                    "leanexport_empty_stdout",
                    CommandResult(["lake", "env", "leanexport"], 0, "", ""),
                    None,
                    "empty NDJSON",
                ),
                (
                    "leanexport_meta_only_zero_decls",
                    CommandResult(["lake", "env", "leanexport"], 0, _build_ndjson_export([]), ""),
                    None,
                    "zero declarations",
                ),
                (
                    "leanexport_missing_audited_theorem",
                    CommandResult(
                        ["lake", "env", "leanexport"],
                        0,
                        _build_ndjson_export(["TwoCnfAmo.model_ok", "TwoCnfAmo.pot_bound"]),
                        "",
                    ),
                    None,
                    "missing audited theorem",
                ),
                (
                    "leanexport_invalid_header",
                    CommandResult(["lake", "env", "leanexport"], 0, "not-json\n", ""),
                    None,
                    "not valid JSON",
                ),
                (
                    "leanchecker_from_export_rejects_proof",
                    CommandResult(["lake", "env", "leanexport"], 0, _build_ndjson_export(all_thms), ""),
                    CommandResult(
                        ["lake", "env", "leanchecker", "--from-export"],
                        1,
                        "Lean default kernel rejects the solution: (kernel) declaration type mismatch\n",
                        "",
                    ),
                    "rejected kernel replay",
                ),
                (
                    "leanchecker_from_export_timeout",
                    CommandResult(["lake", "env", "leanexport"], 0, _build_ndjson_export(all_thms), ""),
                    CommandResult(
                        ["lake", "env", "leanchecker", "--from-export"],
                        124,
                        "",
                        "timed out",
                        timed_out=True,
                    ),
                    "timed out",
                ),
            ]

            for label, exp_res, chk_res, expected_msg_substr in cases:
                with self.subTest(case=label):
                    legacy_olean_called = False
                    from_export_called = False

                    def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                        nonlocal legacy_olean_called, from_export_called
                        if cmd == ["lake", "build", "TwoCnfAmo"]:
                            return CommandResult(cmd, 0, "ok", "")
                        if cmd[:3] == ["lake", "exe", "lean4checker"]:
                            return CommandResult(cmd, 1, "", "unknown executable lean4checker")
                        if cmd[:3] == ["lake", "env", "lean4checker"]:
                            return CommandResult(cmd, 255, "", "could not execute external process 'lean4checker'\n")
                        if cmd[:3] == ["lake", "env", "leanexport"]:
                            return CommandResult(
                                cmd,
                                exp_res.returncode,
                                exp_res.stdout,
                                exp_res.stderr,
                                timed_out=exp_res.timed_out,
                                not_found=exp_res.not_found,
                            )
                        if cmd[:4] == ["lake", "env", "leanchecker", "--from-export"]:
                            from_export_called = True
                            assert chk_res is not None
                            return CommandResult(
                                cmd,
                                chk_res.returncode,
                                chk_res.stdout,
                                chk_res.stderr,
                                timed_out=chk_res.timed_out,
                            )
                        if cmd[:3] == ["lake", "env", "leanchecker"]:
                            legacy_olean_called = True
                            return CommandResult(cmd, 0, "should never fall back", "")
                        if cmd[:3] == ["lake", "env", "lean"]:
                            return CommandResult(
                                cmd,
                                0,
                                "'TwoCnfAmo.main_summary' depends on axioms: [propext]\n"
                                "'TwoCnfAmo.model_ok' does not depend on any axioms\n"
                                "'TwoCnfAmo.pot_bound' does not depend on any axioms\n",
                                "",
                            )
                        return CommandResult(cmd, 127, "", "not found", not_found=True)

                    res = check_lean_kernel(repo, runner=mock_runner, allow_meta_scripts=True, oidc_env={})
                    self.assertFalse(res["ok"], f"{label} must fail closed: {res}")
                    self.assertEqual(res["tier_reached"], 0)
                    self.assertEqual(res["metrics"]["lean4checker_mode"], "lake-env-leanchecker-export")
                    self.assertFalse(res["metrics"]["transitive_fresh_replay"])
                    self.assertFalse(legacy_olean_called, f"{label}: must NEVER fall back to .olean mode")
                    if chk_res is None:
                        self.assertFalse(from_export_called, f"{label}: must not invoke leanchecker after bad export")
                    fail_msgs = [f["message"] for f in res["findings"] if f["code"] == "lean4checker_failed"]
                    self.assertTrue(
                        any(expected_msg_substr in m.lower() or expected_msg_substr in m for m in fail_msgs),
                        f"{label}: expected {expected_msg_substr!r} in {fail_msgs}",
                    )

    def test_ndjson_validator_handles_ie_il_names_numeric_names_inductives_and_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ep = Path(tmp) / "tricky.ndjson"
            # Theorems literally named `Foo.ie` and `Foo.il` + numeric component `Bar.0.baz` + inductive
            ndjson = _build_ndjson_export(
                ["Foo.ie", "Foo.il", "Bar.0.baz"],
                extra_decls=[("inductive", "MyInd"), ("def", "MyDef")],
            )
            ep.write_text(ndjson, encoding="utf-8")
            ok, err, count = validate_ndjson_export(
                ep, expected_theorems=["Foo.ie", "Foo.il", "Bar.0.baz", "MyInd", "MyDef"]
            )
            self.assertTrue(ok, err)
            self.assertIsNone(err)
            self.assertEqual(count, 5)

            # Missing theorem fails closed
            ok_miss, err_miss, _ = validate_ndjson_export(ep, expected_theorems=["Foo.ie", "Missing.thm"])
            self.assertFalse(ok_miss)
            self.assertIn("Missing.thm", str(err_miss))

            # Symlinked export file fails closed (mocked for cross-platform reliability)
            with mock.patch.object(Path, "is_symlink", return_value=True):
                ok_sym, err_sym, _ = validate_ndjson_export(ep, expected_theorems=["Foo.ie"])
            self.assertFalse(ok_sym)
            self.assertIn("symlink", str(err_sym).lower())

            # Helper predicates
            self.assertTrue(has_lean_panic(CommandResult(["x"], 0, "", "\x1b[31mPANIC at Foo\x1b[0m")))
            self.assertFalse(has_lean_panic(CommandResult(["x"], 0, "", "normal warning")))
            self.assertTrue(is_segfault_exit(CommandResult(["x"], 139, "", "")))
            self.assertTrue(is_segfault_exit(CommandResult(["x"], -11, "", "")))
            self.assertFalse(is_segfault_exit(CommandResult(["x"], 1, "", "")))
            self.assertTrue(
                is_removed_olean_mode_error(
                    CommandResult(["x"], 1, "", "usage: leanchecker [--silent] --from-export FILE\n")
                )
            )
            self.assertTrue(
                is_unsupported_from_export_error(
                    CommandResult(["x"], 1, "", f"Could not find any oleans for: {ep}\n"),
                    export_path=ep,
                    is_unknown_opt=_is_unknown_option_error,
                )
            )
            self.assertFalse(
                is_unsupported_from_export_error(
                    CommandResult(["x"], 1, "Lean default kernel rejects the solution: err\n", ""),
                    export_path=ep,
                    is_unknown_opt=_is_unknown_option_error,
                )
            )

    def test_pre_v435_fallback_and_legacy_17082_16690_actionable_hints(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_multi_module_mathlib_repo(Path(tmp))

            # 1. Pre-v4.35 `leanchecker` ignoring `--from-export` and reporting `Could not find any oleans for: <file>`
            #    cleanly falls back to legacy `.olean` replay without leaking probe commands.
            def runner_pre_v435_hybrid(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd == ["lake", "build", "TwoCnfAmo"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"]:
                    return CommandResult(cmd, 1, "", "unknown executable lean4checker")
                if cmd[:3] == ["lake", "env", "lean4checker"]:
                    return CommandResult(cmd, 255, "", "could not execute external process 'lean4checker'\n")
                if cmd[:3] == ["lake", "env", "leanexport"]:
                    sep = cmd.index("--")
                    return CommandResult(cmd, 0, _build_ndjson_export(cmd[sep + 1 :]), "")
                if cmd[:4] == ["lake", "env", "leanchecker", "--from-export"]:
                    return CommandResult(cmd, 1, "", f"Could not find any oleans for: {cmd[4]}\n")
                if cmd[:3] == ["lake", "env", "leanchecker"]:
                    return CommandResult(cmd, 0, "legacy olean ok", "")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(
                        cmd,
                        0,
                        "'TwoCnfAmo.main_summary' depends on axioms: [propext]\n"
                        "'TwoCnfAmo.model_ok' does not depend on any axioms\n"
                        "'TwoCnfAmo.pot_bound' does not depend on any axioms\n",
                        "",
                    )
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            res_hybrid = check_lean_kernel(
                repo, runner=runner_pre_v435_hybrid, allow_meta_scripts=True, require_lean4checker=True, oidc_env={}
            )
            self.assertTrue(res_hybrid["ok"], res_hybrid)
            self.assertEqual(res_hybrid["metrics"]["lean4checker_mode"], "lake-env-leanchecker")
            self.assertFalse(res_hybrid["metrics"]["transitive_fresh_replay"])
            self.assertNotIn("leanexport", [c["name"] for c in res_hybrid["commands"]])

            # 2. Legacy `.olean` SIGSEGV exit 139 fails closed with actionable #17082 hint
            def runner_sigsegv(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd == ["lake", "build", "TwoCnfAmo"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"]:
                    return CommandResult(cmd, 1, "", "unknown executable lean4checker")
                if cmd[:3] in (["lake", "env", "lean4checker"], ["lake", "env", "leanexport"]):
                    return CommandResult(cmd, 255, "", f"could not execute external process '{cmd[2]}'\n")
                if cmd[:3] == ["lake", "env", "leanchecker"]:
                    return CommandResult(cmd, 139, "", "Segmentation fault (core dumped)\n")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(
                        cmd,
                        0,
                        "'TwoCnfAmo.main_summary' depends on axioms: [propext]\n"
                        "'TwoCnfAmo.model_ok' does not depend on any axioms\n"
                        "'TwoCnfAmo.pot_bound' does not depend on any axioms\n",
                        "",
                    )
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            res_segv = check_lean_kernel(repo, runner=runner_sigsegv, allow_meta_scripts=True, oidc_env={})
            self.assertFalse(res_segv["ok"])
            segv_msgs = [f["message"] for f in res_segv["findings"] if f["code"] == "lean4checker_failed"]
            self.assertTrue(segv_msgs and "#17082" in segv_msgs[0], segv_msgs)

            # 3. Post-#16690 usage error (if leanexport absent) fails closed with actionable #16690 hint
            def runner_16690_no_export(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd == ["lake", "build", "TwoCnfAmo"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"]:
                    return CommandResult(cmd, 1, "", "unknown executable lean4checker")
                if cmd[:3] in (["lake", "env", "lean4checker"], ["lake", "env", "leanexport"]):
                    return CommandResult(cmd, 255, "", f"could not execute external process '{cmd[2]}'\n")
                if cmd[:3] == ["lake", "env", "leanchecker"]:
                    return CommandResult(cmd, 1, "", "uncaught exception: usage: leanchecker [--silent] --from-export FILE\n")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(
                        cmd,
                        0,
                        "'TwoCnfAmo.main_summary' depends on axioms: [propext]\n"
                        "'TwoCnfAmo.model_ok' does not depend on any axioms\n"
                        "'TwoCnfAmo.pot_bound' does not depend on any axioms\n",
                        "",
                    )
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            res_16690 = check_lean_kernel(repo, runner=runner_16690_no_export, allow_meta_scripts=True, oidc_env={})
            self.assertFalse(res_16690["ok"])
            msgs_16690 = [f["message"] for f in res_16690["findings"] if f["code"] == "lean4checker_failed"]
            self.assertTrue(msgs_16690 and "#16690" in msgs_16690[0], msgs_16690)

    def test_adversarial_flag_injection_cli_chunking_and_real_streaming_runner(self) -> None:
        # 1. Option injection (`--export-unsafe`, `--ignore-missing`, whitespace/controls) blocked fail-closed
        for bad in ("--export-unsafe", "--ignore-missing", "-v", "", "Foo Bar", "Foo\nBar", "Foo\ufe0f"):
            self.assertFalse(is_safe_export_arg(bad), f"Must reject {bad!r}")
        for good in ("TwoCnfAmo.main_thm", "ℝAux.even_zero'", "Mod.sub_1"):
            self.assertTrue(is_safe_export_arg(good), f"Must accept {good!r}")

        with tempfile.TemporaryDirectory() as tmp:
            invoked = False

            def forbid_exec(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                nonlocal invoked
                if cmd[:3] == ["lake", "env", "leanexport"]:
                    invoked = True
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            outcome = run_lean4checker_replay(
                Path(tmp),
                exec_cmd=forbid_exec,
                record_command=_record_command,
                is_missing_exe=_is_missing_lake_executable,
                is_unknown_opt=_is_unknown_option_error,
                valid_modules=["Demo"],
                all_modules=["Demo"],
                has_external_deps=True,
                use_lean4checker=True,
                require_lean4checker=True,
                fresh_policy="auto",
                timeout_sec=30,
                can_run=True,
                audited_theorems=["Demo.ok_thm", "--export-unsafe"],
            )
            self.assertFalse(outcome.passed)
            self.assertTrue(outcome.failed)
            self.assertFalse(invoked, "Must reject flag-like theorem arg BEFORE invoking leanexport")

        # 2. Theorem CLI chunking splits large lists cleanly and checks every batch
        chunks = chunk_theorems_for_cli(["lake", "env", "leanexport", "M"], ["M.t1", "M.t2", "M.t3", "M.t4"], max_chars=42)
        self.assertGreater(len(chunks), 1)
        self.assertEqual([t for c in chunks for t in c], ["M.t1", "M.t2", "M.t3", "M.t4"])

        with tempfile.TemporaryDirectory() as tmp:
            export_batches: list[list[str]] = []

            def batch_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:3] == ["lake", "env", "leanexport"]:
                    sep = cmd.index("--")
                    export_batches.append(cmd[sep + 1 :])
                    return CommandResult(cmd, 0, _build_ndjson_export(cmd[sep + 1 :]), "")
                if cmd[:4] == ["lake", "env", "leanchecker", "--from-export"]:
                    return CommandResult(cmd, 0, "Lean default kernel accepts the solution\n", "")
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            with mock.patch(
                "vericrate_cli.lean_export_replay.chunk_theorems_for_cli",
                return_value=[["M.t1", "M.t2"], ["M.t3"]],
            ):
                status, cmds, findings = run_export_replay(
                    Path(tmp),
                    exec_cmd=batch_runner,
                    exec_cmd_to_file=None,
                    record_command=_record_command,
                    is_missing_exe=_is_missing_lake_executable,
                    is_unknown_opt=_is_unknown_option_error,
                    export_modules=["M"],
                    export_theorems=["M.t1", "M.t2", "M.t3"],
                    timeout_sec=30,
                )
            self.assertEqual(status, "passed", findings)
            self.assertEqual(export_batches, [["M.t1", "M.t2"], ["M.t3"]])
            self.assertEqual(len(cmds), 4)

        # 3. Real subprocess streaming (`run_command_to_file`): streams to file, closes handles on timeout, missing exe
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            out_file = tmp_path / "streamed.ndjson"
            payload = _build_ndjson_export(["Demo.stream_thm"])
            stream_res = run_command_to_file(
                [sys.executable, "-c", f"import sys; sys.stdout.write({payload!r})"],
                tmp_path,
                15,
                out_file,
            )
            self.assertEqual(stream_res.returncode, 0)
            self.assertEqual(stream_res.stdout, "")
            self.assertEqual(out_file.read_text(encoding="utf-8"), payload)
            ok_v, err_v, cnt_v = validate_ndjson_export(out_file, expected_theorems=["Demo.stream_thm"])
            self.assertTrue(ok_v, err_v)
            self.assertEqual(cnt_v, 1)

            # Timeout returns timed_out=True and releases file handle cleanly
            to_file = tmp_path / "timeout.ndjson"
            to_res = run_command_to_file(
                [sys.executable, "-c", "import time; time.sleep(5)"],
                tmp_path,
                1,
                to_file,
            )
            self.assertTrue(to_res.timed_out)
            self.assertEqual(to_res.returncode, 124)

            # Missing executable returns not_found=True
            miss_file = tmp_path / "missing.ndjson"
            miss_res = run_command_to_file(
                ["vericrate-nonexistent-exe-99182"],
                tmp_path,
                10,
                miss_file,
            )
            self.assertTrue(miss_res.not_found)
            self.assertEqual(miss_res.returncode, 127)

            # Partial bytes written before crash MUST NOT be misclassified as missing leanexport
            def partial_crash_to_file(cmd: list[str], cwd: Path, timeout_sec: int, dst: Path) -> CommandResult:
                dst.write_text('{"meta":{"format":{"version":"3.1.0"}}}\n', encoding="utf-8")
                return CommandResult(cmd, 255, "", "could not execute external process 'leanexport'\n")

            st_crash, _, f_crash = run_export_replay(
                tmp_path,
                exec_cmd=lambda cmd, cwd, t: CommandResult(cmd, 127, "", "not found", not_found=True),
                exec_cmd_to_file=partial_crash_to_file,
                record_command=_record_command,
                is_missing_exe=_is_missing_lake_executable,
                is_unknown_opt=_is_unknown_option_error,
                export_modules=["M"],
                export_theorems=["M.t1"],
                timeout_sec=10,
            )
            self.assertEqual(st_crash, "failed", f_crash)
            self.assertIn("lean4checker_failed", {f["code"] for f in f_crash})

    def test_windows_localized_lake_env_error_code_2_missing_executable_and_fail_closed(self) -> None:
        # Localized Win32 ERROR_FILE_NOT_FOUND from `lake env <missing-exe>` must be detected as missing exe
        ko_missing = CommandResult(
            ["lake", "env", "lean4checker", "Tier2Showcase.Proof"],
            1,
            "",
            "error: 지정된 파일을 찾을 수 없습니다. (error code: 2)\n",
        )
        en_missing = CommandResult(
            ["lake", "env", "lean4checker", "Tier2Showcase.Proof"],
            1,
            "",
            "error: The system cannot find the file specified. (error code: 2)\n",
        )
        self.assertTrue(_is_missing_lake_executable(ko_missing, exe_name="lean4checker"))
        self.assertTrue(_is_missing_lake_executable(en_missing, exe_name="lean4checker"))
        self.assertFalse(_is_missing_lake_executable(ko_missing, exe_name="leanexport"))

        # Must FAIL CLOSED (False) when `file:` is present, stdout is non-empty, `uncaught exception:` appears,
        # an `.olean`/`.ndjson` path is mentioned, or command is not `lake env`
        for non_missing in (
            CommandResult(
                ["lake", "env", "lean4checker", "M"],
                1,
                "",
                "error: The system cannot find the file specified. (error code: 2, file: foo.ndjson)\n",
            ),
            CommandResult(
                ["lake", "env", "lean4checker", "M"],
                1,
                "partial stdout\n",
                "error: The system cannot find the file specified. (error code: 2)\n",
            ),
            CommandResult(
                ["lake", "env", "lean4checker", "M"],
                1,
                "",
                "uncaught exception: The system cannot find the file specified. (error code: 2)\n",
            ),
            CommandResult(
                ["lake", "exe", "lean4checker", "M"],
                1,
                "",
                "error: The system cannot find the file specified. (error code: 2)\n",
            ),
            CommandResult(
                ["lake", "env", "lean4checker", "M"],
                1,
                "",
                "error: M.olean missing (error code: 2)\n",
            ),
        ):
            self.assertFalse(
                _is_missing_lake_executable(non_missing, exe_name="lean4checker"),
                f"Must fail closed on {non_missing}",
            )

        # Full path to lake.exe and Windows/POSIX exe paths in cmd[2] match; non-.exe suffix & crash fail closed
        self.assertTrue(
            _is_missing_lake_executable(
                CommandResult(
                    [r"C:\elan\bin\lake.exe", "env", "lean4checker", "M"],
                    1,
                    "",
                    "error: The system cannot find the file specified. (error code: 2)\n",
                ),
                exe_name="lean4checker",
            )
        )
        self.assertTrue(
            _is_missing_lake_executable(
                CommandResult(
                    [r"C:\elan\bin\lake.exe", "env", r"C:\elan\bin\lean4checker.exe", "M"],
                    1,
                    "",
                    "error: The system cannot find the file specified. (error code: 2)\n",
                ),
                exe_name="lean4checker",
            )
        )
        self.assertFalse(
            _is_missing_lake_executable(
                CommandResult(
                    ["lake", "env", "lean4checker.sh", "M"],
                    1,
                    "",
                    "error: The system cannot find the file specified. (error code: 2)\n",
                ),
                exe_name="lean4checker",
            )
        )
        self.assertFalse(
            _is_missing_lake_executable(
                CommandResult(
                    ["lake", "env", "lean4checker", "M"],
                    139,
                    "",
                    "error: The system cannot find the file specified. (error code: 2)\n",
                ),
                exe_name="lean4checker",
            )
        )

    def test_zero_theorem_repos_never_run_unscoped_leanexport_or_legacy_olean_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            # Both 0-dep AND Mathlib-dep repos with 0 public theorems must fail closed with
            # `no_theorems_audited` without dumping Lean `Init` via unscoped `leanexport` and
            # without falling through to legacy `.olean` `leanchecker` (#17082 / #16690).
            for label, with_deps in (("zero_dep", False), ("mathlib_dep", True)):
                with self.subTest(case=label):
                    repo = Path(tmp) / f"zero-thm-{label}"
                    repo.mkdir()
                    (repo / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n", encoding="utf-8")
                    if with_deps:
                        (repo / "lakefile.toml").write_text(
                            'name = "z"\n[[require]]\nname = "mathlib"\ngit = "https://example.invalid/m"\nrev = "v4.36.0"\n',
                            encoding="utf-8",
                        )
                        (repo / "lake-manifest.json").write_text(
                            json.dumps({"version": "1.3.0", "packages": [{"name": "mathlib", "type": "git", "rev": "a" * 40}]}),
                            encoding="utf-8",
                        )
                    else:
                        (repo / "lakefile.toml").write_text('name = "z"\n', encoding="utf-8")
                    (repo / "OnlyDefs.lean").write_text("def x : Nat := 1\n", encoding="utf-8")

                    seen: list[list[str]] = []

                    def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                        seen.append(list(cmd))
                        if cmd[:2] == ["lake", "build"]:
                            return CommandResult(cmd, 0, "ok", "")
                        if cmd[:3] == ["lake", "exe", "lean4checker"]:
                            return CommandResult(cmd, 1, "", "unknown executable lean4checker")
                        if cmd[:3] == ["lake", "env", "lean4checker"]:
                            return CommandResult(cmd, 255, "", "could not execute external process 'lean4checker'\n")
                        if cmd[:3] in (["lake", "env", "leanexport"], ["lake", "env", "leanchecker"]):
                            raise AssertionError(f"Must not invoke {cmd} when zero public theorems exist")
                        return CommandResult(cmd, 127, "", "not found", not_found=True)

                    res = check_lean_kernel(repo, runner=mock_runner, require_lean4checker=True, oidc_env={})
                    self.assertFalse(res["ok"])
                    codes = {f["code"] for f in res["findings"]}
                    self.assertIn("no_theorems_audited", codes)
                    self.assertIn("lean4checker_required_unavailable", codes)
                    self.assertFalse(
                        any(c[:3] in (["lake", "env", "leanexport"], ["lake", "env", "leanchecker"]) for c in seen),
                        seen,
                    )

    def test_strict_ndjson_validator_panic_checker_multibatch_unlink_and_guillemet_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)

            # 1. Spaced JSON `"in"` with embedded `"ie":` literal AND `"ie"` `"strVal"` containing `"thm"` MUST succeed
            spaced = tdir / "spaced.ndjson"
            spaced.write_text(
                '{"meta": {"format": {"version": "3.2.0"}}}\n'
                '{"in" : 1, "str" : {"pre" : 0, "str" : "Foo"}}\n'
                '{"in" : 2, "str" : {"pre" : 1, "str" : "bar\\"ie\\":baz"}}\n'
                '{"ie": 0, "strVal": "{\\"thm\\": 1}"}\n'
                '{"thm" : {"all": [2], "levelParams": [], "name": 2, "type": 0, "value": 0}}\n',
                encoding="utf-8",
            )
            ok_sp, err_sp, cnt_sp = validate_ndjson_export(spaced, expected_theorems=['Foo.bar"ie":baz'])
            self.assertTrue(ok_sp, err_sp)
            self.assertEqual(cnt_sp, 1)

            # 2. Malformed / fail-closed NDJSON cases matching LeanExport.Parse invariants
            bad_cases: list[tuple[str, bytes, str]] = [
                ("leading_blank_line", b'\n{"meta":{}}\n{"in":1,"str":{"pre":0,"str":"A"}}\n{"thm":{"name":1}}\n', "blank"),
                ("non_dict_meta", b'{"meta":null}\n{"in":1,"str":{"pre":0,"str":"A"}}\n{"thm":{"name":1}}\n', "meta"),
                ("invalid_utf8", b'{"meta":{}}\n\xff\xfe\n', "utf-8"),
                ("truncated_ie", b'{"meta":{}}\n{"ie":0,"sort":0\n{"in":1,"str":{"pre":0,"str":"A"}}\n{"thm":{"name":1}}\n', "parse error"),
                ("zero_in_idx", b'{"meta":{}}\n{"in":0,"str":{"pre":0,"str":"A"}}\n{"thm":{"name":0}}\n', "invalid name index"),
                ("dup_in_idx", b'{"meta":{}}\n{"in":1,"str":{"pre":0,"str":"A"}}\n{"in":1,"str":{"pre":0,"str":"B"}}\n{"thm":{"name":1}}\n', "duplicate name index"),
                ("empty_inductive", b'{"meta":{}}\n{"inductive":{"types":[],"ctors":[],"recs":[]}}\n', "empty `types`"),
                ("unknown_decl_name_idx", b'{"meta":{}}\n{"thm":{"name":999}}\n', "unknown name index"),
                ("unrecognized_record", b'{"meta":{}}\n{"bogus":1}\n', "unrecognized record"),
            ]
            for label, raw_bytes, expected_sub in bad_cases:
                with self.subTest(bad_ndjson=label):
                    bp = tdir / f"{label}.ndjson"
                    bp.write_bytes(raw_bytes)
                    ok_b, err_b, _ = validate_ndjson_export(bp, expected_theorems=[])
                    self.assertFalse(ok_b, f"{label} must fail closed")
                    self.assertIn(expected_sub, str(err_b).lower())

            # 3. `INTERNAL PANIC:` detection + `leanchecker --from-export` exit-0 panic fails closed
            self.assertTrue(has_lean_panic(CommandResult(["x"], 0, "", "INTERNAL PANIC: out of memory\n")))
            self.assertTrue(has_lean_panic(CommandResult(["x"], 0, "", "error: PANIC at Foo: bad\n")))
            self.assertFalse(has_lean_panic(CommandResult(["x"], 0, "", "note: do not panic at runtime\n")))
            self.assertTrue(
                has_lean_panic(CommandResult(["x"], 0, "PANIC at Kernel.replay\n", ""), check_stdout=True)
            )

            def panic_checker_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:3] == ["lake", "env", "leanexport"]:
                    sep = cmd.index("--")
                    return CommandResult(cmd, 0, _build_ndjson_export(cmd[sep + 1 :]), "")
                if cmd[:4] == ["lake", "env", "leanchecker", "--from-export"]:
                    return CommandResult(cmd, 0, "Lean default kernel accepts the solution\n", "INTERNAL PANIC: bug\n")
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            st_p, _, f_p = run_export_replay(
                tdir,
                exec_cmd=panic_checker_runner,
                exec_cmd_to_file=None,
                record_command=_record_command,
                is_missing_exe=_is_missing_lake_executable,
                is_unknown_opt=_is_unknown_option_error,
                export_modules=["M"],
                export_theorems=["M.t1"],
                timeout_sec=10,
            )
            self.assertEqual(st_p, "failed")
            self.assertTrue(any("panic" in f["message"].lower() for f in f_p), f_p)

            # 4. Multi-batch immediate unlink + absolute resolved export path (never starts with `-`)
            seen_export_paths: list[Path] = []
            batch0_gone_before_batch1 = False

            def multi_batch_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                nonlocal batch0_gone_before_batch1
                if cmd[:3] == ["lake", "env", "leanexport"]:
                    if len(seen_export_paths) == 1 and not seen_export_paths[0].exists():
                        batch0_gone_before_batch1 = True
                    sep = cmd.index("--")
                    return CommandResult(cmd, 0, _build_ndjson_export(cmd[sep + 1 :]), "")
                if cmd[:4] == ["lake", "env", "leanchecker", "--from-export"]:
                    ep = Path(cmd[4])
                    self.assertTrue(ep.is_absolute(), f"export path must be absolute: {ep}")
                    self.assertFalse(str(ep).startswith("-"))
                    seen_export_paths.append(ep)
                    return CommandResult(cmd, 0, "Lean default kernel accepts the solution\n", "")
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            with mock.patch(
                "vericrate_cli.lean_export_replay.chunk_theorems_for_cli",
                return_value=[["M.t1"], ["M.t2"]],
            ):
                st_mb, _, f_mb = run_export_replay(
                    tdir,
                    exec_cmd=multi_batch_runner,
                    exec_cmd_to_file=None,
                    record_command=_record_command,
                    is_missing_exe=_is_missing_lake_executable,
                    is_unknown_opt=_is_unknown_option_error,
                    export_modules=["M"],
                    export_theorems=["M.t1", "M.t2"],
                    timeout_sec=10,
                )
            self.assertEqual(st_mb, "passed", f_mb)
            self.assertTrue(batch0_gone_before_batch1, "Batch 0 .ndjson must be unlinked before batch 1 runs")
            self.assertTrue(all(not p.exists() for p in seen_export_paths))

            # 5. Pre-v4.35 `leanchecker` guillemet-formatted path `«export-0».ndjson`
            ep_guil = tdir / "export-0.ndjson"
            self.assertTrue(
                is_unsupported_from_export_error(
                    CommandResult(["lake", "env", "leanchecker"], 1, "", "Could not find any oleans for: «export-0».ndjson\n"),
                    export_path=ep_guil,
                    is_unknown_opt=_is_unknown_option_error,
                )
            )

    def test_process_tree_timeout_terminates_grandchild_promptly_without_file_lock(self) -> None:
        parent_code = (
            "import subprocess, sys; "
            "p = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(20)']); "
            "p.wait()"
        )
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            out_file = tmp_path / "grandchild.ndjson"

            t0 = time.monotonic()
            res_file = run_command_to_file([sys.executable, "-c", parent_code], tmp_path, 1, out_file)
            dt_file = time.monotonic() - t0
            self.assertTrue(res_file.timed_out)
            self.assertEqual(res_file.returncode, 124)
            self.assertLess(dt_file, 10.0, f"run_command_to_file hung waiting for grandchild ({dt_file:.2f}s)")

            t1 = time.monotonic()
            res_cap = default_command_runner([sys.executable, "-c", parent_code], tmp_path, 1)
            dt_cap = time.monotonic() - t1
            self.assertTrue(res_cap.timed_out)
            self.assertEqual(res_cap.returncode, 124)
            self.assertLess(dt_cap, 10.0, f"default_command_runner hung waiting for grandchild ({dt_cap:.2f}s)")

    def test_guillemet_absolute_export_paths_posix_and_windows_with_parent_dots(self) -> None:
        cases: list[tuple[str, PurePosixPath | PureWindowsPath, str, bool]] = [
            (
                "posix_abs_guillemet",
                PurePosixPath("/tmp/vericrate-leanexport-abc123/export-0.ndjson"),
                "Could not find any oleans for: «/tmp/vericrate-leanexport-abc123/export-0».ndjson\n",
                True,
            ),
            (
                "posix_abs_parent_dot_guillemet",
                PurePosixPath("/tmp/user.v1/vericrate-leanexport-abc123/export-0.ndjson"),
                "Could not find any oleans for: «/tmp/user».«v1/vericrate-leanexport-abc123/export-0».ndjson\n",
                True,
            ),
            (
                "posix_resolve_module_guillemet",
                PurePosixPath("/tmp/vericrate-leanexport-abc123/export-0.ndjson"),
                "Could not resolve module: «/tmp/vericrate-leanexport-abc123/export-0».ndjson\n",
                True,
            ),
            (
                "windows_abs_guillemet",
                PureWindowsPath(r"C:\Users\alice\AppData\Local\Temp\vericrate-leanexport-abc\export-0.ndjson"),
                "Could not find any oleans for: «C:\\Users\\alice\\AppData\\Local\\Temp\\vericrate-leanexport-abc\\export-0».ndjson\n",
                True,
            ),
            (
                "windows_abs_parent_dot_guillemet",
                PureWindowsPath(r"C:\Users\alice.smith\AppData\Local\Temp\vericrate-leanexport-abc\export-0.ndjson"),
                "Could not find any oleans for: «C:\\Users\\alice».«smith\\AppData\\Local\\Temp\\vericrate-leanexport-abc\\export-0».ndjson\n",
                True,
            ),
            (
                "posix_dotted_stem_guillemet",
                PurePosixPath("/tmp/vericrate-leanexport-abc123/export.0.ndjson"),
                "Could not find any oleans for: «/tmp/vericrate-leanexport-abc123/export».«0».ndjson\n",
                True,
            ),
            (
                "panic_with_unknown_option_must_not_fallback",
                PurePosixPath("/tmp/vericrate-leanexport-abc123/export-0.ndjson"),
                "PANIC at LeanChecker.main: unknown option\n",
                False,
            ),
            (
                "unrelated_module_must_not_match",
                PurePosixPath("/tmp/vericrate-leanexport-abc123/export-0.ndjson"),
                "Could not find any oleans for: TwoCnfAmo.Model\n",
                False,
            ),
        ]
        for label, export_path, stderr_text, expected in cases:
            with self.subTest(case=label):
                got = is_unsupported_from_export_error(
                    CommandResult(["lake", "env", "leanchecker", "--from-export", str(export_path)], 1, "", stderr_text),
                    export_path=export_path,
                    is_unknown_opt=_is_unknown_option_error,
                )
                self.assertEqual(got, expected, f"{label}: stderr={stderr_text!r}")

        # End-to-end `run_export_replay` cleanly returns `"unavailable"` when pre-v4.35 `leanchecker`
        # guillemet-formats the resolved absolute export path (with parent directory dot segments).
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)

            def guillemet_pre435_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:3] == ["lake", "env", "leanexport"]:
                    sep = cmd.index("--")
                    return CommandResult(cmd, 0, _build_ndjson_export(cmd[sep + 1 :]), "")
                if cmd[:4] == ["lake", "env", "leanchecker", "--from-export"]:
                    raw_p = cmd[4]
                    parts = raw_p.split(".")
                    formatted = ".".join(
                        p if p.isidentifier() else f"«{p}»" for p in parts
                    )
                    return CommandResult(cmd, 1, "", f"Could not find any oleans for: {formatted}\n")
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            st_g, cmds_g, findings_g = run_export_replay(
                tdir,
                exec_cmd=guillemet_pre435_runner,
                exec_cmd_to_file=None,
                record_command=_record_command,
                is_missing_exe=_is_missing_lake_executable,
                is_unknown_opt=_is_unknown_option_error,
                export_modules=["M"],
                export_theorems=["M.t1"],
                timeout_sec=10,
            )
            self.assertEqual(st_g, "unavailable")
            self.assertEqual(cmds_g, [])
            self.assertEqual(findings_g, [])

    def test_posix_zombie_leader_terminate_process_tree_kills_pgroup_before_poll(self) -> None:
        # 1. Zombie leader (returncode is None, poll() returns 0): must call os.killpg BEFORE poll()
        events: list[tuple[str, int | None]] = []

        class ZombieProc:
            pid = 4242
            returncode: int | None = None

            def poll(self) -> int | None:
                events.append(("poll", self.pid))
                self.returncode = 0
                return 0

            def kill(self) -> None:
                events.append(("kill", self.pid))

        def fake_killpg(pgid: int, sig: int) -> None:
            events.append(("killpg", pgid))

        with (
            mock.patch.object(lean_export_replay.os, "name", "posix"),
            mock.patch.object(lean_export_replay.os, "killpg", fake_killpg, create=True),
            mock.patch.object(lean_export_replay.signal, "SIGKILL", 9, create=True),
        ):
            _terminate_process_tree(ZombieProc())  # type: ignore[arg-type]
        self.assertEqual(events, [("killpg", 4242), ("poll", 4242)])

        # 2. Still-alive leader (poll() returns None): calls killpg, then poll, then proc.kill()
        events_alive: list[tuple[str, int | None]] = []

        class AliveProc:
            pid = 5151
            returncode: int | None = None

            def poll(self) -> int | None:
                events_alive.append(("poll", self.pid))
                return None

            def kill(self) -> None:
                events_alive.append(("kill", self.pid))

        with (
            mock.patch.object(lean_export_replay.os, "name", "posix"),
            mock.patch.object(
                lean_export_replay.os,
                "killpg",
                lambda pgid, sig: events_alive.append(("killpg", pgid)),
                create=True,
            ),
            mock.patch.object(lean_export_replay.signal, "SIGKILL", 9, create=True),
        ):
            _terminate_process_tree(AliveProc())  # type: ignore[arg-type]
        self.assertEqual(events_alive, [("killpg", 5151), ("poll", 5151), ("kill", 5151)])

        # 3. Already reaped leader (returncode is not None): skips killpg to avoid recycled-PID hazard
        events_reaped: list[tuple[str, int | None]] = []

        class ReapedProc:
            pid = 6161
            returncode: int | None = 0

            def poll(self) -> int | None:
                events_reaped.append(("poll", self.pid))
                return 0

            def kill(self) -> None:
                events_reaped.append(("kill", self.pid))

        with (
            mock.patch.object(lean_export_replay.os, "name", "posix"),
            mock.patch.object(
                lean_export_replay.os,
                "killpg",
                lambda pgid, sig: events_reaped.append(("killpg", pgid)),
                create=True,
            ),
            mock.patch.object(lean_export_replay.signal, "SIGKILL", 9, create=True),
        ):
            _terminate_process_tree(ReapedProc())  # type: ignore[arg-type]
        self.assertEqual(events_reaped, [])

    def test_exit_zero_lean_panic_fails_closed_on_step_a_and_step_c(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_multi_module_mathlib_repo(Path(tmp))
            panic_cases = [
                ("step_a_exe_stderr_panic", "step_a_exe", "", "PANIC at Lean4Checker.main: corrupt env\n"),
                ("step_a_exe_stdout_internal_panic", "step_a_exe", "INTERNAL PANIC: unexpected state\n", ""),
                ("step_a_env_stderr_panic", "step_a_env", "", "PANIC at Lean4Checker.env: corrupt env\n"),
                ("step_c_stderr_panic", "step_c", "", "PANIC at Lean.Environment.replay: missing decl\n"),
                ("step_c_stdout_internal_panic", "step_c", "INTERNAL PANIC: out of memory\n", ""),
            ]
            for label, target_step, panic_stdout, panic_stderr in panic_cases:
                with self.subTest(case=label):
                    step_b_or_c_called = False

                    def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                        nonlocal step_b_or_c_called
                        if cmd == ["lake", "build", "TwoCnfAmo"]:
                            return CommandResult(cmd, 0, "ok", "")
                        if cmd[:3] == ["lake", "exe", "lean4checker"]:
                            if target_step == "step_a_exe":
                                return CommandResult(cmd, 0, panic_stdout, panic_stderr)
                            return CommandResult(cmd, 1, "", "unknown executable lean4checker")
                        if cmd[:3] == ["lake", "env", "lean4checker"]:
                            if target_step == "step_a_env":
                                return CommandResult(cmd, 0, panic_stdout, panic_stderr)
                            return CommandResult(cmd, 255, "", "could not execute external process 'lean4checker'\n")
                        if cmd[:3] == ["lake", "env", "leanexport"]:
                            if target_step.startswith("step_a"):
                                step_b_or_c_called = True
                            return CommandResult(cmd, 255, "", "could not execute external process 'leanexport'\n")
                        if cmd[:3] == ["lake", "env", "leanchecker"]:
                            if target_step.startswith("step_a"):
                                step_b_or_c_called = True
                                return CommandResult(cmd, 0, "must not fall back", "")
                            return CommandResult(cmd, 0, panic_stdout, panic_stderr)
                        if cmd[:3] == ["lake", "env", "lean"]:
                            return CommandResult(
                                cmd,
                                0,
                                "'TwoCnfAmo.main_summary' depends on axioms: [propext]\n"
                                "'TwoCnfAmo.model_ok' does not depend on any axioms\n"
                                "'TwoCnfAmo.pot_bound' does not depend on any axioms\n",
                                "",
                            )
                        return CommandResult(cmd, 127, "", "not found", not_found=True)

                    res = check_lean_kernel(
                        repo,
                        runner=mock_runner,
                        allow_meta_scripts=True,
                        require_lean4checker=True,
                        oidc_env={},
                    )
                    self.assertFalse(res["ok"], f"{label} must fail closed: {res}")
                    self.assertEqual(res["tier_reached"], 0)
                    self.assertFalse(res["metrics"]["transitive_fresh_replay"])
                    if target_step == "step_a_exe":
                        self.assertFalse(step_b_or_c_called, f"{label}: must not fall back after Step A panic")
                        self.assertEqual(res["metrics"]["lean4checker_mode"], "lake-exe-lean4checker")
                    elif target_step == "step_a_env":
                        self.assertFalse(step_b_or_c_called, f"{label}: must not fall back after Step A panic")
                        self.assertEqual(res["metrics"]["lean4checker_mode"], "lake-env-lean4checker")
                    else:
                        self.assertEqual(res["metrics"]["lean4checker_mode"], "lake-env-leanchecker")
                    fail_msgs = [f["message"] for f in res["findings"] if f["code"] == "lean4checker_failed"]
                    self.assertTrue(
                        any("panic" in m.lower() for m in fail_msgs),
                        f"{label}: expected panic hint in {fail_msgs}",
                    )

            # Synthetic exit-0 `not_found=True` must also fail closed on both Step A and Step C
            for nf_label, nf_step in (("step_a_synthetic_not_found", "step_a"), ("step_c_synthetic_not_found", "step_c")):
                with self.subTest(case=nf_label):
                    def nf_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                        if cmd[:3] == ["lake", "exe", "lean4checker"] and nf_step == "step_a":
                            return CommandResult(cmd, 0, "", "missing exe", not_found=True)
                        if cmd[:3] == ["lake", "env", "leanchecker"] and nf_step == "step_c":
                            return CommandResult(cmd, 0, "", "missing exe", not_found=True)
                        return CommandResult(cmd, 127, "", "not found", not_found=True)

                    outcome = run_lean4checker_replay(
                        repo,
                        exec_cmd=nf_runner,
                        record_command=_record_command,
                        is_missing_exe=_is_missing_lake_executable,
                        is_unknown_opt=_is_unknown_option_error,
                        valid_modules=["TwoCnfAmo"],
                        all_modules=["TwoCnfAmo"],
                        has_external_deps=False,
                        use_lean4checker=True,
                        require_lean4checker=True,
                        fresh_policy="auto",
                        timeout_sec=10,
                        can_run=True,
                        audited_theorems=["TwoCnfAmo.main_summary"],
                    )
                    self.assertFalse(outcome.passed, f"{nf_label} must fail closed")
                    self.assertTrue(outcome.failed)
                    self.assertTrue(
                        any("executable not found" in f["message"].lower() for f in outcome.findings),
                        outcome.findings,
                    )

    def test_run_command_to_file_rejects_symlink_and_defensive_not_found_and_posix_chunk_cap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            sym_path = tmp_path / "export-link.ndjson"

            # 1. Pre-existing symlink is rejected fail-closed BEFORE spawning any subprocess
            with (
                mock.patch.object(Path, "is_symlink", return_value=True),
                mock.patch.object(lean_export_replay.subprocess, "Popen") as popen_mock,
            ):
                with self.assertRaises(OSError) as ctx:
                    run_command_to_file([sys.executable, "-c", "print('hi')"], tmp_path, 10, sym_path)
                self.assertIn("symlink", str(ctx.exception).lower())
                popen_mock.assert_not_called()

                st_sym, _, f_sym = run_export_replay(
                    tmp_path,
                    exec_cmd=lambda cmd, cwd, t: CommandResult(cmd, 127, "", "not found", not_found=True),
                    exec_cmd_to_file=run_command_to_file,
                    record_command=_record_command,
                    is_missing_exe=_is_missing_lake_executable,
                    is_unknown_opt=_is_unknown_option_error,
                    export_modules=["M"],
                    export_theorems=["M.t1"],
                    timeout_sec=10,
                )
                self.assertEqual(st_sym, "failed")
                self.assertTrue(any("symlink" in f["message"].lower() for f in f_sym), f_sym)

            # 1b. Missing parent directory raises FileNotFoundError (NOT misclassified as `Command not found`)
            missing_parent_out = tmp_path / "no-such-subdir" / "export-0.ndjson"
            with self.assertRaises(FileNotFoundError):
                run_command_to_file([sys.executable, "-c", "print('hi')"], tmp_path, 10, missing_parent_out)

            # 1c. POSIX `O_NOFOLLOW` is passed atomically with 0o600 mode when available
            open_calls: list[tuple[Path, int, int]] = []
            real_open = os.open
            fake_nofollow = getattr(os, "O_NOFOLLOW", 0) or (1 << 30)

            def spy_open(path: Path, flags: int, mode: int = 0o777) -> int:
                open_calls.append((Path(path), flags, mode))
                real_flags = (flags & ~fake_nofollow) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
                return real_open(path, real_flags, mode)

            nofollow_file = tmp_path / "posix-nofollow.ndjson"
            with (
                mock.patch.object(lean_export_replay.os, "O_NOFOLLOW", fake_nofollow, create=True),
                mock.patch.object(lean_export_replay.os, "open", side_effect=spy_open),
            ):
                nf_res = run_command_to_file(
                    [sys.executable, "-c", "import sys; sys.stdout.write('ok')"],
                    tmp_path,
                    10,
                    nofollow_file,
                )
            self.assertEqual(nf_res.returncode, 0)
            self.assertEqual(nofollow_file.read_text(encoding="utf-8"), "ok")
            self.assertEqual(len(open_calls), 1)
            self.assertEqual(open_calls[0][1] & fake_nofollow, fake_nofollow)
            self.assertEqual(open_calls[0][2], 0o600)

            # 2. Defensive `check_res.not_found` fails closed on batch_idx > 0 even with synthetic returncode 0
            batch_counter = 0

            def batch1_not_found_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                nonlocal batch_counter
                if cmd[:3] == ["lake", "env", "leanexport"]:
                    sep = cmd.index("--")
                    return CommandResult(cmd, 0, _build_ndjson_export(cmd[sep + 1 :]), "")
                if cmd[:4] == ["lake", "env", "leanchecker", "--from-export"]:
                    batch_counter += 1
                    if batch_counter == 1:
                        return CommandResult(cmd, 0, "Lean default kernel accepts the solution\n", "")
                    return CommandResult(cmd, 0, "", "missing checker", not_found=True)
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            with mock.patch(
                "vericrate_cli.lean_export_replay.chunk_theorems_for_cli",
                return_value=[["M.t1"], ["M.t2"]],
            ):
                st_nf, _, f_nf = run_export_replay(
                    tmp_path,
                    exec_cmd=batch1_not_found_runner,
                    exec_cmd_to_file=None,
                    record_command=_record_command,
                    is_missing_exe=_is_missing_lake_executable,
                    is_unknown_opt=_is_unknown_option_error,
                    export_modules=["M"],
                    export_theorems=["M.t1", "M.t2"],
                    timeout_sec=10,
                )
            self.assertEqual(st_nf, "failed")
            self.assertTrue(any(f["code"] == "lean4checker_failed" for f in f_nf), f_nf)

            # 3. POSIX default CLI chunk cap (128_000 chars) splits ~150 KB theorem list safely
            many_theorems = [f"LongNamespace.SubModule.theorem_{i:04d}_name_padding" for i in range(3200)]
            with mock.patch.object(lean_export_replay.os, "name", "posix"):
                posix_chunks = chunk_theorems_for_cli(["lake", "env", "leanexport", "M"], many_theorems)
            self.assertGreater(len(posix_chunks), 1)
            self.assertEqual([t for c in posix_chunks for t in c], many_theorems)
            for chunk in posix_chunks:
                cmd_len = sum(len(a) + 1 for a in ["lake", "env", "leanexport", "M", *chunk]) + 4
                self.assertLessEqual(cmd_len, 128_000)

    def test_ndjson_dual_axiom_verification_and_adversarial_bypass_vectors(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)

            # 1. Layer 1 direct NDJSON adversarial bypass vectors
            meta_line = '{"meta":{"format":{"version":"3.1.0"}}}'
            base_thm_lines = (
                '{"in":1,"str":{"pre":0,"str":"Demo"}}\n'
                '{"in":2,"str":{"pre":1,"str":"ok_thm"}}\n'
                '{"thm":{"all":[2],"levelParams":[],"name":2,"type":0,"value":0}}\n'
            )

            adversarial_cases: list[tuple[str, str, list[str], str]] = [
                (
                    "unicode_escape_axiom_bypasses_fast_skip",
                    meta_line + "\n" + base_thm_lines + '{"in":3,"str":{"pre":0,"str":"sorryAx"}}\n{"\\u0061xiom":{"isUnsafe":false,"name":3,"type":0}}\n',
                    ["Demo.ok_thm"],
                    "disallowed axiom",
                ),
                (
                    "unicode_escape_shadowed_in_ie_line",
                    meta_line + "\n" + base_thm_lines + '{"in":3,"str":{"pre":0,"str":"sorryAx"}}\n{"ie":0,"\\u0061xiom":{"isUnsafe":false,"name":3,"type":0}}\n',
                    ["Demo.ok_thm"],
                    "cardinality",
                ),
                (
                    "multi_key_ie_and_axiom_shadowing",
                    meta_line + "\n" + base_thm_lines + '{"in":3,"str":{"pre":0,"str":"sorryAx"}}\n{"ie":0,"axiom":{"isUnsafe":false,"name":3,"type":0}}\n',
                    ["Demo.ok_thm"],
                    "cardinality",
                ),
                (
                    "multi_key_thm_and_axiom_shadowing",
                    meta_line + "\n" + base_thm_lines + '{"in":3,"str":{"pre":0,"str":"sorryAx"}}\n{"thm":{"name":2},"axiom":{"isUnsafe":false,"name":3}}\n',
                    ["Demo.ok_thm"],
                    "exactly 1 key",
                ),
                (
                    "extra_key_on_line1_meta",
                    '{"meta":{"format":{"version":"3.1.0"}},"axiom":{"isUnsafe":false,"name":1}}\n' + base_thm_lines,
                    ["Demo.ok_thm"],
                    "single `meta`",
                ),
                (
                    "duplicate_meta_line",
                    meta_line + "\n" + meta_line + "\n" + base_thm_lines,
                    ["Demo.ok_thm"],
                    "duplicate `meta`",
                ),
                (
                    "duplicate_json_key_top_level",
                    meta_line + "\n" + base_thm_lines + '{"in":3,"str":{"pre":0,"str":"propext"}}\n{"in":4,"str":{"pre":0,"str":"sorryAx"}}\n{"axiom":{"isUnsafe":false,"name":4},"axiom":{"isUnsafe":false,"name":3}}\n',
                    ["Demo.ok_thm"],
                    "duplicate json object key",
                ),
                (
                    "duplicate_json_key_nested",
                    meta_line + "\n" + '{"in":1,"str":{"pre":0,"str":"Demo"}}\n{"in":2,"str":{"pre":1,"str":"ok_thm"}}\n{"thm":{"name":1,"name":2}}\n',
                    ["Demo.ok_thm"],
                    "duplicate json object key",
                ),
                (
                    "duplicate_declaration_name",
                    meta_line + "\n" + base_thm_lines + '{"thm":{"all":[2],"levelParams":[],"name":2,"type":0,"value":0}}\n',
                    ["Demo.ok_thm"],
                    "duplicate declaration name",
                ),
                (
                    "in_record_both_str_and_num",
                    meta_line + "\n" + '{"in":1,"str":{"pre":0,"str":"Demo"},"num":{"pre":0,"i":1}}\n',
                    [],
                    "invalid `in` record",
                ),
                (
                    "empty_str_segment_spoof_propext",
                    meta_line + "\n" + base_thm_lines + '{"in":3,"str":{"pre":0,"str":""}}\n{"in":4,"str":{"pre":3,"str":"propext"}}\n{"axiom":{"isUnsafe":false,"name":4,"type":0}}\n',
                    ["Demo.ok_thm"],
                    "malformed `in` name",
                ),
                (
                    "dot_in_segment_spoof_classical_choice",
                    meta_line + "\n" + base_thm_lines + '{"in":3,"str":{"pre":0,"str":"Classical.choice"}}\n{"axiom":{"isUnsafe":false,"name":3,"type":0}}\n',
                    ["Demo.ok_thm"],
                    "disallowed axiom",
                ),
                (
                    "axiom_substituting_for_expected_theorem",
                    meta_line + "\n" + '{"in":1,"str":{"pre":0,"str":"propext"}}\n{"axiom":{"isUnsafe":false,"name":1,"type":0}}\n',
                    ["propext"],
                    "declared audited theorem(s) as `axiom`",
                ),
                (
                    "axiom_is_unsafe_true",
                    meta_line + "\n" + base_thm_lines + '{"in":3,"str":{"pre":0,"str":"propext"}}\n{"axiom":{"isUnsafe":true,"name":3,"type":0}}\n',
                    ["Demo.ok_thm"],
                    "isunsafe=false",
                ),
                (
                    "axiom_missing_is_unsafe",
                    meta_line + "\n" + base_thm_lines + '{"in":3,"str":{"pre":0,"str":"propext"}}\n{"axiom":{"name":3,"type":0}}\n',
                    ["Demo.ok_thm"],
                    "isunsafe=false",
                ),
                (
                    "axiom_non_bool_is_unsafe",
                    meta_line + "\n" + base_thm_lines + '{"in":3,"str":{"pre":0,"str":"propext"}}\n{"axiom":{"isUnsafe":0,"name":3,"type":0}}\n',
                    ["Demo.ok_thm"],
                    "isunsafe=false",
                ),
                (
                    "def_is_unsafe_true",
                    meta_line + "\n" + base_thm_lines + '{"in":3,"str":{"pre":0,"str":"badDef"}}\n{"def":{"isUnsafe":true,"name":3,"type":0}}\n',
                    ["Demo.ok_thm"],
                    "isunsafe",
                ),
                (
                    "opaque_safety_unsafe",
                    meta_line + "\n" + base_thm_lines + '{"in":3,"str":{"pre":0,"str":"badOp"}}\n{"opaque":{"safety":"unsafe","name":3,"type":0}}\n',
                    ["Demo.ok_thm"],
                    "safety",
                ),
                (
                    "inductive_ctor_is_unsafe_true",
                    meta_line + "\n" + base_thm_lines + '{"in":3,"str":{"pre":0,"str":"BadInd"}}\n{"in":4,"str":{"pre":3,"str":"mk"}}\n{"inductive":{"types":[{"name":3,"type":0}],"ctors":[{"name":4,"isUnsafe":true}],"recs":[]}}\n',
                    ["Demo.ok_thm"],
                    "isunsafe",
                ),
                (
                    "inductive_safety_non_str",
                    meta_line + "\n" + base_thm_lines + '{"in":3,"str":{"pre":0,"str":"BadInd"}}\n{"inductive":{"safety":123,"types":[{"name":3,"type":0}],"ctors":[],"recs":[]}}\n',
                    ["Demo.ok_thm"],
                    "safety",
                ),
            ]
            for label, payload, exp_thms, exp_sub in adversarial_cases:
                with self.subTest(bypass=label):
                    fp = tdir / f"{label}.ndjson"
                    fp.write_text(payload, encoding="utf-8")
                    out_ax: set[str] = set()
                    out_bad: set[str] = set()
                    ok, err, _ = validate_ndjson_export(
                        fp,
                        expected_theorems=exp_thms,
                        exported_axioms_out=out_ax,
                        disallowed_axioms_out=out_bad,
                    )
                    self.assertFalse(ok, f"{label} MUST fail closed")
                    self.assertIn(exp_sub, str(err).lower(), f"{label}: got {err!r}")

            # 2. Layer 1 + Layer 2 end-to-end: disallowed export axioms fail BEFORE leanchecker --from-export
            repo = _create_multi_module_mathlib_repo(tdir)
            for bad_ax in ("sorryAx", "Lean.ofReduceBool", "Lean.trustCompiler", "Evil.customAxiom"):
                with self.subTest(disallowed_ax=bad_ax):
                    checker_called = False

                    def bad_ax_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                        nonlocal checker_called
                        if cmd == ["lake", "build", "TwoCnfAmo"]:
                            return CommandResult(cmd, 0, "ok", "")
                        if cmd[:3] == ["lake", "exe", "lean4checker"]:
                            return CommandResult(cmd, 1, "", "unknown executable lean4checker")
                        if cmd[:3] == ["lake", "env", "lean4checker"]:
                            return CommandResult(cmd, 255, "", "could not execute external process 'lean4checker'\n")
                        if cmd[:3] == ["lake", "env", "leanexport"]:
                            sep = cmd.index("--")
                            return CommandResult(
                                cmd,
                                0,
                                _build_ndjson_export(cmd[sep + 1 :], axioms=["propext", bad_ax]),
                                "",
                            )
                        if cmd[:4] == ["lake", "env", "leanchecker", "--from-export"]:
                            checker_called = True
                            return CommandResult(cmd, 0, "Lean default kernel accepts the solution\n", "")
                        if cmd[:3] == ["lake", "env", "lean"]:
                            return CommandResult(
                                cmd,
                                0,
                                "'TwoCnfAmo.main_summary' depends on axioms: [propext]\n"
                                "'TwoCnfAmo.model_ok' does not depend on any axioms\n"
                                "'TwoCnfAmo.pot_bound' does not depend on any axioms\n",
                                "",
                            )
                        return CommandResult(cmd, 127, "", "not found", not_found=True)

                    res = check_lean_kernel(repo, runner=bad_ax_runner, allow_meta_scripts=True, oidc_env={})
                    self.assertFalse(res["ok"])
                    self.assertFalse(checker_called, f"{bad_ax}: must fail closed BEFORE leanchecker --from-export")
                    self.assertEqual(res["checks"]["axiom_audit"], "fail")
                    self.assertIn("disallowed_export_axiom", {f["code"] for f in res["findings"]})
                    self.assertIn(bad_ax, {d["axiom"] for d in res["disallowed_axioms"]})
                    self.assertFalse(res["metrics"]["export_axiom_dual_verified"])

            # 3. `#print axioms` missing from export -> export_axiom_mismatch + axiom_audit == fail
            def missing_ax_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd == ["lake", "build", "TwoCnfAmo"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"]:
                    return CommandResult(cmd, 1, "", "unknown executable lean4checker")
                if cmd[:3] == ["lake", "env", "lean4checker"]:
                    return CommandResult(cmd, 255, "", "could not execute external process 'lean4checker'\n")
                if cmd[:3] == ["lake", "env", "leanexport"]:
                    sep = cmd.index("--")
                    return CommandResult(cmd, 0, _build_ndjson_export(cmd[sep + 1 :], axioms=[]), "")
                if cmd[:4] == ["lake", "env", "leanchecker", "--from-export"]:
                    return CommandResult(cmd, 0, "Lean default kernel accepts the solution\n", "")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(
                        cmd,
                        0,
                        "'TwoCnfAmo.main_summary' depends on axioms: [propext]\n"
                        "'TwoCnfAmo.model_ok' does not depend on any axioms\n"
                        "'TwoCnfAmo.pot_bound' does not depend on any axioms\n",
                        "",
                    )
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            res_miss = check_lean_kernel(repo, runner=missing_ax_runner, allow_meta_scripts=True, oidc_env={})
            self.assertFalse(res_miss["ok"])
            self.assertEqual(res_miss["checks"]["axiom_audit"], "fail")
            self.assertIn("export_axiom_mismatch", {f["code"] for f in res_miss["findings"]})
            self.assertFalse(res_miss["metrics"]["export_axiom_dual_verified"])

            # 4. Valid mutual-inductive / dependency extra standard axiom PASSES cleanly
            def extra_std_ax_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd == ["lake", "build", "TwoCnfAmo"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"]:
                    return CommandResult(cmd, 1, "", "unknown executable lean4checker")
                if cmd[:3] == ["lake", "env", "lean4checker"]:
                    return CommandResult(cmd, 255, "", "could not execute external process 'lean4checker'\n")
                if cmd[:3] == ["lake", "env", "leanexport"]:
                    sep = cmd.index("--")
                    return CommandResult(
                        cmd,
                        0,
                        _build_ndjson_export(cmd[sep + 1 :], axioms=["propext", "Classical.choice", "Quot.sound"]),
                        "",
                    )
                if cmd[:4] == ["lake", "env", "leanchecker", "--from-export"]:
                    return CommandResult(cmd, 0, "Lean default kernel accepts the solution\n", "")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(
                        cmd,
                        0,
                        "'TwoCnfAmo.main_summary' depends on axioms: [propext]\n"
                        "'TwoCnfAmo.model_ok' does not depend on any axioms\n"
                        "'TwoCnfAmo.pot_bound' does not depend on any axioms\n",
                        "",
                    )
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            res_extra = check_lean_kernel(repo, runner=extra_std_ax_runner, allow_meta_scripts=True, oidc_env={})
            self.assertTrue(res_extra["ok"], res_extra)
            self.assertEqual(res_extra["checks"]["axiom_audit"], "pass")
            self.assertEqual(res_extra["metrics"]["export_axioms"], ["Classical.choice", "Quot.sound", "propext"])
            self.assertEqual(res_extra["metrics"]["export_extra_standard_axioms"], ["Classical.choice", "Quot.sound"])
            self.assertTrue(res_extra["metrics"]["export_axiom_dual_verified"])

            # 5. Multi-batch early failure still populates exported_axioms_out & disallowed_axioms_out
            batch_seen_n = 0

            def multi_fail_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                nonlocal batch_seen_n
                if cmd[:3] == ["lake", "env", "leanexport"]:
                    batch_seen_n += 1
                    sep = cmd.index("--")
                    axs = ["propext"] if batch_seen_n == 1 else ["Classical.choice", "sorryAx"]
                    return CommandResult(cmd, 0, _build_ndjson_export(cmd[sep + 1 :], axioms=axs), "")
                if cmd[:4] == ["lake", "env", "leanchecker", "--from-export"]:
                    return CommandResult(cmd, 0, "Lean default kernel accepts the solution\n", "")
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            exp_out: set[str] = set()
            dis_out: set[str] = set()
            with mock.patch(
                "vericrate_cli.lean_export_replay.chunk_theorems_for_cli",
                return_value=[["M.t1"], ["M.t2"]],
            ):
                st_mf, _, f_mf = run_export_replay(
                    tdir,
                    exec_cmd=multi_fail_runner,
                    exec_cmd_to_file=None,
                    record_command=_record_command,
                    is_missing_exe=_is_missing_lake_executable,
                    is_unknown_opt=_is_unknown_option_error,
                    export_modules=["M"],
                    export_theorems=["M.t1", "M.t2"],
                    timeout_sec=10,
                    exported_axioms_out=exp_out,
                    disallowed_axioms_out=dis_out,
                )
            self.assertEqual(st_mf, "failed")
            self.assertIn("disallowed_export_axiom", {f["code"] for f in f_mf})
            self.assertEqual(exp_out, {"propext", "Classical.choice", "sorryAx"})
            self.assertEqual(dis_out, {"sorryAx"})

    def test_ndjson_strict_ie_il_parsing_dot_segment_thm_spoof_and_unsafe_axiom_audit_propagation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            meta_line = '{"meta":{"format":{"version":"3.1.0"}}}\n'
            base_thm = (
                '{"in":1,"str":{"pre":0,"str":"Demo"}}\n'
                '{"in":2,"str":{"pre":1,"str":"t"}}\n'
                '{"thm":{"all":[2],"levelParams":[],"name":2,"type":0,"value":0}}\n'
            )

            # 1. Pure ie/il bypass vectors that previously slipped past substring fast-skip MUST fail closed
            strict_ie_il_cases: list[tuple[str, str, list[str], str]] = [
                ("mixed_ie_and_il", meta_line + base_thm + '{"ie":1,"il":2}\n', ["Demo.t"], "cardinality"),
                ("dup_top_ie_key", meta_line + base_thm + '{"ie":1,"ie":2}\n', ["Demo.t"], "duplicate json object key"),
                ("nested_dup_in_ie", meta_line + base_thm + '{"ie":1,"app":{"fn":0,"fn":1}}\n', ["Demo.t"], "duplicate json object key"),
                ("ie_three_keys", meta_line + base_thm + '{"ie":1,"bvar":0,"extra":99}\n', ["Demo.t"], "cardinality"),
                ("ie_negative_idx", meta_line + base_thm + '{"ie":-1,"bvar":0}\n', ["Demo.t"], "invalid `ie` index"),
                ("ie_bool_idx", meta_line + base_thm + '{"ie":true,"bvar":0}\n', ["Demo.t"], "invalid `ie` index"),
                ("unknown_key_with_ie_value", meta_line + base_thm + '{"unknown_decl":"ie"}\n', ["Demo.t"], "unrecognized record"),
                ("malformed_json_with_ie", meta_line + base_thm + '{"ie":1,"bvar":0} GARBAGE {"ie":2}\n', ["Demo.t"], "parse error"),
                (
                    "dot_segment_spoofs_expected_theorem",
                    meta_line + '{"in":1,"str":{"pre":0,"str":"Demo.t"}}\n{"thm":{"all":[1],"levelParams":[],"name":1,"type":0,"value":0}}\n',
                    ["Demo.t"],
                    "missing audited theorem",
                ),
                (
                    "thm_with_is_unsafe_true",
                    meta_line + '{"in":1,"str":{"pre":0,"str":"Demo"}}\n{"in":2,"str":{"pre":1,"str":"t"}}\n{"thm":{"all":[2],"isUnsafe":true,"levelParams":[],"name":2,"type":0,"value":0}}\n',
                    ["Demo.t"],
                    "isunsafe",
                ),
                (
                    "axiom_with_safety_unsafe",
                    meta_line + base_thm + '{"in":3,"str":{"pre":0,"str":"propext"}}\n{"axiom":{"isUnsafe":false,"safety":"unsafe","levelParams":[],"name":3,"type":0}}\n',
                    ["Demo.t"],
                    "safety",
                ),
            ]
            for label, payload, exp_thms, exp_sub in strict_ie_il_cases:
                with self.subTest(strict_ndjson=label):
                    fp = tdir / f"{label}.ndjson"
                    fp.write_text(payload, encoding="utf-8")
                    out_ax: set[str] = set()
                    out_bad: set[str] = set()
                    ok, err, _ = validate_ndjson_export(
                        fp,
                        expected_theorems=exp_thms,
                        exported_axioms_out=out_ax,
                        disallowed_axioms_out=out_bad,
                    )
                    self.assertFalse(ok, f"{label} MUST fail closed")
                    self.assertIn(exp_sub, str(err).lower(), f"{label}: got {err!r}")
                    if label == "axiom_with_safety_unsafe":
                        self.assertEqual(out_bad, {"propext"})

            # 2. Unsafe axiom (isUnsafe=true) populates disallowed_axioms_out AND fails Layer 2 checks["axiom_audit"]
            unsafe_ax_ndjson = (
                meta_line
                + base_thm
                + '{"in":3,"str":{"pre":0,"str":"propext"}}\n'
                + '{"axiom":{"isUnsafe":true,"levelParams":[],"name":3,"type":0}}\n'
            )
            fp_unsafe = tdir / "unsafe_ax.ndjson"
            fp_unsafe.write_text(unsafe_ax_ndjson, encoding="utf-8")
            exp_u, dis_u = set(), set()
            ok_u, err_u, _ = validate_ndjson_export(
                fp_unsafe, expected_theorems=["Demo.t"], exported_axioms_out=exp_u, disallowed_axioms_out=dis_u
            )
            self.assertFalse(ok_u)
            self.assertIn("isunsafe=false", str(err_u).lower())
            self.assertEqual(dis_u, {"propext"})

            repo = _create_multi_module_mathlib_repo(tdir)

            def unsafe_ax_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd == ["lake", "build", "TwoCnfAmo"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"]:
                    return CommandResult(cmd, 1, "", "unknown executable lean4checker")
                if cmd[:3] == ["lake", "env", "lean4checker"]:
                    return CommandResult(cmd, 255, "", "could not execute external process 'lean4checker'\n")
                if cmd[:3] == ["lake", "env", "leanexport"]:
                    sep = cmd.index("--")
                    raw_exp = _build_ndjson_export(cmd[sep + 1 :], axioms=["propext"]).replace(
                        '"isUnsafe":false', '"isUnsafe":true'
                    )
                    return CommandResult(cmd, 0, raw_exp, "")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(cmd, 0, "'TwoCnfAmo.main_summary' depends on axioms: [propext]\n", "")
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            res_u = check_lean_kernel(repo, runner=unsafe_ax_runner, allow_meta_scripts=True, oidc_env={})
            self.assertFalse(res_u["ok"])
            self.assertEqual(res_u["checks"]["axiom_audit"], "fail")
            self.assertIn("disallowed_export_axiom", {f["code"] for f in res_u["findings"]})

    def test_round1_audit_safety_allowlist_and_unavailable_clean_outsets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            tdir = Path(tmp)
            meta_line = '{"meta":{"format":{"version":"3.1.0"}}}\n'
            base_thm = (
                '{"in":1,"str":{"pre":0,"str":"Demo"}}\n'
                '{"in":2,"str":{"pre":1,"str":"t"}}\n'
                '{"thm":{"all":[2],"levelParams":[],"name":2,"type":0,"value":0}}\n'
                '{"in":3,"str":{"pre":1,"str":"helper"}}\n'
            )

            # 1. Strict safety allowlist: "safe" and "partial" pass; any other value fails closed
            for allowed_safety in ("safe", "partial"):
                fp = tdir / f"safety_{allowed_safety}.ndjson"
                fp.write_text(
                    meta_line + base_thm + json.dumps({"def": {"name": 3, "type": 0, "safety": allowed_safety}}) + "\n",
                    encoding="utf-8",
                )
                ok, err, _ = validate_ndjson_export(fp, expected_theorems=["Demo.t"])
                self.assertTrue(ok, f"safety={allowed_safety!r} must be accepted, got {err!r}")

            for bad_safety in ("unsafe", "Unsafe", "", "bogus", None, True, 0):
                fp = tdir / f"safety_bad_{type(bad_safety).__name__}_{str(bad_safety).lower()}.ndjson"
                fp.write_text(
                    meta_line + base_thm + json.dumps({"opaque": {"name": 3, "type": 0, "safety": bad_safety}}) + "\n",
                    encoding="utf-8",
                )
                ok, err, _ = validate_ndjson_export(fp, expected_theorems=["Demo.t"])
                self.assertFalse(ok, f"safety={bad_safety!r} must fail closed")
                self.assertIn("safety", str(err).lower())

            # 2. Direct run_export_replay returning "unavailable" leaves exported_axioms_out & disallowed_axioms_out clean
            for mode_label, checker_res_fn in (
                (
                    "pre_v435_olean_error",
                    lambda cmd: CommandResult(cmd, 1, "", f"Could not find any oleans for: {cmd[4]}\n"),
                ),
                (
                    "missing_leanchecker",
                    lambda cmd: CommandResult(cmd, 127, "", "not found", not_found=True),
                ),
            ):
                with self.subTest(unavailable_mode=mode_label):
                    def unavail_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                        if cmd[:3] == ["lake", "env", "leanexport"]:
                            sep = cmd.index("--")
                            return CommandResult(
                                cmd,
                                0,
                                _build_ndjson_export(cmd[sep + 1 :], axioms=["propext", "Classical.choice"]),
                                "",
                            )
                        if cmd[:4] == ["lake", "env", "leanchecker", "--from-export"]:
                            return checker_res_fn(cmd)
                        return CommandResult(cmd, 127, "", "not found", not_found=True)

                    exp_out: set[str] = set()
                    dis_out: set[str] = set()
                    st, cmds, findings = run_export_replay(
                        tdir,
                        exec_cmd=unavail_runner,
                        exec_cmd_to_file=None,
                        record_command=_record_command,
                        is_missing_exe=_is_missing_lake_executable,
                        is_unknown_opt=_is_unknown_option_error,
                        export_modules=["M"],
                        export_theorems=["M.t1"],
                        timeout_sec=10,
                        exported_axioms_out=exp_out,
                        disallowed_axioms_out=dis_out,
                    )
                    self.assertEqual(st, "unavailable")
                    self.assertEqual(cmds, [])
                    self.assertEqual(findings, [])
                    self.assertEqual(exp_out, set(), f"{mode_label}: exported_axioms_out must stay clean on unavailable")
                    self.assertEqual(dis_out, set(), f"{mode_label}: disallowed_axioms_out must stay clean on unavailable")


if __name__ == "__main__":
    unittest.main()
