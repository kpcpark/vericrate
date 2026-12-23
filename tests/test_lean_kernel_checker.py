"""Unit tests for Tier 2 Lean 4 kernel & axiom verifier (`vericrate check lean-kernel`)."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "cli"))

from vericrate_cli.cli import main as cli_main
from vericrate_cli.lean_checker import check_lean_repo
from vericrate_cli.lean_kernel_checker import (
    CommandResult,
    _is_valid_lake_target,
    _is_valid_lean_ident,
    _module_name_for_lean_file,
    _structural_comparator_check,
    check_lean_kernel,
    detect_git_commit_sha,
    discover_lake_src_dirs,
    discover_lean_theorems,
    parse_print_axioms_output,
)


def _symlinks_supported() -> bool:
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp)
        (p / "t").write_text("x", encoding="utf-8")
        try:
            os.symlink(p / "t", p / "l")
            return True
        except OSError:
            return False


SYMLINKS_SUPPORTED = _symlinks_supported()


def _create_lean_project(
    base: Path,
    *,
    with_challenge_solution: bool = False,
    solution_mismatch: bool = False,
) -> Path:
    repo = base / "lean-proj"
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n", encoding="utf-8")
    (repo / "lakefile.toml").write_text('name = "Demo"\n', encoding="utf-8")
    stmt = (
        "import Mathlib.Data.Nat.Basic\n"
        "def DemoStmt : Prop := ∀ n : Nat, n + 0 = n\n"
    )
    (repo / "DemoStatement.lean").write_text(stmt, encoding="utf-8")
    (repo / "DemoProof.lean").write_text(
        "import DemoStatement\n"
        "namespace Demo\n"
        "theorem main_thm : DemoStmt := by\n"
        "  intro n\n"
        "  exact Nat.add_zero n\n"
        "end Demo\n",
        encoding="utf-8",
    )
    (repo / "formalization.yaml").write_text(
        "id: demo-add-zero\ntitle: Demo Add Zero\nrelationship: exact\n",
        encoding="utf-8",
    )
    digest = hashlib.sha256(stmt.encode("utf-8")).hexdigest()
    (repo / "REVIEW_GUIDE.md").write_text(f"Pinned SHA-256: `{digest}`\n", encoding="utf-8")

    # Minimal .git/HEAD for pure-Python commit_sha detection
    git_dir = repo / ".git"
    (git_dir / "refs" / "heads").mkdir(parents=True, exist_ok=True)
    (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
    (git_dir / "refs" / "heads" / "main").write_text("a" * 40 + "\n", encoding="utf-8")

    if with_challenge_solution:
        (repo / "Challenge.lean").write_text(
            "import DemoStatement\n"
            "theorem challenge_thm : DemoStmt := by sorry\n",
            encoding="utf-8",
        )
        if solution_mismatch:
            (repo / "Solution.lean").write_text(
                "import DemoStatement\n"
                "theorem challenge_thm : True := by trivial\n",
                encoding="utf-8",
            )
        else:
            (repo / "Solution.lean").write_text(
                "import DemoStatement\n"
                "theorem challenge_thm : DemoStmt := by\n"
                "  intro n\n"
                "  exact Nat.add_zero n\n",
                encoding="utf-8",
            )
    return repo


class TestLeanKernelChecker(unittest.TestCase):
    def test_parse_print_axioms_output_handles_standard_and_empty_axioms(self) -> None:
        raw = (
            "'Demo.main_thm' depends on axioms: [propext, Classical.choice, Quot.sound]\n"
            "'Demo.pure_thm' does not depend on any axioms\n"
        )
        parsed = parse_print_axioms_output(raw)
        self.assertEqual(parsed["Demo.main_thm"], ["propext", "Classical.choice", "Quot.sound"])
        self.assertEqual(parsed["Demo.pure_thm"], [])

    def test_tier2_pass_with_mock_runner_and_oidc_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_lean_project(Path(tmp), with_challenge_solution=True)
            seen_cmds: list[list[str]] = []

            def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                seen_cmds.append(list(cmd))
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "Build completed successfully.", "", duration_ms=120)
                if cmd[:3] == ["lake", "exe", "lean4checker"]:
                    return CommandResult(cmd, 0, "lean4checker: ok", "", duration_ms=45)
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(
                        cmd,
                        0,
                        "'Demo.main_thm' depends on axioms: [propext, Classical.choice, Quot.sound]\n"
                        "'challenge_thm' does not depend on any axioms\n",
                        "",
                        duration_ms=30,
                    )
                if cmd[:3] == ["lake", "exe", "comparator"]:
                    return CommandResult(cmd, 0, "Comparator: Challenge and Solution match", "", duration_ms=25)
                return CommandResult(cmd, 127, "", f"unexpected: {cmd}", not_found=True)

            oidc_env = {
                "GITHUB_ACTIONS": "true",
                "ACTIONS_ID_TOKEN_REQUEST_URL": "https://pipelines.actions.githubusercontent.com/token",
                "GITHUB_REPOSITORY": "kpcpark/demo-lean",
                "GITHUB_SHA": "b" * 40,
                "GITHUB_RUN_ID": "987654321",
                "GITHUB_WORKFLOW_REF": "kpcpark/demo-lean/.github/workflows/ci.yml@refs/heads/main",
                "VERICRATE_OIDC_ATTESTED": "true",
            }

            res = check_lean_kernel(repo, runner=mock_runner, oidc_env=oidc_env)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["tier_reached"], 2)
            self.assertEqual(res["commit_sha"], "b" * 40)
            self.assertEqual(res["toolchain"], "leanprover/lean4:v4.36.0")
            self.assertEqual(res["checks"]["static_preflight"], "pass")
            self.assertEqual(res["checks"]["lake_build"], "pass")
            self.assertEqual(res["checks"]["kernel_check"], "pass")
            self.assertEqual(res["checks"]["axiom_audit"], "pass")
            self.assertEqual(res["checks"]["comparator_check"], "pass")
            self.assertTrue(res["checks"]["oidc_attested"])
            self.assertEqual(res["disallowed_axioms"], [])
            self.assertEqual(res["attestation"]["compatible_action"], "actions/attest-build-provenance@v2")
            self.assertEqual(len(res["attestation"]["receipt_digest_sha256"]), 64)
            self.assertEqual(len(res["commands"]), 4)
            # Ensure JSON serializable
            encoded = json.dumps(res)
            self.assertIn("lean-kernel-tier2", encoded)

    def test_rejects_disallowed_axiom_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_lean_project(Path(tmp))

            def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"] or cmd == ["lean4checker"]:
                    return CommandResult(cmd, 127, "", "unknown executable lean4checker", not_found=True)
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(
                        cmd,
                        0,
                        "'Demo.main_thm' depends on axioms: [propext, sorryAx, Lean.ofReduceBool]\n",
                        "",
                    )
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            res = check_lean_kernel(repo, runner=mock_runner, oidc_env={})
            self.assertFalse(res["ok"])
            self.assertEqual(res["tier_reached"], 0)
            self.assertEqual(res["commit_sha"], "a" * 40)
            self.assertEqual(res["checks"]["lake_build"], "pass")
            self.assertEqual(res["checks"]["axiom_audit"], "fail")
            self.assertEqual(res["checks"]["kernel_check"], "fail")
            disallowed_names = {entry["axiom"] for entry in res["disallowed_axioms"]}
            self.assertEqual(disallowed_names, {"sorryAx", "Lean.ofReduceBool"})
            codes = {f["code"] for f in res["findings"]}
            self.assertIn("disallowed_axiom", codes)

    def test_lake_build_failure_is_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_lean_project(Path(tmp))

            def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 1, "", "error: type mismatch in DemoProof.lean")
                raise AssertionError(f"Should not run further commands after lake build failure: {cmd}")

            res = check_lean_kernel(repo, runner=mock_runner, oidc_env={})
            self.assertFalse(res["ok"])
            self.assertEqual(res["tier_reached"], 0)
            self.assertEqual(res["checks"]["lake_build"], "fail")
            self.assertEqual(res["checks"]["kernel_check"], "fail")
            codes = {f["code"] for f in res["findings"]}
            self.assertIn("lake_build_failed", codes)

    def test_missing_lake_toolchain_is_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_lean_project(Path(tmp))

            def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                return CommandResult(cmd, 127, "", "Command not found: lake", not_found=True)

            res = check_lean_kernel(repo, runner=mock_runner, oidc_env={})
            self.assertFalse(res["ok"])
            self.assertEqual(res["tier_reached"], 0)
            codes = {f["code"] for f in res["findings"]}
            self.assertIn("lean_toolchain_unavailable", codes)

    def test_comparator_structural_fallback_catches_signature_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_lean_project(
                Path(tmp), with_challenge_solution=True, solution_mismatch=True
            )

            def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"] or cmd == ["lean4checker"]:
                    return CommandResult(cmd, 127, "", "unknown executable", not_found=True)
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(
                        cmd,
                        0,
                        "'Demo.main_thm' depends on axioms: [propext]\n"
                        "'challenge_thm' does not depend on any axioms\n",
                        "",
                    )
                if cmd[:3] == ["lake", "exe", "comparator"] or cmd[:1] == ["comparator"]:
                    return CommandResult(cmd, 127, "", "unknown executable comparator", not_found=True)
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            res = check_lean_kernel(repo, runner=mock_runner, oidc_env={})
            self.assertFalse(res["ok"])
            self.assertEqual(res["checks"]["comparator_check"], "fail")
            codes = {f["code"] for f in res["findings"]}
            self.assertIn("comparator_signature_mismatch", codes)

    def test_discover_lean_theorems_tracks_namespaces(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_lean_project(Path(tmp))
            mods, thms = discover_lean_theorems(repo)
            self.assertIn("DemoProof", mods)
            self.assertIn(("DemoProof", "Demo.main_thm"), thms)

    def test_discover_lean_theorems_handles_bom_and_sections_inside_namespace(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "lean-scopes"
            repo.mkdir()
            (repo / "BomFirst.lean").write_bytes(
                b"\xef\xbb\xbftheorem bom_first : True := trivial\n"
            )
            (repo / "Scoped.lean").write_text(
                "namespace MyNs\n"
                "section Helper\n"
                "end\n"
                "noncomputable section\n"
                "end\n"
                "theorem inside_ns : True := trivial\n"
                "end MyNs\n"
                "namespace Outer.Inner\n"
                "end Inner\n"
                "theorem still_outer : True := trivial\n"
                "end Outer\n",
                encoding="utf-8",
            )
            _, thms = discover_lean_theorems(repo)
            self.assertIn(("BomFirst", "bom_first"), thms)
            self.assertIn(("Scoped", "MyNs.inside_ns"), thms)
            self.assertIn(("Scoped", "Outer.still_outer"), thms)

    def test_structural_comparator_detects_mismatch_with_utf8_bom_line1(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_lean_project(Path(tmp))
            (repo / "Challenge.lean").write_bytes(
                b"\xef\xbb\xbftheorem bom_chal : DemoStmt := by sorry\n"
            )
            (repo / "Solution.lean").write_bytes(
                b"\xef\xbb\xbftheorem bom_chal : False := by trivial\n"
            )

            def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"] or cmd == ["lean4checker"]:
                    return CommandResult(cmd, 127, "", "unknown executable", not_found=True)
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(
                        cmd,
                        0,
                        "'Demo.main_thm' depends on axioms: [propext]\n"
                        "'bom_chal' does not depend on any axioms\n",
                        "",
                    )
                if cmd[:3] == ["lake", "exe", "comparator"] or cmd[:1] == ["comparator"]:
                    return CommandResult(cmd, 127, "", "unknown executable comparator", not_found=True)
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            res = check_lean_kernel(repo, runner=mock_runner, oidc_env={})
            self.assertFalse(res["ok"])
            self.assertEqual(res["checks"]["comparator_check"], "fail")
            codes = {f["code"] for f in res["findings"]}
            self.assertIn("comparator_signature_mismatch", codes)

    def test_fail_closed_when_zero_public_theorems_even_if_lean4checker_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_lean_project(Path(tmp))
            (repo / "DemoProof.lean").write_text(
                "import DemoStatement\n"
                "private theorem hidden_only : True := trivial\n",
                encoding="utf-8",
            )

            def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"]:
                    return CommandResult(cmd, 0, "lean4checker: ok", "")
                return CommandResult(cmd, 127, "", "unexpected", not_found=True)

            res = check_lean_kernel(repo, runner=mock_runner, oidc_env={})
            self.assertFalse(res["ok"])
            self.assertEqual(res["tier_reached"], 0)
            self.assertEqual(res["checks"]["axiom_audit"], "fail")
            self.assertEqual(res["checks"]["kernel_check"], "fail")
            codes = {f["code"] for f in res["findings"]}
            self.assertIn("no_theorems_audited", codes)

    def test_discover_lake_src_dirs_toml_pkg_and_lib_srcdir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "multi-srcdir"
            (repo / "src" / "sub").mkdir(parents=True)
            (repo / "lakefile.toml").write_text(
                'name = "multi"\n'
                'srcDir = "src"\n\n'
                '[[lean_lib]]\nname = "LibA"\n\n'
                '[[lean_lib]]\nname = "LibB"\nsrcDir = "sub"\n',
                encoding="utf-8",
            )
            (repo / "src" / "LibA.lean").write_text("theorem thm_a : True := trivial\n", encoding="utf-8")
            (repo / "src" / "sub" / "LibB.lean").write_text(
                "theorem thm_b : True := trivial\n", encoding="utf-8"
            )
            (repo / "Outside.lean").write_text("theorem outside_thm : True := trivial\n", encoding="utf-8")

            roots = discover_lake_src_dirs(repo)
            self.assertEqual(roots, [(repo / "src" / "sub").resolve(), (repo / "src").resolve()])

            mods, thms = discover_lean_theorems(repo)
            self.assertEqual(mods, ["LibA", "LibB"])
            self.assertEqual(thms, [("LibA", "thm_a"), ("LibB", "thm_b")])

    def test_discover_lake_src_dirs_toml_lib_only_srcdir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "lib-only-srcdir"
            (repo / "src" / "Showcase").mkdir(parents=True)
            (repo / "lakefile.toml").write_text(
                'name = "showcase"\n'
                'defaultTargets = ["Showcase"]\n\n'
                '[[lean_lib]]\nname = "Showcase"\nsrcDir = "src"\n',
                encoding="utf-8",
            )
            (repo / "src" / "Showcase" / "Proof.lean").write_text(
                "namespace Showcase\ntheorem ok_thm : True := trivial\nend Showcase\n",
                encoding="utf-8",
            )
            (repo / "Scratch.lean").write_text("theorem ignored : True := trivial\n", encoding="utf-8")

            roots = discover_lake_src_dirs(repo)
            self.assertEqual(roots, [(repo / "src").resolve()])
            mods, thms = discover_lean_theorems(repo)
            self.assertEqual(mods, ["Showcase.Proof"])
            self.assertEqual(thms, [("Showcase.Proof", "Showcase.ok_thm")])

    def test_discover_lake_src_dirs_lean_manifest_ignores_comments_and_handles_filepath_syntax(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "lakefile-lean"
            (repo / "src" / "core").mkdir(parents=True)
            (repo / "src" / "extra").mkdir(parents=True)
            (repo / "lakefile.lean").write_text(
                "import Lake\n"
                "open Lake DSL\n"
                '-- package fake where srcDir := "ignored_line"\n'
                '/- nested /- srcDir := "ignored_block" -/ -/\n'
                'package «demo» where\n  srcDir := "src"\n\n'
                '@[default_target]\nlean_lib Core where\n  srcDir := ⟨"core"⟩\n\n'
                'lean_lib Extra where\n  srcDir := FilePath.mk "extra"\n\n'
                "lean_lib MainLib\n",
                encoding="utf-8",
            )
            (repo / "src" / "MainLib.lean").write_text("theorem main_t : True := trivial\n", encoding="utf-8")
            (repo / "src" / "core" / "Core.lean").write_text("theorem core_t : True := trivial\n", encoding="utf-8")
            (repo / "src" / "extra" / "Extra.lean").write_text("theorem extra_t : True := trivial\n", encoding="utf-8")

            roots = discover_lake_src_dirs(repo)
            self.assertEqual(
                roots,
                [
                    (repo / "src" / "core").resolve(),
                    (repo / "src" / "extra").resolve(),
                    (repo / "src").resolve(),
                ],
            )
            mods, thms = discover_lean_theorems(repo)
            self.assertEqual(mods, ["MainLib", "Core", "Extra"])
            self.assertEqual(thms, [("MainLib", "main_t"), ("Core", "core_t"), ("Extra", "extra_t")])

    def test_discover_lake_src_dirs_rejects_path_traversal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "traversal-srcdir"
            repo.mkdir()
            (repo / "lakefile.toml").write_text(
                'name = "evil"\n'
                'srcDir = "../../outside"\n\n'
                '[[lean_lib]]\nname = "Abs"\nsrcDir = "/etc"\n',
                encoding="utf-8",
            )
            roots = discover_lake_src_dirs(repo)
            self.assertEqual(roots, [repo.resolve()])

    def test_srcdir_check_lean_kernel_imports_resolved_modules_and_comparator_modules(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "srcdir-full"
            (repo / "src" / "Showcase").mkdir(parents=True)
            (repo / "scripts").mkdir(parents=True)
            (repo / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n", encoding="utf-8")
            (repo / "lakefile.toml").write_text(
                'name = "showcase"\nsrcDir = "src"\ndefaultTargets = ["Showcase"]\n\n'
                '[[lean_lib]]\nname = "Showcase"\n',
                encoding="utf-8",
            )
            (repo / "src" / "Showcase" / "Statement.lean").write_text(
                "namespace Showcase\ndef MainStmt : Prop := True\nend Showcase\n",
                encoding="utf-8",
            )
            (repo / "src" / "Showcase" / "Proof.lean").write_text(
                "import Showcase.Statement\n"
                "namespace Showcase\n"
                "theorem main_thm : MainStmt := by trivial\n"
                "theorem _root_.root_thm : True := trivial\n"
                "end Showcase\n",
                encoding="utf-8",
            )
            (repo / "src" / "Showcase.lean").write_text(
                "import Showcase.Statement\nimport Showcase.Proof\n",
                encoding="utf-8",
            )
            (repo / "src" / "Challenge.lean").write_text(
                "import Showcase.Statement\ntheorem chal_thm : Showcase.MainStmt := by sorry\n",
                encoding="utf-8",
            )
            (repo / "src" / "Solution.lean").write_text(
                "import Showcase.Statement\ntheorem chal_thm : Showcase.MainStmt := by trivial\n",
                encoding="utf-8",
            )
            (repo / "scripts" / "outside.lean").write_text(
                "def helperVal : Nat := 1\n",
                encoding="utf-8",
            )

            captured_audit_source: list[str] = []
            captured_comparator_cmd: list[list[str]] = []

            def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "Build completed successfully.", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"] or cmd == ["lean4checker"]:
                    return CommandResult(cmd, 127, "", "unknown executable lean4checker", not_found=True)
                if cmd[:3] == ["lake", "env", "lean"]:
                    captured_audit_source.append(Path(cmd[3]).read_text(encoding="utf-8"))
                    return CommandResult(
                        cmd,
                        0,
                        "'Showcase.main_thm' does not depend on any axioms\n"
                        "'root_thm' does not depend on any axioms\n"
                        "'chal_thm' depends on axioms: [propext]\n",
                        "",
                    )
                if cmd[:3] == ["lake", "exe", "comparator"]:
                    captured_comparator_cmd.append(list(cmd))
                    return CommandResult(cmd, 0, "ok", "")
                return CommandResult(cmd, 127, "", f"unexpected: {cmd}", not_found=True)

            res = check_lean_kernel(repo, runner=mock_runner, oidc_env={})
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["tier_reached"], 2)
            self.assertEqual(res["metrics"]["src_dirs"], ["src"])
            self.assertEqual(res["metrics"]["audited_modules"], ["Showcase.Proof", "Solution"])
            self.assertEqual(len(captured_audit_source), 1)
            audit_src = captured_audit_source[0]
            self.assertIn("import Showcase.Proof", audit_src)
            self.assertIn("import Solution", audit_src)
            self.assertNotIn("import src.", audit_src)
            self.assertNotIn("import Showcase\n", audit_src)
            self.assertNotIn("import scripts.outside", audit_src)
            self.assertNotIn("import Challenge", audit_src)
            self.assertIn("#print axioms Showcase.main_thm", audit_src)
            self.assertIn("#print axioms root_thm", audit_src)
            self.assertIn("#print axioms chal_thm", audit_src)
            self.assertEqual(
                captured_comparator_cmd,
                [["lake", "exe", "comparator", "Challenge", "Solution"]],
            )

    def test_axiom_audit_incomplete_is_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_lean_project(Path(tmp), with_challenge_solution=True)

            def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"] or cmd == ["lean4checker"]:
                    return CommandResult(cmd, 127, "", "unknown executable", not_found=True)
                if cmd[:3] == ["lake", "env", "lean"]:
                    # Omit `challenge_thm` even though exit code is 0
                    return CommandResult(cmd, 0, "'Demo.main_thm' depends on axioms: [propext]\n", "")
                if cmd[:3] == ["lake", "exe", "comparator"]:
                    return CommandResult(cmd, 0, "ok", "")
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            res = check_lean_kernel(repo, runner=mock_runner, oidc_env={})
            self.assertFalse(res["ok"])
            self.assertEqual(res["tier_reached"], 0)
            self.assertEqual(res["checks"]["axiom_audit"], "fail")
            codes = {f["code"] for f in res["findings"]}
            self.assertIn("axiom_audit_incomplete", codes)

    def test_detect_git_commit_sha_walks_parent_directories(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "monorepo"
            subproj = root / "examples" / "nested-lean"
            subproj.mkdir(parents=True)
            git_dir = root / ".git"
            (git_dir / "refs" / "heads").mkdir(parents=True)
            (git_dir / "HEAD").write_text("ref: refs/heads/main\n", encoding="utf-8")
            (git_dir / "refs" / "heads" / "main").write_text("c" * 40 + "\n", encoding="utf-8")

            self.assertEqual(detect_git_commit_sha(subproj, env={}), "c" * 40)

    def test_real_showcase_fixture_static_preflight_and_module_discovery(self) -> None:
        showcase = ROOT / "examples" / "lean-tier2-showcase"
        self.assertTrue(showcase.is_dir(), f"Missing showcase fixture: {showcase}")

        static_res = check_lean_repo(showcase)
        self.assertTrue(static_res["ok"], static_res)
        self.assertEqual(static_res["metrics"]["sorry_count"], 0)
        self.assertEqual(static_res["metrics"]["custom_axiom_count"], 0)
        self.assertTrue(static_res["metrics"]["has_formalization_yaml"])
        self.assertTrue(static_res["metrics"]["has_review_guide"])
        self.assertEqual(static_res["metrics"]["statement_files"], ["src/Tier2Showcase/Statement.lean"])

        roots = discover_lake_src_dirs(showcase)
        self.assertEqual(roots, [(showcase / "src").resolve()])

        mods, thms = discover_lean_theorems(showcase)
        self.assertIn("Tier2Showcase.Proof", mods)
        self.assertNotIn("src.Tier2Showcase.Proof", mods)
        self.assertEqual(
            thms,
            [
                ("Tier2Showcase.Proof", "Tier2Showcase.sumUpTo_succ"),
                ("Tier2Showcase.Proof", "Tier2Showcase.sumUpTo_formula"),
                ("Tier2Showcase.Proof", "Tier2Showcase.reverse_involutive"),
                ("Tier2Showcase.Proof", "Tier2Showcase.classical_witness"),
            ],
        )

        captured_audit: list[str] = []

        def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
            if cmd[:2] == ["lake", "build"]:
                return CommandResult(cmd, 0, "Build completed successfully.", "")
            if cmd[:3] == ["lake", "exe", "lean4checker"] or cmd == ["lean4checker"]:
                return CommandResult(cmd, 127, "", "unknown executable lean4checker", not_found=True)
            if cmd[:3] == ["lake", "env", "lean"]:
                captured_audit.append(Path(cmd[3]).read_text(encoding="utf-8"))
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
        self.assertEqual(res["tier_reached"], 2)
        self.assertEqual(res["metrics"]["src_dirs"], ["src"])
        self.assertEqual(res["metrics"]["audited_modules"], ["Tier2Showcase.Proof"])
        self.assertEqual(res["metrics"]["theorems_audited"], 4)
        self.assertEqual(len(captured_audit), 1)
        self.assertIn("import Tier2Showcase.Proof", captured_audit[0])
        self.assertNotIn("import src.", captured_audit[0])

    def test_rejects_injected_target_theorem_fail_closed_without_running_lean(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_lean_project(Path(tmp))
            lean_env_called = False

            def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                nonlocal lean_env_called
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"] or cmd == ["lean4checker"]:
                    return CommandResult(cmd, 127, "", "unknown executable", not_found=True)
                if cmd[:3] == ["lake", "env", "lean"]:
                    lean_env_called = True
                    return CommandResult(cmd, 0, "", "")
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            res = check_lean_kernel(
                repo,
                runner=mock_runner,
                target_theorems=['Demo.main_thm\n#eval IO.println "PWNED"'],
                oidc_env={},
            )
            self.assertFalse(res["ok"])
            self.assertEqual(res["tier_reached"], 0)
            self.assertEqual(res["checks"]["axiom_audit"], "fail")
            self.assertFalse(lean_env_called, "lake env lean must not run on invalid theorem identifiers")
            self.assertIn("invalid_theorem_name", {f["code"] for f in res["findings"]})

    def test_receipt_digest_sha256_matches_emitted_checks_when_oidc_attested(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_lean_project(Path(tmp))

            def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"] or cmd == ["lean4checker"]:
                    return CommandResult(cmd, 127, "", "unknown executable", not_found=True)
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(cmd, 0, "'Demo.main_thm' depends on axioms: [propext]\n", "")
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            res = check_lean_kernel(
                repo,
                runner=mock_runner,
                oidc_env={
                    "GITHUB_ACTIONS": "true",
                    "ACTIONS_ID_TOKEN_REQUEST_URL": "https://example.invalid/oidc",
                    "GITHUB_SHA": "e" * 40,
                    "VERICRATE_OIDC_ATTESTED": "true",
                },
            )
            self.assertTrue(res["ok"], res)
            self.assertTrue(res["checks"]["oidc_attested"])
            expected_digest = hashlib.sha256(
                json.dumps(
                    {
                        "ok": res["ok"],
                        "commit_sha": res["commit_sha"],
                        "toolchain": res["toolchain"],
                        "checks": res["checks"],
                        "axioms_by_theorem": res["axioms_by_theorem"],
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).hexdigest()
            self.assertEqual(res["attestation"]["receipt_digest_sha256"], expected_digest)

    def test_primed_unicode_mutual_and_root_prefix_theorems(self) -> None:
        raw_out = (
            "'Demo.foo'' does not depend on any axioms\n"
            "'ℝAux.α_pos'' depends on axioms: [propext]\n"
            "'ℝAux.f₁_eq' does not depend on any axioms\n"
        )
        parsed = parse_print_axioms_output(raw_out)
        self.assertEqual(parsed["Demo.foo'"], [])
        self.assertEqual(parsed["ℝAux.α_pos'"], ["propext"])
        self.assertEqual(parsed["ℝAux.f₁_eq"], [])

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "unicode-mutual"
            repo.mkdir()
            (repo / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n", encoding="utf-8")
            (repo / "lakefile.toml").write_text('name = "uni"\n', encoding="utf-8")
            (repo / "Uni.lean").write_text(
                "namespace ℝAux\n"
                "mutual\n"
                "  def even : Nat → Bool | 0 => true | n + 1 => odd n\n"
                "  def odd : Nat → Bool | 0 => false | n + 1 => even n\n"
                "end\n"
                "theorem even_zero' : even 0 = true := rfl\n"
                "theorem α_pos' : True := trivial\n"
                "theorem f₁_eq.{u} : True := trivial\n"
                "end ℝAux\n",
                encoding="utf-8",
            )
            _, thms = discover_lean_theorems(repo)
            self.assertEqual(
                thms,
                [
                    ("Uni", "ℝAux.even_zero'"),
                    ("Uni", "ℝAux.α_pos'"),
                    ("Uni", "ℝAux.f₁_eq"),
                ],
            )

            captured_audit: list[str] = []

            def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"] or cmd == ["lean4checker"]:
                    return CommandResult(cmd, 127, "", "unknown executable", not_found=True)
                if cmd[:3] == ["lake", "env", "lean"]:
                    captured_audit.append(Path(cmd[3]).read_text(encoding="utf-8"))
                    return CommandResult(cmd, 0, "'ℝAux.even_zero'' does not depend on any axioms\n", "")
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            res = check_lean_kernel(
                repo,
                runner=mock_runner,
                target_theorems=["_root_.ℝAux.even_zero'"],
                oidc_env={},
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["axioms_by_theorem"], {"ℝAux.even_zero'": []})
            self.assertIn("#print axioms ℝAux.even_zero'", captured_audit[0])

    def test_lakefile_lean_ignores_other_toplevel_defs_char_literals_and_supports_path_joins(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "lake-edge"
            (repo / "src" / "sub").mkdir(parents=True)
            (repo / "real_lib").mkdir(parents=True)
            (repo / "wrong_dir").mkdir(parents=True)
            (repo / "lakefile.lean").write_text(
                "import Lake\n"
                "open Lake DSL\n"
                'def quoteChar : Char := \'"\'\n'
                "package demo where\n"
                '  -- srcDir := "wrong_dir"\n'
                "  leanOptions := #[]\n\n"
                'def helperCfg : LeanLibConfig := { srcDir := "wrong_dir" }\n\n'
                "@[default_target]\n"
                "lean_lib Joined where\n"
                '  srcDir := "src" / "sub"\n\n'
                "lean_lib Typed where\n"
                '  srcDir := ("real_lib" : System.FilePath)\n',
                encoding="utf-8",
            )
            roots = discover_lake_src_dirs(repo)
            self.assertEqual(
                roots,
                [(repo / "src" / "sub").resolve(), (repo / "real_lib").resolve()],
            )

        with tempfile.TemporaryDirectory() as tmp:
            repo_nul = Path(tmp) / "nul-srcdir"
            repo_nul.mkdir()
            (repo_nul / "lakefile.toml").write_text('name = "x"\nsrcDir = "src\\u0000evil"\n', encoding="utf-8")
            self.assertEqual(discover_lake_src_dirs(repo_nul), [repo_nul.resolve()])

    def test_lakefile_lean_takes_precedence_over_lakefile_toml_and_supports_dict_and_exe_srcdir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "both-manifests"
            (repo / "lean_src").mkdir(parents=True)
            (repo / "toml_src").mkdir(parents=True)
            (repo / "lakefile.lean").write_text(
                'package demo where\n  srcDir := "lean_src"\nlean_lib Demo\n',
                encoding="utf-8",
            )
            (repo / "lakefile.toml").write_text(
                'name = "demo"\nsrcDir = "toml_src"\n[[lean_lib]]\nname = "Demo"\n',
                encoding="utf-8",
            )
            self.assertEqual(discover_lake_src_dirs(repo), [(repo / "lean_src").resolve()])

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "dict-and-exe"
            (repo / "lib_src").mkdir(parents=True)
            (repo / "exe_src").mkdir(parents=True)
            (repo / "lakefile.toml").write_text(
                'name = "demo"\n\n'
                '[lean_lib.MyLib]\nsrcDir = "lib_src"\n\n'
                '[[lean_exe]]\nname = "app"\nsrcDir = "exe_src"\n',
                encoding="utf-8",
            )
            roots = discover_lake_src_dirs(repo)
            self.assertEqual(
                roots,
                [(repo / "exe_src").resolve(), (repo / "lib_src").resolve()],
            )

    def test_toml_decode_error_and_unsafe_srcdir_fail_closed_before_lake_build(self) -> None:
        bad_manifests = [
            ("toml_syntax_error", 'name = "broken\n', "lakefile_toml_parse_error"),
            ("traversal_srcdir", 'name = "x"\nsrcDir = "../../outside"\n', "invalid_lake_srcdir"),
            ("absolute_srcdir", 'name = "x"\n[[lean_lib]]\nname = "A"\nsrcDir = "/etc"\n', "invalid_lake_srcdir"),
            ("bidi_control_srcdir", 'name = "x"\nsrcDir = "src\u202eevil"\n', "invalid_lake_srcdir"),
            ("variation_selector_srcdir", 'name = "x"\nsrcDir = "src\ufe00evil"\n', "invalid_lake_srcdir"),
        ]
        for label, toml_text, expected_code in bad_manifests:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp) / "bad-manifest"
                repo.mkdir()
                (repo / "lakefile.toml").write_text(toml_text, encoding="utf-8")
                (repo / "Main.lean").write_text("theorem t : True := trivial\n", encoding="utf-8")

                lake_called = False

                def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                    nonlocal lake_called
                    lake_called = True
                    return CommandResult(cmd, 0, "ok", "")

                res = check_lean_kernel(repo, runner=mock_runner, oidc_env={})
                self.assertFalse(res["ok"], f"{label} must fail closed: {res}")
                self.assertFalse(lake_called, f"{label}: lake build must not run on invalid manifest/srcDir")
                self.assertIn(expected_code, {f["code"] for f in res["findings"]}, res["findings"])

        # Also verify lakefile.lean escaping srcDir (including raw string) fails closed before lake build
        for label, lean_manifest in (
            ("lakefile_lean_traversal", 'package x where\n  srcDir := "../outside"\n'),
            ("lakefile_lean_raw_traversal", 'package x where\n  srcDir := r#"../outside"#\n'),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp) / "bad-lakefile-lean"
                repo.mkdir()
                (repo / "lakefile.lean").write_text(lean_manifest, encoding="utf-8")
                (repo / "Main.lean").write_text("theorem t : True := trivial\n", encoding="utf-8")
                lake_called = False

                def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                    nonlocal lake_called
                    lake_called = True
                    return CommandResult(cmd, 0, "ok", "")

                res = check_lean_kernel(repo, runner=mock_runner, oidc_env={})
                self.assertFalse(res["ok"], f"{label} must fail closed: {res}")
                self.assertFalse(lake_called)
                self.assertIn("invalid_lake_srcdir", {f["code"] for f in res["findings"]})

    def test_rejects_invalid_and_dash_prefixed_lake_build_targets_before_lake_build(self) -> None:
        self.assertTrue(_is_valid_lake_target("Tier2Showcase"))
        self.assertTrue(_is_valid_lake_target("Tier2Showcase.Proof"))
        self.assertTrue(_is_valid_lake_target("Tier2Showcase:olean"))
        self.assertTrue(_is_valid_lake_target("my-pkg/Tier2Showcase:olean"))
        for bad in ("--old", "-f", "-Kenv=1", "", "   ", "../evil", "Foo;bar", "Foo\nbar", "Foo\ufe00"):
            self.assertFalse(_is_valid_lake_target(bad), f"Must reject lake target {bad!r}")

        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_lean_project(Path(tmp))
            lake_called = False

            def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                nonlocal lake_called
                lake_called = True
                return CommandResult(cmd, 0, "ok", "")

            res = check_lean_kernel(
                repo,
                runner=mock_runner,
                lake_build_targets=["--dir=/tmp/evil"],
                oidc_env={},
            )
            self.assertFalse(res["ok"])
            self.assertEqual(res["checks"]["lake_build"], "fail")
            self.assertFalse(lake_called, "lake build must not execute on dash-prefixed target")
            self.assertIn("invalid_lake_target", {f["code"] for f in res["findings"]})

    def test_dash_prefixed_comparator_filename_fails_closed_without_invoking_comparator(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_lean_project(Path(tmp))
            (repo / "-Challenge.lean").write_text(
                "import DemoStatement\ntheorem chal_thm : DemoStmt := by sorry\n",
                encoding="utf-8",
            )
            (repo / "Solution.lean").write_text(
                "import DemoStatement\ntheorem chal_thm : DemoStmt := by intro n; exact Nat.add_zero n\n",
                encoding="utf-8",
            )
            self.assertIsNone(_module_name_for_lean_file(repo / "-Challenge.lean", repo))

            comparator_called = False

            def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                nonlocal comparator_called
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"] or cmd == ["lean4checker"]:
                    return CommandResult(cmd, 127, "", "unknown executable", not_found=True)
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(
                        cmd,
                        0,
                        "'Demo.main_thm' depends on axioms: [propext]\n"
                        "'chal_thm' depends on axioms: [propext]\n",
                        "",
                    )
                if "comparator" in cmd:
                    comparator_called = True
                return CommandResult(cmd, 0, "ok", "")

            res = check_lean_kernel(repo, runner=mock_runner, oidc_env={})
            self.assertFalse(res["ok"])
            self.assertEqual(res["checks"]["comparator_check"], "fail")
            self.assertFalse(comparator_called, "comparator must not run on invalid/dash-prefixed module name")
            self.assertIn("invalid_module_name", {f["code"] for f in res["findings"]})

    def test_parse_print_axioms_never_erases_prior_axioms_and_detects_conflicts(self) -> None:
        raw = (
            "'Demo.main_thm' depends on axioms: [propext, sorryAx]\n"
            "'Demo.main_thm' does not depend on any axioms\n"
        )
        conflicts: list[str] = []
        parsed = parse_print_axioms_output(raw, conflicts=conflicts)
        self.assertEqual(parsed["Demo.main_thm"], ["propext", "sorryAx"])
        self.assertEqual(conflicts, ["Demo.main_thm"])

        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_lean_project(Path(tmp))

            def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"] or cmd == ["lean4checker"]:
                    return CommandResult(cmd, 127, "", "unknown executable", not_found=True)
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(
                        cmd,
                        0,
                        "'Demo.main_thm' depends on axioms: [propext]\n"
                        "'Demo.main_thm' does not depend on any axioms\n",
                        "",
                    )
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            res = check_lean_kernel(repo, runner=mock_runner, oidc_env={})
            self.assertFalse(res["ok"])
            self.assertEqual(res["checks"]["axiom_audit"], "fail")
            self.assertIn("axiom_audit_conflict", {f["code"] for f in res["findings"]})

    def test_structural_comparator_fails_closed_when_challenge_has_zero_declarations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_lean_project(Path(tmp))
            (repo / "Challenge.lean").write_text("-- comment only, no declarations\n", encoding="utf-8")
            (repo / "Solution.lean").write_text("theorem extra : True := trivial\n", encoding="utf-8")

            sig_findings = _structural_comparator_check(
                repo / "Challenge.lean", repo / "Solution.lean", repo
            )
            self.assertEqual([f["code"] for f in sig_findings], ["comparator_no_challenge_declarations"])

    def test_variation_selectors_rejected_in_lean_ident(self) -> None:
        self.assertFalse(_is_valid_lean_ident("Demo.main_thm\ufe00"))
        self.assertFalse(_is_valid_lean_ident("Demo.main_thm\U000e0100"))
        self.assertTrue(_is_valid_lean_ident("Demo.main_thm'"))

    def test_no_theorems_audited_message_references_cli_theorem_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_lean_project(Path(tmp))
            (repo / "DemoProof.lean").write_text("def only_def : Nat := 1\n", encoding="utf-8")

            def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"] or cmd == ["lean4checker"]:
                    return CommandResult(cmd, 127, "", "unknown executable", not_found=True)
                return CommandResult(cmd, 127, "", "unexpected", not_found=True)

            res = check_lean_kernel(repo, runner=mock_runner, oidc_env={})
            self.assertFalse(res["ok"])
            no_thm = next(f for f in res["findings"] if f["code"] == "no_theorems_audited")
            self.assertIn("--theorem", no_thm["message"])
            self.assertNotIn("--theorems", no_thm["message"])

    def test_missing_repo_dir_preserves_error_and_finding(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "does-not-exist"
            res = check_lean_kernel(missing, oidc_env={})
            self.assertFalse(res["ok"])
            self.assertIn("error", res)
            self.assertIn("Directory not found", res["error"])
            self.assertIn("repo_dir_not_found", {f["code"] for f in res["findings"]})

    def test_macro_generated_theorem_fallback_empty_theorem_normalization_and_dotted_section_pop(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_lean_project(Path(tmp))
            (repo / "DemoProof.lean").write_text(
                "import DemoStatement\n"
                "namespace Outer\n"
                "section Helper.Sub\n"
                "end Helper.Sub\n"
                "section Split.Sec\n"
                "end Sec\n"
                "end Split\n"
                "theorem visible_thm : True := trivial\n"
                "end Outer\n",
                encoding="utf-8",
            )
            _, thms = discover_lean_theorems(repo)
            self.assertIn(("DemoProof", "Outer.visible_thm"), thms)

            captured: list[str] = []

            def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"] or cmd == ["lean4checker"]:
                    return CommandResult(cmd, 127, "", "unknown executable", not_found=True)
                if cmd[:3] == ["lake", "env", "lean"]:
                    src = Path(cmd[3]).read_text(encoding="utf-8")
                    captured.append(src)
                    if "MacroGen.thm" in src:
                        return CommandResult(cmd, 0, "'MacroGen.thm' does not depend on any axioms\n", "")
                    return CommandResult(cmd, 0, "'Outer.visible_thm' does not depend on any axioms\n", "")
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            # Empty `--theorem ""` falls back consistently to auto-discovered theorems
            res_empty = check_lean_kernel(repo, runner=mock_runner, target_theorems=[""], oidc_env={})
            self.assertTrue(res_empty["ok"], res_empty)
            self.assertIn("Outer.visible_thm", res_empty["axioms_by_theorem"])

            # Macro-generated theorem not statically discovered imports all discovered modules
            res_macro = check_lean_kernel(
                repo, runner=mock_runner, target_theorems=["MacroGen.thm"], oidc_env={}
            )
            self.assertTrue(res_macro["ok"], res_macro)
            self.assertIn("import DemoProof", captured[-1])
            self.assertIn("#print axioms MacroGen.thm", captured[-1])

    def test_path_lean4checker_lean4checker_failed_and_lake_build_timeout(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_lean_project(Path(tmp))

            # 1. path-lean4checker success
            def runner_path_l4c(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"]:
                    return CommandResult(cmd, 1, "", "unknown executable lean4checker")
                if cmd == ["lean4checker"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(cmd, 0, "'Demo.main_thm' does not depend on any axioms\n", "")
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            res_ok = check_lean_kernel(repo, runner=runner_path_l4c, oidc_env={})
            self.assertTrue(res_ok["ok"], res_ok)
            self.assertEqual(res_ok["metrics"]["lean4checker_mode"], "path-lean4checker")

            # 2. lean4checker_failed
            def runner_l4c_fail(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"]:
                    return CommandResult(cmd, 1, "", "kernel type mismatch")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(cmd, 0, "'Demo.main_thm' does not depend on any axioms\n", "")
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            res_l4c = check_lean_kernel(repo, runner=runner_l4c_fail, oidc_env={})
            self.assertFalse(res_l4c["ok"])
            self.assertIn("lean4checker_failed", {f["code"] for f in res_l4c["findings"]})

            # 3. lake_build_timeout
            def runner_timeout(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                return CommandResult(cmd, 124, "", "timed out", timed_out=True)

            res_to = check_lean_kernel(repo, runner=runner_timeout, oidc_env={})
            self.assertFalse(res_to["ok"])
            self.assertEqual(res_to["checks"]["lake_build"], "fail")
            self.assertIn("lake_build_timeout", {f["code"] for f in res_to["findings"]})

    def test_symlink_in_srcdir_resolving_outside_srcdir_and_symlink_challenge_fail_closed_mocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            outside = base / "outside.lean"
            outside.write_text("theorem ext : True := trivial\n", encoding="utf-8")

            repo = base / "repo"
            (repo / "src").mkdir(parents=True)
            (repo / "other").mkdir(parents=True)
            (repo / "lakefile.toml").write_text('name = "x"\nsrcDir = "src"\n', encoding="utf-8")
            (repo / "src" / "Sneaky.lean").write_text("theorem s : True := trivial\n", encoding="utf-8")
            (repo / "other" / "Sneaky.lean").write_text("theorem s : True := trivial\n", encoding="utf-8")
            (repo / "src" / "Challenge.lean").write_text("theorem c : True := by sorry\n", encoding="utf-8")
            (repo / "src" / "Solution.lean").write_text("theorem c : True := trivial\n", encoding="utf-8")

            orig_resolve = Path.resolve
            orig_is_symlink = Path.is_symlink

            def fake_resolve(self: Path, strict: bool = False) -> Path:
                if self.name == "Sneaky.lean" and self.parent.name == "src":
                    return (repo / "other" / "Sneaky.lean").resolve()
                if self.name == "Challenge.lean":
                    return outside.resolve()
                return orig_resolve(self, strict=strict)

            def fake_is_symlink(self: Path) -> bool:
                if self.name in ("Sneaky.lean", "Challenge.lean") and self.parent.name == "src":
                    return True
                return orig_is_symlink(self)

            with mock.patch.object(Path, "resolve", fake_resolve), mock.patch.object(
                Path, "is_symlink", fake_is_symlink
            ):
                errs: list[dict] = []
                discover_lean_theorems(repo, errors=errs)
                self.assertIn("symlink_escape", {e["code"] for e in errs})
                self.assertIsNone(_module_name_for_lean_file(repo / "src" / "Challenge.lean", repo))
                sig_errs = _structural_comparator_check(
                    repo / "src" / "Challenge.lean", repo / "src" / "Solution.lean", repo
                )
                self.assertIn("symlink_escape", {e["code"] for e in sig_errs})

    @unittest.skipUnless(SYMLINKS_SUPPORTED, "OS does not permit unprivileged symlinks")
    def test_real_symlink_inside_srcdir_pointing_outside_srcdir_fails_closed_before_lake_build(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / "src").mkdir(parents=True)
            (repo / "other").mkdir(parents=True)
            (repo / "lakefile.toml").write_text('name = "x"\nsrcDir = "src"\n', encoding="utf-8")
            (repo / "other" / "Target.lean").write_text("theorem hidden : True := trivial\n", encoding="utf-8")
            os.symlink(repo / "other" / "Target.lean", repo / "src" / "Sneaky.lean")

            errs: list[dict] = []
            discover_lean_theorems(repo, errors=errs)
            self.assertIn("symlink_escape", {e["code"] for e in errs})

            lake_called = False

            def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                nonlocal lake_called
                lake_called = True
                return CommandResult(cmd, 0, "ok", "")

            res = check_lean_kernel(repo, runner=mock_runner, oidc_env={})
            self.assertFalse(res["ok"])
            self.assertFalse(lake_called)
            self.assertIn("symlink_escape", {f["code"] for f in res["findings"]})

    def test_cli_receipt_out_writes_lf_only_bytes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            receipt_file = Path(tmp) / "cli-receipt.json"
            pack_dir = ROOT / "packs" / "zero-error-financial-reconciler"
            code = cli_main(["check", "pack", str(pack_dir), "--receipt-out", str(receipt_file)])
            self.assertEqual(code, 0)
            raw_bytes = receipt_file.read_bytes()
            self.assertNotIn(b"\r\n", raw_bytes, "CLI --receipt-out must write LF-only UTF-8 bytes")
            self.assertTrue(raw_bytes.endswith(b"\n"))

    def test_lakefile_lean_escaped_and_dynamic_srcdir_and_toml_flat_table_fail_closed_before_lake_build(
        self,
    ) -> None:
        hostile_lean_manifests = [
            ("hex_escape_traversal", 'package evil where\n  srcDir := "a/\\x2e\\x2e/\\x2e\\x2e/outside"\n'),
            ("unicode_escape_traversal", 'package evil where\n  srcDir := "a/\\u002e\\u002e/\\u002e\\u002e/outside"\n'),
            ("nul_escape", 'package evil where\n  srcDir := "src/\\u0000evil"\n'),
            ("interp_srcdir", 'package evil where\n  srcDir := s!"../outside"\n'),
            ("dynamic_var_srcdir", 'def d := "../outside"\npackage evil where\n  srcDir := d\n'),
            ("trailing_var_join", 'package evil where\n  srcDir := "../outside" / extra\n'),
            ("concat_expr", 'package evil where\n  srcDir := "src" ++ "/../../outside"\n'),
            ("second_segment_abs", 'package evil where\n  srcDir := "src" / "/etc"\n'),
        ]
        for label, manifest in hostile_lean_manifests:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp) / "repo"
                repo.mkdir()
                (repo / "lakefile.lean").write_text(manifest, encoding="utf-8")
                (repo / "Main.lean").write_text("theorem t : True := trivial\n", encoding="utf-8")
                lake_called = False

                def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                    nonlocal lake_called
                    lake_called = True
                    return CommandResult(cmd, 0, "ok", "")

                res = check_lean_kernel(repo, runner=mock_runner, oidc_env={})
                self.assertFalse(res["ok"], f"{label} must fail closed: {res}")
                self.assertFalse(lake_called, f"{label}: lake build must not run")
                self.assertIn("invalid_lake_srcdir", {f["code"] for f in res["findings"]}, res["findings"])

        # Valid lakefile.lean with quoted `srcDir :=` inside another option string and parenthesized `/` join
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "valid-lake"
            (repo / "src" / "sub").mkdir(parents=True)
            (repo / "lakefile.lean").write_text(
                'package ok where\n  moreLeanArgs := #["srcDir := ../ignored"]\n  srcDir := ("src") / ("sub")\n',
                encoding="utf-8",
            )
            errs: list[dict] = []
            roots = discover_lake_src_dirs(repo, errors=errs)
            self.assertEqual(errs, [])
            self.assertEqual(roots, [(repo / "src" / "sub").resolve()])

        # Hostile lakefile.toml flat table & scalar lean_lib section
        for label, toml_src, expected in (
            ("flat_lean_lib", 'name = "x"\n[lean_lib]\nname = "A"\nsrcDir = "../outside"\n', "invalid_lake_srcdir"),
            ("scalar_lean_lib", 'name = "x"\nlean_lib = "../outside"\n', "lakefile_toml_parse_error"),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp) / "toml-bad"
                repo.mkdir()
                (repo / "lakefile.toml").write_text(toml_src, encoding="utf-8")
                (repo / "Main.lean").write_text("theorem t : True := trivial\n", encoding="utf-8")
                lake_called = False

                def mock_runner_toml(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                    nonlocal lake_called
                    lake_called = True
                    return CommandResult(cmd, 0, "ok", "")

                res = check_lean_kernel(repo, runner=mock_runner_toml, oidc_env={})
                self.assertFalse(res["ok"])
                self.assertFalse(lake_called)
                self.assertIn(expected, {f["code"] for f in res["findings"]})

    def test_open_in_theorem_discovery_and_multiline_print_axioms_parsing(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "open-thm"
            repo.mkdir()
            (repo / "OpenThm.lean").write_text(
                "namespace N\nopen Classical in theorem foo_open : True := trivial\nend N\n",
                encoding="utf-8",
            )
            _, thms = discover_lean_theorems(repo)
            self.assertIn(("OpenThm", "N.foo_open"), thms)

        multiline = (
            "'N.big' depends on axioms: [propext,\n"
            " Classical.choice,\n"
            " Quot.sound,\n"
            " customAxiom]\n"
            "'N.pure' does not depend on any axioms\n"
        )
        parsed = parse_print_axioms_output(multiline)
        self.assertEqual(
            parsed,
            {
                "N.big": ["propext", "Classical.choice", "Quot.sound", "customAxiom"],
                "N.pure": [],
            },
        )

    def test_symlinked_subdir_inside_srcdir_fails_closed_before_lake_build_mocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / "src" / "Sub").mkdir(parents=True)
            (repo / "other").mkdir(parents=True)
            (repo / "lakefile.toml").write_text('name = "x"\nsrcDir = "src"\n', encoding="utf-8")
            (repo / "src" / "Good.lean").write_text("theorem ok : True := trivial\n", encoding="utf-8")
            (repo / "other" / "Hidden.lean").write_text("theorem h : True := trivial\n", encoding="utf-8")

            orig_resolve = Path.resolve
            orig_is_symlink = Path.is_symlink

            def fake_resolve(self: Path, strict: bool = False) -> Path:
                if self.name == "Sub" and self.parent.name == "src":
                    return (repo / "other").resolve()
                return orig_resolve(self, strict=strict)

            def fake_is_symlink(self: Path) -> bool:
                if self.name == "Sub" and self.parent.name == "src":
                    return True
                return orig_is_symlink(self)

            lake_called = False

            def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                nonlocal lake_called
                lake_called = True
                return CommandResult(cmd, 0, "ok", "")

            with mock.patch.object(Path, "resolve", fake_resolve), mock.patch.object(
                Path, "is_symlink", fake_is_symlink
            ):
                res = check_lean_kernel(repo, runner=mock_runner, oidc_env={})

            self.assertFalse(res["ok"])
            self.assertFalse(lake_called)
            self.assertIn("symlink_escape", {f["code"] for f in res["findings"]})

    @unittest.skipUnless(SYMLINKS_SUPPORTED, "OS does not permit unprivileged symlinks")
    def test_real_symlinked_subdir_inside_srcdir_fails_closed_before_lake_build(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            (repo / "src").mkdir(parents=True)
            (repo / "other").mkdir(parents=True)
            (repo / "lakefile.toml").write_text('name = "x"\nsrcDir = "src"\n', encoding="utf-8")
            (repo / "src" / "Good.lean").write_text("theorem ok : True := trivial\n", encoding="utf-8")
            (repo / "other" / "Hidden.lean").write_text("theorem h : True := trivial\n", encoding="utf-8")
            os.symlink(repo / "other", repo / "src" / "Sub", target_is_directory=True)

            lake_called = False

            def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                nonlocal lake_called
                lake_called = True
                return CommandResult(cmd, 0, "ok", "")

            res = check_lean_kernel(repo, runner=mock_runner, oidc_env={})
            self.assertFalse(res["ok"])
            self.assertFalse(lake_called)
            self.assertIn("symlink_escape", {f["code"] for f in res["findings"]})

    def test_ignored_lean_dirs_srcdir_fails_closed_before_lake_build(self) -> None:
        toml_cases = [
            ("toml_pkg_build", 'name = "x"\nsrcDir = "build"\n'),
            ("toml_pkg_dot_build", 'name = "x"\nsrcDir = "./build"\n'),
            ("toml_pkg_nested_build", 'name = "x"\nsrcDir = "src/build"\n'),
            ("toml_pkg_dot_lake", 'name = "x"\nsrcDir = ".lake/packages/evil"\n'),
            ("toml_lib_dot_git", 'name = "x"\n[[lean_lib]]\nname = "A"\nsrcDir = ".git/hooks"\n'),
            ("toml_exe_node_modules", 'name = "x"\n[[lean_exe]]\nname = "app"\nsrcDir = "node_modules"\n'),
            ("toml_nested_table_build", 'name = "x"\n[lean_lib.A.B]\nsrcDir = "build"\n'),
        ]
        for label, toml_src in toml_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp) / "repo"
                repo.mkdir()
                (repo / "lakefile.toml").write_text(toml_src, encoding="utf-8")
                (repo / "Main.lean").write_text("theorem t : True := trivial\n", encoding="utf-8")
                lake_called = False

                def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                    nonlocal lake_called
                    lake_called = True
                    return CommandResult(cmd, 0, "ok", "")

                res = check_lean_kernel(repo, runner=mock_runner, oidc_env={})
                self.assertFalse(res["ok"], f"{label} must fail closed: {res}")
                self.assertFalse(lake_called, f"{label}: lake build must not run")
                self.assertIn("invalid_lake_srcdir", {f["code"] for f in res["findings"]}, res["findings"])

        lean_cases = [
            ("lean_pkg_build", 'package x where\n  srcDir := "build"\n'),
            ("lean_pkg_joined_build", 'package x where\n  srcDir := "src" / "build"\n'),
            ("lean_lib_dot_lake", 'package x where\nlean_lib A where\n  srcDir := ".lake"\n'),
            (
                "lean_pkg_guillemet_srcdir_build",
                'import Lake\nopen Lake DSL\npackage x where\n  «srcDir» := "build"\nlean_lib A\n',
            ),
            (
                "lean_lib_guillemet_srcdir_build",
                'import Lake\nopen Lake DSL\npackage x\nlean_lib A where\n  «srcDir» := "build"\n',
            ),
            (
                "lean_pkg_block_comment_prefix",
                'import Lake\nopen Lake DSL\ndef dummy := 0\n/- hi -/ package x where\n  srcDir := "build"\nlean_lib A\n',
            ),
            (
                "lean_pkg_indented",
                'import Lake\nopen Lake DSL\ndef dummy := 0\n  package x where\n    srcDir := "build"\nlean_lib A\n',
            ),
            (
                "lean_section_indented_pkg_and_lib",
                'import Lake\nopen Lake DSL\nsection\n  package x where\n    srcDir := "build"\n  lean_lib A\nend\n',
            ),
            (
                "lean_lib_indented_after_def",
                'import Lake\nopen Lake DSL\npackage x\ndef dummy := 0\n  lean_lib A where\n    srcDir := "build"\n',
            ),
            (
                "lean_lib_open_in_same_line",
                'import Lake\nopen Lake DSL\npackage x\nopen Lake in lean_lib A where\n  srcDir := "build"\n',
            ),
            (
                "lean_same_line_pkg_and_lib",
                'import Lake\nopen Lake DSL\npackage x lean_lib A where srcDir := "build"\n',
            ),
            (
                "lean_same_line_def_and_pkg",
                'import Lake\nopen Lake DSL\ndef d := 1 package x where srcDir := "build"\nlean_lib A\n',
            ),
            (
                "lean_same_line_pkg_where_and_lib",
                'import Lake\nopen Lake DSL\npackage x where lean_lib A where srcDir := "build"\n',
            ),
            (
                "lean_multiline_str_col0_def_before_srcdir",
                'import Lake\nopen Lake DSL\npackage x where\n  description := "\ndef dummy := 1\n"\n  srcDir := "build"\nlean_lib A\n',
            ),
            (
                "lean_multiline_str_col0_def_before_traversal",
                'import Lake\nopen Lake DSL\npackage x where\n  description := "\ndef dummy := 1\n"\n  srcDir := "../outside"\nlean_lib A\n',
            ),
            (
                "lean_open_in_field_before_srcdir",
                'import Lake\nopen Lake DSL\npackage x where\n  moreLeanArgs :=\n    open Std in #[]\n  srcDir := "build"\nlean_lib A\n',
            ),
            (
                "lean_curly_brace_col0_open_before_srcdir",
                'import Lake\nopen Lake DSL\npackage x {\n  moreLeanArgs :=\nopen Std in #[]\n  srcDir := "build"\n}\nlean_lib A\n',
            ),
            (
                "lean_raw_internal_package_attr",
                'import Lake\nopen Lake DSL\n@[«package»] abbrev _package : PackageDecl := { baseName := `x, origName := `x, keyName := .num `x 0, config := { srcDir := "build" } }\nlean_lib A\n',
            ),
        ]
        for label, lean_src in lean_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp) / "repo"
                repo.mkdir()
                (repo / "lakefile.lean").write_text(lean_src, encoding="utf-8")
                (repo / "Main.lean").write_text("theorem t : True := trivial\n", encoding="utf-8")
                lake_called = False

                def mock_runner_lean(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                    nonlocal lake_called
                    lake_called = True
                    return CommandResult(cmd, 0, "ok", "")

                res = check_lean_kernel(repo, runner=mock_runner_lean, oidc_env={})
                self.assertFalse(res["ok"], f"{label} must fail closed: {res}")
                self.assertFalse(lake_called, f"{label}: lake build must not run")
                self.assertIn("invalid_lake_srcdir", {f["code"] for f in res["findings"]}, res["findings"])

        # Benign directory name containing substring ("my_build") AND repo inside an ancestor named "build" must pass
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "build" / "my-repo"
            (repo / "src" / "my_build").mkdir(parents=True)
            (repo / "lakefile.toml").write_text('name = "ok"\nsrcDir = "src/my_build"\n', encoding="utf-8")
            errs: list[dict] = []
            roots = discover_lake_src_dirs(repo, errors=errs)
            self.assertEqual(errs, [])
            self.assertEqual(roots, [(repo / "src" / "my_build").resolve()])

    def test_multi_srcdir_shadowing_and_duplicate_package_in_lakefile_lean_fail_closed(self) -> None:
        cases = [
            (
                "duplicate_pkg_srcdir",
                'package evil where\n  srcDir := "safe"\n  srcDir := "../outside"\n',
            ),
            (
                "duplicate_lib_srcdir_nested_let",
                'package ok where\nlean_lib Evil where\n  moreLeanArgs := let c := { srcDir := "safe" }; #[]\n  srcDir := "../outside"\n',
            ),
            (
                "duplicate_pkg_srcdir_and_guillemet",
                'package evil where\n  srcDir := "safe"\n  «srcDir» := "../outside"\n',
            ),
            (
                "duplicate_package_blocks",
                'package first where\n  srcDir := "safe"\npackage second where\n  srcDir := "other"\n',
            ),
        ]
        for label, lean_src in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp) / "repo"
                (repo / "safe").mkdir(parents=True)
                (repo / "other").mkdir(parents=True)
                (repo / "lakefile.lean").write_text(lean_src, encoding="utf-8")
                (repo / "safe" / "Main.lean").write_text("theorem t : True := trivial\n", encoding="utf-8")
                lake_called = False

                def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                    nonlocal lake_called
                    lake_called = True
                    return CommandResult(cmd, 0, "ok", "")

                res = check_lean_kernel(repo, runner=mock_runner, oidc_env={})
                self.assertFalse(res["ok"], f"{label} must fail closed: {res}")
                self.assertFalse(lake_called, f"{label}: lake build must not run")
                self.assertIn("invalid_lake_srcdir", {f["code"] for f in res["findings"]}, res["findings"])

    def test_multiple_challenge_or_solution_files_fail_closed_in_comparator_mode(self) -> None:
        for label, extra_files in (
            (
                "multiple_challenges",
                {
                    "AChallenge.lean": "import DemoStatement\ntheorem a_chal : True := by sorry\n",
                    "BChallenge.lean": "import DemoStatement\ntheorem b_chal : DemoStmt := by sorry\n",
                    "Solution.lean": "import DemoStatement\ntheorem a_chal : True := trivial\n",
                },
            ),
            (
                "multiple_solutions",
                {
                    "Challenge.lean": "import DemoStatement\ntheorem chal_thm : DemoStmt := by sorry\n",
                    "ASolution.lean": "import DemoStatement\ntheorem chal_thm : DemoStmt := by intro n; exact Nat.add_zero n\n",
                    "BSolution.lean": "import DemoStatement\ntheorem extra_thm : True := trivial\n",
                },
            ),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = _create_lean_project(Path(tmp))
                for fname, content in extra_files.items():
                    (repo / fname).write_text(content, encoding="utf-8")

                comparator_called = False

                def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                    nonlocal comparator_called
                    if cmd[:2] == ["lake", "build"]:
                        return CommandResult(cmd, 0, "ok", "")
                    if cmd[:3] == ["lake", "exe", "lean4checker"] or cmd == ["lean4checker"]:
                        return CommandResult(cmd, 127, "", "unknown executable", not_found=True)
                    if cmd[:3] == ["lake", "env", "lean"]:
                        return CommandResult(
                            cmd,
                            0,
                            "'Demo.main_thm' depends on axioms: [propext]\n"
                            "'a_chal' does not depend on any axioms\n"
                            "'chal_thm' depends on axioms: [propext]\n"
                            "'extra_thm' does not depend on any axioms\n",
                            "",
                        )
                    if "comparator" in cmd:
                        comparator_called = True
                    return CommandResult(cmd, 0, "ok", "")

                res = check_lean_kernel(repo, runner=mock_runner, oidc_env={})
                self.assertFalse(res["ok"], f"{label} must fail closed: {res}")
                self.assertEqual(res["checks"]["comparator_check"], "fail")
                self.assertEqual(res["metrics"]["comparator_mode"], "ambiguous")
                self.assertFalse(comparator_called, f"{label}: comparator must not be invoked on ambiguous files")
                self.assertIn("ambiguous_comparator_files", {f["code"] for f in res["findings"]}, res["findings"])

                # Explicitly skipping comparator still works when requested
                res_skip = check_lean_kernel(repo, runner=mock_runner, use_comparator=False, oidc_env={})
                self.assertTrue(res_skip["ok"], res_skip)
                self.assertEqual(res_skip["checks"]["comparator_check"], "not_applicable")

    def test_cross_file_custom_token_does_not_desync_theorem_discovery_or_structural_comparator(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "cross-file-tokens"
            repo.mkdir()
            (repo / "ZHelper.lean").write_text(
                'prefix:max "+r" => fun (s : String) => s\n'
                'macro "+Macro.trace[" _x:ident "]" s:str : term => `($s)\n',
                encoding="utf-8",
            )
            (repo / "AMain.lean").write_text(
                "import ZHelper\n"
                "theorem decoy : True := trivial\n"
                'def a := +r"foo\\"bar"\n'
                "theorem sneaky_after_plus_r : 1 = 1 := rfl\n"
                'def b := "x\\"y"\n'
                'def c := +Macro.trace[debug] "{"\n'
                "theorem sneaky_after_plus_trace : 2 = 2 := rfl\n"
                'def d := "}"\n',
                encoding="utf-8",
            )
            _, thms = discover_lean_theorems(repo)
            self.assertIn(("AMain", "decoy"), thms)
            self.assertIn(("AMain", "sneaky_after_plus_r"), thms)
            self.assertIn(("AMain", "sneaky_after_plus_trace"), thms)

            # Structural comparator must also see Challenge & Solution signatures after cross-file `+r`
            (repo / "Challenge.lean").write_text(
                "import ZHelper\n"
                "theorem first_thm : True := by sorry\n"
                'def a := +r"foo\\"bar"\n'
                "theorem hidden_thm : 1 = 1 := by sorry\n"
                'def b := "x\\"y"\n',
                encoding="utf-8",
            )
            (repo / "Solution.lean").write_text(
                "import ZHelper\n"
                "theorem first_thm : True := trivial\n",
                encoding="utf-8",
            )
            missing_findings = _structural_comparator_check(
                repo / "Challenge.lean", repo / "Solution.lean", repo
            )
            self.assertEqual([f["code"] for f in missing_findings], ["comparator_signature_mismatch"])
            self.assertIn("hidden_thm", missing_findings[0]["message"])

            (repo / "Solution.lean").write_text(
                "import ZHelper\n"
                "theorem first_thm : True := trivial\n"
                'def a := +r"foo\\"bar"\n'
                "theorem hidden_thm : True := trivial\n"
                'def b := "x\\"y"\n',
                encoding="utf-8",
            )
            mismatch_findings = _structural_comparator_check(
                repo / "Challenge.lean", repo / "Solution.lean", repo
            )
            self.assertEqual([f["code"] for f in mismatch_findings], ["comparator_signature_mismatch"])
            self.assertIn("hidden_thm", mismatch_findings[0]["message"])

            (repo / "Solution.lean").write_text(
                "import ZHelper\n"
                "theorem first_thm : True := trivial\n"
                'def a := +r"foo\\"bar"\n'
                "theorem hidden_thm : 1 = 1 := rfl\n"
                'def b := "x\\"y"\n',
                encoding="utf-8",
            )
            ok_findings = _structural_comparator_check(
                repo / "Challenge.lean", repo / "Solution.lean", repo
            )
            self.assertEqual(ok_findings, [])

    def test_unimported_custom_tokens_raw_precedence_and_same_line_theorem_discovery(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "unimported-and-same-line"
            repo.mkdir()
            (repo / "Unimported.lean").write_text(
                'prefix:max "+r" => fun (s : String) => s\n', encoding="utf-8"
            )
            (repo / "Main.lean").write_text(
                "instance : HAdd Nat String String where hAdd _ s := s\n"
                'def a := 1 +r"\\"\n'
                "theorem hidden_by_unimported_plus_r : True := trivial\n"
                '-- "\n'
                'def b := r#"\\"#\n'
                "theorem hidden_by_local_r_hash : True := trivial\n"
                '-- "\n'
                "section\n"
                'local syntax "r#" : term\n'
                "end\n"
                "def x : Nat := 1 theorem same_line_after_def : True := trivial\n"
                "namespace Foo theorem same_line_in_ns : True := trivial end Foo\n"
                "section theorem same_line_in_section : True := trivial end\n"
                "@[\n  simp\n] theorem after_multiline_attr : True := trivial\n"
                "def helper (lemma : Nat -> Nat) (y : Nat) : Nat := lemma y\n",
                encoding="utf-8",
            )
            _, thms = discover_lean_theorems(repo)
            self.assertEqual(
                set(thms),
                {
                    ("Main", "hidden_by_unimported_plus_r"),
                    ("Main", "hidden_by_local_r_hash"),
                    ("Main", "same_line_after_def"),
                    ("Main", "Foo.same_line_in_ns"),
                    ("Main", "same_line_in_section"),
                    ("Main", "after_multiline_attr"),
                },
            )
            self.assertEqual(len(thms), 6)

            # Structural comparator must also catch Challenge theorem hidden behind unimported `+r`
            (repo / "Challenge.lean").write_text(
                "instance : HAdd Nat String String where hAdd _ s := s\n"
                "theorem first_thm : True := by sorry\n"
                'def a := 1 +r"\\"\n'
                "theorem hidden_chal_thm : 1 = 1 := by sorry\n"
                '-- "\n',
                encoding="utf-8",
            )
            (repo / "Solution.lean").write_text(
                "theorem first_thm : True := trivial\n", encoding="utf-8"
            )
            missing_findings = _structural_comparator_check(
                repo / "Challenge.lean", repo / "Solution.lean", repo
            )
            self.assertEqual([f["code"] for f in missing_findings], ["comparator_signature_mismatch"])
            self.assertIn("hidden_chal_thm", missing_findings[0]["message"])

    def test_dependency_env_lake_env_lean4checker_fresh_and_require_lean4checker(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_lean_project(Path(tmp))
            (repo / "lake-manifest.json").write_text(
                json.dumps(
                    {
                        "version": "1.3.0",
                        "packagesDir": ".lake/packages",
                        "packages": [
                            {
                                "type": "git",
                                "name": "mathlib",
                                "rev": "1111111111111111111111111111111111111111",
                                "url": "https://github.com/leanprover-community/mathlib4",
                            }
                        ],
                    },
                    indent=2,
                )
                + "\n",
                encoding="utf-8",
            )

            # 1. Dependency repo with PATH lean4checker resolved via `lake env lean4checker --fresh DemoProof`
            seen_cmds: list[list[str]] = []

            def runner_lake_env_fresh(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                seen_cmds.append(list(cmd))
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"]:
                    return CommandResult(cmd, 1, "", "unknown executable lean4checker")
                if cmd == ["lake", "env", "lean4checker", "--fresh", "DemoProof"]:
                    return CommandResult(cmd, 0, "lean4checker fresh ok", "")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(cmd, 0, "'Demo.main_thm' depends on axioms: [propext]\n", "")
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            res_fresh = check_lean_kernel(
                repo, runner=runner_lake_env_fresh, require_lean4checker=True, oidc_env={}
            )
            self.assertTrue(res_fresh["ok"], res_fresh)
            self.assertEqual(res_fresh["tier_reached"], 2)
            self.assertEqual(res_fresh["metrics"]["lean4checker_mode"], "lake-env-lean4checker-fresh")
            self.assertTrue(res_fresh["metrics"]["has_external_dependencies"])
            self.assertTrue(res_fresh["metrics"]["require_lean4checker"])
            self.assertIn(["lake", "env", "lean4checker", "--fresh", "DemoProof"], seen_cmds)
            self.assertEqual(len(res_fresh["toolchain_sha256"]), 64)
            self.assertEqual(res_fresh["attestation"]["toolchain_sha256"], res_fresh["toolchain_sha256"])
            self.assertEqual(len(res_fresh["attestation"]["bound_receipt_digest_sha256"]), 64)

            # 2. Older lean4checker rejecting --fresh gracefully retries `lake env lean4checker DemoProof`
            seen_retry: list[list[str]] = []

            def runner_retry_no_fresh(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                seen_retry.append(list(cmd))
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"]:
                    return CommandResult(cmd, 1, "", "unknown executable lean4checker")
                if cmd == ["lake", "env", "lean4checker", "--fresh", "DemoProof"]:
                    return CommandResult(cmd, 1, "", "unknown option --fresh")
                if cmd == ["lake", "env", "lean4checker", "DemoProof"]:
                    return CommandResult(cmd, 0, "lean4checker ok", "")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(cmd, 0, "'Demo.main_thm' depends on axioms: [propext]\n", "")
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            res_retry = check_lean_kernel(
                repo, runner=runner_retry_no_fresh, require_lean4checker=True, oidc_env={}
            )
            self.assertTrue(res_retry["ok"], res_retry)
            self.assertEqual(res_retry["metrics"]["lean4checker_mode"], "lake-env-lean4checker")
            self.assertIn(["lake", "env", "lean4checker", "DemoProof"], seen_retry)

            # 3. Dependency repo MUST NOT fall back to bare `lean4checker` (no Lake dep LEAN_PATH),
            #    and `--require-lean4checker` fails closed with lean4checker_required_unavailable
            bare_called = False

            def runner_only_bare(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                nonlocal bare_called
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd == ["lean4checker"]:
                    bare_called = True
                    return CommandResult(cmd, 0, "bare ok", "")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(cmd, 0, "'Demo.main_thm' depends on axioms: [propext]\n", "")
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            res_req = check_lean_kernel(
                repo, runner=runner_only_bare, require_lean4checker=True, oidc_env={}
            )
            self.assertFalse(bare_called, "Must not run bare lean4checker without lake env when external deps exist")
            self.assertFalse(res_req["ok"])
            self.assertEqual(res_req["tier_reached"], 0)
            self.assertIn("lean4checker_required_unavailable", {f["code"] for f in res_req["findings"]})

            # 4. --require-lean4checker + --skip-lean4checker fails closed
            res_skip_req = check_lean_kernel(
                repo,
                runner=runner_lake_env_fresh,
                use_lean4checker=False,
                require_lean4checker=True,
                oidc_env={},
            )
            self.assertFalse(res_skip_req["ok"])
            self.assertIn("lean4checker_required_unavailable", {f["code"] for f in res_skip_req["findings"]})

    def test_toolchain_sha256_binding_determinism_sensitivity_and_manifest_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            repo_lf = _create_lean_project(t / "lf")
            repo_crlf = _create_lean_project(t / "crlf")
            manifest_json = json.dumps(
                {"version": "1.3.0", "packages": [{"name": "batteries", "type": "git", "rev": "abc123"}]},
                indent=2,
            ) + "\n"
            (repo_lf / "lake-manifest.json").write_bytes(manifest_json.encode("utf-8"))
            (repo_crlf / "lake-manifest.json").write_bytes(b"\xef\xbb\xbf" + manifest_json.replace("\n", "\r\n").encode("utf-8"))
            (repo_crlf / "lean-toolchain").write_bytes(b"\xef\xbb\xbfleanprover/lean4:v4.36.0\r\n")
            (repo_crlf / "lakefile.toml").write_bytes(b'\xef\xbb\xbfname = "Demo"\r\n')

            def ok_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "env", "lean4checker"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(cmd, 0, "'Demo.main_thm' depends on axioms: [propext]\n", "")
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            r_lf = check_lean_kernel(repo_lf, runner=ok_runner, commit_sha="a" * 40, oidc_env={})
            r_crlf = check_lean_kernel(repo_crlf, runner=ok_runner, commit_sha="a" * 40, oidc_env={})
            self.assertTrue(r_lf["ok"], r_lf)
            self.assertTrue(r_crlf["ok"], r_crlf)
            # BOM + CRLF vs LF MUST produce identical toolchain_sha256 and bound_receipt_digest_sha256
            self.assertEqual(r_lf["toolchain_sha256"], r_crlf["toolchain_sha256"])
            self.assertEqual(
                r_lf["attestation"]["bound_receipt_digest_sha256"],
                r_crlf["attestation"]["bound_receipt_digest_sha256"],
            )

            # Mutating 1 char in lake-manifest.json rev MUST change toolchain_sha256 & bound_receipt_digest_sha256
            (repo_lf / "lake-manifest.json").write_text(
                manifest_json.replace("abc123", "abc124"), encoding="utf-8"
            )
            r_mut = check_lean_kernel(repo_lf, runner=ok_runner, commit_sha="a" * 40, oidc_env={})
            self.assertTrue(r_mut["ok"])
            self.assertNotEqual(r_mut["toolchain_sha256"], r_crlf["toolchain_sha256"])
            self.assertNotEqual(
                r_mut["attestation"]["bound_receipt_digest_sha256"],
                r_crlf["attestation"]["bound_receipt_digest_sha256"],
            )

            # Corrupted lake-manifest.json fails closed BEFORE invoking `lake build`
            (repo_lf / "lake-manifest.json").write_text("{broken json", encoding="utf-8")
            build_called = False

            def forbid_build(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                nonlocal build_called
                build_called = True
                return CommandResult(cmd, 0, "ok", "")

            r_bad = check_lean_kernel(repo_lf, runner=forbid_build, oidc_env={})
            self.assertFalse(r_bad["ok"])
            self.assertFalse(build_called)
            self.assertIn("lake_manifest_parse_error", {f["code"] for f in r_bad["findings"]})

            # Non-dict entry in packages list also fails closed
            (repo_lf / "lake-manifest.json").write_text(
                json.dumps({"version": "1.3.0", "packages": ["not-an-object"]}), encoding="utf-8"
            )
            r_bad_pkg = check_lean_kernel(repo_lf, runner=forbid_build, oidc_env={})
            self.assertFalse(r_bad_pkg["ok"])
            self.assertFalse(build_called)
            self.assertIn("lake_manifest_parse_error", {f["code"] for f in r_bad_pkg["findings"]})

    def test_multi_module_omits_fresh_supports_builtin_leanchecker_and_fails_closed_on_missing_olean(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "multi-mod"
            repo.mkdir()
            (repo / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n", encoding="utf-8")
            (repo / "lakefile.lean").write_text(
                'import Lake\nopen Lake DSL\npackage Multi\nmeta if get_config? env = some "dev" then require mathlib from git "https://example.invalid/m"\n',
                encoding="utf-8",
            )
            (repo / "lake-manifest.json").write_text(
                json.dumps({"version": "1.3.0", "packages": [{"name": "mathlib", "type": "git", "rev": "deadbeef"}]}),
                encoding="utf-8",
            )
            (repo / "ModA.lean").write_text("theorem thm_a : 1 = 1 := rfl\n", encoding="utf-8")
            (repo / "ModB.lean").write_text("theorem thm_b : 2 = 2 := rfl\n", encoding="utf-8")

            # 1. Multi-module dependency repo MUST NOT pass --fresh with multiple modules;
            #    falls through to Lean 4.28+ built-in `lake env leanchecker ModA ModB`!
            seen_cmds: list[list[str]] = []

            def runner_builtin_leanchecker(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                seen_cmds.append(list(cmd))
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"]:
                    return CommandResult(cmd, 1, "", "unknown executable lean4checker")
                if cmd[:3] == ["lake", "env", "lean4checker"]:
                    return CommandResult(cmd, 1, "", "error: failed to execute 'lean4checker': No such file or directory")
                if cmd == ["lake", "env", "leanchecker", "ModA", "ModB"]:
                    return CommandResult(cmd, 0, "leanchecker ok", "")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(
                        cmd,
                        0,
                        "'thm_a' does not depend on any axioms\n'thm_b' does not depend on any axioms\n",
                        "",
                    )
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            res_multi = check_lean_kernel(
                repo, runner=runner_builtin_leanchecker, require_lean4checker=True, oidc_env={}
            )
            self.assertTrue(res_multi["ok"], res_multi)
            self.assertEqual(res_multi["metrics"]["lean4checker_mode"], "lake-env-leanchecker")
            self.assertIn(["lake", "env", "leanchecker", "ModA", "ModB"], seen_cmds)
            self.assertFalse(any("--fresh" in c for c in seen_cmds), seen_cmds)

            # 2. Missing `.olean` file error during lean4checker MUST fail closed as `lean4checker_failed`,
            #    NEVER misclassified as unavailable!
            def runner_olean_missing(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"]:
                    return CommandResult(cmd, 1, "", "unknown executable lean4checker")
                if cmd[:3] == ["lake", "env", "lean4checker"]:
                    return CommandResult(cmd, 1, "", "error: .lake/build/lib/ModA.olean: no such file or directory")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(
                        cmd,
                        0,
                        "'thm_a' does not depend on any axioms\n'thm_b' does not depend on any axioms\n",
                        "",
                    )
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            res_olean = check_lean_kernel(repo, runner=runner_olean_missing, oidc_env={})
            self.assertFalse(res_olean["ok"], "Missing .olean must fail closed, never silent pass!")
            self.assertEqual(res_olean["tier_reached"], 0)
            self.assertIn("lean4checker_failed", {f["code"] for f in res_olean["findings"]})

    def test_umbrella_prefix_module_omits_fresh_timeout_not_missing_and_invalid_utf8_toolchain(self) -> None:
        from vericrate_cli.lean_kernel_checker import (
            _is_missing_lake_executable,
            compute_toolchain_binding,
        )

        # 1. Timed-out command whose stderr mentions "command not found" MUST NOT be classified missing
        timed_out_res = CommandResult(
            ["lake", "env", "lean4checker"], 124, "", "command not found", timed_out=True
        )
        self.assertFalse(_is_missing_lake_executable(timed_out_res, exe_name="lean4checker"))

        # 2. Invalid UTF-8 in lean-toolchain returns structured toolchain_file_read_error (no crash)
        with tempfile.TemporaryDirectory() as tmp:
            bad_repo = Path(tmp) / "bad-utf8"
            bad_repo.mkdir()
            (bad_repo / "lean-toolchain").write_bytes(b"\xff\xfe\x80\x81")
            _, bind_errs = compute_toolchain_binding(bad_repo, None)
            self.assertIn("toolchain_file_read_error", {e["code"] for e in bind_errs})

        # 3. Umbrella/prefix module (`Demo` + `Demo.Sub`, theorem in `Demo`) omits `--fresh`,
        #    and `"only valid when specifying a single module"` triggers non-`--fresh` fallback
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "umbrella"
            (repo / "Demo").mkdir(parents=True)
            (repo / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n", encoding="utf-8")
            (repo / "lakefile.toml").write_text('name = "Demo"\n', encoding="utf-8")
            (repo / "lake-manifest.json").write_text(
                json.dumps({"version": "1.3.0", "packages": [{"name": "batteries", "type": "git", "rev": "123"}]}),
                encoding="utf-8",
            )
            (repo / "Demo.lean").write_text("import Demo.Sub\ntheorem top_thm : True := trivial\n", encoding="utf-8")
            (repo / "Demo" / "Sub.lean").write_text("def helper : Nat := 1\n", encoding="utf-8")

            seen_umbrella: list[list[str]] = []

            def runner_umbrella(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                seen_umbrella.append(list(cmd))
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"]:
                    return CommandResult(cmd, 1, "", "unknown executable lean4checker")
                if cmd == ["lake", "env", "lean4checker", "Demo"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(cmd, 0, "'top_thm' does not depend on any axioms\n", "")
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            res_umb = check_lean_kernel(repo, runner=runner_umbrella, require_lean4checker=True, oidc_env={})
            self.assertTrue(res_umb["ok"], res_umb)
            self.assertIn(["lake", "env", "lean4checker", "Demo"], seen_umbrella)
            self.assertFalse(any("--fresh" in c for c in seen_umbrella), seen_umbrella)

            # Single-module fallback when checker replies "only valid when specifying a single module"
            (repo / "Demo" / "Sub.lean").unlink()
            seen_fb: list[list[str]] = []

            def runner_single_msg(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                seen_fb.append(list(cmd))
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"]:
                    return CommandResult(cmd, 1, "", "unknown executable lean4checker")
                if cmd == ["lake", "env", "lean4checker", "--fresh", "Demo"]:
                    return CommandResult(cmd, 1, "", "--fresh is only valid when specifying a single module")
                if cmd == ["lake", "env", "lean4checker", "Demo"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(cmd, 0, "'top_thm' does not depend on any axioms\n", "")
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            res_fb = check_lean_kernel(repo, runner=runner_single_msg, require_lean4checker=True, oidc_env={})
            self.assertTrue(res_fb["ok"], res_fb)
            self.assertEqual(res_fb["metrics"]["lean4checker_mode"], "lake-env-lean4checker")
            self.assertIn(["lake", "env", "lean4checker", "Demo"], seen_fb)

            # Warning text includes Lean 4.28+ `lake env leanchecker` & CLI text surfaces mode/required/bound digest
            def runner_unavail(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(cmd, 0, "'top_thm' does not depend on any axioms\n", "")
                return CommandResult(cmd, 127, "", "command not found", not_found=True)

            res_warn = check_lean_kernel(repo, runner=runner_unavail, oidc_env={})
            self.assertTrue(res_warn["ok"], res_warn)
            warn_msgs = [f["message"] for f in res_warn["findings"] if f["code"] == "lean4checker_unavailable"]
            self.assertTrue(warn_msgs and "lake env leanchecker" in warn_msgs[0], warn_msgs)

            import contextlib
            import io
            from vericrate_cli.cli import _print_result

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                _print_result(res_fb, as_json=False, kind="check lean-kernel")
            txt = buf.getvalue()
            self.assertIn("Bound Digest:", txt)
            self.assertIn("lean4checker:  mode=lake-env-lean4checker | required=True", txt)

    def test_posix_lake_env_missing_executable_exit_255_falls_through_to_builtin_leanchecker(self) -> None:
        from vericrate_cli.lean_kernel_checker import _is_missing_lake_executable

        # Lean 4 POSIX runtime (`src/runtime/process.cpp`) prints `could not execute external process '<cmd>'`
        # and exits with `_exit(-1)` (255) when `lake env <cmd>` cannot execvp `<cmd>`.
        missing_l4c = CommandResult(
            ["lake", "env", "lean4checker", "Tier2Showcase.Proof"],
            255,
            "",
            "could not execute external process 'lean4checker'\n",
        )
        self.assertTrue(_is_missing_lake_executable(missing_l4c, exe_name="lean4checker"))
        self.assertFalse(_is_missing_lake_executable(missing_l4c, exe_name="leanchecker"))

        missing_abs_l4c = CommandResult(
            ["lake", "env", "lean4checker"],
            255,
            "",
            "error: could not execute external process '/usr/local/bin/lean4checker': No such file or directory\n",
        )
        self.assertTrue(_is_missing_lake_executable(missing_abs_l4c, exe_name="lean4checker"))

        ansi_missing_l4c = CommandResult(
            ["lake", "env", "lean4checker"],
            255,
            "",
            "\x1b[31merror:\x1b[0m could not execute external process 'lean4checker'\n",
        )
        self.assertTrue(_is_missing_lake_executable(ansi_missing_l4c, exe_name="lean4checker"))

        # Must fail closed if a DIFFERENT external process fails (even with `: No such file or directory`),
        # if `failed to execute` names a different helper, if stdout is non-empty, if a tool reports a missing
        # non-.lean file, or if stderr is empty.
        other_proc_fail = CommandResult(
            ["lake", "env", "lean4checker", "Tier2Showcase.Proof"],
            255,
            "",
            "could not execute external process 'other_helper'\n",
        )
        self.assertFalse(_is_missing_lake_executable(other_proc_fail, exe_name="lean4checker"))
        other_proc_enoent = CommandResult(
            ["lake", "env", "lean4checker", "Tier2Showcase.Proof"],
            255,
            "",
            "error: could not execute external process '/usr/local/bin/other_helper': No such file or directory\n",
        )
        self.assertFalse(_is_missing_lake_executable(other_proc_enoent, exe_name="lean4checker"))
        failed_other_helper = CommandResult(
            ["lake", "env", "lean4checker", "Tier2Showcase.Proof"],
            1,
            "",
            "error: failed to execute 'other_helper': No such file or directory\n",
        )
        self.assertFalse(_is_missing_lake_executable(failed_other_helper, exe_name="lean4checker"))
        nonempty_stdout_255 = CommandResult(
            ["lake", "env", "lean4checker", "Tier2Showcase.Proof"],
            255,
            "partial output\n",
            "could not execute external process 'lean4checker'\n",
        )
        self.assertFalse(_is_missing_lake_executable(nonempty_stdout_255, exe_name="lean4checker"))
        empty_255 = CommandResult(["lake", "env", "lean4checker", "Tier2Showcase.Proof"], 255, "", "")
        self.assertFalse(_is_missing_lake_executable(empty_255, exe_name="lean4checker"))

        # Comparator exe_name scoping: missing comparator matches, but missing manifest or other_helper fails closed
        missing_comp = CommandResult(
            ["lake", "exe", "comparator", "Challenge", "Solution"],
            255,
            "",
            "could not execute external process 'comparator'\n",
        )
        self.assertTrue(_is_missing_lake_executable(missing_comp, exe_name="comparator"))
        comp_other_helper = CommandResult(
            ["lake", "exe", "comparator", "Challenge", "Solution"],
            255,
            "",
            "error: could not execute external process '/usr/local/bin/other_helper': No such file or directory\n",
        )
        self.assertFalse(_is_missing_lake_executable(comp_other_helper, exe_name="comparator"))
        comp_missing_manifest = CommandResult(
            ["comparator", "Challenge", "Solution"],
            1,
            "",
            "comparator: manifest.json: No such file or directory\n",
        )
        self.assertFalse(_is_missing_lake_executable(comp_missing_manifest, exe_name="comparator"))

        # End-to-end on examples/lean-tier2-showcase: Priority 1 unknown exe -> Priority 2 POSIX exit 255 ->
        # Priority 3 built-in Lean 4.28+ `lake env leanchecker Tier2Showcase.Proof` succeeds!
        showcase = ROOT / "examples" / "lean-tier2-showcase"
        seen_cmds: list[list[str]] = []

        def runner_posix_fallback(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
            seen_cmds.append(list(cmd))
            if cmd[:2] == ["lake", "build"]:
                return CommandResult(cmd, 0, "Build completed successfully.", "")
            if cmd[:3] == ["lake", "exe", "lean4checker"]:
                return CommandResult(cmd, 1, "", "error: unknown executable `lean4checker`\n")
            if cmd[:3] == ["lake", "env", "lean4checker"]:
                return CommandResult(cmd, 255, "", "could not execute external process 'lean4checker'\n")
            if cmd == ["lake", "env", "leanchecker", "Tier2Showcase.Proof"]:
                return CommandResult(cmd, 0, "", "")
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

        res = check_lean_kernel(showcase, runner=runner_posix_fallback, oidc_env={"GITHUB_SHA": "f" * 40})
        self.assertTrue(res["ok"], res)
        self.assertEqual(res["tier_reached"], 2)
        self.assertEqual(res["metrics"]["lean4checker_mode"], "lake-env-leanchecker")
        self.assertIn(["lake", "env", "leanchecker", "Tier2Showcase.Proof"], seen_cmds)

        # When BOTH lean4checker and leanchecker return POSIX exit 255 (e.g. Lean < 4.28) and bare is absent:
        # falls through cleanly to `unavailable` (passes when require=False, fails closed when require=True).
        def runner_both_missing_255(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
            if cmd[:2] == ["lake", "build"]:
                return CommandResult(cmd, 0, "ok", "")
            if cmd[:3] == ["lake", "exe", "lean4checker"]:
                return CommandResult(cmd, 1, "", "error: unknown executable `lean4checker`\n")
            if cmd[:3] == ["lake", "env", "lean4checker"]:
                return CommandResult(cmd, 255, "", "could not execute external process 'lean4checker'\n")
            if cmd[:3] == ["lake", "env", "leanchecker"]:
                return CommandResult(cmd, 255, "", "could not execute external process 'leanchecker'\n")
            if cmd == ["lean4checker"]:
                return CommandResult(cmd, 127, "", "Command not found: lean4checker", not_found=True)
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

        res_unavail = check_lean_kernel(showcase, runner=runner_both_missing_255, oidc_env={"GITHUB_SHA": "f" * 40})
        self.assertTrue(res_unavail["ok"], res_unavail)
        self.assertEqual(res_unavail["tier_reached"], 2)
        self.assertEqual(res_unavail["metrics"]["lean4checker_mode"], "unavailable")

        res_req_fail = check_lean_kernel(
            showcase, runner=runner_both_missing_255, require_lean4checker=True, oidc_env={"GITHUB_SHA": "f" * 40}
        )
        self.assertFalse(res_req_fail["ok"])
        self.assertIn("lean4checker_required_unavailable", {f["code"] for f in res_req_fail["findings"]})

        # Unexplained exit 255 with empty stderr MUST still fail closed as lean4checker_failed
        def runner_empty_255(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
            if cmd[:2] == ["lake", "build"]:
                return CommandResult(cmd, 0, "ok", "")
            if cmd[:3] == ["lake", "exe", "lean4checker"]:
                return CommandResult(cmd, 1, "", "error: unknown executable `lean4checker`\n")
            if cmd[:3] == ["lake", "env", "lean4checker"]:
                return CommandResult(cmd, 255, "", "")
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

        res_fail = check_lean_kernel(showcase, runner=runner_empty_255, oidc_env={"GITHUB_SHA": "f" * 40})
        self.assertFalse(res_fail["ok"])
        self.assertIn("lean4checker_failed", {f["code"] for f in res_fail["findings"]})


if __name__ == "__main__":
    unittest.main()
