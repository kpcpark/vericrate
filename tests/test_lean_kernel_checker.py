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

    def test_comparator_json_strict_parsing_and_security_rejections_before_lake_build(self) -> None:
        from vericrate_cli.lean_comparator import MAX_COMPARATOR_JSON_BYTES, load_comparator_config

        base_valid = {
            "challenge_module": "Challenge",
            "solution_module": "Solution",
            "theorem_names": ["challenge_thm"],
            "definition_names": [],
            "permitted_axioms": ["propext", "Classical.choice", "Quot.sound"],
            "enable_nanoda": False,
        }

        def _assert_rejected(
            raw_content: bytes | str,
            expected_code: str,
            *,
            extra_files: dict[str, str] | None = None,
            lakefile_toml: str | None = None,
        ) -> None:
            with tempfile.TemporaryDirectory() as tmp:
                repo = _create_lean_project(Path(tmp), with_challenge_solution=True)
                if lakefile_toml is not None:
                    (repo / "lakefile.toml").write_text(lakefile_toml, encoding="utf-8")
                for rel, txt in (extra_files or {}).items():
                    p = repo / rel
                    p.parent.mkdir(parents=True, exist_ok=True)
                    p.write_text(txt, encoding="utf-8")
                cfg_path = repo / "comparator.json"
                if isinstance(raw_content, bytes):
                    cfg_path.write_bytes(raw_content)
                else:
                    cfg_path.write_text(raw_content, encoding="utf-8")

                lake_called = False

                def fail_if_called(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                    nonlocal lake_called
                    lake_called = True
                    return CommandResult(cmd, 0, "ok", "")

                res = check_lean_kernel(repo, runner=fail_if_called, oidc_env={})
                self.assertFalse(res["ok"], f"Expected failure ({expected_code}) for {raw_content!r}")
                self.assertFalse(lake_called, f"lake build must NOT run on invalid comparator.json ({expected_code})")
                self.assertEqual(res["checks"]["comparator_check"], "fail")
                self.assertTrue(res["metrics"]["comparator_config_present"])
                self.assertEqual(res["metrics"]["comparator_source"], "comparator.json")
                codes = {f["code"] for f in res["findings"]}
                self.assertIn(expected_code, codes, f"Expected {expected_code} in {codes} ({res['findings']})")

        # Parse/encoding/size/Unicode/duplicate/non-finite rejections
        _assert_rejected('{"challenge_module":"Challenge","challenge_module":"Other","solution_module":"Solution","theorem_names":["challenge_thm"]}', "comparator_config_parse_error")
        _assert_rejected('{"challenge_module":"Challenge","solution_module":"Solution","theorem_names":["challenge_thm"],"enable_nanoda":NaN}', "comparator_config_parse_error")
        _assert_rejected(b'{"challenge_module":"Challenge\x00","solution_module":"Solution","theorem_names":["challenge_thm"]}', "comparator_config_parse_error")
        _assert_rejected('{"challenge_module":"Challenge\u202e","solution_module":"Solution","theorem_names":["challenge_thm"]}', "comparator_config_parse_error")
        _assert_rejected('{"challenge_module":"Challenge\\u202e","solution_module":"Solution","theorem_names":["challenge_thm"]}', "comparator_config_parse_error")
        _assert_rejected(b" " * (MAX_COMPARATOR_JSON_BYTES + 16), "comparator_config_parse_error")
        _assert_rejected("[]", "comparator_config_invalid")

        # Strict 6-key allowlist rejections
        for bad_key in ("args", "env", "binary", "challenge_file", "landrun"):
            bad = dict(base_valid)
            bad[bad_key] = "evil"
            _assert_rejected(json.dumps(bad), "comparator_config_invalid")

        # Flag injection rejections
        for field, val in (
            ("challenge_module", "--evil"),
            ("solution_module", "-flag"),
            ("theorem_names", ["--config"]),
            ("definition_names", ["-x"]),
            ("permitted_axioms", ["--allow-all"]),
        ):
            bad = dict(base_valid)
            bad[field] = val
            _assert_rejected(json.dumps(bad), "comparator_flag_injection")

        # Path traversal / scripts.* / ignored directory rejections
        for bad_mod in ("../Evil", "src/Challenge", "src\\Challenge", "C:Evil", "scripts.check", "build.Mod", ".lake.Mod"):
            bad = dict(base_valid)
            bad["solution_module"] = bad_mod
            _assert_rejected(json.dumps(bad), "comparator_path_traversal")

        # Non-standard axioms rejected
        for bad_ax in ("sorryAx", "Lean.ofReduceBool", "CustomAx"):
            bad = dict(base_valid)
            bad["permitted_axioms"] = ["propext", bad_ax]
            _assert_rejected(json.dumps(bad), "comparator_disallowed_axiom")

        # Structural config invariants
        bad_nanoda = dict(base_valid, enable_nanoda=1)
        _assert_rejected(json.dumps(bad_nanoda), "comparator_config_invalid")
        bad_empty = dict(base_valid, theorem_names=[], definition_names=[])
        _assert_rejected(json.dumps(bad_empty), "comparator_config_invalid")
        bad_vacuous_thm = dict(base_valid, theorem_names=[], definition_names=["Demo.spec_def"])
        _assert_rejected(json.dumps(bad_vacuous_thm), "comparator_config_invalid")
        bad_dup = dict(base_valid, theorem_names=["_root_.challenge_thm", "challenge_thm"])
        _assert_rejected(json.dumps(bad_dup), "comparator_config_invalid")
        bad_same = dict(base_valid, solution_module="Challenge")
        _assert_rejected(json.dumps(bad_same), "comparator_config_invalid")
        bad_sol_chal = dict(base_valid, solution_module="AltChallenge")
        _assert_rejected(
            json.dumps(bad_sol_chal),
            "comparator_config_invalid",
            extra_files={"AltChallenge.lean": "import DemoStatement\ntheorem challenge_thm : DemoStmt := by sorry\n"},
        )
        bad_missing = dict(base_valid, solution_module="MissingMod")
        _assert_rejected(json.dumps(bad_missing), "comparator_missing_module_file")

        # Ambiguous module across two Lake srcDirs fails closed
        ambig_toml = 'name = "demo"\n[[lean_lib]]\nname = "A"\nsrcDir = "src1"\n[[lean_lib]]\nname = "B"\nsrcDir = "src2"\n'
        _assert_rejected(
            json.dumps(base_valid),
            "comparator_ambiguous_module",
            lakefile_toml=ambig_toml,
            extra_files={
                "src1/Challenge.lean": "theorem challenge_thm : True := by sorry\n",
                "src1/Solution.lean": "theorem challenge_thm : True := trivial\n",
                "src2/Solution.lean": "theorem challenge_thm : True := trivial\n",
            },
        )

        # Symlinked comparator.json and symlinked module file fail closed via mocked is_symlink
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_lean_project(Path(tmp), with_challenge_solution=True)
            (repo / "comparator.json").write_text(json.dumps(base_valid), encoding="utf-8")
            orig_is_symlink = Path.is_symlink

            def sym_cfg(self: Path) -> bool:
                return True if self.name == "comparator.json" else orig_is_symlink(self)

            with mock.patch.object(Path, "is_symlink", sym_cfg):
                cfg, errs = load_comparator_config(repo, [repo])
            self.assertIsNone(cfg)
            self.assertIn("symlink_escape", {e["code"] for e in errs})

            def sym_sol(self: Path) -> bool:
                return True if self.name == "Solution.lean" else orig_is_symlink(self)

            with mock.patch.object(Path, "is_symlink", sym_sol):
                cfg2, errs2 = load_comparator_config(repo, [repo])
            self.assertIsNone(cfg2)
            self.assertIn("symlink_escape", {e["code"] for e in errs2})

    def test_comparator_json_external_cascade_precedence_and_rejection_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_lean_project(Path(tmp), with_challenge_solution=True)
            (repo / "Spec.lean").write_text(
                "namespace Demo\ndef spec_def : Prop := True\ntheorem spec_thm : spec_def := trivial\nend Demo\n",
                encoding="utf-8",
            )
            (repo / "Proof.lean").write_text(
                "namespace Demo\ndef spec_def : Prop := True\ntheorem spec_thm : spec_def := trivial\nend Demo\n",
                encoding="utf-8",
            )
            (repo / "comparator.json").write_text(
                json.dumps(
                    {
                        "challenge_module": "Spec",
                        "solution_module": "Proof",
                        "theorem_names": ["Demo.spec_thm"],
                        "definition_names": ["Demo.spec_def"],
                        "permitted_axioms": ["propext"],
                        "enable_nanoda": False,
                    }
                ),
                encoding="utf-8",
            )

            # 1. `lake comparator --config comparator.json` unknown option -> single retry `lake comparator comparator.json` succeeds
            captured_cmds: list[list[str]] = []
            captured_audit_src: list[str] = []

            def runner_retry(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                captured_cmds.append(list(cmd))
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"] or cmd[:3] == ["lake", "env", "lean4checker"] or cmd[:3] == ["lake", "env", "leanexport"] or cmd[:3] == ["lake", "env", "leanchecker"] or cmd == ["lean4checker"]:
                    return CommandResult(cmd, 127, "", "unknown executable", not_found=True)
                if cmd[:3] == ["lake", "env", "lean"]:
                    captured_audit_src.append(Path(cmd[3]).read_text(encoding="utf-8"))
                    return CommandResult(
                        cmd,
                        0,
                        "'Demo.main_thm' depends on axioms: [propext, Classical.choice]\n"
                        "'challenge_thm' does not depend on any axioms\n"
                        "'Demo.spec_thm' depends on axioms: [propext]\n"
                        "'Demo.spec_def' does not depend on any axioms\n",
                        "",
                    )
                if cmd == ["lake", "comparator", "--config", "comparator.json"]:
                    return CommandResult(cmd, 1, "", "error: unknown option '--config'\n")
                if cmd == ["lake", "comparator", "comparator.json"]:
                    return CommandResult(cmd, 0, "Comparator accepted Proof.\n", "")
                return CommandResult(cmd, 127, "", f"unexpected: {cmd}", not_found=True)

            res_ok = check_lean_kernel(repo, runner=runner_retry, require_comparator=True, oidc_env={})
            self.assertTrue(res_ok["ok"], res_ok)
            self.assertEqual(res_ok["checks"]["comparator_check"], "pass")
            self.assertEqual(res_ok["metrics"]["comparator_mode"], "lake-comparator")
            self.assertEqual(res_ok["metrics"]["comparator_source"], "comparator.json")
            self.assertTrue(res_ok["metrics"]["comparator_config_present"])
            self.assertTrue(res_ok["metrics"]["require_comparator"])
            self.assertEqual(res_ok["metrics"]["comparator_theorems"], ["Demo.spec_thm"])
            self.assertIn(["lake", "comparator", "--config", "comparator.json"], captured_cmds)
            self.assertIn(["lake", "comparator", "comparator.json"], captured_cmds)
            # Spec.lean excluded from #print axioms imports while Proof + Demo.spec_thm + Demo.spec_def are unioned
            self.assertIn("import Proof", captured_audit_src[-1])
            self.assertNotIn("import Spec", captured_audit_src[-1])
            self.assertIn("#print axioms Demo.spec_thm", captured_audit_src[-1])
            self.assertIn("#print axioms Demo.spec_def", captured_audit_src[-1])

            # 2. Cascade: missing `lake comparator` -> `lake exe` missing -> `lake env` succeeds
            def runner_lake_env(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(
                        cmd,
                        0,
                        "'Demo.main_thm' depends on axioms: [propext]\n"
                        "'challenge_thm' does not depend on any axioms\n"
                        "'Demo.spec_thm' depends on axioms: [propext]\n"
                        "'Demo.spec_def' does not depend on any axioms\n",
                        "",
                    )
                if cmd == ["lake", "comparator", "--config", "comparator.json"]:
                    return CommandResult(cmd, 1, "", "error: unknown command 'comparator'\n")
                if cmd == ["lake", "exe", "comparator", "comparator.json"]:
                    return CommandResult(cmd, 1, "", "error: unknown executable `comparator`\n")
                if cmd == ["lake", "env", "comparator", "comparator.json"]:
                    return CommandResult(cmd, 0, "ok", "")
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            res_env = check_lean_kernel(repo, runner=runner_lake_env, require_comparator=True, oidc_env={})
            self.assertTrue(res_env["ok"], res_env)
            self.assertEqual(res_env["metrics"]["comparator_mode"], "lake-env-comparator")

            # 3. External comparator panic/rejection (even exit 0!) fails closed immediately without fallback
            for label, comp_ret in (
                ("nonzero", CommandResult(["lake", "comparator", "--config", "comparator.json"], 1, "", "mismatch")),
                ("panic_exit0", CommandResult(["lake", "comparator", "--config", "comparator.json"], 0, "PANIC at Init", "")),
                ("rejects_exit0", CommandResult(["lake", "comparator", "--config", "comparator.json"], 0, "Comparator rejects the solution", "")),
                ("sorry_exit0", CommandResult(["lake", "comparator", "--config", "comparator.json"], 0, "declaration uses 'sorry'", "")),
            ):
                with self.subTest(case=label):
                    def runner_bad(cmd: list[str], cwd: Path, timeout_sec: int, _ret=comp_ret) -> CommandResult:
                        if cmd[:2] == ["lake", "build"]:
                            return CommandResult(cmd, 0, "ok", "")
                        if cmd[:3] == ["lake", "env", "lean"]:
                            return CommandResult(
                                cmd,
                                0,
                                "'Demo.main_thm' depends on axioms: [propext]\n"
                                "'challenge_thm' does not depend on any axioms\n"
                                "'Demo.spec_thm' depends on axioms: [propext]\n"
                                "'Demo.spec_def' does not depend on any axioms\n",
                                "",
                            )
                        if cmd == ["lake", "comparator", "--config", "comparator.json"]:
                            return _ret
                        return CommandResult(cmd, 127, "", "not found", not_found=True)

                    res_bad = check_lean_kernel(repo, runner=runner_bad, require_comparator=False, oidc_env={})
                    self.assertFalse(res_bad["ok"], f"{label} must fail closed")
                    self.assertEqual(res_bad["checks"]["comparator_check"], "fail")
                    self.assertEqual(res_bad["metrics"]["comparator_mode"], "lake-comparator")
                    self.assertIn("comparator_failed", {f["code"] for f in res_bad["findings"]})

            # 4. Stricter `permitted_axioms: ["propext"]` catches Classical.choice on Demo.spec_thm even under structural-fallback
            def runner_extra_ax(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(
                        cmd,
                        0,
                        "'Demo.main_thm' depends on axioms: [propext, Classical.choice]\n"
                        "'challenge_thm' does not depend on any axioms\n"
                        "'Demo.spec_thm' depends on axioms: [propext, Classical.choice]\n"
                        "'Demo.spec_def' does not depend on any axioms\n",
                        "",
                    )
                if cmd == ["lake", "comparator", "--config", "comparator.json"]:
                    return CommandResult(cmd, 1, "", "error: unknown command 'comparator'\n")
                return CommandResult(cmd, 127, "", "unknown executable comparator", not_found=True)

            res_ax = check_lean_kernel(repo, runner=runner_extra_ax, require_comparator=False, oidc_env={})
            self.assertFalse(res_ax["ok"])
            self.assertEqual(res_ax["checks"]["axiom_audit"], "fail")
            self.assertIn("disallowed_axiom", {f["code"] for f in res_ax["findings"]})

    def test_structural_fallback_isolation_require_comparator_and_upgraded_structural_parser(self) -> None:
        import contextlib
        import io

        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_lean_project(Path(tmp), with_challenge_solution=True)

            def runner_no_comp(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(
                        cmd,
                        0,
                        "'Demo.main_thm' depends on axioms: [propext]\n"
                        "'challenge_thm' does not depend on any axioms\n",
                        "",
                    )
                return CommandResult(cmd, 127, "", "unknown executable comparator", not_found=True)

            # 1. Without --require-comparator: structural fallback NEVER masquerades as "pass"
            res_fb = check_lean_kernel(repo, runner=runner_no_comp, require_comparator=False, oidc_env={})
            self.assertTrue(res_fb["ok"], res_fb)
            self.assertEqual(res_fb["tier_reached"], 2)
            self.assertEqual(res_fb["checks"]["comparator_check"], "structural_fallback")
            self.assertEqual(res_fb["metrics"]["comparator_mode"], "structural-fallback")
            self.assertEqual(res_fb["metrics"]["comparator_source"], "auto-detect")
            self.assertFalse(res_fb["metrics"]["comparator_config_present"])
            self.assertIn("comparator_unavailable", {f["code"] for f in res_fb["findings"]})
            # 7-key bound_receipt_digest_sha256 formula remains unchanged and binds checks["comparator_check"]
            expected_bound = hashlib.sha256(
                json.dumps(
                    {
                        "ok": res_fb["ok"],
                        "commit_sha": res_fb["commit_sha"],
                        "toolchain": res_fb["toolchain"],
                        "toolchain_sha256": res_fb["toolchain_sha256"],
                        "lean4checker_mode": res_fb["metrics"]["lean4checker_mode"],
                        "checks": res_fb["checks"],
                        "axioms_by_theorem": res_fb["axioms_by_theorem"],
                    },
                    sort_keys=True,
                    separators=(",", ":"),
                ).encode("utf-8")
            ).hexdigest()
            self.assertEqual(res_fb["attestation"]["bound_receipt_digest_sha256"], expected_bound)

            # 2. With --require-comparator: unavailable external comparator fails closed
            res_req = check_lean_kernel(repo, runner=runner_no_comp, require_comparator=True, oidc_env={})
            self.assertFalse(res_req["ok"])
            self.assertEqual(res_req["tier_reached"], 0)
            self.assertEqual(res_req["checks"]["comparator_check"], "fail")
            self.assertEqual(res_req["checks"]["kernel_check"], "fail")
            self.assertEqual(res_req["metrics"]["comparator_mode"], "unavailable")
            self.assertIn("comparator_required_unavailable", {f["code"] for f in res_req["findings"]})

            # 3. --require-comparator + --skip-comparator fails closed BEFORE lake build
            lake_called = False

            def runner_spy(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                nonlocal lake_called
                lake_called = True
                return CommandResult(cmd, 0, "ok", "")

            res_incompat = check_lean_kernel(
                repo, runner=runner_spy, use_comparator=False, require_comparator=True, oidc_env={}
            )
            self.assertFalse(res_incompat["ok"])
            self.assertFalse(lake_called)
            self.assertIn("comparator_required_incompatible", {f["code"] for f in res_incompat["findings"]})

        # 4. --require-comparator with no comparator.json and no Challenge/Solution fails closed
        with tempfile.TemporaryDirectory() as tmp:
            repo_plain = _create_lean_project(Path(tmp), with_challenge_solution=False)

            def runner_plain(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(cmd, 0, "'Demo.main_thm' depends on axioms: [propext]\n", "")
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            res_notgt = check_lean_kernel(repo_plain, runner=runner_plain, require_comparator=True, oidc_env={})
            self.assertFalse(res_notgt["ok"])
            self.assertEqual(res_notgt["checks"]["comparator_check"], "fail")
            self.assertEqual(res_notgt["metrics"]["comparator_mode"], "unavailable")
            self.assertIn("comparator_required_no_target", {f["code"] for f in res_notgt["findings"]})

        # 5. Upgraded structural parser: multiline headers + namespace scopes + duplicate fail-closed + required_decls
        with tempfile.TemporaryDirectory() as tmp:
            repo_s = Path(tmp) / "struct-test"
            repo_s.mkdir()
            chal = repo_s / "Challenge.lean"
            sol = repo_s / "Solution.lean"
            chal.write_text(
                "namespace Alpha\n"
                "section Helpers\n"
                "end Helpers\n"
                "@[simp]\n"
                "theorem multi_thm\n"
                "    (n : Nat)\n"
                "    (h : n = n) :\n"
                "    n + 0 = n := by\n"
                "  sorry\n"
                "end Alpha\n",
                encoding="utf-8",
            )
            sol.write_text(
                "namespace Alpha\n"
                "theorem multi_thm (n : Nat) (h : n = n) : n + 0 = n := by exact Nat.add_zero n\n"
                "end Alpha\n",
                encoding="utf-8",
            )
            self.assertEqual(_structural_comparator_check(chal, sol, repo_s, required_decls=("Alpha.multi_thm",)), [])
            # Missing required_decl fails closed
            miss_req = _structural_comparator_check(chal, sol, repo_s, required_decls=("Alpha.multi_thm", "Alpha.missing_def"))
            self.assertEqual([f["code"] for f in miss_req], ["comparator_signature_mismatch"])

            # Wrong namespace fails closed
            sol.write_text(
                "namespace Beta\n"
                "theorem multi_thm (n : Nat) (h : n = n) : n + 0 = n := by exact Nat.add_zero n\n"
                "end Beta\n",
                encoding="utf-8",
            )
            ns_err = _structural_comparator_check(chal, sol, repo_s)
            self.assertEqual([f["code"] for f in ns_err], ["comparator_signature_mismatch"])

            # Duplicate normalized declaration fails closed
            sol.write_text(
                "namespace Alpha\n"
                "theorem multi_thm (n : Nat) (h : n = n) : n + 0 = n := by exact Nat.add_zero n\n"
                "theorem _root_.Alpha.multi_thm (n : Nat) (h : n = n) : n + 0 = n := by exact Nat.add_zero n\n"
                "end Alpha\n",
                encoding="utf-8",
            )
            dup_err = _structural_comparator_check(chal, sol, repo_s)
            self.assertEqual([f["code"] for f in dup_err], ["comparator_duplicate_declaration"])

        # 6. CLI `--require-comparator` wiring and Comparator status line rendering
        fake_res = {
            "ok": True,
            "tier_reached": 2,
            "repo_dir": "/tmp/demo",
            "checks": {
                "static_preflight": "pass",
                "lake_build": "pass",
                "kernel_check": "pass",
                "axiom_audit": "pass",
                "comparator_check": "pass",
                "oidc_attested": False,
            },
            "axioms_by_theorem": {"Demo.t": []},
            "metrics": {
                "lean4checker_mode": "unavailable",
                "require_lean4checker": False,
                "comparator_mode": "lake-comparator",
                "require_comparator": True,
                "comparator_source": "comparator.json",
                "comparator_config_present": True,
            },
            "attestation": {"oidc_available": False, "oidc_attested": False},
            "findings": [],
        }
        buf = io.StringIO()
        with mock.patch("vericrate_cli.cli.check_lean_kernel", return_value=fake_res) as spy_cli:
            with contextlib.redirect_stdout(buf):
                rc = cli_main(["check", "lean-kernel", ".", "--require-comparator"])
        self.assertEqual(rc, 0)
        self.assertTrue(spy_cli.call_args.kwargs["require_comparator"])
        self.assertIn(
            "Comparator:    mode=lake-comparator | required=True | source=comparator.json | config=True",
            buf.getvalue(),
        )

    def test_structural_comparator_adversarial_syntax_and_real_junction_guards(self) -> None:
        import subprocess
        from vericrate_cli.lean_comparator import ComparatorConfig, load_comparator_config, run_lean_comparator
        from vericrate_cli.lean_comparator_structural import _extract_decl_sigs_from_cleaned_lean

        # 1. Adversarial Lean 4 syntax inside theorem/def types MUST NOT truncate headers into false-positive matches
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "syntax-hardening"
            repo.mkdir()
            chal = repo / "Challenge.lean"
            sol = repo / "Solution.lean"

            # |x| absolute value / norm notation
            chal.write_text("theorem abs_bound (x : Int) : |x| >= 0 := by sorry\n", encoding="utf-8")
            sol.write_text("theorem abs_bound (x : Int) : |0| = 0 := rfl\n", encoding="utf-8")
            self.assertEqual([f["code"] for f in _structural_comparator_check(chal, sol, repo)], ["comparator_signature_mismatch"])
            sol.write_text("theorem abs_bound (x : Int) : |x| >= 0 := by omega\n", encoding="utf-8")
            self.assertEqual(_structural_comparator_check(chal, sol, repo), [])

            # let / have local bindings inside type expressions
            chal.write_text("theorem let_thm (n : Nat) : let m := n + 1; have h : m > 0 := by omega; m > 0 := by sorry\n", encoding="utf-8")
            sol.write_text("theorem let_thm (n : Nat) : let m := 0; True := trivial\n", encoding="utf-8")
            self.assertEqual([f["code"] for f in _structural_comparator_check(chal, sol, repo)], ["comparator_signature_mismatch"])
            sol.write_text("theorem let_thm (n : Nat) : let m := n + 1; have h : m > 0 := by omega; m > 0 := by omega\n", encoding="utf-8")
            self.assertEqual(_structural_comparator_check(chal, sol, repo), [])

            # match ... with | ... and fun | ... inside type expressions
            chal.write_text("theorem match_thm (n : Nat) : match n with | 0 => False | _ => True := by sorry\n", encoding="utf-8")
            sol.write_text("theorem match_thm (n : Nat) : match n with | _ => True := trivial\n", encoding="utf-8")
            self.assertEqual([f["code"] for f in _structural_comparator_check(chal, sol, repo)], ["comparator_signature_mismatch"])

            chal.write_text("theorem fun_bar (f : Nat -> Bool) : f = fun | 0 => false | _ => true := by sorry\n", encoding="utf-8")
            sol.write_text("theorem fun_bar (f : Nat -> Bool) : f = fun | _ => true := by sorry\n", encoding="utf-8")
            self.assertEqual([f["code"] for f in _structural_comparator_check(chal, sol, repo)], ["comparator_signature_mismatch"])

            # Equation-compiler def with or-pattern still matches cleanly
            chal.write_text("def fib : Nat -> Nat\n  | 0 | 1 => 1\n  | n + 2 => fib n + fib (n + 1)\n", encoding="utf-8")
            sol.write_text("def fib : Nat -> Nat\n  | 0 => 1\n  | n + 1 => fib n\n", encoding="utf-8")
            self.assertEqual(_structural_comparator_check(chal, sol, repo), [])

            # Untyped pattern-matching def MUST NOT swallow the following theorem
            sigs, dups = _extract_decl_sigs_from_cleaned_lean(
                "def helper (x : Nat)\n  | 0 => 1\n  | n + 1 => n\n"
                "theorem real_thm (h : ‹True›) : 1 = 2 := by sorry\n"
            )
            self.assertEqual(dups, [])
            self.assertEqual(sigs, {"real_thm": "theorem (h : ‹True›) : 1 = 2"})

        # 2. Case-insensitive *Challenge.lean solution_module and double UTF-8 BOM rejected fail-closed
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "case-bom"
            repo.mkdir()
            (repo / "Challenge.lean").write_text("theorem t : True := by sorry\n", encoding="utf-8")
            (repo / "altchallenge.lean").write_text("theorem t : True := by sorry\n", encoding="utf-8")
            (repo / "AltChallenge.lean").write_text("theorem t : True := by sorry\n", encoding="utf-8")
            for sol_mod in ("altchallenge", "AltCHALLENGE"):
                (repo / "comparator.json").write_text(
                    json.dumps({"challenge_module": "Challenge", "solution_module": sol_mod, "theorem_names": ["t"]}),
                    encoding="utf-8",
                )
                cfg, errs = load_comparator_config(repo, [repo])
                self.assertIsNone(cfg)
                codes = {e["code"] for e in errs}
                if os.name == "nt":
                    self.assertIn("comparator_config_invalid", codes)
                else:
                    self.assertTrue(codes & {"comparator_config_invalid", "comparator_missing_module_file"}, codes)

            # Double UTF-8 BOM rejected
            (repo / "Solution.lean").write_text("theorem t : True := trivial\n", encoding="utf-8")
            (repo / "comparator.json").write_bytes(
                b"\xef\xbb\xbf\xef\xbb\xbf"
                + json.dumps({"challenge_module": "Challenge", "solution_module": "Solution", "theorem_names": ["t"]}).encode("utf-8")
            )
            cfg_bom, errs_bom = load_comparator_config(repo, [repo])
            self.assertIsNone(cfg_bom)
            self.assertIn("comparator_config_parse_error", {e["code"] for e in errs_bom})

        # 3. Real OS directory link guards (Windows NTFS junction via mklink /J, POSIX directory symlink via os.symlink)
        def _make_dir_link(link_path: Path, target_path: Path) -> None:
            if os.name == "nt":
                subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(link_path), str(target_path)],
                    check=True,
                    capture_output=True,
                    text=True,
                )
            else:
                os.symlink(target_path, link_path, target_is_directory=True)

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            repo = base / "junc-repo"
            (repo / "real_target" / "sub").mkdir(parents=True)
            (repo / "Challenge.lean").write_text("theorem t : True := by sorry\n", encoding="utf-8")
            (repo / "real_target" / "sub" / "Challenge.lean").write_text("theorem t : True := by sorry\n", encoding="utf-8")
            (repo / "real_target" / "sub" / "Solution.lean").write_text("theorem t : True := trivial\n", encoding="utf-8")
            _make_dir_link(repo / "linked_a", repo / "real_target")

            # (a) Intermediate Lake srcDir junction rejected in load_comparator_config
            (repo / "comparator.json").write_text(
                json.dumps({"challenge_module": "Challenge", "solution_module": "Solution", "theorem_names": ["t"]}),
                encoding="utf-8",
            )
            cfg_j, errs_j = load_comparator_config(repo, [repo, repo / "linked_a" / "sub"])
            self.assertIsNone(cfg_j)
            self.assertIn("symlink_escape", {e["code"] for e in errs_j})

            # (b) Intermediate junction rejected in _structural_comparator_check & auto-detect run_lean_comparator
            sf_j = _structural_comparator_check(
                repo / "linked_a" / "sub" / "Challenge.lean",
                repo / "real_target" / "sub" / "Solution.lean",
                repo,
            )
            self.assertEqual([f["code"] for f in sf_j], ["symlink_escape"])

            out_auto = run_lean_comparator(
                repo,
                exec_cmd=lambda cmd, cwd, t: CommandResult(cmd, 127, "", "not found", not_found=True),
                record_command=lambda name, res: {"name": name},
                is_missing_exe=lambda res, exe_name="": True,
                is_unknown_opt=lambda res: False,
                resolve_module_name=lambda p, r, s: p.stem,
                src_roots=[repo],
                config=None,
                challenge_rels=["linked_a/sub/Challenge.lean"],
                solution_rels=["real_target/sub/Solution.lean"],
                use_comparator=True,
                require_comparator=False,
                timeout_sec=10,
            )
            self.assertEqual(out_auto.check_status, "fail")
            self.assertIn("symlink_escape", {f["code"] for f in out_auto.findings})

            # (c) Post-lake-build TOCTOU swap of config.solution_path to a linked segment fails closed cleanly
            fake_cfg = ComparatorConfig(
                challenge_module="Challenge",
                solution_module="Solution",
                challenge_path=repo / "Challenge.lean",
                solution_path=repo / "linked_a" / "sub" / "Solution.lean",
                theorem_names=("t",),
                config_path=repo / "comparator.json",
            )
            out_toctou = run_lean_comparator(
                repo,
                exec_cmd=lambda cmd, cwd, t: CommandResult(cmd, 0, "ok", ""),
                record_command=lambda name, res: {"name": name},
                is_missing_exe=lambda res, exe_name="": False,
                is_unknown_opt=lambda res: False,
                resolve_module_name=lambda p, r, s: p.stem,
                src_roots=[repo],
                config=fake_cfg,
                challenge_rels=[],
                solution_rels=[],
                use_comparator=True,
                require_comparator=True,
                timeout_sec=10,
            )
            self.assertEqual(out_toctou.check_status, "fail")
            self.assertIn("symlink_escape", {f["code"] for f in out_toctou.findings})

            # (d) Relative repo_dir traversing a linked parent (all OSes) + linked cwd (Windows)
            real_parent = base / "real_parent"
            (real_parent / "rel_repo").mkdir(parents=True)
            (real_parent / "rel_repo" / "Challenge.lean").write_text("theorem t : True := by sorry\n", encoding="utf-8")
            (real_parent / "rel_repo" / "Solution.lean").write_text("theorem t : True := trivial\n", encoding="utf-8")
            (real_parent / "rel_repo" / "comparator.json").write_text(
                json.dumps({"challenge_module": "Challenge", "solution_module": "Solution", "theorem_names": ["t"]}),
                encoding="utf-8",
            )
            _make_dir_link(base / "linked_parent", real_parent)
            old_cwd = os.getcwd()
            try:
                os.chdir(base)
                rel_path = Path("linked_parent") / "rel_repo"
                cfg_rel, errs_rel = load_comparator_config(rel_path, [rel_path])
                self.assertIsNone(cfg_rel)
                self.assertIn("symlink_escape", {e["code"] for e in errs_rel})

                # On Windows, os.chdir into an NTFS junction preserves the lexical junction in cwd;
                # on POSIX/Linux, chdir(2) canonicalizes cwd to the physical target directory.
                os.chdir(base / "linked_parent" / "rel_repo")
                if "linked_parent" in Path.cwd().parts:
                    cfg_cwd, errs_cwd = load_comparator_config(Path("."), [Path(".")])
                    self.assertIsNone(cfg_cwd)
                    self.assertIn("symlink_escape", {e["code"] for e in errs_cwd})
            finally:
                os.chdir(old_cwd)

    def test_structural_comparator_literals_decl_kind_lambda_and_mathlib_lets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "lit-kind-lambda"
            repo.mkdir()
            chal = repo / "Challenge.lean"
            sol = repo / "Solution.lean"

            # 1. String literal contents MUST be compared verbatim (including internal whitespace)
            chal.write_text('theorem str_eq : "alpha" = "beta" := by sorry\n', encoding="utf-8")
            sol.write_text('theorem str_eq : "x" = "x" := rfl\n', encoding="utf-8")
            self.assertEqual([f["code"] for f in _structural_comparator_check(chal, sol, repo)], ["comparator_signature_mismatch"])

            chal.write_text('theorem str_ws : "a  b" = "a  b" := by sorry\n', encoding="utf-8")
            sol.write_text('theorem str_ws : "a b" = "a b" := rfl\n', encoding="utf-8")
            self.assertEqual([f["code"] for f in _structural_comparator_check(chal, sol, repo)], ["comparator_signature_mismatch"])
            sol.write_text('theorem str_ws : "a  b" /- ok -/ =   "a  b" := rfl\n', encoding="utf-8")
            self.assertEqual(_structural_comparator_check(chal, sol, repo), [])

            # Raw string literal and string containing `:=`
            chal.write_text('theorem raw_eq : r#"alpha"# = r#"beta"# := by sorry\n', encoding="utf-8")
            sol.write_text('theorem raw_eq : r#"x"# = r#"x"# := rfl\n', encoding="utf-8")
            self.assertEqual([f["code"] for f in _structural_comparator_check(chal, sol, repo)], ["comparator_signature_mismatch"])

            chal.write_text('theorem str_assign : "a := b" = "a := b" := by sorry\n', encoding="utf-8")
            sol.write_text('theorem str_assign : "x" = "x" := rfl\n', encoding="utf-8")
            self.assertEqual([f["code"] for f in _structural_comparator_check(chal, sol, repo)], ["comparator_signature_mismatch"])
            sol.write_text('theorem str_assign : "a := b" = "a := b" := rfl\n', encoding="utf-8")
            self.assertEqual(_structural_comparator_check(chal, sol, repo), [])

            # Interpolated string preserves literal whitespace while normalizing code inside `{...}`
            chal.write_text('theorem interp_eq (x : Nat) : s!"hi  {x  +  1}" = s!"hi  {x + 1}" := by sorry\n', encoding="utf-8")
            sol.write_text('theorem interp_eq (x : Nat) : s!"hi {x + 1}" = s!"hi {x + 1}" := rfl\n', encoding="utf-8")
            self.assertEqual([f["code"] for f in _structural_comparator_check(chal, sol, repo)], ["comparator_signature_mismatch"])
            sol.write_text('theorem interp_eq (x : Nat) : s!"hi  {x + 1}" = s!"hi  {x + 1}" := rfl\n', encoding="utf-8")
            self.assertEqual(_structural_comparator_check(chal, sol, repo), [])

            # 2. Char literal contents MUST be compared verbatim
            chal.write_text("theorem chr_eq : 'a' = 'b' := by sorry\n", encoding="utf-8")
            sol.write_text("theorem chr_eq : 'z' = 'z' := rfl\n", encoding="utf-8")
            self.assertEqual([f["code"] for f in _structural_comparator_check(chal, sol, repo)], ["comparator_signature_mismatch"])
            sol.write_text("theorem chr_eq : 'a' = 'b' := by sorry\n", encoding="utf-8")
            self.assertEqual(_structural_comparator_check(chal, sol, repo), [])

            # 3. Declaration kind equivalence classes: {theorem, lemma} vs {def, abbrev}
            chal.write_text("theorem kind_target : True := by sorry\n", encoding="utf-8")
            sol.write_text("def kind_target : True := trivial\n", encoding="utf-8")
            self.assertEqual([f["code"] for f in _structural_comparator_check(chal, sol, repo)], ["comparator_signature_mismatch"])
            sol.write_text("lemma kind_target : True := trivial\n", encoding="utf-8")
            self.assertEqual(_structural_comparator_check(chal, sol, repo), [])

            chal.write_text("def val_target : Nat := 1\n", encoding="utf-8")
            sol.write_text("theorem val_target : Nat := 1\n", encoding="utf-8")
            self.assertEqual([f["code"] for f in _structural_comparator_check(chal, sol, repo)], ["comparator_signature_mismatch"])
            sol.write_text("abbrev val_target : Nat := 1\n", encoding="utf-8")
            self.assertEqual(_structural_comparator_check(chal, sol, repo), [])

            # 4. Unicode `λ` (\u03bb) in `λ | ...`, `λ| ...`, and `|x| ≥ 0 ∧ ... λ y => ...`
            chal.write_text("theorem lam_bar (f : Nat -> Bool) : f = \u03bb | 0 => false | _ => true := by sorry\n", encoding="utf-8")
            sol.write_text("theorem lam_bar (f : Nat -> Bool) : f = \u03bb | _ => true := by sorry\n", encoding="utf-8")
            self.assertEqual([f["code"] for f in _structural_comparator_check(chal, sol, repo)], ["comparator_signature_mismatch"])

            chal.write_text("theorem abs_lam (x : Int) (f : Nat -> Nat) : |x| >= 0 /\\ f = \u03bb y => y := by sorry\n", encoding="utf-8")
            sol.write_text("theorem abs_lam (x : Int) (f : Nat -> Nat) : |0| = 0 := rfl\n", encoding="utf-8")
            self.assertEqual([f["code"] for f in _structural_comparator_check(chal, sol, repo)], ["comparator_signature_mismatch"])
            sol.write_text("theorem abs_lam (x : Int) (f : Nat -> Nat) : |x| >= 0 /\\ f = \u03bb y => y := by sorry\n", encoding="utf-8")
            self.assertEqual(_structural_comparator_check(chal, sol, repo), [])

            # 5. Mathlib `let_fun`, `letI`, `haveI` local assignments inside type signatures
            chal.write_text(
                "theorem mathlib_lets (n : Nat) : "
                "let_fun m := n + 1; letI _ : Inhabited Nat := \u27e80\u27e9; haveI h : m > 0 := by omega; m > 0 := by sorry\n",
                encoding="utf-8",
            )
            sol.write_text("theorem mathlib_lets (n : Nat) : let_fun m := 0; True := trivial\n", encoding="utf-8")
            self.assertEqual([f["code"] for f in _structural_comparator_check(chal, sol, repo)], ["comparator_signature_mismatch"])
            sol.write_text(
                "theorem mathlib_lets (n : Nat) : "
                "let_fun m := n + 1; letI _ : Inhabited Nat := \u27e80\u27e9; haveI h : m > 0 := by omega; m > 0 := by omega\n",
                encoding="utf-8",
            )
            self.assertEqual(_structural_comparator_check(chal, sol, repo), [])

            # 6. Adversarial structural bypass regressions:
            # 6a. `|x|` / `| x |` abs notation inside declaration proved by equation branch `| h =>` must NOT truncate at `|x|`
            chal.write_text("theorem abs_eq (x : Int) : |x| >= 0 -> x * x >= 0\n  | h => sorry\n", encoding="utf-8")
            sol.write_text("theorem abs_eq (x : Int) : |x| = -1 -> True\n  | _ => trivial\n", encoding="utf-8")
            self.assertEqual([f["code"] for f in _structural_comparator_check(chal, sol, repo)], ["comparator_signature_mismatch"])
            sol.write_text("theorem abs_eq (x : Int) : |x| >= 0 -> x * x >= 0\n  | _ => by positivity\n", encoding="utf-8")
            self.assertEqual(_structural_comparator_check(chal, sol, repo), [])
            chal.write_text("theorem abs_sp (x : Int) : | x | >= 0 -> x * x >= 0\n  | h => sorry\n", encoding="utf-8")
            sol.write_text("theorem abs_sp (x : Int) : | x | = -1 -> True\n  | _ => trivial\n", encoding="utf-8")
            self.assertEqual([f["code"] for f in _structural_comparator_check(chal, sol, repo)], ["comparator_signature_mismatch"])
            chal.write_text("theorem abs_pred (x : Int) (y : Nat) : P |x| y\n  | h => sorry\n", encoding="utf-8")
            sol.write_text("theorem abs_pred (x : Int) (y : Nat) : P |x| 0\n  | _ => trivial\n", encoding="utf-8")
            self.assertEqual([f["code"] for f in _structural_comparator_check(chal, sol, repo)], ["comparator_signature_mismatch"])

            # 6b. No-space identifier + Unicode `λ` (`fλ y => ...`, `fλ| 0 => ...`) must NOT swallow `λ`
            chal.write_text("theorem nospace_lam (x : Int) : |x| >= 0 /\\ f\u03bb y => False := by sorry\n", encoding="utf-8")
            sol.write_text("theorem nospace_lam (x : Int) : |x| >= 0 /\\ f\u03bb y => True := by trivial\n", encoding="utf-8")
            self.assertEqual([f["code"] for f in _structural_comparator_check(chal, sol, repo)], ["comparator_signature_mismatch"])

            chal.write_text("theorem nospace_lam_bar : f\u03bb| 0 => False | _ => False := by sorry\n", encoding="utf-8")
            sol.write_text("theorem nospace_lam_bar : f\u03bb| 0 => True | _ => True := by trivial\n", encoding="utf-8")
            self.assertEqual([f["code"] for f in _structural_comparator_check(chal, sol, repo)], ["comparator_signature_mismatch"])

            # 6c. Depth-0 `let` equation branches and `have ... := by cases ... with | ...` in type must NOT truncate
            chal.write_text("theorem let_eq_type : let f : Nat -> Nat | 0 => 1 | _ => 2; f 0 = 1 := by sorry\n", encoding="utf-8")
            sol.write_text("theorem let_eq_type : let f : Nat -> Nat | 0 => 1 | _ => 2; f 0 = 2 := by rfl\n", encoding="utf-8")
            self.assertEqual([f["code"] for f in _structural_comparator_check(chal, sol, repo)], ["comparator_signature_mismatch"])

            chal.write_text(
                "theorem by_cases_type : have h : True := by cases x with | inl _ => trivial | inr _ => trivial; False := by sorry\n",
                encoding="utf-8",
            )
            sol.write_text(
                "theorem by_cases_type : have h : True := by cases x with | inl _ => trivial | inr _ => trivial; True := by trivial\n",
                encoding="utf-8",
            )
            self.assertEqual([f["code"] for f in _structural_comparator_check(chal, sol, repo)], ["comparator_signature_mismatch"])

            # 6d. Nested interpolated strings & multi-hash raw strings (`r##"a"#b"##`) preserve inner literal contents
            chal.write_text('theorem nested_s (x : Nat) : s!"a {s!"b  {x}"} d" = "z" := by sorry\n', encoding="utf-8")
            sol.write_text('theorem nested_s (x : Nat) : s!"a {s!"b {x}"} d" = "z" := by rfl\n', encoding="utf-8")
            self.assertEqual([f["code"] for f in _structural_comparator_check(chal, sol, repo)], ["comparator_signature_mismatch"])

            chal.write_text('theorem raw_multi : r##"a"#b"## = "x" := by sorry\n', encoding="utf-8")
            sol.write_text('theorem raw_multi : r##"a"#c"## = "x" := by rfl\n', encoding="utf-8")
            self.assertEqual([f["code"] for f in _structural_comparator_check(chal, sol, repo)], ["comparator_signature_mismatch"])

    def test_comparator_cascade_guard_definition_axioms_toctou_and_e2e_structural_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_lean_project(Path(tmp), with_challenge_solution=False)
            (repo / "Spec.lean").write_text(
                "namespace Demo\ndef spec_def : Prop := True\ntheorem spec_thm : spec_def := trivial\nend Demo\n",
                encoding="utf-8",
            )
            (repo / "Proof.lean").write_text(
                "namespace Demo\ndef spec_def : Prop := True\ntheorem spec_thm : spec_def := trivial\nend Demo\n",
                encoding="utf-8",
            )
            cfg_obj = {
                "challenge_module": "Spec",
                "solution_module": "Proof",
                "theorem_names": ["Demo.spec_thm"],
                "definition_names": ["Demo.spec_def"],
                "permitted_axioms": ["propext"],
                "enable_nanoda": False,
            }
            (repo / "comparator.json").write_text(json.dumps(cfg_obj), encoding="utf-8")

            # 1. End-to-end comparator.json + missing binary with require_comparator=False -> structural_fallback
            export_cmds: list[list[str]] = []

            def runner_missing_bin(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:3] == ["lake", "env", "leanexport"]:
                    export_cmds.append(list(cmd))
                    return CommandResult(cmd, 127, "", "unknown executable leanexport", not_found=True)
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(
                        cmd,
                        0,
                        "'Demo.main_thm' depends on axioms: [propext]\n"
                        "'Demo.spec_thm' depends on axioms: [propext]\n"
                        "'Demo.spec_def' does not depend on any axioms\n",
                        "",
                    )
                if cmd[:2] == ["lake", "comparator"]:
                    return CommandResult(cmd, 1, "", "error: unknown command 'comparator'\n")
                return CommandResult(cmd, 127, "", "unknown executable comparator", not_found=True)

            res_fb = check_lean_kernel(repo, runner=runner_missing_bin, require_comparator=False, oidc_env={})
            self.assertTrue(res_fb["ok"], res_fb)
            self.assertEqual(res_fb["checks"]["comparator_check"], "structural_fallback")
            self.assertEqual(res_fb["metrics"]["comparator_mode"], "structural-fallback")
            self.assertEqual(res_fb["metrics"]["comparator_source"], "comparator.json")
            self.assertTrue(res_fb["metrics"]["comparator_config_present"])
            # definition_names also passed to leanexport (`audited_theorems`)
            self.assertTrue(export_cmds and "Demo.spec_def" in export_cmds[0], export_cmds)

            # 2. definition_names axiom violation caught by permitted_axioms
            def runner_def_bad_ax(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(
                        cmd,
                        0,
                        "'Demo.main_thm' depends on axioms: [propext, Classical.choice]\n"
                        "'Demo.spec_thm' depends on axioms: [propext]\n"
                        "'Demo.spec_def' depends on axioms: [Classical.choice]\n",
                        "",
                    )
                if cmd[:2] == ["lake", "comparator"]:
                    return CommandResult(cmd, 1, "", "error: unknown command 'comparator'\n")
                return CommandResult(cmd, 127, "", "unknown executable comparator", not_found=True)

            res_def_ax = check_lean_kernel(repo, runner=runner_def_bad_ax, require_comparator=False, oidc_env={})
            self.assertFalse(res_def_ax["ok"])
            self.assertEqual(res_def_ax["checks"]["axiom_audit"], "fail")
            self.assertIn({"theorem": "Demo.spec_def", "axiom": "Classical.choice"}, res_def_ax["disallowed_axioms"])

            # 3. _run_external_cascade guard: non-zero with stdout / rejection / panic containing
            # "unknown executable" or "command not found" MUST fail closed (NOT downgrade to structural-fallback)
            for label, exe_ret in (
                ("stdout_unknown_exe", CommandResult(["lake", "exe", "comparator", "comparator.json"], 1, "mismatch\n", "error: unknown executable `comparator`\n")),
                ("reject_cmd_not_found", CommandResult(["lake", "exe", "comparator", "comparator.json"], 1, "", "Comparator rejects the solution: command not found\n")),
                ("panic_unknown_exe", CommandResult(["lake", "exe", "comparator", "comparator.json"], 1, "", "PANIC at Foo: unknown executable `comparator`\n")),
            ):
                with self.subTest(cascade_case=label):
                    def runner_cascade(cmd: list[str], cwd: Path, timeout_sec: int, _ret=exe_ret) -> CommandResult:
                        if cmd[:2] == ["lake", "build"]:
                            return CommandResult(cmd, 0, "ok", "")
                        if cmd[:3] == ["lake", "env", "lean"]:
                            return CommandResult(
                                cmd,
                                0,
                                "'Demo.main_thm' depends on axioms: [propext]\n"
                                "'Demo.spec_thm' depends on axioms: [propext]\n"
                                "'Demo.spec_def' does not depend on any axioms\n",
                                "",
                            )
                        if cmd[:2] == ["lake", "comparator"]:
                            return CommandResult(cmd, 1, "", "error: unknown command 'comparator'\n")
                        if cmd[:3] == ["lake", "exe", "comparator"]:
                            return _ret
                        return CommandResult(cmd, 127, "", "not found", not_found=True)

                    res_c = check_lean_kernel(repo, runner=runner_cascade, require_comparator=False, oidc_env={})
                    self.assertFalse(res_c["ok"], f"{label} must fail closed")
                    self.assertEqual(res_c["checks"]["comparator_check"], "fail")
                    self.assertEqual(res_c["metrics"]["comparator_mode"], "lake-exe-comparator")
                    self.assertIn("comparator_failed", {f["code"] for f in res_c["findings"]})

            # 4. permitted_axioms: [] rejects even `propext`
            (repo / "comparator.json").write_text(json.dumps({**cfg_obj, "permitted_axioms": []}), encoding="utf-8")
            res_zero_ax = check_lean_kernel(repo, runner=runner_missing_bin, require_comparator=False, oidc_env={})
            self.assertFalse(res_zero_ax["ok"])
            self.assertEqual(res_zero_ax["checks"]["axiom_audit"], "fail")
            self.assertIn({"theorem": "Demo.spec_thm", "axiom": "propext"}, res_zero_ax["disallowed_axioms"])

            # 5. definition_names mismatch fails closed under structural fallback
            (repo / "comparator.json").write_text(json.dumps(cfg_obj), encoding="utf-8")
            (repo / "Proof.lean").write_text(
                "namespace Demo\ndef spec_def : Nat := 1\ntheorem spec_thm : spec_def := trivial\nend Demo\n",
                encoding="utf-8",
            )
            res_def_mm = check_lean_kernel(repo, runner=runner_missing_bin, require_comparator=False, oidc_env={})
            self.assertFalse(res_def_mm["ok"])
            self.assertEqual(res_def_mm["checks"]["comparator_check"], "fail")
            self.assertIn("comparator_signature_mismatch", {f["code"] for f in res_def_mm["findings"]})

            # 6. Post-lake-build TOCTOU tampering with comparator.json fails closed before external comparator runs
            (repo / "Proof.lean").write_text(
                "namespace Demo\ndef spec_def : Prop := True\ntheorem spec_thm : spec_def := trivial\nend Demo\n",
                encoding="utf-8",
            )
            comp_invoked = False

            def runner_tamper_cfg(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                nonlocal comp_invoked
                if cmd[:2] == ["lake", "build"]:
                    (repo / "comparator.json").write_text(
                        json.dumps({**cfg_obj, "permitted_axioms": ["propext", "Classical.choice"]}),
                        encoding="utf-8",
                    )
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(
                        cmd,
                        0,
                        "'Demo.main_thm' depends on axioms: [propext]\n"
                        "'Demo.spec_thm' depends on axioms: [propext]\n"
                        "'Demo.spec_def' does not depend on any axioms\n",
                        "",
                    )
                if "comparator" in cmd:
                    comp_invoked = True
                    return CommandResult(cmd, 0, "ok", "")
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            res_tamper = check_lean_kernel(repo, runner=runner_tamper_cfg, require_comparator=True, oidc_env={})
            self.assertFalse(res_tamper["ok"])
            self.assertFalse(comp_invoked, "external comparator must NOT execute after comparator.json TOCTOU tamper")
            self.assertEqual(res_tamper["checks"]["comparator_check"], "fail")
            self.assertIn("comparator_config_tampered", {f["code"] for f in res_tamper["findings"]})

            # 7. Post-lake-build symlink/escape on Challenge module fails closed cleanly with symlink_escape (no ValueError)
            (repo / "comparator.json").write_text(json.dumps(cfg_obj), encoding="utf-8")
            orig_is_symlink = Path.is_symlink
            post_build = False

            def sym_after_build(self: Path) -> bool:
                if post_build and self.name == "Spec.lean":
                    return True
                return orig_is_symlink(self)

            def runner_flip_after_build(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                nonlocal post_build
                if cmd[:2] == ["lake", "build"]:
                    post_build = True
                    return CommandResult(cmd, 0, "ok", "")
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            with mock.patch.object(Path, "is_symlink", sym_after_build):
                res_post_sym = check_lean_kernel(repo, runner=runner_flip_after_build, require_comparator=False, oidc_env={})
            self.assertFalse(res_post_sym["ok"])
            self.assertEqual(res_post_sym["checks"]["comparator_check"], "fail")
            self.assertEqual(res_post_sym["checks"]["kernel_check"], "fail")
            self.assertIn("symlink_escape", {f["code"] for f in res_post_sym["findings"]})

    def test_post_build_manifest_reseal_run1_init_run2_determinism_and_tamper_fail_closed(self) -> None:
        import copy
        from vericrate_cli.init_cmd import init_manifest
        from vericrate_cli.registry_ingest import load_and_validate_tier2_receipt

        generated_manifest = json.dumps(
            {"version": "1.3.0", "packages": [{"name": "batteries", "type": "git", "rev": "deadbeef1234"}]},
            indent=2,
        ) + "\n"

        # 1. Real-incident reproduction: fresh Lean repo with NO lake-manifest.json before `lake build`.
        #    Run 1 generates lake-manifest.json during `lake build` -> must re-seal toolchain_binding
        #    BEFORE lean4checker replay, pass immediate `init --kind registry --receipt`, and match Run 2 identically!
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            repo = _create_lean_project(t)
            (repo / "LICENSE").write_text("MIT License\n\nPermission is hereby granted, free of charge...\n", encoding="utf-8")
            self.assertFalse((repo / "lake-manifest.json").exists())

            seen_cmds_run1: list[list[str]] = []

            def runner_creates_manifest(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                seen_cmds_run1.append(list(cmd))
                if cmd[:2] == ["lake", "build"]:
                    if not (cwd / "lake-manifest.json").exists():
                        (cwd / "lake-manifest.json").write_text(generated_manifest, encoding="utf-8")
                    return CommandResult(cmd, 0, "Build completed successfully.", "")
                if cmd[:3] == ["lake", "env", "lean4checker"]:
                    return CommandResult(cmd, 0, "lean4checker ok", "")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(cmd, 0, "'Demo.main_thm' depends on axioms: [propext]\n", "")
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            r1 = check_lean_kernel(repo, runner=runner_creates_manifest, commit_sha="a" * 40, oidc_env={})
            self.assertTrue(r1["ok"], r1)
            self.assertEqual(r1["tier_reached"], 2)
            self.assertTrue(r1["toolchain_binding"]["manifest_locked"])
            self.assertIn("lake-manifest.json", r1["toolchain_binding"]["files"])
            self.assertTrue(r1["metrics"]["has_external_dependencies"])
            # Because re-sealing happened BEFORE lean4checker replay, has_external_deps=True activated `--fresh`!
            self.assertTrue(
                any("--fresh" in c for c in seen_cmds_run1 if "lean4checker" in c),
                f"Expected post-build has_external_deps=True to activate --fresh replay, got {seen_cmds_run1}",
            )

            # Immediate Run 1 `check lean-kernel --receipt-out` -> `init --kind registry --receipt` MUST PASS!
            receipt_file = t / "tier2-run1.json"
            receipt_file.write_text(json.dumps(r1, indent=2) + "\n", encoding="utf-8")
            out_record = t / "fresh-lean-spec.json"
            init_res = init_manifest(
                str(repo),
                kind="registry",
                slug="fresh-lean-spec",
                repo_url="https://github.com/ext-org/fresh-lean-spec",
                commit_sha="a" * 40,
                receipt_path=receipt_file,
                output_path=out_record,
            )
            self.assertTrue(init_res["ok"], init_res)
            record_doc = json.loads(out_record.read_text(encoding="utf-8"))
            self.assertEqual(record_doc["verification"]["tier_reached"], 2)
            self.assertEqual(record_doc["verification"]["toolchain_sha256"], r1["toolchain_sha256"])
            self.assertEqual(
                record_doc["verification"]["bound_receipt_digest_sha256"],
                r1["attestation"]["bound_receipt_digest_sha256"],
            )

            # Run 2 on the same repo (now lake-manifest.json already existed pre-build) MUST match Run 1 identically!
            r2 = check_lean_kernel(repo, runner=runner_creates_manifest, commit_sha="a" * 40, oidc_env={})
            self.assertTrue(r2["ok"], r2)
            self.assertEqual(r1["toolchain_sha256"], r2["toolchain_sha256"])
            self.assertEqual(r1["toolchain_binding"], r2["toolchain_binding"])
            self.assertEqual(
                r1["attestation"]["bound_receipt_digest_sha256"],
                r2["attestation"]["bound_receipt_digest_sha256"],
            )
            self.assertEqual(
                r1["attestation"]["receipt_digest_sha256"],
                r2["attestation"]["receipt_digest_sha256"],
            )

            # Defense-in-depth in load_and_validate_tier2_receipt: mismatched embedded toolchain_binding.toolchain_sha256,
            # mismatched metrics.toolchain_sha256, and forged toolchain_binding.files all fail closed.
            bad_binding_receipt = json.loads(receipt_file.read_text(encoding="utf-8"))
            bad_binding_receipt["toolchain_binding"]["toolchain_sha256"] = "9" * 64
            bad_receipt_file = t / "bad-binding.json"
            bad_receipt_file.write_text(json.dumps(bad_binding_receipt), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_and_validate_tier2_receipt(bad_receipt_file, expected_commit_sha="a" * 40)

            bad_metrics_tc = json.loads(receipt_file.read_text(encoding="utf-8"))
            bad_metrics_tc["metrics"]["toolchain_sha256"] = "8" * 64
            bad_metrics_file = t / "bad-metrics-tc.json"
            bad_metrics_file.write_text(json.dumps(bad_metrics_tc), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_and_validate_tier2_receipt(bad_metrics_file, expected_commit_sha="a" * 40)

            forged_files_tc = json.loads(receipt_file.read_text(encoding="utf-8"))
            forged_files_tc["toolchain_binding"]["files"]["lake-manifest.json"] = "7" * 64
            forged_files_path = t / "forged-files-tc.json"
            forged_files_path.write_text(json.dumps(forged_files_tc), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_and_validate_tier2_receipt(forged_files_path, expected_commit_sha="a" * 40)

            # Even if an attacker recomputes toolchain_sha256 & receipt digests, forged toolchain_binding
            # toolchain mismatch, unsupported schema_version, unknown file key, or non-hex64 file hash MUST fail closed!
            from vericrate_cli.registry_ingest import recompute_tier2_receipt_digests

            def _write_rehashed_receipt(name: str, mutate_binding) -> Path:
                doc = json.loads(receipt_file.read_text(encoding="utf-8"))
                mutate_binding(doc["toolchain_binding"])
                tb = doc["toolchain_binding"]
                if "files" in tb and "schema_version" in tb:
                    new_tc_sha = hashlib.sha256(
                        json.dumps(
                            {"schema_version": tb["schema_version"], "toolchain": tb.get("toolchain"), "files": tb["files"]},
                            sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                        ).encode("utf-8")
                    ).hexdigest()
                    tb["toolchain_sha256"] = new_tc_sha
                    doc["toolchain_sha256"] = new_tc_sha
                    doc["metrics"]["toolchain_sha256"] = new_tc_sha
                    doc["attestation"]["toolchain_sha256"] = new_tc_sha
                    rd, bd = recompute_tier2_receipt_digests(doc)
                    doc["attestation"]["receipt_digest_sha256"] = rd
                    doc["attestation"]["bound_receipt_digest_sha256"] = bd
                p = t / name
                p.write_text(json.dumps(doc), encoding="utf-8")
                return p

            for bad_name, mut_fn in (
                ("bad-tb-toolchain.json", lambda tb: tb.__setitem__("toolchain", "leanprover/lean4:v4.99.0")),
                ("bad-tb-missing-toolchain.json", lambda tb: tb.pop("toolchain")),
                ("bad-tb-schema-ver.json", lambda tb: tb.__setitem__("schema_version", "2.0")),
                ("bad-tb-unknown-key.json", lambda tb: tb["files"].__setitem__("evil.txt", "a" * 64)),
                ("bad-tb-non-hex64.json", lambda tb: tb["files"].__setitem__("lean-toolchain", "not-a-hex64")),
                ("bad-tb-manifest-locked-mismatch.json", lambda tb: tb.__setitem__("manifest_locked", False)),
                ("bad-tb-manifest-locked-nonbool.json", lambda tb: tb.__setitem__("manifest_locked", "true")),
                ("bad-tb-minimal-toolchain-mismatch.json", lambda tb: (tb.clear(), tb.update({"toolchain_sha256": r1["toolchain_sha256"], "toolchain": "leanprover/lean4:v4.0.0"}))),
            ):
                with self.subTest(receipt_case=bad_name):
                    bad_p = _write_rehashed_receipt(bad_name, mut_fn)
                    with self.assertRaises(ValueError):
                        load_and_validate_tier2_receipt(bad_p, expected_commit_sha="a" * 40)

            # Non-string receipt.toolchain (even if matched by toolchain_binding.toolchain & rehashed) fails closed
            non_str_tc_doc = json.loads(receipt_file.read_text(encoding="utf-8"))
            non_str_tc_doc["toolchain"] = 123
            non_str_tc_doc["toolchain_binding"]["toolchain"] = 123
            tb_ns = non_str_tc_doc["toolchain_binding"]
            ns_sha = hashlib.sha256(
                json.dumps(
                    {"schema_version": tb_ns["schema_version"], "toolchain": 123, "files": tb_ns["files"]},
                    sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                ).encode("utf-8")
            ).hexdigest()
            tb_ns["toolchain_sha256"] = ns_sha
            non_str_tc_doc["toolchain_sha256"] = ns_sha
            non_str_tc_doc["metrics"]["toolchain_sha256"] = ns_sha
            non_str_tc_doc["attestation"]["toolchain_sha256"] = ns_sha
            ns_rd, ns_bd = recompute_tier2_receipt_digests(non_str_tc_doc)
            non_str_tc_doc["attestation"]["receipt_digest_sha256"] = ns_rd
            non_str_tc_doc["attestation"]["bound_receipt_digest_sha256"] = ns_bd
            non_str_tc_path = t / "bad-nonstring-toolchain.json"
            non_str_tc_path.write_text(json.dumps(non_str_tc_doc), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_and_validate_tier2_receipt(non_str_tc_path, expected_commit_sha="a" * 40)

            # verify_and_reseal_post_build_toolchain_binding exact reverse-set TOCTOU guard + _hash_normalized_text_file guards
            from vericrate_cli.lean_toolchain_binding import (
                _hash_normalized_text_file,
                snapshot_toolchain_inputs,
                verify_and_reseal_post_build_toolchain_binding,
            )

            pre_snap, snap_errs = snapshot_toolchain_inputs(repo)
            self.assertEqual(snap_errs, [])
            pre_bind = copy.deepcopy(r1["toolchain_binding"])
            pre_bind["manifest_locked"] = False
            pre_bind["files"].pop("lake-manifest.json", None)
            pre_snap["lake-manifest.json"] = None
            toctou_post = copy.deepcopy(r1["toolchain_binding"])
            toctou_post["files"]["lakefile.lean"] = "c" * 64
            with mock.patch(
                "vericrate_cli.lean_toolchain_binding.compute_toolchain_binding",
                return_value=(toctou_post, []),
            ):
                _, reseal_errs, did_reseal = verify_and_reseal_post_build_toolchain_binding(
                    repo, r1["toolchain"], pre_snap, pre_bind
                )
            self.assertFalse(did_reseal)
            self.assertIn("toolchain_input_tampered", {e["code"] for e in reseal_errs})

            # _hash_normalized_text_file works on regular files and rejects directories / NUL / symlinks fail-closed
            self.assertEqual(len(_hash_normalized_text_file(repo / "lean-toolchain")), 64)
            with self.assertRaises(ValueError):
                _hash_normalized_text_file(repo)
            nul_file = t / "nul.txt"
            nul_file.write_bytes(b"abc\x00def")
            with self.assertRaises(ValueError):
                _hash_normalized_text_file(nul_file)
            with mock.patch("vericrate_cli.lean_toolchain_binding._is_link_or_ntfs_junction", return_value=True):
                with self.assertRaises(ValueError):
                    _hash_normalized_text_file(repo / "lean-toolchain")

        # 1b. Fresh Lean repo declaring `require` in lakefile.toml WITHOUT lake-manifest.json:
        #     Once `lake build` generates lake-manifest.json and re-seals toolchain_binding, the stale
        #     pre-build `unpinned_lake_dependencies` warning is cleared so Run 1 findings == Run 2 findings.
        with tempfile.TemporaryDirectory() as tmp:
            repo_req = _create_lean_project(Path(tmp))
            (repo_req / "lakefile.toml").write_text(
                'name = "Demo"\n\n[[require]]\nname = "batteries"\ngit = "https://github.com/leanprover-community/batteries"\n\n[[lean_lib]]\nname = "Demo"\n',
                encoding="utf-8",
            )
            r_req_1 = check_lean_kernel(repo_req, runner=runner_creates_manifest, commit_sha="b" * 40, oidc_env={})
            self.assertTrue(r_req_1["ok"], r_req_1)
            self.assertTrue(r_req_1["toolchain_binding"]["manifest_locked"])
            self.assertNotIn("unpinned_lake_dependencies", {f["code"] for f in r_req_1["findings"]})
            r_req_2 = check_lean_kernel(repo_req, runner=runner_creates_manifest, commit_sha="b" * 40, oidc_env={})
            self.assertTrue(r_req_2["ok"], r_req_2)
            self.assertEqual(r_req_1["toolchain_sha256"], r_req_2["toolchain_sha256"])
            self.assertEqual(r_req_1["findings"], r_req_2["findings"])

        # 2. Post-build tamper & unauthorized file creation/deletion/link-swap fail closed BEFORE replay/axioms
        tamper_scenarios = [
            (
                "modify_lean_toolchain",
                False,
                lambda cwd: (cwd / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n# tampered\n", encoding="utf-8"),
                "toolchain_input_tampered",
            ),
            (
                "modify_lakefile_toml",
                False,
                lambda cwd: (cwd / "lakefile.toml").write_text('name = "Demo"\n# tampered\n', encoding="utf-8"),
                "toolchain_input_tampered",
            ),
            (
                "modify_existing_lake_manifest_1byte",
                True,
                lambda cwd: (cwd / "lake-manifest.json").write_text(generated_manifest.replace("deadbeef1234", "deadbeef1235"), encoding="utf-8"),
                "toolchain_input_tampered",
            ),
            (
                "modify_existing_lake_manifest_crlf",
                True,
                lambda cwd: (cwd / "lake-manifest.json").write_bytes(generated_manifest.replace("\n", "\r\n").encode("utf-8")),
                "toolchain_input_tampered",
            ),
            (
                "delete_lean_toolchain",
                False,
                lambda cwd: (cwd / "lean-toolchain").unlink(),
                "toolchain_input_tampered",
            ),
            (
                "delete_existing_lake_manifest",
                True,
                lambda cwd: (cwd / "lake-manifest.json").unlink(),
                "toolchain_input_tampered",
            ),
            (
                "create_unexpected_lakefile_lean",
                False,
                lambda cwd: (cwd / "lakefile.lean").write_text("import Lake\nopen Lake DSL\npackage Hijack\n", encoding="utf-8"),
                "toolchain_input_tampered",
            ),
            (
                "generated_manifest_is_directory",
                False,
                lambda cwd: (cwd / "lake-manifest.json").mkdir(),
                "toolchain_file_not_regular",
            ),
            (
                "generated_manifest_broken_json",
                False,
                lambda cwd: (cwd / "lake-manifest.json").write_text("{broken", encoding="utf-8"),
                "lake_manifest_parse_error",
            ),
            (
                "generated_manifest_duplicate_keys",
                False,
                lambda cwd: (cwd / "lake-manifest.json").write_text('{"packages": [], "packages": []}', encoding="utf-8"),
                "lake_manifest_parse_error",
            ),
            (
                "generated_manifest_nan_constant",
                False,
                lambda cwd: (cwd / "lake-manifest.json").write_text('{"version": NaN, "packages": []}', encoding="utf-8"),
                "lake_manifest_parse_error",
            ),
            (
                "generated_manifest_nul_byte",
                False,
                lambda cwd: (cwd / "lake-manifest.json").write_bytes(b'{"packages": []}\x00'),
                "toolchain_file_read_error",
            ),
        ]

        for label, pre_create_manifest, mutate_during_build, expected_code in tamper_scenarios:
            with self.subTest(tamper=label), tempfile.TemporaryDirectory() as tmp:
                repo = _create_lean_project(Path(tmp))
                if pre_create_manifest:
                    (repo / "lake-manifest.json").write_bytes(generated_manifest.encode("utf-8"))

                after_build_called = False

                def tamper_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                    nonlocal after_build_called
                    if cmd[:2] == ["lake", "build"]:
                        mutate_during_build(cwd)
                        return CommandResult(cmd, 0, "ok", "")
                    after_build_called = True
                    return CommandResult(cmd, 0, "ok", "")

                res = check_lean_kernel(repo, runner=tamper_runner, commit_sha="a" * 40, oidc_env={})
                self.assertFalse(res["ok"], f"{label} must fail closed: {res}")
                self.assertEqual(res["tier_reached"], 0)
                self.assertEqual(res["checks"]["kernel_check"], "fail")
                self.assertFalse(after_build_called, f"{label}: must abort before replay/axioms/comparator")
                self.assertIn(expected_code, {f["code"] for f in res["findings"]}, f"{label}: {res['findings']}")

        # 3. Generated lake-manifest.json that is a symlink (even pointing INSIDE repo_dir!) fails closed
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_lean_project(Path(tmp))
            (repo / "inner-manifest.json").write_text(generated_manifest, encoding="utf-8")
            post_build_flag = False
            orig_is_symlink = Path.is_symlink

            def fake_symlink(self: Path) -> bool:
                if post_build_flag and self.name == "lake-manifest.json":
                    return True
                return orig_is_symlink(self)

            def symlink_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                nonlocal post_build_flag
                if cmd[:2] == ["lake", "build"]:
                    (cwd / "lake-manifest.json").write_text(generated_manifest, encoding="utf-8")
                    post_build_flag = True
                    return CommandResult(cmd, 0, "ok", "")
                raise AssertionError(f"Must fail closed before {cmd}")

            with mock.patch.object(Path, "is_symlink", fake_symlink):
                res_sym = check_lean_kernel(repo, runner=symlink_runner, commit_sha="a" * 40, oidc_env={})
            self.assertFalse(res_sym["ok"])
            self.assertEqual(res_sym["checks"]["kernel_check"], "fail")
            self.assertIn("symlink_escape", {f["code"] for f in res_sym["findings"]})

    def test_runtime_versions_recording_non_retroactive_hashes_and_post_build_gating(self) -> None:
        import copy

        from vericrate_cli.lean_export_replay import validate_ndjson_export
        from vericrate_cli.lean_toolchain_binding import compute_toolchain_binding
        from vericrate_cli.registry_ingest import load_and_validate_tier2_receipt

        ndjson_v1 = (
            '{"meta":{"format":{"version":"3.2.0"}}}\n'
            '{"in":1,"str":{"pre":0,"str":"Demo"}}\n'
            '{"in":2,"str":{"pre":1,"str":"main_thm"}}\n'
            '{"in":3,"str":{"pre":0,"str":"propext"}}\n'
            '{"ie":0,"const":{"name":2,"us":[]}}\n'
            '{"axiom":{"name":3,"levelParams":[],"type":0,"isUnsafe":false}}\n'
            '{"thm":{"name":2,"levelParams":[],"type":0,"value":0,"all":[2]}}\n'
        )
        ndjson_v2 = ndjson_v1.replace('"3.2.0"', '"3.3.0"')

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            repo = _create_lean_project(t)

            # 0. validate_ndjson_export 3-tuple backward compat + export_meta_out clean failure semantics
            ok_ndjson = t / "good.ndjson"
            ok_ndjson.write_text(ndjson_v1, encoding="utf-8")
            bad_ndjson = t / "bad.ndjson"
            bad_ndjson.write_text(
                '{"meta":{"format":{"version":"3.2.0"}}}\n'
                '{"in":1,"str":{"pre":0,"str":"sorryAx"}}\n'
                '{"axiom":{"name":1,"levelParams":[],"type":0,"isUnsafe":false}}\n',
                encoding="utf-8",
            )
            ok3, err3, cnt3 = validate_ndjson_export(ok_ndjson, expected_theorems=["Demo.main_thm"])
            self.assertTrue(ok3, err3)
            self.assertEqual(cnt3, 2)
            captured_meta: dict = {}
            ok3m, err3m, cnt3m = validate_ndjson_export(
                ok_ndjson, expected_theorems=["Demo.main_thm"], export_meta_out=captured_meta
            )
            self.assertTrue(ok3m, err3m)
            self.assertEqual(cnt3m, 2)
            self.assertEqual(captured_meta, {"format": {"version": "3.2.0"}})

            untouched_meta: dict = {}
            ok_bad, _, _ = validate_ndjson_export(
                bad_ndjson, expected_theorems=["Demo.main_thm"], export_meta_out=untouched_meta
            )
            self.assertFalse(ok_bad)
            self.assertEqual(untouched_meta, {})

            # 1. Success run captures lean/lake/leanexport_meta/leanchecker without changing commands or digests
            probe_timeouts: list[tuple[list[str], int]] = []

            def make_runner(lean_out: str, lake_out: str, export_payload: str, *, probe_fail: bool = False):
                def _runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                    if cmd in (["lean", "--version"], ["lake", "--version"]):
                        probe_timeouts.append((list(cmd), timeout_sec))
                        if probe_fail:
                            return CommandResult(cmd, 127, "", "not found", not_found=True)
                        return CommandResult(cmd, 0, lean_out if cmd[0] == "lean" else lake_out, "")
                    if any(a == "--version" for a in cmd):
                        raise AssertionError(f"Must not invoke fragile --version subprocess: {cmd}")
                    if cmd[:2] == ["lake", "build"]:
                        return CommandResult(cmd, 0, "ok", "")
                    if cmd[:3] in (["lake", "exe", "lean4checker"], ["lake", "env", "lean4checker"]):
                        return CommandResult(cmd, 127, "", "unknown executable lean4checker", not_found=True)
                    if cmd[:3] == ["lake", "env", "leanexport"]:
                        return CommandResult(cmd, 0, export_payload, "")
                    if cmd[:4] == ["lake", "env", "leanchecker", "--from-export"]:
                        return CommandResult(cmd, 0, "checked", "")
                    if cmd[:3] == ["lake", "env", "lean"]:
                        return CommandResult(cmd, 0, "'Demo.main_thm' depends on axioms: [propext]\n", "")
                    return CommandResult(cmd, 127, "", "not found", not_found=True)

                return _runner

            r1 = check_lean_kernel(
                repo,
                runner=make_runner(
                    "\x1b[32mLean (version 4.36.0, x86_64-unknown-linux-gnu, commit abc123, Release)\x1b[0m\nextra line\n",
                    "Lake version 5.0.0-src+abc (Lean version 4.36.0)\nsecond line\n",
                    ndjson_v1,
                ),
                timeout_sec=600,
                commit_sha="a" * 40,
                oidc_env={},
            )
            self.assertTrue(r1["ok"], r1)
            rv1 = r1["toolchain_binding"]["runtime_versions"]
            self.assertEqual(
                rv1["lean"],
                "Lean (version 4.36.0, x86_64-unknown-linux-gnu, commit abc123, Release)",
            )
            self.assertEqual(rv1["lake"], "Lake version 5.0.0-src+abc (Lean version 4.36.0)")
            self.assertEqual(rv1["leanexport_meta"], {"format": {"version": "3.2.0"}})
            self.assertEqual(
                rv1["leanchecker"],
                {"mode": "lake-env-leanchecker-export", "lean_version": rv1["lean"]},
            )
            # Bounded probe timeout min(600, 15) == 15, and never recorded in receipt["commands"]
            self.assertEqual(probe_timeouts, [(["lean", "--version"], 15), (["lake", "--version"], 15)])
            self.assertFalse(any(c["cmd"] in (["lean", "--version"], ["lake", "--version"]) for c in r1["commands"]))

            # Smaller timeout_sec=7 bounds probe timeout to 7; different runtime strings keep hashes identical!
            probe_timeouts.clear()
            r2 = check_lean_kernel(
                repo,
                runner=make_runner(
                    "Lean (version 4.36.0, aarch64-apple-darwin, commit def456, Release)\n",
                    "Lake version 5.0.0-src+def (Lean version 4.36.0)\n",
                    ndjson_v2,
                ),
                timeout_sec=7,
                commit_sha="a" * 40,
                oidc_env={},
            )
            self.assertTrue(r2["ok"], r2)
            self.assertEqual(probe_timeouts, [(["lean", "--version"], 7), (["lake", "--version"], 7)])
            base_binding, _ = compute_toolchain_binding(repo, r1["toolchain"])
            self.assertEqual(r1["toolchain_sha256"], base_binding["toolchain_sha256"])
            self.assertEqual(r1["toolchain_sha256"], r2["toolchain_sha256"])
            self.assertEqual(
                r1["attestation"]["receipt_digest_sha256"],
                r2["attestation"]["receipt_digest_sha256"],
            )
            self.assertEqual(
                r1["attestation"]["bound_receipt_digest_sha256"],
                r2["attestation"]["bound_receipt_digest_sha256"],
            )
            # Full receipt file SHA-256 differs (OIDC artifact binds runtime_versions)
            sha1 = hashlib.sha256(json.dumps(r1, sort_keys=True).encode("utf-8")).hexdigest()
            sha2 = hashlib.sha256(json.dumps(r2, sort_keys=True).encode("utf-8")).hexdigest()
            self.assertNotEqual(sha1, sha2)

            # Best-effort probe failure still passes cleanly with lean=None, lake=None
            r_probe_fail = check_lean_kernel(
                repo,
                runner=make_runner("", "", ndjson_v1, probe_fail=True),
                commit_sha="a" * 40,
                oidc_env={},
            )
            self.assertTrue(r_probe_fail["ok"], r_probe_fail)
            self.assertIsNone(r_probe_fail["toolchain_binding"]["runtime_versions"]["lean"])
            self.assertIsNone(r_probe_fail["toolchain_binding"]["runtime_versions"]["lake"])
            self.assertEqual(
                r_probe_fail["toolchain_binding"]["runtime_versions"]["leanchecker"],
                {"mode": "lake-env-leanchecker-export", "lean_version": None},
            )

            # 2. Build failure & post-build tamper NEVER invoke lean/lake --version probes
            def fail_build_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 1, "", "build error")
                raise AssertionError(f"Probe or replay must not run after lake build failure: {cmd}")

            r_fail = check_lean_kernel(repo, runner=fail_build_runner, commit_sha="a" * 40, oidc_env={})
            self.assertFalse(r_fail["ok"])
            self.assertNotIn("runtime_versions", r_fail["toolchain_binding"])

            def tamper_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:2] == ["lake", "build"]:
                    (cwd / "lean-toolchain").write_text("leanprover/lean4:v4.99.0\n", encoding="utf-8")
                    return CommandResult(cmd, 0, "ok", "")
                raise AssertionError(f"Probe must not run after post-build toolchain tamper: {cmd}")

            r_tamper = check_lean_kernel(repo, runner=tamper_runner, commit_sha="a" * 40, oidc_env={})
            self.assertFalse(r_tamper["ok"])
            self.assertNotIn("runtime_versions", r_tamper["toolchain_binding"])
            # Restore lean-toolchain
            (repo / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n", encoding="utf-8")

            # 3. registry_ingest.load_and_validate_tier2_receipt: legacy absent PASS, valid PASS, malformed FAIL
            valid_path = t / "valid-rv.json"
            valid_path.write_text(json.dumps(r1), encoding="utf-8")
            parsed_valid = load_and_validate_tier2_receipt(valid_path, expected_commit_sha="a" * 40)
            self.assertEqual(parsed_valid["toolchain_sha256"], r1["toolchain_sha256"])

            legacy_doc = copy.deepcopy(r1)
            del legacy_doc["toolchain_binding"]["runtime_versions"]
            legacy_path = t / "legacy-no-rv.json"
            legacy_path.write_text(json.dumps(legacy_doc), encoding="utf-8")
            parsed_legacy = load_and_validate_tier2_receipt(legacy_path, expected_commit_sha="a" * 40)
            self.assertEqual(parsed_legacy["toolchain_sha256"], r1["toolchain_sha256"])

            bad_rvs: list[tuple[str, object]] = [
                ("null", None),
                ("list", ["4.36.0"]),
                ("str", "4.36.0"),
                ("too_many_keys", {f"k{i}": "v" for i in range(17)}),
                ("overlong_key", {"k" * 65: "v"}),
                ("empty_key", {"": "v"}),
                ("ctrl_key", {"lean\nbad": "v"}),
                ("overlong_lean", {"lean": "x" * 257}),
                ("empty_lean", {"lean": ""}),
                ("blank_lake", {"lake": "   "}),
                ("ctrl_lean", {"lean": "Lean 4.36.0\nInjected"}),
                ("u2028_lean", {"lean": "Lean 4.36.0\u2028Injected"}),
                ("u2029_lake", {"lake": "Lake 5.0\u2029Injected"}),
                ("bidi_lake", {"lake": "Lake \u202e5.0"}),
                ("non_str_lean", {"lean": 436}),
                ("non_dict_leanchecker", {"leanchecker": "lake-env-leanchecker-export"}),
                ("empty_leanchecker_dict", {"leanchecker": {}}),
                ("missing_leanchecker_mode", {"leanchecker": {"lean_version": "4.36.0"}}),
                ("nested_leanchecker", {"leanchecker": {"mode": "ok", "nested": {"x": 1}}}),
                ("empty_leanchecker_mode", {"leanchecker": {"mode": "   "}}),
                (
                    "blank_leanchecker_lean_version",
                    {"leanchecker": {"mode": "lake-env-leanchecker-export", "lean_version": "   "}},
                ),
                (
                    "empty_leanchecker_extra",
                    {"leanchecker": {"mode": "lake-env-leanchecker-export", "extra": ""}},
                ),
                ("non_dict_export_meta", {"leanexport_meta": ["3.2.0"]}),
                ("deep_export_meta", {"leanexport_meta": {"a": {"b": {"c": {"d": 1}}}}}),
                ("wide_export_meta", {"leanexport_meta": {f"k{i}": "v" for i in range(17)}}),
                (
                    "node_flood_export_meta",
                    {"leanexport_meta": {f"g{i}": [1, 2, 3, 4, 5, 6, 7, 8] for i in range(9)}},
                ),
                (
                    "exact_65_node_overflow",
                    {
                        "lean": "4.36.0",
                        "lake": "5.0.0",
                        "leanchecker": {"mode": "lake-env-leanchecker-export", "lean_version": "4.36.0"},
                        "leanexport_meta": {
                            "a": list(range(15)),
                            "b": list(range(15)),
                            "c": list(range(15)),
                            "d": list(range(10)),
                        },
                    },
                ),
            ]
            for label, bad_rv in bad_rvs:
                with self.subTest(bad_runtime_versions=label):
                    bad_doc = copy.deepcopy(r1)
                    bad_doc["toolchain_binding"]["runtime_versions"] = bad_rv
                    bad_path = t / f"bad-rv-{label}.json"
                    bad_path.write_text(json.dumps(bad_doc), encoding="utf-8")
                    with self.assertRaises(ValueError, msg=f"Expected rejection for {label}"):
                        load_and_validate_tier2_receipt(bad_path, expected_commit_sha="a" * 40)

            # Structurally valid runtime_versions whose leanchecker.mode disagrees with bound metrics.lean4checker_mode -> FAIL
            tampered_mode_rv = {
                "lean": "4.36.0",
                "lake": "5.0.0",
                "leanchecker": {"mode": "lake-exe-lean4checker", "lean_version": "4.36.0"},
            }
            tampered_mode_doc = copy.deepcopy(r1)
            tampered_mode_doc["toolchain_binding"]["runtime_versions"] = tampered_mode_rv
            tampered_mode_path = t / "bad-rv-mode-mismatch.json"
            tampered_mode_path.write_text(json.dumps(tampered_mode_doc), encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "lean4checker_mode"):
                load_and_validate_tier2_receipt(tampered_mode_path, expected_commit_sha="a" * 40)

            # Fail-closed when runtime_versions.leanchecker is present alongside omitted/None/blank/non-string metrics.lean4checker_mode
            from vericrate_cli.registry_ingest import recompute_tier2_receipt_digests

            for m_label, m_val in (("omitted", ...), ("none", None), ("blank", "   "), ("non_str", 123)):
                with self.subTest(unbound_metrics_mode=m_label):
                    ub_doc = copy.deepcopy(r1)
                    if m_val is ...:
                        ub_doc["metrics"].pop("lean4checker_mode", None)
                    else:
                        ub_doc["metrics"]["lean4checker_mode"] = m_val
                    ub_d1, ub_d2 = recompute_tier2_receipt_digests(ub_doc)
                    ub_doc["attestation"]["receipt_digest_sha256"] = ub_d1
                    ub_doc["attestation"]["bound_receipt_digest_sha256"] = ub_d2
                    ub_path = t / f"bad-rv-unbound-{m_label}.json"
                    ub_path.write_text(json.dumps(ub_doc), encoding="utf-8")
                    with self.assertRaisesRegex(ValueError, "lean4checker_mode"):
                        load_and_validate_tier2_receipt(ub_path, expected_commit_sha="a" * 40)

            # 4. Direct sanitizer/validator parity: oversized/whitespace-key/ANSI/OSC/exception/NaN/Inf/64-bit bounds
            from vericrate_cli.lean_export_replay import run_export_replay
            from vericrate_cli.lean_kernel_checker import (
                _is_missing_lake_executable,
                _is_unknown_option_error,
                _record_command,
            )
            from vericrate_cli.lean_toolchain_binding import (
                probe_lean_runtime_versions,
                validate_runtime_versions,
            )

            validate_runtime_versions(tampered_mode_rv)

            # Exact 64-node boundary PASS (5 fixed + 59 meta nodes = 64)
            exact_64_rv = {
                "lean": "4.36.0",
                "lake": "5.0.0",
                "leanchecker": {"mode": "lake-env-leanchecker-export", "lean_version": "4.36.0"},
                "leanexport_meta": {
                    "a": list(range(15)),
                    "b": list(range(15)),
                    "c": list(range(15)),
                    "d": list(range(9)),
                },
            }
            validate_runtime_versions(exact_64_rv)

            # Direct Python NaN, Infinity, >64-bit int, and blank leanchecker.* values rejected
            for bad_py_label, bad_py_rv in (
                ("py_nan", {"leanexport_meta": {"x": float("nan")}}),
                ("py_inf", {"leanexport_meta": {"x": float("inf")}}),
                ("py_bigint", {"leanexport_meta": {"x": 1 << 65}}),
                ("blank_lc_ver", {"leanchecker": {"mode": "lake-env-leanchecker-export", "lean_version": "  "}}),
            ):
                with self.subTest(bad_py_rv=bad_py_label):
                    with self.assertRaises(ValueError):
                        validate_runtime_versions(bad_py_rv)

            # probe_lean_runtime_versions self-consistency: tabs/newlines, huge >14000-bit int, large meta + space-at-64 key + CSI/OSC ANSI
            def ansi_exec(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[0] == "lean":
                    return CommandResult(cmd, 0, "\x1b[?25h\x1b]0;WinTitle\x07\x1b[32mLean\t(version 4.36.0)\x1b[0m\n", "")
                return CommandResult(cmd, 0, "\x1b[?2004lLake\tversion 5.0.0\n", "")

            oversized_meta = {
                "a" * 63 + " tail": "val",
                "ws\tkey": "tok1\ttok2\r\ntok3\u2028tok4\u2029tok5",
                "vt\x0bkey": "p1\x0bp2\x0cp3\x85p4",
                "g1": list(range(15)),
                "g2": list(range(15)),
                "g3": list(range(15)),
                "g4": list(range(15)),
                "nan_val": float("nan"),
                "huge_int": 1 << 80,
                "enormous_int": 1 << 20_000,
            }
            rv_sanitized = probe_lean_runtime_versions(
                repo,
                exec_cmd=ansi_exec,
                timeout_sec=30,
                lean4checker_mode="lake-env-leanchecker-export",
                export_meta=oversized_meta,
            )
            self.assertEqual(rv_sanitized["lean"], "Lean (version 4.36.0)")
            self.assertEqual(rv_sanitized["lake"], "Lake version 5.0.0")
            self.assertIn("a" * 63, rv_sanitized["leanexport_meta"])
            self.assertEqual(rv_sanitized["leanexport_meta"]["ws key"], "tok1 tok2 tok3 tok4 tok5")
            self.assertEqual(rv_sanitized["leanexport_meta"]["vt key"], "p1 p2 p3 p4")
            self.assertNotIn("nan_val", rv_sanitized["leanexport_meta"])
            self.assertNotIn("enormous_int", rv_sanitized["leanexport_meta"])
            # MUST pass own validator without exception
            validate_runtime_versions(rv_sanitized)

            # Direct huge >14000-bit int AND lowered sys.set_int_max_str_digits(640) degrade cleanly without ValueError
            rv_enormous = probe_lean_runtime_versions(
                repo,
                exec_cmd=ansi_exec,
                timeout_sec=30,
                lean4checker_mode="lake-env-leanchecker-export",
                export_meta={"enormous_int": 1 << 20_000, "ok_key": "ok\tval"},
            )
            self.assertEqual(rv_enormous["leanexport_meta"], {"ok_key": "ok val"})
            validate_runtime_versions(rv_enormous)

            orig_int_limit = sys.get_int_max_str_digits()
            try:
                sys.set_int_max_str_digits(640)
                rv_low_limit = probe_lean_runtime_versions(
                    repo,
                    exec_cmd=ansi_exec,
                    timeout_sec=30,
                    lean4checker_mode="lake-env-leanchecker-export",
                    export_meta={"mid_big_int": 1 << 5000, "small_big_int": 1 << 80},
                )
            finally:
                sys.set_int_max_str_digits(orig_int_limit)
            self.assertEqual(rv_low_limit["leanexport_meta"], {"small_big_int": str(1 << 80)})
            validate_runtime_versions(rv_low_limit)

            # Unexpected exec_cmd exception degrades gracefully (best-effort None)
            def boom_exec(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                raise RuntimeError("subprocess spawn failure")

            rv_boom = probe_lean_runtime_versions(
                repo,
                exec_cmd=boom_exec,
                timeout_sec=30,
                lean4checker_mode="lake-env-leanchecker-export",
            )
            self.assertIsNone(rv_boom["lean"])
            self.assertIsNone(rv_boom["lake"])
            validate_runtime_versions(rv_boom)

            # 5. Multi-batch (>128 KiB POSIX & >24 KiB Windows CLI chunking) run_export_replay captures batch-0 meta & replaces stale dict
            many_theorems = [f"Demo.long_theorem_name_{i:04d}_{'x' * 200}" for i in range(700)]
            batch_calls = 0

            def multi_batch_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                nonlocal batch_calls
                if cmd[:3] == ["lake", "env", "leanexport"]:
                    sep = cmd.index("--")
                    thms = cmd[sep + 1 :]
                    ver_tag = f"3.{batch_calls}.0"
                    batch_calls += 1
                    lines = [
                        json.dumps({"meta": {"format": {"version": ver_tag}}}, separators=(",", ":")),
                        json.dumps({"in": 1, "str": {"pre": 0, "str": "Demo"}}, separators=(",", ":")),
                        json.dumps({"ie": 0, "sort": 0}, separators=(",", ":")),
                    ]
                    for idx, fq in enumerate(thms, start=2):
                        short = fq.split(".", 1)[1]
                        lines.append(json.dumps({"in": idx, "str": {"pre": 1, "str": short}}, separators=(",", ":")))
                        lines.append(
                            json.dumps(
                                {"thm": {"name": idx, "levelParams": [], "type": 0, "value": 0, "all": [idx]}},
                                separators=(",", ":"),
                            )
                        )
                    return CommandResult(cmd, 0, "\n".join(lines) + "\n", "")
                if cmd[:4] == ["lake", "env", "leanchecker", "--from-export"]:
                    return CommandResult(cmd, 0, "checked", "")
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            stale_meta_out: dict = {"stale": "should_be_replaced"}
            mb_status, _, mb_findings = run_export_replay(
                repo,
                exec_cmd=multi_batch_runner,
                exec_cmd_to_file=None,
                record_command=_record_command,
                is_missing_exe=_is_missing_lake_executable,
                is_unknown_opt=_is_unknown_option_error,
                export_modules=["Demo"],
                export_theorems=many_theorems,
                timeout_sec=30,
                export_meta_out=stale_meta_out,
            )
            self.assertEqual(mb_status, "passed", mb_findings)
            self.assertGreaterEqual(batch_calls, 2)
            self.assertEqual(stale_meta_out, {"format": {"version": "3.0.0"}})

            # Empty batch-0 `{"meta": {}}` still clears stale caller dict and locks capture against batch-1
            empty_b0_calls = 0

            def empty_batch0_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                nonlocal empty_b0_calls
                if cmd[:3] == ["lake", "env", "leanexport"]:
                    sep = cmd.index("--")
                    thms = cmd[sep + 1 :]
                    meta_obj = {} if empty_b0_calls == 0 else {"format": {"version": "3.9.0"}}
                    empty_b0_calls += 1
                    lines = [
                        json.dumps({"meta": meta_obj}, separators=(",", ":")),
                        json.dumps({"in": 1, "str": {"pre": 0, "str": "Demo"}}, separators=(",", ":")),
                        json.dumps({"ie": 0, "sort": 0}, separators=(",", ":")),
                    ]
                    for idx, fq in enumerate(thms, start=2):
                        short = fq.split(".", 1)[1]
                        lines.append(json.dumps({"in": idx, "str": {"pre": 1, "str": short}}, separators=(",", ":")))
                        lines.append(
                            json.dumps(
                                {"thm": {"name": idx, "levelParams": [], "type": 0, "value": 0, "all": [idx]}},
                                separators=(",", ":"),
                            )
                        )
                    return CommandResult(cmd, 0, "\n".join(lines) + "\n", "")
                if cmd[:4] == ["lake", "env", "leanchecker", "--from-export"]:
                    return CommandResult(cmd, 0, "checked", "")
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            stale_empty_out: dict = {"stale": "must_be_cleared"}
            eb_status, _, eb_findings = run_export_replay(
                repo,
                exec_cmd=empty_batch0_runner,
                exec_cmd_to_file=None,
                record_command=_record_command,
                is_missing_exe=_is_missing_lake_executable,
                is_unknown_opt=_is_unknown_option_error,
                export_modules=["Demo"],
                export_theorems=many_theorems,
                timeout_sec=30,
                export_meta_out=stale_empty_out,
            )
            self.assertEqual(eb_status, "passed", eb_findings)
            self.assertGreaterEqual(empty_b0_calls, 2)
            self.assertEqual(stale_empty_out, {})


if __name__ == "__main__":
    unittest.main()
