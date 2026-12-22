"""Unit tests for Tier 2 Lean 4 kernel & axiom verifier (`vericrate check lean-kernel`)."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "cli"))

from vericrate_cli.lean_checker import check_lean_repo
from vericrate_cli.lean_kernel_checker import (
    CommandResult,
    check_lean_kernel,
    detect_git_commit_sha,
    discover_lake_src_dirs,
    discover_lean_theorems,
    parse_print_axioms_output,
)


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


if __name__ == "__main__":
    unittest.main()
