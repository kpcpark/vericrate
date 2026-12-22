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

from vericrate_cli.lean_kernel_checker import (
    CommandResult,
    check_lean_kernel,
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


if __name__ == "__main__":
    unittest.main()
