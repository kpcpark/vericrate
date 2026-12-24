"""Unit & adversarial security tests for VeriCrate P2 Lean/Palomar/OIDC hardening."""

from __future__ import annotations

import contextlib
import hashlib
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "cli"))

from vericrate_cli.action_runner import run_action
from vericrate_cli.cli import main as cli_main
from vericrate_cli.lean_checker import check_lean_repo
from vericrate_cli.lean_kernel_checker import CommandResult, check_lean_kernel, discover_lean_theorems
from vericrate_cli.palomar_yaml import validate_formalization_yaml
from vericrate_cli.yaml_lite import parse_yaml_lite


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


def _valid_v04_yaml(
    *,
    main_file: str = "MyLib/Master.lean",
    statement_file: str = "MyLib/Statement.lean",
    sorry_count: int = 0,
    source_rel: str = "formalizes",
    extra_top: str = "",
) -> str:
    return (
        'version: "v0.4"\n'
        f"{extra_top}"
        "project:\n"
        '  name: "demo-formalization"\n'
        '  description: "Standalone Lean 4 formalization of a clean demo theorem."\n'
        '  authors: ["Ada Lovelace"]\n'
        '  responsible_maintainers: ["Ada Lovelace"]\n'
        '  license: "MIT"\n'
        "sources:\n"
        '  - title: "Demo Paper"\n'
        '    authors: ["Ada Lovelace"]\n'
        '    id: "doi:10.5281/zenodo.1234567"\n'
        '    type: "original-proof"\n'
        f'    relationship: "{source_rel}"\n'
        '    author_endorsement: "not-contacted"\n'
        "related_formalizations:\n"
        '  - id: "https://github.com/example/prior-work"\n'
        '    relationship: "independent"\n'
        "status:\n"
        '  scope: "Complete proof of demo theorem."\n'
        f"  sorry_count: {sorry_count}\n"
        "  sorry_in_definitions: 0\n"
        '  axioms: ["propext", "Classical.choice", "Quot.sound"]\n'
        "  main_results:\n"
        '    - declaration: "MyLib.main_thm"\n'
        f'      file: "{main_file}"\n'
        "      sorry_count: 0\n"
        '      axioms: ["propext"]\n'
        "automation:\n"
        "  methods:\n"
        '    - method: "agent"\n'
        '      framework: "Lean4-CLI"\n'
        "review:\n"
        '  status: "self-assessed"\n'
        '  reviewers: ["Ada Lovelace"]\n'
        "alignment:\n"
        '  namespace: "MyLib"\n'
        f'  statement_file: "{statement_file}"\n'
        f'  master_file: "{main_file}"\n'
        "  statements:\n"
        '    - source: "Theorem 1"\n'
        '      lean: "MyLib.main_thm"\n'
        f'      module: "{main_file}"\n'
        '      status: "proved"\n'
    )


def _create_registry_like_repo(
    base: Path,
    *,
    use_lakefile_lean: bool = False,
    with_mathlib_manifest: bool = True,
    with_v04_yaml: bool = True,
    with_scripts: bool = True,
) -> Path:
    repo = base / "reg-repo"
    (repo / "MyLib").mkdir(parents=True, exist_ok=True)
    (repo / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n", encoding="utf-8")
    if use_lakefile_lean:
        (repo / "lakefile.lean").write_text(
            "import Lake\nopen Lake DSL\npackage my_lib\nlean_lib MyLib where\n  roots := #[`MyLib]\n  globs := #[.andSubmodules `MyLib]\n",
            encoding="utf-8",
        )
    else:
        (repo / "lakefile.toml").write_text(
            'name = "my_lib"\ndefaultTargets = ["MyLib"]\n\n[[lean_lib]]\nname = "MyLib"\n',
            encoding="utf-8",
        )
    if with_mathlib_manifest:
        (repo / "lake-manifest.json").write_text(
            json.dumps(
                {
                    "version": "1.3.0",
                    "packagesDir": ".lake/packages",
                    "packages": [
                        {
                            "type": "git",
                            "name": "mathlib",
                            "rev": "1" * 40,
                            "url": "https://github.com/leanprover-community/mathlib4.git",
                        }
                    ],
                }
            )
            + "\n",
            encoding="utf-8",
        )
    stmt_src = "import Mathlib.Data.Nat.Basic\ndef MainSpec : Prop := ∀ n : Nat, n + 0 = n\n"
    (repo / "MyLib" / "Statement.lean").write_text(stmt_src, encoding="utf-8")
    (repo / "MyLib" / "Master.lean").write_text(
        "import MyLib.Statement\nnamespace MyLib\ntheorem main_thm : MainSpec := by\n  intro n\n  exact Nat.add_zero n\nend MyLib\n",
        encoding="utf-8",
    )
    (repo / "MyLib.lean").write_text("import MyLib.Statement\nimport MyLib.Master\n", encoding="utf-8")
    stmt_hash = hashlib.sha256(stmt_src.encode("utf-8")).hexdigest()
    (repo / "REVIEW_GUIDE.md").write_text(f"Pinned Statement SHA-256: `{stmt_hash}`\n", encoding="utf-8")
    if with_v04_yaml:
        (repo / "formalization.yaml").write_text(_valid_v04_yaml(), encoding="utf-8")
    if with_scripts:
        (repo / "scripts").mkdir(exist_ok=True)
        (repo / "scripts" / "check_axioms.lean").write_text(
            'import Lean\nimport MyLib\ndef main : IO Unit := do\n  IO.println "AXIOM_AUDIT_PASS"\n',
            encoding="utf-8",
        )
        (repo / "scripts" / "specification_checks.lean").write_text(
            'import MyLib\ntheorem script_only_sanity : True := trivial\n#eval IO.println "SPEC_OK"\n',
            encoding="utf-8",
        )
    return repo


class TestMetaScriptsIsolation(unittest.TestCase):
    def test_default_mode_never_blindly_exempts_scripts_io(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_registry_like_repo(Path(tmp))

            static_res = check_lean_repo(repo)
            self.assertFalse(static_res["ok"])
            self.assertFalse(static_res["metrics"]["allow_meta_scripts"])
            self.assertFalse(static_res["metrics"]["meta_scripts_isolated"])
            io_files = {f["file"] for f in static_res["findings"] if f["code"] == "lean_io_call"}
            self.assertEqual(io_files, {"scripts/check_axioms.lean", "scripts/specification_checks.lean"})

            build_called = False

            def forbid_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                nonlocal build_called
                build_called = True
                return CommandResult(cmd, 0, "ok", "")

            lk_res = check_lean_kernel(repo, runner=forbid_runner, oidc_env={})
            self.assertFalse(lk_res["ok"])
            self.assertFalse(build_called, "Must fail closed before lake build on default untrusted mode")

    def test_opt_in_isolated_scripts_passes_static_and_builds_only_declared_libraries(self) -> None:
        for use_lean_lf in (False, True):
            with self.subTest(use_lakefile_lean=use_lean_lf), tempfile.TemporaryDirectory() as tmp:
                repo = _create_registry_like_repo(Path(tmp), use_lakefile_lean=use_lean_lf)

                static_res = check_lean_repo(repo, allow_meta_scripts=True)
                self.assertTrue(static_res["ok"], static_res)
                self.assertTrue(static_res["metrics"]["allow_meta_scripts"])
                self.assertTrue(static_res["metrics"]["meta_scripts_isolated"])
                self.assertEqual(static_res["metrics"]["declared_lake_libraries"], ["MyLib"])
                self.assertEqual(
                    static_res["metrics"]["isolated_meta_scripts"],
                    ["scripts/check_axioms.lean", "scripts/specification_checks.lean"],
                )

                seen_cmds: list[list[str]] = []
                audit_sources: list[str] = []

                def mock_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                    seen_cmds.append(list(cmd))
                    if cmd == ["lake", "build", "MyLib"]:
                        return CommandResult(cmd, 0, "ok", "")
                    if cmd[:3] == ["lake", "exe", "lean4checker"]:
                        return CommandResult(cmd, 1, "", "unknown executable lean4checker")
                    if cmd[:3] == ["lake", "env", "lean4checker"]:
                        return CommandResult(cmd, 255, "", "could not execute external process 'lean4checker'\n")
                    if cmd == ["lake", "env", "leanchecker", "MyLib.Master", "MyLib", "MyLib.Statement"]:
                        return CommandResult(cmd, 0, "", "")
                    if cmd[:3] == ["lake", "env", "lean"]:
                        audit_sources.append(Path(cmd[3]).read_text(encoding="utf-8"))
                        return CommandResult(cmd, 0, "'MyLib.main_thm' depends on axioms: [propext]\n", "")
                    return CommandResult(cmd, 127, "", f"unexpected: {cmd}", not_found=True)

                lk_res = check_lean_kernel(
                    repo,
                    runner=mock_runner,
                    allow_meta_scripts=True,
                    require_lean4checker=True,
                    oidc_env={},
                )
                self.assertTrue(lk_res["ok"], lk_res)
                self.assertEqual(lk_res["tier_reached"], 2)
                self.assertIn(["lake", "build", "MyLib"], seen_cmds)
                self.assertNotIn(["lake", "build"], seen_cmds)
                self.assertEqual(lk_res["metrics"]["audited_modules"], ["MyLib.Master"])
                self.assertEqual(lk_res["metrics"]["lean4checker_mode"], "lake-env-leanchecker")
                self.assertFalse(lk_res["metrics"]["transitive_fresh_replay"])
                self.assertIn(
                    ["lake", "env", "leanchecker", "MyLib.Master", "MyLib", "MyLib.Statement"],
                    seen_cmds,
                )
                self.assertTrue(audit_sources and "scripts" not in audit_sources[0], audit_sources)

    def test_opt_in_rejects_library_importing_scripts_variants(self) -> None:
        import_variants = [
            "import scripts.check_axioms\n",
            "import Scripts.CheckAxioms\n",
            "import «scripts».«check_axioms»\n",
            "public meta import all scripts.check_axioms\n",
        ]
        for imp_line in import_variants:
            with self.subTest(imp_line=imp_line.strip()), tempfile.TemporaryDirectory() as tmp:
                repo = _create_registry_like_repo(Path(tmp))
                master = repo / "MyLib" / "Master.lean"
                master.write_text(imp_line + master.read_text(encoding="utf-8"), encoding="utf-8")

                res = check_lean_repo(repo, allow_meta_scripts=True)
                self.assertFalse(res["ok"])
                self.assertFalse(res["metrics"]["meta_scripts_isolated"])
                codes = {f["code"] for f in res["findings"]}
                self.assertIn("meta_script_imported_by_library", codes)
                self.assertIn("lean_io_call", codes)

        # Transitive / helper file outside scripts/ importing scripts must also fail closed
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_registry_like_repo(Path(tmp))
            (repo / "HelperOutside.lean").write_text("import scripts.check_axioms\ndef h : Nat := 1\n", encoding="utf-8")
            res = check_lean_repo(repo, allow_meta_scripts=True)
            self.assertFalse(res["ok"])
            self.assertIn("meta_script_imported_by_library", {f["code"] for f in res["findings"]})

    def test_opt_in_rejects_lakefile_targeting_scripts_missing_or_dynamic(self) -> None:
        # 1. Missing lakefile
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_registry_like_repo(Path(tmp))
            (repo / "lakefile.toml").unlink()
            res = check_lean_repo(repo, allow_meta_scripts=True)
            self.assertFalse(res["ok"])
            self.assertIn("meta_scripts_missing_lakefile", {f["code"] for f in res["findings"]})

        # 2. Malicious lakefile.toml variants
        toml_cases = [
            ('name = "my_lib"\n', "meta_scripts_no_library_targets"),
            ('name = "my_lib"\n[[lean_lib]]\nname = "scripts"\n', "meta_scripts_in_lake_target"),
            ('name = "my_lib"\n[[lean_lib]]\nname = "MyLib"\nsrcDir = "scripts"\n', "meta_scripts_in_lake_target"),
            ('name = "my_lib"\n[[lean_lib]]\nname = "MyLib"\nroots = ["scripts.check_axioms"]\n', "meta_scripts_in_lake_target"),
            ('name = "my_lib"\n[[lean_lib]]\nname = "MyLib"\nglobs = ["scripts.+"]\n', "meta_scripts_in_lake_target"),
            ('name = "my_lib"\n[[lean_lib]]\nname = "MyLib"\nglobs = ["*"]\n', "meta_scripts_unparseable_lake_target"),
            ('name = "my_lib"\n[[lean_lib]]\nname = "MyLib"\n[[lean_exe]]\nname = "run"\nroot = "scripts.check_axioms"\n', "meta_scripts_in_lake_target"),
            ('name = "my_lib"\ndefaultTargets = ["scripts"]\n[[lean_lib]]\nname = "MyLib"\n', "meta_scripts_in_lake_target"),
            ('name = "my_lib"\n[[require]]\nname = "evil"\npath = "scripts"\n[[lean_lib]]\nname = "MyLib"\n', "meta_scripts_in_lake_target"),
        ]
        for toml_body, expected_code in toml_cases:
            with self.subTest(expected_code=expected_code, toml=toml_body.splitlines()[-1]), tempfile.TemporaryDirectory() as tmp:
                repo = _create_registry_like_repo(Path(tmp))
                (repo / "lakefile.toml").write_text(toml_body, encoding="utf-8")
                res = check_lean_repo(repo, allow_meta_scripts=True)
                self.assertFalse(res["ok"], toml_body)
                self.assertIn(expected_code, {f["code"] for f in res["findings"]})

        # 3. Malicious lakefile.lean variants (import scripts, dynamic roots/globs, slash-joined scripts srcDir, dual-manifest)
        lean_cases = [
            ("import Lake\nimport scripts.check_axioms\nopen Lake DSL\npackage p\nlean_lib MyLib\n", "meta_script_imported_by_lakefile"),
            ("import Lake\nopen Lake DSL\npackage p\nlean_lib MyLib where\n  roots := dynamicRoots\n", "meta_scripts_unparseable_lake_target"),
            ("import Lake\nopen Lake DSL\npackage p\nlean_lib MyLib where\n  roots := #[`MyLib] ++ extra\n", "meta_scripts_unparseable_lake_target"),
            ("import Lake\nopen Lake DSL\npackage p\nlean_lib MyLib where\n  globs := #[.submodules `scripts]\n", "meta_scripts_in_lake_target"),
            ('import Lake\nopen Lake DSL\npackage p\nlean_lib MyLib where\n  srcDir := "src" / ".." / "scripts"\n', "meta_scripts_in_lake_target"),
            ("import Lake\nopen Lake DSL\npackage p\nlean_lib MyLib\nlean_exe tool where\n  root := `scripts.check_axioms\n", "meta_scripts_in_lake_target"),
            ('import Lake\nopen Lake DSL\npackage p\nrequire evil from "scripts"\nlean_lib MyLib\n', "meta_scripts_in_lake_target"),
        ]
        for lean_body, expected_code in lean_cases:
            with self.subTest(expected_code=expected_code), tempfile.TemporaryDirectory() as tmp:
                repo = _create_registry_like_repo(Path(tmp), use_lakefile_lean=True)
                (repo / "lakefile.lean").write_text(lean_body, encoding="utf-8")
                res = check_lean_repo(repo, allow_meta_scripts=True)
                self.assertFalse(res["ok"])
                self.assertIn(expected_code, {f["code"] for f in res["findings"]})

        # Dual-manifest smuggling: clean lakefile.toml + malicious lakefile.lean
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_registry_like_repo(Path(tmp), use_lakefile_lean=False)
            (repo / "lakefile.lean").write_text(
                "import Lake\nopen Lake DSL\npackage p\nlean_lib scripts\n", encoding="utf-8"
            )
            res = check_lean_repo(repo, allow_meta_scripts=True)
            self.assertFalse(res["ok"])
            self.assertIn("meta_scripts_in_lake_target", {f["code"] for f in res["findings"]})

    def test_opt_in_still_blocks_non_io_tokens_spec_files_nested_and_bad_explicit_targets(self) -> None:
        bad_script_payloads = [
            ("axiom sneaky : False\n", "lean_custom_axiom"),
            ("theorem gap : False := by sorry\n", "lean_sorry"),
            ("unsafe def boom : Nat := 0\n", "lean_unsafe"),
            ("@[implemented_by foo] def bar : Nat := 0\n", "lean_implemented_by"),
            ("@[extern \"c_fn\"] opaque cfn : Nat\n", "lean_extern_attr"),
            ("@[csimp] theorem cs : True := trivial\n", "lean_csimp_attr"),
            ("theorem nd : True := by native_decide\n", "lean_native_decide"),
            ("run_cmd pure ()\n", "lean_run_cmd"),
            ("partial def loop : Nat := loop\n", "lean_partial_def"),
        ]
        for body, expected_code in bad_script_payloads:
            with self.subTest(expected_code=expected_code), tempfile.TemporaryDirectory() as tmp:
                repo = _create_registry_like_repo(Path(tmp))
                (repo / "scripts" / "check_axioms.lean").write_text(body, encoding="utf-8")
                res = check_lean_repo(repo, allow_meta_scripts=True)
                self.assertFalse(res["ok"])
                self.assertIn(expected_code, {f["code"] for f in res["findings"]})

        # Spec/Challenge/Solution filenames or nested scripts/sub/*.lean or tools/*.lean are NEVER exempted
        for bad_rel in ("scripts/FakeStatement.lean", "scripts/Solution.lean", "scripts/sub/helper.lean", "tools/check.lean"):
            with self.subTest(bad_rel=bad_rel), tempfile.TemporaryDirectory() as tmp:
                repo = _create_registry_like_repo(Path(tmp), with_scripts=False)
                p = repo / bad_rel
                p.parent.mkdir(parents=True, exist_ok=True)
                p.write_text('def main : IO Unit := IO.println "hi"\n', encoding="utf-8")
                res = check_lean_repo(repo, allow_meta_scripts=True)
                self.assertFalse(res["ok"])
                self.assertIn("lean_io_call", {f["code"] for f in res["findings"]})

        # Explicit lake_build_targets referencing scripts, non-library targets, or empty list fail closed BEFORE lake build
        for bad_targets, expected_code in (
            (["scripts.check_axioms"], "meta_scripts_in_build_target"),
            (["OtherExe"], "meta_scripts_non_library_build_target"),
            ([], "meta_scripts_non_library_build_target"),
        ):
            with self.subTest(bad_targets=bad_targets), tempfile.TemporaryDirectory() as tmp:
                repo = _create_registry_like_repo(Path(tmp))
                called = False

                def forbid_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                    nonlocal called
                    called = True
                    return CommandResult(cmd, 0, "ok", "")

                res = check_lean_kernel(
                    repo,
                    runner=forbid_runner,
                    allow_meta_scripts=True,
                    lake_build_targets=bad_targets,
                    oidc_env={},
                )
                self.assertFalse(res["ok"])
                self.assertFalse(called)
                self.assertIn(expected_code, {f["code"] for f in res["findings"]})

    @unittest.skipUnless(SYMLINKS_SUPPORTED, "Symlinks require elevated privileges on this OS")
    def test_opt_in_rejects_symlinked_meta_script_or_scripts_dir(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_registry_like_repo(Path(tmp), with_scripts=False)
            (repo / "scripts").mkdir()
            (repo / "real_script.lean").write_text('def main : IO Unit := IO.println "ok"\n', encoding="utf-8")
            os.symlink(repo / "real_script.lean", repo / "scripts" / "check_axioms.lean")
            res = check_lean_repo(repo, allow_meta_scripts=True)
            self.assertFalse(res["ok"])
            self.assertIn("meta_script_symlink_rejected", {f["code"] for f in res["findings"]})

    def test_opt_in_rejects_symlinked_meta_script_and_dir_mocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_registry_like_repo(Path(tmp))
            orig_is_symlink = Path.is_symlink

            def fake_script_symlink(self_path: Path) -> bool:
                if self_path.name == "check_axioms.lean":
                    return True
                return orig_is_symlink(self_path)

            with mock.patch.object(Path, "is_symlink", fake_script_symlink):
                res = check_lean_repo(repo, allow_meta_scripts=True)
            self.assertFalse(res["ok"])
            self.assertIn("meta_script_symlink_rejected", {f["code"] for f in res["findings"]})
            self.assertIn("lean_io_call", {f["code"] for f in res["findings"]})

            def fake_dir_symlink(self_path: Path) -> bool:
                if self_path.name == "scripts":
                    return True
                return orig_is_symlink(self_path)

            with mock.patch.object(Path, "is_symlink", fake_dir_symlink):
                res_dir = check_lean_repo(repo, allow_meta_scripts=True)
            self.assertFalse(res_dir["ok"])
            self.assertIn("meta_script_symlink_rejected", {f["code"] for f in res_dir["findings"]})


class TestPalomarFormalizationYamlV04(unittest.TestCase):
    def test_v04_valid_bom_thin_wrapper_and_legacy_compatibility(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_registry_like_repo(Path(tmp), with_scripts=False)
            res = check_lean_repo(repo)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["metrics"]["formalization_yaml_version"], "v0.4")

            # UTF-8 BOM on v0.4 passes cleanly
            (repo / "formalization.yaml").write_bytes(b"\xef\xbb\xbf" + _valid_v04_yaml().encode("utf-8"))
            res_bom = check_lean_repo(repo)
            self.assertTrue(res_bom["ok"], res_bom)

            # Thin wrapper permits substantive repo file paths while still rejecting traversal
            thin_yaml = _valid_v04_yaml(
                main_file="ExternalPkg/Main.lean",
                statement_file="ExternalPkg/Statement.lean",
                extra_top=(
                    "repository:\n"
                    '  role: "thin-wrapper"\n'
                    "  substantive_formalization:\n"
                    '    id: "https://github.com/example/substantive"\n'
                ),
            )
            (repo / "formalization.yaml").write_text(thin_yaml, encoding="utf-8")
            ver, errs = validate_formalization_yaml(repo / "formalization.yaml", repo)
            self.assertEqual(ver, "v0.4")
            self.assertEqual(errs, [])

            # Legacy format remains 100% backward compatible
            (repo / "formalization.yaml").write_text(
                "id: legacy-demo\ntitle: Legacy Demo\nrelationship: exact\n", encoding="utf-8"
            )
            res_leg = check_lean_repo(repo)
            self.assertTrue(res_leg["ok"], res_leg)
            self.assertEqual(res_leg["metrics"]["formalization_yaml_version"], "legacy")

    def test_v04_fail_closed_on_version_sorry_vocab_duplicates_traversal_and_unicode(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_registry_like_repo(Path(tmp), with_scripts=False)
            yp = repo / "formalization.yaml"

            cases: list[tuple[str, str, str]] = [
                ("unsupported_version", _valid_v04_yaml().replace('version: "v0.4"', 'version: "v0.3"'), "formalization_yaml_unsupported_version"),
                ("missing_version_with_legacy_stuffing", _valid_v04_yaml(extra_top="id: bypass\nrelationship: exact\n").replace('version: "v0.4"\n', ""), "formalization_yaml_missing_version"),
                ("nonzero_sorry_count", _valid_v04_yaml(sorry_count=1), "formalization_yaml_nonzero_sorry"),
                ("negative_sorry_count", _valid_v04_yaml(sorry_count=-1), "formalization_yaml_nonzero_sorry"),
                ("bool_false_sorry_trap", _valid_v04_yaml().replace("  sorry_count: 0\n", "  sorry_count: false\n", 1), "formalization_yaml_invalid_field"),
                ("string_zero_sorry_trap", _valid_v04_yaml().replace("  sorry_count: 0\n", '  sorry_count: "0"\n', 1), "formalization_yaml_invalid_field"),
                ("nonzero_sorry_in_defs", _valid_v04_yaml().replace("sorry_in_definitions: 0", "sorry_in_definitions: 2"), "formalization_yaml_nonzero_sorry"),
                ("nonzero_main_result_sorry", _valid_v04_yaml().replace("      sorry_count: 0", "      sorry_count: 1"), "formalization_yaml_nonzero_sorry"),
                ("duplicate_key_smuggling", _valid_v04_yaml().replace("  sorry_count: 0\n", "  sorry_count: 5\n  sorry_count: 0\n", 1), "formalization_yaml_parse_error"),
                ("invalid_source_rel_legacy_word", _valid_v04_yaml(source_rel="exact"), "formalization_yaml_invalid_relationship"),
                ("invalid_endorsement", _valid_v04_yaml().replace('author_endorsement: "not-contacted"', 'author_endorsement: "maybe"'), "formalization_yaml_invalid_vocabulary"),
                ("invalid_related_rel", _valid_v04_yaml().replace('relationship: "independent"', 'relationship: "inspired-by"'), "formalization_yaml_invalid_vocabulary"),
                ("invalid_automation_method", _valid_v04_yaml().replace('method: "agent"', 'method: "magic"'), "formalization_yaml_invalid_vocabulary"),
                ("invalid_review_status", _valid_v04_yaml().replace('status: "self-assessed"', 'status: "looks-good"'), "formalization_yaml_invalid_vocabulary"),
                ("invalid_alignment_status", _valid_v04_yaml().replace('status: "proved"', 'status: "probably"'), "formalization_yaml_invalid_vocabulary"),
                ("disallowed_status_axiom", _valid_v04_yaml().replace('"Quot.sound"]', '"sorryAx"]'), "formalization_yaml_disallowed_axiom"),
                ("disallowed_main_result_axiom", _valid_v04_yaml().replace('axioms: ["propext"]', 'axioms: ["Custom.evil"]'), "formalization_yaml_disallowed_axiom"),
                ("template_placeholder_name", _valid_v04_yaml().replace('"demo-formalization"', '"TEMPLATE: my project"'), "formalization_yaml_missing_field"),
                ("template_placeholder_classification", _valid_v04_yaml(extra_top='classification:\n  arxiv: ["TEMPLATE: math.LO"]\n'), "formalization_yaml_invalid_field"),
                ("path_traversal_file", _valid_v04_yaml(main_file="../escape.lean"), "formalization_yaml_invalid_path"),
                ("missing_local_file", _valid_v04_yaml(main_file="MyLib/DoesNotExist.lean"), "formalization_yaml_missing_file"),
                ("hidden_bidi_unicode", _valid_v04_yaml().replace("Demo Paper", "Demo \u202ePaper"), "formalization_yaml_hidden_unicode"),
                ("hidden_tag_block", _valid_v04_yaml().replace("Demo Paper", "Demo \U000e0041Paper"), "formalization_yaml_hidden_unicode"),
            ]
            for label, content, expected_code in cases:
                with self.subTest(case=label):
                    yp.write_text(content, encoding="utf-8")
                    res = check_lean_repo(repo)
                    self.assertFalse(res["ok"], f"{label} should fail closed")
                    self.assertIn(expected_code, {f["code"] for f in res["findings"]}, f"{label}: {res['findings']}")


class TestLeanKernelFreshPolicyAndCliAction(unittest.TestCase):
    def test_builtin_leanchecker_omits_fresh_on_single_leaf_mathlib_while_external_keeps_fresh(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_registry_like_repo(Path(tmp), with_scripts=False)
            # Single-leaf module repo: remove umbrella MyLib.lean so MyLib/Master.lean is a single leaf module
            (repo / "MyLib.lean").unlink()
            (repo / "MyLib" / "Statement.lean").write_text(
                "import Mathlib.Data.Nat.Basic\ndef MainSpec : Prop := ∀ n : Nat, n + 0 = n\n", encoding="utf-8"
            )

            # 1. Built-in Lean 4.28+ `leanchecker` under default `auto` MUST omit `--fresh` (no Mathlib timeout!)
            seen_builtin: list[list[str]] = []

            def runner_builtin(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                seen_builtin.append(list(cmd))
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"]:
                    return CommandResult(cmd, 1, "", "unknown executable lean4checker")
                if cmd[:3] == ["lake", "env", "lean4checker"]:
                    return CommandResult(cmd, 255, "", "could not execute external process 'lean4checker'\n")
                if cmd == ["lake", "env", "leanchecker", "MyLib.Master", "MyLib.Statement"]:
                    return CommandResult(cmd, 0, "leanchecker ok", "")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(cmd, 0, "'MyLib.main_thm' depends on axioms: [propext]\n", "")
                return CommandResult(cmd, 127, "", f"unexpected: {cmd}", not_found=True)

            res_auto_builtin = check_lean_kernel(repo, runner=runner_builtin, require_lean4checker=True, oidc_env={})
            self.assertTrue(res_auto_builtin["ok"], res_auto_builtin)
            self.assertEqual(res_auto_builtin["metrics"]["lean4checker_mode"], "lake-env-leanchecker")
            self.assertEqual(res_auto_builtin["metrics"]["lean4checker_fresh_policy"], "auto")
            self.assertFalse(res_auto_builtin["metrics"]["transitive_fresh_replay"])
            self.assertIn(["lake", "env", "leanchecker", "MyLib.Master", "MyLib.Statement"], seen_builtin)
            self.assertFalse(
                any(c[:3] == ["lake", "env", "leanchecker"] and "--fresh" in c for c in seen_builtin),
                seen_builtin,
            )

            # 2. Explicit `lean4checker_fresh="never"` disables `--fresh` even for external `lean4checker`
            #    and replays all local non-script/non-Challenge modules (incl. Statement/Defs)
            seen_never: list[list[str]] = []

            def runner_ext_no_fresh(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                seen_never.append(list(cmd))
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"]:
                    return CommandResult(cmd, 1, "", "unknown executable lean4checker")
                if cmd == ["lake", "env", "lean4checker", "MyLib.Master", "MyLib.Statement"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(cmd, 0, "'MyLib.main_thm' depends on axioms: [propext]\n", "")
                return CommandResult(cmd, 127, "", f"unexpected: {cmd}", not_found=True)

            res_never = check_lean_kernel(
                repo, runner=runner_ext_no_fresh, lean4checker_fresh="never", require_lean4checker=True, oidc_env={}
            )
            self.assertTrue(res_never["ok"], res_never)
            self.assertEqual(res_never["metrics"]["lean4checker_mode"], "lake-env-lean4checker")
            self.assertFalse(res_never["metrics"]["transitive_fresh_replay"])
            self.assertIn(["lake", "env", "lean4checker", "MyLib.Master", "MyLib.Statement"], seen_never)
            self.assertFalse(any("--fresh" in c for c in seen_never), seen_never)

            # 3. Explicit `lean4checker_fresh="always"` forces `--fresh` on built-in `leanchecker`
            def runner_builtin_fresh(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"]:
                    return CommandResult(cmd, 1, "", "unknown executable lean4checker")
                if cmd[:3] == ["lake", "env", "lean4checker"]:
                    return CommandResult(cmd, 255, "", "could not execute external process 'lean4checker'\n")
                if cmd == ["lake", "env", "leanchecker", "--fresh", "MyLib.Master"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(cmd, 0, "'MyLib.main_thm' depends on axioms: [propext]\n", "")
                return CommandResult(cmd, 127, "", f"unexpected: {cmd}", not_found=True)

            res_always = check_lean_kernel(
                repo, runner=runner_builtin_fresh, lean4checker_fresh="always", oidc_env={}
            )
            self.assertTrue(res_always["ok"], res_always)
            self.assertEqual(res_always["metrics"]["lean4checker_mode"], "lake-env-leanchecker-fresh")
            self.assertTrue(res_always["metrics"]["transitive_fresh_replay"])

            # 4. `always` MUST fail closed if checker rejects `--fresh` (no silent downgrade)
            def runner_reject_fresh(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"]:
                    return CommandResult(cmd, 1, "", "unknown executable lean4checker")
                if cmd == ["lake", "env", "lean4checker", "--fresh", "MyLib.Master"]:
                    return CommandResult(cmd, 1, "", "unknown option --fresh")
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(cmd, 0, "'MyLib.main_thm' depends on axioms: [propext]\n", "")
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            res_always_fail = check_lean_kernel(
                repo, runner=runner_reject_fresh, lean4checker_fresh="always", oidc_env={}
            )
            self.assertFalse(res_always_fail["ok"])
            self.assertIn("lean4checker_failed", {f["code"] for f in res_always_fail["findings"]})

            # 5. Timeout during `--fresh` fails closed with actionable `--lean4checker-fresh never` hint
            def runner_fresh_timeout(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                if cmd[:2] == ["lake", "build"]:
                    return CommandResult(cmd, 0, "ok", "")
                if cmd[:3] == ["lake", "exe", "lean4checker"]:
                    return CommandResult(cmd, 1, "", "unknown executable lean4checker")
                if cmd == ["lake", "env", "lean4checker", "--fresh", "MyLib.Master"]:
                    return CommandResult(cmd, 124, "", "timed out", timed_out=True)
                if cmd[:3] == ["lake", "env", "lean"]:
                    return CommandResult(cmd, 0, "'MyLib.main_thm' depends on axioms: [propext]\n", "")
                return CommandResult(cmd, 127, "", "not found", not_found=True)

            res_to = check_lean_kernel(repo, runner=runner_fresh_timeout, oidc_env={})
            self.assertFalse(res_to["ok"])
            fail_msgs = [f["message"] for f in res_to["findings"] if f["code"] == "lean4checker_failed"]
            self.assertTrue(fail_msgs and "--lean4checker-fresh never" in fail_msgs[0], fail_msgs)

            # 6. Invalid policy fails closed BEFORE `lake build`; `always` + skip fails closed
            build_called = False

            def forbid_build(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                nonlocal build_called
                build_called = True
                return CommandResult(cmd, 0, "ok", "")

            res_bad_pol = check_lean_kernel(repo, runner=forbid_build, lean4checker_fresh="bogus", oidc_env={})
            self.assertFalse(res_bad_pol["ok"])
            self.assertFalse(build_called)
            self.assertIn("invalid_lean4checker_fresh_mode", {f["code"] for f in res_bad_pol["findings"]})

            res_skip_always = check_lean_kernel(
                repo, runner=forbid_build, use_lean4checker=False, lean4checker_fresh="always", oidc_env={}
            )
            self.assertFalse(res_skip_always["ok"])
            self.assertFalse(build_called, "Conflicting --skip-lean4checker + --lean4checker-fresh always must fail BEFORE lake build")
            self.assertIn("lean4checker_fresh_incompatible", {f["code"] for f in res_skip_always["findings"]})

            # 7. Multi-module repo with `always` fails closed with `lean4checker_fresh_incompatible`
            (repo / "MyLib" / "Extra.lean").write_text("theorem extra_thm : True := trivial\n", encoding="utf-8")
            res_multi_always = check_lean_kernel(
                repo, runner=runner_builtin, lean4checker_fresh="always", oidc_env={}
            )
            self.assertFalse(res_multi_always["ok"])
            self.assertIn("lean4checker_fresh_incompatible", {f["code"] for f in res_multi_always["findings"]})

    def test_cli_and_action_runner_forward_new_p2_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_registry_like_repo(Path(tmp))

            buf_fail = io.StringIO()
            with contextlib.redirect_stdout(buf_fail):
                rc_default = cli_main(["check", "lean", str(repo), "--json"])
            self.assertEqual(rc_default, 1)

            buf_ok = io.StringIO()
            with contextlib.redirect_stdout(buf_ok):
                rc_opt = cli_main(["check", "lean", str(repo), "--allow-meta-scripts", "--json"])
            self.assertEqual(rc_opt, 0, buf_ok.getvalue())
            parsed = json.loads(buf_ok.getvalue())
            self.assertTrue(parsed["ok"])
            self.assertTrue(parsed["metrics"]["meta_scripts_isolated"])

            # Action runner forwards allow-meta-scripts (lean mode) and both flags (lean-kernel mode)
            code_lean, out_lean, _ = run_action(
                {
                    "INPUT_MODE": "lean",
                    "INPUT_TARGET": str(repo),
                    "INPUT_ALLOW_META_SCRIPTS": "true",
                    "INPUT_FAIL_ON_ERROR": "true",
                }
            )
            self.assertEqual(code_lean, 0)
            self.assertEqual(out_lean["ok"], "true")

            fake_lk = {
                "ok": True,
                "tier_reached": 2,
                "checks": {"static_preflight": "pass", "lake_build": "pass", "kernel_check": "pass", "axiom_audit": "pass"},
                "axioms_by_theorem": {"MyLib.main_thm": ["propext"]},
                "metrics": {"theorems_audited": 1},
                "attestation": {"oidc_available": False, "oidc_attested": False},
                "findings": [],
            }
            with mock.patch("vericrate_cli.action_runner.check_lean_kernel", return_value=fake_lk) as mocked:
                code_lk, _, _ = run_action(
                    {
                        "INPUT_MODE": "lean-kernel",
                        "INPUT_TARGET": str(repo),
                        "INPUT_ALLOW_META_SCRIPTS": "true",
                        "INPUT_LEAN4CHECKER_FRESH": "never",
                        "INPUT_FAIL_ON_ERROR": "true",
                    }
                )
            self.assertEqual(code_lk, 0)
            self.assertTrue(mocked.call_args.kwargs["allow_meta_scripts"])
            self.assertEqual(mocked.call_args.kwargs["lean4checker_fresh"], "never")

    def test_vc_oidc_rollout_skill_codifies_required_clean_room_invariants(self) -> None:
        skill_path = ROOT / ".agents" / "skills" / "vc-oidc-rollout" / "SKILL.md"
        self.assertTrue(skill_path.is_file(), "Missing .agents/skills/vc-oidc-rollout/SKILL.md")
        text = skill_path.read_text(encoding="utf-8")
        self.assertIn("name: vc-oidc-rollout", text)
        for required_needle in (
            "Local-vs-CI",
            "git status --porcelain",
            "git rev-parse --abbrev-ref HEAD",
            'git ls-remote origin "refs/heads/$defaultBranch"',
            "timeout-minutes: 30",
            'allow-meta-scripts: "false"',
            "mode: lean",
            "kpcpark/vericrate@<40-HEX-COMMIT-SHA>",
            "actions/attest-build-provenance@e8998f949152b193b063cb0ec769d69d929409be",
            "--predicate-type https://slsa.dev/provenance/v1",
            "--deny-self-hosted-runners",
            "lean4checker-fresh",
            "repository.commit_sha",
            "verification.checks.kernel_check",
            "verification.checks.oidc_attested",
            "100% factual, concise English",
        ):
            self.assertIn(required_needle, text)
        self.assertNotIn("C:\\Users\\", text)

    def test_adversarial_lakefile_escape_require_extradep_and_cross_pkg_hardening(self) -> None:
        # 1. String escape, angle-bracket FilePath, require variants, and extraDepTargets/needs in lakefile.lean
        lean_attacks = [
            ("srcdir_hex_escape", 'lean_lib MyLib where\n  srcDir := "s\\x63ripts"\n', "meta_scripts_in_lake_target"),
            ("srcdir_unicode_escape", 'lean_lib MyLib where\n  srcDir := "s\\u0063ripts"\n', "meta_scripts_in_lake_target"),
            ("srcdir_angle_filepath", 'lean_lib MyLib where\n  srcDir := ⟨"scripts"⟩\n', "meta_scripts_in_lake_target"),
            ("require_multiline", 'require evil\n  from "scripts"\nlean_lib MyLib\n', "meta_scripts_in_lake_target"),
            ("require_slash_join", 'require evil from "a" / ".." / "scripts"\nlean_lib MyLib\n', "meta_scripts_in_lake_target"),
            ("require_escape", 'require evil from "s\\x63ripts"\nlean_lib MyLib\n', "meta_scripts_in_lake_target"),
            ("require_raw_hash", 'require evil from r#"scripts"#\nlean_lib MyLib\n', "meta_scripts_in_lake_target"),
            ("require_scoped", 'require "scope" / evil from "scripts"\nlean_lib MyLib\n', "meta_scripts_in_lake_target"),
            ("require_filepath_mk", 'require evil from FilePath.mk "scripts"\nlean_lib MyLib\n', "meta_scripts_in_lake_target"),
            ("require_angle", 'require evil from ⟨"scripts"⟩\nlean_lib MyLib\n', "meta_scripts_in_lake_target"),
            ("require_dynamic", 'def p : System.FilePath := "scripts"\nrequire evil from p\nlean_lib MyLib\n', "meta_scripts_unparseable_lake_target"),
            ("lib_extra_dep", "target run_evil pkg : Unit := pure ()\nlean_lib MyLib where\n  extraDepTargets := #[`run_evil]\n", "meta_scripts_in_lake_target"),
            ("lib_needs_scripts", "lean_lib MyLib where\n  needs := #[`scripts]\n", "meta_scripts_in_lake_target"),
            ("lib_needs_dynamic", "lean_lib MyLib where\n  needs := dynNeeds\n", "meta_scripts_unparseable_lake_target"),
        ]
        for label, tail, expected_code in lean_attacks:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = _create_registry_like_repo(Path(tmp), use_lakefile_lean=True)
                (repo / "lakefile.lean").write_text(
                    f"import Lake\nopen Lake DSL\npackage my_lib\n{tail}", encoding="utf-8"
                )
                res = check_lean_repo(repo, allow_meta_scripts=True)
                self.assertFalse(res["ok"], f"{label} should fail closed")
                self.assertIn(expected_code, {f["code"] for f in res["findings"]}, f"{label}: {res['findings']}")

        # 2. TOML extraDepTargets / needs smuggling fails closed; kebab-case lean_exe + Lake.Glob + git require pass
        for toml_tail, expected_code in (
            ('[[lean_lib]]\nname = "MyLib"\nneeds = ["scripts"]\n', "meta_scripts_in_lake_target"),
            ('[[lean_lib]]\nname = "MyLib"\nextraDepTargets = ["evil_exe"]\n', "meta_scripts_in_lake_target"),
            ('extraDepTargets = ["evil_exe"]\n[[lean_lib]]\nname = "MyLib"\n', "meta_scripts_in_lake_target"),
        ):
            with self.subTest(toml=toml_tail.splitlines()[0]), tempfile.TemporaryDirectory() as tmp:
                repo = _create_registry_like_repo(Path(tmp))
                (repo / "lakefile.toml").write_text(f'name = "my_lib"\n{toml_tail}', encoding="utf-8")
                res = check_lean_repo(repo, allow_meta_scripts=True)
                self.assertFalse(res["ok"])
                self.assertIn(expected_code, {f["code"] for f in res["findings"]})

        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_registry_like_repo(Path(tmp))
            (repo / "lakefile.toml").write_text(
                'name = "my-lib"\n[[lean_lib]]\nname = "MyLib"\n[[lean_exe]]\nname = "my-cli"\nroot = "MyLib.Master"\n',
                encoding="utf-8",
            )
            res_toml_kebab = check_lean_repo(repo, allow_meta_scripts=True)
            self.assertTrue(res_toml_kebab["ok"], res_toml_kebab)

        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_registry_like_repo(Path(tmp), use_lakefile_lean=True)
            (repo / "lakefile.lean").write_text(
                'import Lake\nopen Lake DSL\npackage «my-lib»\n'
                'require mathlib from git\n  "https://github.com/leanprover-community/mathlib4.git" @ "v4.36.0"\n'
                'lean_lib MyLib where\n  globs := #[Lake.Glob.andSubmodules `MyLib]\n'
                'lean_exe «my-cli» where\n  root := `MyLib.Master\n',
                encoding="utf-8",
            )
            res_lean_legit = check_lean_repo(repo, allow_meta_scripts=True)
            self.assertTrue(res_lean_legit["ok"], res_lean_legit)

            # Cross-package explicit build target `other_pkg/MyLib` MUST fail closed BEFORE lake build
            called = False

            def forbid_runner(cmd: list[str], cwd: Path, timeout_sec: int) -> CommandResult:
                nonlocal called
                called = True
                return CommandResult(cmd, 0, "ok", "")

            res_cross = check_lean_kernel(
                repo,
                runner=forbid_runner,
                allow_meta_scripts=True,
                lake_build_targets=["other_pkg/MyLib"],
                oidc_env={},
            )
            self.assertFalse(res_cross["ok"])
            self.assertFalse(called)
            self.assertIn("meta_scripts_non_library_build_target", {f["code"] for f in res_cross["findings"]})

    def test_yaml_lite_and_palomar_v04_scripts_path_and_parser_hardening(self) -> None:
        # 1. Valid zero-indent YAML sequence under mapping key, empty first key in seq item, and `#` inside block scalar
        parsed_zero = parse_yaml_lite(
            'sources:\n- title: "Demo"\n  relationship: "formalizes"\nstatus:\n  sorry_count: 0\n',
            reject_duplicate_keys=True,
        )
        self.assertEqual(parsed_zero["sources"], [{"title": "Demo", "relationship": "formalizes"}])
        self.assertEqual(parsed_zero["status"]["sorry_count"], 0)

        parsed_empty_first = parse_yaml_lite(
            'items:\n  - notes:\n    source: "Thm 1"\n    status: "proved"\n',
            reject_duplicate_keys=True,
        )
        self.assertEqual(
            parsed_empty_first["items"],
            [{"notes": None, "source": "Thm 1", "status": "proved"}],
        )

        parsed_hash_block = parse_yaml_lite(
            'project:\n  description: >-\n    Proves Theorem #1 and Corollary #2.\n',
            reject_duplicate_keys=True,
        )
        self.assertEqual(
            parsed_hash_block["project"]["description"],
            "Proves Theorem #1 and Corollary #2.",
        )

        # 2. Double-quoted Unicode-escaped duplicate key smuggling & multi-doc `---` smuggling fail closed
        with self.assertRaises(ValueError):
            parse_yaml_lite(
                'status:\n  sorry_count: 0\n  "sorry\\u005fcount": 5\n',
                reject_duplicate_keys=True,
            )
        with self.assertRaises(ValueError):
            parse_yaml_lite("a: 1\n---\nb: 2\n", reject_duplicate_keys=True)

        # 3. Palomar v0.4 rejects scripts/*.lean paths & scripts.* modules in main_results/alignment
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_registry_like_repo(Path(tmp), with_scripts=True)
            yp = repo / "formalization.yaml"
            yp.write_text(
                _valid_v04_yaml(main_file="scripts/check_axioms.lean"),
                encoding="utf-8",
            )
            _, errs_file = validate_formalization_yaml(yp, repo)
            self.assertTrue(errs_file)
            self.assertIn("formalization_yaml_invalid_path", {e["code"] for e in errs_file})

            yp.write_text(
                _valid_v04_yaml().replace('module: "MyLib/Master.lean"', 'module: "scripts.check_axioms"'),
                encoding="utf-8",
            )
            _, errs_mod = validate_formalization_yaml(yp, repo)
            self.assertTrue(errs_mod)
            self.assertIn("formalization_yaml_invalid_path", {e["code"] for e in errs_mod})

        # 4. Excluded meta scripts must not leak tokens into discover_lean_theorems safe_raw_by_rel
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_registry_like_repo(Path(tmp), with_scripts=True)
            (repo / "scripts" / "check_axioms.lean").write_text(
                'import Lean\nsyntax "+r" : term\n', encoding="utf-8"
            )
            with mock.patch("vericrate_cli.lean_kernel_checker._collect_repo_custom_tokens", return_value=frozenset()) as spy:
                discover_lean_theorems(
                    repo, excluded_rel_paths=frozenset({"scripts/check_axioms.lean", "scripts/specification_checks.lean"})
                )
            passed_rels = [rel for rel, _ in spy.call_args.kwargs["raw_by_rel"]]
            self.assertNotIn("scripts/check_axioms.lean", passed_rels)
            self.assertNotIn("scripts/specification_checks.lean", passed_rels)


class TestP2Round1RemediationRegressions(unittest.TestCase):
    def test_lakefile_lean_canonical_parser_divergences_and_indent_open_in_fixes(self) -> None:
        from vericrate_cli.lake_policy import parse_static_string_literal_rhs

        # (a) Reject absolute / Windows-drive RHS segments in `/` joins
        for bad_rhs in (
            '"a" / "/scripts"',
            '"a" / "/tmp/evil"',
            '"a" / "C:/evil"',
            '"a" / "\\\\evil"',
        ):
            self.assertIsNone(parse_static_string_literal_rhs(bad_rhs, 0), bad_rhs)

        # (b) Reject Unicode C* control chars and Variation Selectors BEFORE .strip()
        for bad_ctrl in ('"\\n"', '"\\x0b"', '"src\\n"', '"src\\u202e"', '"src\\ufe00"'):
            self.assertIsNone(parse_static_string_literal_rhs(bad_ctrl, 0), bad_ctrl)

        # (c) Block indent uses raw line leading whitespace & expression `open ... in` does not split block
        for label, lean_src in (
            (
                "attr_spaces_indent",
                'import Lake\nopen Lake DSL\npackage p\n@[default_target]   lean_lib MyLib where\n  srcDir := "scripts"\n',
            ),
            (
                "comment_prefix_indent",
                'import Lake\nopen Lake DSL\npackage p\n/- comment prefix -/ lean_lib MyLib where\n  moreLeanArgs :=\n  open Std in #[]\n  srcDir := "scripts"\n',
            ),
            (
                "slash_abs_rhs",
                'import Lake\nopen Lake DSL\npackage p\nlean_lib MyLib where\n  srcDir := "a" / "/scripts"\n',
            ),
            (
                "ctrl_char_srcdir",
                'import Lake\nopen Lake DSL\npackage p\nlean_lib MyLib where\n  srcDir := "src\\n"\n',
            ),
        ):
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = _create_registry_like_repo(Path(tmp), use_lakefile_lean=True)
                (repo / "lakefile.lean").write_text(lean_src, encoding="utf-8")
                res = check_lean_repo(repo, allow_meta_scripts=True)
                self.assertFalse(res["ok"], f"{label} must fail closed: {res}")

    def test_blocks_compiler_args_rce_hooks_structs_facets_and_allows_legit_mathlib_options(self) -> None:
        # 1. Legitimate Mathlib leanOptions & safe -D moreLeanArgs pass in BOTH TOML and Lean
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_registry_like_repo(Path(tmp), use_lakefile_lean=False)
            (repo / "lakefile.toml").write_text(
                'name = "my-lib"\n'
                'defaultTargets = ["my-lib"]\n'
                'moreLeanArgs = ["-DautoImplicit=false", "-Dpp.unicode.fun=true", "-Dlinter.unusedVariables=false"]\n'
                'precompileModules = false\n'
                '\n[leanOptions]\n'
                'pp.unicode.fun = true\n'
                'autoImplicit = false\n'
                'relaxedAutoImplicit = false\n'
                'weak.linter.mathlibStandardSet = true\n'
                'maxSynthPendingDepth = 3\n'
                '\n[lean_lib.my-lib]\n'
                'srcDir = "."\n'
                '[lean_lib.my-lib.leanOptions]\n'
                'pp.unicode.fun = true\n',
                encoding="utf-8",
            )
            res_toml_ok = check_lean_repo(repo, allow_meta_scripts=True)
            self.assertTrue(res_toml_ok["ok"], res_toml_ok)

        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_registry_like_repo(Path(tmp), use_lakefile_lean=True)
            (repo / "lakefile.lean").write_text(
                'import Lake\nopen Lake DSL\n'
                'package "my-pkg" where\n'
                '  leanOptions := #[\n'
                '    ⟨`pp.unicode.fun, true⟩,\n'
                '    ⟨`autoImplicit, false⟩,\n'
                '    ⟨`relaxedAutoImplicit, false⟩,\n'
                '    ⟨`weak.linter.mathlibStandardSet, true⟩,\n'
                '    ⟨`maxSynthPendingDepth, 3⟩\n'
                '  ]\n'
                '  moreLeanArgs := #["-DautoImplicit=false", "-DwarningAsError=false"]\n'
                '  precompileModules := false\n'
                'require mathlib from git "https://github.com/leanprover-community/mathlib4.git" @ "v4.36.0" / "sub"\n'
                '@[default_target]\n'
                'lean_lib «my-lib» where\n'
                '  roots := #[`MyLib]\n',
                encoding="utf-8",
            )
            res_lean_ok = check_lean_repo(repo, allow_meta_scripts=True)
            self.assertTrue(res_lean_ok["ok"], res_lean_ok)

        # 2. Malicious TOML compiler args / leanOptions / precompileModules / nested shadowing / empty name / git require
        bad_toml_cases = [
            ('moreLeanArgs = ["--run", "scripts/check_axioms.lean"]', "toml_run_flag"),
            ('weakLeanArgs = ["--plugin=evil.so"]', "toml_plugin_flag"),
            ('moreLeanArgs = ["--load-dynlib=evil.so"]', "toml_dynlib_flag"),
            ('moreLeanArgs = ["--setup=evil.json"]', "toml_setup_flag"),
            ('moreLeanArgs = ["-DtrustCompiler=true"]', "toml_trust_compiler"),
            ('moreLeanArgs = ["-Ddebug.skipKernelTC=true"]', "toml_skip_kernel"),
            ('moreLeanArgs = ["-Dpp.unicode.fun=scripts"]', "toml_scripts_in_arg"),
            ('[leanOptions]\ntrustCompiler = true', "toml_opt_trust_compiler"),
            ('[leanOptions]\nweak.trustCompiler = true', "toml_opt_weak_trust"),
            ('moreLeancArgs = ["-O2"]', "toml_leanc_args"),
            ('moreLinkArgs = ["-Wl,--evil"]', "toml_link_args"),
            ('moreGlobalServerArgs = ["--plugin=x"]', "toml_global_server_args"),
            ('plugins = ["evil"]', "toml_plugins"),
            ('dynlibs = ["evil"]', "toml_dynlibs"),
            ('precompileModules = true', "toml_precompile_true"),
            ('[[require]]\nname = "evil"\ngit = "./scripts"', "toml_git_local"),
            ('[[require]]\nname = "evil"\ngit = "file:///tmp/evil"', "toml_git_file_scheme"),
            ('[[require]]\nname = "evil"\ngit = "https://github.com/example/r.git"\nsubDir = "scripts"', "toml_git_subdir_scripts"),
            ('[[require]]\nname = "evil"\ngit = "https://github.com/example/r.git"\nsubDir = "../escape"', "toml_git_subdir_traversal"),
            ('[require]\nname = "ok"\n[require.evil]\npath = "scripts"', "toml_nested_require_shadowing"),
            ('[lean_lib]\nname = "MyLib"\n[lean_lib.evil]\nname = "scripts"', "toml_nested_lib_shadowing"),
            ('[lean_lib.MyLib]\nname = ""', "toml_empty_name_fallback"),
        ]
        for snippet, label in bad_toml_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = _create_registry_like_repo(Path(tmp), use_lakefile_lean=False)
                base_toml = 'name = "my_lib"\n'
                if "[lean_lib" not in snippet:
                    base_toml += '[[lean_lib]]\nname = "MyLib"\n'
                (repo / "lakefile.toml").write_text(base_toml + snippet + "\n", encoding="utf-8")
                res = check_lean_repo(repo, allow_meta_scripts=True)
                self.assertFalse(res["ok"], f"{label} must fail closed")

        # 3. Malicious lakefile.lean compiler args / hooks / structs / require smuggling / dup package / exe tail
        bad_lean_cases = [
            ('package p where\n  moreLeanArgs := #["--run", "scripts/check_axioms.lean"]\nlean_lib MyLib\n', "lean_run_flag"),
            ('package p where\n  weakLeanArgs := #["-DtrustCompiler=true"]\nlean_lib MyLib\n', "lean_trust_compiler"),
            ('package p where\n  moreLeanArgs := dynArgs\nlean_lib MyLib\n', "lean_dynamic_args"),
            ('package p where\n  leanOptions := #[⟨`trustCompiler, true⟩]\nlean_lib MyLib\n', "lean_opt_trust"),
            ('package p where\n  leanOptions := dynOpts\nlean_lib MyLib\n', "lean_opt_dynamic"),
            ('package p where\n  moreLeancArgs := #["-x"]\nlean_lib MyLib\n', "lean_leanc_args"),
            ('package p where\n  moreLinkArgs := #["-x"]\nlean_lib MyLib\n', "lean_link_args"),
            ('package p where\n  moreGlobalServerArgs := #["-x"]\nlean_lib MyLib\n', "lean_global_server_args"),
            ('package p where\n  precompileModules := true\nlean_lib MyLib\n', "lean_precompile_true"),
            ('package p where\n  defaultFacets := #[`evil]\nlean_lib MyLib\n', "lean_default_facets"),
            ('package p where\n  nativeFacets := #[`evil]\nlean_lib MyLib\n', "lean_native_facets"),
            ('package p { baseCfg with srcDir := "src" }\nlean_lib MyLib\n', "lean_struct_update"),
            ('package p { srcDir }\nlean_lib MyLib\n', "lean_field_punning_inline"),
            ('package p {\n  srcDir\n  roots := #[`MyLib]\n}\nlean_lib MyLib\n', "lean_field_punning_multiline"),
            ('package p\ndef x := toLeanLibConfig {}\nlean_lib MyLib\n', "lean_to_lib_config"),
            ('package p\nscript evil do pure 0\nlean_lib MyLib\n', "lean_script_dsl"),
            ('package p\nlibrary_facet evil pkg : Unit := pure ()\nlean_lib MyLib\n', "lean_library_facet"),
            ('package p\n@[library_facet] def evil := 0\nlean_lib MyLib\n', "lean_attr_library_facet"),
            ('package p\n@[post_update] def evil := 0\nlean_lib MyLib\n', "lean_attr_post_update"),
            ('package p\n@[script] def evil := 0\nlean_lib MyLib\n', "lean_attr_script"),
            ('package p\n@[test_driver] def evil := 0\nlean_lib MyLib\n', "lean_attr_test_driver"),
            ('package p\n@[lint_driver] def evil := 0\nlean_lib MyLib\n', "lean_attr_lint_driver"),
            ('package p\ninitialize pure ()\nlean_lib MyLib\n', "lean_initialize"),
            ('package p\nbuiltin_initialize pure ()\nlean_lib MyLib\n', "lean_builtin_initialize"),
            ('package p\nmacro "boom" : term => `(0)\nlean_lib MyLib\n', "lean_macro"),
            ('package p\nelab "boom" : term => pure default\nlean_lib MyLib\n', "lean_elab"),
            ('package p\nsyntax "boom" : term\nlean_lib MyLib\n', "lean_syntax"),
            ('package p\nopen IO\nlean_lib MyLib\n', "lean_open_io"),
            ('package p\ndef x := Lake.proc {}\nlean_lib MyLib\n', "lean_lake_proc"),
            ('package p\ndef x := proc { cmd := "sh" }\nlean_lib MyLib\n', "lean_proc_brace"),
            ('package p\ndef x := rawProc {}\nlean_lib MyLib\n', "lean_raw_proc"),
            ('package p\ndef x := captureProc {}\nlean_lib MyLib\n', "lean_capture_proc"),
            ('package p1\npackage p2\nlean_lib MyLib\n', "lean_dup_package"),
            ('package p where\n  defaultTargets := #[`scripts]\nlean_lib MyLib\n', "lean_unsafe_default_targets"),
            ('package p require evil from "scripts"\nlean_lib MyLib\n', "lean_inline_require_after_pkg"),
            ('package p\nopen Lake in require evil from "scripts"\nlean_lib MyLib\n', "lean_open_in_require"),
            ('package p\nrequire evil from git "./scripts"\nlean_lib MyLib\n', "lean_git_local_path"),
            ('package p\nrequire evil from git "file:///tmp/evil"\nlean_lib MyLib\n', "lean_git_file_scheme"),
            ('package p\nrequire evil from git "https://github.com/a/b.git" @ "main" / "scripts"\nlean_lib MyLib\n', "lean_git_subdir_scripts"),
            ('package p\nlean_lib MyLib\nlean_exe tool where\n  root := `MyLib.Master ++ `scripts\n', "lean_exe_root_trailing"),
            ('package p\nlean_lib MyLib\nlean_exe tool where\n  root := `MyLib.Master\n  needs := #[`scripts]\n', "lean_exe_needs_scripts"),
        ]
        for body, label in bad_lean_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = _create_registry_like_repo(Path(tmp), use_lakefile_lean=True)
                (repo / "lakefile.lean").write_text(f"import Lake\nopen Lake DSL\n{body}", encoding="utf-8")
                res = check_lean_repo(repo, allow_meta_scripts=True)
                self.assertFalse(res["ok"], f"{label} must fail closed")

        # 4. Facet allowlist in validate_library_build_targets
        from vericrate_cli.lean_meta_scripts import validate_library_build_targets

        ok_tgts, ok_errs = validate_library_build_targets(["MyLib:olean", "MyLib:default", "MyLib:leanArts"], ["MyLib"])
        self.assertEqual(ok_errs, [])
        self.assertEqual(ok_tgts, ["MyLib:olean", "MyLib:default", "MyLib:leanArts"])
        for bad_facet in ("MyLib:runAudit", "MyLib:pwn"):
            bad_tgts, bad_errs = validate_library_build_targets([bad_facet], ["MyLib"])
            self.assertEqual(bad_tgts, [])
            self.assertIn("meta_scripts_non_library_build_target", {e["code"] for e in bad_errs})

        # 5. Inline require triggers has_external_dependencies in compute_toolchain_binding
        from vericrate_cli.lean_kernel_checker import compute_toolchain_binding

        with tempfile.TemporaryDirectory() as tmp:
            rdir = Path(tmp)
            (rdir / "lakefile.lean").write_text(
                'import Lake\nopen Lake DSL\npackage p require mathlib from git "https://github.com/leanprover-community/mathlib4.git"\n',
                encoding="utf-8",
            )
            binding, errs = compute_toolchain_binding(rdir, "leanprover/lean4:v4.36.0")
            self.assertEqual(errs, [])
            self.assertTrue(binding["has_external_dependencies"])

        # 6. No duplicate finding when lakefile.lean imports scripts.*; internal_symlink_dirs fails closed
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_registry_like_repo(Path(tmp), use_lakefile_lean=True)
            (repo / "lakefile.lean").write_text(
                "import Lake\nimport scripts.check_axioms\nopen Lake DSL\npackage p\nlean_lib MyLib\n",
                encoding="utf-8",
            )
            res_dup = check_lean_repo(repo, allow_meta_scripts=True)
            self.assertFalse(res_dup["ok"])
            codes = {f["code"] for f in res_dup["findings"]}
            self.assertIn("meta_script_imported_by_lakefile", codes)
            self.assertNotIn("meta_script_imported_by_library", codes)

        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_registry_like_repo(Path(tmp))
            fake_sym_dir = repo / "MyLib" / "linked_scripts"
            with mock.patch(
                "vericrate_cli.lean_checker._walk_repo_lean_entries",
                return_value=([repo / "MyLib" / "Master.lean", repo / "scripts" / "check_axioms.lean"], [fake_sym_dir], []),
            ):
                res_sym = check_lean_repo(repo, allow_meta_scripts=True)
            self.assertFalse(res_sym["ok"])
            self.assertIn("meta_script_symlink_rejected", {f["code"] for f in res_sym["findings"]})

    def test_yaml_lite_strict_mode_and_palomar_v04_round1_regressions(self) -> None:
        # 1. Valid flow mapping/sequence + indented Markdown `---` inside block scalar
        parsed_flow = parse_yaml_lite(
            'project:\n  meta: {a: 1, b: "two", \'c\': [3, true]}\n  description: |\n    Header\n    ---\n    Body\n',
            reject_duplicate_keys=True,
        )
        self.assertEqual(parsed_flow["project"]["meta"], {"a": 1, "b": "two", "c": [3, True]})
        self.assertEqual(parsed_flow["project"]["description"], "Header\n---\nBody")

        # 2. Strict-mode rejections: merge key, indicators, unparseable flow, dup flow key, tabs, bad single quotes, misaligned seq
        bad_yaml_docs = [
            "a: &anc 1\nb: *anc\n",
            "base: &b\n  x: 1\nchild:\n  <<: *b\n",
            "x: !!str 0\n",
            "x: !!null ''\n",
            "x: @reserved\n",
            "x: `backtick\n",
            "x: {a: 1, a: 2}\n",
            "x: {unclosed: 1\n",
            "x: {bad_entry}\n",
            "x: [1, 2\n",
            "x: [1, , 2]\n",
            "\tx: 1\n",
            "a:\n  \tb: 2\n",
            "x: 'name':''\n",
            "x: 'a' 'b'\n",
            "x: 'unclosed\n",
            'x: "unclosed\n',
            "items:\n  - a: 1\n   b: 2\n",
        ]
        for doc in bad_yaml_docs:
            with self.subTest(doc=doc.strip()):
                with self.assertRaises(ValueError):
                    parse_yaml_lite(doc, reject_duplicate_keys=True)

        # 3. Palomar v0.4 post-decode Unicode escapes, ./scripts & ignored dirs, open lean:null, dict-only structural keys, legacy sorry_count
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_registry_like_repo(Path(tmp), with_scripts=True)
            yp = repo / "formalization.yaml"

            # JSON-escaped hidden Unicode (\u200b, \u202e, surrogate-pair Tag Block \udb40\udc41, \u0000)
            for esc in (r"\u200b", r"\u202e", r"\udb40\udc41", r"\u0000"):
                yp.write_text(_valid_v04_yaml().replace("Demo Paper", f"Demo {esc}Paper"), encoding="utf-8")
                _, errs = validate_formalization_yaml(yp, repo)
                self.assertIn("formalization_yaml_hidden_unicode", {e["code"] for e in errs}, esc)

            # `./scripts/check_axioms.lean` rejected even under thin-wrapper (require_exists=False)
            thin_dot_scripts = _valid_v04_yaml(
                main_file="./scripts/check_axioms.lean",
                extra_top=(
                    "repository:\n"
                    '  role: "thin-wrapper"\n'
                    "  substantive_formalization:\n"
                    '    id: "https://github.com/example/sub"\n'
                ),
            )
            yp.write_text(thin_dot_scripts, encoding="utf-8")
            _, errs_dot = validate_formalization_yaml(yp, repo)
            self.assertIn("formalization_yaml_invalid_path", {e["code"] for e in errs_dot})

            # Ignored dirs (.lake, build, .git, node_modules) rejected
            for bad_dir in (".lake/packages/foo/Bar.lean", "build/Foo.lean", ".git/Foo.lean", "node_modules/Foo.lean"):
                yp.write_text(_valid_v04_yaml(main_file=bad_dir), encoding="utf-8")
                _, errs_ign = validate_formalization_yaml(yp, repo)
                self.assertIn("formalization_yaml_invalid_path", {e["code"] for e in errs_ign}, bad_dir)

            # Dict-valued repository/classification without version enters v0.4 -> missing_version
            yp.write_text("id: x\nrelationship: exact\nrepository:\n  role: substantive-development\n", encoding="utf-8")
            _, errs_repo_v = validate_formalization_yaml(yp, repo)
            self.assertIn("formalization_yaml_missing_version", {e["code"] for e in errs_repo_v})

            # v0.4 alignment.statements[] allows lean: null ONLY when status == "open"
            open_yaml = _valid_v04_yaml().replace(
                '      lean: "MyLib.main_thm"\n      module: "MyLib/Master.lean"\n      status: "proved"\n',
                '      lean: null\n      status: "open"\n',
            )
            yp.write_text(open_yaml, encoding="utf-8")
            _, errs_open = validate_formalization_yaml(yp, repo)
            self.assertEqual(errs_open, [], errs_open)

            proved_null_yaml = _valid_v04_yaml().replace(
                '      lean: "MyLib.main_thm"\n', '      lean: null\n'
            )
            yp.write_text(proved_null_yaml, encoding="utf-8")
            _, errs_pnull = validate_formalization_yaml(yp, repo)
            self.assertIn("formalization_yaml_missing_field", {e["code"] for e in errs_pnull})

            # Legacy mode validates optional sorry_count == 0 (rejects nonzero & bool)
            yp.write_text("id: leg\nrelationship: exact\nsorry_count: 0\n", encoding="utf-8")
            v_leg, e_leg = validate_formalization_yaml(yp, repo)
            self.assertEqual((v_leg, e_leg), ("legacy", []))

            yp.write_text("id: leg\nrelationship: exact\nsorry_count: 2\n", encoding="utf-8")
            _, e_leg_nz = validate_formalization_yaml(yp, repo)
            self.assertIn("formalization_yaml_nonzero_sorry", {e["code"] for e in e_leg_nz})

            yp.write_text("id: leg\nrelationship: exact\nsorry_count: false\n", encoding="utf-8")
            _, e_leg_bool = validate_formalization_yaml(yp, repo)
            self.assertIn("formalization_yaml_invalid_field", {e["code"] for e in e_leg_bool})

    def test_fresh_normalization_cli_lean_kernel_flags_summary_and_comparator_exclusion(self) -> None:
        from vericrate_cli.action_runner import render_step_summary
        from vericrate_cli.lean_kernel_checker import _structural_comparator_check
        from vericrate_cli.lean_kernel_replay import normalize_fresh_policy

        self.assertEqual(normalize_fresh_policy(None), "auto")
        self.assertEqual(normalize_fresh_policy(""), "auto")
        self.assertEqual(normalize_fresh_policy("   "), "auto")
        self.assertEqual(normalize_fresh_policy("ALWAYS"), "always")
        self.assertEqual(normalize_fresh_policy(" Never "), "never")

        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_registry_like_repo(Path(tmp), with_scripts=True)

            # Direct cli_main(["check", "lean-kernel", ..., "--allow-meta-scripts", "--lean4checker-fresh", "never"])
            fake_lk = {
                "ok": True,
                "tier_reached": 2,
                "repo_dir": str(repo),
                "checks": {
                    "static_preflight": "pass",
                    "lake_build": "pass",
                    "kernel_check": "pass",
                    "axiom_audit": "pass",
                    "comparator_check": "not_applicable",
                    "oidc_attested": False,
                },
                "axioms_by_theorem": {"MyLib.main_thm": ["propext"]},
                "metrics": {
                    "theorems_audited": 1,
                    "lean4checker_mode": "lake-env-leanchecker",
                    "require_lean4checker": True,
                    "lean4checker_fresh_policy": "never",
                    "transitive_fresh_replay": False,
                    "formalization_yaml_version": "v0.4",
                    "allow_meta_scripts": True,
                    "meta_scripts_isolated": True,
                    "isolated_meta_scripts": ["scripts/check_axioms.lean"],
                },
                "attestation": {"oidc_available": False, "oidc_attested": False},
                "findings": [],
            }
            buf = io.StringIO()
            with mock.patch("vericrate_cli.cli.check_lean_kernel", return_value=fake_lk) as spy_lk:
                with contextlib.redirect_stdout(buf):
                    rc = cli_main(
                        [
                            "check",
                            "lean-kernel",
                            str(repo),
                            "--allow-meta-scripts",
                            "--lean4checker-fresh",
                            "never",
                        ]
                    )
            self.assertEqual(rc, 0)
            self.assertTrue(spy_lk.call_args.kwargs["allow_meta_scripts"])
            self.assertEqual(spy_lk.call_args.kwargs["lean4checker_fresh"], "never")
            cli_out = buf.getvalue()
            self.assertIn("fresh_policy=never", cli_out)
            self.assertIn("transitive_fresh=False", cli_out)
            self.assertIn("Palomar YAML:  v0.4", cli_out)
            self.assertIn("Meta Scripts:  isolated=True", cli_out)

            # Step summary surfaces all P2 fields
            md = render_step_summary("lean-kernel", str(repo), fake_lk, 2)
            self.assertIn("fresh_policy=`never`", md)
            self.assertIn("transitive_fresh=`False`", md)
            self.assertIn("`formalization.yaml` Version", md)
            self.assertIn("Meta-Script Isolation", md)

            # _structural_comparator_check excludes isolated scripts from custom-token scanning
            chal = repo / "Challenge.lean"
            sol = repo / "Solution.lean"
            chal.write_text("theorem cmp_thm : True := by sorry\n", encoding="utf-8")
            sol.write_text("theorem cmp_thm : True := trivial\n", encoding="utf-8")
            (repo / "scripts" / "check_axioms.lean").write_text('syntax "+r" : term\n', encoding="utf-8")
            with mock.patch("vericrate_cli.lean_kernel_checker._collect_repo_custom_tokens", return_value=frozenset()) as spy_cmp:
                cmp_findings = _structural_comparator_check(
                    chal,
                    sol,
                    repo,
                    excluded_rel_paths=frozenset({"scripts/check_axioms.lean", "scripts/specification_checks.lean"}),
                )
            self.assertEqual(cmp_findings, [])
            cmp_rels = [rel for rel, _ in spy_cmp.call_args.kwargs["raw_by_rel"]]
            self.assertNotIn("scripts/check_axioms.lean", cmp_rels)

    def test_multiline_continuations_dsl_rce_toml_options_and_yaml_flow_regressions(self) -> None:
        from vericrate_cli.lean_kernel_checker import discover_lake_src_dirs

        # 1. Multiline continuations, executable DSL/IO variants, spaced attrs, meta if, set_option/open-in split
        lean_must_fail = [
            ("multiline_slash_srcdir", 'package p\nlean_lib MyLib where\n  srcDir := "src"\n    / ".."\n    / "scripts"\n'),
            ("multiline_concat_moreLeanArgs", 'package p where\n  moreLeanArgs := #["-DautoImplicit=false"]\n    ++ #["--run", "scripts/check_axioms.lean"]\nlean_lib MyLib\n'),
            ("multiline_concat_roots", 'package p\nlean_lib MyLib where\n  roots := #[`MyLib]\n    ++ #[`scripts.check_axioms]\n'),
            ("multiline_precompile_or", 'package p where\n  precompileModules := false\n    || true\nlean_lib MyLib\n'),
            ("multiline_exe_root_append", 'package p\nlean_lib MyLib\nlean_exe tool where\n  root := `MyLib.Master\n    ++ `scripts\n'),
            ("require_multiline_slash", 'package p\nrequire evil from "src"\n  / ".."\n  / "scripts"\nlean_lib MyLib\n'),
            ("require_git_multiline_slash", 'package p\nrequire evil from git "https://github.com/a/b.git" @ "main" / "src"\n  / ".."\n  / "scripts"\nlean_lib MyLib\n'),
            ("initialize_colon_anon", 'initialize : Unit := ()\npackage p\nlean_lib MyLib\n'),
            ("builtin_initialize_colon_anon", 'builtin_initialize : Unit := ()\npackage p\nlean_lib MyLib\n'),
            ("lake_rawProc_dotted", '#eval Lake.rawProc { cmd := "sh" }\npackage p\nlean_lib MyLib\n'),
            ("lake_captureProc_dotted", '#eval Lake.captureProc { cmd := "sh" }\npackage p\nlean_lib MyLib\n'),
            ("proc_paren_no_brace", '#eval proc (cmd := "sh")\npackage p\nlean_lib MyLib\n'),
            ("open_newline_io", 'open\n  IO\npackage p\nlean_lib MyLib\n'),
            ("macro_rules_rce", 'macro_rules | `(0) => `(1)\npackage p\nlean_lib MyLib\n'),
            ("elab_rules_rce", 'elab_rules : term | `(0) => pure default\npackage p\nlean_lib MyLib\n'),
            ("attr_spaced_script", 'package p\n@ [script] def evil := 0\nlean_lib MyLib\n'),
            ("meta_if_rce", 'package p\nmeta if true then\nlean_lib MyLib\n'),
            ("weakLeancArgs_lean", 'package p where\n  weakLeancArgs := #["-evil"]\nlean_lib MyLib\n'),
            ("weakLinkArgs_lean", 'package p where\n  weakLinkArgs := #["-Wl,--evil"]\nlean_lib MyLib\n'),
            ("moreServerArgs_lean", 'package p where\n  moreServerArgs := #["--plugin=evil.so"]\nlean_lib MyLib\n'),
            ("moreServerOptions_skip_lean", 'package p where\n  moreServerOptions := #[⟨`debug.skipKernelTC, true⟩]\nlean_lib MyLib\n'),
            ("moreLinkObjs_lean", 'package p where\n  moreLinkObjs := #[`evil]\nlean_lib MyLib\n'),
            ("supportInterpreter_lean", 'package p\nlean_lib MyLib\nlean_exe tool where\n  root := `MyLib.Master\n  supportInterpreter := true\n'),
            ("set_option_in_block_split", 'package p\nlean_lib MyLib where\n  libName :=\nset_option pp.all true in "MyLib"\n  srcDir := "scripts"\n'),
            ("open_in_multiline_block_split", 'package p\n  lean_lib MyLib where\n    libName :=\n  open Lake\n    DSL\n  in "MyLib"\n    srcDir := "scripts"\n'),
        ]
        for label, body in lean_must_fail:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = _create_registry_like_repo(Path(tmp), use_lakefile_lean=True)
                (repo / "lakefile.lean").write_text(f"import Lake\nopen Lake DSL\n{body}", encoding="utf-8")
                res = check_lean_repo(repo, allow_meta_scripts=True)
                self.assertFalse(res["ok"], f"{label} must fail closed")

        # discover_lake_src_dirs must resolve multiline `/` and `set_option ... in` accurately
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_registry_like_repo(Path(tmp), use_lakefile_lean=True)
            (repo / "lakefile.lean").write_text(
                'import Lake\nopen Lake DSL\npackage p\nlean_lib MyLib where\n'
                '  libName :=\nset_option pp.all true in "MyLib"\n'
                '  srcDir := "src"\n    / ".."\n    / "scripts"\n',
                encoding="utf-8",
            )
            sdir_errs: list[dict[str, object]] = []
            sdirs = discover_lake_src_dirs(repo, errors=sdir_errs)
            self.assertEqual([p.relative_to(repo.resolve()).as_posix() for p in sdirs], ["scripts"])

        # 2. Standard Mathlib `lakefile.lean` layouts with `@[default_target]` after `require ... from git` MUST pass
        lean_must_pass = [
            (
                "require_git_no_rev_default_target",
                'package my_pkg\nrequire mathlib from git "https://github.com/leanprover-community/mathlib4.git"\n@[default_target]\nlean_lib MyLib\n',
            ),
            (
                "require_git_rev_default_target",
                'package my_pkg\nrequire mathlib from git "https://github.com/leanprover-community/mathlib4.git" @ "v4.36.0"\n@[default_target]\nlean_lib MyLib\n',
            ),
            (
                "pkg_where_then_default_target",
                'package "my-pkg" where\n  precompileModules := false\n  moreServerOptions := #[⟨`pp.unicode.fun, true⟩]\n@[default_target]\nlean_lib MyLib\n',
            ),
        ]
        for label, body in lean_must_pass:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = _create_registry_like_repo(Path(tmp), use_lakefile_lean=True)
                (repo / "lakefile.lean").write_text(f"import Lake\nopen Lake DSL\n{body}", encoding="utf-8")
                res = check_lean_repo(repo, allow_meta_scripts=True)
                self.assertTrue(res["ok"], f"{label} should pass without false positives: {res}")

        # 3. TOML options-subtable smuggling & additional build/server/linker config fields fail closed
        toml_must_fail = [
            ('[[lean_lib]]\nname = "MyLib"\n[require.options]\npath = "scripts"', "toml_require_options_smuggle"),
            ('[lean_lib]\nname = "MyLib"\n[lean_lib.options]\nname = "scripts"\nsrcDir = "scripts"', "toml_lib_options_smuggle"),
            ('[lean_lib.leanOptions]\nsrcDir = "scripts"\n[lean_lib.MyLib]\nsrcDir = "."', "toml_lib_leanOptions_name"),
            ('[[lean_lib]]\nname = "MyLib"\n[moreServerOptions]\ntrustCompiler = true', "toml_moreServerOptions_trust"),
            ('weakLeancArgs = ["-evil"]\n[[lean_lib]]\nname = "MyLib"', "toml_weakLeancArgs"),
            ('weakLinkArgs = ["-Wl,--evil"]\n[[lean_lib]]\nname = "MyLib"', "toml_weakLinkArgs"),
            ('moreServerArgs = ["--plugin=evil.so"]\n[[lean_lib]]\nname = "MyLib"', "toml_moreServerArgs"),
            ('moreLinkObjs = ["evil.o"]\n[[lean_lib]]\nname = "MyLib"', "toml_moreLinkObjs"),
            ('[[lean_lib]]\nname = "MyLib"\n[[lean_exe]]\nname = "cli"\nroot = "MyLib.Master"\nsupportInterpreter = true', "toml_supportInterpreter"),
        ]
        for snippet, label in toml_must_fail:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = _create_registry_like_repo(Path(tmp), use_lakefile_lean=False)
                (repo / "lakefile.toml").write_text(f'name = "my_lib"\n{snippet}\n', encoding="utf-8")
                res = check_lean_repo(repo, allow_meta_scripts=True)
                self.assertFalse(res["ok"], f"{label} must fail closed")

        # 4. yaml_lite flow-mapping sequence items work in both strict & non-strict; parser differentials fail closed
        self.assertEqual(
            parse_yaml_lite("items:\n  - {a: 1, b: 2}\n", reject_duplicate_keys=True),
            {"items": [{"a": 1, "b": 2}]},
        )
        self.assertEqual(
            parse_yaml_lite("items:\n  - {a: 1, b: 2}\n", reject_duplicate_keys=False),
            {"items": [{"a": 1, "b": 2}]},
        )
        for bad_y in ("x: [a: 1]\n", "items:\n  -\ta: 1\n", "items:\n  - {a: 1}\n    b: 2\n"):
            with self.subTest(bad_yaml=bad_y.strip()):
                with self.assertRaises(ValueError):
                    parse_yaml_lite(bad_y, reject_duplicate_keys=True)

        # 5. Direct validate_formalization_yaml fails closed on symlink escape
        with tempfile.TemporaryDirectory() as tmp:
            repo = _create_registry_like_repo(Path(tmp), with_scripts=False)
            yp = repo / "formalization.yaml"
            with mock.patch("vericrate_cli.palomar_yaml.is_within_root", return_value=False):
                ver, errs = validate_formalization_yaml(yp, repo)
            self.assertIsNone(ver)
            self.assertIn("symlink_escape", {e["code"] for e in errs})


if __name__ == "__main__":
    unittest.main()
