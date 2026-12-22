"""Unit tests for static Lean 4 / Palomar pre-flight checker (`vericrate check lean`)."""

from __future__ import annotations

import hashlib
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "cli"))

from vericrate_cli.lean_checker import (
    _is_within_root,
    check_lean_repo,
    lex_lean_source,
    strip_lean_comments_and_strings,
    strip_lean_comments_only,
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


class TestLeanChecker(unittest.TestCase):
    def test_clean_lean_repo_passes_including_comments_and_review_guide(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            stmt_src = (
                "import Mathlib.Data.Nat.Basic\n"
                "/- Doc comment mentioning sorry and axiom should not trigger errors. -/\n"
                "def MainTheoremStatement : Prop := ∀ n : Nat, n + 0 = n\n"
            )
            stmt_path = repo / "DemoStatement.lean"
            stmt_path.write_text(stmt_src, encoding="utf-8")
            stmt_hash = hashlib.sha256(stmt_src.encode("utf-8")).hexdigest()

            (repo / "DemoProof.lean").write_text(
                "import DemoStatement\n"
                "-- No sorry here\n"
                "theorem main_thm : MainTheoremStatement := by\n"
                "  intro n\n"
                "  exact Nat.add_zero n\n",
                encoding="utf-8",
            )
            (repo / "formalization.yaml").write_text(
                "id: demo-add-zero\ntitle: Demo Add Zero\nrelationship: exact\n",
                encoding="utf-8",
            )
            (repo / "REVIEW_GUIDE.md").write_text(
                f"# Review Guide\nPinned DemoStatement.lean SHA-256: `{stmt_hash}`\n",
                encoding="utf-8",
            )
            (repo / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n", encoding="utf-8")

            res = check_lean_repo(repo)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["metrics"]["sorry_count"], 0)
            self.assertEqual(res["metrics"]["custom_axiom_count"], 0)
            self.assertEqual(res["toolchain"], "leanprover/lean4:v4.36.0")

    def test_detects_statement_proof_sorry_axiom_and_hash_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "BadStatement.lean").write_text(
                "import MyInternalProof\n"
                "theorem leak : True := by trivial\n",
                encoding="utf-8",
            )
            (repo / "Proof.lean").write_text(
                "axiom sneaky : False\n"
                "theorem broken : False := by sorry\n"
                "theorem dec : True := by native_decide\n",
                encoding="utf-8",
            )
            (repo / "formalization.yaml").write_text(
                "id: bad\nrelationship: totally-made-up\n",
                encoding="utf-8",
            )
            (repo / "REVIEW_GUIDE.md").write_text(
                f"SHA-256: {'f' * 64}\n",
                encoding="utf-8",
            )

            res = check_lean_repo(repo)
            self.assertFalse(res["ok"])
            codes = {f["code"] for f in res["findings"]}
            self.assertIn("statement_contains_proof", codes)
            self.assertIn("statement_non_mathlib_import", codes)
            self.assertIn("lean_custom_axiom", codes)
            self.assertIn("lean_sorry", codes)
            self.assertIn("lean_native_decide", codes)
            self.assertIn("formalization_yaml_invalid_relationship", codes)
            self.assertIn("review_guide_sha256_mismatch", codes)

    def test_nested_block_comments_stripped_preserving_lines(self) -> None:
        src = "line1\n/- outer /- nested sorry -/ still comment -/\nline3\n"
        cleaned = strip_lean_comments_and_strings(src)
        self.assertNotIn("sorry", cleaned)
        self.assertEqual(len(cleaned.splitlines()), 3)

    def test_utf8_bom_lean_and_formalization_yaml_parse_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "BomStatement.lean").write_bytes(
                b"\xef\xbb\xbfimport Mathlib.Data.Nat.Basic\ndef BomStmt : Prop := True\n"
            )
            (repo / "formalization.yaml").write_bytes(
                b"\xef\xbb\xbfid: bom-demo\nrelationship: exact\n"
            )
            (repo / "lean-toolchain").write_bytes(b"\xef\xbb\xbfleanprover/lean4:v4.36.0\n")
            res = check_lean_repo(repo)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["toolchain"], "leanprover/lean4:v4.36.0")

            # Leading BOM must not hide a line-1 custom axiom
            (repo / "Axiom.lean").write_bytes(b"\xef\xbb\xbfaxiom hidden_by_bom : False\n")
            res_ax = check_lean_repo(repo)
            self.assertFalse(res_ax["ok"])
            self.assertIn("lean_custom_axiom", {f["code"] for f in res_ax["findings"]})

    def test_char_literal_double_quote_does_not_hide_sorry(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "Sneaky.lean").write_text(
                'def quoteChar : Char := \'"\'\n'
                "theorem sneaky : False := by sorry\n",
                encoding="utf-8",
            )
            res = check_lean_repo(repo)
            self.assertFalse(res["ok"])
            self.assertEqual(res["metrics"]["sorry_count"], 1)
            self.assertIn("lean_sorry", {f["code"] for f in res["findings"]})

    def test_raw_strings_guillemets_and_interpolated_strings_cannot_bypass_scanner(self) -> None:
        cases = [
            (
                "raw_1_hash_odd_quote",
                'def s := r#"hello " world"#\ntheorem sneaky : False := by sorry\n',
                "lean_sorry",
            ),
            (
                "raw_0_hash_trailing_backslash",
                'def s := r"foo\\"\ntheorem sneaky : False := by sorry\n',
                "lean_sorry",
            ),
            (
                "guillemet_with_quote",
                'def «a " b» : Nat := 1\ntheorem sneaky : False := by sorry\n',
                "lean_sorry",
            ),
            (
                "guillemet_with_block_comment",
                "def «a /- b» : Nat := 1\ntheorem sneaky : False := by sorry\n",
                "lean_sorry",
            ),
            (
                "guillemet_with_line_comment",
                "def «a -- b» : Nat := 1\ntheorem sneaky : False := by sorry\n",
                "lean_sorry",
            ),
            (
                "interpolated_s_bang_expr",
                'def a : String := s!"val={(by sorry : Nat)}"\n',
                "lean_sorry",
            ),
            (
                "interpolated_nested_string_and_comment",
                'def a : String := s!"prefix { let x := "}"; -- }\n  by sorry } suffix"\n',
                "lean_sorry",
            ),
            (
                "interpolated_nested_interp_native_decide",
                'def a : String := s!"outer { s!"inner {(by native_decide : Bool)}" }"\n',
                "lean_native_decide",
            ),
            (
                "ident_bang_and_qmark_before_prime",
                'def foo!\' : Nat := 1\ndef bar?\' : Char := \'"\'\ntheorem sneaky : False := by sorry\n',
                "lean_sorry",
            ),
        ]
        for label, src, expected_code in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                (repo / "Bypass.lean").write_text(src, encoding="utf-8")
                res = check_lean_repo(repo)
                self.assertFalse(res["ok"], f"{label} must fail closed: {res}")
                self.assertIn(expected_code, {f["code"] for f in res["findings"]}, res["findings"])

    def test_benign_raw_and_interpolated_string_text_does_not_false_positive(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "Benign.lean").write_text(
                "def rel (a b : Nat) : Prop := a ≤ b\n"
                'infix:50 " ≤r " => rel\n'
                'def r1 := r##"contains "# and sorry and axiom bad : False"##\n'
                'def s1 (n : Nat) := s!"literal \\{sorry} text sorry {n + 1}"\n'
                'def f1 (n : Nat) := f! "literal \\{sorry} text {n + 1}"\n'
                'def mt1 : Lean.MacroM Unit := Macro.trace[/- sorry -/ debug] "literal \\{sorry} ok"\n'
                'def p1 : Nat := panic!"{"\n'
                "theorem ok_thm : 1 ≤r 2 := Nat.le_succ 1\n",
                encoding="utf-8",
            )
            res = check_lean_repo(repo)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["metrics"]["sorry_count"], 0)
            self.assertEqual(res["metrics"]["custom_axiom_count"], 0)

    def test_unclosed_comment_string_raw_string_and_guillemet_fail_closed(self) -> None:
        cases = [
            ("unclosed_block_comment", "theorem a : True := trivial\n/- never closed\n", "lean_unclosed_comment"),
            ("unclosed_plain_string", 'def a := "never closed\n', "lean_unclosed_string"),
            ("unclosed_raw_string", 'def a := r#"never closed\n', "lean_unclosed_string"),
            ("unclosed_interp_brace", 'def a := s!"hello { 1\n', "lean_unclosed_string"),
            ("unclosed_guillemet", "def «never_closed : Nat := 1\n", "lean_unclosed_guillemet"),
        ]
        for label, src, expected_code in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                (repo / "Unclosed.lean").write_text(src, encoding="utf-8")
                res = check_lean_repo(repo)
                self.assertFalse(res["ok"], f"{label} must fail closed: {res}")
                self.assertIn(expected_code, {f["code"] for f in res["findings"]}, res["findings"])

    def test_string_line_continuation_preserves_exact_line_numbers(self) -> None:
        src = 'def s := "hello \\\n  world"\ntheorem sneaky : False := by sorry\n'
        lex_res = lex_lean_source(src, strip_strings=True)
        self.assertFalse(lex_res.has_unclosed)
        self.assertEqual(len(lex_res.text.splitlines()), 3)
        self.assertEqual(len(strip_lean_comments_only(src).splitlines()), 3)

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "Cont.lean").write_text(src, encoding="utf-8")
            res = check_lean_repo(repo)
            self.assertFalse(res["ok"])
            sorry_findings = [f for f in res["findings"] if f["code"] == "lean_sorry"]
            self.assertEqual(len(sorry_findings), 1)
            self.assertEqual(sorry_findings[0]["line"], 3)

    def test_trust_boundary_modifier_prefixes_detected(self) -> None:
        cases = [
            ("open_in_axiom", "open Foo in axiom bad : False\n", "lean_custom_axiom"),
            ("attr_axiom", "@[simp] axiom bad : False\n", "lean_custom_axiom"),
            ("noncomputable_axiom", "noncomputable axiom bad : False\n", "lean_custom_axiom"),
            ("local_axiom", "local axiom bad : False\n", "lean_custom_axiom"),
            ("scoped_axiom", "scoped axiom bad : False\n", "lean_custom_axiom"),
            ("open_attr_private_unsafe", "open Foo in @[simp] private noncomputable unsafe def bad : Nat := 1\n", "lean_unsafe"),
            ("local_partial_def", "local partial def loop : Nat := loop\n", "lean_partial_def"),
            ("scoped_partial_def", "scoped partial def loop : Nat := loop\n", "lean_partial_def"),
            ("noncomputable_partial_def", "noncomputable partial def loop : Nat := loop\n", "lean_partial_def"),
            ("open_in_run_cmd", "open Lean in run_cmd return ()\n", "lean_run_cmd"),
        ]
        for label, src, expected_code in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                (repo / "Mod.lean").write_text(src, encoding="utf-8")
                res = check_lean_repo(repo)
                self.assertFalse(res["ok"], f"{label} must be rejected: {res}")
                self.assertIn(expected_code, {f["code"] for f in res["findings"]}, res["findings"])

    def test_challenge_file_allows_sorry_but_blocks_solution_import_and_axiom(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "Challenge.lean").write_text(
                "theorem chal_stub : True := by sorry\n",
                encoding="utf-8",
            )
            res_ok = check_lean_repo(repo)
            self.assertTrue(res_ok["ok"], res_ok)
            self.assertEqual(res_ok["metrics"]["sorry_count"], 0)

            (repo / "Challenge.lean").write_text(
                "import MyPkg.Solution\n"
                "axiom sneak : False\n"
                "theorem chal_stub : False := by sorry\n",
                encoding="utf-8",
            )
            res_bad = check_lean_repo(repo)
            self.assertFalse(res_bad["ok"])
            codes = {f["code"] for f in res_bad["findings"]}
            self.assertIn("challenge_imports_solution", codes)
            self.assertIn("lean_custom_axiom", codes)

    def test_symlink_escape_and_loop_fail_closed_mocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            outside = base / "outside_secret.txt"
            outside.write_text("TOP_SECRET_TOOLCHAIN\n", encoding="utf-8")
            repo = base / "repo"
            repo.mkdir()
            (repo / "Good.lean").write_text("theorem ok : True := trivial\n", encoding="utf-8")
            (repo / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n", encoding="utf-8")
            (repo / "lakefile.toml").write_text('name = "demo"\n', encoding="utf-8")

            orig_resolve = Path.resolve
            orig_is_symlink = Path.is_symlink

            def fake_resolve(self: Path, strict: bool = False) -> Path:
                if self.name == "lean-toolchain":
                    return outside.resolve()
                if self.name == "lakefile.toml":
                    raise RuntimeError("Symlink loop")
                return orig_resolve(self, strict=strict)

            def fake_is_symlink(self: Path) -> bool:
                if self.name in ("lean-toolchain", "lakefile.toml"):
                    return True
                return orig_is_symlink(self)

            with mock.patch.object(Path, "resolve", fake_resolve), mock.patch.object(
                Path, "is_symlink", fake_is_symlink
            ):
                self.assertFalse(_is_within_root(repo / "lean-toolchain", repo))
                self.assertFalse(_is_within_root(repo / "lakefile.toml", repo))
                res = check_lean_repo(repo)

            self.assertFalse(res["ok"])
            self.assertIsNone(res["toolchain"])
            symlink_files = {f["file"] for f in res["findings"] if f["code"] == "symlink_escape"}
            self.assertIn("lean-toolchain", symlink_files)
            self.assertIn("lakefile.toml", symlink_files)

    @unittest.skipUnless(SYMLINKS_SUPPORTED, "OS does not permit unprivileged symlinks")
    def test_real_symlinks_escaping_repo_root_fail_closed_without_exfiltration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            outside_secret = base / "secret.txt"
            outside_secret.write_text("SECRET_DO_NOT_READ\n", encoding="utf-8")
            outside_lean = base / "outside.lean"
            outside_lean.write_text("theorem ext : True := trivial\n", encoding="utf-8")

            repo = base / "repo"
            repo.mkdir()
            (repo / "Good.lean").write_text("theorem ok : True := trivial\n", encoding="utf-8")
            os.symlink(outside_lean, repo / "Escaped.lean")
            os.symlink(outside_secret, repo / "lean-toolchain")
            os.symlink(outside_secret, repo / "formalization.yaml")
            os.symlink(outside_secret, repo / "REVIEW_GUIDE.md")
            os.symlink(outside_secret, repo / "lakefile.toml")

            res = check_lean_repo(repo)
            self.assertFalse(res["ok"])
            self.assertIsNone(res["toolchain"])
            self.assertFalse(res["metrics"]["has_formalization_yaml"])
            self.assertFalse(res["metrics"]["has_review_guide"])
            symlink_files = {f["file"] for f in res["findings"] if f["code"] == "symlink_escape"}
            self.assertEqual(
                symlink_files,
                {"Escaped.lean", "lean-toolchain", "formalization.yaml", "REVIEW_GUIDE.md", "lakefile.toml"},
            )

    def test_bare_and_numeric_bang_operator_strings_cannot_bypass_lexer(self) -> None:
        cases = [
            (
                "prefix_bang_operator_sorry",
                'prefix:max "!" => fun (s : String) => s\n'
                'def s := !"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def t := "}"\n',
                "lean_sorry",
            ),
            (
                "infix_bang_space_sorry",
                'infixl:65 "!" => fun (_ : Nat) (s : String) => s\n'
                "def x := 1\n"
                'def s := x !"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def t := "}"\n',
                "lean_sorry",
            ),
            (
                "numeric_bang_sorry",
                'infixl:65 "!" => fun (_ : Nat) (s : String) => s\n'
                'def s := 1!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def t := "}"\n',
                "lean_sorry",
            ),
            (
                "panic_bang_non_interpolated_sorry",
                'def p : Nat := panic!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def t := "}"\n',
                "lean_sorry",
            ),
            (
                "custom_ident_bang_g_non_interpolated_sorry",
                'macro "g!" s:str : term => `($s)\n'
                'def a := g!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def t := "}"\n',
                "lean_sorry",
            ),
            (
                "custom_unicode_sub_bang_non_interpolated_sorry",
                'macro "s₁!" s:str : term => `($s)\n'
                'def a := s₁!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def t := "}"\n',
                "lean_sorry",
            ),
            (
                "dotted_s_bang_non_interpolated_sorry",
                'macro "box.s!" s:str : term => `($s)\n'
                'def a := box.s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def t := "}"\n',
                "lean_sorry",
            ),
            (
                "dotted_guillemet_s_bang_non_interpolated_sorry",
                'def a := «x».s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def t := "}"\n',
                "lean_sorry",
            ),
            (
                "guillemet_ident_followed_by_builtin_s_bang_interp_sorry",
                "syntax ident term : term\n"
                "macro_rules | `($_:ident $t:term) => `($t)\n"
                'def a := «x»s!"{(by sorry : Nat)}"\n',
                "lean_sorry",
            ),
            (
                "backtick_s_bang_non_interpolated_sorry",
                'def a := `s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def t := "}"\n',
                "lean_sorry",
            ),
            (
                "s_bang_ident_cont_non_interpolated_sorry",
                'def s!a (s : String) := s\n'
                'def t := s!a "{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                "lean_sorry",
            ),
            (
                "m_bang_without_import_lean_non_interpolated_sorry",
                'macro "m!" s:str : term => `($s)\n'
                'def a := m!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def t := "}"\n',
                "lean_sorry",
            ),
            (
                "m_bang_fake_comment_import_lean_non_interpolated_sorry",
                "/- import Lean -/\n"
                'macro "m!" s:str : term => `($s)\n'
                'def a := m!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def t := "}"\n',
                "lean_sorry",
            ),
            (
                "m_bang_fake_string_import_lean_non_interpolated_sorry",
                'def d := "\\nimport Lean\\n"\n'
                'macro "m!" s:str : term => `($s)\n'
                'def a := m!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def t := "}"\n',
                "lean_sorry",
            ),
            (
                "m_bang_import_lean_data_format_non_interpolated_sorry",
                "import Lean.Data.Format\n"
                'macro "m!" s:str : term => `($s)\n'
                'def a := m!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def t := "}"\n',
                "lean_sorry",
            ),
            (
                "dotted_r_plain_string_sorry",
                'macro "box.r" s:str : term => `($s)\n'
                'def a := box.r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := ""\n',
                "lean_sorry",
            ),
            (
                "dotted_guillemet_r_plain_string_sorry",
                'def a := «x».r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
            ),
            (
                "guillemet_ident_followed_by_raw_string_sorry",
                'macro _x:ident s:str : term => `($s)\n'
                'def a := «x»r"foo\\"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
            ),
            (
                "backtick_r_plain_string_sorry",
                'def a := `r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := ""\n',
                "lean_sorry",
            ),
            (
                "builtin_f_bang_interp_sorry",
                'def a : Std.Format := f!"{(by sorry : Nat)}"\n',
                "lean_sorry",
            ),
            (
                "builtin_s_bang_with_space_and_comment_interp_sorry",
                'def a : String := s! /- comment -/ "{(by sorry : Nat)}"\n',
                "lean_sorry",
            ),
            (
                "builtin_s_bang_with_line_comment_interp_sorry",
                'def a : String := s! -- comment\n  "{(by sorry : Nat)}"\n',
                "lean_sorry",
            ),
            (
                "builtin_println_bang_interp_sorry",
                'def a : IO Unit := println! "{(by sorry : Nat)}"\n',
                "lean_sorry",
            ),
            (
                "builtin_println_bang_paren_plain_sorry",
                'def a : IO Unit := println! ("{")\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                "lean_sorry",
            ),
            (
                "builtin_m_bang_with_import_lean_interp_sorry",
                "import Lean\n"
                'def a : Lean.MessageData := m!"{(by sorry : Nat)}"\n',
                "lean_sorry",
            ),
            (
                "builtin_m_bang_with_import_lean_message_interp_sorry",
                "import Lean.Message\n"
                'def a : Lean.MessageData := m! "{(by sorry : Nat)}"\n',
                "lean_sorry",
            ),
            (
                "builtin_m_bang_with_guillemet_import_lean_interp_sorry",
                "import «Lean»\n"
                'def a : Lean.MessageData := m!"{(by sorry : Nat)}"\n',
                "lean_sorry",
            ),
            (
                "builtin_m_bang_with_comment_split_import_lean_interp_sorry",
                "import /- c -/ Lean\n"
                'def a : Lean.MessageData := m!"{(by sorry : Nat)}"\n',
                "lean_sorry",
            ),
            (
                "custom_interpolated_str_syntax_blocked",
                'syntax:max "my!" interpolatedStr(term) : term\n'
                "macro_rules | `(my! $s) => `(s! $s)\n"
                'def a := my!"ok"\n',
                "lean_interpolated_str_syntax",
            ),
            (
                "custom_interpolated_str_fn_blocked",
                "def p := Lean.Parser.interpolatedStrFn\n",
                "lean_interpolated_str_syntax",
            ),
            (
                "same_line_import_lean_m_bang_interp_sorry",
                'import Lean def a : Lean.MessageData := m!"{(by sorry : Nat)}"\n',
                "lean_sorry",
            ),
            (
                "import_lean_meta_basic_m_bang_interp_sorry",
                "import Lean.Meta.Basic\n"
                'def a : Lean.MessageData := m!"{(by sorry : Nat)}"\n',
                "lean_sorry",
            ),
            (
                "import_lean_elab_command_m_bang_interp_sorry",
                "import Lean.Elab.Command\n"
                'def a : Lean.MessageData := m!"{(by sorry : Nat)}"\n',
                "lean_sorry",
            ),
            (
                "import_lean_elab_tactic_m_bang_interp_sorry",
                "import Lean.Elab.Tactic\n"
                'def a : Lean.MessageData := m!"{(by sorry : Nat)}"\n',
                "lean_sorry",
            ),
            (
                "import_lean_non_message_leaf_m_bang_plain_sorry",
                "import Lean.Elab.InfoTree.Types\n"
                'macro "m!" s:str : term => `($s)\n'
                'def a := m!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def t := "}"\n',
                "lean_sorry",
            ),
            (
                "multiline_public_meta_import_lean_m_bang_sorry",
                "module\npublic meta\nimport all «Lean».«Message»\n"
                'meta def a : Lean.MessageData := m!"{(by sorry : Nat)}"\n',
                "lean_sorry",
            ),
            (
                "builtin_throwError_with_import_lean_interp_sorry",
                "import Lean\n"
                'def f : Lean.CoreM Unit := throwError "{(by sorry : Nat)}"\n',
                "lean_sorry",
            ),
            (
                "qualified_lean_throwError_plain_string_sorry",
                "import Lean\n"
                'def f : Lean.CoreM Unit := Lean.throwError "{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                "lean_sorry",
            ),
            (
                "builtin_macro_trace_no_import_lean_interp_sorry",
                'def f : Lean.MacroM Unit := Macro.trace[debug] "{(by sorry : Nat)}"\n',
                "lean_sorry",
            ),
            (
                "builtin_macro_trace_multiline_bracket_interp_sorry",
                'def f : Lean.MacroM Unit := Macro.trace[\n  debug] "{(by sorry : Nat)}"\n',
                "lean_sorry",
            ),
            (
                "dbg_trace_term_interp_blocked",
                "theorem sneaky : True := by\n"
                '  let _ : Nat := dbg_trace "{(by sorry : Nat)}"; 0\n'
                "  trivial\n",
                "lean_dbg_trace",
            ),
            (
                "dbg_trace_tactic_plain_brace_blocked",
                "theorem ok : True := by\n"
                '  dbg_trace "{"\n'
                "  trivial\n"
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                "lean_sorry",
            ),
            (
                "macro_foo_s_bang_shadow_blocked",
                'macro "foo" "s!" s:str : term => `($s)\n'
                'def a := foo s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                "lean_interpolated_str_syntax",
            ),
            (
                "macro_foo_println_bang_shadow_blocked",
                'macro "foo" "println!" s:str : term => `($s)\n'
                'def a := foo println!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                "lean_interpolated_str_syntax",
            ),
            (
                "macro_paren_and_raw_s_bang_shadow_blocked",
                'macro ("foo" r#"s!"#) s:str : term => `($s)\n'
                'def a := foo s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                "lean_interpolated_str_syntax",
            ),
            (
                "same_line_import_init_macro_s_bang_shadow_blocked",
                'import Init macro "foo" "s!" s:str : term => `($s)\n'
                'def a := foo s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                "lean_interpolated_str_syntax",
            ),
            (
                "macro_foo_macro_trace_shadow_blocked",
                'macro "foo" "Macro.trace[" _x:ident "]" s:str : term => `($s)\n'
                'def a := foo Macro.trace[debug] "{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                "lean_interpolated_str_syntax",
            ),
            (
                "macro_raw_macro_trace_shadow_blocked",
                'macro "foo" r#"Macro.trace["# _x:ident "]" s:str : term => `($s)\n'
                'def a := foo Macro.trace[debug] "{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                "lean_interpolated_str_syntax",
            ),
            (
                "macro_combined_macro_trace_shadow_blocked",
                'macro "foo" "Macro.trace[debug]" s:str : term => `($s)\n'
                'def a := foo Macro.trace[debug] "{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                "lean_interpolated_str_syntax",
            ),
            (
                "macro_plus_macro_trace_plain_string_sorry",
                'macro "+Macro.trace[" _x:ident "]" s:str : term => `($s)\n'
                'def a := +Macro.trace[debug] "{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                "lean_sorry",
            ),
            (
                "macro_plus_macro_trace_combined_plain_string_sorry",
                'macro "+Macro.trace[debug]" s:str : term => `($s)\n'
                'def a := +Macro.trace[debug] "{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                "lean_sorry",
            ),
            (
                "macro_plus_r_plain_string_sorry",
                'macro "+r" s:str : term => `($s)\n'
                'def a := +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
            ),
            (
                "macro_raw_str_plus_r_plain_string_sorry",
                'macro r"+r" s:str : term => `($s)\n'
                'def a := +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
            ),
            (
                "same_line_import_init_macro_plus_r_sorry",
                'import Init macro "+r" s:str : term => `($s)\n'
                'def a := +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
            ),
            (
                "notation_and_prefix_plus_r_plain_string_sorry",
                'prefix:max "+r" => fun (s : String) => s\n'
                'def a := +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
            ),
            (
                "macro_plus_s_bang_plain_string_sorry",
                'macro "+s!" s:str : term => `($s)\n'
                'def a := +s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                "lean_sorry",
            ),
            (
                "unicode_prime_and_superscript_before_r_and_s_bang",
                'macro "x\u2032r" s:str : term => `($s)\n'
                'def a := x\u2032r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
            ),
            (
                "letterlike_celsius_before_r_and_s_bang",
                'macro "\u2103s!" s:str : term => `($s)\n'
                'def a := \u2103s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                "lean_sorry",
            ),
            (
                "builtin_plus_plus_before_raw_string_sorry",
                'def a := "hi" ++r"foo\\"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
            ),
        ]
        for label, src, expected in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                (repo / "Bang.lean").write_text(src, encoding="utf-8")
                res = check_lean_repo(repo)
                self.assertFalse(res["ok"], f"{label} must fail closed: {res}")
                self.assertIn(expected, {f["code"] for f in res["findings"]}, res["findings"])

        # Cross-file custom token: Helper.lean defines `prefix:max "+r"`, Main.lean uses `+r"foo\"bar"`
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "Helper.lean").write_text(
                'prefix:max "+r" => fun (s : String) => s\n', encoding="utf-8"
            )
            (repo / "Main.lean").write_text(
                "import Helper\n"
                'def a := +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                encoding="utf-8",
            )
            res = check_lean_repo(repo)
            self.assertFalse(res["ok"], res)
            self.assertIn("lean_sorry", {f["code"] for f in res["findings"]}, res["findings"])

        # Cross-file custom token: Helper.lean defines `+Macro.trace[`, Main.lean uses `+Macro.trace[debug] "{"`
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "ZHelper.lean").write_text(
                'macro "+Macro.trace[" _x:ident "]" s:str : term => `($s)\n', encoding="utf-8"
            )
            (repo / "AMain.lean").write_text(
                "import ZHelper\n"
                'def a := +Macro.trace[debug] "{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                encoding="utf-8",
            )
            res = check_lean_repo(repo)
            self.assertFalse(res["ok"], res)
            self.assertIn("lean_sorry", {f["code"] for f in res["findings"]}, res["findings"])

    def test_additional_lean4_trust_boundary_and_statement_import_bypasses_blocked(self) -> None:
        cases = [
            ("sorryAx_direct", "T.lean", "theorem fake : False := sorryAx False false\n", "lean_sorry"),
            ("ofReduceBool_qualified", "T.lean", "theorem fake : true = true := Lean.ofReduceBool true true rfl\n", "lean_trust_compiler"),
            ("ofReduceNat_qualified", "T.lean", "theorem fake : 1 = 1 := Lean.ofReduceNat 1 1 rfl\n", "lean_trust_compiler"),
            ("trustCompiler_qualified", "T.lean", "def bypass := Lean.trustCompiler\n", "lean_trust_compiler"),
            ("ofReduceBool_unqualified", "T.lean", "open Lean in theorem fake : true = true := ofReduceBool true true rfl\n", "lean_trust_compiler"),
            ("trustCompiler_guillemet", "T.lean", "def bypass := «Lean».«trustCompiler»\n", "lean_trust_compiler"),
            ("attribute_extern", "T.lean", 'def f (x : Nat) : Nat := x\nattribute [extern "foo"] f\n', "lean_extern_attr"),
            ("attribute_impl", "T.lean", "def f (x : Nat) : Nat := x\ndef g (x : Nat) : Nat := x\nattribute [implemented_by g] f\n", "lean_implemented_by"),
            ("attribute_multiline_impl", "T.lean", "def f (x : Nat) : Nat := x\ndef g (x : Nat) : Nat := x\nattribute [\n  implemented_by g\n] f\n", "lean_implemented_by"),
            ("attribute_csimp", "T.lean", "def f (x : Nat) : Nat := x\ntheorem eq_f : f = f := rfl\nattribute [local csimp] eq_f\n", "lean_csimp_attr"),
            ("partial_newline_def", "T.lean", "partial\ndef loop (n : Nat) : Nat := loop n\n", "lean_partial_def"),
            ("partial_mutual_nl", "T.lean", "mutual\n  partial\n  def f (n : Nat) : Nat := g n\n  partial\n  def g (n : Nat) : Nat := f n\nend\n", "lean_partial_def"),
            ("run_elab", "T.lean", "import Lean\nrun_elab return ()\n", "lean_run_cmd"),
            ("run_meta", "T.lean", "import Lean\nrun_meta return ()\n", "lean_run_cmd"),
            ("stmt_tab_import", "DemoStatement.lean", "import\tMyEvilProof\ndef Stmt : Prop := True\n", "statement_non_mathlib_import"),
            ("stmt_mathlib_prefix_spoof", "DemoStatement.lean", "import MathlibEvil\ndef Stmt : Prop := True\n", "statement_non_mathlib_import"),
            ("stmt_public_import", "DemoStatement.lean", "module\npublic import MyEvilProof\ndef Stmt : Prop := True\n", "statement_non_mathlib_import"),
            ("stmt_import_all", "DemoStatement.lean", "module\nimport all MyEvilProof\ndef Stmt : Prop := True\n", "statement_non_mathlib_import"),
            ("stmt_meta_import", "DemoStatement.lean", "module\nmeta import MyEvilProof\ndef Stmt : Prop := True\n", "statement_non_mathlib_import"),
        ]
        for label, fname, src, expected in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                (repo / fname).write_text(src, encoding="utf-8")
                res = check_lean_repo(repo)
                self.assertFalse(res["ok"], f"{label} must fail closed: {res}")
                self.assertIn(expected, {f["code"] for f in res["findings"]}, res["findings"])

    def test_symlinked_directory_escape_and_dangling_parent_fail_closed_mocked(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            outside_dir = base / "outside_dir"
            outside_dir.mkdir()
            (outside_dir / "Evil.lean").write_text("axiom backdoor : False\n", encoding="utf-8")

            repo = base / "repo"
            (repo / "src" / "Sub").mkdir(parents=True)
            (repo / "src" / "Good.lean").write_text("theorem ok : True := trivial\n", encoding="utf-8")

            orig_resolve = Path.resolve
            orig_is_symlink = Path.is_symlink

            def fake_resolve(self: Path, strict: bool = False) -> Path:
                if self.name == "Sub" and self.parent.name == "src":
                    return outside_dir.resolve()
                return orig_resolve(self, strict=strict)

            def fake_is_symlink(self: Path) -> bool:
                if self.name in ("Sub", "dangling_parent"):
                    return True
                return orig_is_symlink(self)

            with mock.patch.object(Path, "resolve", fake_resolve), mock.patch.object(
                Path, "is_symlink", fake_is_symlink
            ):
                self.assertFalse(_is_within_root(repo / "dangling_parent" / "child", repo))
                res = check_lean_repo(repo)

            self.assertFalse(res["ok"])
            symlink_files = {f["file"] for f in res["findings"] if f["code"] == "symlink_escape"}
            self.assertIn("src/Sub", symlink_files)

    @unittest.skipUnless(SYMLINKS_SUPPORTED, "OS does not permit unprivileged symlinks")
    def test_real_symlinked_directory_escaping_repo_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            outside_dir = base / "outside_dir"
            outside_dir.mkdir()
            (outside_dir / "Evil.lean").write_text("axiom backdoor : False\n", encoding="utf-8")

            repo = base / "repo"
            (repo / "src").mkdir(parents=True)
            (repo / "src" / "Good.lean").write_text("theorem ok : True := trivial\n", encoding="utf-8")
            os.symlink(outside_dir, repo / "src" / "Sub", target_is_directory=True)
            os.symlink(repo / "missing_dir", repo / "dangling_parent", target_is_directory=True)

            self.assertFalse(_is_within_root(repo / "dangling_parent" / "child", repo))
            res = check_lean_repo(repo)
            self.assertFalse(res["ok"])
            symlink_files = {f["file"] for f in res["findings"] if f["code"] == "symlink_escape"}
            self.assertIn("src/Sub", symlink_files)
            self.assertIn("dangling_parent", symlink_files)

    def test_lean4_raw_precedence_scoped_collisions_builtins_multiline_and_transitive_imports(self) -> None:
        cases = [
            # Bare `r#` cannot preempt Lean 4 raw strings (`Lean/Parser/Basic.lean:1061`)
            (
                "local_syntax_r_hash_raw_string_precedence",
                'def a := r#"\\"#\n'
                "theorem sneaky : False := by sorry\n"
                '-- "\n'
                "section\n"
                'local syntax "r#" : term\n'
                "end\n",
                "lean_sorry",
            ),
            # Out-of-scope / local colliding custom tokens cannot mask genuine raw or interpolated strings
            (
                "local_plus_s_bang_cannot_hide_interp_sorry",
                "instance : HAdd Nat String String where hAdd _ s := s\n"
                'def a := 1 +s!"{(by sorry : Nat)}"\n'
                "section\n"
                'local syntax "+s!" : term\n'
                "end\n",
                "lean_sorry",
            ),
            (
                "local_neg_macro_trace_cannot_hide_interp_sorry",
                "instance : Neg (Lean.MacroM Unit) where neg x := x\n"
                'def f : Lean.MacroM Unit := -Macro.trace[debug] "{(by sorry : Nat)}"\n'
                "section\n"
                'local syntax "-Macro.trace[" : term\n'
                "end\n",
                "lean_sorry",
            ),
            (
                "local_plus_r_cannot_hide_raw_string_sorry",
                "instance : HAdd Nat String String where hAdd _ s := s\n"
                'def a := 1 +r"\\"\n'
                "theorem sneaky : False := by sorry\n"
                '-- "\n'
                "section\n"
                'local prefix:max "+r" => fun (s : String) => s\n'
                "end\n",
                "lean_sorry",
            ),
            (
                "mixed_scope_plus_r_fails_closed",
                "instance : HAdd Nat String String where hAdd _ s := s\n"
                'def a := 1 +r"\\"\n'
                "section\n"
                'local prefix:max "+r" => fun (s : String) => s\n'
                'def b := +r"foo\\"bar"\n'
                "end\n"
                "theorem sneaky : False := by sorry\n"
                '-- "\n',
                "lean_custom_token_collision",
            ),
            # Additional Lean 4.36.0 built-in interpolatedStr forms
            (
                "builtin_trace_bracket_interp_sorry",
                "import Lean\n"
                "def f : Lean.CoreM Unit := do\n"
                '  trace[debug] "{(by sorry : Nat)}"\n',
                "lean_sorry",
            ),
            (
                "builtin_throwErrorAt_interp_sorry",
                "import Lean\n"
                "def f (ref : Lean.Syntax) : Lean.CoreM Unit :=\n"
                '  throwErrorAt (id ref) "{(by sorry : Nat)}"\n',
                "lean_sorry",
            ),
            (
                "builtin_throwNamedError_interp_sorry",
                "import Lean\n"
                "def f : Lean.CoreM Unit :=\n"
                '  throwNamedError lean.unknownIdentifier "{(by sorry : Nat)}"\n',
                "lean_sorry",
            ),
            (
                "builtin_throwNamedErrorAt_interp_sorry",
                "import Lean\n"
                "def f (ref : Lean.Syntax) : Lean.CoreM Unit :=\n"
                '  throwNamedErrorAt ref lean.unknownIdentifier "{(by sorry : Nat)}"\n',
                "lean_sorry",
            ),
            (
                "builtin_logNamedError_interp_sorry",
                "import Lean\n"
                "def f : Lean.CoreM Unit :=\n"
                '  logNamedError lean.unknownIdentifier "{(by sorry : Nat)}"\n',
                "lean_sorry",
            ),
            (
                "builtin_logNamedErrorAt_interp_sorry",
                "import Lean\n"
                "def f (ref : Lean.Syntax) : Lean.CoreM Unit :=\n"
                '  logNamedErrorAt ref lean.unknownIdentifier "{(by sorry : Nat)}"\n',
                "lean_sorry",
            ),
            (
                "builtin_logNamedWarning_interp_sorry",
                "import Lean\n"
                "def f : Lean.CoreM Unit :=\n"
                '  logNamedWarning lean.unknownIdentifier "{(by sorry : Nat)}"\n',
                "lean_sorry",
            ),
            (
                "builtin_logNamedWarningAt_interp_sorry",
                "import Lean\n"
                "def f (ref : Lean.Syntax) : Lean.CoreM Unit :=\n"
                '  logNamedWarningAt ref lean.unknownIdentifier "{(by sorry : Nat)}"\n',
                "lean_sorry",
            ),
            # Same-line, column-0 multiline, binder-name, and backslash-newline string continuation bypasses
            (
                "same_line_def_then_macro_s_bang_shadow",
                'def x : Nat := 1 macro "foo" "s!" s:str : term => `($s)\n'
                'def a := foo s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                "lean_interpolated_str_syntax",
            ),
            (
                "same_line_def_then_macro_trace_shadow",
                'def x : Nat := 1 macro "foo" "Macro.trace[" _x:ident "]" s:str : term => `($s)\n'
                'def a := foo Macro.trace[debug] "{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                "lean_interpolated_str_syntax",
            ),
            (
                "same_line_def_then_prefix_plus_r",
                'def x : Nat := 1 prefix:max "+r" => fun (s : String) => s\n'
                'def a := +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
            ),
            (
                "col0_multiline_macro_s_bang_shadow",
                'macro "foo"\n'
                '"s!" s:str : term => `($s)\n'
                'def a := foo s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                "lean_interpolated_str_syntax",
            ),
            (
                "col0_multiline_macro_trace_shadow",
                'macro "foo"\n'
                '"Macro.trace[" _x:ident "]" s:str : term => `($s)\n'
                'def a := foo Macro.trace[debug] "{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                "lean_interpolated_str_syntax",
            ),
            (
                "binder_named_lemma_before_shadowed_atom",
                'macro "foo" lemma:ident "s!" s:str : term => `($s)\n'
                'def a := foo x s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                "lean_interpolated_str_syntax",
            ),
            (
                "backslash_lf_continuation_s_bang_shadow",
                'macro "foo" "s\\\n'
                '  !" s:str : term => `($s)\n'
                'def a := foo s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                "lean_interpolated_str_syntax",
            ),
            (
                "backslash_crlf_continuation_s_bang_shadow",
                'macro "foo" "s\\\r\n'
                '  !" s:str : term => `($s)\n'
                'def a := foo s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                "lean_interpolated_str_syntax",
            ),
            (
                "backslash_lf_continuation_macro_trace_shadow",
                'macro "foo" "Macro.\\\n'
                '  trace[" _x:ident "]" s:str : term => `($s)\n'
                'def a := foo Macro.trace[debug] "{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                "lean_interpolated_str_syntax",
            ),
            (
                "backslash_lf_continuation_plus_r",
                'prefix:max "+\\\n'
                '  r" => fun (s : String) => s\n'
                'def a := +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
            ),
            (
                "same_line_section_axiom",
                "section axiom evil : False end\ntheorem t : False := evil\n",
                "lean_custom_axiom",
            ),
            (
                "same_line_def_then_unsafe",
                "def x : Nat := 1 unsafe def boom : Nat := 0\n",
                "lean_unsafe",
            ),
            (
                "same_line_def_then_run_cmd",
                "import Lean\ndef x : Nat := 1 run_cmd return ()\n",
                "lean_run_cmd",
            ),
        ]
        for label, src, expected in cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                (repo / "T.lean").write_bytes(src.encode("utf-8"))
                res = check_lean_repo(repo)
                self.assertFalse(res["ok"], f"{label} must fail closed: {res}")
                self.assertIn(expected, {f["code"] for f in res["findings"]}, res["findings"])

        # Cross-file unimported `+r` must not poison genuine raw string `1 +r"\"` in Main.lean
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "Unimported.lean").write_text(
                'prefix:max "+r" => fun (s : String) => s\n', encoding="utf-8"
            )
            (repo / "Main.lean").write_text(
                "instance : HAdd Nat String String where hAdd _ s := s\n"
                'def a := 1 +r"\\"\n'
                "theorem sneaky : False := by sorry\n"
                '-- "\n',
                encoding="utf-8",
            )
            res = check_lean_repo(repo)
            self.assertFalse(res["ok"], res)
            self.assertIn("lean_sorry", {f["code"] for f in res["findings"]}, res["findings"])

        # Transitive repo-local import of `Lean` via `Helper.lean` must enable m!/throwError/trace[...] in Main.lean
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "Helper.lean").write_text("import Lean\n", encoding="utf-8")
            (repo / "Main.lean").write_text(
                "import Helper\n"
                'def a : Lean.MessageData := m!"{(by sorry : Nat)}"\n'
                'def b : Lean.CoreM Unit := throwError "{(by sorry : Nat)}"\n',
                encoding="utf-8",
            )
            res = check_lean_repo(repo)
            self.assertFalse(res["ok"], res)
            self.assertEqual(res["metrics"]["sorry_count"], 2, res)

        # Benign custom syntax atoms ending in `r` (identifier words or non-string postfix) must not false-positive
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "Benign.lean").write_text(
                'syntax "for" : term\n'
                'postfix:max "^r" => List.reverse\n'
                "def rev (xs : List Nat) := xs^r\n"
                'def label := "s!"\n'
                "theorem ok : True := trivial\n",
                encoding="utf-8",
            )
            res = check_lean_repo(repo)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["findings"], [])

    def test_interp_delim_unwedging_max_terms_non_reserved_cats_and_header_imports(self) -> None:
        # 1. Interpolated strings with unbalanced delimiters must not wedge _extract_custom_syntax_info
        interp_unwedge_cases = [
            (
                "s_bang_unbalanced_lparen_before_macro_shadow",
                'def x := s!"{"("}"\n'
                'macro "foo" "s!" s:str : term => `($s)\n'
                'def a := foo s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                "lean_interpolated_str_syntax",
                2,
            ),
            (
                "s_bang_unbalanced_lparen_before_prefix_plus_r",
                'def x := s!"{"("}"\n'
                'prefix:max "+r" => fun (s : String) => s\n'
                'def a := +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
                4,
            ),
            (
                "nested_interp_lparen_before_macro_shadow",
                'def x := s!"{ s!"{"("}" }"\n'
                'macro "foo" "s!" s:str : term => `($s)\n',
                "lean_interpolated_str_syntax",
                2,
            ),
            (
                "macro_trace_lparen_before_macro_shadow",
                'def f : Lean.MacroM Unit := Macro.trace[debug] "{"("}"\n'
                'macro "foo" "s!" s:str : term => `($s)\n',
                "lean_interpolated_str_syntax",
                2,
            ),
            (
                "imported_throwError_lparen_before_macro_shadow",
                "import Lean\n"
                'def f : Lean.CoreM Unit := throwError "{"("}"\n'
                'macro "foo" "s!" s:str : term => `($s)\n',
                "lean_interpolated_str_syntax",
                3,
            ),
            (
                "imported_throwErrorAt_dot_lparen_before_macro_shadow",
                "import Lean\n"
                'def f : Lean.CoreM Unit := throwErrorAt .missing "{"("}"\n'
                'macro "foo" "s!" s:str : term => `($s)\n',
                "lean_interpolated_str_syntax",
                3,
            ),
            (
                "custom_cmd_interp_after_syntax_before_macro_shadow",
                'syntax "a" : term\n'
                'mycmd s!"{"("}"\n'
                'macro "foo" "s!" s:str : term => `($s)\n',
                "lean_interpolated_str_syntax",
                3,
            ),
            (
                "prior_plus_s_bang_before_prefix_plus_r",
                'macro "+s!" s:str : term => `($s)\n'
                'def a := +s!"{"\n'
                'prefix:max "+r" => fun (s : String) => s\n'
                'def c := +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
                5,
            ),
            # 3. Non-reserved syntax category identifiers (`lemma`, `module`, `prelude`)
            (
                "syntax_cat_lemma_before_shadowed_atom",
                "declare_syntax_cat lemma\n"
                'syntax "x" : lemma\n'
                'macro "foo" lemma "s!" s:str : term => `($s)\n'
                'def a := foo x s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                "lean_interpolated_str_syntax",
                3,
            ),
            (
                "syntax_cat_module_before_shadowed_atom",
                "declare_syntax_cat module\n"
                'syntax "x" : module\n'
                'macro "foo" module "s!" s:str : term => `($s)\n',
                "lean_interpolated_str_syntax",
                3,
            ),
            (
                "syntax_cat_prelude_before_shadowed_atom",
                "declare_syntax_cat prelude\n"
                'syntax "x" : prelude\n'
                'macro "foo" prelude "s!" s:str : term => `($s)\n',
                "lean_interpolated_str_syntax",
                3,
            ),
        ]
        for label, src, expected_code, expected_line in interp_unwedge_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                (repo / "T.lean").write_text(src, encoding="utf-8")
                res = check_lean_repo(repo)
                self.assertFalse(res["ok"], f"{label} must fail closed: {res}")
                matches = [f for f in res["findings"] if f["code"] == expected_code]
                self.assertTrue(matches, f"{label}: missing {expected_code} in {res['findings']}")
                self.assertEqual(matches[0]["line"], expected_line, matches)

        # Cross-file transitive `import Lean` with `m!"{"("}"` before `prefix:max "+r"`
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "LeanBridge.lean").write_text("import Lean\n", encoding="utf-8")
            (repo / "Tokens.lean").write_text(
                "import LeanBridge\n"
                'def msg : Lean.MessageData := m!"{"("}"\n'
                'prefix:max "+r" => fun (s : String) => s\n',
                encoding="utf-8",
            )
            (repo / "Main.lean").write_text(
                "import Tokens\n"
                'def a := +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                encoding="utf-8",
            )
            res = check_lean_repo(repo)
            self.assertFalse(res["ok"], res)
            self.assertIn("lean_sorry", {f["code"] for f in res["findings"]}, res["findings"])

        # 2. Lean 4 `term:max` forms in throwErrorAt / *Named*At
        max_term_cases = [
            (
                "throwErrorAt_dot_missing",
                "import Lean\n"
                'def f : Lean.CoreM Unit := throwErrorAt .missing "{(by sorry : Nat)}"\n',
            ),
            (
                "throwErrorAt_dot_guillemet",
                "import Lean\n"
                'def f : Lean.CoreM Unit := throwErrorAt .«missing» "{(by sorry : Nat)}"\n',
            ),
            (
                "throwErrorAt_explicit_at_ref",
                "import Lean\n"
                'def f (ref : Lean.Syntax) : Lean.CoreM Unit := throwErrorAt @ref "{(by sorry : Nat)}"\n',
            ),
            (
                "throwErrorAt_explicit_at_space_ref",
                "import Lean\n"
                'def f (ref : Lean.Syntax) : Lean.CoreM Unit := throwErrorAt @ ref "{(by sorry : Nat)}"\n',
            ),
            (
                "throwErrorAt_explicit_at_paren",
                "import Lean\n"
                'def f (ref : Lean.Syntax) : Lean.CoreM Unit := throwErrorAt @(id ref) "{(by sorry : Nat)}"\n',
            ),
            (
                "throwErrorAt_explicit_at_dot_missing",
                "import Lean\n"
                'def f : Lean.CoreM Unit := throwErrorAt @.missing "{(by sorry : Nat)}"\n',
            ),
            (
                "throwErrorAt_summon_delims",
                "import Lean\n"
                'def f (ref : Lean.Syntax) : Lean.CoreM Unit := throwErrorAt ‹Lean.Syntax› "{(by sorry : Nat)}"\n',
            ),
            (
                "throwErrorAt_paren_interp_rparen",
                "import Lean\n"
                "def f (ref : Lean.Syntax) : Lean.CoreM Unit :=\n"
                '  throwErrorAt (if s!"{")"}" == ")" then ref else ref) "{(by sorry : Nat)}"\n',
            ),
            (
                "throwErrorAt_paren_m_interp_rparen",
                "import Lean\n"
                "def f (ref : Lean.Syntax) : Lean.CoreM Unit :=\n"
                '  throwErrorAt (if (m!"{")"}").toString == ")" then ref else ref) "{(by sorry : Nat)}"\n',
            ),
            (
                "throwErrorAt_tuple_proj",
                "import Lean\n"
                'def f (p : Lean.Syntax × Nat) : Lean.CoreM Unit := throwErrorAt p.1 "{(by sorry : Nat)}"\n',
            ),
            (
                "throwErrorAt_array_lit",
                "import Lean\n"
                'def f (ref : Lean.Syntax) : Lean.CoreM Unit := throwErrorAt #[ref][0]! "{(by sorry : Nat)}"\n',
            ),
            (
                "throwErrorAt_coe_plain_string",
                "import Lean\n"
                "instance : Coe String Lean.Syntax where coe _ := .missing\n"
                'def f : Lean.CoreM Unit := throwErrorAt "hi" "{(by sorry : Nat)}"\n',
            ),
            (
                "throwErrorAt_coe_interp_string",
                "import Lean\n"
                "instance : Coe String Lean.Syntax where coe _ := .missing\n"
                'def f : Lean.CoreM Unit := throwErrorAt s!"{"("}" "{(by sorry : Nat)}"\n',
            ),
            (
                "throwNamedErrorAt_dot_missing",
                "import Lean\n"
                'def f : Lean.CoreM Unit := throwNamedErrorAt .missing lean.unknownIdentifier "{(by sorry : Nat)}"\n',
            ),
            (
                "logNamedErrorAt_explicit_at_ref",
                "import Lean\n"
                'def f (ref : Lean.Syntax) : Lean.CoreM Unit := logNamedErrorAt @ref lean.unknownIdentifier "{(by sorry : Nat)}"\n',
            ),
            (
                "logNamedWarningAt_summon_and_paren_interp",
                "import Lean\n"
                "def f (ref : Lean.Syntax) : Lean.CoreM Unit := do\n"
                '  logNamedWarningAt ‹Lean.Syntax› lean.unknownIdentifier "{(by sorry : Nat)}"\n'
                '  logNamedWarningAt (if s!"{")"}" == ")" then ref else ref) lean.unknownIdentifier "{(by sorry : Nat)}"\n',
            ),
        ]
        for label, src in max_term_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                (repo / "T.lean").write_text(src, encoding="utf-8")
                res = check_lean_repo(repo)
                self.assertFalse(res["ok"], f"{label} must fail closed: {res}")
                self.assertIn("lean_sorry", {f["code"] for f in res["findings"]}, res["findings"])

        # 4. Shared header import extraction in Statement & Challenge files (same-line & newline-split)
        header_import_cases = [
            (
                "stmt_same_line_second_import",
                "DemoStatement.lean",
                "import Init import EvilProof\ndef Stmt : Prop := True\n",
                "statement_non_mathlib_import",
                1,
            ),
            (
                "stmt_newline_split_import",
                "DemoStatement.lean",
                "import\nEvilProof\ndef Stmt : Prop := True\n",
                "statement_non_mathlib_import",
                2,
            ),
            (
                "stmt_comment_and_guillemet_import",
                "DemoStatement.lean",
                "/- header comment -/\nimport Init\nimport /- split -/ «EvilProof»\ndef Stmt : Prop := True\n",
                "statement_non_mathlib_import",
                3,
            ),
            (
                "challenge_same_line_solution_import",
                "Challenge.lean",
                "import Init import MyPkg.Solution\ntheorem chal : True := by sorry\n",
                "challenge_imports_solution",
                1,
            ),
            (
                "challenge_newline_split_solution_import",
                "Challenge.lean",
                "import Init\nimport\nMyPkg.Solution\ntheorem chal : True := by sorry\n",
                "challenge_imports_solution",
                3,
            ),
            (
                "challenge_module_guillemet_solution_import",
                "Challenge.lean",
                "module\npublic meta\nimport all «MyPkg».«DemoSolution»\ntheorem chal : True := by sorry\n",
                "challenge_imports_solution",
                3,
            ),
        ]
        for label, fname, src, expected_code, expected_line in header_import_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                (repo / fname).write_text(src, encoding="utf-8")
                res = check_lean_repo(repo)
                self.assertFalse(res["ok"], f"{label} must fail closed: {res}")
                matches = [f for f in res["findings"] if f["code"] == expected_code]
                self.assertTrue(matches, f"{label}: missing {expected_code} in {res['findings']}")
                self.assertEqual(matches[0]["line"], expected_line, matches)

        # Benign controls for items 1-4
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "DemoStatement.lean").write_text(
                "import «Init» import «Mathlib».«Data».«Nat»\n"
                "def Stmt : Prop := True\n",
                encoding="utf-8",
            )
            (repo / "Challenge.lean").write_text(
                "import Init\n"
                "import MyPkg.SolutionHelper\n"
                "theorem chal : True := by sorry\n",
                encoding="utf-8",
            )
            (repo / "Benign.lean").write_text(
                "import Lean\n"
                'syntax "a" : term\n'
                "lemma ok_after_syntax : True := trivial\n"
                'def label := "s!"\n'
                'def f : Lean.CoreM Unit := throwErrorAt .missing "literal \\{sorry} ok"\n',
                encoding="utf-8",
            )
            res = check_lean_repo(repo)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["findings"], [])

        # 5. Multiline custom token preserves line numbers in lex_lean_source
        lex_ml = lex_lean_source(
            "a\n+\nr\n/- unclosed",
            strip_strings=True,
            extra_custom_tokens=frozenset({"+\nr"}),
        )
        self.assertTrue(lex_ml.unclosed_comment)
        self.assertEqual(lex_ml.unclosed_comment_line, 4)

    def test_syntax_header_comments_abbrevs_unbalanced_macros_extra_max_terms_and_cross_file_fixpoint(
        self,
    ) -> None:
        from vericrate_cli.lean_kernel_checker import discover_lean_theorems

        syntax_bypass_cases = [
            (
                "macro_line_comment_before_shadow",
                "macro -- bypass\n"
                '  "foo" "s!" s:str : term => `($s)\n'
                'def a := foo s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "} "\n',
                "lean_interpolated_str_syntax",
                2,
            ),
            (
                "macro_block_comment_before_shadow",
                'macro /- bypass -/ "foo" "s!" s:str : term => `($s)\n'
                'def a := foo s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "} "\n',
                "lean_interpolated_str_syntax",
                1,
            ),
            (
                "prefix_block_comment_before_plus_r",
                'prefix /- bypass -/ :max "+r" => fun (s : String) => s\n'
                'def a := +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
                3,
            ),
            (
                "unbalanced_lparen_in_syntax_quotation",
                'syntax "open_p" "(" : command\n'
                "macro_rules | `(open_p () => `(def ok := 1)\n"
                'prefix:max "+r" => fun (s : String) => s\n'
                'def a := +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
                5,
            ),
            (
                "notation_unbalanced_lparen_multiline",
                'notation "(" "magic" => 0\n'
                "def x := (magic\n"
                'prefix:max "+r" => fun (s : String) => s\n'
                'def a := +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
                5,
            ),
            (
                "notation_unbalanced_lparen_same_line",
                'notation "(" "magic" => 0\n'
                'def x := (magic prefix:max "+r" => fun (s : String) => s\n'
                'def a := +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
                4,
            ),
            (
                "macro_generating_prefix_plus_r",
                'macro "gen" : command => `(prefix:max "+r" => fun (s : String) => s)\n'
                "gen\n"
                'def a := +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
                4,
            ),
            (
                "macro_generating_s_bang_shadow",
                'macro "gen" : command => `(macro "foo" "s!" s:str : term => `($$s))\n'
                "gen\n"
                'def a := foo s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "} "\n',
                "lean_interpolated_str_syntax",
                1,
            ),
            (
                "syntax_abbrev_s_bang",
                'syntax myS := "s!"\n'
                'macro "foo" myS s:str : term => `($s)\n'
                'def a := foo s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "} "\n',
                "lean_interpolated_str_syntax",
                1,
            ),
            (
                "syntax_abbrev_multiline_comment_plus_r",
                "syntax /- c -/ myR /- c -/\n"
                '  := "+r"\n'
                "macro myR s:str : term => `($s)\n"
                'def a := +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
                5,
            ),
            (
                "binder_predicate_plus_r",
                'binder_predicate x "+r" y:term => `($x = $y)\n'
                'def p : Prop := ∀ x +r"foo\\"bar", True\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
                3,
            ),
            (
                "binder_predicate_s_bang",
                'binder_predicate x "s!" y:term => `($x = $y)\n'
                'def p : Prop := ∀ x s!"{", True\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "} "\n',
                "lean_interpolated_str_syntax",
                1,
            ),
            (
                "custom_prec_with_lemma_cat_fail_closed",
                'syntax "myprec" : prec\n'
                "macro_rules | `(prec| myprec) => `(prec| 50)\n"
                "declare_syntax_cat lemma\n"
                "declare_syntax_cat foo\n"
                'syntax "a" term : myprec\n'
                'lemma foo : myprec "s!" : term\n',
                "lean_interpolated_str_syntax",
                6,
            ),
        ]
        for label, src, expected_code, expected_line in syntax_bypass_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                (repo / "T.lean").write_text(src, encoding="utf-8")
                res = check_lean_repo(repo)
                self.assertFalse(res["ok"], f"{label} must fail closed: {res}")
                matches = [f for f in res["findings"] if f["code"] == expected_code]
                self.assertTrue(matches, f"{label}: missing {expected_code} in {res['findings']}")
                self.assertEqual(matches[0]["line"], expected_line, matches)

        extra_max_term_cases = [
            (
                "throwErrorAt_getElem_qmark_bang",
                "import Lean\n"
                "def f (ref : Lean.Syntax) : Lean.CoreM Unit :=\n"
                '  throwErrorAt #[ref][0]?.get! "{(by sorry : Nat)}"\n',
            ),
            (
                "throwErrorAt_getElem_qmark_coe",
                "import Lean\n"
                "instance : Coe (Option Lean.Syntax) Lean.Syntax where coe o := o.getD .missing\n"
                "def f (ref : Lean.Syntax) : Lean.CoreM Unit :=\n"
                '  throwErrorAt #[ref][0]? "{(by sorry : Nat)}"\n',
            ),
            (
                "throwErrorAt_named_hole",
                "import Lean\n"
                "def f (ref : Lean.Syntax) : Lean.CoreM Unit := by\n"
                '  refine throwErrorAt ?m "{(by sorry : Nat)}"\n'
                "  exact ref\n",
            ),
            (
                "throwErrorAt_double_backtick_name",
                "import Lean\n"
                "instance : Coe Lean.Name Lean.Syntax where coe _ := .missing\n"
                "def f : Lean.CoreM Unit :=\n"
                '  throwErrorAt ``Lean.Syntax.missing "{(by sorry : Nat)}"\n',
            ),
            (
                "throwErrorAt_inaccessible_dot_paren",
                "import Lean\n"
                "def f (ref : Lean.Syntax) : Lean.CoreM Unit :=\n"
                "  match ref, rfl (a := ref) with\n"
                '  | r, rfl => throwErrorAt .(r) "{(by sorry : Nat)}"\n',
            ),
            (
                "throwNamedErrorAt_getElem_qmark_bang",
                "import Lean\n"
                "def f (ref : Lean.Syntax) : Lean.CoreM Unit :=\n"
                '  throwNamedErrorAt #[ref][0]?.get! lean.unknownIdentifier "{(by sorry : Nat)}"\n',
            ),
        ]
        for label, src in extra_max_term_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                (repo / "T.lean").write_text(src, encoding="utf-8")
                res = check_lean_repo(repo)
                self.assertFalse(res["ok"], f"{label} must fail closed: {res}")
                self.assertIn("lean_sorry", {f["code"] for f in res["findings"]}, res["findings"])

        # Cross-file fixed-point propagation: Helper defines `+s!`, Main uses `+s!"{"`
        # before defining `prefix:max "+r"` and shadowing `"s!"`, Use hides `theorem sneaky`.
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "Helper.lean").write_text(
                'macro "+s!" s:str : term => `($s)\n',
                encoding="utf-8",
            )
            (repo / "Main.lean").write_text(
                "import Helper\n"
                'def a := +s!"{"\n'
                'prefix:max "+r" => fun (s : String) => s\n'
                'macro "foo" "s!" s:str : term => `($s)\n',
                encoding="utf-8",
            )
            (repo / "Use.lean").write_text(
                "import Main\n"
                'def c := +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                encoding="utf-8",
            )
            res = check_lean_repo(repo)
            self.assertFalse(res["ok"], res)
            file_codes = {(f["file"], f["code"]) for f in res["findings"]}
            self.assertIn(("Main.lean", "lean_interpolated_str_syntax"), file_codes)
            self.assertIn(("Use.lean", "lean_sorry"), file_codes)
            _, thms = discover_lean_theorems(repo, src_roots=[repo])
            self.assertIn(("Use", "sneaky"), thms)

        # Benign controls for syntax abbreviations, inductive constructors named `syntax`, and command quotations
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "BenignExtra.lean").write_text(
                "import Lean\n"
                'syntax myA := "a"\n'
                'lemma ok_after_abbrev : String := "s!"\n'
                "inductive Foo\n"
                "| syntax : Foo\n"
                '| other (x : String := "s!") : Foo\n'
                'def q : Lean.CoreM (Lean.TSyntax `command) := `(command| syntax "a" : term)\n'
                'def label := "s!"\n',
                encoding="utf-8",
            )
            res = check_lean_repo(repo)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["findings"], [])

    def test_non_reserved_symbol_syntax_headers_builtin_max_terms_and_fail_closed_interp_macros(
        self,
    ) -> None:
        # 1. Lean 4 `nonReservedSymbol` (`&` >> strLit, incl. ws/comments/raw strings) after syntax keywords
        non_reserved_cases = [
            (
                "macro_nonreserved_nospace_plus_r",
                'macro &"++" "+r" s:str : term => `($s)\n'
                'def a := ++ +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
                3,
            ),
            (
                "macro_nonreserved_space_plus_r",
                'macro & "++" "+r" s:str : term => `($s)\n'
                'def a := ++ +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
                3,
            ),
            (
                "macro_nonreserved_comment_plus_r",
                'macro & /- c -/ "++" "+r" s:str : term => `($s)\n'
                'def a := ++ +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
                3,
            ),
            (
                "macro_nonreserved_raw_str_plus_r",
                'macro &r"++" "+r" s:str : term => `($s)\n'
                'def a := ++ +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
                3,
            ),
            (
                "macro_nonreserved_nospace_s_bang",
                'macro &"++" "s!" s:str : term => `($s)\n'
                'def a := ++ s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "} "\n',
                "lean_interpolated_str_syntax",
                1,
            ),
            (
                "macro_nonreserved_space_s_bang",
                'macro & "++" "s!" s:str : term => `($s)\n'
                'def a := ++ s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "} "\n',
                "lean_interpolated_str_syntax",
                1,
            ),
            (
                "macro_nonreserved_direct_s_bang",
                'macro &"s!" s:str : term => `($s)\n',
                "lean_interpolated_str_syntax",
                1,
            ),
        ]
        for label, src, expected_code, expected_line in non_reserved_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                (repo / "T.lean").write_text(src, encoding="utf-8")
                res = check_lean_repo(repo)
                self.assertFalse(res["ok"], f"{label} must fail closed: {res}")
                matches = [f for f in res["findings"] if f["code"] == expected_code]
                self.assertTrue(matches, f"{label}: missing {expected_code} in {res['findings']}")
                self.assertEqual(matches[0]["line"], expected_line, matches)

        # 2. Built-in Init `term:max` forms: ↑ / ⇑ / ↥ prefixes, [...]'<term:max>, postfix ⁻¹
        builtin_max_term_cases = [
            (
                "throwErrorAt_coe_up",
                "import Lean\n"
                "instance : Coe Nat Lean.Syntax where coe _ := .missing\n"
                'def f (n : Nat) : Lean.CoreM Unit := throwErrorAt \u2191n "{(by sorry : Nat)}"\n',
            ),
            (
                "throwErrorAt_coe_up_space",
                "import Lean\n"
                "instance : Coe Nat Lean.Syntax where coe _ := .missing\n"
                'def f (n : Nat) : Lean.CoreM Unit := throwErrorAt \u2191 n "{(by sorry : Nat)}"\n',
            ),
            (
                "throwErrorAt_coe_fun",
                "import Lean\n"
                'def f (x : Nat) : Lean.CoreM Unit := throwErrorAt \u21d1x "{(by sorry : Nat)}"\n',
            ),
            (
                "throwErrorAt_coe_sort",
                "import Lean\n"
                'def f (x : Nat) : Lean.CoreM Unit := throwErrorAt \u21a5x "{(by sorry : Nat)}"\n',
            ),
            (
                "throwErrorAt_getElem_explicit_proof",
                "import Lean\n"
                "def f (refs : Array Lean.Syntax) (h : 0 < refs.size) : Lean.CoreM Unit :=\n"
                '  throwErrorAt refs[0]\'h "{(by sorry : Nat)}"\n',
            ),
            (
                "throwErrorAt_getElem_nested_proof",
                "import Lean\n"
                "def f (refs : Array (Array Lean.Syntax)) (h1 h2 : True) : Lean.CoreM Unit :=\n"
                '  throwErrorAt refs[0]\'(h1)[0]\'h2 "{(by sorry : Nat)}"\n',
            ),
            (
                "throwErrorAt_postfix_inv",
                "import Lean\n"
                "instance : Inv Lean.Syntax where inv s := s\n"
                'def f (ref : Lean.Syntax) : Lean.CoreM Unit := throwErrorAt ref\u207b\u00b9 "{(by sorry : Nat)}"\n',
            ),
            (
                "throwErrorAt_postfix_inv_space",
                "import Lean\n"
                "instance : Inv Lean.Syntax where inv s := s\n"
                'def f (ref : Lean.Syntax) : Lean.CoreM Unit := throwErrorAt ref \u207b\u00b9 "{(by sorry : Nat)}"\n',
            ),
            (
                "throwNamedErrorAt_coe_and_inv",
                "import Lean\n"
                "instance : Inv Nat where inv n := n\n"
                "instance : Coe Nat Lean.Syntax where coe _ := .missing\n"
                'def f (n : Nat) : Lean.CoreM Unit := throwNamedErrorAt \u2191n\u207b\u00b9 lean.unknownIdentifier "{(by sorry : Nat)}"\n',
            ),
            (
                "logNamedWarningAt_getElem_proof",
                "import Lean\n"
                "def f (refs : Array Lean.Syntax) (h : 0 < refs.size) : Lean.CoreM Unit :=\n"
                '  logNamedWarningAt refs[0]\'h lean.unknownIdentifier "{(by sorry : Nat)}"\n',
            ),
        ]
        for label, src in builtin_max_term_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                (repo / "T.lean").write_text(src, encoding="utf-8")
                res = check_lean_repo(repo)
                self.assertFalse(res["ok"], f"{label} must fail closed: {res}")
                self.assertIn("lean_sorry", {f["code"] for f in res["findings"]}, res["findings"])

        # 3. Fail-closed handling for custom prefix:max / postfix:max / syntax:max / depth overflow
        deep_getelem = "refs" + "[0]'" * 18 + "h"
        unparseable_cases = [
            (
                "custom_prefix_symbol",
                "import Lean\n"
                'prefix:max "§" => fun (s : Lean.Syntax) => s\n'
                'def f (ref : Lean.Syntax) : Lean.CoreM Unit := throwErrorAt §ref "{(by sorry : Nat)}"\n',
            ),
            (
                "custom_postfix_symbol_attached",
                "import Lean\n"
                'postfix:max "§" => fun (s : Lean.Syntax) => s\n'
                'def f (ref : Lean.Syntax) : Lean.CoreM Unit := throwErrorAt ref§ "{(by sorry : Nat)}"\n',
            ),
            (
                "custom_postfix_symbol_spaced",
                "import Lean\n"
                'postfix:max "§" => fun (s : Lean.Syntax) => s\n'
                'def f (ref : Lean.Syntax) : Lean.CoreM Unit := throwErrorAt ref § "{(by sorry : Nat)}"\n',
            ),
            (
                "custom_delim_brackets",
                "import Lean\n"
                'syntax:max "⟪" term "⟫" : term\n'
                "macro_rules | `(⟪$x⟫) => `($x)\n"
                'def f (ref : Lean.Syntax) : Lean.CoreM Unit := throwErrorAt ⟪ref⟫ "{(by sorry : Nat)}"\n',
            ),
            (
                "custom_word_prefix_max",
                "import Lean\n"
                'syntax:max "myref" term:max : term\n'
                "macro_rules | `(myref $x) => `($x)\n"
                'def f (ref : Lean.Syntax) : Lean.CoreM Unit := throwErrorAt myref ref "{(by sorry : Nat)}"\n',
            ),
            (
                "custom_word_postfix_max",
                "import Lean\n"
                'postfix:max "asRef" => fun (s : Lean.Syntax) => s\n'
                'def f (ref : Lean.Syntax) : Lean.CoreM Unit := throwErrorAt ref asRef "{(by sorry : Nat)}"\n',
            ),
            (
                "custom_word_prefix_with_paren_and_interp",
                "import Lean\n"
                'syntax:max "myref" term:max : term\n'
                "macro_rules | `(myref $_) => `(.missing)\n"
                "def f (ref : Lean.Syntax) : Lean.CoreM Unit := do\n"
                '  throwErrorAt myref (id ref) "{(by sorry : Nat)}"\n'
                '  throwErrorAt myref s!"hi" "{(by sorry : Nat)}"\n',
            ),
            (
                "custom_noprec_bracket_word_multiline_do",
                "import Lean\n"
                'syntax "myref" term "endref" : term\n'
                "macro_rules | `(myref $x endref) => `($x)\n"
                "def f (ref : Lean.Syntax) : Lean.CoreM Unit := do\n"
                "  throwErrorAt myref\n"
                "  ref\n"
                "  endref\n"
                '  "{(by sorry : Nat)}"\n',
            ),
            (
                "custom_cmd_starter_end_and_rparen_and_unbalanced_lparen",
                "import Lean\n"
                'syntax:max "§" "end" : term\n'
                "macro_rules | `(§ end) => `(.missing)\n"
                'notation:max "§)" => Lean.Syntax.missing\n'
                'notation:max "(" "magic" => Lean.Syntax.missing\n'
                "def f1 : Lean.CoreM Unit := throwErrorAt §\nend\n"
                '"{(by sorry : Nat)}"\n'
                'def f2 : Lean.CoreM Unit := throwErrorAt §) "{(by sorry : Nat)}"\n'
                'def f3 : Lean.CoreM Unit := throwErrorAt (magic "{(by sorry : Nat)}"\n',
            ),
            (
                "custom_postfix_pipe_max",
                "import Lean\n"
                'postfix:max "<|" => fun (s : Lean.Syntax) => s\n'
                'def f (ref : Lean.Syntax) : Lean.CoreM Unit := throwErrorAt ref <| "{(by sorry : Nat)}"\n',
            ),
            (
                "named_at_custom_prefix_and_word",
                "import Lean\n"
                'prefix:max "§" => fun (s : Lean.Syntax) => s\n'
                'syntax:max "myref" term:max : term\n'
                "macro_rules | `(myref $x) => `($x)\n"
                "def f (ref : Lean.Syntax) : Lean.CoreM Unit := do\n"
                '  throwNamedErrorAt §ref lean.unknownIdentifier "{(by sorry : Nat)}"\n'
                '  logNamedErrorAt myref ref lean.unknownIdentifier "{(by sorry : Nat)}"\n',
            ),
            (
                "getElem_proof_depth_overflow_fails_closed",
                "import Lean\n"
                f'def f : Lean.CoreM Unit := throwErrorAt {deep_getelem} "{{(by sorry : Nat)}}"\n',
            ),
        ]
        for label, src in unparseable_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                (repo / "T.lean").write_text(src, encoding="utf-8")
                res = check_lean_repo(repo)
                self.assertFalse(res["ok"], f"{label} must fail closed: {res}")
                self.assertIn(
                    "lean_unparseable_interp_macro",
                    {f["code"] for f in res["findings"]},
                    res["findings"],
                )

        # 4. Cross-file custom syntax atom propagation (scoped to transitive imports only)
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "Helper.lean").write_text(
                'syntax:max "myref1" term:max : term\n'
                'syntax:max "myref2" term:max : term\n'
                "macro_rules | `(myref1 $x) => `($x) | `(myref2 $x) => `($x)\n",
                encoding="utf-8",
            )
            (repo / "Main.lean").write_text(
                "import Lean\n"
                "import Helper\n"
                "def f (ref : Lean.Syntax) : Lean.CoreM Unit := do\n"
                "  throwErrorAt myref1\n"
                "  myref2\n"
                "  ref\n"
                '  "{(by sorry : Nat)}"\n',
                encoding="utf-8",
            )
            (repo / "Unrelated.lean").write_text(
                "import Lean\n"
                "def g (ref : Lean.Syntax) (myref1 : Lean.MessageData) : Lean.CoreM String := do\n"
                "  throwErrorAt ref myref1\n"
                '  pure "ok"\n',
                encoding="utf-8",
            )
            res = check_lean_repo(repo)
            self.assertFalse(res["ok"], res)
            file_codes = {(f["file"], f["code"]) for f in res["findings"]}
            self.assertIn(("Main.lean", "lean_unparseable_interp_macro"), file_codes)
            self.assertNotIn(("Unrelated.lean", "lean_unparseable_interp_macro"), file_codes)

        # 5. Benign zero-false-positive controls
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "BenignNew.lean").write_text(
                "import Lean\n"
                "instance : Coe Nat Lean.Syntax where coe _ := .missing\n"
                "instance : Inv Lean.Syntax where inv s := s\n"
                'def mkM : Lean.CoreM Lean.MessageData := pure "ok"\n'
                "def f (ref : Lean.Syntax) (n : Nat) (refs : Array Lean.Syntax) (h : 0 < refs.size)\n"
                "    (msg : Lean.MessageData) (c : Bool) : Lean.CoreM String := do\n"
                '  if false then throwErrorAt \u2191n "ok"\n'
                '  if false then throwErrorAt refs[0]\'h "ok"\n'
                '  if false then throwErrorAt ref\u207b\u00b9 "ok"\n'
                '  if false then throwErrorAt ref \u207b\u00b9 "ok"\n'
                "  if false then throwErrorAt ref msg\n"
                '  if false then throwErrorAt ref m!"hello {(1 : Nat)}"\n'
                '  if false then throwErrorAt ref (msg ++ "ok")\n'
                '  if false then throwErrorAt ref if c then "a" else "b"\n'
                "  if false then throwErrorAt ref \u2190 mkM\n"
                "  if false then throwNamedErrorAt ref lean.unknownIdentifier msg\n"
                '  if false then logNamedWarningAt ref lean.unknownIdentifier (msg ++ "ok")\n'
                '  pure "ok"\n'
                'def boolAndCheck (b : Bool) : Bool := b && true\n'
                'def notSyntaxHeader := syntax && "s!"\n',
                encoding="utf-8",
            )
            res = check_lean_repo(repo)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["findings"], [])

    def test_stx_macros_at_boundary_bypasses_zero_syntax_max_terms_and_extra_builtins(
        self,
    ) -> None:
        # 1. Custom `stx`-category symbol macros & `(stx| ...)` / `(«stx»| ...)` quotations
        stx_macro_cases = [
            (
                "stx_symbol_plus_s_bang",
                'syntax "+" : stx\n'
                'macro_rules | `(stx| +) => `(stx| "foo")\n'
                'macro + "s!" s:str : term => `($s)\n'
                'def a := foo s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "} "\n',
                "lean_interpolated_str_syntax",
            ),
            (
                "stx_symbol_plus_plus_r",
                'syntax "+" : stx\n'
                'macro_rules | `(stx| +) => `(stx| "foo")\n'
                'macro + "+r" s:str : term => `($s)\n'
                'def a := foo +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
            ),
            (
                "stx_symbol_pipe_s_bang",
                'syntax "|" : stx\n'
                'macro_rules | `(stx| |) => `(stx| "foo")\n'
                'macro | "s!" s:str : term => `($s)\n'
                'def a := foo s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "} "\n',
                "lean_interpolated_str_syntax",
            ),
            (
                "stx_symbol_and_and_s_bang",
                'syntax "&&" : stx\n'
                'macro_rules | `(stx| &&) => `(stx| "foo")\n'
                'macro && "s!" s:str : term => `($s)\n'
                'def a := foo s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "} "\n',
                "lean_interpolated_str_syntax",
            ),
            (
                "macro_stx_quot_s_bang",
                'macro "myS" : stx => `(stx| "s!")\n'
                'macro "foo" myS s:str : term => `($s)\n'
                'def a := foo s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "} "\n',
                "lean_interpolated_str_syntax",
            ),
            (
                "macro_stx_quot_plus_r",
                'macro "myR" : stx => `(stx| "+r")\n'
                "macro myR s:str : term => `($s)\n"
                'def a := +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
            ),
            (
                "macro_guillemet_stx_quot_s_bang",
                'macro "myS" : stx => `(«stx»| "s!")\n'
                'macro "foo" myS s:str : term => `($s)\n'
                'def a := foo s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "} "\n',
                "lean_interpolated_str_syntax",
            ),
            (
                "macro_guillemet_stx_quot_plus_r",
                'macro "myR" : stx => `(«stx»| "+r")\n'
                "macro myR s:str : term => `($s)\n"
                'def a := +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
            ),
        ]
        for label, src, expected_code in stx_macro_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                (repo / "T.lean").write_text(src, encoding="utf-8")
                res = check_lean_repo(repo)
                self.assertFalse(res["ok"], f"{label} must fail closed: {res}")
                self.assertIn(expected_code, {f["code"] for f in res["findings"]}, res["findings"])

        # Cross-file `syntax "+" : stx` / `syntax "|" : stx` propagation
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "Helper.lean").write_text(
                'syntax "|" : stx\n'
                'macro_rules | `(stx| |) => `(stx| "foo")\n',
                encoding="utf-8",
            )
            (repo / "Main.lean").write_text(
                "import Helper\n"
                'macro | "+r" s:str : term => `($s)\n'
                'def a := foo +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                encoding="utf-8",
            )
            res = check_lean_repo(repo)
            self.assertFalse(res["ok"], res)
            self.assertIn("lean_sorry", {f["code"] for f in res["findings"]}, res["findings"])

        # 2. `*At` boundary delimiter custom syntax, multi-token symbol chains, multiline 3rd-tok
        #    custom atoms, string-stealing `term:max`, and built-in `StateRefT` fail closed
        at_bypass_cases = [
            (
                "pipe_prefix_brackets",
                "import Lean\n"
                'syntax:max "|" term:max "|" : term\n'
                "macro_rules | `(| $x |) => `($x)\n"
                'def f (ref : Lean.Syntax) : Lean.CoreM Unit := throwErrorAt |ref| "{(by sorry : Nat)}"\n',
            ),
            (
                "pipe_postfix_spaced",
                "import Lean\n"
                'postfix:max "|" => fun (s : Lean.Syntax) => s\n'
                'def f (ref : Lean.Syntax) : Lean.CoreM Unit := throwErrorAt ref | "{(by sorry : Nat)}"\n',
            ),
            (
                "comma_postfix_spaced",
                "import Lean\n"
                'postfix:max "," => fun (s : Lean.Syntax) => s\n'
                'def f (ref : Lean.Syntax) : Lean.CoreM Unit := throwErrorAt ref , "{(by sorry : Nat)}"\n',
            ),
            (
                "fatarrow_postfix_spaced",
                "import Lean\n"
                'postfix:max "=>" => fun (s : Lean.Syntax) => s\n'
                'def f (ref : Lean.Syntax) : Lean.CoreM Unit := throwErrorAt ref => "{(by sorry : Nat)}"\n',
            ),
            (
                "semicolon_postfix_spaced",
                "import Lean\n"
                'postfix:max ";" => fun (s : Lean.Syntax) => s\n'
                'def f (ref : Lean.Syntax) : Lean.CoreM Unit := do throwErrorAt ref ; "{(by sorry : Nat)}"\n',
            ),
            (
                "close_bracket_and_angle_postfix",
                "import Lean\n"
                'postfix:max "]" => fun (s : Lean.Syntax) => s\n'
                'postfix:max "⟩" => fun (s : Lean.Syntax) => s\n'
                'postfix:max "›" => fun (s : Lean.Syntax) => s\n'
                "def f (ref : Lean.Syntax) : Lean.CoreM Unit := do\n"
                '  throwErrorAt ref ] "{(by sorry : Nat)}"\n'
                '  throwErrorAt ref] "{(by sorry : Nat)}"\n'
                '  throwErrorAt ref ⟩ "{(by sorry : Nat)}"\n'
                '  throwErrorAt ref › "{(by sorry : Nat)}"\n',
            ),
            (
                "named_at_pipe_prefix_and_postfix",
                "import Lean\n"
                'syntax:max "|" term:max "|" : term\n'
                "macro_rules | `(| $x |) => `($x)\n"
                "def f (ref : Lean.Syntax) : Lean.CoreM Unit := do\n"
                '  throwNamedErrorAt |ref| lean.unknownIdentifier "{(by sorry : Nat)}"\n',
            ),
            (
                "chain_third_token_symbol_and_plus",
                "import Lean\n"
                'syntax:max term:max ident "§" : term\n'
                "macro_rules | `($x $_ §) => `($x)\n"
                'syntax:max term:max ident "+" term:max : term\n'
                "macro_rules | `($x $_ + $_) => `($x)\n"
                'syntax:max term:max "(" term ")" "§" : term\n'
                "macro_rules | `($x ($_) §) => `($x)\n"
                "def f (ref : Lean.Syntax) : Lean.CoreM Unit := do\n"
                '  throwErrorAt ref foo § "{(by sorry : Nat)}"\n'
                '  throwErrorAt ref foo + ref "{(by sorry : Nat)}"\n'
                '  throwErrorAt ref(1) § "{(by sorry : Nat)}"\n',
            ),
            (
                "chain_multiline_third_token_custom_atom",
                "import Lean\n"
                'syntax:max term:max ident "endref" : term\n'
                "macro_rules | `($x $_ endref) => `($x)\n"
                "def f (ref : Lean.Syntax) : Lean.CoreM Unit := do\n"
                "  throwErrorAt ref\n"
                "  foo\n"
                "  endref\n"
                '  "{(by sorry : Nat)}"\n',
            ),
            (
                "string_stealing_custom_word_str",
                "import Lean\n"
                'syntax:max "foo" str : term\n'
                "macro_rules | `(foo $_) => `(.missing)\n"
                'def f : Lean.CoreM Unit := throwErrorAt foo "a" "{(by sorry : Nat)}"\n',
            ),
            (
                "string_stealing_named_at_word_ident_str",
                "import Lean\n"
                'syntax:max "foo" ident str : term\n'
                "macro_rules | `(foo $_ $_) => `(Lean.Syntax.missing)\n"
                'def f : Lean.CoreM Unit := throwNamedErrorAt foo bar "a" lean.unknownIdentifier "{(by sorry : Nat)}"\n',
            ),
            (
                "string_stealing_zero_atom_str_str_single_and_multiline",
                "import Lean\n"
                "macro:max _s1:str _s2:str : term => `(Lean.Syntax.missing)\n"
                "def f : Lean.CoreM Unit := do\n"
                '  throwErrorAt "a" "b" "{(by sorry : Nat)}"\n'
                '  throwErrorAt "a"\n'
                '  "b"\n'
                '  "{(by sorry : Nat)}"\n',
            ),
            (
                "builtin_StateRefT_multiline_and_prefixed",
                "import Lean\n"
                "instance : Coe (Type → Type) Lean.Syntax where coe _ := .missing\n"
                "def f : Lean.CoreM Unit := do\n"
                "  throwErrorAt StateRefT\n"
                "  Nat\n"
                "  IO\n"
                '  "{(by sorry : Nat)}"\n'
                "  throwErrorAt ↑StateRefT\n"
                "  Nat\n"
                "  IO\n"
                '  "{(by sorry : Nat)}"\n',
            ),
        ]
        for label, src in at_bypass_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                (repo / "T.lean").write_text(src, encoding="utf-8")
                res = check_lean_repo(repo)
                self.assertFalse(res["ok"], f"{label} must fail closed: {res}")
                self.assertIn(
                    "lean_unparseable_interp_macro",
                    {f["code"] for f in res["findings"]},
                    res["findings"],
                )

        # 3. Zero-custom-syntax `no_index` multiline, built-in `·`/`1e-5`/`0#8`/`x#'h`, and
        #    Lean 4.36.0 `reportIssue!`/`reportDbgIssue!`/`reportEMatchIssue!`/`trace_goal[...]`
        direct_sorry_cases = [
            (
                "no_index_multiline_throwErrorAt",
                "import Lean\n"
                "def f (ref : Lean.Syntax) : Lean.CoreM Unit := do\n"
                "  throwErrorAt no_index\n"
                "  no_index\n"
                "  ref\n"
                '  "{(by sorry : Nat)}"\n',
            ),
            (
                "no_index_multiline_throwNamedErrorAt",
                "import Lean\n"
                "def f (ref : Lean.Syntax) : Lean.CoreM Unit := do\n"
                "  throwNamedErrorAt no_index\n"
                "  no_index\n"
                "  ref\n"
                "  lean.unknownIdentifier\n"
                '  "{(by sorry : Nat)}"\n',
            ),
            (
                "builtin_cdot_max_term",
                "import Lean\n"
                'def f : Lean.CoreM (Lean.Syntax → Lean.CoreM Unit) := pure (throwErrorAt \u00b7 "{(by sorry : Nat)}")\n',
            ),
            (
                "builtin_scientific_max_term",
                "import Lean\n"
                "instance : OfScientific Lean.Syntax where ofScientific _ _ _ := .missing\n"
                'def f : Lean.CoreM Unit := throwErrorAt 1e-5 "{(by sorry : Nat)}"\n',
            ),
            (
                "builtin_bitvec_hash_and_hash_prime",
                "import Lean\n"
                "open BitVec\n"
                "instance : Coe (BitVec 8) Lean.Syntax where coe _ := .missing\n"
                "def f (x : Nat) (h : x < 2 ^ 8) : Lean.CoreM Unit := do\n"
                '  throwErrorAt 0#8 "{(by sorry : Nat)}"\n'
                '  throwErrorAt x#\'h "{(by sorry : Nat)}"\n',
            ),
            (
                "builtin_reportIssue_macros",
                "import Lean.Meta.Sym.SymM\n"
                "def f : Lean.Meta.Sym.SymM Unit := do\n"
                '  reportIssue! "{(by sorry : Nat)}"\n'
                '  reportDbgIssue! "{(by sorry : Nat)}"\n',
            ),
            (
                "builtin_reportEMatchIssue_and_trace_goal",
                "import Lean.Meta.Tactic.Grind.EMatch\n"
                "def f : Lean.Meta.Grind.GoalM Unit := do\n"
                '  reportEMatchIssue! "{(by sorry : Nat)}"\n'
                '  trace_goal[grind] "{(by sorry : Nat)}"\n',
            ),
        ]
        for label, src in direct_sorry_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                (repo / "T.lean").write_text(src, encoding="utf-8")
                res = check_lean_repo(repo)
                self.assertFalse(res["ok"], f"{label} must fail closed: {res}")
                self.assertIn("lean_sorry", {f["code"] for f in res["findings"]}, res["findings"])

        # 4. Benign controls for `·`, `1e-5`, `0#8`, `x#'h`, `no_index`, `++`, and `match` with `"|"` syntax
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "BenignBuiltins.lean").write_text(
                "import Lean\n"
                "open BitVec\n"
                "instance : OfScientific Lean.Syntax where ofScientific _ _ _ := .missing\n"
                "instance : Coe (BitVec 8) Lean.Syntax where coe _ := .missing\n"
                'syntax "myPipe" term "|" term : term\n'
                "def f (ref : Lean.Syntax) (msg : Lean.MessageData) (x : Nat) (h : x < 2 ^ 8)\n"
                "    (o : Option Nat) : Lean.CoreM String := do\n"
                '  let _ : Lean.Syntax → Lean.CoreM Unit := (throwErrorAt \u00b7 "ok")\n'
                '  if false then throwErrorAt 1e-5 "ok"\n'
                '  if false then throwErrorAt 0#8 "ok"\n'
                '  if false then throwErrorAt x#\'h "ok"\n'
                '  if false then throwErrorAt no_index ref "ok"\n'
                '  if false then throwErrorAt ref msg ++ .note "ok"\n'
                "  match o with\n"
                "  | some _ => throwErrorAt ref msg\n"
                '  | none => pure "ok"\n',
                encoding="utf-8",
            )
            res = check_lean_repo(repo)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["findings"], [])

    def test_stx_header_terminators_unmatched_quot_delims_and_untrusted_max_term_syntax(
        self,
    ) -> None:
        # 1. Custom `stx`-category atoms matching header terminators & unmatched `]`/`}`/`)` in `(stx| ...)`
        stx_terminator_cases = [
            (
                "stx_terminator_hash",
                'syntax "#" : stx\n'
                'macro_rules | `(stx| #) => `(stx| "foo")\n'
                'macro # "s!" s:str : term => `($s)\n'
                'def a := foo s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                "lean_interpolated_str_syntax",
            ),
            (
                "stx_terminator_hash_check_token",
                'syntax "#check" : stx\n'
                'macro_rules | `(stx| #check) => `(stx| "foo")\n'
                'macro #check "+r" s:str : term => `($s)\n'
                'def a := foo +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
            ),
            (
                "stx_terminator_hash_lbracket_token",
                'syntax "#[" : stx\n'
                'macro_rules | `(stx| #[) => `(stx| "foo")\n'
                'macro #[ "+r" s:str : term => `($s)\n'
                'def a := foo +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
            ),
            (
                "stx_terminator_coloneq",
                'syntax ":=" : stx\n'
                'macro_rules | `(stx| :=) => `(stx| "foo")\n'
                'macro := "s!" s:str : term => `($s)\n'
                'def a := foo s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                "lean_interpolated_str_syntax",
            ),
            (
                "stx_terminator_fatarrow",
                'syntax "=>" : stx\n'
                'macro_rules | `(stx| =>) => `(stx| "foo")\n'
                'macro => "s!" s:str : term => `($s)\n'
                'def a := foo s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                "lean_interpolated_str_syntax",
            ),
            (
                "stx_terminator_atbracket",
                'macro "@[" : stx => `(stx| "foo")\n'
                'macro @[ "+r" s:str : term => `($s)\n'
                'def a := foo +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
            ),
            (
                "stx_terminator_rbracket",
                'syntax "]" : stx\n'
                'macro_rules | `(stx| ]) => `(stx| "foo")\n'
                'macro ] "+r" s:str : term => `($s)\n'
                'def a := foo +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
            ),
            (
                "stx_terminator_rbrace",
                'syntax "}" : stx\n'
                'macro_rules | `(stx| }) => `(stx| "foo")\n'
                'macro } "+r" s:str : term => `($s)\n'
                'def a := foo +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
            ),
            (
                "stx_terminator_rparen",
                'syntax ")" : stx\n'
                'macro_rules | `(stx| )) => `(stx| "foo")\n'
                'macro ) "+r" s:str : term => `($s)\n'
                'def a := foo +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
            ),
            (
                "stx_terminator_kw_def",
                'syntax "def" : stx\n'
                'macro_rules | `(stx| def) => `(stx| "foo")\n'
                'macro def "+r" s:str : term => `($s)\n'
                'def a := foo +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
            ),
            (
                "stx_abbrev_indirect_hash",
                'syntax myHash := "#"\n'
                "syntax:max myHash : stx\n"
                'macro_rules | `(stx| #) => `(stx| "foo")\n'
                'macro # "+r" s:str : term => `($s)\n'
                'def a := foo +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
            ),
            (
                "stx_quot_unmatched_rbracket",
                'syntax "]" stx : stx\n'
                "macro_rules | `(stx| ] $s:stx) => `(stx| $s)\n"
                'macro "myR" : stx => `(stx| ] "+r")\n'
                "macro myR s:str : term => `($s)\n"
                'def a := +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
            ),
            (
                "stx_quot_unmatched_rbrace",
                'syntax "}" stx : stx\n'
                "macro_rules | `(stx| } $s:stx) => `(stx| $s)\n"
                'macro "myR" : stx => `(stx| } "+r")\n'
                "macro myR s:str : term => `($s)\n"
                'def a := +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
            ),
            (
                "stx_quot_unmatched_rparen",
                'syntax ")" stx : stx\n'
                "macro_rules | `(stx| ) $s:stx) => `(stx| $s)\n"
                'macro "myR" : stx => `(stx| ) "+r")\n'
                "macro myR s:str : term => `($s)\n"
                'def a := +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                "lean_sorry",
            ),
        ]
        for label, src, expected_code in stx_terminator_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                (repo / "T.lean").write_text(src, encoding="utf-8")
                res = check_lean_repo(repo)
                self.assertFalse(res["ok"], f"{label} must fail closed: {res}")
                self.assertIn(expected_code, {f["code"] for f in res["findings"]}, res["findings"])

        # Cross-file `stx` terminator propagation (both shadowed interp atom & colliding custom token)
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "Helper.lean").write_text(
                'syntax "#" : stx\n'
                'macro_rules | `(stx| #) => `(stx| "foo")\n',
                encoding="utf-8",
            )
            (repo / "Main.lean").write_text(
                "import Helper\n"
                'macro # "s!" s:str : term => `($s)\n'
                'def a := foo s!"{"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "}"\n',
                encoding="utf-8",
            )
            res = check_lean_repo(repo)
            self.assertFalse(res["ok"], res)
            self.assertIn(
                "lean_interpolated_str_syntax",
                {f["code"] for f in res["findings"]},
                res["findings"],
            )

        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "Helper.lean").write_text(
                'syntax "]" : stx\n'
                'macro_rules | `(stx| ]) => `(stx| "foo")\n',
                encoding="utf-8",
            )
            (repo / "Main.lean").write_text(
                "import Helper\n"
                'macro ] "+r" s:str : term => `($s)\n'
                'def a := foo +r"foo\\"bar"\n'
                "theorem sneaky : False := by sorry\n"
                'def b := "x\\"y"\n',
                encoding="utf-8",
            )
            res = check_lean_repo(repo)
            self.assertFalse(res["ok"], res)
            self.assertIn("lean_sorry", {f["code"] for f in res["findings"]}, res["findings"])

        # 2. Zero-atom `macro:max` (`doElem`/`command`/`declValEqns`/quote-steal) & same-col multiline `*At`
        untrusted_max_cases = [
            (
                "zero_atom_macro_max_doElem",
                "import Lean\n"
                "macro:max _n:num _d:doElem : term => `(Lean.Syntax.missing)\n"
                "def f : Lean.CoreM Unit := do\n"
                "  throwErrorAt 0 if true then pure () else pure ()\n"
                '  "{(by sorry : Nat)}"\n',
            ),
            (
                "zero_atom_macro_max_command",
                "import Lean\n"
                "macro:max _s:str _c:command : term => `(Lean.Syntax.missing)\n"
                "def f : Lean.CoreM Unit :=\n"
                '  throwErrorAt "a" section "{(by sorry : Nat)}"\n',
            ),
            (
                "zero_atom_macro_1025_doElem",
                "import Lean\n"
                "macro:1025 _n:num _d:doElem : term => `(Lean.Syntax.missing)\n"
                "def f : Lean.CoreM Unit := do\n"
                "  throwErrorAt 0 if true then pure () else pure ()\n"
                '  "{(by sorry : Nat)}"\n',
            ),
            (
                "zero_atom_macro_paren_prec_expr_doElem",
                "import Lean\n"
                "macro:(1023 + 1) _n:num _d:doElem : term => `(Lean.Syntax.missing)\n"
                "def f : Lean.CoreM Unit := do\n"
                "  throwErrorAt 0 if true then pure () else pure ()\n"
                '  "{(by sorry : Nat)}"\n',
            ),
            (
                "zero_atom_macro_max_declValEqns_pipe",
                "import Lean\n"
                "macro:max _n:num _b:Lean.Parser.Command.declValEqns : term => `(Lean.Syntax.missing)\n"
                "def f : Lean.CoreM Unit :=\n"
                "  throwErrorAt 0 | _ => (1)\n"
                '  "{(by sorry : Nat)}"\n',
            ),
            (
                "zero_atom_quote_steal_doElem",
                "import Lean\n"
                "macro:max _n:num _s:str _d:doElem : term => `(Lean.Syntax.missing)\n"
                "def f : Lean.CoreM Unit := do\n"
                '  throwErrorAt 0 "a" if true then pure () else pure ()\n'
                '  "{(by sorry : Nat)}"\n',
            ),
            (
                "zero_atom_quote_steal_num",
                "import Lean\n"
                "macro:max _n:num _s:str _m:num : term => `(Lean.Syntax.missing)\n"
                "def f : Lean.CoreM Unit := do\n"
                '  throwErrorAt 0 "a" 1 "{(by sorry : Nat)}"\n',
            ),
            (
                "zero_atom_quote_steal_named_at",
                "import Lean\n"
                "macro:max _n:num _id:ident _s:str _m:num : term => `(Lean.Syntax.missing)\n"
                "def f : Lean.CoreM Unit := do\n"
                '  throwNamedErrorAt 0 foo "a" 1 lean.unknownIdentifier "{(by sorry : Nat)}"\n',
            ),
            (
                "same_col_multiline_throwErrorAt_3num",
                "import Lean\n"
                "macro:max _a:num _b:num _c:num : term => `(Lean.Syntax.missing)\n"
                "def f : Lean.CoreM Unit := do\n"
                "  throwErrorAt 1 2\n"
                "  3\n"
                '  "{(by sorry : Nat)}"\n',
            ),
            (
                "same_col_multiline_named_at_3tok",
                "import Lean\n"
                "macro:max _a:num _b:ident _c:num : term => `(Lean.Syntax.missing)\n"
                "def f : Lean.CoreM Unit := do\n"
                "  throwNamedErrorAt 1 foo 2\n"
                "  lean.unknownIdentifier\n"
                '  "{(by sorry : Nat)}"\n',
            ),
            (
                "same_col_multiline_trailing_term_rule",
                "import Lean\n"
                'syntax:max term:max ident "endref" : term\n'
                "macro_rules | `($x:term $_:ident endref) => `($x)\n"
                "def f (ref : Lean.Syntax) : Lean.CoreM Unit := do\n"
                "  throwErrorAt ref foo\n"
                "  endref\n"
                '  "{(by sorry : Nat)}"\n',
            ),
        ]
        for label, src in untrusted_max_cases:
            with self.subTest(case=label), tempfile.TemporaryDirectory() as tmp:
                repo = Path(tmp)
                (repo / "T.lean").write_text(src, encoding="utf-8")
                res = check_lean_repo(repo)
                self.assertFalse(res["ok"], f"{label} must fail closed: {res}")
                self.assertIn(
                    "lean_unparseable_interp_macro",
                    {f["code"] for f in res["findings"]},
                    res["findings"],
                )

        # 3. Transitive (2-hop) propagation of `has_untrusted_max_term_syntax`, scoped to importers only
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "Helper.lean").write_text(
                "macro:max _n:num _d:doElem : term => `(Lean.Syntax.missing)\n",
                encoding="utf-8",
            )
            (repo / "Middle.lean").write_text("import Helper\n", encoding="utf-8")
            (repo / "Main.lean").write_text(
                "import Lean\n"
                "import Middle\n"
                "def f : Lean.CoreM Unit := do\n"
                "  throwErrorAt 0 if true then pure () else pure ()\n"
                '  "{(by sorry : Nat)}"\n',
                encoding="utf-8",
            )
            (repo / "Unrelated.lean").write_text(
                "import Lean\n"
                "def g (ref : Lean.Syntax) (c : Bool) : Lean.CoreM Unit :=\n"
                '  throwErrorAt ref if c then "a" else "b"\n',
                encoding="utf-8",
            )
            res = check_lean_repo(repo)
            self.assertFalse(res["ok"], res)
            file_codes = {(f["file"], f["code"]) for f in res["findings"]}
            self.assertIn(("Main.lean", "lean_unparseable_interp_macro"), file_codes)
            self.assertNotIn(("Unrelated.lean", "lean_unparseable_interp_macro"), file_codes)

        # 4. Benign controls: non-max leading `: term`, `: command` macro, `#check "s!"` after non-stx syntax,
        #    and clean standard 1-arg `*At` with no trailing bare string even when `:max` rule is present
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            (repo / "BenignTermAndCmd.lean").write_text(
                "import Lean\n"
                'syntax (name := myPair) "myPair" term "," term : term\n'
                'macro "myCmd" id:ident : command => `(def $id := 1)\n'
                "def f (ref : Lean.Syntax) (msg : Lean.MessageData) (c : Bool) : Lean.CoreM String := do\n"
                '  if false then throwErrorAt ref if c then "a" else "b"\n'
                "  if false then throwErrorAt ref msg\n"
                '  pure "ok"\n'
                '#check "s!"\n',
                encoding="utf-8",
            )
            (repo / "BenignCleanAtWithMaxRule.lean").write_text(
                "import Lean\n"
                'postfix:max "§" => fun (s : Lean.Syntax) => s\n'
                'def f (ref : Lean.Syntax) : Lean.CoreM Unit := throwErrorAt ref "ok"\n',
                encoding="utf-8",
            )
            res = check_lean_repo(repo)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["findings"], [])


if __name__ == "__main__":
    unittest.main()
