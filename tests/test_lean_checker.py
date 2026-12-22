"""Unit tests for static Lean 4 / Palomar pre-flight checker (`vericrate check lean`)."""

from __future__ import annotations

import hashlib
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "cli"))

from vericrate_cli.lean_checker import check_lean_repo, strip_lean_comments_and_strings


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


if __name__ == "__main__":
    unittest.main()
