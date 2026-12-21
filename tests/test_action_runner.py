"""Unit tests for the reusable 3-in-1 GitHub Action runner (`vericrate_cli.action_runner`)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "cli"))

from vericrate_cli.action_runner import run_action


def _parse_github_output(text: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    lines = text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if "<<" in line:
            key, delim = line.split("<<", 1)
            i += 1
            buf: list[str] = []
            while i < len(lines) and lines[i] != delim:
                buf.append(lines[i])
                i += 1
            parsed[key] = "\n".join(buf)
        elif "=" in line:
            key, val = line.split("=", 1)
            parsed[key] = val
        i += 1
    return parsed


class TestActionRunner(unittest.TestCase):
    def test_pack_mode_passes_and_writes_outputs_and_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "gh_output.txt"
            summary_file = Path(tmp) / "gh_summary.md"
            env = {
                "INPUT_MODE": "pack",
                "INPUT_TARGET": str(ROOT / "packs" / "zero-error-financial-reconciler"),
                "INPUT_FAIL_ON_ERROR": "true",
                "GITHUB_OUTPUT": str(out_file),
                "GITHUB_STEP_SUMMARY": str(summary_file),
            }
            code, outputs, _ = run_action(env)
            self.assertEqual(code, 0)
            self.assertEqual(outputs["ok"], "true")
            self.assertEqual(outputs["tier-reached"], "1")
            self.assertEqual(len(outputs["bundle-sha256"]), 64)

            written = _parse_github_output(out_file.read_text(encoding="utf-8"))
            self.assertEqual(written["ok"], "true")
            self.assertEqual(written["tier-reached"], "1")
            self.assertEqual(written["bundle-sha256"], outputs["bundle-sha256"])
            receipt = json.loads(written["receipt-json"])
            self.assertTrue(receipt["ok"])
            self.assertEqual(receipt["id"], "zero-error-financial-reconciler")

            summary = summary_file.read_text(encoding="utf-8")
            self.assertIn("VeriCrate 3-in-1 Pre-Flight Gate — PASS", summary)
            self.assertIn("zero-error-financial-reconciler", summary)
            self.assertIn(outputs["bundle-sha256"], summary)

    def test_lean_mode_clean_fixture_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "lean-fixture"
            repo.mkdir()
            (repo / "DemoStatement.lean").write_text(
                "import Mathlib.Data.Nat.Basic\ndef DemoStmt : Prop := ∀ n : Nat, n = n\n",
                encoding="utf-8",
            )
            (repo / "DemoProof.lean").write_text(
                "import DemoStatement\ntheorem demo : DemoStmt := by intro n; rfl\n",
                encoding="utf-8",
            )
            out_file = Path(tmp) / "gh_output.txt"
            summary_file = Path(tmp) / "gh_summary.md"
            code, outputs, _ = run_action(
                {
                    "INPUT_MODE": "lean",
                    "INPUT_TARGET": str(repo),
                    "INPUT_FAIL_ON_ERROR": "true",
                    "GITHUB_OUTPUT": str(out_file),
                    "GITHUB_STEP_SUMMARY": str(summary_file),
                }
            )
            self.assertEqual(code, 0)
            self.assertEqual(outputs["ok"], "true")
            self.assertEqual(outputs["tier-reached"], "1")
            self.assertEqual(outputs["bundle-sha256"], "")
            receipt = json.loads(outputs["receipt-json"])
            self.assertEqual(receipt["metrics"]["sorry_count"], 0)
            self.assertIn("Static Lean 4 / Palomar Pre-Flight Metrics", summary_file.read_text(encoding="utf-8"))

    def test_citations_mode_offline_and_fail_on_error_false(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "brief.md"
            doc.write_text("See arXiv:2501.00001 and DOI 10.5281/zenodo.1234567.\n", encoding="utf-8")
            out_file = Path(tmp) / "gh_output.txt"
            summary_file = Path(tmp) / "gh_summary.md"
            code, outputs, _ = run_action(
                {
                    "INPUT_MODE": "citations",
                    "INPUT_TARGET": str(doc),
                    "INPUT_SCOPE_TERMS": "formal,verification",
                    "INPUT_OFFLINE": "true",
                    "INPUT_FAIL_ON_ERROR": "true",
                    "GITHUB_OUTPUT": str(out_file),
                    "GITHUB_STEP_SUMMARY": str(summary_file),
                }
            )
            self.assertEqual(code, 0)
            self.assertEqual(outputs["ok"], "true")
            receipt = json.loads(outputs["receipt-json"])
            self.assertEqual(receipt["total_extracted"], 2)

            # Invalid mode with fail-on-error=false must exit 0 while reporting ok=false
            code2, outputs2, _ = run_action(
                {
                    "INPUT_MODE": "unknown-mode",
                    "INPUT_TARGET": ".",
                    "INPUT_FAIL_ON_ERROR": "false",
                }
            )
            self.assertEqual(code2, 0)
            self.assertEqual(outputs2["ok"], "false")
            self.assertEqual(outputs2["tier-reached"], "0")

            # Same invalid mode with fail-on-error=true must exit 1
            code3, _, _ = run_action(
                {
                    "INPUT_MODE": "unknown-mode",
                    "INPUT_TARGET": ".",
                    "INPUT_FAIL_ON_ERROR": "true",
                }
            )
            self.assertEqual(code3, 1)

    def test_action_yml_marketplace_description_under_125_chars(self) -> None:
        text = (ROOT / "action.yml").read_text(encoding="utf-8")
        desc_line = next(line for line in text.splitlines() if line.startswith("description:"))
        desc = desc_line.split(":", 1)[1].strip().strip('"').strip("'")
        self.assertLess(len(desc), 125, f"action.yml description too long ({len(desc)} chars): {desc}")


if __name__ == "__main__":
    unittest.main()
