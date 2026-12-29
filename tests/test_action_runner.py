"""Unit tests for the reusable 3-in-1 GitHub Action runner (`vericrate_cli.action_runner`)."""

from __future__ import annotations

import hashlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "cli"))

from vericrate_cli.action_runner import _escape_md_cell, _escape_md_code, render_step_summary, run_action
from vericrate_cli.yaml_lite import parse_yaml_lite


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

    def test_semantic_dry_run_and_lean_kernel_action_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "gh_output.txt"
            summary_file = Path(tmp) / "gh_summary.md"
            receipt_file = Path(tmp) / "semantic-receipt.json"
            code, outputs, _ = run_action(
                {
                    "INPUT_MODE": "semantic",
                    "INPUT_TARGET": str(ROOT / "packs" / "zero-error-financial-reconciler"),
                    "INPUT_PROVIDER": "openai",
                    "INPUT_DRY_RUN": "true",
                    "INPUT_RECEIPT_OUT": str(receipt_file),
                    "INPUT_FAIL_ON_ERROR": "true",
                    "GITHUB_OUTPUT": str(out_file),
                    "GITHUB_STEP_SUMMARY": str(summary_file),
                }
            )
            self.assertEqual(code, 0)
            self.assertEqual(outputs["ok"], "true")
            self.assertEqual(outputs["tier-reached"], "0")
            self.assertEqual(outputs["receipt-path"], str(receipt_file))
            self.assertTrue(receipt_file.is_file())
            sem_receipt = json.loads(receipt_file.read_text(encoding="utf-8"))
            self.assertEqual(sem_receipt["rubric_version"], "vericrate-open-rubric/1.0")
            self.assertEqual(len(sem_receipt["prompt_sha256"]), 64)
            self.assertEqual(len(sem_receipt["input_sha256"]), 64)
            self.assertIn("Tier 3 Model-Neutral BYOK Semantic Audit", summary_file.read_text(encoding="utf-8"))

            # lean-kernel mode on a directory missing lakefile must fail closed cleanly and still write receipt-out
            lean_repo = Path(tmp) / "lean-no-lake"
            lean_repo.mkdir()
            (lean_repo / "DemoStatement.lean").write_text(
                "import Mathlib.Data.Nat.Basic\ndef DemoStmt : Prop := True\n",
                encoding="utf-8",
            )
            lk_receipt_file = Path(tmp) / "lk-receipt.json"
            code_lk, outputs_lk, _ = run_action(
                {
                    "INPUT_MODE": "lean-kernel",
                    "INPUT_TARGET": str(lean_repo),
                    "INPUT_RECEIPT_OUT": str(lk_receipt_file),
                    "INPUT_FAIL_ON_ERROR": "false",
                    "GITHUB_OUTPUT": str(out_file),
                    "GITHUB_STEP_SUMMARY": str(summary_file),
                }
            )
            self.assertEqual(code_lk, 0)
            self.assertEqual(outputs_lk["ok"], "false")
            self.assertEqual(outputs_lk["tier-reached"], "0")
            self.assertTrue(lk_receipt_file.is_file())
            lk_receipt = json.loads(lk_receipt_file.read_text(encoding="utf-8"))
            self.assertEqual(lk_receipt["receipt_type"], "lean-kernel-tier2")
            self.assertEqual(lk_receipt["attestation"]["compatible_action"], "actions/attest-build-provenance@v2")

    def test_lean_kernel_step_summary_renders_oidc_provenance_and_axioms_table(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_file = Path(tmp) / "gh_output.txt"
            summary_file = Path(tmp) / "gh_summary.md"
            receipt_file = Path(tmp) / "tier2-receipt.json"
            payload_digest = "e" * 64
            commit_sha = "1" * 40

            fake_result = {
                "schema_version": "1.0",
                "receipt_type": "lean-kernel-tier2",
                "ok": True,
                "tier_reached": 2,
                "repo_dir": str(ROOT / "examples" / "lean-tier2-showcase"),
                "commit_sha": commit_sha,
                "toolchain": "leanprover/lean4:v4.36.0",
                "verified_at": "2026-12-22T17:00:00Z",
                "engine_version": "vericrate-cli/0.2.3",
                "allowed_axioms": ["Classical.choice", "Quot.sound", "propext"],
                "checks": {
                    "static_preflight": "pass",
                    "lake_build": "pass",
                    "kernel_check": "pass",
                    "axiom_audit": "pass",
                    "comparator_check": "not_applicable",
                    "oidc_attested": False,
                },
                "axioms_by_theorem": {
                    "Tier2Showcase.sumUpTo_succ": [],
                    "Tier2Showcase.classical_witness": ["propext", "Classical.choice", "Quot.sound"],
                },
                "disallowed_axioms": [],
                "commands": [],
                "metrics": {
                    "theorems_audited": 2,
                    "disallowed_axiom_count": 0,
                    "lean4checker_mode": "unavailable",
                    "comparator_mode": "not_applicable",
                    "src_dirs": ["src"],
                    "audited_modules": ["Tier2Showcase.Proof"],
                },
                "attestation": {
                    "oidc_available": True,
                    "oidc_attested": False,
                    "predicate_type": "https://vericrate.dev/attestations/lean-kernel-v1",
                    "subject_commit_sha": commit_sha,
                    "receipt_digest_sha256": payload_digest,
                    "github_repository": "kpcpark/vericrate",
                    "github_run_id": "99887766",
                    "github_run_attempt": "1",
                    "github_workflow_ref": "kpcpark/vericrate/.github/workflows/tier2-oidc-showcase.yml@refs/heads/main",
                    "compatible_action": "actions/attest-build-provenance@v2",
                },
                "findings": [],
            }

            with mock.patch("vericrate_cli.action_runner.check_lean_kernel", return_value=fake_result):
                code, outputs, _ = run_action(
                    {
                        "INPUT_MODE": "lean-kernel",
                        "INPUT_TARGET": "examples/lean-tier2-showcase",
                        "INPUT_RECEIPT_OUT": str(receipt_file),
                        "INPUT_FAIL_ON_ERROR": "true",
                        "GITHUB_OUTPUT": str(out_file),
                        "GITHUB_STEP_SUMMARY": str(summary_file),
                    }
                )

            self.assertEqual(code, 0)
            self.assertEqual(outputs["ok"], "true")
            self.assertEqual(outputs["tier-reached"], "2")
            self.assertEqual(outputs["receipt-path"], str(receipt_file))
            self.assertEqual(outputs["receipt-digest-sha256"], payload_digest)
            expected_file_sha = hashlib.sha256(receipt_file.read_bytes()).hexdigest()
            self.assertEqual(outputs["receipt-file-sha256"], expected_file_sha)

            written = _parse_github_output(out_file.read_text(encoding="utf-8"))
            self.assertEqual(written["receipt-file-sha256"], expected_file_sha)
            self.assertEqual(written["receipt-digest-sha256"], payload_digest)

            summary = summary_file.read_text(encoding="utf-8")
            self.assertIn("### Tier 2 Lean 4 Kernel & OIDC Verification", summary)
            self.assertIn("### Audited Theorems & Standard Axioms", summary)
            self.assertIn("Tier2Showcase.sumUpTo_succ", summary)
            self.assertIn("*(none — pure kernel term)*", summary)
            self.assertIn("✅ standard", summary)
            self.assertIn("`Tier2Showcase.Proof`", summary)
            self.assertIn("### GitHub OIDC Provenance Summary", summary)
            self.assertIn("ready (attest next with actions/attest-build-provenance@v2)", summary)
            self.assertIn("https://vericrate.dev/attestations/lean-kernel-v1", summary)
            self.assertIn(payload_digest, summary)
            self.assertIn(expected_file_sha, summary)
            self.assertIn("99887766 (attempt 1)", summary)
            self.assertIn(
                "gh attestation verify tier2-receipt.json --repo kpcpark/vericrate "
                "--signer-workflow kpcpark/vericrate/.github/workflows/tier2-oidc-showcase.yml "
                "--predicate-type https://slsa.dev/provenance/v1",
                summary,
            )
            self.assertNotIn("--deny-self-hosted-runners", summary)

    def test_lean_kernel_step_summary_renders_disallowed_axioms_and_omits_verify_cmd_on_failure(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            summary_file = Path(tmp) / "gh_summary.md"
            fake_fail = {
                "schema_version": "1.0",
                "receipt_type": "lean-kernel-tier2",
                "ok": False,
                "tier_reached": 0,
                "repo_dir": "/tmp/bad-lean",
                "commit_sha": "2" * 40,
                "toolchain": "leanprover/lean4:v4.36.0",
                "verified_at": "2026-12-22T17:00:00Z",
                "engine_version": "vericrate-cli/0.2.3",
                "allowed_axioms": ["Classical.choice", "Quot.sound", "propext"],
                "checks": {
                    "static_preflight": "pass",
                    "lake_build": "pass",
                    "kernel_check": "fail",
                    "axiom_audit": "fail",
                    "comparator_check": "not_applicable",
                    "oidc_attested": False,
                },
                "axioms_by_theorem": {
                    "Bad.leaky_thm": ["propext", "sorryAx"],
                },
                "disallowed_axioms": [{"theorem": "Bad.leaky_thm", "axiom": "sorryAx"}],
                "commands": [],
                "metrics": {
                    "theorems_audited": 1,
                    "disallowed_axiom_count": 1,
                    "lean4checker_mode": "unavailable",
                    "comparator_mode": "not_applicable",
                    "src_dirs": ["."],
                    "audited_modules": ["Bad"],
                },
                "attestation": {
                    "oidc_available": True,
                    "oidc_attested": False,
                    "predicate_type": "https://vericrate.dev/attestations/lean-kernel-v1",
                    "subject_commit_sha": "2" * 40,
                    "receipt_digest_sha256": "f" * 64,
                    "github_repository": "kpcpark/vericrate",
                    "github_run_id": "111",
                    "github_run_attempt": "1",
                    "github_workflow_ref": "kpcpark/vericrate/.github/workflows/tier2-oidc-showcase.yml@refs/heads/main",
                    "compatible_action": "actions/attest-build-provenance@v2",
                },
                "findings": [
                    {
                        "severity": "error",
                        "code": "disallowed_axiom",
                        "file": ".",
                        "line": 1,
                        "message": "Theorem 'Bad.leaky_thm' depends on non-standard axiom 'sorryAx'",
                    }
                ],
            }

            with mock.patch("vericrate_cli.action_runner.check_lean_kernel", return_value=fake_fail):
                code, outputs, _ = run_action(
                    {
                        "INPUT_MODE": "lean-kernel",
                        "INPUT_TARGET": "/tmp/bad-lean",
                        "INPUT_FAIL_ON_ERROR": "false",
                        "GITHUB_STEP_SUMMARY": str(summary_file),
                    }
                )

            self.assertEqual(code, 0)
            self.assertEqual(outputs["ok"], "false")
            summary = summary_file.read_text(encoding="utf-8")
            self.assertIn("❌ disallowed (sorryAx)", summary)
            self.assertIn("not_eligible (verification failed)", summary)
            self.assertNotIn("gh attestation verify", summary)

    def test_lean_kernel_step_summary_blocks_cli_flag_injection_and_surfaces_disallowed_axioms_first(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            summary_file = Path(tmp) / "gh_summary.md"
            many_axioms = {f"Mod.thm_{i:02d}": [] for i in range(32)}
            many_axioms["Mod.thm_31"] = ["sorryAx"]
            fake_result = {
                "schema_version": "1.0",
                "receipt_type": "lean-kernel-tier2",
                "ok": True,
                "tier_reached": 2,
                "repo_dir": "/tmp/demo",
                "commit_sha": "3" * 40,
                "toolchain": "leanprover/lean4:v4.36.0",
                "verified_at": "2026-12-22T17:00:00Z",
                "engine_version": "vericrate-cli/0.2.3",
                "allowed_axioms": ["Classical.choice", "Quot.sound", "propext"],
                "checks": {
                    "static_preflight": "pass",
                    "lake_build": "pass",
                    "kernel_check": "pass",
                    "axiom_audit": "pass",
                    "comparator_check": "not_applicable",
                    "oidc_attested": False,
                },
                "axioms_by_theorem": many_axioms,
                "disallowed_axioms": [{"theorem": "Mod.thm_31", "axiom": "sorryAx"}],
                "commands": [],
                "metrics": {
                    "theorems_audited": 32,
                    "disallowed_axiom_count": 1,
                    "lean4checker_mode": "unavailable",
                    "comparator_mode": "not_applicable",
                    "src_dirs": ["src"],
                    "audited_modules": ["Mod"],
                },
                "attestation": {
                    "oidc_available": True,
                    "oidc_attested": False,
                    "predicate_type": "https://vericrate.dev/attestations/lean-kernel-v1",
                    "subject_commit_sha": "3" * 40,
                    "receipt_digest_sha256": "a" * 64,
                    "github_repository": "--malicious-flag",
                    "github_workflow_ref": "--evil/.github/workflows/ci.yml@refs/heads/main",
                    "compatible_action": "actions/attest-build-provenance@v2",
                },
                "findings": [],
            }

            with mock.patch("vericrate_cli.action_runner.check_lean_kernel", return_value=fake_result):
                code, _, _ = run_action(
                    {
                        "INPUT_MODE": "lean-kernel",
                        "INPUT_TARGET": "/tmp/demo",
                        "INPUT_RECEIPT_OUT": str(Path(tmp) / "-flag.json"),
                        "INPUT_FAIL_ON_ERROR": "true",
                        "GITHUB_STEP_SUMMARY": str(summary_file),
                    }
                )

            self.assertEqual(code, 0)
            summary = summary_file.read_text(encoding="utf-8")
            bash_block = summary.split("```bash\n", 1)[1].split("\n```", 1)[0]
            self.assertEqual(
                bash_block,
                "gh attestation verify tier2-lean-kernel-receipt.json --repo <owner/repo> "
                "--predicate-type https://slsa.dev/provenance/v1",
            )
            self.assertNotIn("--malicious-flag", bash_block)
            self.assertNotIn("-flag.json", bash_block)
            self.assertNotIn("--signer-workflow", bash_block)
            table_section = summary.split("### Audited Theorems & Standard Axioms", 1)[1].split(
                "### GitHub OIDC Provenance Summary", 1
            )[0]
            self.assertIn("`Mod.thm_31`", table_section)
            self.assertIn("❌ disallowed (sorryAx)", table_section)
            self.assertIn("(+2 more theorem(s))", table_section)

    def test_step_summary_neutralizes_markdown_html_and_code_span_breakout(self) -> None:
        self.assertEqual(
            _escape_md_cell('<img src=x onerror=alert(1)> [click](http://evil) | `x` & \u202e\x1b'),
            r"&lt;img src=x onerror=alert(1)&gt; \[click\](http://evil) \| \`x\` &amp; ",
        )
        self.assertEqual(_escape_md_code("a`b"), "``a`b``")
        self.assertEqual(_escape_md_code("`a|b`"), r"`` `a\|b` ``")

        hostile_result = {
            "ok": False,
            "tier_reached": 0,
            "bundle_sha256": "abc`|<script>alert(1)</script>`def",
            "toolchain": "lean`4`<img src=x>",
            "engine_version": "vericrate-cli/0.2.3",
            "verified_at": "2026-12-22T17:00:00Z",
            "allowed_axioms": ["propext"],
            "checks": {
                "static_preflight": "fail",
                "lake_build": "not_applicable",
                "kernel_check": "fail",
                "axiom_audit": "fail",
                "comparator_check": "not_applicable",
                "oidc_attested": False,
            },
            "axioms_by_theorem": {
                "Mod.`evil`": ["`<script>`|bad[link](http://evil)"],
            },
            "metrics": {
                "theorems_audited": 1,
                "src_dirs": ["src`|<svg onload=1>`"],
                "audited_modules": ["Mod"],
            },
            "attestation": {
                "oidc_available": False,
                "oidc_attested": False,
            },
            "findings": [
                {
                    "severity": "error",
                    "file": "a`|<script>`b.lean",
                    "line": 1,
                    "code": "bad`code",
                    "message": "Injected ```\n</details><script>alert(1)</script> [x](y) \u202e",
                }
            ],
            "error": "<script>boom()</script> [bad](https://evil.invalid)",
        }

        summary = render_step_summary(
            "lean-kernel",
            "target`|<script>`",
            hostile_result,
            0,
            receipt_path="out`path.json",
            receipt_file_sha256="sha`256",
        )
        # Split before the fenced JSON details block to inspect rendered Markdown cells & blockquotes
        md_body, json_section = summary.split("<details>", 1)
        self.assertNotIn("\u202e", md_body)
        self.assertIn("&lt;script&gt;boom()&lt;/script&gt;", md_body)
        self.assertIn(r"\[bad\](https://evil.invalid)", md_body)
        self.assertIn("``abc`\\|<script>alert(1)</script>`def``", md_body)
        self.assertIn("`` src`\\|<svg onload=1>` ``", md_body)
        self.assertIn("``a`\\|<script>`b.lean:1``", md_body)
        self.assertIn(r"❌ disallowed (\`&lt;script&gt;\`\|bad\[link\](http://evil))", md_body)
        # JSON section must use a fence strictly longer than the triple backticks inside pretty_json
        self.assertIn("````json\n", json_section)
        self.assertIn("\n````\n", json_section)
        # Raw Bidi controls must not appear anywhere in the summary (including inside the JSON block)
        self.assertNotIn("\u202e", summary)
        self.assertIn("\\u202e", json_section)
        # Backslash-escaped link & pipe payloads must not break out of GFM cells or code spans
        self.assertEqual(_escape_md_cell(r"\[click\](https://evil.invalid)"), r"\\\[click\\\](https://evil.invalid)")
        self.assertEqual(_escape_md_cell(r"a\|b"), r"a\\\|b")
        self.assertEqual(_escape_md_code(r"a\|b"), r"`a\\\|b`")
        self.assertEqual(_escape_md_code(r"a\\|b"), r"`a\\\|b`")

    def test_step_summary_gates_gh_attestation_verify_on_oidc_and_receipt_path(self) -> None:
        base_ok = {
            "ok": True,
            "tier_reached": 2,
            "commit_sha": "1" * 40,
            "checks": {"static_preflight": "pass", "lake_build": "pass", "kernel_check": "pass", "axiom_audit": "pass"},
            "axioms_by_theorem": {"M.t": []},
            "metrics": {"theorems_audited": 1},
            "attestation": {
                "oidc_available": False,
                "oidc_attested": False,
                "github_repository": "kpcpark/vericrate",
            },
            "findings": [],
        }
        # OIDC unavailable -> omit verify command even when receipt_path is given
        md_no_oidc = render_step_summary("lean-kernel", ".", base_ok, 2, receipt_path="receipt.json")
        self.assertNotIn("gh attestation verify", md_no_oidc)

        # OIDC available but no receipt_path -> omit verify command
        ok_with_oidc = dict(base_ok)
        ok_with_oidc["attestation"] = dict(base_ok["attestation"], oidc_available=True)
        md_no_path = render_step_summary("lean-kernel", ".", ok_with_oidc, 2, receipt_path="")
        self.assertNotIn("gh attestation verify", md_no_path)

    def test_lean_kernel_action_forwards_theorems_and_skip_flags(self) -> None:
        fake_res = {
            "ok": True,
            "tier_reached": 2,
            "toolchain_sha256": "b" * 64,
            "checks": {"static_preflight": "pass", "lake_build": "pass", "kernel_check": "pass", "axiom_audit": "pass"},
            "axioms_by_theorem": {"Demo.a": [], "Demo.b": []},
            "metrics": {"theorems_audited": 2},
            "attestation": {
                "oidc_available": False,
                "oidc_attested": False,
                "receipt_digest_sha256": "a" * 64,
                "toolchain_sha256": "b" * 64,
                "bound_receipt_digest_sha256": "c" * 64,
            },
            "findings": [],
        }
        with mock.patch("vericrate_cli.action_runner.check_lean_kernel", return_value=fake_res) as mocked:
            code, outputs, _ = run_action(
                {
                    "INPUT_MODE": "lean-kernel",
                    "INPUT_TARGET": "examples/lean-tier2-showcase",
                    "INPUT_THEOREMS": " Demo.a , , Demo.b ",
                    "INPUT_SKIP_LEAN4CHECKER": "true",
                    "INPUT_SKIP_COMPARATOR": "true",
                    "INPUT_FAIL_ON_ERROR": "true",
                }
            )
        self.assertEqual(code, 0)
        self.assertEqual(outputs["ok"], "true")
        self.assertEqual(outputs["toolchain-sha256"], "b" * 64)
        self.assertEqual(outputs["bound-receipt-digest-sha256"], "c" * 64)
        mocked.assert_called_once()
        _, kwargs = mocked.call_args
        self.assertEqual(kwargs["target_theorems"], ["Demo.a", "Demo.b"])
        self.assertFalse(kwargs["use_lean4checker"])
        self.assertFalse(kwargs["require_lean4checker"])
        self.assertFalse(kwargs["use_comparator"])

        with mock.patch("vericrate_cli.action_runner.check_lean_kernel", return_value=fake_res) as mocked_req:
            code_req, _, _ = run_action(
                {
                    "INPUT_MODE": "lean-kernel",
                    "INPUT_TARGET": "examples/lean-tier2-showcase",
                    "INPUT_REQUIRE_LEAN4CHECKER": "true",
                    "INPUT_FAIL_ON_ERROR": "true",
                }
            )
        self.assertEqual(code_req, 0)
        self.assertTrue(mocked_req.call_args.kwargs["require_lean4checker"])

    def test_action_yml_inputs_and_outputs_match_action_runner_parity(self) -> None:
        action_text = (ROOT / "action.yml").read_text(encoding="utf-8")
        action_doc = parse_yaml_lite(action_text)
        inputs = action_doc["inputs"]
        outputs_decl = action_doc["outputs"]
        runner_src = (ROOT / "packages" / "cli" / "vericrate_cli" / "action_runner.py").read_text(
            encoding="utf-8"
        )

        # Every declared input in action.yml must be passed as INPUT_<NAME> in action.yml and read in action_runner.py
        for inp_name in inputs:
            env_key = "INPUT_" + inp_name.upper().replace("-", "_")
            self.assertIn(f"{env_key}:", action_text, f"action.yml must map input {inp_name!r} to {env_key}")
            self.assertIn(f'"{env_key}"', runner_src, f"action_runner.py must read {env_key}")

        # Every declared output in action.yml must be emitted by run_action()
        _, emitted_outputs, _ = run_action(
            {
                "INPUT_MODE": "unknown-mode",
                "INPUT_TARGET": ".",
                "INPUT_FAIL_ON_ERROR": "false",
            }
        )
        self.assertEqual(set(outputs_decl.keys()), set(emitted_outputs.keys()))

    def test_lean_kernel_action_forwards_require_comparator_and_renders_comparator_summary(self) -> None:
        fake_pass = {
            "ok": True,
            "tier_reached": 2,
            "toolchain_sha256": "b" * 64,
            "checks": {
                "static_preflight": "pass",
                "lake_build": "pass",
                "kernel_check": "pass",
                "axiom_audit": "pass",
                "comparator_check": "pass",
                "oidc_attested": False,
            },
            "axioms_by_theorem": {"Demo.spec_thm": ["propext"]},
            "metrics": {
                "theorems_audited": 1,
                "lean4checker_mode": "lake-env-leanchecker-export",
                "comparator_mode": "lake-comparator",
                "require_comparator": True,
                "comparator_source": "comparator.json",
                "comparator_config_present": True,
            },
            "attestation": {
                "oidc_available": False,
                "oidc_attested": False,
                "receipt_digest_sha256": "a" * 64,
                "toolchain_sha256": "b" * 64,
                "bound_receipt_digest_sha256": "c" * 64,
            },
            "findings": [],
        }
        with mock.patch("vericrate_cli.action_runner.check_lean_kernel", return_value=fake_pass) as mocked_cmp:
            code, outputs, summary_md = run_action(
                {
                    "INPUT_MODE": "lean-kernel",
                    "INPUT_TARGET": "examples/lean-tier2-showcase",
                    "INPUT_REQUIRE_COMPARATOR": "true",
                    "INPUT_FAIL_ON_ERROR": "true",
                }
            )
        self.assertEqual(code, 0)
        self.assertEqual(outputs["ok"], "true")
        self.assertTrue(mocked_cmp.call_args.kwargs["require_comparator"])
        self.assertIn(
            "| Challenge / Solution Comparator | `pass` (`lake-comparator`, required=`True`, source=`comparator.json`) |",
            summary_md,
        )

        # Structural fallback (require_comparator=False) renders explicitly as structural_fallback, never pass
        fake_fb = {
            **fake_pass,
            "checks": {**fake_pass["checks"], "comparator_check": "structural_fallback"},
            "metrics": {**fake_pass["metrics"], "comparator_mode": "structural-fallback", "require_comparator": False},
        }
        with mock.patch("vericrate_cli.action_runner.check_lean_kernel", return_value=fake_fb) as mocked_fb:
            code_fb, outputs_fb, summary_fb = run_action(
                {
                    "INPUT_MODE": "lean-kernel",
                    "INPUT_TARGET": "examples/lean-tier2-showcase",
                    "INPUT_REQUIRE_COMPARATOR": "false",
                    "INPUT_FAIL_ON_ERROR": "true",
                }
            )
        self.assertEqual(code_fb, 0)
        self.assertEqual(outputs_fb["ok"], "true")
        self.assertFalse(mocked_fb.call_args.kwargs["require_comparator"])
        self.assertIn(
            "| Challenge / Solution Comparator | `structural_fallback` (`structural-fallback`, required=`False`, source=`comparator.json`) |",
            summary_fb,
        )

        # Comparator-narrowed permitted_axioms failure renders Policy as disallowed (never standard) and sorts first
        fake_narrow = {
            **fake_pass,
            "ok": False,
            "tier_reached": 0,
            "checks": {**fake_pass["checks"], "axiom_audit": "fail", "kernel_check": "fail"},
            "allowed_axioms": ["Classical.choice", "Quot.sound", "propext"],
            "axioms_by_theorem": {
                "Demo.ok_thm": ["propext"],
                "Demo.spec_thm": ["propext", "Classical.choice"],
            },
            "disallowed_axioms": [{"theorem": "Demo.spec_thm", "axiom": "Classical.choice"}],
        }
        narrow_md = render_step_summary("lean-kernel", "examples/lean-tier2-showcase", fake_narrow, 0)
        self.assertIn("| `Demo.spec_thm` | `propext`, `Classical.choice` | ❌ disallowed (Classical.choice) |", narrow_md)
        self.assertIn("| `Demo.ok_thm` | `propext` | ✅ standard |", narrow_md)
        self.assertLess(narrow_md.index("`Demo.spec_thm`"), narrow_md.index("`Demo.ok_thm`"))

        # Explicit empty allowed_axioms=[] is honored (never silently replaced with ALLOWED_STANDARD_AXIOMS)
        fake_zero_allowed = {
            **fake_narrow,
            "allowed_axioms": [],
            "axioms_by_theorem": {"Demo.spec_thm": ["propext"]},
            "disallowed_axioms": [],
        }
        zero_md = render_step_summary("lean-kernel", "examples/lean-tier2-showcase", fake_zero_allowed, 0)
        self.assertIn("| `Demo.spec_thm` | `propext` | ❌ disallowed (propext) |", zero_md)

    def test_five_mode_meta_descriptions_and_wanted_pack_input_prefill_template(self) -> None:
        action_text = (ROOT / "action.yml").read_text(encoding="utf-8")
        lines = action_text.splitlines()
        # Preserve Marketplace slug on line 1 while aligning description on line 3 to 5-mode
        self.assertEqual(lines[0], 'name: "VeriCrate 3-in-1 Pre-Flight Gate"')
        desc_line = next(line for line in lines if line.startswith("description:"))
        desc = desc_line.split(":", 1)[1].strip().strip('"').strip("'")
        self.assertIn("5-mode", desc)
        self.assertLess(len(desc), 125)

        pkg_json = json.loads((ROOT / "packages" / "cli" / "package.json").read_text(encoding="utf-8"))
        self.assertIn("5-mode", pkg_json["description"])
        self.assertNotIn("3-in-1", pkg_json["description"])

        pyproject_text = (ROOT / "packages" / "cli" / "pyproject.toml").read_text(encoding="utf-8")
        self.assertIn("5-mode", pyproject_text)
        self.assertNotIn("3-in-1", pyproject_text)

        # wanted-pack-request.yml uses URL-prefillable `type: input` (no `dropdown` / `options:` on action_type & track)
        wanted_yml = (ROOT / ".github" / "ISSUE_TEMPLATE" / "wanted-pack-request.yml").read_text(encoding="utf-8")
        self.assertNotIn("type: dropdown", wanted_yml)
        self.assertIn("id: action_type", wanted_yml)
        self.assertIn("id: track", wanted_yml)
        # Ensure `options:` is only present under checkboxes (`targets`), not under input blocks
        blocks = wanted_yml.split("\n  - type: ")
        for blk in blocks[1:]:
            if "id: action_type" in blk or "id: track" in blk:
                self.assertTrue(blk.startswith("input\n"), blk)
                self.assertNotIn("options:", blk)

    def test_lean_kernel_step_summary_renders_and_escapes_runtime_versions(self) -> None:
        base_res = {
            "ok": True,
            "tier_reached": 2,
            "toolchain_sha256": "b" * 64,
            "toolchain_binding": {
                "schema_version": "1.0",
                "toolchain": "leanprover/lean4:v4.36.0",
                "toolchain_sha256": "b" * 64,
                "files": {},
                "runtime_versions": {
                    "lean": "Lean (version 4.36.0, x86_64-unknown-linux-gnu)",
                    "lake": "Lake version 5.0.0 (Lean version 4.36.0)",
                    "leanexport_meta": {"format": {"version": "3.2.0"}},
                    "leanchecker": {
                        "mode": "lake-env-leanchecker-export",
                        "lean_version": "Lean (version 4.36.0, x86_64-unknown-linux-gnu)",
                    },
                },
            },
            "checks": {
                "static_preflight": "pass",
                "lake_build": "pass",
                "kernel_check": "pass",
                "axiom_audit": "pass",
                "comparator_check": "not_applicable",
                "oidc_attested": False,
            },
            "axioms_by_theorem": {"Demo.thm": ["propext"]},
            "metrics": {"theorems_audited": 1, "lean4checker_mode": "lake-env-leanchecker-export"},
            "attestation": {
                "oidc_available": False,
                "oidc_attested": False,
                "receipt_digest_sha256": "a" * 64,
                "toolchain_sha256": "b" * 64,
                "bound_receipt_digest_sha256": "c" * 64,
            },
            "findings": [],
        }
        md = render_step_summary("lean-kernel", "examples/lean-tier2-showcase", base_res, 0)
        self.assertIn("| **Runtime Versions** |", md)
        self.assertIn("lean=`Lean (version 4.36.0, x86_64-unknown-linux-gnu)`", md)
        self.assertIn("lake=`Lake version 5.0.0 (Lean version 4.36.0)`", md)
        self.assertIn("leanchecker=`lake-env-leanchecker-export`", md)
        self.assertIn("leanexport_format=`3.2.0`", md)

        # Adversarial markdown injection (pipes, backticks, newlines, VT/FF/NEL, U+2028/U+2029, bidi, hidden-only) stays safely on one row
        evil_res = json.loads(json.dumps(base_res))
        evil_res["toolchain_binding"]["runtime_versions"] = {
            "lean": "Lean `4.36` | <img src=x>\n## Forged\u2028Line2\u2029Line3\x0bVT\x0cFF\x85NEL\u202e",
            "lake": " \u200b \u202e ",
            "leanchecker": {"mode": "mode|pipe`bt"},
            "leanexport_meta": {"custom": "meta|val"},
        }
        evil_md = render_step_summary("lean-kernel", "examples/lean-tier2-showcase", evil_res, 0)
        table_md, details_md = evil_md.split("<details>", 1)
        rv_lines = [line for line in table_md.splitlines() if line.startswith("| **Runtime Versions** |")]
        self.assertEqual(len(rv_lines), 1)
        self.assertNotIn("\u202e", evil_md)
        self.assertNotIn("\u2028", evil_md)
        self.assertNotIn("\u2029", evil_md)
        self.assertNotIn("\x0b", evil_md)
        self.assertNotIn("\x0c", evil_md)
        self.assertNotIn("\x85", evil_md)
        self.assertIn("\\u2028", details_md)
        self.assertIn("\\u2029", details_md)
        self.assertIn("\\u202e", details_md)
        json_block = details_md.split("json\n", 1)[1].rsplit("\n```", 1)[0]
        parsed_details = json.loads(json_block)
        self.assertEqual(parsed_details["toolchain_binding"]["runtime_versions"]["lean"], evil_res["toolchain_binding"]["runtime_versions"]["lean"])
        self.assertNotIn("## Forged", table_md.replace(rv_lines[0], ""))
        self.assertNotIn("Line2", table_md.replace(rv_lines[0], ""))
        self.assertNotIn("lake=", rv_lines[0])
        self.assertIn("\\|", rv_lines[0])
        self.assertIn("``Lean `4.36` \\| <img src=x> ## Forged Line2 Line3 VT FF NEL``", rv_lines[0])

        # Legacy receipt without runtime_versions omits the row cleanly
        legacy_res = json.loads(json.dumps(base_res))
        del legacy_res["toolchain_binding"]["runtime_versions"]
        legacy_md = render_step_summary("lean-kernel", "examples/lean-tier2-showcase", legacy_res, 0)
        self.assertNotIn("| **Runtime Versions** |", legacy_md)


if __name__ == "__main__":
    unittest.main()
