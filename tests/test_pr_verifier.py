"""Unit tests for PR submission verifier (`vericrate_cli.pr_verifier`) & workflow security."""

from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
ROOT = TESTS_DIR.parent
for _p in (str(TESTS_DIR), str(ROOT / "packages" / "cli")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from vericrate_cli.hashing import compute_bundle_sha256, compute_record_sha256
from vericrate_cli.pr_verifier import render_pr_summary_markdown, verify_pr_submissions

from test_pack_checker import _create_clean_pack


def _copy_sample_registry(dest_registry: Path, slug: str = "demo-formal-spec") -> Path:
    src = ROOT / "registry" / "big-descents-real-rooted.json"
    data = json.loads(src.read_text(encoding="utf-8"))
    data["id"] = slug
    data["bundle_sha256"] = compute_record_sha256(data)
    out = dest_registry / f"{slug}.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    return out


class TestPrSubmissionVerifier(unittest.TestCase):
    def test_verifies_changed_pack_and_registry_and_renders_summary(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            shutil.copytree(ROOT / "schemas", repo / "schemas")
            _create_clean_pack(repo / "packs")
            _copy_sample_registry(repo / "registry", slug="demo-formal-spec")

            report = verify_pr_submissions(
                repo,
                [
                    "packs/demo-safety-pack/SKILL.md",
                    "registry/demo-formal-spec.json",
                ],
            )
            self.assertTrue(report["ok"], report)
            self.assertEqual(report["checked_packs"], 1)
            self.assertEqual(report["checked_registry"], 1)

            md = render_pr_summary_markdown(report)
            self.assertIn("VeriCrate PR Submission Verification — PASS", md)
            self.assertIn("`demo-safety-pack`", md)
            self.assertIn("`demo-formal-spec`", md)

    def test_blocks_duplicate_id_and_tampered_registry_hash(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            shutil.copytree(ROOT / "schemas", repo / "schemas")
            _create_clean_pack(repo / "packs")
            # Duplicate ID collision between packs/demo-safety-pack and registry/demo-safety-pack.json
            reg_path = _copy_sample_registry(repo / "registry", slug="demo-safety-pack")
            # Also tamper registry bundle_sha256
            reg_data = json.loads(reg_path.read_text(encoding="utf-8"))
            reg_data["bundle_sha256"] = "0" * 64
            reg_path.write_text(json.dumps(reg_data, indent=2) + "\n", encoding="utf-8")

            report = verify_pr_submissions(
                repo,
                [
                    "packs/demo-safety-pack/vericrate.json",
                    "registry/demo-safety-pack.json",
                ],
            )
            self.assertFalse(report["ok"])
            self.assertTrue(report["global_errors"])
            all_codes = {
                f["code"] for rec in report["records"] for f in rec.get("findings", [])
            }
            self.assertIn("duplicate_id", all_codes)
            self.assertIn("record_sha256_mismatch", all_codes)

    def test_blocks_duplicate_bundle_sha256_across_packs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            shutil.copytree(ROOT / "schemas", repo / "schemas")
            p1 = _create_clean_pack(repo / "packs")
            p2 = repo / "packs" / "clone-safety-pack"
            shutil.copytree(p1, p2)
            # Change id in p2 but intentionally force duplicate bundle_sha256 to test collision detection
            m2_path = p2 / "vericrate.json"
            m2 = json.loads(m2_path.read_text(encoding="utf-8"))
            m2["id"] = "clone-safety-pack"
            m2["bundle_sha256"] = compute_bundle_sha256(p1)[0]
            m2_path.write_text(json.dumps(m2, indent=2), encoding="utf-8")

            report = verify_pr_submissions(repo, ["packs/clone-safety-pack/vericrate.json"])
            self.assertFalse(report["ok"])
            codes = {f["code"] for rec in report["records"] for f in rec.get("findings", [])}
            self.assertIn("duplicate_bundle_sha256", codes)

    def test_pr_workflow_uses_safe_pull_request_trigger_and_readonly_permissions(self) -> None:
        wf_path = ROOT / ".github" / "workflows" / "pr-submission-verify.yml"
        self.assertTrue(wf_path.is_file())
        text = wf_path.read_text(encoding="utf-8")
        self.assertIn("pull_request:", text)
        self.assertNotIn("pull_request_target", text)
        self.assertIn("contents: read", text)
        self.assertNotIn("pull-requests: write", text)

    def test_multilingual_bcp47_and_bom_pack_passes_pr_verification(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            shutil.copytree(ROOT / "schemas", repo / "schemas")
            pdir = _create_clean_pack(repo / "packs")
            mpath = pdir / "vericrate.json"
            manifest = json.loads(mpath.read_text(encoding="utf-8"))
            manifest["languages"] = ["ko", "ja", "zh-Hans", "de", "ar", "en"]
            manifest["title"] = "다국어 검증 팩 (Multilingual Audit Pack)"
            manifest["summary"] = "한국어·日本語·中文·Deutsch·العربية BCP-47 검증 팩입니다."
            mpath.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            manifest["bundle_sha256"] = compute_bundle_sha256(pdir)[0]
            # Write with UTF-8 BOM to ensure PR verifier handles Windows BOM manifests
            mpath.write_bytes(
                b"\xef\xbb\xbf" + (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
            )

            report = verify_pr_submissions(repo, ["packs/demo-safety-pack/vericrate.json"])
            self.assertTrue(report["ok"], report)
            self.assertEqual(report["checked_packs"], 1)


if __name__ == "__main__":
    unittest.main()
