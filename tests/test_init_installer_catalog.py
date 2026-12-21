"""Unit tests for vericrate init, 5-target installer (`add`), and `build-catalog`."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "cli"))

from vericrate_cli.catalog_builder import build_catalog
from vericrate_cli.init_cmd import init_manifest
from vericrate_cli.installer import SUPPORTED_TARGETS, install_pack

from test_pack_checker import _create_clean_pack


class TestInitInstallerAndCatalog(unittest.TestCase):
    def test_init_auto_detects_skill_and_produces_valid_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp) / "my-audit-skill"
            d.mkdir()
            (d / "SKILL.md").write_text(
                "# My Audit Skill\n\nDeterministic workflow to verify audit deliverables.\n",
                encoding="utf-8",
            )
            (d / "LICENSE").write_text("MIT License\nPermission is hereby granted...", encoding="utf-8")
            res = init_manifest(str(d))
            self.assertTrue(res["ok"])
            self.assertEqual(res["schema_errors"], [])
            self.assertEqual(res["manifest"]["id"], "my-audit-skill")
            self.assertEqual(res["manifest"]["license"], "MIT")

    def test_add_mounts_all_five_targets_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src_root = Path(tmp) / "src"
            pack_dir = _create_clean_pack(src_root)
            dest = Path(tmp) / "user-project"
            dest.mkdir()

            for target in SUPPORTED_TARGETS:
                res = install_pack(
                    "demo-safety-pack",
                    target,
                    dest_dir=dest,
                    source_root=src_root,
                )
                self.assertTrue(res["ok"], res)

            self.assertTrue((dest / ".claude" / "skills" / "demo-safety-pack" / "SKILL.md").is_file())
            self.assertTrue((dest / ".cursor" / "rules" / "demo-safety-pack.mdc").is_file())
            self.assertTrue((dest / ".codex" / "skills" / "demo-safety-pack" / "SKILL.md").is_file())
            self.assertTrue((dest / "AGENTS.md").is_file())
            self.assertTrue((dest / ".agents" / "skills" / "demo-safety-pack" / "SKILL.md").is_file())
            self.assertTrue((dest / ".vericrate" / "mcp-config.json").is_file())

            # Re-running codex install must update managed block idempotently (no duplication)
            install_pack("demo-safety-pack", "codex", dest_dir=dest, source_root=src_root)
            agents_text = (dest / "AGENTS.md").read_text(encoding="utf-8")
            self.assertEqual(agents_text.count("<!-- vericrate:start:demo-safety-pack -->"), 1)

    def test_add_refuses_gated_pack_without_token(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src_root = Path(tmp) / "src"
            pack_dir = _create_clean_pack(src_root)
            mpath = pack_dir / "vericrate.json"
            m = json.loads(mpath.read_text(encoding="utf-8"))
            m["payload"]["gated"] = True
            mpath.write_text(json.dumps(m, indent=2), encoding="utf-8")
            with self.assertRaises(PermissionError):
                install_pack("demo-safety-pack", "claude", dest_dir=Path(tmp), source_root=src_root)

    def test_build_catalog_generates_json_badges_llms_and_sitemap(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_repo = Path(tmp) / "repo"
            packs_dir = fake_repo / "packs"
            _create_clean_pack(packs_dir)
            out_dir = fake_repo / "public"

            res = build_catalog(
                fake_repo,
                out_dir=out_dir,
                schema_path=ROOT / "schemas" / "verified-item.schema.json",
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["counts"]["library"], 1)
            self.assertTrue((out_dir / "catalog.json").is_file())
            self.assertTrue((out_dir / "llms.txt").is_file())
            self.assertTrue((out_dir / "sitemap.xml").is_file())
            self.assertTrue((out_dir / ".well-known" / "vericrate.json").is_file())
            self.assertTrue((out_dir / "badge" / "demo-safety-pack.svg").is_file())
            self.assertTrue((out_dir / "receipts" / "demo-safety-pack.json").is_file())
            svg = (out_dir / "badge" / "demo-safety-pack.svg").read_text(encoding="utf-8")
            self.assertIn("<svg", svg)
            self.assertIn("Tier 1 Verified", svg)


if __name__ == "__main__":
    unittest.main()
