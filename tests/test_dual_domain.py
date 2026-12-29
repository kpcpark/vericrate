from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
CLI_DIR = ROOT / "packages" / "cli"
SCRIPTS_DIR = ROOT / "scripts"
for p in (str(CLI_DIR), str(SCRIPTS_DIR)):
    if p not in sys.path:
        sys.path.insert(0, p)

import rollout_registry_badges as rrb  # noqa: E402
from vericrate_cli import catalog_builder, installer, receipt_store  # noqa: E402


class DualDomainCoexistenceTests(unittest.TestCase):
    def setUp(self) -> None:
        super().setUp()
        self._state_tmp = tempfile.TemporaryDirectory(prefix="vc-test-state-")
        self.addCleanup(self._state_tmp.cleanup)
        state_root = Path(self._state_tmp.name).resolve()
        env_patch = mock.patch.dict(
            os.environ,
            {
                "LOCALAPPDATA": str(state_root / "localappdata"),
                "XDG_STATE_HOME": str(state_root / "xdg-state"),
                "HOME": str(state_root / "home"),
                "USERPROFILE": str(state_root / "home"),
            },
            clear=False,
        )
        env_patch.start()
        self.addCleanup(env_patch.stop)
        os.environ.pop("VERICRATE_CATALOG_STATE_PATH", None)

    def test_official_catalog_and_trusted_gate_url_sets(self) -> None:
        self.assertEqual(catalog_builder.DEFAULT_BASE_URL, "https://vericrate.dev")
        self.assertEqual(catalog_builder.DEFAULT_GATE_URL, "https://gate.vericrate.dev")
        self.assertEqual(installer.DEFAULT_CATALOG_URL, "https://vericrate.dev/catalog.json")
        self.assertEqual(installer.DEFAULT_GATE_URL, "https://gate.vericrate.dev")
        self.assertEqual(
            installer.OFFICIAL_CATALOG_URLS,
            frozenset({"https://vericrate.dev/catalog.json", "https://vericrate.pages.dev/catalog.json"}),
        )
        self.assertEqual(
            installer.TRUSTED_DEFAULT_GATE_URLS,
            frozenset({"https://gate.vericrate.dev", "https://vericrate-gate.kpcpark.workers.dev"}),
        )

    def test_verify_installed_mcp_accepts_legacy_official_url_against_new_official_catalog(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            # Install with legacy pages.dev catalog URL (simulating pre-v0.3.3 install)
            installer.install_pack(
                "zero-error-financial-reconciler",
                target="mcp",
                dest_dir=ws,
                source_root=ROOT,
                catalog_url="https://vericrate.pages.dev/catalog.json",
            )
            # Verify against freshly built catalog (base_url=https://vericrate.dev)
            cat_out = ws / "built-catalog"
            catalog_builder.build_catalog(ROOT, out_dir=cat_out)
            res = receipt_store.verify_installed_drift(
                dest_dir=ws,
                source_root=cat_out / "catalog.json",
            )
            self.assertTrue(res["ok"], res)

            # Tampering mcp-config.json to a non-official host still fails closed!
            mcp_cfg = ws / ".vericrate" / "mcp-config.json"
            tampered = installer.build_mcp_config_snippet(
                "zero-error-financial-reconciler",
                catalog_url="https://evil.example.com/catalog.json",
            )
            mcp_cfg.write_text(json.dumps(tampered, indent=2) + "\n", encoding="utf-8")
            bad = receipt_store.verify_installed_drift(
                dest_dir=ws,
                source_root=cat_out / "catalog.json",
            )
            self.assertFalse(bad["ok"])
            codes = {f["code"] for f in bad["findings"]}
            self.assertIn("rendered_artifact_drift", codes)

    def test_rollout_registry_badges_owner_scope_and_boundary_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            reg_dir = Path(tmp) / "registry"
            reg_dir.mkdir()
            (reg_dir / "foo.json").write_text(
                json.dumps({"id": "foo", "kind": "registry", "repository": {"url": "https://github.com/kpcpark/foo.git/"}}),
                encoding="utf-8",
            )
            (reg_dir / "external-repo.json").write_text(
                json.dumps({"id": "external-repo", "kind": "registry", "repository": {"url": "https://github.com/otherorg/external-repo"}}),
                encoding="utf-8",
            )
            entries = rrb.load_registry_badge_entries(reg_dir, owner="kpcpark")
            self.assertEqual(len(entries), 1)
            self.assertEqual(entries[0]["slug"], "foo")
            self.assertEqual(entries[0]["url"], "https://github.com/kpcpark/foo")
            self.assertIn("https://vericrate.dev/badge/foo.svg", entries[0]["badge_md"])

            # Prefix slug 'foo-bar' must NOT falsely match 'foo'
            readme_other = "# Foo\n[![VeriCrate](https://vericrate.dev/badge/foo-bar.svg)](https://vericrate.dev/registry/foo-bar)\n"
            updated, changed, _ = rrb.insert_badge_into_readme(readme_other, "foo", entries[0]["badge_md"])
            self.assertTrue(changed)
            self.assertIn("https://vericrate.dev/badge/foo.svg", updated)

            # Both vericrate.dev and legacy vericrate.pages.dev badges recognized as already_present
            for host in ("vericrate.dev", "vericrate.pages.dev"):
                existing = f"# Foo\n[![VeriCrate](https://{host}/badge/foo.svg)](https://{host}/registry/foo)\n"
                _, changed_existing, reason = rrb.insert_badge_into_readme(existing, "foo", entries[0]["badge_md"])
                self.assertFalse(changed_existing)
                self.assertEqual(reason, "already_present")

    def test_tier0_pack_checker_blocks_backslash_and_userinfo_url_differentials(self) -> None:
        from vericrate_cli import pack_checker

        perms = {"network": "none", "shell": "sandboxed-verifier-only", "filesystem": "read-only", "secrets_access": False}
        spoof_urls = [
            r"https://evil.com\.vericrate.dev/payload",
            r"https://evil.com\@vericrate.dev/exfil",
            "https://vericrate.dev@evil.invalid/exfil",
            "https://vericrate.dev./catalog.json",
        ]
        for bad_url in spoof_urls:
            text_findings = pack_checker.scan_text_file("SKILL.md", f"# Skill\nFetch {bad_url}\n", perms)
            self.assertTrue(
                any(f["code"] == "undeclared_external_url" for f in text_findings),
                f"scan_text_file failed to block {bad_url!r}: {text_findings}",
            )
            ast_findings = pack_checker.scan_python_ast("verify.py", f'URL = {bad_url!r}\n', perms)
            self.assertTrue(
                any(f["code"] == "ast_undeclared_url" for f in ast_findings),
                f"scan_python_ast failed to block {bad_url!r}: {ast_findings}",
            )

        # All 4 official coexisting origins remain cleanly accepted in Tier 0
        for ok_url in (
            "https://vericrate.dev/catalog.json",
            "https://gate.vericrate.dev/health",
            "https://vericrate.pages.dev/catalog.json",
            "https://vericrate-gate.kpcpark.workers.dev/health",
        ):
            self.assertEqual(pack_checker.scan_text_file("SKILL.md", f"# OK\n{ok_url}\n", perms), [])
            self.assertEqual(pack_checker.scan_python_ast("verify.py", f'URL = {ok_url!r}\n', perms), [])


if __name__ == "__main__":
    unittest.main()
