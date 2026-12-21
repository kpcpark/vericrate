"""Unit & mock-HTTP integration tests for init, 5-target installer (`add`), and `build-catalog`."""

from __future__ import annotations

import functools
import json
import os
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "cli"))

from vericrate_cli.catalog_builder import build_catalog
from vericrate_cli.cli import main as cli_main
from vericrate_cli.hashing import compute_bundle_sha256
from vericrate_cli.init_cmd import init_manifest
from vericrate_cli.installer import SUPPORTED_TARGETS, install_pack

from test_pack_checker import _create_clean_pack


class _QuietStaticHandler(SimpleHTTPRequestHandler):
    def log_message(self, format: str, *args: object) -> None:  # noqa: A002
        pass


def _start_static_server(directory: Path) -> tuple[ThreadingHTTPServer, str]:
    handler = functools.partial(_QuietStaticHandler, directory=str(directory))
    server = ThreadingHTTPServer(("127.0.0.1", 0), handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    return server, f"http://{host}:{port}"


def _start_gate_server(
    bundles: dict[str, dict],
    valid_tokens: dict[str, str],
) -> tuple[ThreadingHTTPServer, str]:
    class GateHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            pass

        def do_GET(self) -> None:  # noqa: N802
            auth = self.headers.get("Authorization", "")
            prefix = "/api/v1/packs/"
            suffix = "/bundle"
            if not (self.path.startswith(prefix) and self.path.endswith(suffix)):
                self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"ok": False, "error": "not_found"}).encode("utf-8"))
                return

            slug = self.path[len(prefix) : -len(suffix)]
            if not auth.startswith("Bearer "):
                self.send_response(401)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"ok": False, "error": "missing_token"}).encode("utf-8"))
                return

            token = auth[len("Bearer ") :].strip()
            if valid_tokens.get(token) != slug:
                self.send_response(403)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"ok": False, "error": "invalid_or_mismatched_token"}).encode("utf-8"))
                return

            bundle = bundles.get(slug)
            if not bundle:
                self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"ok": False, "error": "bundle_not_found"}).encode("utf-8"))
                return

            body = json.dumps(bundle).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(("127.0.0.1", 0), GateHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    return server, f"http://{host}:{port}"


def _create_clean_pack_with_examples(parent: Path, slug: str = "demo-safety-pack", gated: bool = False) -> Path:
    pack_dir = _create_clean_pack(parent)
    if slug != "demo-safety-pack":
        renamed = parent / slug
        pack_dir.rename(renamed)
        pack_dir = renamed

    examples_dir = pack_dir / "examples"
    examples_dir.mkdir(exist_ok=True)
    (examples_dir / "pass_case.json").write_text('{"ok": true, "value": 42}\n', encoding="utf-8")
    (examples_dir / "fail_case.json").write_text('{"ok": false, "value": -1}\n', encoding="utf-8")

    mpath = pack_dir / "vericrate.json"
    manifest = json.loads(mpath.read_text(encoding="utf-8"))
    manifest["id"] = slug
    manifest["payload"]["gated"] = gated
    manifest["payload"]["files"] = [
        "SKILL.md",
        "verify.py",
        "examples/pass_case.json",
        "examples/fail_case.json",
    ]
    if gated:
        manifest["pricing"] = {
            "mode": "mor-paid",
            "price_usd": 29,
            "checkout_url": f"https://polar.sh/vericrate/{slug}",
        }
    mpath.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    sha, _ = compute_bundle_sha256(pack_dir)
    manifest["bundle_sha256"] = sha
    mpath.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return pack_dir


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
            _create_clean_pack(src_root)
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
                self.assertEqual(res["source"], "local")

            self.assertTrue((dest / ".claude" / "skills" / "demo-safety-pack" / "SKILL.md").is_file())
            self.assertTrue((dest / ".cursor" / "rules" / "demo-safety-pack.mdc").is_file())
            self.assertTrue((dest / ".cursor" / "rules" / "demo-safety-pack" / "vericrate.json").is_file())
            self.assertTrue((dest / ".cursor" / "rules" / "demo-safety-pack" / "verify.py").is_file())
            self.assertFalse((dest / ".cursor" / "rules" / "demo-safety-pack-verify.py").exists())
            self.assertTrue((dest / ".codex" / "skills" / "demo-safety-pack" / "SKILL.md").is_file())
            self.assertTrue((dest / "AGENTS.md").is_file())
            self.assertTrue((dest / ".agents" / "skills" / "demo-safety-pack" / "SKILL.md").is_file())
            self.assertTrue((dest / ".vericrate" / "mcp-config.json").is_file())

            cursor_mdc = (dest / ".cursor" / "rules" / "demo-safety-pack.mdc").read_text(encoding="utf-8")
            self.assertIn("python .cursor/rules/demo-safety-pack/verify.py --self-test", cursor_mdc)

            # Re-running codex install must update managed block idempotently (no duplication)
            install_pack("demo-safety-pack", "codex", dest_dir=dest, source_root=src_root)
            agents_text = (dest / "AGENTS.md").read_text(encoding="utf-8")
            self.assertEqual(agents_text.count("<!-- vericrate:start:demo-safety-pack -->"), 1)

    def test_add_all_five_targets_and_execute_installed_verifiers(self) -> None:
        slug = "zero-error-financial-reconciler"
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / "real-user-workspace"
            dest.mkdir()

            for target in SUPPORTED_TARGETS:
                res = install_pack(
                    slug,
                    target,
                    dest_dir=dest,
                    source_root=ROOT / "packs",
                )
                self.assertTrue(res["ok"], res)
                self.assertEqual(res["source"], "local")

            # Verify MCP target config
            mcp_cfg = json.loads((dest / ".vericrate" / "mcp-config.json").read_text(encoding="utf-8"))
            self.assertEqual(mcp_cfg["item"]["id"], slug)
            self.assertIn("vericrate", mcp_cfg["mcpServers"])

            # Verify Cursor .mdc contract + co-located assets directory & guidance
            cursor_mdc_path = dest / ".cursor" / "rules" / f"{slug}.mdc"
            self.assertTrue(cursor_mdc_path.is_file())
            cursor_mdc_text = cursor_mdc_path.read_text(encoding="utf-8")
            self.assertIn(f".cursor/rules/{slug}/verify.py --self-test", cursor_mdc_text)
            self.assertTrue((dest / ".cursor" / "rules" / slug / "vericrate.json").is_file())
            self.assertTrue((dest / ".cursor" / "rules" / slug / "examples" / "pass_ledger.json").is_file())
            self.assertTrue((dest / ".cursor" / "rules" / slug / "examples" / "fail_ledger.json").is_file())

            # Execute installed verify.py --self-test across all 4 filesystem-mounted targets
            verifier_paths = {
                "claude": dest / ".claude" / "skills" / slug / "verify.py",
                "cursor": dest / ".cursor" / "rules" / slug / "verify.py",
                "codex": dest / ".codex" / "skills" / slug / "verify.py",
                "antigravity": dest / ".agents" / "skills" / slug / "verify.py",
            }
            for target_name, verify_py in verifier_paths.items():
                with self.subTest(target=target_name):
                    self.assertTrue(verify_py.is_file(), f"Missing verifier for {target_name}: {verify_py}")
                    proc = subprocess.run(
                        [sys.executable, "-I", str(verify_py), "--self-test"],
                        cwd=str(dest),
                        capture_output=True,
                        text=True,
                        encoding="utf-8",
                        timeout=20,
                        check=False,
                    )
                    self.assertEqual(proc.returncode, 0, f"{target_name} failed: {proc.stderr} {proc.stdout}")
                    payload = json.loads(proc.stdout.strip())
                    self.assertTrue(payload["ok"], payload)
                    self.assertGreaterEqual(payload["passed"], 6)
                    self.assertEqual(payload["failed"], 0)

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

    def test_build_catalog_exports_all_bundle_files_and_protects_gated_packs(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_repo = Path(tmp) / "repo"
            packs_dir = fake_repo / "packs"
            free_dir = _create_clean_pack_with_examples(packs_dir, slug="free-pack", gated=False)
            _create_clean_pack_with_examples(packs_dir, slug="gated-pro-pack", gated=True)
            out_dir = fake_repo / "public"

            res = build_catalog(
                fake_repo,
                out_dir=out_dir,
                schema_path=ROOT / "schemas" / "verified-item.schema.json",
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["counts"]["library"], 2)

            # Free pack exported with examples/ and exact bundle_sha256 parity
            exported_free = out_dir / "packs" / "free-pack"
            self.assertTrue((exported_free / "vericrate.json").is_file())
            self.assertTrue((exported_free / "SKILL.md").is_file())
            self.assertTrue((exported_free / "verify.py").is_file())
            self.assertTrue((exported_free / "examples" / "pass_case.json").is_file())
            self.assertTrue((exported_free / "examples" / "fail_case.json").is_file())

            orig_sha, _ = compute_bundle_sha256(free_dir)
            exported_sha, _ = compute_bundle_sha256(exported_free)
            self.assertEqual(exported_sha, orig_sha)

            # Gated pack MUST NOT be exported to public/packs/
            self.assertFalse((out_dir / "packs" / "gated-pro-pack").exists())

            catalog = json.loads((out_dir / "catalog.json").read_text(encoding="utf-8"))
            free_entry = next(i for i in catalog["items"] if i["id"] == "free-pack")
            gated_entry = next(i for i in catalog["items"] if i["id"] == "gated-pro-pack")
            self.assertIn("examples/pass_case.json", free_entry["public_files"])
            self.assertNotIn("public_files", gated_entry)
            self.assertNotIn("public_preview", gated_entry)
            self.assertIn("--license-token", gated_entry["install_snippets"]["claude"])

    def test_remote_free_install_all_targets_with_exact_sha256(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_repo = Path(tmp) / "repo"
            _create_clean_pack_with_examples(fake_repo / "packs", slug="remote-free-pack", gated=False)
            out_dir = fake_repo / "public"
            build_res = build_catalog(
                fake_repo,
                out_dir=out_dir,
                schema_path=ROOT / "schemas" / "verified-item.schema.json",
            )
            self.assertTrue(build_res["ok"], build_res)

            server, base_url = _start_static_server(out_dir)
            try:
                dest = Path(tmp) / "fresh-user-workspace"
                dest.mkdir()
                catalog_url = f"{base_url}/catalog.json"

                for target in SUPPORTED_TARGETS:
                    res = install_pack(
                        "remote-free-pack",
                        target,
                        dest_dir=dest,
                        catalog_url=catalog_url,
                    )
                    self.assertTrue(res["ok"], res)
                    self.assertEqual(res["source"], "remote")

                # Verify all 5 targets including examples/ were mounted cleanly
                self.assertTrue((dest / ".claude" / "skills" / "remote-free-pack" / "SKILL.md").is_file())
                self.assertTrue(
                    (dest / ".claude" / "skills" / "remote-free-pack" / "examples" / "pass_case.json").is_file()
                )
                self.assertTrue((dest / ".cursor" / "rules" / "remote-free-pack.mdc").is_file())
                self.assertTrue((dest / ".cursor" / "rules" / "remote-free-pack" / "vericrate.json").is_file())
                self.assertTrue((dest / ".cursor" / "rules" / "remote-free-pack" / "verify.py").is_file())
                self.assertTrue(
                    (dest / ".cursor" / "rules" / "remote-free-pack" / "examples" / "pass_case.json").is_file()
                )
                self.assertTrue((dest / ".codex" / "skills" / "remote-free-pack" / "verify.py").is_file())
                self.assertTrue((dest / "AGENTS.md").is_file())
                self.assertTrue((dest / ".agents" / "skills" / "remote-free-pack" / "SKILL.md").is_file())
                self.assertTrue((dest / ".vericrate" / "mcp-config.json").is_file())

                # Verify CLI invocation via VERICRATE_CATALOG_URL outside monorepo
                cli_dest = Path(tmp) / "cli-fresh-workspace"
                cli_dest.mkdir()
                with mock.patch.dict(os.environ, {"VERICRATE_CATALOG_URL": catalog_url}):
                    rc = cli_main(
                        [
                            "add",
                            "remote-free-pack",
                            "--target",
                            "claude",
                            "--dest",
                            str(cli_dest),
                            "--json",
                        ]
                    )
                self.assertEqual(rc, 0)
                self.assertTrue((cli_dest / ".claude" / "skills" / "remote-free-pack" / "SKILL.md").is_file())
            finally:
                server.shutdown()
                server.server_close()

    def test_remote_install_rejects_tampered_file_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_repo = Path(tmp) / "repo"
            _create_clean_pack_with_examples(fake_repo / "packs", slug="tamper-target-pack", gated=False)
            out_dir = fake_repo / "public"
            build_catalog(
                fake_repo,
                out_dir=out_dir,
                schema_path=ROOT / "schemas" / "verified-item.schema.json",
            )

            # Tamper with an exported example file after catalog build
            tampered_file = out_dir / "packs" / "tamper-target-pack" / "examples" / "pass_case.json"
            tampered_file.write_text('{"ok": true, "value": 999999}\n', encoding="utf-8")

            server, base_url = _start_static_server(out_dir)
            try:
                dest = Path(tmp) / "user-dest"
                dest.mkdir()
                with self.assertRaises(ValueError) as ctx:
                    install_pack(
                        "tamper-target-pack",
                        "claude",
                        dest_dir=dest,
                        catalog_url=f"{base_url}/catalog.json",
                    )
                self.assertIn("Integrity check failed", str(ctx.exception))
                # Fail-Closed: zero files written to user destination
                self.assertEqual(list(dest.iterdir()), [])

                # Also verify self-re-sealing vericrate.json on static host cannot bypass catalog pin
                pack_out = out_dir / "packs" / "tamper-target-pack"
                mpath = pack_out / "vericrate.json"
                m = json.loads(mpath.read_text(encoding="utf-8"))
                m["bundle_sha256"] = compute_bundle_sha256(pack_out)[0]
                mpath.write_text(json.dumps(m, indent=2), encoding="utf-8")
                with self.assertRaises(ValueError) as ctx2:
                    install_pack(
                        "tamper-target-pack",
                        "claude",
                        dest_dir=dest,
                        catalog_url=f"{base_url}/catalog.json",
                    )
                self.assertIn("does not match catalog pin", str(ctx2.exception))
                self.assertEqual(list(dest.iterdir()), [])
            finally:
                server.shutdown()
                server.server_close()

    def test_remote_gated_install_with_license_token_and_fail_closed_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_repo = Path(tmp) / "repo"
            gated_dir = _create_clean_pack_with_examples(
                fake_repo / "packs", slug="enterprise-gated-pack", gated=True
            )
            out_dir = fake_repo / "public"
            build_res = build_catalog(
                fake_repo,
                out_dir=out_dir,
                schema_path=ROOT / "schemas" / "verified-item.schema.json",
            )
            self.assertTrue(build_res["ok"], build_res)

            expected_sha, included = compute_bundle_sha256(gated_dir)
            bundle_files = {
                rel: (gated_dir / rel).read_text(encoding="utf-8") for rel in included
            }
            valid_bundle = {
                "ok": True,
                "pack_id": "enterprise-gated-pack",
                "version": "1.0.0",
                "bundle_sha256": expected_sha,
                "files": bundle_files,
            }

            static_srv, static_url = _start_static_server(out_dir)
            gate_srv, gate_url = _start_gate_server(
                bundles={"enterprise-gated-pack": valid_bundle},
                valid_tokens={"vc1.valid-test-token": "enterprise-gated-pack"},
            )
            try:
                catalog_url = f"{static_url}/catalog.json"
                dest = Path(tmp) / "gated-dest"
                dest.mkdir()

                # 1. Without token -> PermissionError
                with self.assertRaises(PermissionError):
                    install_pack(
                        "enterprise-gated-pack",
                        "claude",
                        dest_dir=dest,
                        catalog_url=catalog_url,
                        gate_url=gate_url,
                    )

                # 2. With invalid token -> PermissionError (HTTP 403)
                with self.assertRaises(PermissionError):
                    install_pack(
                        "enterprise-gated-pack",
                        "claude",
                        dest_dir=dest,
                        catalog_url=catalog_url,
                        gate_url=gate_url,
                        license_token="vc1.wrong-token",
                    )

                # 3. With valid token -> mounts cleanly across all 5 targets
                for target in SUPPORTED_TARGETS:
                    res = install_pack(
                        "enterprise-gated-pack",
                        target,
                        dest_dir=dest,
                        catalog_url=catalog_url,
                        gate_url=gate_url,
                        license_token="vc1.valid-test-token",
                    )
                    self.assertTrue(res["ok"], res)
                    self.assertEqual(res["source"], "remote-gated")
                    self.assertEqual(res["bundle_sha256"], expected_sha)

                self.assertTrue(
                    (dest / ".claude" / "skills" / "enterprise-gated-pack" / "SKILL.md").is_file()
                )
                self.assertTrue(
                    (dest / ".cursor" / "rules" / "enterprise-gated-pack.mdc").is_file()
                )
                self.assertTrue(
                    (dest / ".cursor" / "rules" / "enterprise-gated-pack" / "verify.py").is_file()
                )
                self.assertTrue(
                    (dest / ".cursor" / "rules" / "enterprise-gated-pack" / "examples" / "pass_case.json").is_file()
                )
                self.assertTrue(
                    (dest / ".codex" / "skills" / "enterprise-gated-pack" / "examples" / "pass_case.json").is_file()
                )
                self.assertTrue(
                    (dest / ".agents" / "skills" / "enterprise-gated-pack" / "SKILL.md").is_file()
                )

                # 4. Tampered payload served by gate -> Fail-Closed rejection
                tampered_dest = Path(tmp) / "gated-tampered-dest"
                tampered_dest.mkdir()
                valid_bundle["files"]["SKILL.md"] += "\n<!-- tampered -->\n"
                with self.assertRaises(ValueError) as ctx:
                    install_pack(
                        "enterprise-gated-pack",
                        "claude",
                        dest_dir=tampered_dest,
                        catalog_url=catalog_url,
                        gate_url=gate_url,
                        license_token="vc1.valid-test-token",
                    )
                self.assertIn("Integrity check failed", str(ctx.exception))
                self.assertEqual(list(tampered_dest.iterdir()), [])

                # 5. Path traversal attempt in gate bundle -> Fail-Closed rejection
                valid_bundle["files"]["../escape.txt"] = "pwned"
                with self.assertRaises(ValueError) as ctx_trav:
                    install_pack(
                        "enterprise-gated-pack",
                        "claude",
                        dest_dir=tampered_dest,
                        catalog_url=catalog_url,
                        gate_url=gate_url,
                        license_token="vc1.valid-test-token",
                    )
                self.assertIn("Path traversal", str(ctx_trav.exception))
                self.assertEqual(list(tampered_dest.iterdir()), [])
            finally:
                static_srv.shutdown()
                static_srv.server_close()
                gate_srv.shutdown()
                gate_srv.server_close()


if __name__ == "__main__":
    unittest.main()
