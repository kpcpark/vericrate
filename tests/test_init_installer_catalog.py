"""Unit & mock-HTTP integration tests for init, 5-target installer (`add`), and `build-catalog`."""

from __future__ import annotations

import contextlib
import functools
import io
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
from urllib.parse import parse_qs, urlparse

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "cli"))

from vericrate_cli.catalog_builder import build_catalog
from vericrate_cli.cli import main as cli_main
from vericrate_cli.hashing import compute_bundle_sha256
from vericrate_cli.init_cmd import init_manifest
from vericrate_cli.installer import (
    SUPPORTED_TARGETS,
    build_mcp_config_snippet,
    get_item_info,
    install_pack,
    list_catalog_items,
    load_catalog,
    remove_pack,
)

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
    recorded_requests: list[dict[str, str | None]] = []

    class GateHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            pass

        def do_GET(self) -> None:  # noqa: N802
            auth = self.headers.get("Authorization", "")
            parsed = urlparse(self.path)
            path_only = parsed.path
            query = parse_qs(parsed.query)
            requested_version = query.get("version", [None])[0]
            prefix = "/api/v1/packs/"
            suffix = "/bundle"
            if not (path_only.startswith(prefix) and path_only.endswith(suffix)):
                self.send_response(404)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"ok": False, "error": "not_found"}).encode("utf-8"))
                return

            slug = path_only[len(prefix) : -len(suffix)]
            recorded_requests.append({"path": path_only, "slug": slug, "version": requested_version})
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

            bundle = (
                bundles.get(f"{slug}@{requested_version}")
                if requested_version
                else None
            ) or bundles.get(slug)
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
    server.recorded_requests = recorded_requests  # type: ignore[attr-defined]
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

            for target_name, rel_skill, expected_cmd in [
                (
                    "claude",
                    dest / ".claude" / "skills" / "demo-safety-pack" / "SKILL.md",
                    "python3 .claude/skills/demo-safety-pack/verify.py --self-test",
                ),
                (
                    "codex",
                    dest / ".codex" / "skills" / "demo-safety-pack" / "SKILL.md",
                    "python3 .codex/skills/demo-safety-pack/verify.py --self-test",
                ),
                (
                    "antigravity",
                    dest / ".agents" / "skills" / "demo-safety-pack" / "SKILL.md",
                    "python3 .agents/skills/demo-safety-pack/verify.py --self-test",
                ),
            ]:
                with self.subTest(skill_header=target_name):
                    txt = rel_skill.read_text(encoding="utf-8")
                    self.assertTrue(txt.startswith("---\nname: demo-safety-pack\ndescription: "))
                    self.assertIn("<!-- VeriCrate pinned bundle_sha256:", txt)
                    self.assertIn(expected_cmd, txt)
                    self.assertEqual(txt.count("\nname: demo-safety-pack\n"), 1)

            # Re-running codex install must update managed block idempotently (no duplication)
            install_pack("demo-safety-pack", "codex", dest_dir=dest, source_root=src_root)
            agents_text = (dest / "AGENTS.md").read_text(encoding="utf-8")
            self.assertEqual(agents_text.count("<!-- vericrate:start:demo-safety-pack -->"), 1)

    def test_add_deduplicates_existing_skill_frontmatter_for_claude_codex_antigravity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src_root = Path(tmp) / "src"
            pack_dir = _create_clean_pack(src_root)
            (pack_dir / "SKILL.md").write_text(
                "---\nname: demo-safety-pack\ndescription: Old frontmatter\n---\n\n# Demo Body\nContent line.\n",
                encoding="utf-8",
            )
            mpath = pack_dir / "vericrate.json"
            manifest = json.loads(mpath.read_text(encoding="utf-8"))
            manifest["bundle_sha256"] = compute_bundle_sha256(pack_dir)[0]
            mpath.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

            dest = Path(tmp) / "proj"
            dest.mkdir()
            for target_name, rel_path in [
                ("claude", dest / ".claude" / "skills" / "demo-safety-pack" / "SKILL.md"),
                ("codex", dest / ".codex" / "skills" / "demo-safety-pack" / "SKILL.md"),
                ("antigravity", dest / ".agents" / "skills" / "demo-safety-pack" / "SKILL.md"),
            ]:
                install_pack("demo-safety-pack", target_name, dest_dir=dest, source_root=src_root)
                text = rel_path.read_text(encoding="utf-8")
                self.assertEqual(text.count("name: demo-safety-pack"), 1)
                self.assertNotIn("Old frontmatter", text)
                self.assertIn("# Demo Body", text)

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

            # Verify MCP target config is clean standard mcpServers JSON without dead env vars
            mcp_raw = (dest / ".vericrate" / "mcp-config.json").read_text(encoding="utf-8")
            self.assertNotIn("VERICRATE_DEFAULT_ITEM", mcp_raw)
            mcp_cfg = json.loads(mcp_raw)
            self.assertEqual(set(mcp_cfg.keys()), {"mcpServers"})
            self.assertIn("vericrate", mcp_cfg["mcpServers"])
            self.assertNotIn("env", mcp_cfg["mcpServers"]["vericrate"])
            self.assertEqual(mcp_cfg["mcpServers"]["vericrate"]["command"], "npx")
            self.assertIn("@vericrate/mcp", mcp_cfg["mcpServers"]["vericrate"]["args"])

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
            self.assertIn("public_preview", free_entry)
            self.assertNotIn("skill_markdown", free_entry["public_preview"])
            self.assertEqual(free_entry["public_preview"]["skill_path"], "/packs/free-pack/SKILL.md")
            self.assertTrue(free_entry["public_preview"]["has_verifier"])
            self.assertIn("examples/pass_case.json", free_entry["public_preview"]["example_files"])
            self.assertNotIn("public_files", gated_entry)
            self.assertNotIn("public_preview", gated_entry)
            self.assertIn("--license-token", gated_entry["install_snippets"]["claude"])
            self.assertTrue(free_entry["install_snippets"]["claude"].startswith("uvx vericrate add "))

            llms_txt = (out_dir / "llms.txt").read_text(encoding="utf-8")
            self.assertNotIn("3-in-1", llms_txt)
            self.assertIn("5 Check Modes", llms_txt)
            self.assertIn("uvx vericrate add free-pack --target claude", llms_txt)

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

    def test_cli_add_prints_next_step_and_mcp_copy_guidance(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src_root = Path(tmp) / "src"
            _create_clean_pack(src_root)
            dest = Path(tmp) / "proj"
            dest.mkdir()

            buf_claude = io.StringIO()
            with contextlib.redirect_stdout(buf_claude):
                rc = cli_main(
                    ["add", "demo-safety-pack", "--target", "claude", "--dest", str(dest), "--source", str(src_root)]
                )
            self.assertEqual(rc, 0)
            out_claude = buf_claude.getvalue()
            self.assertIn("Next step:", out_claude)
            self.assertIn("python3 .claude/skills/demo-safety-pack/verify.py --self-test", out_claude)

            buf_mcp = io.StringIO()
            with contextlib.redirect_stdout(buf_mcp):
                rc_mcp = cli_main(
                    ["add", "demo-safety-pack", "--target", "mcp", "--dest", str(dest), "--source", str(src_root)]
                )
            self.assertEqual(rc_mcp, 0)
            out_mcp = buf_mcp.getvalue()
            self.assertNotIn("VERICRATE_DEFAULT_ITEM", out_mcp)
            self.assertIn(".mcp.json", out_mcp)
            self.assertIn(".cursor/mcp.json", out_mcp)
            self.assertEqual(set(build_mcp_config_snippet().keys()), {"mcpServers"})

    def test_cli_list_and_info_local_and_remote_catalog(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_repo = Path(tmp) / "repo"
            _create_clean_pack_with_examples(fake_repo / "packs", slug="alpha-audit-pack", gated=False)
            _create_clean_pack_with_examples(fake_repo / "packs", slug="beta-pro-pack", gated=True)
            out_dir = fake_repo / "public"
            build_res = build_catalog(
                fake_repo,
                out_dir=out_dir,
                schema_path=ROOT / "schemas" / "verified-item.schema.json",
            )
            self.assertTrue(build_res["ok"], build_res)

            # Local source filtering via Python API & CLI
            all_res = list_catalog_items(source_root=out_dir)
            self.assertEqual(all_res["source"], "local")
            self.assertEqual(all_res["total"], 2)

            filtered = list_catalog_items(kind="pack", query="alpha", source_root=out_dir)
            self.assertEqual([i["id"] for i in filtered["items"]], ["alpha-audit-pack"])

            reg_only = list_catalog_items(kind="registry", source_root=out_dir)
            self.assertEqual(reg_only["total"], 0)

            info_res = get_item_info("alpha-audit-pack", source_root=out_dir)
            self.assertTrue(info_res["ok"])
            self.assertEqual(info_res["tier_reached"], 1)
            self.assertEqual(info_res["permissions"]["secrets_access"], False)
            self.assertIn("uvx vericrate add alpha-audit-pack --target claude", info_res["install_command"])

            # Remote HTTP catalog via CLI `list` & `info`
            srv, base_url = _start_static_server(out_dir)
            try:
                cat_url = f"{base_url}/catalog.json"

                buf_list = io.StringIO()
                with contextlib.redirect_stdout(buf_list):
                    rc_list = cli_main(["list", "--kind", "pack", "--query", "beta", "--catalog-url", cat_url, "--json"])
                self.assertEqual(rc_list, 0)
                list_json = json.loads(buf_list.getvalue())
                self.assertEqual(list_json["source"], "remote")
                self.assertEqual([i["id"] for i in list_json["items"]], ["beta-pro-pack"])

                buf_info = io.StringIO()
                with contextlib.redirect_stdout(buf_info):
                    rc_info = cli_main(["info", "beta-pro-pack", "--catalog-url", cat_url])
                self.assertEqual(rc_info, 0)
                info_text = buf_info.getvalue()
                self.assertIn("beta-pro-pack", info_text)
                self.assertIn("Tier 1", info_text)
                self.assertIn("Bundle SHA256:", info_text)
                self.assertIn("Permissions:", info_text)
                self.assertIn("--license-token", info_text)

                buf_missing = io.StringIO()
                with contextlib.redirect_stdout(buf_missing):
                    rc_missing = cli_main(["info", "does-not-exist", "--catalog-url", cat_url, "--json"])
                self.assertEqual(rc_missing, 1)
                self.assertFalse(json.loads(buf_missing.getvalue())["ok"])
            finally:
                srv.shutdown()
                srv.server_close()

    def test_remove_pack_all_five_targets_and_safe_codex_agents_md_block_removal(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src_root = Path(tmp) / "src"
            _create_clean_pack_with_examples(src_root, slug="pack-one", gated=False)
            _create_clean_pack_with_examples(src_root, slug="pack-two", gated=False)

            dest = Path(tmp) / "workspace"
            dest.mkdir()
            agents_md = dest / "AGENTS.md"
            agents_md.write_text("# Custom Team Rules\n\nKeep tests deterministic.\n", encoding="utf-8")

            # Install pack-one across all 5 targets, plus pack-two on codex
            for target in SUPPORTED_TARGETS:
                install_pack("pack-one", target, dest_dir=dest, source_root=src_root)
            install_pack("pack-two", "codex", dest_dir=dest, source_root=src_root)

            # Remove pack-one from all 5 targets via CLI / API
            for target in SUPPORTED_TARGETS:
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = cli_main(["remove", "pack-one", "--target", target, "--dest", str(dest), "--json"])
                self.assertEqual(rc, 0, buf.getvalue())
                payload = json.loads(buf.getvalue())
                self.assertTrue(payload["ok"])

            self.assertFalse((dest / ".claude" / "skills" / "pack-one").exists())
            self.assertFalse((dest / ".cursor" / "rules" / "pack-one.mdc").exists())
            self.assertFalse((dest / ".cursor" / "rules" / "pack-one").exists())
            self.assertFalse((dest / ".codex" / "skills" / "pack-one").exists())
            self.assertFalse((dest / ".agents" / "skills" / "pack-one").exists())
            self.assertFalse((dest / ".vericrate" / "mcp-config.json").exists())

            # AGENTS.md must preserve custom team text AND pack-two block while removing pack-one cleanly
            remaining_agents = agents_md.read_text(encoding="utf-8")
            self.assertIn("# Custom Team Rules", remaining_agents)
            self.assertIn("Keep tests deterministic.", remaining_agents)
            self.assertNotIn("vericrate:start:pack-one", remaining_agents)
            self.assertNotIn("vericrate:end:pack-one", remaining_agents)
            self.assertIn("<!-- vericrate:start:pack-two -->", remaining_agents)
            self.assertIn("<!-- vericrate:end:pack-two -->", remaining_agents)

            # Removing an already-removed pack fails cleanly
            with self.assertRaises(FileNotFoundError):
                remove_pack("pack-one", "claude", dest_dir=dest)

    def test_remote_gated_install_version_query_mismatch_and_invalid_semver(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_repo = Path(tmp) / "repo"
            gated_dir = _create_clean_pack_with_examples(
                fake_repo / "packs", slug="versioned-pro-pack", gated=True
            )
            out_dir = fake_repo / "public"
            build_res = build_catalog(
                fake_repo,
                out_dir=out_dir,
                schema_path=ROOT / "schemas" / "verified-item.schema.json",
            )
            self.assertTrue(build_res["ok"], build_res)

            expected_sha, included = compute_bundle_sha256(gated_dir)
            bundle_files = {rel: (gated_dir / rel).read_text(encoding="utf-8") for rel in included}
            valid_bundle = {
                "ok": True,
                "pack_id": "versioned-pro-pack",
                "version": "1.0.0",
                "bundle_sha256": expected_sha,
                "files": dict(bundle_files),
            }

            static_srv, static_url = _start_static_server(out_dir)
            gate_srv, gate_url = _start_gate_server(
                bundles={"versioned-pro-pack@1.0.0": valid_bundle},
                valid_tokens={"vc1.ver-token": "versioned-pro-pack"},
            )
            try:
                catalog_url = f"{static_url}/catalog.json"
                dest = Path(tmp) / "dest"
                dest.mkdir()

                # 1. Valid download sends ?version=1.0.0 query string
                res = install_pack(
                    "versioned-pro-pack",
                    "claude",
                    dest_dir=dest,
                    catalog_url=catalog_url,
                    gate_url=gate_url,
                    license_token="vc1.ver-token",
                )
                self.assertTrue(res["ok"])
                self.assertEqual(gate_srv.recorded_requests[-1]["version"], "1.0.0")  # type: ignore[attr-defined]

                # 2. Envelope version mismatch -> Fail-Closed ValueError
                mismatch_dest = Path(tmp) / "mismatch-dest"
                mismatch_dest.mkdir()
                valid_bundle["version"] = "2.0.0"
                with self.assertRaises(ValueError) as ctx_env:
                    install_pack(
                        "versioned-pro-pack",
                        "claude",
                        dest_dir=mismatch_dest,
                        catalog_url=catalog_url,
                        gate_url=gate_url,
                        license_token="vc1.ver-token",
                    )
                self.assertIn("gate returned version", str(ctx_env.exception))
                self.assertEqual(list(mismatch_dest.iterdir()), [])

                # 3. Manifest version mismatch while envelope claims 1.0.0 -> Fail-Closed ValueError
                valid_bundle["version"] = "1.0.0"
                bad_manifest = json.loads(bundle_files["vericrate.json"])
                bad_manifest["version"] = "1.0.1"
                valid_bundle["files"]["vericrate.json"] = json.dumps(bad_manifest, indent=2) + "\n"
                with self.assertRaises(ValueError) as ctx_man:
                    install_pack(
                        "versioned-pro-pack",
                        "claude",
                        dest_dir=mismatch_dest,
                        catalog_url=catalog_url,
                        gate_url=gate_url,
                        license_token="vc1.ver-token",
                    )
                self.assertIn("manifest version", str(ctx_man.exception))
                self.assertEqual(list(mismatch_dest.iterdir()), [])

                # 4. Invalid SemVer in catalog entry -> rejected before HTTP gate call
                cat_path = out_dir / "catalog.json"
                cat_doc = json.loads(cat_path.read_text(encoding="utf-8"))
                cat_doc["items"][0]["version"] = "not-semver"
                cat_path.write_text(json.dumps(cat_doc, indent=2), encoding="utf-8")
                before_count = len(gate_srv.recorded_requests)  # type: ignore[attr-defined]
                with self.assertRaises(ValueError) as ctx_sv:
                    install_pack(
                        "versioned-pro-pack",
                        "claude",
                        dest_dir=mismatch_dest,
                        catalog_url=catalog_url,
                        gate_url=gate_url,
                        license_token="vc1.ver-token",
                    )
                self.assertIn("Invalid SemVer", str(ctx_sv.exception))
                self.assertEqual(len(gate_srv.recorded_requests), before_count)  # type: ignore[attr-defined]
            finally:
                static_srv.shutdown()
                static_srv.server_close()
                gate_srv.shutdown()
                gate_srv.server_close()

    def test_add_copies_nested_extra_assets_and_cleans_stale_files_across_all_4_targets(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src_root = Path(tmp) / "src"
            pack_dir = _create_clean_pack_with_examples(src_root, slug="nested-assets-pack", gated=False)
            (pack_dir / "templates").mkdir()
            (pack_dir / "templates" / "report.md").write_text("# Report Template\n", encoding="utf-8")
            (pack_dir / "references" / "v1").mkdir(parents=True)
            (pack_dir / "references" / "v1" / "rubric.yaml").write_text("score: 100\n", encoding="utf-8")

            mpath = pack_dir / "vericrate.json"
            manifest = json.loads(mpath.read_text(encoding="utf-8"))
            manifest["payload"]["files"].extend(["templates/report.md", "references/v1/rubric.yaml"])
            mpath.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
            manifest["bundle_sha256"] = compute_bundle_sha256(pack_dir)[0]
            mpath.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

            dest = Path(tmp) / "proj"
            stale_targets = [
                ("claude", dest / ".claude" / "skills" / "nested-assets-pack"),
                ("cursor", dest / ".cursor" / "rules" / "nested-assets-pack"),
                ("codex", dest / ".codex" / "skills" / "nested-assets-pack"),
                ("antigravity", dest / ".agents" / "skills" / "nested-assets-pack"),
            ]
            for _, tdir in stale_targets:
                (tdir / "obsolete").mkdir(parents=True, exist_ok=True)
                (tdir / "stale.txt").write_text("stale content", encoding="utf-8")
                (tdir / "obsolete" / "old.json").write_text("{}", encoding="utf-8")

            for target_name, tdir in stale_targets:
                res = install_pack("nested-assets-pack", target_name, dest_dir=dest, source_root=src_root)
                self.assertTrue(res["ok"], res)
                self.assertFalse((tdir / "stale.txt").exists(), f"Stale file remained for {target_name}")
                self.assertFalse((tdir / "obsolete").exists(), f"Stale dir remained for {target_name}")
                self.assertTrue((tdir / "templates" / "report.md").is_file(), f"Missing template for {target_name}")
                self.assertTrue(
                    (tdir / "references" / "v1" / "rubric.yaml").is_file(),
                    f"Missing nested rubric for {target_name}",
                )
                self.assertTrue((tdir / "examples" / "pass_case.json").is_file())
                if target_name == "cursor":
                    self.assertTrue((dest / ".cursor" / "rules" / "nested-assets-pack.mdc").is_file())
                    self.assertTrue((tdir / "SKILL.md").is_file())
                else:
                    skill_txt = (tdir / "SKILL.md").read_text(encoding="utf-8")
                    self.assertIn("<!-- VeriCrate pinned bundle_sha256:", skill_txt)

    def test_add_rejects_file_and_dir_symlinks_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src_root = Path(tmp) / "src"
            pack_dir = _create_clean_pack_with_examples(src_root, slug="symlink-test-pack", gated=False)
            dest = Path(tmp) / "proj"
            existing_dir = dest / ".claude" / "skills" / "symlink-test-pack"
            existing_dir.mkdir(parents=True)
            sentinel = existing_dir / "preserve-me.txt"
            sentinel.write_text("intact", encoding="utf-8")

            # 1. Deterministic mock symlink check for both file symlink and directory symlink
            orig_is_symlink = Path.is_symlink

            def fake_file_symlink(self_path: Path) -> bool:
                if self_path.name == "pass_case.json":
                    return True
                return orig_is_symlink(self_path)

            with mock.patch.object(Path, "is_symlink", fake_file_symlink):
                with self.assertRaises(ValueError) as ctx_f:
                    install_pack("symlink-test-pack", "claude", dest_dir=dest, source_root=src_root)
                self.assertIn("Symlink rejected", str(ctx_f.exception))
            # Pre-validation must fail BEFORE cleaning existing_dir
            self.assertTrue(sentinel.is_file())

            def fake_dir_symlink(self_path: Path) -> bool:
                if self_path.name == "examples":
                    return True
                return orig_is_symlink(self_path)

            with mock.patch.object(Path, "is_symlink", fake_dir_symlink):
                with self.assertRaises(ValueError) as ctx_d:
                    install_pack("symlink-test-pack", "cursor", dest_dir=dest, source_root=src_root)
                self.assertIn("Symlink rejected", str(ctx_d.exception))
            self.assertFalse((dest / ".cursor" / "rules" / "symlink-test-pack.mdc").exists())

            # 2. Real OS filesystem link check (Windows junction or POSIX symlink)
            outside = Path(tmp) / "outside-secret"
            outside.mkdir()
            (outside / "secret.txt").write_text("top-secret", encoding="utf-8")
            link_path = pack_dir / "linked_dir"
            created_real_link = False
            try:
                os.symlink(outside, link_path, target_is_directory=True)
                created_real_link = True
            except OSError:
                if os.name == "nt":
                    proc = subprocess.run(
                        ["cmd", "/c", "mklink", "/J", str(link_path), str(outside)],
                        capture_output=True,
                        check=False,
                    )
                    created_real_link = proc.returncode == 0
            if created_real_link:
                try:
                    with self.assertRaises(ValueError) as ctx_real:
                        install_pack("symlink-test-pack", "claude", dest_dir=dest, source_root=src_root)
                    self.assertIn("Symlink rejected", str(ctx_real.exception))
                    self.assertTrue(sentinel.is_file())
                finally:
                    if link_path.exists() or link_path.is_symlink():
                        link_path.rmdir()

    def test_build_catalog_extra_packs_dir_gate_url_schema_fallback_and_stale_prune(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_repo = Path(tmp) / "open-core-no-web"
            _create_clean_pack_with_examples(fake_repo / "packs", slug="core-free-pack", gated=False)
            # Dot-directory inside packs/ must be skipped cleanly
            dot_dir = fake_repo / "packs" / ".hidden-draft"
            dot_dir.mkdir(parents=True)
            (dot_dir / "notes.txt").write_text("not a pack", encoding="utf-8")

            extra_pro = Path(tmp) / "packs-pro"
            _create_clean_pack_with_examples(extra_pro, slug="private-pro-pack", gated=True)
            extra_comm = Path(tmp) / "packs-extra"
            _create_clean_pack_with_examples(extra_comm, slug="extra-free-pack", gated=False)

            # Note: fake_repo intentionally has NO schemas/ and NO packages/web/
            res = build_catalog(
                fake_repo,
                extra_packs_dirs=[extra_pro, extra_comm],
                gate_url="https://custom-gate.example/",
            )
            self.assertTrue(res["ok"], res)
            expected_out = (fake_repo / "dist" / "public").resolve()
            self.assertEqual(res["out_dir"], str(expected_out))
            self.assertEqual(res["counts"]["library"], 3)
            self.assertTrue((expected_out / "packs" / "core-free-pack" / "SKILL.md").is_file())
            self.assertTrue((expected_out / "packs" / "extra-free-pack" / "SKILL.md").is_file())
            self.assertFalse((expected_out / "packs" / "private-pro-pack").exists())

            cat = json.loads((expected_out / "catalog.json").read_text(encoding="utf-8"))
            self.assertEqual(cat["gate_url"], "https://custom-gate.example")
            wk = json.loads((expected_out / ".well-known" / "vericrate.json").read_text(encoding="utf-8"))
            self.assertEqual(wk["endpoints"]["license_gate"], "https://custom-gate.example")

            # Plant stale directory under out/packs/ and run via CLI repeatable --extra-packs-dir & --gate-url
            stale_dir = expected_out / "packs" / "removed-stale-pack"
            stale_dir.mkdir(parents=True)
            (stale_dir / "SKILL.md").write_text("# stale", encoding="utf-8")

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(
                    [
                        "build-catalog",
                        "--root",
                        str(fake_repo),
                        "--extra-packs-dir",
                        str(extra_pro),
                        "--extra-packs-dir",
                        str(extra_comm),
                        "--gate-url",
                        "https://custom-gate-2.example",
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0, buf.getvalue())
            self.assertFalse(stale_dir.exists())
            cat2 = json.loads((expected_out / "catalog.json").read_text(encoding="utf-8"))
            self.assertEqual(cat2["gate_url"], "https://custom-gate-2.example")

    def test_load_catalog_prefers_local_manifests_over_mcp_fallback(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_repo = Path(tmp) / "repo"
            _create_clean_pack_with_examples(fake_repo / "packs", slug="live-local-pack", gated=False)
            mcp_dir = fake_repo / "packages" / "mcp"
            mcp_dir.mkdir(parents=True)
            (mcp_dir / "catalog.fallback.json").write_text(
                json.dumps({"items": [{"id": "fallback-only-pack", "kind": "pack"}]}),
                encoding="utf-8",
            )

            # Live local manifests MUST take precedence over packages/mcp/catalog.fallback.json
            doc_live, src_live = load_catalog(source_root=fake_repo)
            self.assertEqual(src_live, "local")
            self.assertEqual([i["id"] for i in doc_live["items"]], ["live-local-pack"])

            # Once local manifests are absent, packages/mcp/catalog.fallback.json is used
            import shutil

            shutil.rmtree(fake_repo / "packs")
            doc_fb, src_fb = load_catalog(source_root=fake_repo)
            self.assertEqual(src_fb, "local")
            self.assertEqual([i["id"] for i in doc_fb["items"]], ["fallback-only-pack"])

    def test_build_catalog_rejects_invalid_gate_url_and_installer_rejects_symlink_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_repo = Path(tmp) / "repo"
            pack_dir = _create_clean_pack_with_examples(fake_repo / "packs", slug="guard-edge-pack", gated=False)
            with self.assertRaises(ValueError) as ctx_url:
                build_catalog(fake_repo, gate_url="javascript:alert(1)")
            self.assertIn("Invalid gate URL", str(ctx_url.exception))

            # Symlinked vericrate.json in local source MUST be rejected BEFORE reading JSON
            manifest_path = pack_dir / "vericrate.json"
            orig_is_symlink = Path.is_symlink

            def _fake_manifest_symlink(self_path: Path) -> bool:
                if self_path == manifest_path:
                    return True
                return orig_is_symlink(self_path)

            dest = Path(tmp) / "dest"
            dest.mkdir()
            with mock.patch.object(Path, "is_symlink", _fake_manifest_symlink):
                with self.assertRaises(ValueError) as ctx_sym:
                    install_pack("guard-edge-pack", "claude", dest_dir=dest, source_root=fake_repo)
            self.assertIn("Symlink rejected", str(ctx_sym.exception))


if __name__ == "__main__":
    unittest.main()
