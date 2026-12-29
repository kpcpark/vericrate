"""Unit & mock-HTTP integration tests for init, 5-target installer (`add`), and `build-catalog`."""

from __future__ import annotations

import contextlib
import functools
import io
import json
import os
import stat
import subprocess
import sys
import tempfile
import threading
import types
import unittest
from http.server import BaseHTTPRequestHandler, SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, urlparse

TESTS_DIR = Path(__file__).resolve().parent
ROOT = TESTS_DIR.parent
for _p in (str(TESTS_DIR), str(ROOT / "packages" / "cli")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from vericrate_cli.catalog_builder import (
    _is_link_or_junction as catalog_is_link_or_junction,
    _safe_remove_path as catalog_safe_remove_path,
    build_catalog,
)
from vericrate_cli.cli import main as cli_main
from vericrate_cli.hashing import compute_bundle_sha256
from vericrate_cli.init_cmd import init_manifest
from vericrate_cli.installer import (
    SUPPORTED_TARGETS,
    _is_link_or_junction as installer_is_link_or_junction,
    _remove_managed_block,
    _render_cursor_mdc,
    _safe_remove_path as installer_safe_remove_path,
    build_mcp_config_snippet,
    get_item_info,
    install_pack,
    list_catalog_items,
    load_catalog,
    remove_pack,
)
from vericrate_cli.receipt_store import verify_installed_drift
from vericrate_cli.yaml_lite import parse_yaml_lite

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
            expected_py = "python" if os.name == "nt" else "python3"
            self.assertIn("Next step:", out_claude)
            self.assertIn(f"{expected_py} .claude/skills/demo-safety-pack/verify.py --self-test", out_claude)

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
                    if link_path.is_symlink():
                        link_path.unlink()
                    elif hasattr(link_path, "is_junction") and link_path.is_junction():
                        link_path.rmdir()
                    elif link_path.exists():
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

    def test_is_link_or_junction_detects_ntfs_reparse_point_and_handles_oserror(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            sample = Path(tmp) / "sample-dir"
            sample.mkdir()
            missing = Path(tmp) / "does-not-exist"
            reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)

            for fn in (installer_is_link_or_junction, catalog_is_link_or_junction):
                self.assertFalse(fn(sample))
                self.assertFalse(fn(missing))

                fake_reparse = types.SimpleNamespace(st_file_attributes=reparse_flag)
                with (
                    mock.patch.object(Path, "is_symlink", return_value=False),
                    mock.patch.object(Path, "is_junction", return_value=False, create=True),
                    mock.patch.object(stat, "FILE_ATTRIBUTE_REPARSE_POINT", reparse_flag, create=True),
                    mock.patch("os.lstat", return_value=fake_reparse),
                ):
                    self.assertTrue(fn(sample))

                with (
                    mock.patch.object(Path, "is_symlink", return_value=False),
                    mock.patch.object(Path, "is_junction", return_value=False, create=True),
                    mock.patch.object(stat, "FILE_ATTRIBUTE_REPARSE_POINT", reparse_flag, create=True),
                    mock.patch("os.lstat", side_effect=PermissionError("access denied")),
                ):
                    self.assertFalse(fn(sample))

    def test_install_mcp_and_remove_pack_reject_symlinks_and_junctions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            src_root = Path(tmp) / "src"
            _create_clean_pack_with_examples(src_root, slug="guard-link-pack", gated=False)
            dest = Path(tmp) / "workspace"
            dest.mkdir()

            # Install all 5 targets cleanly first
            for target in SUPPORTED_TARGETS:
                install_pack("guard-link-pack", target, dest_dir=dest, source_root=src_root)

            # 1. install_pack(target="mcp") rejects symlink/junction on .vericrate dir and mcp-config.json
            mcp_dir = dest / ".vericrate"
            mcp_file = mcp_dir / "mcp-config.json"
            orig_mcp_text = mcp_file.read_text(encoding="utf-8")

            with mock.patch("vericrate_cli.installer._is_link_or_junction", side_effect=lambda p: p == mcp_dir):
                with self.assertRaises(ValueError) as ctx_mcp_dir:
                    install_pack("guard-link-pack", "mcp", dest_dir=dest, source_root=src_root)
                self.assertIn("symlink or junction", str(ctx_mcp_dir.exception).lower())

            with mock.patch("vericrate_cli.installer._is_link_or_junction", side_effect=lambda p: p == mcp_file):
                with self.assertRaises(ValueError) as ctx_mcp_file:
                    install_pack("guard-link-pack", "mcp", dest_dir=dest, source_root=src_root)
                self.assertIn("symlink or junction", str(ctx_mcp_file.exception).lower())
            self.assertEqual(mcp_file.read_text(encoding="utf-8"), orig_mcp_text)

            # 2. remove_pack rejects symlink/junction on out_dir, assets_dir, mdc_dst, agents_md, and mcp targets
            claude_dir = dest / ".claude" / "skills" / "guard-link-pack"
            cursor_mdc = dest / ".cursor" / "rules" / "guard-link-pack.mdc"
            cursor_assets = dest / ".cursor" / "rules" / "guard-link-pack"
            codex_dir = dest / ".codex" / "skills" / "guard-link-pack"
            agents_md = dest / "AGENTS.md"
            ag_dir = dest / ".agents" / "skills" / "guard-link-pack"

            for target_name, guarded_path in [
                ("claude", claude_dir),
                ("cursor", cursor_mdc),
                ("cursor", cursor_assets),
                ("codex", codex_dir),
                ("codex", agents_md),
                ("antigravity", ag_dir),
                ("mcp", mcp_dir),
                ("mcp", mcp_file),
            ]:
                with self.subTest(remove_target=target_name, guarded=str(guarded_path.name)):
                    with mock.patch(
                        "vericrate_cli.installer._is_link_or_junction",
                        side_effect=lambda p, gp=guarded_path: p == gp,
                    ):
                        with self.assertRaises(ValueError) as ctx_rm:
                            remove_pack("guard-link-pack", target_name, dest_dir=dest)
                        self.assertIn("symlink or junction", str(ctx_rm.exception).lower())

            # All installed files must remain intact after rejected removals (atomic fail-closed)
            self.assertTrue(claude_dir.is_dir())
            self.assertTrue(cursor_mdc.is_file())
            self.assertTrue(cursor_assets.is_dir())
            self.assertTrue(codex_dir.is_dir())
            self.assertTrue(agents_md.is_file())
            self.assertTrue(ag_dir.is_dir())
            self.assertTrue(mcp_file.is_file())

            # 3. Real OS directory junction / symlink check (also simulating Python 3.11 without Path.is_junction)
            outside = Path(tmp) / "outside-target"
            outside.mkdir()
            outside_keep = outside / "do-not-delete.txt"
            outside_keep.write_text("precious", encoding="utf-8")

            link_dest = Path(tmp) / "real-link-dest"
            (link_dest / ".claude" / "skills").mkdir(parents=True)
            linked_out = link_dest / ".claude" / "skills" / "guard-link-pack"
            linked_mcp_dir = link_dest / ".vericrate"

            def _make_dir_link(link_p: Path, target_p: Path) -> bool:
                try:
                    os.symlink(target_p, link_p, target_is_directory=True)
                    return True
                except OSError:
                    if os.name == "nt":
                        proc = subprocess.run(
                            ["cmd", "/c", "mklink", "/J", str(link_p), str(target_p)],
                            capture_output=True,
                            check=False,
                        )
                        return proc.returncode == 0
                    return False

            created_out = _make_dir_link(linked_out, outside)
            created_mcp = _make_dir_link(linked_mcp_dir, outside)
            try:
                if created_out:
                    with mock.patch.object(Path, "is_junction", return_value=False, create=True):
                        with self.assertRaises(ValueError):
                            remove_pack("guard-link-pack", "claude", dest_dir=link_dest)
                    self.assertTrue(outside_keep.is_file())
                if created_mcp:
                    with mock.patch.object(Path, "is_junction", return_value=False, create=True):
                        with self.assertRaises(ValueError):
                            install_pack("guard-link-pack", "mcp", dest_dir=link_dest, source_root=src_root)
                    self.assertFalse((outside / "mcp-config.json").exists())
                    self.assertTrue(outside_keep.is_file())
            finally:
                for lp in (linked_out, linked_mcp_dir):
                    if lp.is_symlink():
                        lp.unlink()
                    elif hasattr(lp, "is_junction") and lp.is_junction():
                        lp.rmdir()
                    elif lp.exists():
                        lp.rmdir()

    def test_build_catalog_safe_removal_never_follows_symlinks_or_junctions(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            fake_repo = Path(tmp) / "repo"
            _create_clean_pack_with_examples(fake_repo / "packs", slug="free-safe-pack", gated=False)
            _create_clean_pack_with_examples(fake_repo / "packs", slug="gated-safe-pack", gated=True)
            out_dir = fake_repo / "public"
            packs_out = out_dir / "packs"
            packs_out.mkdir(parents=True)

            outside_targets: list[tuple[Path, Path]] = []
            for name in ("free", "gated", "prune", "nested"):
                d = Path(tmp) / f"outside-{name}"
                d.mkdir()
                keep = d / f"keep_{name}.txt"
                keep.write_text(f"protected-{name}", encoding="utf-8")
                outside_targets.append((d, keep))

            def _make_dir_link(link_p: Path, target_p: Path) -> bool:
                try:
                    os.symlink(target_p, link_p, target_is_directory=True)
                    return True
                except OSError:
                    if os.name == "nt":
                        proc = subprocess.run(
                            ["cmd", "/c", "mklink", "/J", str(link_p), str(target_p)],
                            capture_output=True,
                            check=False,
                        )
                        return proc.returncode == 0
                    return False

            dst_link = packs_out / "free-safe-pack"
            stale_gated_link = packs_out / "gated-safe-pack"
            prune_link = packs_out / "stale-removed-pack"
            nested_parent = packs_out / "stale-nested-parent"
            nested_parent.mkdir()
            nested_link = nested_parent / "inner-link"

            created_all = (
                _make_dir_link(dst_link, outside_targets[0][0])
                and _make_dir_link(stale_gated_link, outside_targets[1][0])
                and _make_dir_link(prune_link, outside_targets[2][0])
                and _make_dir_link(nested_link, outside_targets[3][0])
            )
            if not created_all:
                self.skipTest("OS environment does not permit creating directory symlinks or NTFS junctions")

            # Simulate Python 3.11 Windows (no Path.is_junction): rely on os.lstat + FILE_ATTRIBUTE_REPARSE_POINT
            with mock.patch.object(Path, "is_junction", return_value=False, create=True):
                res = build_catalog(
                    fake_repo,
                    out_dir=out_dir,
                    schema_path=ROOT / "schemas" / "verified-item.schema.json",
                )
            self.assertTrue(res["ok"], res)

            # Outside targets MUST be completely untouched across dst, stale_dst, prune, and nested prune!
            for _, keep_file in outside_targets:
                self.assertTrue(keep_file.is_file(), f"External target file was deleted: {keep_file}")

            # Free pack was exported cleanly into a real directory; gated & stale entries were pruned
            self.assertFalse(catalog_is_link_or_junction(dst_link))
            self.assertTrue((dst_link / "SKILL.md").is_file())
            self.assertFalse(stale_gated_link.exists())
            self.assertFalse(prune_link.exists())
            self.assertFalse(nested_parent.exists())

    def test_build_catalog_rejects_out_dir_and_output_file_links_and_removes_readonly_stale_files(self) -> None:
        # Shared helper invariant: catalog_builder and installer share the exact same safe helpers
        self.assertIs(catalog_is_link_or_junction, installer_is_link_or_junction)
        self.assertIs(catalog_safe_remove_path, installer_safe_remove_path)

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            fake_repo = t / "repo"
            _create_clean_pack_with_examples(fake_repo / "packs", slug="safe-out-pack", gated=False)

            def _make_dir_link(link_p: Path, target_p: Path) -> bool:
                try:
                    os.symlink(target_p, link_p, target_is_directory=True)
                    return True
                except OSError:
                    if os.name == "nt":
                        proc = subprocess.run(
                            ["cmd", "/c", "mklink", "/J", str(link_p), str(target_p)],
                            capture_output=True,
                            check=False,
                        )
                        return proc.returncode == 0
                    return False

            # 1. Explicit out_dir being a symlink/junction MUST be rejected before .resolve()
            victim = t / "victim-out"
            (victim / "packs" / "precious").mkdir(parents=True)
            precious = victim / "packs" / "precious" / "keep.txt"
            precious.write_text("precious", encoding="utf-8")
            out_link = t / "public-link"
            if _make_dir_link(out_link, victim):
                try:
                    with mock.patch.object(Path, "is_junction", return_value=False, create=True):
                        with self.assertRaises(ValueError):
                            build_catalog(
                                fake_repo,
                                out_dir=out_link,
                                schema_path=ROOT / "schemas" / "verified-item.schema.json",
                            )
                    self.assertTrue(precious.is_file())
                    self.assertFalse((victim / "catalog.json").exists())
                finally:
                    catalog_safe_remove_path(out_link)

            # 2. Intermediate default repo/dist junction MUST be rejected before .resolve()
            victim_dist = t / "victim-dist"
            (victim_dist / "public" / "packs" / "precious").mkdir(parents=True)
            precious_dist = victim_dist / "public" / "packs" / "precious" / "keep.txt"
            precious_dist.write_text("precious-dist", encoding="utf-8")
            dist_link = fake_repo / "dist"
            if _make_dir_link(dist_link, victim_dist):
                try:
                    with mock.patch.object(Path, "is_junction", return_value=False, create=True):
                        with self.assertRaises(ValueError):
                            build_catalog(
                                fake_repo,
                                schema_path=ROOT / "schemas" / "verified-item.schema.json",
                            )
                    self.assertTrue(precious_dist.is_file())
                    self.assertFalse((victim_dist / "public" / "catalog.json").exists())
                finally:
                    catalog_safe_remove_path(dist_link)

            # 3. Symlinked output file (catalog.json) MUST be rejected before writing
            real_out = fake_repo / "public"
            real_out.mkdir(parents=True)
            cat_file = real_out / "catalog.json"
            with mock.patch(
                "vericrate_cli.catalog_builder._is_link_or_junction",
                side_effect=lambda p: p == cat_file,
            ):
                with self.assertRaises(ValueError):
                    build_catalog(
                        fake_repo,
                        out_dir=real_out,
                        schema_path=ROOT / "schemas" / "verified-item.schema.json",
                    )

            # 4. Read-only file inside stale pack directory is cleaned safely by _safe_remove_path
            stale_ro_dir = real_out / "packs" / "stale-readonly-pack"
            stale_ro_dir.mkdir(parents=True)
            ro_file = stale_ro_dir / "readonly.txt"
            ro_file.write_text("locked", encoding="utf-8")
            os.chmod(ro_file, stat.S_IREAD)
            res = build_catalog(
                fake_repo,
                out_dir=real_out,
                schema_path=ROOT / "schemas" / "verified-item.schema.json",
            )
            self.assertTrue(res["ok"], res)
            self.assertFalse(stale_ro_dir.exists())

            # 5. Broken NTFS junction / dir symlink on simulated Python 3.11 is detected & rejected by remove_pack
            ephemeral = t / "ephemeral-target"
            ephemeral.mkdir()
            broken_dest = t / "broken-dest"
            (broken_dest / ".claude" / "skills").mkdir(parents=True)
            broken_link = broken_dest / ".claude" / "skills" / "safe-out-pack"
            if _make_dir_link(broken_link, ephemeral):
                ephemeral.rmdir()
                try:
                    with mock.patch.object(Path, "is_junction", return_value=False, create=True):
                        self.assertTrue(installer_is_link_or_junction(broken_link))
                        with self.assertRaises(ValueError):
                            remove_pack("safe-out-pack", "claude", dest_dir=broken_dest)
                finally:
                    installer_safe_remove_path(broken_link)
                    self.assertFalse(installer_is_link_or_junction(broken_link))

    def test_codex_agents_md_preserves_lf_crlf_bom_idempotency_and_exact_byte_restoration(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            src_root = t / "src"
            _create_clean_pack_with_examples(src_root, slug="line-ending-pack", gated=False)

            variants = [
                ("utf8-lf", b"# Team Rules\n\nKeep tests deterministic.\n", b"\n", False),
                ("utf8-crlf", b"# Team Rules\r\n\r\nKeep tests deterministic.\r\n", b"\r\n", False),
                ("utf8-bom-lf", b"\xef\xbb\xbf# Team Rules\n\nKeep tests deterministic.\n", b"\n", True),
                ("utf8-bom-crlf", b"\xef\xbb\xbf# Team Rules\r\n\r\nKeep tests deterministic.\r\n", b"\r\n", True),
            ]
            for label, orig_bytes, expected_nl, expect_bom in variants:
                with self.subTest(variant=label):
                    dest = t / f"ws-{label}"
                    dest.mkdir()
                    agents_md = dest / "AGENTS.md"
                    agents_md.write_bytes(orig_bytes)

                    res1 = install_pack("line-ending-pack", "codex", dest_dir=dest, source_root=src_root)
                    self.assertTrue(res1["ok"], res1)
                    after_first = agents_md.read_bytes()
                    self.assertEqual(after_first.startswith(b"\xef\xbb\xbf"), expect_bom)
                    self.assertFalse(after_first.startswith(b"\xef\xbb\xbf\xef\xbb\xbf"))
                    if expected_nl == b"\n":
                        self.assertNotIn(b"\r", after_first)
                    else:
                        self.assertNotIn(b"\r\r\n", after_first)
                        self.assertEqual(after_first.replace(b"\r\n", b"").count(b"\n"), 0)
                        self.assertGreater(after_first.count(b"\r\n"), 0)
                    self.assertEqual(
                        after_first.decode("utf-8-sig").count("<!-- vericrate:start:line-ending-pack -->"),
                        1,
                    )
                    drift = verify_installed_drift(dest, target="codex")
                    self.assertTrue(drift["ok"], drift)

                    # Re-running codex install must be byte-for-byte idempotent
                    res2 = install_pack("line-ending-pack", "codex", dest_dir=dest, source_root=src_root)
                    self.assertTrue(res2["ok"], res2)
                    self.assertEqual(agents_md.read_bytes(), after_first)

                    # Removing codex target must restore AGENTS.md 1-byte-for-1-byte
                    rm = remove_pack("line-ending-pack", "codex", dest_dir=dest)
                    self.assertTrue(rm["ok"], rm)
                    self.assertEqual(agents_md.read_bytes(), orig_bytes)

            # Removing a BOM-prefixed AGENTS.md that holds only a managed block deletes the file cleanly
            bom_only_dir = t / "ws-bom-only"
            bom_only_dir.mkdir()
            bom_only_agents = bom_only_dir / "AGENTS.md"
            bom_only_agents.write_bytes(
                b"\xef\xbb\xbf<!-- vericrate:start:line-ending-pack -->\r\nbody\r\n<!-- vericrate:end:line-ending-pack -->\r\n"
            )
            self.assertEqual(_remove_managed_block(bom_only_agents, "line-ending-pack"), (True, True))
            self.assertFalse(bom_only_agents.exists())

            # Leading managed block + user footer under BOM+CRLF: idempotent upsert & exact byte restoration
            lead_dir = t / "ws-bom-crlf-leading"
            lead_dir.mkdir()
            lead_agents = lead_dir / "AGENTS.md"
            lead_agents.write_bytes(
                b"\xef\xbb\xbf<!-- vericrate:start:line-ending-pack -->\r\nold\r\n<!-- vericrate:end:line-ending-pack -->\r\n\r\n## User Footer\r\n"
            )
            install_pack("line-ending-pack", "codex", dest_dir=lead_dir, source_root=src_root)
            lead_after_1 = lead_agents.read_bytes()
            self.assertTrue(lead_after_1.startswith(b"\xef\xbb\xbf<!-- vericrate:start:line-ending-pack -->\r\n"))
            self.assertNotIn(b"\r\r\n", lead_after_1)
            self.assertEqual(lead_after_1.replace(b"\r\n", b"").count(b"\n"), 0)
            install_pack("line-ending-pack", "codex", dest_dir=lead_dir, source_root=src_root)
            self.assertEqual(lead_agents.read_bytes(), lead_after_1)
            remove_pack("line-ending-pack", "codex", dest_dir=lead_dir)
            self.assertEqual(lead_agents.read_bytes(), b"\xef\xbb\xbf## User Footer\r\n")

            # Multi-pack middle block removal under BOM+CRLF preserves BOM, CRLF, and surrounding blocks
            _create_clean_pack_with_examples(src_root, slug="line-ending-pack-two", gated=False)
            mid_dir = t / "ws-bom-crlf-multi"
            mid_dir.mkdir()
            mid_agents = mid_dir / "AGENTS.md"
            mid_orig = b"\xef\xbb\xbf# Header\r\n\r\nBase rule.\r\n"
            mid_agents.write_bytes(mid_orig)
            install_pack("line-ending-pack", "codex", dest_dir=mid_dir, source_root=src_root)
            install_pack("line-ending-pack-two", "codex", dest_dir=mid_dir, source_root=src_root)
            remove_pack("line-ending-pack", "codex", dest_dir=mid_dir)
            mid_after_rm1 = mid_agents.read_bytes()
            self.assertTrue(mid_after_rm1.startswith(b"\xef\xbb\xbf# Header\r\n"))
            self.assertEqual(mid_after_rm1.replace(b"\r\n", b"").count(b"\n"), 0)
            self.assertTrue(verify_installed_drift(mid_dir, target="codex")["ok"])
            remove_pack("line-ending-pack-two", "codex", dest_dir=mid_dir)
            self.assertEqual(mid_agents.read_bytes(), mid_orig)

            # Empty, BOM-only, mixed tie-break, bare CR, and \r\r\n non-amplification edge cases
            edge_cases = [
                ("empty", b"", b"\n", False),
                ("bom-empty", b"\xef\xbb\xbf", b"\n", True),
                ("mixed-tie-crlf", b"line1\r\nline2\n", b"\r\n", False),
                ("mixed-majority-lf", b"line1\nline2\nline3\r\n", b"\n", False),
                ("bare-cr", b"line1\rline2\r", b"\n", False),
                ("double-cr-crlf", b"line1\r\r\nline2\r\n", b"\r\n", False),
            ]
            for elabel, raw_in, exp_nl, exp_bom in edge_cases:
                with self.subTest(edge=elabel):
                    ed = t / f"ws-edge-{elabel}"
                    ed.mkdir()
                    ea = ed / "AGENTS.md"
                    ea.write_bytes(raw_in)
                    install_pack("line-ending-pack", "codex", dest_dir=ed, source_root=src_root)
                    out_raw = ea.read_bytes()
                    self.assertEqual(out_raw.startswith(b"\xef\xbb\xbf"), exp_bom)
                    self.assertNotIn(b"\r\r\n", out_raw)
                    if exp_nl == b"\n":
                        self.assertNotIn(b"\r", out_raw)
                    else:
                        self.assertEqual(out_raw.replace(b"\r\n", b"").count(b"\n"), 0)

            # Non-regular AGENTS.md (directory) fails closed before mutating .codex/skills/<slug>
            nonreg_dir = t / "ws-nonreg-agents"
            (nonreg_dir / "AGENTS.md").mkdir(parents=True)
            with self.assertRaises(ValueError):
                install_pack("line-ending-pack", "codex", dest_dir=nonreg_dir, source_root=src_root)
            self.assertFalse((nonreg_dir / ".codex").exists())

            # Fresh generated files across all 5 targets (plus receipt.json) must be deterministic UTF-8 LF without BOM
            fresh = t / "ws-fresh-lf"
            fresh.mkdir()
            for target in SUPPORTED_TARGETS:
                res = install_pack("line-ending-pack", target, dest_dir=fresh, source_root=src_root)
                self.assertTrue(res["ok"], res)
            generated_paths = [
                fresh / ".vericrate" / "mcp-config.json",
                fresh / ".vericrate" / "receipt.json",
                fresh / ".claude" / "skills" / "line-ending-pack" / "SKILL.md",
                fresh / ".cursor" / "rules" / "line-ending-pack.mdc",
                fresh / ".codex" / "skills" / "line-ending-pack" / "SKILL.md",
                fresh / "AGENTS.md",
                fresh / ".agents" / "skills" / "line-ending-pack" / "SKILL.md",
            ]
            for gpath in generated_paths:
                with self.subTest(generated=gpath.relative_to(fresh).as_posix()):
                    raw = gpath.read_bytes()
                    self.assertNotIn(b"\r", raw)
                    self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))

    def test_render_cursor_mdc_escapes_backslashes_newlines_and_quotes_for_valid_yaml(self) -> None:
        tricky_summary = (
            'Audit C:\\Users\\audit\\rules\\p\\q and "strict" checks\x00\x07\x1b[31m\x7f\x9b\ufffe\n'
            "Second line:\u2028key: val # comment\r\n"
            "Third\u2029<!-- vericrate:end:yaml-escape-pack --> Trailing backslash \\"
        )
        manifest = {
            "id": "yaml-escape-pack",
            "version": "1.0.0",
            "bundle_sha256": "b" * 64,
            "summary": tricky_summary,
        }
        rendered = _render_cursor_mdc(manifest, "# Rule Body\nVerify output.\n", has_verifier=True, has_examples=True)
        self.assertTrue(rendered.startswith("---\n"))
        _, frontmatter, rest = rendered.split("---\n", 2)
        self.assertIn("# Rule Body", rest)

        desc_lines = [ln for ln in frontmatter.splitlines() if ln.startswith("description:")]
        self.assertEqual(len(desc_lines), 1)
        raw_scalar = desc_lines[0].split("description:", 1)[1].strip()
        expected_desc = (
            "Audit C:\\Users\\audit\\rules\\p\\q and 'strict' checks [31m "
            "Second line: key: val # comment Third <!-- vericrate:end:yaml-escape-pack --> Trailing backslash \\"
        )
        # JSON double-quoted string parser enforces strict YAML 1.2 / PyYAML escape & control-char validity
        self.assertEqual(json.loads(raw_scalar), expected_desc)

        parsed = parse_yaml_lite(frontmatter, reject_duplicate_keys=True)
        self.assertEqual(parsed["description"], expected_desc)
        self.assertEqual(parsed["globs"], [])
        self.assertIs(parsed["alwaysApply"], False)
        self.assertEqual(parsed["vericrate_id"], "yaml-escape-pack")
        self.assertEqual(parsed["vericrate_version"], "1.0.0")
        self.assertEqual(parsed["vericrate_sha256"], "b" * 64)

        # End-to-end cursor & codex install + drift verification with backslash/newline/control-char/marker summary
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            src_root = t / "src"
            pack_dir = _create_clean_pack_with_examples(src_root, slug="yaml-escape-pack", gated=False)
            mpath = pack_dir / "vericrate.json"
            mdoc = json.loads(mpath.read_text(encoding="utf-8"))
            mdoc["summary"] = tricky_summary
            mpath.write_text(json.dumps(mdoc, indent=2) + "\n", encoding="utf-8")
            mdoc["bundle_sha256"] = compute_bundle_sha256(pack_dir)[0]
            mpath.write_text(json.dumps(mdoc, indent=2) + "\n", encoding="utf-8")

            dest = t / "proj"
            dest.mkdir()
            for tgt in ("cursor", "codex", "claude", "antigravity"):
                res = install_pack("yaml-escape-pack", tgt, dest_dir=dest, source_root=src_root)
                self.assertTrue(res["ok"], res)
            mdc_raw = (dest / ".cursor" / "rules" / "yaml-escape-pack.mdc").read_bytes()
            self.assertNotIn(b"\r", mdc_raw)
            _, mounted_fm, _ = mdc_raw.decode("utf-8").split("---\n", 2)
            self.assertEqual(parse_yaml_lite(mounted_fm, reject_duplicate_keys=True)["description"], expected_desc)
            agents_txt = (dest / "AGENTS.md").read_text(encoding="utf-8")
            self.assertEqual(agents_txt.count("<!-- vericrate:end:yaml-escape-pack -->"), 1)
            drift = verify_installed_drift(dest)
            self.assertTrue(drift["ok"], drift)

            # Local --source pack with mismatched manifest["id"] fails closed before rendering YAML
            bad_pack_dir = _create_clean_pack_with_examples(src_root, slug="id-mismatch-pack", gated=False)
            bad_mpath = bad_pack_dir / "vericrate.json"
            bad_mdoc = json.loads(bad_mpath.read_text(encoding="utf-8"))
            bad_mdoc["id"] = 'injected"\nalwaysApply: true'
            bad_mpath.write_text(json.dumps(bad_mdoc, indent=2) + "\n", encoding="utf-8")
            bad_mdoc["bundle_sha256"] = compute_bundle_sha256(bad_pack_dir)[0]
            bad_mpath.write_text(json.dumps(bad_mdoc, indent=2) + "\n", encoding="utf-8")
            bad_dest = t / "proj-bad-id"
            bad_dest.mkdir()
            with self.assertRaises(ValueError) as ctx_id:
                install_pack("id-mismatch-pack", "cursor", dest_dir=bad_dest, source_root=src_root)
            self.assertIn("manifest id", str(ctx_id.exception))
            self.assertFalse((bad_dest / ".cursor").exists())

    def test_find_repo_root_ignores_packaged_vericrate_cli_schemas_and_accepts_real_repo(self) -> None:
        from vericrate_cli import installer as _inst

        pkg_dir = Path(_inst.__file__).resolve().parent
        self.assertTrue((pkg_dir / "schemas" / "verified-item.schema.json").is_file())
        # Must NOT return the bundled vericrate_cli package directory itself
        found_from_pkg = _inst._find_repo_root(pkg_dir)
        self.assertNotEqual(found_from_pkg, pkg_dir)
        self.assertEqual(found_from_pkg, ROOT.resolve())

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # 1. Installed wheel / site-packages layout: vericrate_cli/__init__.py + schemas/verified-item.schema.json
            fake_pkg = t / "site-packages" / "vericrate_cli"
            (fake_pkg / "schemas").mkdir(parents=True)
            (fake_pkg / "__init__.py").write_text('__version__ = "0.3.5"\n', encoding="utf-8")
            (fake_pkg / "schemas" / "verified-item.schema.json").write_text("{}", encoding="utf-8")
            self.assertIsNone(_inst._find_repo_root(fake_pkg))

            # 2. Stray schemas/verified-item.schema.json without any repo content markers -> None
            stray = t / "stray-dir"
            (stray / "schemas").mkdir(parents=True)
            (stray / "schemas" / "verified-item.schema.json").write_text("{}", encoding="utf-8")
            self.assertIsNone(_inst._find_repo_root(stray))

            # 3. Genuine minimal repo root (schemas/ + packs/) -> found
            real_repo = t / "real-repo"
            (real_repo / "schemas").mkdir(parents=True)
            (real_repo / "packs").mkdir(parents=True)
            (real_repo / "schemas" / "verified-item.schema.json").write_text("{}", encoding="utf-8")
            self.assertEqual(_inst._find_repo_root(real_repo / "packs"), real_repo.resolve())

            # 4. Symlinked schemas/ directory rejected
            with mock.patch.object(
                _inst,
                "_is_link_or_junction",
                side_effect=lambda p: p == (real_repo.resolve() / "schemas"),
            ):
                self.assertIsNone(_inst._find_repo_root(real_repo))

    def test_remove_pack_prunes_empty_target_dirs_and_autogenerated_agents_stub(self) -> None:
        from vericrate_cli.installer_helpers import prune_empty_parent_dirs

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            src_root = t / "src"
            _create_clean_pack_with_examples(src_root, slug="cleanup-pack", gated=False)

            # 1. Fresh workspace: installing & removing all 5 targets leaves zero empty target dirs or 29B AGENTS.md stub
            ws = t / "ws-clean"
            ws.mkdir()
            for target in SUPPORTED_TARGETS:
                install_pack("cleanup-pack", target, dest_dir=ws, source_root=src_root)
            self.assertTrue((ws / "AGENTS.md").is_file())
            for target in SUPPORTED_TARGETS:
                res = remove_pack("cleanup-pack", target, dest_dir=ws)
                self.assertTrue(res["ok"], res)
            for leftover in (".claude", ".cursor", ".codex", ".agents", ".vericrate", "AGENTS.md"):
                self.assertFalse((ws / leftover).exists(), f"Expected {leftover} to be cleaned up")

            # 2. Removing a non-installed pack raises FileNotFoundError WITHOUT deleting pre-existing empty .vericrate/
            ws_empty = t / "ws-preexisting-empty"
            (ws_empty / ".vericrate").mkdir(parents=True)
            with self.assertRaises(FileNotFoundError):
                remove_pack("cleanup-pack", "mcp", dest_dir=ws_empty)
            self.assertTrue((ws_empty / ".vericrate").is_dir())

            # 3. .vericrate/catalog-state.json MUST remain intact when removing the last pack
            ws_state = t / "ws-with-state"
            ws_state.mkdir()
            install_pack("cleanup-pack", "claude", dest_dir=ws_state, source_root=src_root)
            state_file = ws_state / ".vericrate" / "catalog-state.json"
            state_file.write_text('{"keep": true}\n', encoding="utf-8")
            remove_pack("cleanup-pack", "claude", dest_dir=ws_state)
            self.assertFalse((ws_state / ".claude").exists())
            self.assertFalse((ws_state / ".vericrate" / "receipt.json").exists())
            self.assertTrue(state_file.is_file())

            # 4. BOM-prefixed user AGENTS.md with identical heading text is NOT mistaken for auto-stub and is preserved
            ws_bom = t / "ws-bom-heading"
            ws_bom.mkdir()
            bom_agents = ws_bom / "AGENTS.md"
            bom_orig = b"\xef\xbb\xbf# Project Agent Instructions\r\n"
            bom_agents.write_bytes(bom_orig)
            install_pack("cleanup-pack", "codex", dest_dir=ws_bom, source_root=src_root)
            remove_pack("cleanup-pack", "codex", dest_dir=ws_bom)
            self.assertTrue(bom_agents.is_file())
            self.assertEqual(bom_agents.read_bytes(), bom_orig)

            # 5. CRLF auto-generated AGENTS.md (e.g. git autocrlf) without BOM IS cleaned up
            ws_crlf = t / "ws-crlf-stub"
            ws_crlf.mkdir()
            install_pack("cleanup-pack", "codex", dest_dir=ws_crlf, source_root=src_root)
            crlf_agents = ws_crlf / "AGENTS.md"
            crlf_agents.write_bytes(crlf_agents.read_bytes().replace(b"\n", b"\r\n"))
            remove_pack("cleanup-pack", "codex", dest_dir=ws_crlf)
            self.assertFalse(crlf_agents.exists())
            self.assertFalse((ws_crlf / ".codex").exists())

            # 6. prune_empty_parent_dirs never unlinks symlinks/junctions
            outside = t / "outside-keep"
            outside.mkdir()
            (outside / "keep.txt").write_text("safe", encoding="utf-8")
            ws_link = t / "ws-link-prune"
            (ws_link / ".claude").mkdir(parents=True)
            linked_skills = ws_link / ".claude" / "skills"
            created = False
            try:
                os.symlink(outside, linked_skills, target_is_directory=True)
                created = True
            except OSError:
                if os.name == "nt":
                    proc = subprocess.run(
                        ["cmd", "/c", "mklink", "/J", str(linked_skills), str(outside)],
                        capture_output=True,
                        check=False,
                    )
                    created = proc.returncode == 0
            if created:
                try:
                    prune_empty_parent_dirs(
                        ws_link,
                        (linked_skills, ws_link / ".claude"),
                        is_link_fn=installer_is_link_or_junction,
                    )
                    self.assertTrue(installer_is_link_or_junction(linked_skills))
                    self.assertTrue((outside / "keep.txt").is_file())
                finally:
                    installer_safe_remove_path(linked_skills)

            # 7. prune_empty_parent_dirs works on relative paths AND blocks intermediate symlink ancestors
            ws_rel = t / "ws-rel-prune"
            (ws_rel / ".claude" / "skills").mkdir(parents=True)
            old_cwd = Path.cwd()
            try:
                os.chdir(t)
                rel_ws = Path("ws-rel-prune")
                prune_empty_parent_dirs(
                    rel_ws,
                    (rel_ws / ".claude" / "skills", rel_ws / ".claude"),
                    is_link_fn=installer_is_link_or_junction,
                )
            finally:
                os.chdir(old_cwd)
            self.assertFalse((ws_rel / ".claude").exists())

            ws_mid = t / "ws-mid-link"
            (ws_mid / ".claude" / "skills").mkdir(parents=True)
            mid_claude = ws_mid / ".claude"
            prune_empty_parent_dirs(
                ws_mid,
                (mid_claude / "skills", mid_claude),
                is_link_fn=lambda p: p == Path(os.path.abspath(str(mid_claude))),
            )
            self.assertTrue((mid_claude / "skills").is_dir())

    def test_list_source_broken_json_reports_path_and_hint_and_next_step_cross_platform_python(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # 1. Direct broken catalog file -> ValueError includes exact path and build-catalog hint
            broken_file = t / "broken-catalog.json"
            broken_file.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(ValueError) as ctx_f:
                list_catalog_items(source_root=broken_file)
            self.assertIn(str(broken_file.resolve()), str(ctx_f.exception))
            self.assertIn("build-catalog", str(ctx_f.exception))

            # 2. Directory containing broken catalog.json -> ValueError includes path and hint
            broken_dir = t / "broken-dir"
            broken_dir.mkdir()
            cat_in_dir = broken_dir / "catalog.json"
            cat_in_dir.write_bytes(b"\xff\xfe{bad utf8")
            with self.assertRaises(ValueError) as ctx_d:
                list_catalog_items(source_root=broken_dir)
            self.assertIn(str(cat_in_dir.resolve()), str(ctx_d.exception))
            self.assertIn("build-catalog", str(ctx_d.exception))

            # 3. Broken local pack vericrate.json in install_pack --source -> ValueError names file path
            bad_pack_src = t / "bad-pack-src"
            (bad_pack_src / "broken-pack").mkdir(parents=True)
            bad_manifest = bad_pack_src / "broken-pack" / "vericrate.json"
            bad_manifest.write_text("{broken", encoding="utf-8")
            with self.assertRaises(ValueError) as ctx_p:
                install_pack("broken-pack", "claude", dest_dir=t / "dst-bad", source_root=bad_pack_src)
            self.assertIn(str(bad_manifest.resolve()), str(ctx_p.exception))

            # 4. Cross-platform next_step: os.name == 'nt' -> 'python ...', os.name == 'posix' -> 'python3 ...'
            from vericrate_cli.installer_helpers import python_cli_cmd

            with mock.patch("os.name", "nt"):
                self.assertEqual(python_cli_cmd(), "python")
            with mock.patch("os.name", "posix"):
                self.assertEqual(python_cli_cmd(), "python3")

            src_root = t / "src-ok"
            _create_clean_pack_with_examples(src_root, slug="xplat-pack", gated=False)
            for py_bin in ("python", "python3"):
                with self.subTest(py_bin=py_bin):
                    dst = t / f"dst-{py_bin}"
                    dst.mkdir()
                    with mock.patch("vericrate_cli.installer.python_cli_cmd", return_value=py_bin):
                        for tgt, rel_v in (
                            ("claude", ".claude/skills/xplat-pack/verify.py"),
                            ("cursor", ".cursor/rules/xplat-pack/verify.py"),
                            ("codex", ".codex/skills/xplat-pack/verify.py"),
                            ("antigravity", ".agents/skills/xplat-pack/verify.py"),
                        ):
                            res = install_pack("xplat-pack", tgt, dest_dir=dst, source_root=src_root)
                            self.assertEqual(res["next_step"], f"{py_bin} {rel_v} --self-test")
                    # Drift verification stays green regardless of next_step OS prefix
                    self.assertTrue(verify_installed_drift(dst)["ok"])

    def test_catalog_sitemap_conditional_bundles_and_llms_txt_complete_cli_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # 1. Open-core standalone build (0 gated items) -> sitemap.xml MUST NOT include /bundles
            free_repo = t / "free-repo"
            _create_clean_pack_with_examples(free_repo / "packs", slug="open-free-pack", gated=False)
            free_out = t / "free-out"
            res_free = build_catalog(
                free_repo,
                out_dir=free_out,
                schema_path=ROOT / "schemas" / "verified-item.schema.json",
            )
            self.assertTrue(res_free["ok"], res_free)
            free_sitemap = (free_out / "sitemap.xml").read_text(encoding="utf-8")
            self.assertNotIn("/bundles", free_sitemap)
            self.assertIn("https://vericrate.dev/library/open-free-pack", free_sitemap)

            # llms.txt includes all CLI subcommands & key flags matching cli.py 1:1
            llms_txt = (free_out / "llms.txt").read_text(encoding="utf-8")
            for expected_tok in (
                "uvx vericrate init ",
                "uvx vericrate registry seal ",
                "uvx vericrate build-catalog ",
                "--sync-fallbacks",
                "--catalog-seq",
                "uvx vericrate catalog keygen [--out-private <key.json>] [--out-public <pub.json>]",
                "uvx vericrate catalog sign <catalog.json> [--key <key>] [--catalog-seq <N>]",
                "uvx vericrate catalog verify <catalog.json> [--pubkey <key>] [--catalog-sha256 <sha>] [--min-catalog-seq <N>] [--catalog-state <path>]",
            ):
                self.assertIn(expected_tok, llms_txt)

            # 2. Catalog containing >=1 gated item -> sitemap.xml conditionally includes /bundles
            extra_gated = t / "extra-gated"
            _create_clean_pack_with_examples(extra_gated, slug="pro-gated-pack", gated=True)
            hosted_out = t / "hosted-out"
            res_hosted = build_catalog(
                free_repo,
                out_dir=hosted_out,
                extra_packs_dirs=[extra_gated],
                schema_path=ROOT / "schemas" / "verified-item.schema.json",
            )
            self.assertTrue(res_hosted["ok"], res_hosted)
            hosted_sitemap = (hosted_out / "sitemap.xml").read_text(encoding="utf-8")
            self.assertIn("<loc>https://vericrate.dev/bundles</loc>", hosted_sitemap)


if __name__ == "__main__":
    unittest.main()
