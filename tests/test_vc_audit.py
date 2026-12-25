from __future__ import annotations

import ast
import io
import json
import os
import stat
import subprocess
import sys
import tarfile
import tempfile
import unittest
import warnings
import zipfile
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import vc_audit  # noqa: E402


def _write_tgz(
    path: Path,
    entries: dict[str, bytes | tuple[str, str]] | list[tuple[str, bytes | tuple[str, str]]],
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    items = list(entries.items()) if isinstance(entries, dict) else list(entries)
    with tarfile.open(path, "w:gz") as tf:
        for name, spec in items:
            info = tarfile.TarInfo(name=name)
            if isinstance(spec, tuple) and spec[0] == "symlink":
                info.type = tarfile.SYMTYPE
                info.linkname = spec[1]
                tf.addfile(info)
            elif isinstance(spec, tuple) and spec[0] == "dir":
                info.type = tarfile.DIRTYPE
                tf.addfile(info)
            else:
                assert isinstance(spec, (bytes, bytearray))
                info.size = len(spec)
                tf.addfile(info, io.BytesIO(spec))


def _write_wheel(
    path: Path,
    entries: list[tuple[str, bytes, int | None]],
) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with warnings.catch_warnings():
        warnings.filterwarnings("ignore", message="Duplicate name:", category=UserWarning)
        with zipfile.ZipFile(path, "w") as zf:
            for name, data, mode in entries:
                zi = zipfile.ZipInfo(name)
                if mode is not None:
                    zi.external_attr = mode << 16
                zf.writestr(zi, data)


def _init_git_repo(root: Path, *, email: str = vc_audit.EXPECTED_GIT_EMAIL, ignore_local: bool = True) -> None:
    if ignore_local:
        (root / ".gitignore").write_text(".agents/local/\ntmp/\n", encoding="utf-8")
    else:
        (root / ".gitignore").write_text("tmp/\n", encoding="utf-8")
    subprocess.run(["git", "init"], cwd=str(root), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Test Maintainer"], cwd=str(root), check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", email], cwd=str(root), check=True, capture_output=True)


def _seed_synthetic_repo(
    root: Path,
    *,
    version: str = "0.3.0",
    with_valid_archives: bool = False,
) -> dict[str, bytes]:
    (root / "AGENTS.md").write_text("# Agents\nShort constitution.\n", encoding="utf-8")
    (root / "ROADMAP.md").write_text(
        "# Roadmap\n"
        "- Published (`6` automated open-core tests: `3` Python + `3` Node: `2` workspace guard + `1` MCP server tests).\n",
        encoding="utf-8",
    )
    (root / "README.md").write_text(
        "# VeriCrate\n"
        "- tests/: 6 automated open-core tests (3 Python + 3 Node: 2 workspace guard + 1 MCP server tests)\n",
        encoding="utf-8",
    )
    (root / "docs").mkdir(parents=True, exist_ok=True)
    (root / "docs" / "CANONICALIZATION.md").write_text("# Canonicalization\n", encoding="utf-8")
    (root / "LICENSE").write_text("MIT License\n", encoding="utf-8")

    schemas = {
        "verified-item.schema.json": b'{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object"}\n',
        "tier0-prompt-injection-rules.json": b'{"version":1,"rules":[]}\n',
    }
    (root / "schemas").mkdir(parents=True, exist_ok=True)
    (root / "schemas" / "verified-item.schema.json").write_bytes(schemas["verified-item.schema.json"])

    cli_schema_dir = root / "packages" / "cli" / "vericrate_cli" / "schemas"
    cli_schema_dir.mkdir(parents=True, exist_ok=True)
    for k, v in schemas.items():
        (cli_schema_dir / k).write_bytes(v)

    (root / "packages" / "cli" / "pyproject.toml").write_text(
        f'[project]\nname = "vericrate"\nversion = "{version}"\n',
        encoding="utf-8",
    )
    (root / "packages" / "cli" / "vericrate_cli" / "__init__.py").write_text(
        f'__version__ = "{version}"\n',
        encoding="utf-8",
    )
    (root / "packages" / "cli" / "package.json").write_text(
        json.dumps({"name": "vericrate", "version": version}) + "\n",
        encoding="utf-8",
    )

    mcp_dir = root / "packages" / "mcp"
    mcp_dir.mkdir(parents=True, exist_ok=True)
    (mcp_dir / "package.json").write_text(
        json.dumps(
            {
                "name": "@vericrate/mcp",
                "version": version,
                "mcpName": "io.github.kpcpark/vericrate",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (mcp_dir / "server.mjs").write_text(
        f'export const SERVER_INFO = {{\n  name: "vericrate-mcp",\n  version: "{version}",\n}};\n',
        encoding="utf-8",
    )
    (root / "server.json").write_text(
        json.dumps(
            {
                "name": "io.github.kpcpark/vericrate",
                "version": version,
                "packages": [{"registryType": "npm", "identifier": "@vericrate/mcp", "version": version}],
            }
        )
        + "\n",
        encoding="utf-8",
    )

    fb_doc = {
        "schema_version": "1.0",
        "generated_at": "2026-12-23T00:00:00Z",
        "engine_version": f"vericrate-cli/{version}",
        "base_url": vc_audit.DEFAULT_BASE_URL,
        "gate_url": vc_audit.DEFAULT_GATE_URL,
        "counts": {
            "total": 0,
            "registry": 0,
            "library": 0,
            "formal_spec": 0,
            "enterprise_sop": 0,
            "technical_verification": 0,
        },
        "items": [],
    }
    fb_bytes = (json.dumps(fb_doc, indent=2) + "\n").encode("utf-8")
    (mcp_dir / "catalog.fallback.json").write_bytes(fb_bytes)

    plugin_dir = root / "plugins" / "vericrate"
    (plugin_dir / "assets").mkdir(parents=True, exist_ok=True)
    (plugin_dir / "scripts").mkdir(parents=True, exist_ok=True)
    (plugin_dir / "skills" / "vericrate-discover").mkdir(parents=True, exist_ok=True)
    (plugin_dir / "plugin.json").write_text(
        json.dumps(
            {
                "$schema": "https://antigravity.google/schemas/v1/plugin.json",
                "name": "vericrate",
                "displayName": "VeriCrate",
                "version": "1.0.0",
                "description": "Discover verified AI agent packs and Lean 4 formal specs via read-only MCP.",
                "logo": "assets/logo.svg",
                "suggestedPrompts": ["Search VeriCrate packs"],
                "author": {"name": "Yoon-Jong Lee", "url": "https://github.com/kpcpark"},
                "homepage": "https://vericrate.dev",
                "repository": "https://github.com/kpcpark/vericrate",
                "license": "MIT",
                "keywords": ["vericrate", "mcp"],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (plugin_dir / "README.md").write_text("# VeriCrate Plugin\n", encoding="utf-8")
    (plugin_dir / "LICENSE").write_bytes((root / "LICENSE").read_bytes())
    (plugin_dir / "assets" / "logo.svg").write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" width="128" height="128" viewBox="0 0 128 128">'
        '<rect x="12" y="12" width="104" height="104" rx="22" fill="#0b1220"/></svg>\n',
        encoding="utf-8",
    )
    (plugin_dir / "mcp_config.json").write_text(
        json.dumps(
            {
                "mcpServers": {
                    "discovery": {
                        "command": "node",
                        "args": [
                            "${PLUGIN_ROOT}/scripts/server.mjs",
                            "--catalog-url",
                            "https://vericrate.dev/catalog.json",
                        ],
                    }
                }
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    (plugin_dir / "scripts" / "server.mjs").write_bytes((mcp_dir / "server.mjs").read_bytes())
    (plugin_dir / "scripts" / "catalog.fallback.json").write_bytes(fb_bytes)
    (plugin_dir / "skills" / "vericrate-discover" / "SKILL.md").write_text(
        "---\nname: vericrate-discover\ndescription: Discover VeriCrate packs via MCP.\n---\n\n# Discover\n",
        encoding="utf-8",
    )

    tests_dir = root / "tests"
    tests_dir.mkdir(parents=True, exist_ok=True)
    # Unique module name per temp root so sys.modules never collides across test cases
    mod_suffix = root.name.replace("-", "_")
    (tests_dir / f"test_syn_{mod_suffix}.py").write_text(
        "import unittest\n"
        "class SyntheticDiscoveryOnly(unittest.TestCase):\n"
        "    def test_one(self): raise RuntimeError('must never execute during audit')\n"
        "    def test_two(self): raise RuntimeError('must never execute during audit')\n"
        "    def test_three(self): raise RuntimeError('must never execute during audit')\n",
        encoding="utf-8",
    )
    (tests_dir / "test_agent_guard.mjs").write_text(
        "// test('commented out')\n"
        "/* test('block commented') */\n"
        "const re = /abc/; re.test('abc');\n"
        "test('guard one', () => {});\n"
        "test('guard two', () => {});\n",
        encoding="utf-8",
    )
    (tests_dir / "test_mcp_server.mjs").write_text(
        "test('mcp one', async () => {});\n",
        encoding="utf-8",
    )

    if with_valid_archives:
        arch = root / "tmp" / "release-dryrun"
        _write_wheel(
            arch / "pypi" / f"vericrate-{version}-py3-none-any.whl",
            [("vericrate_cli/schemas/", b"", stat.S_IFDIR | 0o755)]
            + [(f"vericrate_cli/schemas/{k}", v, stat.S_IFREG | 0o644) for k, v in schemas.items()],
        )
        _write_tgz(
            arch / "pypi" / f"vericrate-{version}.tar.gz",
            [(f"vericrate-{version}/vericrate_cli/schemas", ("dir", ""))]
            + [(f"vericrate-{version}/vericrate_cli/schemas/{k}", v) for k, v in schemas.items()],
        )
        _write_tgz(
            arch / "npm" / f"vericrate-{version}.tgz",
            [("./package/vericrate_cli/schemas", ("dir", ""))]
            + [(f"./package/vericrate_cli/schemas/{k}", v) for k, v in schemas.items()],
        )
        _write_tgz(
            arch / "npm" / f"vericrate-mcp-{version}.tgz",
            {
                "package/server.mjs": (mcp_dir / "server.mjs").read_bytes(),
                "package/catalog.fallback.json": fb_bytes,
            },
        )
    return schemas


class VcAuditTests(unittest.TestCase):
    def test_no_network_imports_in_vc_audit(self) -> None:
        src = (SCRIPTS_DIR / "vc_audit.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        forbidden = {"urllib", "http", "socket", "ssl", "ftplib", "requests", "httpx", "aiohttp"}
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn(alias.name.split(".")[0], forbidden)
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn(node.module.split(".")[0], forbidden)

    def test_doc_byte_budgets_pass_warn_and_fail(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "AGENTS.md").write_bytes(b"a" * (14 * 1024))
            (ws / "ROADMAP.md").write_bytes(b"r" * (10 * 1024))
            self.assertEqual(vc_audit.check_doc_byte_budgets(ws)["status"], "PASS")

            (ws / "AGENTS.md").write_bytes(b"a" * (19 * 1024))
            res_warn = vc_audit.check_doc_byte_budgets(ws)
            self.assertEqual(res_warn["status"], "WARN")
            self.assertEqual(res_warn["details"]["files"]["AGENTS.md"]["status"], "WARN")

            (ws / "AGENTS.md").write_bytes(b"a" * (23 * 1024))
            self.assertEqual(vc_audit.check_doc_byte_budgets(ws)["status"], "FAIL")

            (ws / "AGENTS.md").write_bytes(b"a" * 100)
            (ws / "ROADMAP.md").write_bytes(b"r" * (21 * 1024))
            self.assertEqual(vc_audit.check_doc_byte_budgets(ws)["status"], "WARN")

            (ws / "ROADMAP.md").write_bytes(b"r" * (31 * 1024))
            self.assertEqual(vc_audit.check_doc_byte_budgets(ws)["status"], "FAIL")

    def test_release_manifest_parity_and_mcp_identity(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            _seed_synthetic_repo(ws, version="0.3.0")
            self.assertEqual(vc_audit.check_release_manifest_parity(ws, expected_version="0.3.0")["status"], "PASS")
            self.assertEqual(vc_audit.check_release_manifest_parity(ws, expected_version="0.3.1")["status"], "FAIL")

            # Mismatch one of the 7 fields
            (ws / "packages" / "mcp" / "server.mjs").write_text(
                'export const SERVER_INFO = { name: "vericrate-mcp", version: "0.2.9" };\n',
                encoding="utf-8",
            )
            self.assertEqual(vc_audit.check_release_manifest_parity(ws)["status"], "FAIL")

            # Restore version, break mcpName (None == None trap)
            _seed_synthetic_repo(ws, version="0.3.0")
            mcp_pkg = json.loads((ws / "packages" / "mcp" / "package.json").read_text(encoding="utf-8"))
            srv = json.loads((ws / "server.json").read_text(encoding="utf-8"))
            mcp_pkg.pop("mcpName")
            srv.pop("name")
            (ws / "packages" / "mcp" / "package.json").write_text(json.dumps(mcp_pkg), encoding="utf-8")
            (ws / "server.json").write_text(json.dumps(srv), encoding="utf-8")
            self.assertEqual(vc_audit.check_release_manifest_parity(ws)["status"], "FAIL")

            # Whitespace-padded version rejected (1:1 with release.yml ver.strip() == ver)
            _seed_synthetic_repo(ws, version="0.3.0")
            (ws / "packages" / "cli" / "package.json").write_text(
                json.dumps({"name": "vericrate", "version": " 0.3.0 "}), encoding="utf-8"
            )
            self.assertEqual(vc_audit.check_release_manifest_parity(ws)["status"], "FAIL")

    def test_schemas_byte_parity_subset_and_bom_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            _seed_synthetic_repo(ws)
            self.assertEqual(vc_audit.check_schemas_byte_parity(ws)["status"], "PASS")

            # UTF-8 BOM rejected
            bom_path = ws / "packages" / "cli" / "vericrate_cli" / "schemas" / "tier0-prompt-injection-rules.json"
            bom_path.write_bytes(b"\xef\xbb\xbf" + bom_path.read_bytes())
            self.assertEqual(vc_audit.check_schemas_byte_parity(ws)["status"], "FAIL")

            # Byte divergence between root schemas/ and CLI schemas/ rejected
            _seed_synthetic_repo(ws)
            (ws / "schemas" / "verified-item.schema.json").write_bytes(b'{"type":"object","title":"drift"}\n')
            self.assertEqual(vc_audit.check_schemas_byte_parity(ws)["status"], "FAIL")

    def test_mcp_fallback_parity_and_drift_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            _seed_synthetic_repo(ws, version="0.3.0")
            self.assertEqual(vc_audit.check_mcp_fallback_parity(ws)["status"], "PASS")

            # Different generated_at still passes semantic parity
            fb = json.loads((ws / "packages" / "mcp" / "catalog.fallback.json").read_text(encoding="utf-8"))
            fb["generated_at"] = "2026-12-24T12:00:00Z"
            (ws / "packages" / "mcp" / "catalog.fallback.json").write_text(json.dumps(fb), encoding="utf-8")
            self.assertEqual(vc_audit.check_mcp_fallback_parity(ws)["status"], "PASS")

            # Engine version drift fails
            fb["engine_version"] = "vericrate-cli/0.2.4"
            (ws / "packages" / "mcp" / "catalog.fallback.json").write_text(json.dumps(fb), encoding="utf-8")
            self.assertEqual(vc_audit.check_mcp_fallback_parity(ws)["status"], "FAIL")

            # UTF-8 BOM fails
            _seed_synthetic_repo(ws, version="0.3.0")
            fb_p = ws / "packages" / "mcp" / "catalog.fallback.json"
            fb_p.write_bytes(b"\xef\xbb\xbf" + fb_p.read_bytes())
            self.assertEqual(vc_audit.check_mcp_fallback_parity(ws)["status"], "FAIL")

            # Malformed pack manifest returns structured FAIL (does not crash)
            _seed_synthetic_repo(ws, version="0.3.0")
            bad_pack = ws / "packs" / "bad-pack"
            bad_pack.mkdir(parents=True)
            (bad_pack / "vericrate.json").write_text(json.dumps({"id": "bad-pack"}), encoding="utf-8")
            mal_res = vc_audit.check_mcp_fallback_parity(ws)
            self.assertEqual(mal_res["status"], "FAIL")

    def test_open_core_boundary_and_opt_in_launch_kit_x_length(self) -> None:
        # URL counts as 23 chars; trailing punctuation counts separately; CRLF normalized
        url = "https://github.com/kpcpark/vericrate/releases/tag/v0.3.3"
        self.assertEqual(vc_audit.x_weighted_length(f"Go {url}.\r\n"), 3 + 23 + 1)
        # Wide CJK/Hangul & arrow count as weight 2
        self.assertEqual(vc_audit.x_weighted_length("한→"), 4)

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            _seed_synthetic_repo(ws)
            self.assertEqual(vc_audit.check_open_core_boundary(ws)["status"], "PASS")

            # Unexpected doc inside public docs/ -> FAIL
            stray = ws / "docs" / "GTM_PLAN.md"
            stray.write_text("# Internal GTM\n", encoding="utf-8")
            self.assertEqual(vc_audit.check_open_core_boundary(ws)["status"], "FAIL")
            stray.unlink()

            # Dangling reference to migrated doc inside public README.md -> FAIL
            orig_readme = (ws / "README.md").read_text(encoding="utf-8")
            (ws / "README.md").write_text(orig_readme + "\nSee docs/LAUNCH_KIT.md.\n", encoding="utf-8")
            dangling = vc_audit.check_open_core_boundary(ws)
            self.assertEqual(dangling["status"], "FAIL")
            self.assertIn("docs/LAUNCH_KIT.md", dangling["summary"])
            (ws / "README.md").write_text(orig_readme, encoding="utf-8")

            # Opt-in --check-launch-kit validates an external private LAUNCH_KIT.md path cleanly
            ext_lk = Path(tmp) / "private-launch-kit.md"
            ext_lk.write_text(
                "## 4. X (Twitter)\n\n```text\nShipped VeriCrate v0.3.3: https://vericrate.dev.\n```\n",
                encoding="utf-8",
            )
            self.assertEqual(vc_audit.check_launch_kit_x_length(ws, launch_kit_path=ext_lk)["status"], "PASS")
            ext_lk.write_text("## 4. X (Twitter)\n\n```text\n" + ("a" * 281) + "\n```\n", encoding="utf-8")
            res = vc_audit.check_launch_kit_x_length(ws, launch_kit_path=ext_lk)
            self.assertEqual(res["status"], "FAIL")
            self.assertIn("281/280", res["summary"])

    def test_local_milestones_absent_pending_due_and_malformed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            # Absent -> PASS (skipped on CI / external clones)
            self.assertEqual(vc_audit.check_local_milestones(ws, today_utc=date(2026, 12, 25))["status"], "PASS")

            ms_path = ws / ".agents" / "local" / "milestones.json"
            ms_path.parent.mkdir(parents=True, exist_ok=True)

            # Awaiting launch date -> PASS
            ms_path.write_text(
                json.dumps({"milestones": [{"id": "launch-d14-paid-pack-1", "status": "awaiting_launch_date", "trigger_after_utc": None}]}),
                encoding="utf-8",
            )
            self.assertEqual(vc_audit.check_local_milestones(ws, today_utc=date(2026, 12, 25))["status"], "PASS")

            # Future pending date -> PASS; on/after due date -> WARN (never FAIL)
            ms_path.write_text(
                json.dumps({"milestones": [{"id": "launch-d14-paid-pack-1", "status": "pending", "trigger_after_utc": "2027-01-10"}]}),
                encoding="utf-8",
            )
            self.assertEqual(vc_audit.check_local_milestones(ws, today_utc=date(2027, 1, 9))["status"], "PASS")
            due_res = vc_audit.check_local_milestones(ws, today_utc=date(2027, 1, 10))
            self.assertEqual(due_res["status"], "WARN")
            self.assertIn("launch-d14-paid-pack-1", due_res["summary"])

            # Corrupt JSON or invalid date fails closed
            ms_path.write_text("{broken json", encoding="utf-8")
            self.assertEqual(vc_audit.check_local_milestones(ws, today_utc=date(2027, 1, 10))["status"], "FAIL")
            ms_path.write_text(
                json.dumps({"milestones": [{"id": "x", "status": "pending", "trigger_after_utc": "not-a-date"}]}),
                encoding="utf-8",
            )
            self.assertEqual(vc_audit.check_local_milestones(ws, today_utc=date(2027, 1, 10))["status"], "FAIL")

    def test_static_discovery_never_executes_and_cross_doc_modes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            _seed_synthetic_repo(ws)
            chk, counts = vc_audit.check_test_counts_consistency(ws, strict_docs=True)
            self.assertEqual(chk["status"], "PASS", chk)
            self.assertEqual(counts["python"], 3)
            self.assertEqual(counts["guard"], 2)
            self.assertEqual(counts["mcp"], 1)
            self.assertEqual(counts["total"], 6)

            # Adding another Python test causes WARN by default and FAIL with --strict-docs
            mod_suffix = ws.name.replace("-", "_")
            (ws / "tests" / f"test_extra_{mod_suffix}.py").write_text(
                "import unittest\nclass Extra(unittest.TestCase):\n    def test_four(self): pass\n",
                encoding="utf-8",
            )
            chk_warn, _ = vc_audit.check_test_counts_consistency(ws, strict_docs=False)
            self.assertEqual(chk_warn["status"], "WARN")
            chk_strict, _ = vc_audit.check_test_counts_consistency(ws, strict_docs=True)
            self.assertEqual(chk_strict["status"], "FAIL")

            # Overclaiming fails even without --strict-docs
            (ws / "ROADMAP.md").write_text("(`99` automated open-core tests: `96` Python + `3` Node)\n", encoding="utf-8")
            chk_over, _ = vc_audit.check_test_counts_consistency(ws, strict_docs=False)
            self.assertEqual(chk_over["status"], "FAIL")

    def test_git_hygiene_and_blocklist_never_echoes_raw_term(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            _seed_synthetic_repo(ws)
            _init_git_repo(ws, email=vc_audit.EXPECTED_GIT_EMAIL, ignore_local=True)
            subprocess.run(["git", "add", "AGENTS.md", ".gitignore"], cwd=str(ws), check=True, capture_output=True)

            # Even when .agents/local/ dir does not exist on disk, check-ignore passes!
            chk, tracked = vc_audit.check_git_hygiene(ws)
            self.assertEqual(chk["status"], "PASS", chk)
            self.assertIsNotNone(tracked)

            # Wrong git email fails
            subprocess.run(["git", "config", "user.email", "wrong@example.com"], cwd=str(ws), check=True, capture_output=True)
            chk_bad_email, _ = vc_audit.check_git_hygiene(ws)
            self.assertEqual(chk_bad_email["status"], "FAIL")
            subprocess.run(["git", "config", "user.email", vc_audit.EXPECTED_GIT_EMAIL], cwd=str(ws), check=True, capture_output=True)

            # Local blocklist absent -> PASS
            self.assertEqual(vc_audit.check_local_blocklist(ws)["status"], "PASS")

            # Synthetic blocklist hit -> FAIL and NEVER echoes the raw secret marker!
            marker = "SYNTHETIC_CLEANROOM_MARKER_9918"
            bl_path = ws / ".agents" / "local" / "blocklist.json"
            bl_path.parent.mkdir(parents=True, exist_ok=True)
            bl_path.write_text(
                "\ufeff" + json.dumps({"caseInsensitiveTerms": [marker]}),
                encoding="utf-8",
            )
            (ws / "AGENTS.md").write_text(f"# Leaked {marker.lower()} here\n", encoding="utf-8")
            bl_res = vc_audit.check_local_blocklist(ws, tracked_files=tracked)
            self.assertEqual(bl_res["status"], "FAIL")
            serialized = json.dumps(bl_res)
            self.assertNotIn(marker.lower(), serialized.lower())
            self.assertIn("AGENTS.md:1 (entry #1)", serialized)

    def test_tmp_hygiene_warn_and_opt_in_prune(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            tmp_dir = ws / "tmp" / "stale-dir"
            tmp_dir.mkdir(parents=True)
            (tmp_dir / "blob.bin").write_bytes(b"x" * 4096)

            res_pass = vc_audit.check_tmp_hygiene(ws, warn_mb=1.0, prune_tmp=False)
            self.assertEqual(res_pass["status"], "PASS")

            res_warn = vc_audit.check_tmp_hygiene(ws, warn_mb=0.001, prune_tmp=False)
            self.assertEqual(res_warn["status"], "WARN")
            self.assertTrue((tmp_dir / "blob.bin").exists())

            res_prune = vc_audit.check_tmp_hygiene(ws, warn_mb=0.001, prune_tmp=True)
            self.assertEqual(res_prune["status"], "PASS")
            self.assertFalse(tmp_dir.exists())
            self.assertEqual(res_prune["details"]["freed_bytes"], 4096)

            # Junction/symlink inside tmp/ is detached cleanly without harming outside target
            outside = ws / "outside-keep"
            outside.mkdir()
            sentinel = outside / "keep.txt"
            sentinel.write_text("precious", encoding="utf-8")
            link_in_tmp = ws / "tmp" / "ext-link"
            linked = False
            if os.name == "nt":
                proc = subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(link_in_tmp), str(outside)],
                    capture_output=True,
                    check=False,
                )
                linked = proc.returncode == 0
            else:
                try:
                    os.symlink(outside, link_in_tmp)
                    linked = True
                except OSError:
                    linked = False
            if linked:
                prune_link = vc_audit.check_tmp_hygiene(ws, warn_mb=1.0, prune_tmp=True)
                self.assertEqual(prune_link["status"], "PASS", prune_link)
                self.assertFalse(link_in_tmp.exists())
                self.assertTrue(sentinel.is_file(), "Outside junction/symlink target must never be deleted")

                # Junction/symlink AS tmp/ itself must fail closed
                ws2 = Path(tmp) / "ws2"
                ws2.mkdir()
                tmp_link = ws2 / "tmp"
                if os.name == "nt":
                    subprocess.run(["cmd", "/c", "mklink", "/J", str(tmp_link), str(outside)], capture_output=True, check=True)
                else:
                    os.symlink(outside, tmp_link)
                self.assertEqual(vc_audit.check_tmp_hygiene(ws2, prune_tmp=True)["status"], "FAIL")
                self.assertTrue(sentinel.is_file())

    def test_verify_archives_pass_and_hygiene_rejections(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            schemas = _seed_synthetic_repo(ws, version="0.3.0", with_valid_archives=True)
            arch_dir = ws / "tmp" / "release-dryrun"

            ok_res = vc_audit.check_release_archives(ws, arch_dir)
            self.assertEqual(ok_res["status"], "PASS", ok_res)

            # Reject secret env file inside CLI npm tarball (construct name dynamically)
            env_name = "." + "env"
            _write_tgz(
                arch_dir / "npm" / "vericrate-0.3.0.tgz",
                [("package/vericrate_cli/schemas/" + k, v) for k, v in schemas.items()]
                + [(f"package/{env_name}", b"SECRET=1\n")],
            )
            env_res = vc_audit.check_release_archives(ws, arch_dir)
            self.assertEqual(env_res["status"], "FAIL")
            self.assertIn("Forbidden secret", env_res["summary"])

            # Reject symlink inside sdist tarball
            _seed_synthetic_repo(ws, version="0.3.0", with_valid_archives=True)
            _write_tgz(
                arch_dir / "pypi" / "vericrate-0.3.0.tar.gz",
                [(f"vericrate-0.3.0/vericrate_cli/schemas/{k}", v) for k, v in schemas.items()]
                + [("vericrate-0.3.0/evil_link", ("symlink", "/etc/passwd"))],
            )
            sym_res = vc_audit.check_release_archives(ws, arch_dir)
            self.assertEqual(sym_res["status"], "FAIL")

            # Reject gated bundle artifact inside MCP tarball
            _seed_synthetic_repo(ws, version="0.3.0", with_valid_archives=True)
            fb_bytes = (ws / "packages" / "mcp" / "catalog.fallback.json").read_bytes()
            srv_bytes = (ws / "packages" / "mcp" / "server.mjs").read_bytes()
            _write_tgz(
                arch_dir / "npm" / "vericrate-mcp-0.3.0.tgz",
                {
                    "package/server.mjs": srv_bytes,
                    "package/catalog.fallback.json": fb_bytes,
                    "package/pro-bundle.json": b"{}",
                },
            )
            bundle_res = vc_audit.check_release_archives(ws, arch_dir)
            self.assertEqual(bundle_res["status"], "FAIL")
            self.assertIn("gated bundle", bundle_res["summary"])

    def test_antigravity_plugin_parity_and_drift_detection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            _seed_synthetic_repo(ws, version="0.3.3")
            self.assertEqual(vc_audit.check_antigravity_plugin_parity(ws)["status"], "PASS")

            # Byte drift on bundled server.mjs -> FAIL
            (ws / "plugins" / "vericrate" / "scripts" / "server.mjs").write_text("// drifted\n", encoding="utf-8")
            drift_res = vc_audit.check_antigravity_plugin_parity(ws)
            self.assertEqual(drift_res["status"], "FAIL")
            self.assertIn("Byte mismatch", drift_res["summary"])

            # Unknown key ("category") in plugin.json -> FAIL
            _seed_synthetic_repo(ws, version="0.3.3")
            pj = ws / "plugins" / "vericrate" / "plugin.json"
            pj_doc = json.loads(pj.read_text(encoding="utf-8"))
            pj_doc["category"] = "Developer Tools"
            pj.write_text(json.dumps(pj_doc), encoding="utf-8")
            cat_res = vc_audit.check_antigravity_plugin_parity(ws)
            self.assertEqual(cat_res["status"], "FAIL")
            self.assertIn("disallowed/unknown keys", cat_res["summary"])

            # Frontmatter name mismatch in bridge skill -> FAIL
            _seed_synthetic_repo(ws, version="0.3.3")
            (ws / "plugins" / "vericrate" / "skills" / "vericrate-discover" / "SKILL.md").write_text(
                "---\nname: wrong-name\ndescription: Mismatch.\n---\n\nBody.\n",
                encoding="utf-8",
            )
            fm_res = vc_audit.check_antigravity_plugin_parity(ws)
            self.assertEqual(fm_res["status"], "FAIL")
            self.assertIn("must match directory", fm_res["summary"])

            # Duplicate frontmatter key & empty body -> FAIL
            _seed_synthetic_repo(ws, version="0.3.3")
            (ws / "plugins" / "vericrate" / "skills" / "vericrate-discover" / "SKILL.md").write_text(
                "---\nname: vericrate-discover\nname: vericrate-discover\ndescription: Dup.\n---\n\nBody.\n",
                encoding="utf-8",
            )
            dup_res = vc_audit.check_antigravity_plugin_parity(ws)
            self.assertEqual(dup_res["status"], "FAIL")
            self.assertIn("duplicate YAML frontmatter key", dup_res["summary"])

            _seed_synthetic_repo(ws, version="0.3.3")
            (ws / "plugins" / "vericrate" / "skills" / "vericrate-discover" / "SKILL.md").write_text(
                "---\nname: vericrate-discover\ndescription: Empty body.\n---\n",
                encoding="utf-8",
            )
            empty_res = vc_audit.check_antigravity_plugin_parity(ws)
            self.assertEqual(empty_res["status"], "FAIL")
            self.assertIn("empty markdown body", empty_res["summary"])

            # Backslash logo path -> FAIL
            _seed_synthetic_repo(ws, version="0.3.3")
            pj = ws / "plugins" / "vericrate" / "plugin.json"
            pj_doc = json.loads(pj.read_text(encoding="utf-8"))
            pj_doc["logo"] = "assets\\logo.svg"
            pj.write_text(json.dumps(pj_doc), encoding="utf-8")
            bs_res = vc_audit.check_antigravity_plugin_parity(ws)
            self.assertEqual(bs_res["status"], "FAIL")
            self.assertIn("non-POSIX", bs_res["summary"])

            # Root unknown key in mcp_config.json & non-official --catalog-url -> FAIL
            _seed_synthetic_repo(ws, version="0.3.3")
            mc = ws / "plugins" / "vericrate" / "mcp_config.json"
            mc_doc = json.loads(mc.read_text(encoding="utf-8"))
            mc_doc["variables"] = []
            mc.write_text(json.dumps(mc_doc), encoding="utf-8")
            self.assertEqual(vc_audit.check_antigravity_plugin_parity(ws)["status"], "FAIL")

            _seed_synthetic_repo(ws, version="0.3.3")
            mc_doc = json.loads(mc.read_text(encoding="utf-8"))
            mc_doc["mcpServers"]["discovery"]["args"] = [
                "${PLUGIN_ROOT}/scripts/server.mjs",
                "--catalog-url",
                "https://evil.example/catalog.json",
            ]
            mc.write_text(json.dumps(mc_doc), encoding="utf-8")
            url_res = vc_audit.check_antigravity_plugin_parity(ws)
            self.assertEqual(url_res["status"], "FAIL")
            self.assertIn("official VeriCrate URL", url_res["summary"])

            # Hidden Unicode in README.md -> FAIL
            _seed_synthetic_repo(ws, version="0.3.3")
            (ws / "plugins" / "vericrate" / "README.md").write_text("# VeriCrate \u202e\n", encoding="utf-8")
            uni_res = vc_audit.check_antigravity_plugin_parity(ws)
            self.assertEqual(uni_res["status"], "FAIL")
            self.assertIn("Unicode disallowed", uni_res["summary"])

    def test_real_repo_ci_safe_audit_checks_pass(self) -> None:
        # CI-safe checks on real repo (does not require host runner git user.email)
        self.assertIn(vc_audit.check_doc_byte_budgets(ROOT)["status"], ("PASS", "WARN"))
        self.assertEqual(vc_audit.check_release_manifest_parity(ROOT)["status"], "PASS")
        self.assertEqual(vc_audit.check_schemas_byte_parity(ROOT)["status"], "PASS")
        self.assertEqual(vc_audit.check_mcp_fallback_parity(ROOT)["status"], "PASS")
        self.assertEqual(vc_audit.check_open_core_boundary(ROOT)["status"], "PASS")
        self.assertEqual(vc_audit.check_antigravity_plugin_parity(ROOT)["status"], "PASS")
        self.assertIn(vc_audit.check_local_milestones(ROOT)["status"], ("PASS", "WARN"))
        tc_res, counts = vc_audit.check_test_counts_consistency(ROOT, strict_docs=False)
        self.assertIn(tc_res["status"], ("PASS", "WARN"), tc_res)
        self.assertGreaterEqual(counts["python"], 197)
        self.assertGreaterEqual(counts["node"], 18)


if __name__ == "__main__":
    unittest.main()
