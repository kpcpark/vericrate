from __future__ import annotations

import http.server
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parent.parent
PLUGIN_DIR = ROOT / "plugins" / "vericrate"
SCRIPTS_DIR = ROOT / "scripts"
CLI_DIR = ROOT / "packages" / "cli"
for _p in (str(SCRIPTS_DIR), str(CLI_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import vc_audit  # noqa: E402
from vericrate_cli.hashing import _is_link_or_junction, compute_bundle_sha256  # noqa: E402

SCHEMA_ALLOWED_KEYS = {
    "$schema",
    "name",
    "displayName",
    "description",
    "version",
    "disabled",
    "logo",
    "suggestedPrompts",
    "skills",
    "author",
    "homepage",
    "repository",
    "license",
    "keywords",
    "extensions",
}
KEBAB_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
SEED_PACK_SLUGS: frozenset[str] = frozenset(
    {
        "agent-skill-security-auditor",
        "async-technical-comms-hygiene",
        "b2b-vendor-security-triage",
        "citation-verified-research-brief",
        "compliance-change-diff-reviewer",
        "contract-clause-risk-auditor",
        "external-oss-pr-guardian",
        "incentive-mechanism-sanity-checker",
        "lean4-statement-spec-isolator",
        "palomar-submission-preflight",
        "zero-error-financial-reconciler",
        "zero-float-algorithm-benchmark",
    }
)
SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?$")
HIDDEN_RANGES = (
    (0x202A, 0x202E),
    (0x2066, 0x2069),
    (0x200B, 0x200F),
    (0x2060, 0x2064),
    (0xE0000, 0xE007F),
    (0xFE00, 0xFE0F),
    (0xE0100, 0xE01EF),
)
HIDDEN_SINGLES = {0x061C, 0x180E, 0xFEFF}


def _load_security_auditor():
    mod_path = ROOT / "packs" / "agent-skill-security-auditor" / "verify.py"
    spec = importlib.util.spec_from_file_location("vericrate_dogfood_auditor", mod_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _live_repo_counts() -> tuple[int, int, int]:
    reg_dir = ROOT / "registry"
    packs_dir = ROOT / "packs"
    assert not _is_link_or_junction(reg_dir), "registry/ must not be a symlink/junction"
    assert not _is_link_or_junction(packs_dir), "packs/ must not be a symlink/junction"
    reg_count = len(
        [
            p
            for p in reg_dir.glob("*.json")
            if not _is_link_or_junction(p) and p.is_file()
        ]
    )
    lib_count = len(
        [
            p
            for p in packs_dir.iterdir()
            if not p.name.startswith(".")
            and not _is_link_or_junction(p)
            and p.is_dir()
            and not _is_link_or_junction(p / "vericrate.json")
            and (p / "vericrate.json").is_file()
        ]
    )
    return reg_count, lib_count, reg_count + lib_count


def _has_hidden_unicode(text: str) -> list[tuple[int, int]]:
    hits: list[tuple[int, int]] = []
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if cp in HIDDEN_SINGLES or any(lo <= cp <= hi for lo, hi in HIDDEN_RANGES):
            hits.append((idx, cp))
    return hits


def _start_catalog_http_server(catalog_bytes: bytes):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):  # noqa: N802
            if self.path == "/catalog.json":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(catalog_bytes)))
                self.end_headers()
                self.wfile.write(catalog_bytes)
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format, *args):  # noqa: A002
            return

    httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = httpd.server_address[1]
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd, thread, f"http://127.0.0.1:{port}/catalog.json"


class AntigravityPluginBundleTests(unittest.TestCase):
    def test_plugin_json_strict_official_schema_and_marketplace_rules(self) -> None:
        manifest_path = PLUGIN_DIR / "plugin.json"
        self.assertTrue(manifest_path.is_file() and not _is_link_or_junction(manifest_path))
        raw = manifest_path.read_bytes()
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"), "UTF-8 BOM disallowed in plugin.json")
        manifest_text = raw.decode("utf-8")
        self.assertEqual(_has_hidden_unicode(manifest_text), [], "Hidden Unicode disallowed in plugin.json")
        data = json.loads(manifest_text)
        self.assertIsInstance(data, dict)

        # Strict https://antigravity.google/schemas/v1/plugin.json compliance (additionalProperties: false)
        self.assertEqual(set(data.keys()) - SCHEMA_ALLOWED_KEYS, set(), f"Unknown keys in plugin.json: {set(data.keys()) - SCHEMA_ALLOWED_KEYS}")
        self.assertNotIn("category", data)
        self.assertNotIn("skills", data, "Omit skills override when using default skills/ directory")
        self.assertEqual(data.get("$schema"), "https://antigravity.google/schemas/v1/plugin.json")
        self.assertEqual(data.get("name"), "vericrate")
        self.assertRegex(data["name"], KEBAB_RE)

        # Branding & Marketplace card rules
        display_name = data.get("displayName", "")
        self.assertEqual(display_name, "VeriCrate")
        low_dn = display_name.lower()
        for prefix in ("antigravity", "gemini", "claude", "cursor"):
            self.assertFalse(low_dn.startswith(prefix))
        for suffix in ("plugin", "mcp"):
            self.assertFalse(low_dn.endswith(suffix))

        desc = data.get("description", "")
        self.assertTrue(80 <= len(desc) <= 180, f"Description length {len(desc)} outside recommended concise range")

        # Independent SemVer (decoupled from 0.3.x monorepo CLI release guard)
        self.assertRegex(data.get("version", ""), SEMVER_RE)
        self.assertEqual(data["version"], "1.0.0")

        self.assertEqual(data.get("logo"), "assets/logo.svg")
        prompts = data.get("suggestedPrompts")
        self.assertIsInstance(prompts, list)
        self.assertEqual(len(prompts), 3)
        for p in prompts:
            self.assertIsInstance(p, str)
            self.assertTrue(p.strip())

        author = data.get("author")
        self.assertIsInstance(author, dict)
        self.assertEqual(set(author.keys()), {"name", "url"})
        self.assertTrue(author["name"].strip())
        self.assertTrue(author["url"].startswith("https://"))
        self.assertNotIn("email", author)

        self.assertEqual(data.get("homepage"), "https://vericrate.dev")
        self.assertIsInstance(data.get("repository"), str)
        self.assertEqual(data.get("repository"), "https://github.com/kpcpark/vericrate")
        self.assertEqual(data.get("license"), "MIT")
        keywords = data.get("keywords")
        self.assertIsInstance(keywords, list)
        self.assertGreaterEqual(len(keywords), 5)
        self.assertTrue(all(isinstance(k, str) and k == k.lower() and k.strip() for k in keywords))

    def test_logo_svg_geometry_padding_and_security(self) -> None:
        logo_path = PLUGIN_DIR / "assets" / "logo.svg"
        self.assertTrue(logo_path.is_file() and not _is_link_or_junction(logo_path))
        raw = logo_path.read_bytes()
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
        text = raw.decode("utf-8")

        root = ET.fromstring(text)
        self.assertTrue(root.tag.endswith("svg"))
        width = int(root.attrib["width"])
        height = int(root.attrib["height"])
        self.assertEqual(width, height)
        self.assertGreaterEqual(width, 128)
        self.assertEqual(root.attrib.get("viewBox"), f"0 0 {width} {height}")

        # Verify ~10% transparent outer margin around the background tile
        rects = [el for el in root.iter() if el.tag.endswith("rect")]
        self.assertGreaterEqual(len(rects), 1)
        bg = rects[0]
        x = float(bg.attrib.get("x", "0"))
        y = float(bg.attrib.get("y", "0"))
        rw = float(bg.attrib["width"])
        rh = float(bg.attrib["height"])
        self.assertGreaterEqual(x, 8.0)
        self.assertGreaterEqual(y, 8.0)
        self.assertLessEqual(x + rw, width - 8.0)
        self.assertLessEqual(y + rh, height - 8.0)

        # Static vector hygiene: no scripts, foreignObject, images, styles, event handlers, or external URLs
        forbidden_tags = {
            "script",
            "foreignobject",
            "image",
            "iframe",
            "object",
            "embed",
            "style",
            "use",
            "a",
            "feimage",
        }
        for el in root.iter():
            local_tag = el.tag.rsplit("}", 1)[-1].lower()
            self.assertNotIn(local_tag, forbidden_tags)
            for attr_k, attr_v in el.attrib.items():
                attr_local = attr_k.rsplit("}", 1)[-1].lower()
                val_low = attr_v.lower()
                self.assertFalse(attr_local.startswith("on"), f"Disallowed SVG event handler {attr_k}")
                self.assertNotIn(attr_local, {"href"})
                self.assertNotIn("javascript:", val_low)
                self.assertNotIn("data:", val_low)
                self.assertNotIn("url(", val_low)
                self.assertNotIn("http://", val_low)
                self.assertNotIn("https://", val_low)

    def test_mcp_config_portable_node_plugin_root_and_no_hazards(self) -> None:
        cfg_path = PLUGIN_DIR / "mcp_config.json"
        self.assertTrue(cfg_path.is_file() and not _is_link_or_junction(cfg_path))
        raw = cfg_path.read_bytes()
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
        cfg_text = raw.decode("utf-8")
        self.assertEqual(_has_hidden_unicode(cfg_text), [], "Hidden Unicode disallowed in mcp_config.json")
        cfg = json.loads(cfg_text)
        self.assertEqual(set(cfg.keys()), {"mcpServers"})

        servers = cfg["mcpServers"]
        self.assertEqual(list(servers.keys()), ["discovery"])
        srv = servers["discovery"]
        self.assertEqual(srv["command"], "node")
        self.assertNotIn("variables", srv)
        self.assertNotIn("env", srv)

        args = srv["args"]
        self.assertEqual(
            args,
            [
                "${PLUGIN_ROOT}/scripts/server.mjs",
                "--catalog-url",
                "https://vericrate.dev/catalog.json",
            ],
        )
        for arg in args:
            self.assertNotIn("${PLUGIN_DATA}", arg)
            self.assertNotIn("--cache-path", arg)
            if arg.startswith("${PLUGIN_ROOT}/"):
                rel_raw = arg[len("${PLUGIN_ROOT}/") :]
                self.assertTrue(rel_raw and "\\" not in rel_raw and "\x00" not in rel_raw and ":" not in rel_raw)
                rel = PurePosixPath(rel_raw)
                self.assertFalse(rel.is_absolute() or any(p in ("", ".", "..") for p in rel.parts))
                cur = PLUGIN_DIR
                for part in rel.parts:
                    cur = cur / part
                    self.assertFalse(_is_link_or_junction(cur), f"Symlink/junction disallowed: {cur}")
                target = cur.resolve()
                target.relative_to(PLUGIN_DIR.resolve())
                self.assertTrue(target.is_file())

    def test_bundled_mcp_and_license_byte_exact_parity_and_zero_gated(self) -> None:
        pairs = (
            (ROOT / "packages" / "mcp" / "server.mjs", PLUGIN_DIR / "scripts" / "server.mjs"),
            (ROOT / "packages" / "mcp" / "catalog.fallback.json", PLUGIN_DIR / "scripts" / "catalog.fallback.json"),
            (ROOT / "LICENSE", PLUGIN_DIR / "LICENSE"),
        )
        for src, dst in pairs:
            self.assertTrue(src.is_file() and not _is_link_or_junction(src))
            self.assertTrue(dst.is_file() and not _is_link_or_junction(dst))
            src_bytes = src.read_bytes()
            dst_bytes = dst.read_bytes()
            self.assertFalse(dst_bytes.startswith(b"\xef\xbb\xbf"), f"UTF-8 BOM in {dst}")
            self.assertEqual(dst_bytes, src_bytes, f"Byte parity drift: {dst} != {src}")

        # Verify lightweight static plugin footprint (<512 KiB) separately from dynamic
        # catalog.fallback.json size so N+1 catalog growth never triggers a false ceiling failure.
        static_bytes = 0
        fallback_bytes = 0
        fallback_rel = Path("scripts") / "catalog.fallback.json"
        for dirpath, dirnames, filenames in os.walk(PLUGIN_DIR, followlinks=False):
            dp = Path(dirpath)
            for d in dirnames:
                self.assertFalse(_is_link_or_junction(dp / d))
            for fn in filenames:
                fp = dp / fn
                self.assertFalse(_is_link_or_junction(fp))
                fsize = fp.stat().st_size
                if fp.relative_to(PLUGIN_DIR) == fallback_rel:
                    fallback_bytes = fsize
                else:
                    static_bytes += fsize
        self.assertLess(static_bytes, 512 * 1024, f"Static plugin bundle unexpectedly large: {static_bytes} bytes")
        self.assertGreater(fallback_bytes, 0, "Bundled scripts/catalog.fallback.json must be non-empty")
        self.assertLess(
            fallback_bytes,
            4 * 1024 * 1024,
            f"Bundled scripts/catalog.fallback.json unexpectedly large: {fallback_bytes} bytes",
        )

        reg_count, lib_count, _ = _live_repo_counts()
        self.assertGreaterEqual(reg_count, 29)
        self.assertGreaterEqual(lib_count, 12)
        fb_doc = json.loads((PLUGIN_DIR / "scripts" / "catalog.fallback.json").read_text(encoding="utf-8"))
        self.assertGreaterEqual(fb_doc["counts"]["registry"], 29)
        self.assertGreaterEqual(fb_doc["counts"]["library"], 12)
        self.assertEqual(
            fb_doc["counts"]["total"],
            fb_doc["counts"]["registry"] + fb_doc["counts"]["library"],
        )
        self.assertEqual(len(fb_doc["items"]), fb_doc["counts"]["total"])
        gated = [it["id"] for it in fb_doc["items"] if it.get("payload", {}).get("gated")]
        self.assertEqual(gated, [])

    def test_bridge_skills_frontmatter_unicode_and_zero_pack_collision(self) -> None:
        skills_dir = PLUGIN_DIR / "skills"
        skill_dirs = sorted(p for p in skills_dir.iterdir() if p.is_dir())
        self.assertEqual([p.name for p in skill_dirs], ["vericrate-discover", "vericrate-lean", "vericrate-verify"])

        packs_dir = ROOT / "packs"
        pack_dirs = sorted(p for p in packs_dir.iterdir() if p.is_dir() and not p.name.startswith("."))
        pack_slugs = {p.name for p in pack_dirs}
        self.assertGreaterEqual(len(pack_slugs), 12)

        for sd in skill_dirs:
            self.assertNotIn(sd.name, pack_slugs)
            sm = sd / "SKILL.md"
            self.assertTrue(sm.is_file() and not _is_link_or_junction(sm))
            raw = sm.read_bytes()
            self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
            text = raw.decode("utf-8")
            self.assertEqual(_has_hidden_unicode(text), [], f"Hidden Unicode found in {sm}")

            fm, err = vc_audit.parse_skill_frontmatter(text)
            self.assertIsNone(err, f"Frontmatter error in {sm}: {err}")
            assert fm is not None
            self.assertEqual(fm.get("name"), sd.name)
            self.assertRegex(fm["name"], KEBAB_RE)
            self.assertTrue(1 <= len(fm["name"]) <= 64)
            desc = fm.get("description", "")
            self.assertTrue(40 <= len(desc) <= 1024, f"Unexpected description length in {sm}: {len(desc)}")

        self.assertTrue(
            SEED_PACK_SLUGS.issubset(pack_slugs),
            f"Missing official seed packs: {sorted(SEED_PACK_SLUGS - pack_slugs)}",
        )
        # Confirm the 12 official seed packs keep unmodified SKILL.md (no injected frontmatter),
        # while community N+1 packs may include optional YAML frontmatter; ALL packs must keep intact SHA-256 seals.
        for pd in pack_dirs:
            if pd.name in SEED_PACK_SLUGS:
                skill_text = (pd / "SKILL.md").read_text(encoding="utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
                self.assertFalse(
                    skill_text.lstrip().startswith("---\n"),
                    f"Seed pack packs/{pd.name}/SKILL.md must remain unmodified",
                )
            manifest = json.loads((pd / "vericrate.json").read_text(encoding="utf-8-sig"))
            computed_sha, _ = compute_bundle_sha256(pd)
            self.assertEqual(computed_sha, manifest["bundle_sha256"], f"SHA-256 drift in packs/{pd.name}")

    def test_readme_honest_prerequisites_and_clean_room_hygiene(self) -> None:
        readme_path = PLUGIN_DIR / "README.md"
        raw = readme_path.read_bytes()
        self.assertFalse(raw.startswith(b"\xef\xbb\xbf"))
        text = raw.decode("utf-8")
        self.assertEqual(_has_hidden_unicode(text), [], "Hidden Unicode disallowed in README.md")
        self.assertIn("Node.js 18+", text)
        self.assertIn("Remote Agents", text)
        self.assertIn("local Python 3.11+ or `uv`", text)
        self.assertIn("vericrate@antigravity-plugins-partners", text)
        self.assertIn("agy plugin install ./vericrate/plugins/vericrate", text)
        # Never advertise unsupported root-only GitHub URL install against a monorepo subpath
        self.assertNotIn("agy plugin install https://github.com/kpcpark/vericrate", text)
        local_path_re = r"[A-Za-z]:\\Users\\|/Users/[^/\s]+/|/home/[^/\s]+/"
        self.assertNotRegex(text, local_path_re)
        for sm in sorted((PLUGIN_DIR / "skills").glob("*/SKILL.md")):
            self.assertNotRegex(sm.read_text(encoding="utf-8"), local_path_re)

    def test_dogfood_agent_skill_security_auditor_passes_plugin_bundle(self) -> None:
        auditor = _load_security_auditor()

        skills_report = auditor.audit_path(PLUGIN_DIR / "skills")
        self.assertTrue(skills_report["ok"], f"Dogfood audit failed on skills/: {skills_report['findings']}")
        self.assertEqual(skills_report["risk_level"], "none")
        self.assertEqual(skills_report["findings"], [])

        mcp_report = auditor.audit_path(PLUGIN_DIR / "mcp_config.json")
        self.assertTrue(mcp_report["ok"], f"Dogfood audit failed on mcp_config.json: {mcp_report['findings']}")
        self.assertEqual(mcp_report["risk_level"], "none")
        self.assertEqual(mcp_report["findings"], [])

        readme_report = auditor.audit_path(PLUGIN_DIR / "README.md")
        self.assertTrue(readme_report["ok"], f"Dogfood audit failed on README.md: {readme_report['findings']}")
        self.assertEqual(readme_report["risk_level"], "none")
        self.assertEqual(readme_report["findings"], [])

    def test_live_isolated_plugin_root_stdio_mcp_execution(self) -> None:
        node_exe = shutil.which("node")
        self.assertIsNotNone(node_exe, "Node.js runtime must be available")

        with tempfile.TemporaryDirectory(prefix="vericrate-plugin-iso-") as tmp_str:
            tmp_root = Path(tmp_str)
            isolated_plugin = tmp_root / "vericrate"
            shutil.copytree(PLUGIN_DIR, isolated_plugin)
            work_cwd = tmp_root / "user-workspace"
            work_cwd.mkdir()

            cfg = json.loads((isolated_plugin / "mcp_config.json").read_text(encoding="utf-8"))
            srv = cfg["mcpServers"]["discovery"]
            expanded_args = [
                a.replace("${PLUGIN_ROOT}", str(isolated_plugin))
                for a in srv["args"]
            ]

            messages = [
                {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-03-26"}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
                {
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {"name": "search_vericrate", "arguments": {"kind": "pack", "limit": 5}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {"name": "get_item_receipt", "arguments": {"slug": "agent-skill-security-auditor"}},
                },
                {
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "get_install_instructions",
                        "arguments": {"slug": "agent-skill-security-auditor", "target": "antigravity"},
                    },
                },
            ]
            stdin_payload = "\n".join(json.dumps(m) for m in messages) + "\n"

            # 1. Exact expanded mcp_config.json args in offline local-fallback mode via VERICRATE_CATALOG_PATH
            env_offline = {
                k: v
                for k, v in os.environ.items()
                if k
                not in {
                    "VERICRATE_CATALOG_PATH",
                    "VERICRATE_CATALOG_URL",
                    "VERICRATE_CATALOG_CACHE_PATH",
                    "VERICRATE_CATALOG_FALLBACK_PATH",
                }
            }
            env_offline["VERICRATE_CATALOG_PATH"] = str(isolated_plugin / "scripts" / "catalog.fallback.json")

            proc_off = subprocess.run(
                [str(node_exe), *expanded_args],
                input=stdin_payload,
                cwd=str(work_cwd),
                env=env_offline,
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(proc_off.returncode, 0, f"Offline isolated MCP failed: {proc_off.stderr}")
            self.assertEqual(proc_off.stderr, "")
            self.assertEqual(list(work_cwd.iterdir()), [], "MCP server must not create stray files in user workspace")

            responses = [json.loads(line) for line in proc_off.stdout.splitlines() if line.strip()]
            self.assertEqual(len(responses), 5)
            self.assertEqual(responses[0]["result"]["serverInfo"]["name"], "vericrate-mcp")
            tool_names = [t["name"] for t in responses[1]["result"]["tools"]]
            self.assertEqual(tool_names, ["search_vericrate", "get_item_receipt", "get_install_instructions"])
            for tool in responses[1]["result"]["tools"]:
                self.assertTrue(tool["annotations"]["readOnlyHint"])
                self.assertFalse(tool["annotations"]["destructiveHint"])

            fb_doc = json.loads((isolated_plugin / "scripts" / "catalog.fallback.json").read_text(encoding="utf-8"))
            fb_lib_count = fb_doc["counts"]["library"]
            fb_total_count = fb_doc["counts"]["total"]
            self.assertGreaterEqual(fb_lib_count, 12)
            search_res = json.loads(responses[2]["result"]["content"][0]["text"])
            self.assertEqual(search_res["total_matches"], fb_lib_count)

            receipt_res = json.loads(responses[3]["result"]["content"][0]["text"])
            self.assertTrue(receipt_res["ok"])
            self.assertEqual(receipt_res["id"], "agent-skill-security-auditor")
            self.assertFalse(receipt_res["permissions"]["secrets_access"])

            install_res = json.loads(responses[4]["result"]["content"][0]["text"])
            self.assertTrue(install_res["ok"])
            self.assertEqual(
                install_res["commands"]["antigravity"],
                "uvx vericrate add agent-skill-security-auditor --target antigravity",
            )
            self.assertEqual(
                install_res["mount_paths"]["antigravity"],
                ".agents/skills/agent-skill-security-auditor/SKILL.md",
            )

            # 2. Remote --catalog-url mode against loopback HTTP server (zero external network)
            catalog_bytes = (isolated_plugin / "scripts" / "catalog.fallback.json").read_bytes()
            httpd, srv_thread, mock_url = _start_catalog_http_server(catalog_bytes)
            cache_file = tmp_root / "cache" / "catalog-cache.json"
            try:
                env_remote = {
                    k: v
                    for k, v in os.environ.items()
                    if k
                    not in {
                        "VERICRATE_CATALOG_PATH",
                        "VERICRATE_CATALOG_URL",
                        "VERICRATE_CATALOG_CACHE_PATH",
                        "VERICRATE_CATALOG_FALLBACK_PATH",
                    }
                }
                proc_rem = subprocess.run(
                    [
                        str(node_exe),
                        str(isolated_plugin / "scripts" / "server.mjs"),
                        "--catalog-url",
                        mock_url,
                        "--cache-path",
                        str(cache_file),
                    ],
                    input=stdin_payload,
                    cwd=str(work_cwd),
                    env=env_remote,
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                )
                self.assertEqual(proc_rem.returncode, 0, f"Remote mock MCP failed: {proc_rem.stderr}")
                self.assertTrue(cache_file.is_file())
                rem_res = [json.loads(line) for line in proc_rem.stdout.splitlines() if line.strip()]
                self.assertEqual(len(rem_res), 5)
                self.assertEqual(list(work_cwd.iterdir()), [])
            finally:
                httpd.shutdown()
                srv_thread.join(timeout=5)
                httpd.server_close()

            # 3. Auto-discovery of sibling bundled scripts/catalog.fallback.json when offline (no VERICRATE_CATALOG_PATH)
            missing_cache = tmp_root / "no-cache" / "missing.json"
            fallback_probe = (
                "import { pathToFileURL } from 'node:url';\n"
                "const mod = await import(pathToFileURL(process.argv[2]).href);\n"
                "const res = await mod.resolveCatalog({\n"
                "  catalogUrl: 'https://vericrate.dev/catalog.json',\n"
                "  cachePath: process.argv[3],\n"
                "  fetchImpl: async () => { throw new Error('offline'); },\n"
                "  env: {},\n"
                "});\n"
                "console.log(JSON.stringify({ source: res.source, location: res.location, total: res.catalog.counts.total }));\n"
            )
            proc_fb = subprocess.run(
                [
                    str(node_exe),
                    "--input-type=module",
                    "-e",
                    fallback_probe,
                    "--",
                    "fallback-probe",
                    str(isolated_plugin / "scripts" / "server.mjs"),
                    str(missing_cache),
                ],
                cwd=str(work_cwd),
                capture_output=True,
                text=True,
                timeout=20,
                check=False,
            )
            self.assertEqual(proc_fb.returncode, 0, f"Bundled fallback probe failed: {proc_fb.stderr}")
            fb_info = json.loads(proc_fb.stdout.strip())
            self.assertEqual(fb_info["source"], "bundled-fallback")
            self.assertEqual(
                Path(fb_info["location"]).resolve(),
                (isolated_plugin / "scripts" / "catalog.fallback.json").resolve(),
            )
            self.assertEqual(fb_info["total"], fb_total_count)
            self.assertEqual(list(work_cwd.iterdir()), [])


if __name__ == "__main__":
    unittest.main()
