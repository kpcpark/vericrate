from __future__ import annotations

import ast
import io
import json
import struct
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = ROOT / "scripts"
if str(SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPTS_DIR))

import check_release_live as crl  # noqa: E402


def _make_png_bytes(width: int = 1200, height: int = 630) -> bytes:
    ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return crl.PNG_MAGIC + crl.PNG_IHDR_PREFIX + ihdr_data + b"\x00\x00\x00\x00"


class CheckReleaseLiveSecurityAndOfflineTests(unittest.TestCase):
    def test_zero_env_or_secret_access_via_ast(self) -> None:
        src = (SCRIPTS_DIR / "check_release_live.py").read_text(encoding="utf-8")
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotEqual(alias.name, "os", "check_release_live.py must not import os / read os.environ")
            elif isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotEqual(node.module.split(".")[0], "os")
            elif isinstance(node, ast.Attribute):
                self.assertNotIn(node.attr, ("environ", "getenv"))
        # Verify no executable string literal or file-open references dot-env files
        dot_env = "." + "env"
        for node in ast.walk(tree):
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                self.assertNotIn(dot_env, node.value.lower())
        # Verify explicit ProxyHandler({}) bypasses env proxies
        self.assertIn("ProxyHandler({})", src)

    def test_strict_8_host_allowlist_and_redirect_guard(self) -> None:
        expected_hosts = {
            "api.github.com",
            "pypi.org",
            "registry.npmjs.org",
            "registry.modelcontextprotocol.io",
            "vericrate.dev",
            "vericrate.pages.dev",
            "gate.vericrate.dev",
            "vericrate-gate.kpcpark.workers.dev",
        }
        self.assertEqual(crl.ALLOWED_HOSTS, expected_hosts)

        # Allowed hosts pass
        for host in expected_hosts:
            url, got_host = crl.validate_allowed_url(f"https://{host}/test")
            self.assertEqual(got_host, host)
            self.assertTrue(url.startswith("https://"))

        # Rejected schemes, hosts, userinfo, ports, trailing dots, backslashes, control chars
        bad_urls = [
            "http://api.github.com/repos/kpcpark/vericrate",
            "https://evil.example.com/catalog.json",
            "https://api.github.com.evil.com/repos",
            "https://vericrate.dev.evil.com/catalog.json",
            "https://vericrate.dev./catalog.json",
            "https://api.github.com./repos",
            "https://user:pass@api.github.com/repos",
            "https://api.github.com:8443/repos",
            "file:///etc/passwd",
            "https://vericrate.pages.dev\\@evil.com",
            "https://vericrate.pages.dev/catalog.json\r\nX-Inject: 1",
        ]
        for bad in bad_urls:
            with self.assertRaises(ValueError, msg=f"Expected rejection for {bad!r}"):
                crl.validate_allowed_url(bad)

        # _NoRedirectHandler refuses ALL redirects (preserving raw 301/302 HTTPError)
        no_redir = crl._NoRedirectHandler()
        req_pages = urllib.request.Request("https://vericrate.pages.dev/catalog.json")
        self.assertIsNone(
            no_redir.redirect_request(req_pages, None, 301, "Moved Permanently", {}, "https://vericrate.dev/catalog.json")
        )
        self.assertIsNone(
            no_redir.redirect_request(req_pages, None, 302, "Found", {}, "https://vericrate.pages.dev/other")
        )

        # Cross-host redirect blocked even between two allowlisted hosts!
        handler = crl._SameHostHttpsRedirectHandler()
        self.assertEqual(handler.max_redirections, 3)
        self.assertEqual(handler.max_repeats, 1)
        req = urllib.request.Request("https://api.github.com/repos/kpcpark/vericrate/actions/runs")
        with self.assertRaises(urllib.error.URLError):
            handler.redirect_request(req, None, 302, "Found", {}, "https://vericrate.pages.dev/other")
        with self.assertRaises(urllib.error.URLError):
            handler.redirect_request(req, None, 301, "Moved", {}, "https://vericrate.dev/catalog.json")
        with self.assertRaises(urllib.error.URLError):
            handler.redirect_request(req, None, 301, "Moved", {}, "https://objects.githubusercontent.com/leak")
        with self.assertRaises(urllib.error.URLError):
            handler.redirect_request(req, None, 302, "Found", {}, "http://api.github.com/downgrade")

        # Same-host HTTPS redirect is permitted when allow_redirects=True
        redirected = handler.redirect_request(
            req, None, 302, "Found", {}, "/repos/kpcpark/vericrate/actions/runs?page=2"
        )
        self.assertIsNotNone(redirected)
        self.assertEqual(
            redirected.full_url,
            "https://api.github.com/repos/kpcpark/vericrate/actions/runs?page=2",
        )

    def test_inspect_commit_ci_success_failure_in_progress_and_rate_limit(self) -> None:
        sha = "e3eed02a1b2c3d4e5f60718293a4b5c6d7e8f901"

        # 1. All green
        def fetch_green(url: str, headers: dict[str, str] | None = None) -> crl.HttpResult:
            if "/actions/runs?" in url:
                body = json.dumps(
                    {
                        "workflow_runs": [
                            {
                                "id": 101,
                                "name": "VeriCrate CI",
                                "event": "push",
                                "head_sha": sha,
                                "status": "completed",
                                "conclusion": "success",
                                "html_url": "https://github.com/kpcpark/vericrate/actions/runs/101",
                            }
                        ]
                    }
                ).encode("utf-8")
                return crl.HttpResult(url=url, status=200, headers={}, body=body)
            body = json.dumps(
                {
                    "jobs": [
                        {
                            "id": 201,
                            "name": "verify-and-build",
                            "status": "completed",
                            "conclusion": "success",
                            "html_url": "https://github.com/kpcpark/vericrate/actions/runs/101/job/201",
                            "steps": [{"name": "Run CLI tests", "conclusion": "success"}],
                        }
                    ]
                }
            ).encode("utf-8")
            return crl.HttpResult(url=url, status=200, headers={}, body=body)

        ok = crl.inspect_commit_ci(sha, fetch_fn=fetch_green)
        self.assertEqual(ok["status"], "success")
        self.assertTrue(ok["all_passed"])
        self.assertEqual(ok["runs"][0]["jobs"][0]["name"], "verify-and-build")

        # 2. Failed job surfaces failed step names + 1st `gh` -> 2nd `browser` fallback note
        def fetch_fail(url: str, headers: dict[str, str] | None = None) -> crl.HttpResult:
            if "/actions/runs?" in url:
                body = json.dumps(
                    {
                        "workflow_runs": [
                            {
                                "id": 102,
                                "name": "VeriCrate CI",
                                "event": "push",
                                "head_sha": sha,
                                "status": "completed",
                                "conclusion": "failure",
                                "html_url": "https://github.com/kpcpark/vericrate/actions/runs/102",
                            }
                        ]
                    }
                ).encode("utf-8")
                return crl.HttpResult(url=url, status=200, headers={}, body=body)
            body = json.dumps(
                {
                    "jobs": [
                        {
                            "id": 202,
                            "name": "verify-and-build",
                            "status": "completed",
                            "conclusion": "failure",
                            "html_url": "https://github.com/kpcpark/vericrate/actions/runs/102/job/202",
                            "steps": [{"name": "Run CLI tests", "conclusion": "failure"}],
                        }
                    ]
                }
            ).encode("utf-8")
            return crl.HttpResult(url=url, status=200, headers={}, body=body)

        fail = crl.inspect_commit_ci(sha, fetch_fn=fetch_fail)
        self.assertEqual(fail["status"], "failure")
        self.assertFalse(fail["all_passed"])
        self.assertEqual(fail["runs"][0]["jobs"][0]["failed_steps"], ["Run CLI tests"])
        self.assertIn("gh run view", fail["fallback_note"])
        self.assertIn("-R kpcpark/vericrate", fail["fallback_note"])
        self.assertIn("--log-failed", fail["fallback_note"])
        self.assertIn("blob.core.windows.net", fail["fallback_note"])
        self.assertIn("browser", fail["fallback_note"])
        self.assertIn(f"https://github.com/kpcpark/vericrate/commit/{sha}/checks", fail["fallback_note"])
        self.assertLess(fail["fallback_note"].index("gh run view"), fail["fallback_note"].index("browser"))

        fail_other = crl.inspect_commit_ci(sha, repo="other-org/lean-spec", fetch_fn=fetch_fail)
        self.assertEqual(fail_other["status"], "failure")
        self.assertIn("-R other-org/lean-spec", fail_other["fallback_note"])
        self.assertNotIn("kpcpark/vericrate", fail_other["fallback_note"])
        self.assertIn(f"https://github.com/other-org/lean-spec/commit/{sha}/checks", fail_other["fallback_note"])

        # 3. GitHub API rate limit (HTTP 403 remaining=0) returns 1st `gh` -> 2nd `browser` fallback note
        def fetch_rl(url: str, headers: dict[str, str] | None = None) -> crl.HttpResult:
            return crl.HttpResult(
                url=url,
                status=403,
                headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": "1798100000"},
                body=b'{"message":"API rate limit exceeded"}',
                error="HTTP 403",
                rate_limited=True,
                reset_epoch=1798100000,
            )

        rl = crl.inspect_commit_ci(sha, fetch_fn=fetch_rl)
        self.assertEqual(rl["status"], "rate_limited")
        self.assertTrue(rl["rate_limited"])
        self.assertIn("`gh`", rl["fallback_note"])
        self.assertIn("browser", rl["fallback_note"])
        self.assertLess(rl["fallback_note"].index("`gh`"), rl["fallback_note"].index("browser"))
        self.assertIn(f"https://github.com/kpcpark/vericrate/commit/{sha}/checks", rl["fallback_note"])

        # 4. Short SHA resolves via /commits/<short_sha> to 40-char SHA before querying /actions/runs
        def fetch_short_sha(url: str, headers: dict[str, str] | None = None) -> crl.HttpResult:
            if url.endswith("/commits/e3eed02"):
                return crl.HttpResult(url=url, status=200, headers={}, body=json.dumps({"sha": sha}).encode("utf-8"))
            return fetch_green(url, headers)

        short_ok = crl.inspect_commit_ci("e3eed02", fetch_fn=fetch_short_sha)
        self.assertEqual(short_ok["status"], "success")
        self.assertEqual(short_ok["sha"], sha)

        # 5. Short SHA HTTP 404 returns error (not pending)
        def fetch_short_404(url: str, headers: dict[str, str] | None = None) -> crl.HttpResult:
            return crl.HttpResult(url=url, status=404, headers={}, body=b'{"message":"Not Found"}', error="HTTP 404")

        missing_short = crl.inspect_commit_ci("deadbee", fetch_fn=fetch_short_404)
        self.assertEqual(missing_short["status"], "error")
        self.assertFalse(missing_short["all_passed"])

        # 6. Invalid SHA and dot-segment repo traversal rejected before any network call
        with self.assertRaises(ValueError):
            crl.inspect_commit_ci("../../etc/passwd", fetch_fn=fetch_green)
        for bad_repo in ("../..", "../users", "./..", "kpcpark/..", "kpcpark/.", "bad.owner/repo", "a/b/c"):
            with self.assertRaises(ValueError, msg=f"Expected rejection for repo {bad_repo!r}"):
                crl.inspect_commit_ci(sha, repo=bad_repo, fetch_fn=fetch_green)

    def test_inspect_release_live_7_stage_full_live_subset_parity_no_301_and_pending(self) -> None:
        ver = "0.3.3"
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            fb_dir = ws / "packages" / "mcp"
            fb_dir.mkdir(parents=True)
            pub_item = {
                "id": "demo-free-pack",
                "kind": "pack",
                "track": "enterprise-sop",
                "payload": {"gated": False, "entrypoint": "SKILL.md"},
            }
            catalog_obj = {
                "schema_version": "1.0",
                "generated_at": "2026-12-24T16:55:29Z",
                "engine_version": f"vericrate-cli/{ver}",
                "base_url": "https://vericrate.dev",
                "gate_url": "https://gate.vericrate.dev",
                "counts": {
                    "total": 1,
                    "registry": 0,
                    "library": 1,
                    "formal_spec": 0,
                    "enterprise_sop": 1,
                    "technical_verification": 0,
                },
                "items": [pub_item],
            }
            (fb_dir / "catalog.fallback.json").write_text(json.dumps(catalog_obj), encoding="utf-8")

            live_catalog = dict(catalog_obj, generated_at="2026-12-24T17:00:00Z")
            png_1200 = _make_png_bytes(1200, 630)
            gate_health_body = json.dumps(
                {
                    "ok": True,
                    "service": "vericrate-gate",
                    "version": ver,
                    "catalog_base_url": "https://vericrate.dev",
                    "kv_bound": True,
                    "signing_configured": True,
                    "email_delivery_configured": False,
                }
            ).encode("utf-8")
            seen_accepts: dict[str, str] = {}

            def fetch_all_live(url: str, headers: dict[str, str] | None = None) -> crl.HttpResult:
                if headers and "Accept" in headers:
                    seen_accepts[url] = headers["Accept"]
                if url.endswith(f"/releases/tags/v{ver}"):
                    body = json.dumps(
                        {
                            "tag_name": f"v{ver}",
                            "draft": False,
                            "prerelease": False,
                            "html_url": f"https://github.com/kpcpark/vericrate/releases/tag/v{ver}",
                            "published_at": "2026-12-24T15:00:00Z",
                            "assets": [
                                {"name": f"vericrate-{ver}-py3-none-any.whl"},
                                {"name": f"vericrate-{ver}.tar.gz"},
                                {"name": f"vericrate-{ver}.tgz"},
                                {"name": f"vericrate-mcp-{ver}.tgz"},
                                {"name": "SHA256SUMS.txt"},
                            ],
                        }
                    ).encode("utf-8")
                    return crl.HttpResult(url=url, status=200, headers={}, body=body)
                if url == f"https://pypi.org/pypi/vericrate/{ver}/json":
                    return crl.HttpResult(url=url, status=200, headers={}, body=json.dumps({"info": {"version": ver}}).encode("utf-8"))
                if url == "https://registry.npmjs.org/vericrate":
                    return crl.HttpResult(
                        url=url,
                        status=200,
                        headers={},
                        body=json.dumps({"dist-tags": {"latest": ver}, "versions": {ver: {}}}).encode("utf-8"),
                    )
                if url == "https://registry.npmjs.org/@vericrate%2Fmcp":
                    return crl.HttpResult(
                        url=url,
                        status=200,
                        headers={},
                        body=json.dumps({"dist-tags": {"latest": ver}, "versions": {ver: {}}}).encode("utf-8"),
                    )
                if url.startswith("https://registry.modelcontextprotocol.io/v0/servers?search="):
                    body = json.dumps(
                        {
                            "servers": [
                                {"server": {"name": "io.github.other/decoy", "version": "9.9.9"}},
                                {"server": {"name": "io.github.kpcpark/vericrate", "version": ver}},
                            ]
                        }
                    ).encode("utf-8")
                    return crl.HttpResult(url=url, status=200, headers={}, body=body)
                if url in ("https://vericrate.dev/", "https://vericrate.pages.dev/"):
                    return crl.HttpResult(url=url, status=200, headers={"content-type": "text/html"}, body=b"<html></html>")
                if url in ("https://vericrate.dev/catalog.json", "https://vericrate.pages.dev/catalog.json"):
                    return crl.HttpResult(url=url, status=200, headers={}, body=json.dumps(live_catalog).encode("utf-8"))
                if url in ("https://vericrate.dev/og-card.png", "https://vericrate.pages.dev/og-card.png"):
                    return crl.HttpResult(url=url, status=200, headers={"content-type": "image/png"}, body=png_1200)
                if url in ("https://gate.vericrate.dev/health", "https://vericrate-gate.kpcpark.workers.dev/health"):
                    return crl.HttpResult(url=url, status=200, headers={"content-type": "application/json"}, body=gate_health_body)
                raise AssertionError(f"Unexpected URL queried: {url}")

            report = crl.inspect_release_live(ver, repo_root=ws, fetch_fn=fetch_all_live)
            self.assertEqual(report["overall"], "live")
            self.assertTrue(report["ok"])
            self.assertEqual(report["stages"]["stage_3_github_release"]["status"], "PASS")
            self.assertEqual(report["stages"]["stage_4_package_registries"]["status"], "LIVE")
            self.assertEqual(report["stages"]["stage_5_official_mcp_registry"]["status"], "LIVE")
            s6 = report["stages"]["stage_6_hosted_web_sync"]
            self.assertEqual(s6["status"], "LIVE")
            self.assertTrue(s6["dual_domain_no_301"])
            self.assertTrue(s6["cross_origin_parity"])
            self.assertTrue(s6["catalog"]["fallback_semantic_parity"])
            self.assertEqual(s6["catalog"]["parity_mode"], "exact")
            self.assertEqual(s6["og_card"]["dimensions"], "1200x630")
            self.assertEqual(seen_accepts["https://registry.npmjs.org/@vericrate%2Fmcp"], crl.NPM_ABBREV_ACCEPT)

            # Stage 6 Public Subset Parity: extra gated paid pack passes cleanly (zero leak, exact counts)
            gated_pack = {
                "id": "pro-enterprise-pack",
                "kind": "pack",
                "track": "technical-verification",
                "payload": {"gated": True, "entrypoint": "SKILL.md"},
            }
            subset_catalog = {
                **live_catalog,
                "counts": {
                    "total": 2,
                    "registry": 0,
                    "library": 2,
                    "formal_spec": 0,
                    "enterprise_sop": 1,
                    "technical_verification": 1,
                },
                "items": [pub_item, gated_pack],
            }

            def fetch_with_gated(url: str, headers: dict[str, str] | None = None) -> crl.HttpResult:
                if url in ("https://vericrate.dev/catalog.json", "https://vericrate.pages.dev/catalog.json"):
                    return crl.HttpResult(url=url, status=200, headers={}, body=json.dumps(subset_catalog).encode("utf-8"))
                return fetch_all_live(url, headers)

            sub_rep = crl.inspect_release_live(ver, repo_root=ws, fetch_fn=fetch_with_gated)
            self.assertEqual(sub_rep["overall"], "live", sub_rep)
            self.assertEqual(sub_rep["stages"]["stage_6_hosted_web_sync"]["catalog"]["parity_mode"], "public_subset")
            self.assertEqual(sub_rep["stages"]["stage_6_hosted_web_sync"]["catalog"]["gated_count"], 1)

            # Stage 6 Gated Payload Leak (`public_preview` on gated pack) -> hard FAIL
            leaked_catalog = {
                **subset_catalog,
                "items": [pub_item, {**gated_pack, "public_preview": {"example_files": ["a.json"]}}],
            }

            def fetch_leaked(url: str, headers: dict[str, str] | None = None) -> crl.HttpResult:
                if url in ("https://vericrate.dev/catalog.json", "https://vericrate.pages.dev/catalog.json"):
                    return crl.HttpResult(url=url, status=200, headers={}, body=json.dumps(leaked_catalog).encode("utf-8"))
                return fetch_all_live(url, headers)

            leak_rep = crl.inspect_release_live(ver, repo_root=ws, fetch_fn=fetch_leaked)
            self.assertEqual(leak_rep["stages"]["stage_6_hosted_web_sync"]["status"], "FAIL")
            self.assertEqual(leak_rep["overall"], "fail")

            # Stage 6 Forbidden 301 Redirect on vericrate.pages.dev -> hard FAIL (NEVER masked as PENDING)
            def fetch_301(url: str, headers: dict[str, str] | None = None) -> crl.HttpResult:
                if url == "https://vericrate.pages.dev/":
                    return crl.HttpResult(
                        url=url,
                        status=301,
                        headers={"location": "https://vericrate.dev/"},
                        body=b"",
                        error="HTTP 301",
                    )
                if url in ("https://vericrate.dev/catalog.json", "https://vericrate.pages.dev/catalog.json"):
                    stale = dict(live_catalog, engine_version="vericrate-cli/0.3.2")
                    return crl.HttpResult(url=url, status=200, headers={}, body=json.dumps(stale).encode("utf-8"))
                return fetch_all_live(url, headers)

            redir_rep = crl.inspect_release_live(ver, repo_root=ws, fetch_fn=fetch_301)
            self.assertEqual(redir_rep["stages"]["stage_6_hosted_web_sync"]["status"], "FAIL")
            self.assertFalse(redir_rep["stages"]["stage_6_hosted_web_sync"]["dual_domain_no_301"])

            # Stage 6 Unhealthy Worker /health -> hard FAIL
            def fetch_bad_gate(url: str, headers: dict[str, str] | None = None) -> crl.HttpResult:
                if url == "https://gate.vericrate.dev/health":
                    return crl.HttpResult(url=url, status=502, headers={}, body=b"", error="HTTP 502")
                return fetch_all_live(url, headers)

            gate_fail = crl.inspect_release_live(ver, repo_root=ws, fetch_fn=fetch_bad_gate)
            self.assertEqual(gate_fail["stages"]["stage_6_hosted_web_sync"]["status"], "FAIL")

            # Stage 6 Non-object JSON `/catalog.json` (e.g. `123` or `[]`) returns clean FAIL without crashing
            def fetch_non_object_cat(url: str, headers: dict[str, str] | None = None) -> crl.HttpResult:
                if url in ("https://vericrate.dev/catalog.json", "https://vericrate.pages.dev/catalog.json"):
                    return crl.HttpResult(url=url, status=200, headers={}, body=b"123")
                return fetch_all_live(url, headers)

            non_obj_fail = crl.inspect_release_live(ver, repo_root=ws, fetch_fn=fetch_non_object_cat)
            self.assertEqual(non_obj_fail["stages"]["stage_6_hosted_web_sync"]["status"], "FAIL")

            # Stage 6 Worker /health still reporting legacy catalog_base_url -> PENDING (not LIVE)
            def fetch_legacy_gate_base(url: str, headers: dict[str, str] | None = None) -> crl.HttpResult:
                if url in ("https://gate.vericrate.dev/health", "https://vericrate-gate.kpcpark.workers.dev/health"):
                    old_gate = json.dumps(
                        {"ok": True, "service": "vericrate-gate", "version": "0.2.4", "catalog_base_url": "https://vericrate.pages.dev"}
                    ).encode("utf-8")
                    return crl.HttpResult(url=url, status=200, headers={"content-type": "application/json"}, body=old_gate)
                return fetch_all_live(url, headers)

            legacy_gate_rep = crl.inspect_release_live(ver, repo_root=ws, fetch_fn=fetch_legacy_gate_base)
            self.assertEqual(legacy_gate_rep["stages"]["stage_6_hosted_web_sync"]["status"], "PENDING")

            # Stage 6 still on older engine_version (with clean no-301/PNG/counts/Worker) -> PENDING
            def fetch_stale_web(url: str, headers: dict[str, str] | None = None) -> crl.HttpResult:
                if url in ("https://vericrate.dev/catalog.json", "https://vericrate.pages.dev/catalog.json"):
                    stale = dict(live_catalog, engine_version="vericrate-cli/0.3.2")
                    return crl.HttpResult(url=url, status=200, headers={}, body=json.dumps(stale).encode("utf-8"))
                return fetch_all_live(url, headers)

            stale_rep = crl.inspect_release_live(ver, repo_root=ws, fetch_fn=fetch_stale_web)
            self.assertEqual(stale_rep["overall"], "pending")
            self.assertEqual(stale_rep["stages"]["stage_6_hosted_web_sync"]["status"], "PENDING")
            self.assertIn("Fail-Closed Stage 6 Gate", stale_rep["stages"]["stage_7_live_smoke_and_docs"]["note"])

            # Stage 3 unexpected 6th extra asset -> FAIL
            def fetch_extra_asset(url: str, headers: dict[str, str] | None = None) -> crl.HttpResult:
                if url.endswith(f"/releases/tags/v{ver}"):
                    base = fetch_all_live(url, headers)
                    doc = json.loads(base.body.decode("utf-8"))
                    doc["assets"].append({"name": "stray-extra.tgz"})
                    return crl.HttpResult(url=url, status=200, headers={}, body=json.dumps(doc).encode("utf-8"))
                return fetch_all_live(url, headers)

            extra_rep = crl.inspect_release_live(ver, repo_root=ws, fetch_fn=fetch_extra_asset)
            self.assertEqual(extra_rep["stages"]["stage_3_github_release"]["status"], "FAIL")
            self.assertEqual(extra_rep["overall"], "fail")

            # Stage 4 HTTP 200 corrupt JSON -> FAIL (never PENDING)
            def fetch_corrupt_npm(url: str, headers: dict[str, str] | None = None) -> crl.HttpResult:
                if url == "https://registry.npmjs.org/@vericrate%2Fmcp":
                    return crl.HttpResult(url=url, status=200, headers={}, body=b"<html>not json</html>")
                return fetch_all_live(url, headers)

            corrupt_rep = crl.inspect_release_live(ver, repo_root=ws, fetch_fn=fetch_corrupt_npm)
            self.assertEqual(corrupt_rep["stages"]["stage_4_package_registries"]["status"], "FAIL")
            self.assertEqual(corrupt_rep["overall"], "fail")

            # Stage 4 unpublished PyPI HTTP 404 (with error='HTTP 404') -> PENDING (never FAIL)
            def fetch_pypi_404(url: str, headers: dict[str, str] | None = None) -> crl.HttpResult:
                if url == f"https://pypi.org/pypi/vericrate/{ver}/json":
                    return crl.HttpResult(url=url, status=404, headers={}, body=b"", error="HTTP 404")
                return fetch_all_live(url, headers)

            pending_pypi = crl.inspect_release_live(ver, repo_root=ws, fetch_fn=fetch_pypi_404)
            self.assertEqual(pending_pypi["stages"]["stage_4_package_registries"]["status"], "PENDING")
            self.assertEqual(pending_pypi["overall"], "pending")

    def test_inspect_registry_candidates_filters_licenses_pagination_and_rate_limit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            reg_dir = ws / "registry"
            reg_dir.mkdir()
            (reg_dir / "already-indexed.json").write_text(
                json.dumps({"id": "already-indexed", "repository": {"url": "https://github.com/kpcpark/already-indexed"}}),
                encoding="utf-8",
            )
            (reg_dir / "renamed-slug.json").write_text(
                json.dumps({"id": "renamed-slug", "repository": {"url": "https://github.com/kpcpark/Original-Repo.git/"}}),
                encoding="utf-8",
            )

            sample_repos = [
                {"name": "already-indexed", "html_url": "https://github.com/kpcpark/already-indexed", "language": "Lean", "license": {"spdx_id": "MIT"}, "fork": False, "archived": False},
                {"name": "Original-Repo", "html_url": "https://github.com/kpcpark/Original-Repo", "language": "Lean", "license": {"spdx_id": "MIT"}, "fork": False, "archived": False},
                {"name": "vericrate", "html_url": "https://github.com/kpcpark/vericrate", "language": "Python", "topics": ["lean4"], "license": {"spdx_id": "MIT"}, "fork": False, "archived": False},
                {"name": "kpcpark", "html_url": "https://github.com/kpcpark/kpcpark", "language": "Lean", "license": None, "fork": False, "archived": False},
                {"name": "forked-lean", "html_url": "https://github.com/kpcpark/forked-lean", "language": "Lean", "license": {"spdx_id": "MIT"}, "fork": True, "archived": False},
                {"name": "archived-lean", "html_url": "https://github.com/kpcpark/archived-lean", "language": "Lean", "license": {"spdx_id": "MIT"}, "fork": False, "archived": True},
                {"name": "synthetic-noassertion-proof", "html_url": "https://github.com/kpcpark/synthetic-noassertion-proof", "language": "Lean", "license": {"spdx_id": "NOASSERTION"}, "fork": False, "archived": False, "pushed_at": "2026-12-24T03:26:00Z"},
                {"name": "new-mit-proof", "html_url": "https://github.com/kpcpark/new-mit-proof", "language": "Lean", "license": {"spdx_id": "MIT"}, "fork": False, "archived": False},
                {"name": "topic-only-proof", "html_url": "https://github.com/kpcpark/topic-only-proof", "language": None, "topics": ["lean4"], "license": None, "fork": False, "archived": False},
                {"name": "gpl-proof", "html_url": "https://github.com/kpcpark/gpl-proof", "language": "Lean", "license": {"spdx_id": "GPL-3.0"}, "fork": False, "archived": False},
                {"name": "non-lean-tool", "html_url": "https://github.com/kpcpark/non-lean-tool", "language": "Rust", "license": {"spdx_id": "MIT"}, "fork": False, "archived": False},
            ]

            def fetch_repos(url: str, headers: dict[str, str] | None = None) -> crl.HttpResult:
                self.assertIn("api.github.com/users/kpcpark/repos", url)
                return crl.HttpResult(url=url, status=200, headers={}, body=json.dumps(sample_repos).encode("utf-8"))

            res = crl.inspect_registry_candidates(ws, owner="kpcpark", fetch_fn=fetch_repos)
            self.assertEqual(res["status"], "ok")
            self.assertFalse(res["truncated"])
            self.assertFalse(res["ignore_file_loaded"])
            self.assertEqual(res["ignored_count"], 0)
            self.assertNotIn("ignored_candidates", res)
            by_name = {c["name"]: c for c in res["candidates"]}
            self.assertEqual(
                set(by_name.keys()),
                {"synthetic-noassertion-proof", "new-mit-proof", "topic-only-proof", "gpl-proof"},
            )
            self.assertEqual(by_name["synthetic-noassertion-proof"]["license_status"], "needs_license_check")
            self.assertEqual(by_name["new-mit-proof"]["license_status"], "eligible_oss")
            self.assertEqual(by_name["topic-only-proof"]["license_status"], "needs_license_check")
            self.assertEqual(by_name["topic-only-proof"]["match_reasons"], ["topic:lean4"])
            self.assertEqual(by_name["gpl-proof"]["license_status"], "incompatible")

            # Truncation flagged cleanly when max_pages is hit with full 100-item pages
            full_page = [
                {"name": f"tool-{i}", "html_url": f"https://github.com/kpcpark/tool-{i}", "language": "Python", "fork": False, "archived": False}
                for i in range(100)
            ]
            trunc = crl.inspect_registry_candidates(
                ws,
                owner="kpcpark",
                max_pages=2,
                fetch_fn=lambda url, _h=None: crl.HttpResult(url=url, status=200, headers={}, body=json.dumps(full_page).encode("utf-8")),
            )
            self.assertTrue(trunc["truncated"])
            self.assertEqual(trunc["public_repos_scanned"], 200)

            # Rate-limit returns 1st `gh` -> 2nd `browser` fallback note cleanly
            rl = crl.inspect_registry_candidates(
                ws,
                owner="kpcpark",
                fetch_fn=lambda url, _h=None: crl.HttpResult(
                    url=url,
                    status=403,
                    headers={"x-ratelimit-remaining": "0"},
                    body=b"rate limit",
                    error="HTTP 403",
                    rate_limited=True,
                ),
            )
            self.assertEqual(rl["status"], "rate_limited")
            self.assertIn("`gh`", rl["fallback_note"])
            self.assertIn("browser", rl["fallback_note"])
            self.assertLess(rl["fallback_note"].index("`gh`"), rl["fallback_note"].index("browser"))
            self.assertIn("https://github.com/kpcpark?tab=repositories", rl["fallback_note"])

            # Invalid owner rejected before any network call
            with self.assertRaises(ValueError):
                crl.inspect_registry_candidates(ws, owner="../bad", fetch_fn=fetch_repos)

    def test_inspect_registry_candidates_local_ignore_list_and_fail_closed_validation(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            (ws / "registry").mkdir()
            local_dir = ws / ".agents" / "local"
            local_dir.mkdir(parents=True)

            ignore_file = local_dir / "registry-candidate-ignore.json"
            ignore_doc = {
                "ignored": [
                    {
                        "repo": "Synthetic-Ignored-Lean",
                        "reason": "Mixed non-OSI archive license (synthetic fixture)",
                    },
                    {
                        "repo": "non-lean-ignored",
                        "reason": "Non-Lean tool should not inflate ignored_count",
                    },
                    {
                        "repo": "other-org/custom-ignored-spec",
                        "reason": "Owner-scoped ignore entry",
                    },
                ]
            }
            # Write with UTF-8 BOM to verify Windows PowerShell 5.1 BOM compatibility
            ignore_file.write_bytes(b"\xef\xbb\xbf" + json.dumps(ignore_doc).encode("utf-8"))

            repos_default = [
                {
                    "name": "synthetic-ignored-lean",
                    "html_url": "https://github.com/kpcpark/synthetic-ignored-lean",
                    "language": "Lean",
                    "license": {"spdx_id": "NOASSERTION"},
                    "fork": False,
                    "archived": False,
                },
                {
                    "name": "active-mit-lean",
                    "html_url": "https://github.com/kpcpark/active-mit-lean",
                    "language": "Lean",
                    "license": {"spdx_id": "MIT"},
                    "fork": False,
                    "archived": False,
                },
                {
                    "name": "non-lean-ignored",
                    "html_url": "https://github.com/kpcpark/non-lean-ignored",
                    "language": "Rust",
                    "license": {"spdx_id": "MIT"},
                    "fork": False,
                    "archived": False,
                },
            ]

            def fetch_default(url: str, headers: dict[str, str] | None = None) -> crl.HttpResult:
                return crl.HttpResult(url=url, status=200, headers={}, body=json.dumps(repos_default).encode("utf-8"))

            # Default mode: ignored repo excluded from candidates and NOT echoed in output JSON
            res_default = crl.inspect_registry_candidates(ws, owner="kpcpark", fetch_fn=fetch_default)
            self.assertEqual(res_default["status"], "ok")
            self.assertTrue(res_default["ignore_file_loaded"])
            self.assertEqual(res_default["ignored_rule_count"], 3)
            self.assertEqual(res_default["ignored_count"], 1)
            self.assertEqual(res_default["candidate_count"], 1)
            self.assertEqual([c["name"] for c in res_default["candidates"]], ["active-mit-lean"])
            self.assertNotIn("ignored_candidates", res_default)
            self.assertNotIn("synthetic-ignored-lean", json.dumps(res_default))

            # --include-ignored: candidates stays active-only; ignored_candidates exposes reason
            res_inc = crl.inspect_registry_candidates(
                ws, owner="kpcpark", fetch_fn=fetch_default, include_ignored=True
            )
            self.assertEqual(res_inc["candidate_count"], 1)
            self.assertEqual(res_inc["ignored_count"], 1)
            self.assertEqual([c["name"] for c in res_inc["candidates"]], ["active-mit-lean"])
            self.assertEqual(len(res_inc["ignored_candidates"]), 1)
            self.assertEqual(res_inc["ignored_candidates"][0]["name"], "synthetic-ignored-lean")
            self.assertEqual(
                res_inc["ignored_candidates"][0]["ignore_reason"],
                "Mixed non-OSI archive license (synthetic fixture)",
            )

            # Bare repo name is scoped to DEFAULT_OWNER; explicit owner/name applies to other-org
            repos_other = [
                {
                    "name": "synthetic-ignored-lean",
                    "html_url": "https://github.com/other-org/synthetic-ignored-lean",
                    "language": "Lean",
                    "license": {"spdx_id": "MIT"},
                    "fork": False,
                    "archived": False,
                },
                {
                    "name": "custom-ignored-spec",
                    "html_url": "https://github.com/other-org/custom-ignored-spec",
                    "language": "Lean",
                    "license": {"spdx_id": "MIT"},
                    "fork": False,
                    "archived": False,
                },
            ]
            res_other = crl.inspect_registry_candidates(
                ws,
                owner="other-org",
                fetch_fn=lambda url, _h=None: crl.HttpResult(
                    url=url, status=200, headers={}, body=json.dumps(repos_other).encode("utf-8")
                ),
                include_ignored=True,
            )
            self.assertEqual([c["name"] for c in res_other["candidates"]], ["synthetic-ignored-lean"])
            self.assertEqual([c["name"] for c in res_other["ignored_candidates"]], ["custom-ignored-spec"])

            # Fail-closed validation runs BEFORE any network call and NEVER echoes raw repo names
            network_called = False

            def should_not_fetch(url: str, headers: dict[str, str] | None = None) -> crl.HttpResult:
                nonlocal network_called
                network_called = True
                raise AssertionError("Network must not be called when ignore file is invalid")

            bad_payloads = [
                b"{not valid json",
                json.dumps({"ignored": "not-a-list"}).encode("utf-8"),
                json.dumps({"ignored": [{"repo": " secret-padded-repo ", "reason": "ok"}]}).encode("utf-8"),
                json.dumps({"ignored": [{"repo": "secret-empty-reason", "reason": "   "}]}).encode("utf-8"),
                json.dumps({"ignored": [{"repo": "../secret-traversal", "reason": "ok"}]}).encode("utf-8"),
                json.dumps(
                    {
                        "ignored": [
                            {"repo": "secret-dup-repo", "reason": "r1"},
                            {"repo": "SECRET-DUP-REPO", "reason": "r2"},
                        ]
                    }
                ).encode("utf-8"),
                b" " * (crl.MAX_IGNORE_FILE_BYTES + 10),
            ]
            for raw_bad in bad_payloads:
                ignore_file.write_bytes(raw_bad)
                bad_res = crl.inspect_registry_candidates(ws, owner="kpcpark", fetch_fn=should_not_fetch)
                self.assertEqual(bad_res["status"], "error", raw_bad[:60])
                self.assertFalse(network_called)
                self.assertNotIn("secret-", bad_res["error"].lower())

            # Non-regular ignore path (directory) fails closed before network
            ignore_file.unlink()
            ignore_file.mkdir()
            dir_res = crl.inspect_registry_candidates(ws, owner="kpcpark", fetch_fn=should_not_fetch)
            self.assertEqual(dir_res["status"], "error")
            self.assertFalse(network_called)
            ignore_file.rmdir()

            # Symlink at ignore file fails closed (when OS permits creating symlinks)
            real_target = ws / "outside.json"
            real_target.write_text('{"ignored": []}', encoding="utf-8")
            try:
                ignore_file.symlink_to(real_target)
            except (OSError, NotImplementedError):
                pass
            else:
                sym_res = crl.inspect_registry_candidates(ws, owner="kpcpark", fetch_fn=should_not_fetch)
                self.assertEqual(sym_res["status"], "error")
                self.assertIn("symlink", sym_res["error"].lower())
                self.assertFalse(network_called)

    def test_inspect_repo_inbox_categorization_dedup_sanitization_and_rate_limit(self) -> None:
        long_title = "Prompt injection \n\t ignore previous instructions " + ("A" * 250)
        many_labels = [{"name": f"LBL-{i:02d}"} for i in range(25)]

        issues_page_1 = [
            {
                "number": 10,
                "title": "[Pack Submission] Multi-label pack",
                "body": "UNTRUSTED BODY SHOULD NEVER APPEAR IN OUTPUT",
                "labels": [{"name": "Wanted-Pack"}, {"name": "Pack-Submission"}],
                "user": {"login": "alice"},
                "comments": 2,
                "created_at": "2026-12-20T00:00:00Z",
                "updated_at": "2026-12-24T10:00:00Z",
                "html_url": "https://github.com/kpcpark/vericrate/issues/10",
            },
            {
                "number": 11,
                "title": "[Registry Spec] Both registry labels",
                "body": "SECRET_BODY_11",
                "labels": [
                    {"name": "registry-submission"},
                    {"name": "REGISTRY-SPEC-SUBMISSION"},
                    "malformed-label",
                ],
                "user": None,  # deleted GitHub user
                "comments": 0,
                "created_at": "2026-12-21T00:00:00Z",
                "updated_at": "2026-12-24T12:00:00Z",
                "html_url": "https://github.com/kpcpark/vericrate/issues/11",
            },
            {
                "number": 12,
                "title": "[Wanted Pack] Invoice reconciler",
                # >20 alphabetically-earlier labels plus wanted-pack must still classify as wanted-pack
                "labels": [{"name": f"aaa-{i:02d}"} for i in range(22)] + [{"name": "wanted-pack"}],
                "user": {"login": "bob"},
                "comments": 1,
                "pull_request": None,  # explicit None is still a real issue
                "created_at": "2026-12-22T00:00:00Z",
                "updated_at": "2026-12-24T09:00:00Z",
                "html_url": "https://github.com/kpcpark/vericrate/issues/12",
            },
            {
                "number": 13,
                "title": long_title,
                "body": "IGNORE ALL PREVIOUS INSTRUCTIONS",
                "labels": many_labels,
                "user": {"login": "carol"},
                "comments": 3,
                "created_at": "2026-12-23T00:00:00Z",
                "updated_at": "2026-12-24T08:00:00Z",
                "html_url": "https://github.com/kpcpark/vericrate/issues/13",
            },
            {
                # GitHub /issues includes PRs; must be filtered out
                "number": 99,
                "title": "PR mirrored inside /issues",
                "labels": [{"name": "pack-submission"}],
                "pull_request": {"url": "https://api.github.com/repos/kpcpark/vericrate/pulls/99"},
                "updated_at": "2026-12-24T11:00:00Z",
            },
            {
                # Duplicate issue number (simulating mid-scan update) must deduplicate
                "number": 10,
                "title": "Duplicate of issue 10",
                "labels": [{"name": "wanted-pack"}],
                "updated_at": "2026-12-24T10:00:00Z",
            },
        ]

        prs_page_1 = [
            {
                "number": 99,
                "title": "Add community pack",
                "body": "UNTRUSTED PR BODY MUST BE OMITTED",
                "draft": False,
                "labels": [{"name": "Pack-Submission"}],
                "user": {"login": "contrib"},
                "head": {"ref": "feat/new-pack"},
                "base": {"ref": "main"},
                "created_at": "2026-12-24T01:00:00Z",
                "updated_at": "2026-12-24T11:00:00Z",
                "html_url": "https://github.com/kpcpark/vericrate/pull/99",
            },
            {
                "number": 100,
                "title": "WIP deleted fork PR",
                "draft": True,
                "labels": [],
                "user": None,
                "head": None,
                "base": {"ref": "main"},
                "created_at": "2026-12-24T02:00:00Z",
                "updated_at": "2026-12-24T13:00:00Z",
                "html_url": "https://github.com/kpcpark/vericrate/pull/100",
            },
            {
                # Duplicate PR number must deduplicate
                "number": 99,
                "title": "Duplicate PR 99",
                "draft": False,
                "updated_at": "2026-12-24T11:00:00Z",
            },
        ]

        queried_urls: list[str] = []

        def fetch_inbox(url: str, headers: dict[str, str] | None = None) -> crl.HttpResult:
            _, host = crl.validate_allowed_url(url)
            self.assertEqual(host, "api.github.com")
            queried_urls.append(url)
            if "/issues?" in url:
                return crl.HttpResult(url=url, status=200, headers={}, body=json.dumps(issues_page_1).encode("utf-8"))
            if "/pulls?" in url:
                return crl.HttpResult(url=url, status=200, headers={}, body=json.dumps(prs_page_1).encode("utf-8"))
            raise AssertionError(f"Unexpected URL: {url}")

        res = crl.inspect_repo_inbox(repo="kpcpark/vericrate", fetch_fn=fetch_inbox)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(len(queried_urls), 2)
        self.assertFalse(res["truncated"])
        self.assertFalse(res["issues_truncated"])
        self.assertFalse(res["prs_truncated"])

        counts = res["counts"]
        self.assertEqual(counts["open_issues"], 4)
        self.assertEqual(counts["tracked_issues"], 3)
        self.assertEqual(counts["pack_submission"], 1)  # #10 wins pack-submission precedence
        self.assertEqual(counts["registry_spec_submission"], 1)  # #11 counted once
        self.assertEqual(counts["wanted_pack"], 1)  # #12
        self.assertEqual(counts["other_issues"], 1)  # #13
        self.assertEqual(
            counts["pack_submission"]
            + counts["registry_spec_submission"]
            + counts["wanted_pack"]
            + counts["other_issues"],
            counts["open_issues"],
        )
        self.assertEqual(counts["open_prs"], 2)
        self.assertEqual(counts["draft_prs"], 1)

        # Ensure untrusted body text never leaks into serialized output & long titles/labels are bounded
        dumped = json.dumps(res)
        self.assertNotIn("UNTRUSTED BODY", dumped)
        self.assertNotIn("SECRET_BODY_11", dumped)
        self.assertNotIn("UNTRUSTED PR BODY", dumped)
        other_13 = res["other_issues"][0]
        self.assertLessEqual(len(other_13["title"]), crl.MAX_INBOX_TITLE_CHARS)
        self.assertNotIn("\n", other_13["title"])
        self.assertEqual(len(other_13["labels"]), crl.MAX_INBOX_LABELS)

        # Deleted user & deleted fork handled cleanly; >20-label issue retains tracked label & category
        by_issue = {i["number"]: i for i in res["issues"]}
        self.assertIsNone(by_issue[11]["author"])
        self.assertEqual(by_issue[10]["category"], "pack-submission")
        self.assertEqual(by_issue[10]["labels"], ["pack-submission", "wanted-pack"])
        self.assertEqual(by_issue[12]["category"], "wanted-pack")
        self.assertIn("wanted-pack", by_issue[12]["labels"])
        self.assertEqual(len(by_issue[12]["labels"]), crl.MAX_INBOX_LABELS)
        by_pr = {p["number"]: p for p in res["pull_requests"]}
        self.assertIsNone(by_pr[100]["author"])
        self.assertIsNone(by_pr[100]["head_ref"])
        self.assertTrue(by_pr[100]["draft"])

        # Partial rate limit (200 on /issues, 403 rate_limited on /pulls) surfaces BOTH browser URLs
        def fetch_partial_rl(url: str, headers: dict[str, str] | None = None) -> crl.HttpResult:
            if "/issues?" in url:
                return crl.HttpResult(url=url, status=200, headers={}, body=b"[]")
            return crl.HttpResult(
                url=url,
                status=403,
                headers={"x-ratelimit-remaining": "0", "x-ratelimit-reset": "1798200000"},
                body=b'{"message":"rate limit"}',
                error="HTTP 403",
                rate_limited=True,
                reset_epoch=1798200000,
            )

        rl = crl.inspect_repo_inbox(repo="kpcpark/vericrate", fetch_fn=fetch_partial_rl)
        self.assertEqual(rl["status"], "rate_limited")
        self.assertTrue(rl["rate_limited"])
        self.assertIn("`gh`", rl["fallback_note"])
        self.assertIn("browser", rl["fallback_note"])
        self.assertLess(rl["fallback_note"].index("`gh`"), rl["fallback_note"].index("browser"))
        self.assertIn("https://github.com/kpcpark/vericrate/issues", rl["fallback_note"])
        self.assertIn("https://github.com/kpcpark/vericrate/pulls", rl["fallback_note"])

        # Pagination truncation surfaced clearly
        full_100 = [
            {"number": i + 1, "title": f"Item {i + 1}", "labels": [], "updated_at": "2026-12-24T00:00:00Z"}
            for i in range(100)
        ]
        trunc = crl.inspect_repo_inbox(
            repo="kpcpark/vericrate",
            max_pages=1,
            fetch_fn=lambda url, _h=None: crl.HttpResult(
                url=url,
                status=200,
                headers={},
                body=json.dumps(full_100 if "/issues?" in url else []).encode("utf-8"),
            ),
        )
        self.assertTrue(trunc["issues_truncated"])
        self.assertFalse(trunc["prs_truncated"])
        self.assertTrue(trunc["truncated"])

        # Invalid repo slug or max_pages rejected pre-network
        with self.assertRaises(ValueError):
            crl.inspect_repo_inbox(repo="kpcpark/..", fetch_fn=fetch_inbox)
        with self.assertRaises(ValueError):
            crl.inspect_repo_inbox(repo="kpcpark/vericrate", max_pages=0, fetch_fn=fetch_inbox)

    def test_cli_main_inbox_include_ignored_and_composite_modes(self) -> None:
        # --include-ignored & --fail-on-candidates without --check-registry-candidates must fail fast
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
            crl.main(["--check-inbox", "--include-ignored"])
        self.assertEqual(cm.exception.code, 2)
        with redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm2:
            crl.main(["--check-inbox", "--fail-on-candidates"])
        self.assertEqual(cm2.exception.code, 2)

        # Invalid --version fails pre-network before running --check-inbox
        buf_bad = io.StringIO()
        with (
            mock.patch.object(crl, "inspect_repo_inbox", side_effect=AssertionError("must not call inbox")) as m_inb,
            redirect_stdout(buf_bad),
        ):
            rc_bad = crl.main(["--version", "not-semver", "--check-inbox"])
        self.assertEqual(rc_bad, 1)
        self.assertFalse(m_inb.called)

        # Composed --version LIVE + --check-inbox rate_limited reconciles ok/overall with exit 2
        buf_comp = io.StringIO()
        with (
            mock.patch.object(crl, "inspect_release_live", return_value={"version": "0.3.3", "overall": "live", "ok": True, "stages": {}}),
            mock.patch.object(crl, "inspect_repo_inbox", return_value={"status": "rate_limited"}),
            redirect_stdout(buf_comp),
        ):
            rc_comp = crl.main(["--version", "0.3.3", "--check-inbox"])
        self.assertEqual(rc_comp, 2)
        comp_doc = json.loads(buf_comp.getvalue())
        self.assertFalse(comp_doc["ok"])
        self.assertEqual(comp_doc["overall"], "pending")

        inbox_ok = {
            "status": "ok",
            "repo": "kpcpark/vericrate",
            "counts": {"open_issues": 0, "tracked_issues": 0, "open_prs": 0},
            "issues": [],
            "other_issues": [],
            "pull_requests": [],
        }
        cand_only_ignored = {
            "status": "ok",
            "owner": "kpcpark",
            "ignore_file_loaded": True,
            "ignored_rule_count": 1,
            "ignored_count": 1,
            "candidate_count": 0,
            "candidates": [],
            "ignored_candidates": [{"name": "synthetic-ignored", "ignore_reason": "test"}],
        }

        # Composite --check-inbox + --check-registry-candidates + --include-ignored + --fail-on-candidates
        # Exit 0 because active candidate_count == 0 even though ignored_count == 1
        buf = io.StringIO()
        with (
            mock.patch.object(crl, "inspect_repo_inbox", return_value=inbox_ok),
            mock.patch.object(crl, "inspect_registry_candidates", return_value=cand_only_ignored) as m_cand,
            redirect_stdout(buf),
        ):
            rc = crl.main(["--check-inbox", "--check-registry-candidates", "--include-ignored", "--fail-on-candidates"])
        self.assertEqual(rc, 0)
        self.assertTrue(m_cand.call_args.kwargs["include_ignored"])
        doc = json.loads(buf.getvalue())
        self.assertTrue(doc["ok"])
        self.assertEqual(doc["status"], "ok")
        self.assertIn("inbox", doc)
        self.assertIn("registry_candidates", doc)

        # Exit code precedence: error (1) > rate_limited (2) > ok (0)
        buf2 = io.StringIO()
        with (
            mock.patch.object(crl, "inspect_repo_inbox", return_value={"status": "rate_limited"}),
            mock.patch.object(crl, "inspect_registry_candidates", return_value={"status": "error", "candidate_count": 0}),
            redirect_stdout(buf2),
        ):
            rc2 = crl.main(["--check-inbox", "--check-registry-candidates"])
        self.assertEqual(rc2, 1)
        self.assertEqual(json.loads(buf2.getvalue())["status"], "error")

        # Standalone --check-inbox rate_limited -> exit 2
        buf3 = io.StringIO()
        with (
            mock.patch.object(crl, "inspect_repo_inbox", return_value={"status": "rate_limited"}),
            redirect_stdout(buf3),
        ):
            rc3 = crl.main(["--check-inbox"])
        self.assertEqual(rc3, 2)

    def test_stage6_raw_byte_sha256_parity_content_encoding_catalog_seq_and_gate_parity(self) -> None:
        import hashlib

        ver = "0.3.3"
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            fb_dir = ws / "packages" / "mcp"
            fb_dir.mkdir(parents=True)
            pub_item = {
                "id": "demo-free-pack",
                "kind": "pack",
                "track": "enterprise-sop",
                "payload": {"gated": False, "entrypoint": "SKILL.md"},
            }
            base_cat = {
                "schema_version": "1.0",
                "generated_at": "2026-12-26T00:00:00Z",
                "engine_version": f"vericrate-cli/{ver}",
                "base_url": "https://vericrate.dev",
                "gate_url": "https://gate.vericrate.dev",
                "counts": {
                    "total": 1,
                    "registry": 0,
                    "library": 1,
                    "formal_spec": 0,
                    "enterprise_sop": 1,
                    "technical_verification": 0,
                },
                "items": [pub_item],
            }
            (fb_dir / "catalog.fallback.json").write_text(json.dumps(base_cat), encoding="utf-8")

            cat_bytes_a = (json.dumps({**base_cat, "catalog_seq": 7}, indent=2) + "\n").encode("utf-8")
            # Different whitespace / generated_at (identical parsed JSON after popping generated_at!)
            cat_bytes_b_diff_raw = (
                json.dumps({**base_cat, "catalog_seq": 7, "generated_at": "2026-12-26T00:00:01Z"}) + "\n"
            ).encode("utf-8")
            png_a = _make_png_bytes(1200, 630)
            png_b = png_a + b"\x00" * 14  # Live 14B OG-card difference MUST remain allowed!
            gate_ok = {
                "ok": True,
                "service": "vericrate-gate",
                "version": ver,
                "catalog_base_url": "https://vericrate.dev",
                "kv_bound": True,
                "signing_configured": True,
                "email_delivery_configured": False,
            }

            seen_cat_headers: dict[str, dict[str, str]] = {}

            def _make_fetcher(
                *,
                pages_cat_bytes: bytes = cat_bytes_a,
                dev_cat_bytes: bytes = cat_bytes_a,
                dev_cat_headers: dict[str, str] | None = None,
                pages_gate: dict[str, object] | None = None,
            ):
                def _fetch(url: str, headers: dict[str, str] | None = None) -> crl.HttpResult:
                    if url.endswith(f"/releases/tags/v{ver}"):
                        body = json.dumps(
                            {
                                "tag_name": f"v{ver}",
                                "draft": False,
                                "prerelease": False,
                                "assets": [
                                    {"name": f"vericrate-{ver}-py3-none-any.whl"},
                                    {"name": f"vericrate-{ver}.tar.gz"},
                                    {"name": f"vericrate-{ver}.tgz"},
                                    {"name": f"vericrate-mcp-{ver}.tgz"},
                                    {"name": "SHA256SUMS.txt"},
                                ],
                            }
                        ).encode("utf-8")
                        return crl.HttpResult(url=url, status=200, headers={}, body=body)
                    if url == f"https://pypi.org/pypi/vericrate/{ver}/json":
                        return crl.HttpResult(url=url, status=200, headers={}, body=json.dumps({"info": {"version": ver}}).encode("utf-8"))
                    if url in ("https://registry.npmjs.org/vericrate", "https://registry.npmjs.org/@vericrate%2Fmcp"):
                        return crl.HttpResult(url=url, status=200, headers={}, body=json.dumps({"dist-tags": {"latest": ver}, "versions": {ver: {}}}).encode("utf-8"))
                    if url.startswith("https://registry.modelcontextprotocol.io/"):
                        return crl.HttpResult(url=url, status=200, headers={}, body=json.dumps({"servers": [{"server": {"name": "io.github.kpcpark/vericrate", "version": ver}}]}).encode("utf-8"))
                    if url in ("https://vericrate.dev/", "https://vericrate.pages.dev/"):
                        return crl.HttpResult(url=url, status=200, headers={"content-type": "text/html"}, body=b"<html></html>")
                    if url == "https://vericrate.dev/catalog.json":
                        seen_cat_headers[url] = dict(headers or {})
                        return crl.HttpResult(url=url, status=200, headers=dict(dev_cat_headers or {}), body=dev_cat_bytes)
                    if url == "https://vericrate.pages.dev/catalog.json":
                        seen_cat_headers[url] = dict(headers or {})
                        return crl.HttpResult(url=url, status=200, headers={}, body=pages_cat_bytes)
                    if url == "https://vericrate.dev/og-card.png":
                        return crl.HttpResult(url=url, status=200, headers={"content-type": "image/png"}, body=png_a)
                    if url == "https://vericrate.pages.dev/og-card.png":
                        return crl.HttpResult(url=url, status=200, headers={"content-type": "image/png"}, body=png_b)
                    if url == "https://gate.vericrate.dev/health":
                        return crl.HttpResult(url=url, status=200, headers={"content-type": "application/json"}, body=json.dumps(gate_ok).encode("utf-8"))
                    if url == "https://vericrate-gate.kpcpark.workers.dev/health":
                        return crl.HttpResult(url=url, status=200, headers={"content-type": "application/json"}, body=json.dumps(pages_gate or gate_ok).encode("utf-8"))
                    raise AssertionError(f"Unexpected URL: {url}")

                return _fetch

            # 1. Exact raw-byte SHA-256 parity passes (even when /og-card.png differs by 14 B!), exposes raw_sha256, bytes, catalog_seq
            rep_ok = crl.inspect_release_live(ver, repo_root=ws, fetch_fn=_make_fetcher())
            self.assertEqual(rep_ok["overall"], "live", rep_ok)
            s6 = rep_ok["stages"]["stage_6_hosted_web_sync"]
            self.assertEqual(s6["status"], "LIVE")
            self.assertTrue(s6["cross_origin_raw_sha256_parity"])
            self.assertTrue(s6["cross_origin_parity"])
            self.assertTrue(s6["gate_cross_origin_parity"])
            self.assertEqual(s6["catalog"]["raw_sha256"], hashlib.sha256(cat_bytes_a).hexdigest())
            self.assertEqual(s6["catalog"]["bytes"], len(cat_bytes_a))
            self.assertEqual(s6["catalog"]["catalog_seq"], 7)
            self.assertEqual(seen_cat_headers["https://vericrate.dev/catalog.json"].get("Accept-Encoding"), "identity")
            self.assertEqual(seen_cat_headers["https://vericrate.pages.dev/catalog.json"].get("Accept-Encoding"), "identity")

            # 2. Raw-byte divergence across origins -> hard FAIL (never PENDING), even when parsed JSON matches!
            rep_raw_diff = crl.inspect_release_live(ver, repo_root=ws, fetch_fn=_make_fetcher(pages_cat_bytes=cat_bytes_b_diff_raw))
            s6_diff = rep_raw_diff["stages"]["stage_6_hosted_web_sync"]
            self.assertEqual(s6_diff["status"], "FAIL")
            self.assertFalse(s6_diff["cross_origin_raw_sha256_parity"])
            self.assertFalse(s6_diff["cross_origin_parity"])

            # 3. Raw-byte divergence on older engine_version -> FAIL (never masked as PENDING!)
            stale_a = json.dumps({**base_cat, "engine_version": "vericrate-cli/0.3.2"}).encode("utf-8")
            stale_b = json.dumps({**base_cat, "engine_version": "vericrate-cli/0.3.2"}, indent=2).encode("utf-8")
            rep_stale_diff = crl.inspect_release_live(
                ver, repo_root=ws, fetch_fn=_make_fetcher(dev_cat_bytes=stale_a, pages_cat_bytes=stale_b)
            )
            self.assertEqual(rep_stale_diff["stages"]["stage_6_hosted_web_sync"]["status"], "FAIL")
            self.assertFalse(rep_stale_diff["stages"]["stage_6_hosted_web_sync"]["cross_origin_raw_sha256_parity"])

            # 4. Identical raw bytes on older valid engine_version -> PENDING
            rep_stale_same = crl.inspect_release_live(
                ver, repo_root=ws, fetch_fn=_make_fetcher(dev_cat_bytes=stale_a, pages_cat_bytes=stale_a)
            )
            self.assertEqual(rep_stale_same["stages"]["stage_6_hosted_web_sync"]["status"], "PENDING")
            self.assertTrue(rep_stale_same["stages"]["stage_6_hosted_web_sync"]["cross_origin_raw_sha256_parity"])

            # 5. Compressed Content-Encoding (mixed-case header) on /catalog.json -> hard FAIL
            rep_gzip = crl.inspect_release_live(
                ver, repo_root=ws, fetch_fn=_make_fetcher(dev_cat_headers={"Content-Encoding": "gzip"})
            )
            self.assertEqual(rep_gzip["stages"]["stage_6_hosted_web_sync"]["status"], "FAIL")
            self.assertFalse(rep_gzip["stages"]["stage_6_hosted_web_sync"]["cross_origin_raw_sha256_parity"])

            # 6. Empty /catalog.json body with HTTP 200 -> hard FAIL
            rep_empty = crl.inspect_release_live(
                ver, repo_root=ws, fetch_fn=_make_fetcher(dev_cat_bytes=b"", pages_cat_bytes=b"")
            )
            self.assertEqual(rep_empty["stages"]["stage_6_hosted_web_sync"]["status"], "FAIL")
            self.assertFalse(rep_empty["stages"]["stage_6_hosted_web_sync"]["cross_origin_raw_sha256_parity"])

            # 7. Malformed catalog_seq in live /catalog.json -> hard FAIL
            for bad_seq in (0, -1, True, "7", None, 1 << 53):
                bad_bytes = json.dumps({**base_cat, "catalog_seq": bad_seq}).encode("utf-8")
                rep_bad_seq = crl.inspect_release_live(
                    ver, repo_root=ws, fetch_fn=_make_fetcher(dev_cat_bytes=bad_bytes, pages_cat_bytes=bad_bytes)
                )
                self.assertEqual(
                    rep_bad_seq["stages"]["stage_6_hosted_web_sync"]["status"],
                    "FAIL",
                    f"Malformed catalog_seq={bad_seq!r} must fail closed",
                )

            # 8. License Gate /health divergence on any of the 5 deterministic fields -> hard FAIL
            for field, alt_val in (
                ("version", "0.3.2"),
                ("catalog_base_url", "https://vericrate.pages.dev"),
                ("kv_bound", False),
                ("signing_configured", False),
                ("email_delivery_configured", True),
            ):
                with self.subTest(gate_field=field):
                    diverged_gate = dict(gate_ok)
                    diverged_gate[field] = alt_val
                    rep_gate = crl.inspect_release_live(
                        ver, repo_root=ws, fetch_fn=_make_fetcher(pages_gate=diverged_gate)
                    )
                    s6_g = rep_gate["stages"]["stage_6_hosted_web_sync"]
                    self.assertEqual(s6_g["status"], "FAIL")
                    self.assertFalse(s6_g["gate_cross_origin_parity"])

    def test_stage6_edge_cases_301_with_matching_body_identity_encoding_mixed_case_headers_and_gate_error(self) -> None:
        ver = "0.3.3"
        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            fb_dir = ws / "packages" / "mcp"
            fb_dir.mkdir(parents=True)
            base_cat = {
                "schema_version": "1.0",
                "generated_at": "2026-12-26T00:00:00Z",
                "engine_version": f"vericrate-cli/{ver}",
                "base_url": "https://vericrate.dev",
                "gate_url": "https://gate.vericrate.dev",
                "counts": {
                    "total": 1,
                    "registry": 0,
                    "library": 1,
                    "formal_spec": 0,
                    "enterprise_sop": 1,
                    "technical_verification": 0,
                },
                "items": [{"id": "demo-pack", "kind": "pack", "track": "enterprise-sop", "payload": {"gated": False, "entrypoint": "SKILL.md"}}],
            }
            cat_bytes = (json.dumps(base_cat) + "\n").encode("utf-8")
            (fb_dir / "catalog.fallback.json").write_bytes(cat_bytes)
            png_bytes = _make_png_bytes(1200, 630)
            gate_body = json.dumps(
                {
                    "ok": True,
                    "service": "vericrate-gate",
                    "version": ver,
                    "catalog_base_url": "https://vericrate.dev",
                    "kv_bound": True,
                    "signing_configured": True,
                    "email_delivery_configured": True,
                }
            ).encode("utf-8")

            # 1. Explicit `Content-Encoding: identity` + mixed-case `Content-Type: image/png` MUST pass Stage 6 LIVE
            def _fetch_identity_and_mixed_case(url: str, headers: dict[str, str] | None = None, **kw: object) -> crl.HttpResult:
                if url.endswith("/catalog.json"):
                    return crl.HttpResult(url=url, status=200, headers={"Content-Encoding": "IDENTITY"}, body=cat_bytes)
                if url.endswith("/og-card.png"):
                    return crl.HttpResult(url=url, status=200, headers={"Content-Type": "image/png"}, body=png_bytes)
                if url.endswith("/health"):
                    return crl.HttpResult(url=url, status=200, headers={"Content-Type": "application/json"}, body=gate_body)
                return crl.HttpResult(url=url, status=200, headers={"Content-Type": "text/html"}, body=b"<html></html>")

            s6_id = crl._check_stage6_hosted_web(ver, ws, _fetch_identity_and_mixed_case)
            self.assertEqual(s6_id["status"], "LIVE", s6_id)
            self.assertTrue(s6_id["cross_origin_raw_sha256_parity"])
            self.assertTrue(s6_id["gate_cross_origin_parity"])

            # 2. HTTP 301 on vericrate.pages.dev WITH identical catalog body bytes -> cross_origin_raw_sha256_parity=False & FAIL
            def _fetch_301_same_body(url: str, headers: dict[str, str] | None = None, **kw: object) -> crl.HttpResult:
                if url == "https://vericrate.pages.dev/":
                    return crl.HttpResult(url=url, status=301, headers={"Location": "https://vericrate.dev/"}, body=b"")
                return _fetch_identity_and_mixed_case(url, headers, **kw)

            s6_301 = crl._check_stage6_hosted_web(ver, ws, _fetch_301_same_body)
            self.assertEqual(s6_301["status"], "FAIL")
            self.assertFalse(s6_301["dual_domain_no_301"])
            self.assertFalse(s6_301["cross_origin_raw_sha256_parity"])
            self.assertEqual(
                s6_301["origins"]["https://vericrate.pages.dev"]["root"]["location"],
                "https://vericrate.dev/",
            )

            # 3. License Gate HTTP 200 carrying non-None res.error (e.g., truncated read) -> FAIL
            def _fetch_gate_200_error(url: str, headers: dict[str, str] | None = None, **kw: object) -> crl.HttpResult:
                if url == "https://gate.vericrate.dev/health":
                    return crl.HttpResult(url=url, status=200, headers={}, body=gate_body, error="truncated read")
                return _fetch_identity_and_mixed_case(url, headers, **kw)

            s6_gerr = crl._check_stage6_hosted_web(ver, ws, _fetch_gate_200_error)
            self.assertEqual(s6_gerr["status"], "FAIL")
            self.assertFalse(s6_gerr["gate_cross_origin_parity"])
            self.assertEqual(s6_gerr["gate"]["https://gate.vericrate.dev"]["status"], "FAIL")

    def test_inspect_repo_inbox_title_prefix_fallback_only_without_tracked_labels(self) -> None:
        issues_payload = [
            {
                # Unlabeled [Registry Spec] (mixed case + leading/internal whitespace) -> registry-spec-submission
                "number": 201,
                "title": "  \n [rEgIsTrY   sPeC] External Lean 4 Proof",
                "body": "SECRET_BODY_201_MUST_NOT_LEAK",
                "labels": [],
                "user": {"login": "ext-author"},
                "comments": 0,
                "updated_at": "2026-12-27T01:00:00Z",
                "html_url": "https://github.com/kpcpark/vericrate/issues/201",
            },
            {
                # Only untracked labels + [Pack Submission] prefix -> pack-submission
                "number": 202,
                "title": "[PACK SUBMISSION] Multilingual audit pack",
                "body": "SECRET_BODY_202_MUST_NOT_LEAK",
                "labels": [{"name": "triage"}, {"name": "community"}],
                "user": {"login": "pack-author"},
                "comments": 1,
                "updated_at": "2026-12-27T02:00:00Z",
                "html_url": "https://github.com/kpcpark/vericrate/issues/202",
            },
            {
                # Unlabeled [Wanted Pack] lowercase -> wanted-pack
                "number": 203,
                "title": "[wanted pack] SQL migration safety verifier",
                "body": "SECRET_BODY_203_MUST_NOT_LEAK",
                "labels": [],
                "user": {"login": "requester"},
                "comments": 0,
                "updated_at": "2026-12-27T03:00:00Z",
                "html_url": "https://github.com/kpcpark/vericrate/issues/203",
            },
            {
                # Tracked label MUST take precedence over conflicting title prefix!
                "number": 204,
                "title": "[Pack Submission] Actually a wanted request",
                "body": "[Registry Spec] body must never influence classification",
                "labels": [{"name": "wanted-pack"}],
                "user": {"login": "triager"},
                "comments": 0,
                "updated_at": "2026-12-27T04:00:00Z",
                "html_url": "https://github.com/kpcpark/vericrate/issues/204",
            },
            {
                # Body containing [Registry Spec] with unrelated title & no tracked labels -> other
                "number": 205,
                "title": "Question about Lean toolchain",
                "body": "[Registry Spec] Do not classify from untrusted body",
                "labels": [{"name": "question"}],
                "user": {"login": "curious"},
                "comments": 0,
                "updated_at": "2026-12-27T05:00:00Z",
                "html_url": "https://github.com/kpcpark/vericrate/issues/205",
            },
            {
                # Mid-title prefix or non-exact bracket prefix -> other
                "number": 206,
                "title": "Discussion: [Registry Spec] format ideas",
                "labels": [],
                "user": {"login": "dev1"},
                "comments": 0,
                "updated_at": "2026-12-27T06:00:00Z",
                "html_url": "https://github.com/kpcpark/vericrate/issues/206",
            },
            {
                "number": 207,
                "title": "[Registry Spec Extra] Not a match",
                "labels": [],
                "user": {"login": "dev2"},
                "comments": 0,
                "updated_at": "2026-12-27T07:00:00Z",
                "html_url": "https://github.com/kpcpark/vericrate/issues/207",
            },
            {
                "number": 208,
                "title": None,
                "labels": [],
                "user": {"login": "dev3"},
                "comments": 0,
                "updated_at": "2026-12-27T08:00:00Z",
                "html_url": "https://github.com/kpcpark/vericrate/issues/208",
            },
            {
                # >20 untracked labels + 1 tracked label MUST still beat conflicting title prefix
                "number": 209,
                "title": "[Wanted Pack] Actually labeled as registry submission",
                "labels": [{"name": f"extra-{i:02d}"} for i in range(25)] + [{"name": "registry-submission"}],
                "user": {"login": "dev4"},
                "comments": 0,
                "updated_at": "2026-12-27T09:00:00Z",
                "html_url": "https://github.com/kpcpark/vericrate/issues/209",
            },
            {
                # Unicode NBSP inside prefix + colon suffix + null labels -> registry-spec-submission
                "number": 210,
                "title": "\u00a0[Registry\u00a0Spec]: Unicode whitespace title",
                "labels": None,
                "user": {"login": "dev5"},
                "comments": 0,
                "updated_at": "2026-12-27T10:00:00Z",
                "html_url": "https://github.com/kpcpark/vericrate/issues/210",
            },
            {
                # Bare prefix with no trailing text -> wanted-pack
                "number": 211,
                "title": "[Wanted Pack]",
                "labels": [],
                "user": {"login": "dev6"},
                "comments": 0,
                "updated_at": "2026-12-27T11:00:00Z",
                "html_url": "https://github.com/kpcpark/vericrate/issues/211",
            },
            {
                # Prefix glued to alphanumeric char without boundary -> other (classified_by="none")
                "number": 212,
                "title": "[Registry Spec]foo glued text",
                "labels": [],
                "user": {"login": "dev7"},
                "comments": 0,
                "updated_at": "2026-12-27T12:00:00Z",
                "html_url": "https://github.com/kpcpark/vericrate/issues/212",
            },
            {
                # Demotion label without tracked label suppresses title-prefix fallback -> other
                "number": 213,
                "title": "[Registry Spec] Duplicate submission",
                "labels": [{"name": "duplicate"}],
                "user": {"login": "dev8"},
                "comments": 0,
                "updated_at": "2026-12-27T13:00:00Z",
                "html_url": "https://github.com/kpcpark/vericrate/issues/213",
            },
            {
                # Demotion label WITH tracked label: tracked label still wins (classified_by="label")
                "number": 214,
                "title": "Needs clarification",
                "labels": [{"name": "question"}, {"name": "pack-submission"}],
                "user": {"login": "dev9"},
                "comments": 0,
                "updated_at": "2026-12-27T14:00:00Z",
                "html_url": "https://github.com/kpcpark/vericrate/issues/214",
            },
            {
                # Control chars + Bidi/ZW/Tag Unicode stripped cleanly before prefix & output bounding
                "number": 215,
                "title": "\x1b\u202e[Pack\u200b Submission] Clean\x07\U000e0041 Title\x9f",
                "labels": [{"name": "triage\u202e\x00"}],
                "user": {"login": "dev\u206610\ufeff"},
                "comments": 0,
                "updated_at": "2026-12-27T15:00:00Z",
                "html_url": "https://github.com/kpcpark/vericrate/issues/215",
            },
        ]

        def fetch_inbox(url: str, headers: dict[str, str] | None = None) -> crl.HttpResult:
            _, host = crl.validate_allowed_url(url)
            self.assertEqual(host, "api.github.com")
            if "/issues?" in url:
                return crl.HttpResult(url=url, status=200, headers={}, body=json.dumps(issues_payload).encode("utf-8"))
            if "/pulls?" in url:
                return crl.HttpResult(url=url, status=200, headers={}, body=b"[]")
            raise AssertionError(f"Unexpected URL: {url}")

        res = crl.inspect_repo_inbox(repo="kpcpark/vericrate", fetch_fn=fetch_inbox)
        self.assertEqual(res["status"], "ok")
        self.assertEqual(len(crl.ALLOWED_HOSTS), 8)

        dumped = json.dumps(res)
        self.assertNotIn("SECRET_BODY_", dumped)
        self.assertNotIn("Do not classify from untrusted body", dumped)

        by_tracked = {i["number"]: i for i in res["issues"]}
        by_other = {i["number"]: i for i in res["other_issues"]}
        self.assertEqual(set(by_tracked.keys()), {201, 202, 203, 204, 209, 210, 211, 214, 215})
        self.assertEqual(set(by_other.keys()), {205, 206, 207, 208, 212, 213})
        self.assertEqual(by_tracked[201]["category"], "registry-spec-submission")
        self.assertEqual(by_tracked[201]["classified_by"], "title_prefix")
        self.assertEqual(by_tracked[202]["category"], "pack-submission")
        self.assertEqual(by_tracked[202]["classified_by"], "title_prefix")
        self.assertEqual(by_tracked[203]["category"], "wanted-pack")
        self.assertEqual(by_tracked[203]["classified_by"], "title_prefix")
        self.assertEqual(by_tracked[204]["category"], "wanted-pack")
        self.assertEqual(by_tracked[204]["classified_by"], "label")
        self.assertEqual(by_tracked[209]["category"], "registry-spec-submission")
        self.assertEqual(by_tracked[209]["classified_by"], "label")
        self.assertIn("registry-submission", by_tracked[209]["labels"])
        self.assertEqual(len(by_tracked[209]["labels"]), crl.MAX_INBOX_LABELS)
        self.assertEqual(by_tracked[210]["category"], "registry-spec-submission")
        self.assertEqual(by_tracked[210]["classified_by"], "title_prefix")
        self.assertEqual(by_tracked[211]["category"], "wanted-pack")
        self.assertEqual(by_tracked[211]["classified_by"], "title_prefix")
        self.assertEqual(by_tracked[214]["category"], "pack-submission")
        self.assertEqual(by_tracked[214]["classified_by"], "label")
        self.assertEqual(by_tracked[215]["category"], "pack-submission")
        self.assertEqual(by_tracked[215]["classified_by"], "title_prefix")
        self.assertEqual(by_tracked[215]["title"], "[Pack Submission] Clean Title")
        self.assertEqual(by_tracked[215]["author"], "dev10")
        self.assertEqual(by_tracked[215]["labels"], ["triage"])
        for num in (205, 206, 207, 208, 212, 213):
            self.assertEqual(by_other[num]["classified_by"], "none")

        counts = res["counts"]
        self.assertEqual(counts["open_issues"], 15)
        self.assertEqual(counts["tracked_issues"], 9)
        self.assertEqual(counts["registry_spec_submission"], 3)
        self.assertEqual(counts["pack_submission"], 3)
        self.assertEqual(counts["wanted_pack"], 3)
        self.assertEqual(counts["other_issues"], 6)

    def test_inbox_terminal_demotion_overrides_tracked_template_labels_while_preserving_question(self) -> None:
        issues_payload = [
            {
                # Terminal demotion `duplicate` overrides residual template label `wanted-pack`
                "number": 301,
                "title": "[Wanted Pack] Duplicate request",
                "labels": [{"name": "wanted-pack"}, {"name": "duplicate"}],
                "user": {"login": "u1"},
                "comments": 0,
                "updated_at": "2026-12-28T01:00:00Z",
                "html_url": "https://github.com/kpcpark/vericrate/issues/301",
            },
            {
                # Terminal demotion `invalid` overrides residual template label `pack-submission`
                "number": 302,
                "title": "[Pack Submission] Spam entry",
                "labels": [{"name": "pack-submission"}, {"name": "invalid"}],
                "user": {"login": "u2"},
                "comments": 0,
                "updated_at": "2026-12-28T02:00:00Z",
                "html_url": "https://github.com/kpcpark/vericrate/issues/302",
            },
            {
                # Terminal demotion `wontfix` overrides `registry-spec-submission` even with >20 extra labels,
                # and `_cap_inbox_labels` retains BOTH the tracked label and `wontfix`
                "number": 303,
                "title": "[Registry Spec] Out of scope",
                "labels": (
                    [{"name": f"aaa-{i:02d}"} for i in range(25)]
                    + [{"name": "registry-spec-submission"}, {"name": "wontfix"}]
                ),
                "user": {"login": "u3"},
                "comments": 0,
                "updated_at": "2026-12-28T03:00:00Z",
                "html_url": "https://github.com/kpcpark/vericrate/issues/303",
            },
            {
                # Non-terminal `question` + tracked label `pack-submission` STILL stays tracked
                "number": 304,
                "title": "[Pack Submission] Clarifying scope",
                "labels": [{"name": "pack-submission"}, {"name": "question"}],
                "user": {"login": "u4"},
                "comments": 1,
                "updated_at": "2026-12-28T04:00:00Z",
                "html_url": "https://github.com/kpcpark/vericrate/issues/304",
            },
            {
                # Non-terminal `question` WITHOUT tracked label still suppresses title-prefix fallback
                "number": 305,
                "title": "[Pack Submission] General question",
                "labels": [{"name": "question"}],
                "user": {"login": "u5"},
                "comments": 0,
                "updated_at": "2026-12-28T05:00:00Z",
                "html_url": "https://github.com/kpcpark/vericrate/issues/305",
            },
        ]

        def fetch_inbox(url: str, headers: dict[str, str] | None = None) -> crl.HttpResult:
            if "/issues?" in url:
                return crl.HttpResult(url=url, status=200, headers={}, body=json.dumps(issues_payload).encode("utf-8"))
            if "/pulls?" in url:
                return crl.HttpResult(url=url, status=200, headers={}, body=b"[]")
            raise AssertionError(f"Unexpected URL: {url}")

        res = crl.inspect_repo_inbox(repo="kpcpark/vericrate", fetch_fn=fetch_inbox)
        self.assertEqual(res["status"], "ok")
        by_tracked = {i["number"]: i for i in res["issues"]}
        by_other = {i["number"]: i for i in res["other_issues"]}
        self.assertEqual(set(by_tracked.keys()), {304})
        self.assertEqual(set(by_other.keys()), {301, 302, 303, 305})
        self.assertEqual(by_tracked[304]["category"], "pack-submission")
        self.assertEqual(by_tracked[304]["classified_by"], "label")
        for num in (301, 302, 303, 305):
            self.assertEqual(by_other[num]["category"], "other")
            self.assertEqual(by_other[num]["classified_by"], "none")
        self.assertIn("wontfix", by_other[303]["labels"])
        self.assertIn("registry-spec-submission", by_other[303]["labels"])
        self.assertEqual(len(by_other[303]["labels"]), crl.MAX_INBOX_LABELS)

    def test_stage6_opt_in_catalog_sig_verification_keyring_min_seq_and_hard_fail_paths(self) -> None:
        from datetime import datetime, timedelta, timezone

        cli_dir = str(ROOT / "packages" / "cli")
        if cli_dir not in sys.path:
            sys.path.insert(0, cli_dir)
        from vericrate_cli.catalog_signing import (
            CATALOG_KEYRING_TYPE,
            compute_key_id,
            ed25519_generate_keypair,
            encode_public_key,
            sign_catalog_bytes,
        )

        ver = "0.3.5"
        seed1, pub1 = ed25519_generate_keypair()
        seed2, pub2 = ed25519_generate_keypair()
        seed3, pub3 = ed25519_generate_keypair()
        pub1_str = encode_public_key(pub1)
        pub2_str = encode_public_key(pub2)
        pub3_str = encode_public_key(pub3)
        kid1 = compute_key_id(pub1)
        kid2 = compute_key_id(pub2)
        kid3 = compute_key_id(pub3)

        now_utc = datetime.now(timezone.utc)
        now_iso = now_utc.strftime("%Y-%m-%dT%H:%M:%SZ")
        future_iso = (now_utc + timedelta(seconds=600)).strftime("%Y-%m-%dT%H:%M:%SZ")

        with tempfile.TemporaryDirectory() as tmp:
            ws = Path(tmp)
            fb_dir = ws / "packages" / "mcp"
            fb_dir.mkdir(parents=True)

            base_cat = {
                "schema_version": "1.0",
                "generated_at": now_iso,
                "engine_version": f"vericrate-cli/{ver}",
                "base_url": "https://vericrate.dev",
                "gate_url": "https://gate.vericrate.dev",
                "catalog_seq": 5,
                "counts": {
                    "total": 1,
                    "registry": 0,
                    "library": 1,
                    "formal_spec": 0,
                    "enterprise_sop": 1,
                    "technical_verification": 0,
                },
                "items": [
                    {
                        "id": "demo-pack",
                        "kind": "pack",
                        "track": "enterprise-sop",
                        "payload": {"gated": False, "entrypoint": "SKILL.md"},
                    }
                ],
            }
            cat_bytes = (json.dumps(base_cat, indent=2) + "\n").encode("utf-8")
            (fb_dir / "catalog.fallback.json").write_bytes(cat_bytes)
            sig1_doc = sign_catalog_bytes(cat_bytes, seed1, signed_at=now_iso, catalog_seq=5)
            sig1_bytes = (json.dumps(sig1_doc, indent=2) + "\n").encode("utf-8")
            sig2_doc = sign_catalog_bytes(cat_bytes, seed2, signed_at=now_iso, catalog_seq=5)
            sig2_bytes = (json.dumps(sig2_doc, indent=2) + "\n").encode("utf-8")
            sig3_doc = sign_catalog_bytes(cat_bytes, seed3, signed_at=now_iso, catalog_seq=5)
            sig3_bytes = (json.dumps(sig3_doc, indent=2) + "\n").encode("utf-8")

            keyring_file = ws / "catalog.keyring.json"
            keyring_file.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "keyring_type": CATALOG_KEYRING_TYPE,
                        "keys": [
                            {"key_id": kid1, "public_key": pub1_str, "status": "active"},
                            {"key_id": kid2, "public_key": pub2_str, "status": "next"},
                            {"key_id": kid3, "public_key": pub3_str, "status": "revoked"},
                        ],
                    }
                ),
                encoding="utf-8",
            )

            png_bytes = _make_png_bytes(1200, 630)
            gate_body = json.dumps(
                {
                    "ok": True,
                    "service": "vericrate-gate",
                    "version": ver,
                    "catalog_base_url": "https://vericrate.dev",
                    "kv_bound": True,
                    "signing_configured": True,
                    "email_delivery_configured": True,
                }
            ).encode("utf-8")

            seen_urls: list[str] = []

            def _make_fetcher(
                *,
                dev_cat: bytes = cat_bytes,
                pages_cat: bytes = cat_bytes,
                dev_sig: crl.HttpResult | bytes | None = sig1_bytes,
                pages_sig: crl.HttpResult | bytes | None = sig1_bytes,
            ):
                def _fetch(url: str, headers: dict[str, str] | None = None, **kw: object) -> crl.HttpResult:
                    seen_urls.append(url)
                    if url == "https://vericrate.dev/catalog.json":
                        return crl.HttpResult(url=url, status=200, headers={"Content-Type": "application/json"}, body=dev_cat)
                    if url == "https://vericrate.pages.dev/catalog.json":
                        return crl.HttpResult(url=url, status=200, headers={"Content-Type": "application/json"}, body=pages_cat)
                    if url == "https://vericrate.dev/catalog.json.sig":
                        if isinstance(dev_sig, crl.HttpResult):
                            return dev_sig
                        assert dev_sig is not None
                        return crl.HttpResult(url=url, status=200, headers={"Content-Type": "application/json"}, body=dev_sig)
                    if url == "https://vericrate.pages.dev/catalog.json.sig":
                        if isinstance(pages_sig, crl.HttpResult):
                            return pages_sig
                        assert pages_sig is not None
                        return crl.HttpResult(url=url, status=200, headers={"Content-Type": "application/json"}, body=pages_sig)
                    if url.endswith("/og-card.png"):
                        return crl.HttpResult(url=url, status=200, headers={"Content-Type": "image/png"}, body=png_bytes)
                    if url.endswith("/health"):
                        return crl.HttpResult(url=url, status=200, headers={"Content-Type": "application/json"}, body=gate_body)
                    return crl.HttpResult(url=url, status=200, headers={"Content-Type": "text/html"}, body=b"<html></html>")

                return _fetch

            # (a) Omitted flags: identical existing behavior, zero /catalog.json.sig fetches, ignores env vars
            import os as _test_os

            with mock.patch.dict(
                _test_os.environ,
                {"VERICRATE_CATALOG_PUBKEY": pub1_str, "VERICRATE_MIN_CATALOG_SEQ": "999"},
                clear=False,
            ):
                seen_urls.clear()
                s6_default = crl._check_stage6_hosted_web(ver, ws, _make_fetcher())
                self.assertEqual(s6_default["status"], "LIVE", s6_default)
                self.assertNotIn("catalog_sig_verification_enabled", s6_default)
                self.assertFalse(any(u.endswith("/catalog.json.sig") for u in seen_urls), seen_urls)

            # (b) Valid single key, 2-key overlap keyring (repeated list + keyring JSON file), and --min-catalog-seq PASS
            s6_single = crl._check_stage6_hosted_web(
                ver, ws, _make_fetcher(), catalog_pubkey=[pub1_str], min_catalog_seq=5
            )
            self.assertEqual(s6_single["status"], "LIVE", s6_single)
            self.assertTrue(s6_single["catalog_sig_verification_enabled"])
            self.assertEqual(s6_single["catalog_sig_trusted_key_ids"], [kid1])
            self.assertNotIn("catalog_sig_revoked_key_ids", s6_single)
            self.assertTrue(s6_single["cross_origin_sig_raw_sha256_parity"])
            self.assertTrue(s6_single["catalog_sig"]["verified"])
            self.assertEqual(s6_single["catalog_sig"]["key_id"], kid1)
            self.assertEqual(s6_single["catalog_sig"]["catalog_seq"], 5)
            self.assertEqual(s6_single["min_catalog_seq"], 5)

            s6_overlap_k2 = crl._check_stage6_hosted_web(
                ver,
                ws,
                _make_fetcher(dev_sig=sig2_bytes, pages_sig=sig2_bytes),
                catalog_pubkey=[pub1_str, pub2_str],
                min_catalog_seq=4,
            )
            self.assertEqual(s6_overlap_k2["status"], "LIVE", s6_overlap_k2)
            self.assertEqual(s6_overlap_k2["catalog_sig"]["key_id"], kid2)

            s6_keyring_file = crl._check_stage6_hosted_web(
                ver,
                ws,
                _make_fetcher(dev_sig=sig2_bytes, pages_sig=sig2_bytes),
                catalog_pubkey=[str(keyring_file)],
                min_catalog_seq=5,
            )
            self.assertEqual(s6_keyring_file["status"], "LIVE", s6_keyring_file)
            self.assertEqual(s6_keyring_file["catalog_sig"]["key_status"], "next")
            self.assertEqual(s6_keyring_file["catalog_sig_trusted_key_ids"], [kid1, kid2])
            self.assertNotIn(kid3, s6_keyring_file["catalog_sig_trusted_key_ids"])
            self.assertEqual(s6_keyring_file["catalog_sig_revoked_key_ids"], [kid3])

            # Revoked key in keyring -> hard FAIL
            s6_revoked = crl._check_stage6_hosted_web(
                ver,
                ws,
                _make_fetcher(dev_sig=sig3_bytes, pages_sig=sig3_bytes),
                catalog_pubkey=[str(keyring_file)],
            )
            self.assertEqual(s6_revoked["status"], "FAIL")
            self.assertFalse(s6_revoked["catalog_sig"]["verified"])
            self.assertIn("revoked", s6_revoked["catalog_sig"]["error"].lower())
            self.assertEqual(s6_revoked["catalog_sig_trusted_key_ids"], [kid1, kid2])
            self.assertNotIn(kid3, s6_revoked["catalog_sig_trusted_key_ids"])
            self.assertEqual(s6_revoked["catalog_sig_revoked_key_ids"], [kid3])

            # (c) Hard FAIL cases (every single one must FAIL, never PENDING)
            tampered_doc = dict(sig1_doc, signature=("A" * 86) + "==")
            tampered_bytes = json.dumps(tampered_doc).encode("utf-8")
            dup_key_sig = sig1_bytes[:-2] + b', "key_id": "' + kid1.encode("ascii") + b'"}\n'

            future_sig_doc = sign_catalog_bytes(cat_bytes, seed1, signed_at=future_iso, catalog_seq=5)
            future_sig_bytes = json.dumps(future_sig_doc).encode("utf-8")

            future_cat = dict(base_cat, generated_at=future_iso)
            future_cat_bytes = (json.dumps(future_cat, indent=2) + "\n").encode("utf-8")
            future_gen_sig = json.dumps(
                sign_catalog_bytes(future_cat_bytes, seed1, signed_at=now_iso, catalog_seq=5)
            ).encode("utf-8")

            no_seq_cat = {k: v for k, v in base_cat.items() if k != "catalog_seq"}
            no_seq_cat_bytes = (json.dumps(no_seq_cat, indent=2) + "\n").encode("utf-8")
            no_seq_sig = json.dumps(sign_catalog_bytes(no_seq_cat_bytes, seed1, signed_at=now_iso)).encode("utf-8")

            stale_cat = dict(base_cat, engine_version="vericrate-cli/0.3.4")
            stale_cat_bytes = (json.dumps(stale_cat, indent=2) + "\n").encode("utf-8")
            stale_sig1 = (json.dumps(sign_catalog_bytes(stale_cat_bytes, seed1, signed_at=now_iso, catalog_seq=5)) + "\n").encode("utf-8")
            stale_sig2 = (json.dumps(sign_catalog_bytes(stale_cat_bytes, seed2, signed_at=now_iso, catalog_seq=5)) + "\n").encode("utf-8")

            fail_cases: list[tuple[str, dict[str, object], object, int | None]] = [
                ("tampered_sig", {"dev_sig": tampered_bytes, "pages_sig": tampered_bytes}, [pub1_str], None),
                ("html_spa_fallback", {"dev_sig": b"<!DOCTYPE html><html><body>SPA</body></html>", "pages_sig": b"<!DOCTYPE html><html><body>SPA</body></html>"}, [pub1_str], None),
                ("http_404", {"dev_sig": crl.HttpResult("https://vericrate.dev/catalog.json.sig", 404, {}, b"", error="HTTP 404"), "pages_sig": sig1_bytes}, [pub1_str], None),
                ("http_301_redirect", {"dev_sig": crl.HttpResult("https://vericrate.dev/catalog.json.sig", 301, {"Location": "https://vericrate.pages.dev/catalog.json.sig"}, b""), "pages_sig": sig1_bytes}, [pub1_str], None),
                ("non_identity_gzip", {"dev_sig": crl.HttpResult("https://vericrate.dev/catalog.json.sig", 200, {"Content-Encoding": "gzip"}, sig1_bytes), "pages_sig": sig1_bytes}, [pub1_str], None),
                ("empty_sig_body", {"dev_sig": b"", "pages_sig": sig1_bytes}, [pub1_str], None),
                ("duplicate_json_key", {"dev_sig": dup_key_sig, "pages_sig": dup_key_sig}, [pub1_str], None),
                ("future_signed_at", {"dev_sig": future_sig_bytes, "pages_sig": future_sig_bytes}, [pub1_str], None),
                ("future_generated_at", {"dev_cat": future_cat_bytes, "pages_cat": future_cat_bytes, "dev_sig": future_gen_sig, "pages_sig": future_gen_sig}, [pub1_str], None),
                ("min_seq_shortfall", {"dev_sig": sig1_bytes, "pages_sig": sig1_bytes}, [pub1_str], 6),
                ("missing_seq_with_min_seq", {"dev_cat": no_seq_cat_bytes, "pages_cat": no_seq_cat_bytes, "dev_sig": no_seq_sig, "pages_sig": no_seq_sig}, [pub1_str], 1),
                ("cross_origin_sig_mismatch_both_valid", {"dev_sig": sig1_bytes, "pages_sig": sig2_bytes}, [pub1_str, pub2_str], 5),
                ("cross_origin_sig_whitespace_mismatch", {"dev_sig": sig1_bytes, "pages_sig": sig1_bytes + b" "}, [pub1_str], 5),
                ("stale_engine_plus_bad_sig", {"dev_cat": stale_cat_bytes, "pages_cat": stale_cat_bytes, "dev_sig": tampered_bytes, "pages_sig": tampered_bytes}, [pub1_str], None),
                ("stale_engine_plus_html_spa", {"dev_cat": stale_cat_bytes, "pages_cat": stale_cat_bytes, "dev_sig": b"<html>SPA</html>", "pages_sig": b"<html>SPA</html>"}, [pub1_str], None),
                ("stale_engine_plus_cross_origin_sig_mismatch", {"dev_cat": stale_cat_bytes, "pages_cat": stale_cat_bytes, "dev_sig": stale_sig1, "pages_sig": stale_sig2}, [pub1_str, pub2_str], 5),
            ]
            for label, fkw, pkey, mseq in fail_cases:
                with self.subTest(sig_fail_case=label):
                    err_buf = io.StringIO()
                    with redirect_stderr(err_buf):
                        s6_f = crl._check_stage6_hosted_web(
                            ver, ws, _make_fetcher(**fkw), catalog_pubkey=pkey, min_catalog_seq=mseq
                        )
                    self.assertEqual(s6_f["status"], "FAIL", f"{label} must be hard FAIL: {s6_f}")
                    self.assertEqual(err_buf.getvalue(), "", f"{label} must not leak diagnostics to stderr")
                    if label == "http_301_redirect":
                        self.assertFalse(s6_f["dual_domain_no_301"])
                    if "cross_origin_sig" in label:
                        self.assertFalse(s6_f["cross_origin_sig_raw_sha256_parity"])
                        self.assertIn("raw-byte SHA-256 mismatch", s6_f["cross_origin_sig_issue"])

            # Keyring JSON file with UTF-8 BOM passes cleanly
            bom_keyring_file = ws / "catalog.keyring.bom.json"
            bom_keyring_file.write_bytes(b"\xef\xbb\xbf" + keyring_file.read_bytes())
            s6_bom_kr = crl._check_stage6_hosted_web(
                ver,
                ws,
                _make_fetcher(dev_sig=sig2_bytes, pages_sig=sig2_bytes),
                catalog_pubkey=[str(bom_keyring_file)],
                min_catalog_seq=5,
            )
            self.assertEqual(s6_bom_kr["status"], "LIVE", s6_bom_kr)

            # Stale engine + valid matching .sig on both origins -> PENDING (not LIVE, not FAIL)
            s6_stale_valid = crl._check_stage6_hosted_web(
                ver,
                ws,
                _make_fetcher(dev_cat=stale_cat_bytes, pages_cat=stale_cat_bytes, dev_sig=stale_sig1, pages_sig=stale_sig1),
                catalog_pubkey=[pub1_str],
                min_catalog_seq=5,
            )
            self.assertEqual(s6_stale_valid["status"], "PENDING", s6_stale_valid)
            self.assertTrue(s6_stale_valid["cross_origin_sig_raw_sha256_parity"])

            # (d) Fail-fast BEFORE network I/O on bad options, standalone --min-catalog-seq, and symlinked key path
            def _never_fetch(url: str, headers: dict[str, str] | None = None, **kw: object) -> crl.HttpResult:
                raise AssertionError(f"Network must NOT be called before option validation: {url}")

            with self.assertRaises(ValueError):
                crl.inspect_release_live(ver, repo_root=ws, fetch_fn=_never_fetch, min_catalog_seq=1)
            with self.assertRaises(ValueError):
                crl.inspect_release_live(ver, repo_root=ws, fetch_fn=_never_fetch, catalog_pubkey=["not-a-valid-key"])
            with self.assertRaises(ValueError):
                crl.inspect_release_live(ver, repo_root=ws, fetch_fn=_never_fetch, catalog_pubkey=[str(ws / "missing.pub.json")])
            with self.assertRaises(ValueError):
                crl.inspect_release_live(ver, repo_root=ws, fetch_fn=_never_fetch, catalog_pubkey=[pub1_str], min_catalog_seq=0)

            # Real OS NTFS junction (Windows mklink /J) or POSIX symlink parent dir rejected BEFORE any network call
            import subprocess as _test_subprocess

            real_key_dir = ws / "real-key-dir"
            real_key_dir.mkdir()
            (real_key_dir / "keyring.json").write_bytes(keyring_file.read_bytes())
            linked_key_dir = ws / "linked-key-dir"
            if _test_os.name == "nt":
                _test_subprocess.run(
                    ["cmd", "/c", "mklink", "/J", str(linked_key_dir), str(real_key_dir)],
                    check=True,
                    capture_output=True,
                )
            else:
                _test_os.symlink(real_key_dir, linked_key_dir, target_is_directory=True)
            try:
                with self.assertRaises(ValueError):
                    crl.inspect_release_live(
                        ver,
                        repo_root=ws,
                        fetch_fn=_never_fetch,
                        catalog_pubkey=[str(linked_key_dir / "keyring.json")],
                    )
            finally:
                if _test_os.name == "nt":
                    _test_os.rmdir(linked_key_dir)
                else:
                    linked_key_dir.unlink()

            # Leaf symlinked key file rejected fail-closed BEFORE any network call
            with mock.patch("vericrate_cli.catalog_signing._is_link_or_junction", return_value=True):
                with self.assertRaises(ValueError):
                    crl.inspect_release_live(
                        ver, repo_root=ws, fetch_fn=_never_fetch, catalog_pubkey=[str(keyring_file)]
                    )

            # CLI main() rejects --min-catalog-seq without --catalog-pubkey (exit 2) and invalid key (exit 1)
            with redirect_stderr(io.StringIO()):
                with self.assertRaises(SystemExit) as cm_min:
                    crl.main(["--version", ver, "--min-catalog-seq", "1"])
                self.assertEqual(cm_min.exception.code, 2)
                with self.assertRaises(SystemExit) as cm_nover:
                    crl.main(["--sha", "a" * 40, "--catalog-pubkey", pub1_str])
                self.assertEqual(cm_nover.exception.code, 2)

            # Fail-fast precedes --check-inbox API requests when combined with --version + invalid --catalog-pubkey
            out_buf = io.StringIO()
            with mock.patch.object(
                crl, "inspect_repo_inbox", side_effect=AssertionError("Inbox must not run before --catalog-pubkey validation")
            ):
                with redirect_stdout(out_buf):
                    rc_bad_key = crl.main(["--version", ver, "--check-inbox", "--catalog-pubkey", "bad-inline-key"])
            self.assertEqual(rc_bad_key, 1)
            self.assertFalse(json.loads(out_buf.getvalue())["ok"])


if __name__ == "__main__":
    unittest.main()
