from __future__ import annotations

import ast
import json
import struct
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path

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

        # 2. Failed job surfaces failed step names + browser fallback note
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
        self.assertIn("browser", fail["fallback_note"])

        # 3. GitHub API rate limit (HTTP 403 remaining=0) returns clean browser fallback note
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
        self.assertIn("browser", rl["fallback_note"])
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
                {"name": "deficit2-choice-threshold", "html_url": "https://github.com/kpcpark/deficit2-choice-threshold", "language": "Lean", "license": {"spdx_id": "NOASSERTION"}, "fork": False, "archived": False, "pushed_at": "2026-12-24T03:26:00Z"},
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
            by_name = {c["name"]: c for c in res["candidates"]}
            self.assertEqual(
                set(by_name.keys()),
                {"deficit2-choice-threshold", "new-mit-proof", "topic-only-proof", "gpl-proof"},
            )
            self.assertEqual(by_name["deficit2-choice-threshold"]["license_status"], "needs_license_check")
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

            # Rate-limit returns browser fallback note cleanly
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
            self.assertIn("browser", rl["fallback_note"])

            # Invalid owner rejected before any network call
            with self.assertRaises(ValueError):
                crl.inspect_registry_candidates(ws, owner="../bad", fetch_fn=fetch_repos)


if __name__ == "__main__":
    unittest.main()
