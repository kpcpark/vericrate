"""Read-only live release & CI inspector for VeriCrate (pure stdlib).

Security invariants:
  - Strict 5-host HTTPS allowlist:
      api.github.com, pypi.org, registry.npmjs.org,
      registry.modelcontextprotocol.io, vericrate.pages.dev
  - Strict same-host HTTPS redirect policy (no cross-host redirects, max 3 hops).
  - Explicitly bypasses proxy env vars (`ProxyHandler({})`).
  - Zero secret-file or process-environment access (unauthenticated public GET only).
  - Bounded response reads (5 MiB cap) and 15s network timeout.
  - Clean GitHub API 403/429 rate-limit fallback note directing agents to the
    `browser` subagent for public GitHub web inspection (never asking users).

Usage:
  uv run --no-project python scripts/check_release_live.py --sha <COMMIT_SHA>
  uv run --no-project python scripts/check_release_live.py --version 0.3.0
  uv run --no-project python scripts/check_release_live.py --sha <SHA> --version 0.3.0

Exit codes:
  0 — All inspected live checks passed / LIVE
  2 — Pending, in_progress, or rate_limited (retry via `schedule` or `browser` fallback)
  1 — Failure, mismatch, or invalid arguments
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import re
import struct
import sys
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

ALLOWED_HOSTS: frozenset[str] = frozenset(
    {
        "api.github.com",
        "pypi.org",
        "registry.npmjs.org",
        "registry.modelcontextprotocol.io",
        "vericrate.pages.dev",
    }
)

DEFAULT_REPO = "kpcpark/vericrate"
MCP_SERVER_NAME = "io.github.kpcpark/vericrate"
USER_AGENT = "VeriCrate-Release-Inspector/1.0"
GITHUB_API_VERSION = "2022-11-28"
NPM_ABBREV_ACCEPT = "application/vnd.npm.install-v1+json"

DEFAULT_TIMEOUT_SEC = 15.0
MAX_RESPONSE_BYTES = 5 * 1024 * 1024  # 5 MiB
MAX_RUN_JOB_QUERIES = 10

SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")
OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
REPO_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")


def validate_repo_slug(repo: str) -> str:
    """Validate GitHub owner/repo strictly, blocking dot-segment path traversal."""
    if not isinstance(repo, str) or repo.count("/") != 1:
        raise ValueError(f"Invalid repository {repo!r}: expected owner/name")
    owner, name = repo.split("/", 1)
    if not OWNER_RE.fullmatch(owner):
        raise ValueError(f"Invalid repository owner {owner!r} in {repo!r}")
    if not REPO_NAME_RE.fullmatch(name) or name in (".", ".."):
        raise ValueError(f"Invalid repository name {name!r} in {repo!r}")
    return repo

PNG_MAGIC = b"\x89PNG\r\n\x1a\n"
PNG_IHDR_PREFIX = b"\x00\x00\x00\x0dIHDR"


def _configure_stdio() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    if hasattr(sys.stderr, "reconfigure"):
        try:
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


@dataclass(frozen=True)
class HttpResult:
    url: str
    status: int | None
    headers: dict[str, str]
    body: bytes
    error: str | None = None
    rate_limited: bool = False
    reset_epoch: int | None = None


FetchFn = Callable[[str, dict[str, str] | None], HttpResult]


def validate_allowed_url(url: str, *, expected_host: str | None = None) -> tuple[str, str]:
    """Validate strict HTTPS URL against the 5-host allowlist; return (url, host)."""
    if not isinstance(url, str) or not url:
        raise ValueError("URL must be a non-empty string")
    if "\\" in url or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in url):
        raise ValueError(f"Unsafe control/whitespace/backslash character in URL: {url!r}")

    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"Only https:// URLs are permitted (got {parsed.scheme!r})")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("URL userinfo (@) is disallowed")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Invalid URL port in {url!r}") from exc
    if port not in (None, 443):
        raise ValueError(f"Non-443 port disallowed ({port})")

    # Inspect raw host before port to reject trailing-dot DNS bypasses (e.g. api.github.com.)
    raw_host = parsed.netloc.split(":", 1)[0].lower()
    host = (parsed.hostname or "").lower()
    if not host or raw_host != host or raw_host.endswith("."):
        raise ValueError(f"Invalid or trailing-dot host in URL: {parsed.netloc!r}")

    if host not in ALLOWED_HOSTS:
        raise ValueError(f"Host {host!r} is outside the strict 5-host allowlist")
    if expected_host is not None and host != expected_host.lower():
        raise ValueError(f"Cross-host redirect blocked: {expected_host!r} -> {host!r}")
    return url, host


class _SameHostHttpsRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Allow at most 3 same-host HTTPS redirects; fail closed on any cross-host hop."""

    max_redirections = 3
    max_repeats = 1

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        _, orig_host = validate_allowed_url(req.full_url)
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        try:
            validate_allowed_url(resolved, expected_host=orig_host)
        except ValueError as exc:
            raise urllib.error.URLError(str(exc)) from exc
        return super().redirect_request(req, fp, code, msg, headers, resolved)


def build_strict_opener() -> urllib.request.OpenerDirector:
    """Build an isolated urllib opener with zero proxy env access and strict same-host redirects."""
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _SameHostHttpsRedirectHandler(),
    )


def _extract_rate_limit(status: int, headers: dict[str, str], body: bytes) -> tuple[bool, int | None]:
    low_headers = {k.lower(): v for k, v in headers.items()}
    remaining = low_headers.get("x-ratelimit-remaining", "").strip()
    reset_raw = low_headers.get("x-ratelimit-reset", "").strip()
    reset_epoch = int(reset_raw) if reset_raw.isdigit() else None
    if status == 429:
        return True, reset_epoch
    if status == 403:
        if remaining == "0":
            return True, reset_epoch
        if b"rate limit" in body.lower():
            return True, reset_epoch
    return False, reset_epoch


def fetch_https_get(
    url: str,
    headers: dict[str, str] | None = None,
    *,
    opener: urllib.request.OpenerDirector | None = None,
    timeout: float = DEFAULT_TIMEOUT_SEC,
) -> HttpResult:
    """Execute a bounded read-only HTTPS GET against the strict 5-host allowlist."""
    validated_url, _ = validate_allowed_url(url)
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(validated_url, headers=req_headers, method="GET")
    active_opener = opener if opener is not None else build_strict_opener()

    try:
        with active_opener.open(req, timeout=timeout) as resp:
            status = getattr(resp, "status", None) or resp.getcode()
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            data = resp.read(MAX_RESPONSE_BYTES + 1)
            if len(data) > MAX_RESPONSE_BYTES:
                return HttpResult(
                    url=validated_url,
                    status=status,
                    headers=resp_headers,
                    body=b"",
                    error=f"Response exceeded {MAX_RESPONSE_BYTES} byte cap",
                )
            return HttpResult(url=validated_url, status=status, headers=resp_headers, body=data)
    except urllib.error.HTTPError as exc:
        resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
        body = b""
        try:
            body = exc.read(65536)
        except Exception:
            pass
        rate_limited, reset_epoch = _extract_rate_limit(exc.code, resp_headers, body)
        return HttpResult(
            url=validated_url,
            status=exc.code,
            headers=resp_headers,
            body=body,
            error=f"HTTP {exc.code}",
            rate_limited=rate_limited,
            reset_epoch=reset_epoch,
        )
    except Exception as exc:
        return HttpResult(
            url=validated_url,
            status=None,
            headers={},
            body=b"",
            error=str(exc),
        )


def _github_headers() -> dict[str, str]:
    return {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": GITHUB_API_VERSION,
    }


def _rate_limit_fallback_note(web_url: str, reset_epoch: int | None) -> str:
    reset_part = f" (reset epoch {reset_epoch})" if reset_epoch is not None else ""
    return (
        f"GitHub unauthenticated API rate limit reached{reset_part}. "
        f"Fallback: inspect {web_url} directly via the `browser` subagent (never ask the user for manual checks)."
    )


def parse_png_dimensions(data: bytes) -> tuple[int, int] | None:
    """Return (width, height) for a valid PNG IHDR header, or None."""
    if len(data) < 24:
        return None
    if data[:8] != PNG_MAGIC or data[8:16] != PNG_IHDR_PREFIX:
        return None
    width, height = struct.unpack(">II", data[16:24])
    if width <= 0 or height <= 0:
        return None
    return width, height


# ---------------------------------------------------------------------------
# Mode 1: --sha <SHA> (GitHub Actions runs & jobs)
# ---------------------------------------------------------------------------
def inspect_commit_ci(
    sha: str,
    *,
    repo: str = DEFAULT_REPO,
    fetch_fn: FetchFn | None = None,
) -> dict[str, Any]:
    if not SHA_RE.fullmatch(sha):
        raise ValueError(f"Invalid commit SHA {sha!r}: expected 7..40 hex chars")
    validate_repo_slug(repo)

    do_fetch = fetch_fn or fetch_https_get
    resolved_sha = sha
    if len(sha) < 40:
        commit_url = f"https://api.github.com/repos/{repo}/commits/{sha}"
        c_res = do_fetch(commit_url, _github_headers())
        if c_res.rate_limited:
            web_checks_url = f"https://github.com/{repo}/commit/{sha}/checks"
            return {
                "sha": sha,
                "repo": repo,
                "status": "rate_limited",
                "all_passed": False,
                "http_status": c_res.status,
                "rate_limited": True,
                "reset_epoch": c_res.reset_epoch,
                "browser_url": web_checks_url,
                "fallback_note": _rate_limit_fallback_note(web_checks_url, c_res.reset_epoch),
                "runs": [],
            }
        if c_res.status in (404, 422):
            web_checks_url = f"https://github.com/{repo}/commit/{sha}/checks"
            return {
                "sha": sha,
                "repo": repo,
                "status": "error",
                "all_passed": False,
                "http_status": c_res.status,
                "error": f"Commit SHA {sha!r} not found or invalid (HTTP {c_res.status})",
                "browser_url": web_checks_url,
                "runs": [],
            }
        if c_res.status == 200:
            try:
                c_doc = json.loads(c_res.body.decode("utf-8"))
                full_sha = c_doc.get("sha")
                if isinstance(full_sha, str) and SHA_RE.fullmatch(full_sha) and len(full_sha) == 40:
                    resolved_sha = full_sha
            except Exception:
                pass

    web_checks_url = f"https://github.com/{repo}/commit/{resolved_sha}/checks"
    runs_url = f"https://api.github.com/repos/{repo}/actions/runs?head_sha={resolved_sha}&per_page=30"
    res = do_fetch(runs_url, _github_headers())

    if res.rate_limited:
        return {
            "sha": resolved_sha,
            "repo": repo,
            "status": "rate_limited",
            "all_passed": False,
            "http_status": res.status,
            "rate_limited": True,
            "reset_epoch": res.reset_epoch,
            "browser_url": web_checks_url,
            "fallback_note": _rate_limit_fallback_note(web_checks_url, res.reset_epoch),
            "runs": [],
        }

    if res.status != 200:
        return {
            "sha": resolved_sha,
            "repo": repo,
            "status": "error",
            "all_passed": False,
            "http_status": res.status,
            "error": res.error or f"Unexpected HTTP {res.status}",
            "browser_url": web_checks_url,
            "runs": [],
        }

    try:
        payload = json.loads(res.body.decode("utf-8"))
    except Exception as exc:
        return {
            "sha": resolved_sha,
            "repo": repo,
            "status": "error",
            "all_passed": False,
            "error": f"Invalid JSON from GitHub Actions runs API: {exc}",
            "browser_url": web_checks_url,
            "runs": [],
        }

    raw_runs = payload.get("workflow_runs")
    if not isinstance(raw_runs, list):
        raw_runs = []

    sha_low = resolved_sha.lower()
    matched_runs = [
        r
        for r in raw_runs
        if isinstance(r, dict) and str(r.get("head_sha", "")).lower().startswith(sha_low)
    ]

    if not matched_runs:
        return {
            "sha": resolved_sha,
            "repo": repo,
            "status": "pending",
            "all_passed": False,
            "browser_url": web_checks_url,
            "runs": [],
            "note": "No workflow runs recorded for this SHA yet; wait via `schedule` and re-check.",
        }

    summarized_runs: list[dict[str, Any]] = []
    any_in_progress = False
    any_failed = False
    rate_limited_midway = False
    reset_epoch_midway: int | None = None

    for idx, run in enumerate(matched_runs):
        run_id = run.get("id")
        run_status = str(run.get("status") or "")
        run_conclusion = run.get("conclusion")
        run_entry: dict[str, Any] = {
            "id": run_id,
            "name": run.get("name"),
            "event": run.get("event"),
            "head_sha": run.get("head_sha"),
            "status": run_status,
            "conclusion": run_conclusion,
            "html_url": run.get("html_url"),
            "jobs": [],
        }

        if run_status != "completed":
            any_in_progress = True
        elif run_conclusion != "success":
            any_failed = True

        if isinstance(run_id, int) and idx < MAX_RUN_JOB_QUERIES and not rate_limited_midway:
            jobs_url = f"https://api.github.com/repos/{repo}/actions/runs/{run_id}/jobs?per_page=100"
            j_res = do_fetch(jobs_url, _github_headers())
            if j_res.rate_limited:
                rate_limited_midway = True
                reset_epoch_midway = j_res.reset_epoch
                run_entry["jobs_rate_limited"] = True
            elif j_res.status == 200:
                try:
                    j_doc = json.loads(j_res.body.decode("utf-8"))
                    for job in j_doc.get("jobs") or []:
                        if not isinstance(job, dict):
                            continue
                        failed_steps = [
                            s.get("name")
                            for s in (job.get("steps") or [])
                            if isinstance(s, dict) and s.get("conclusion") == "failure"
                        ]
                        j_status = str(job.get("status") or "")
                        j_concl = job.get("conclusion")
                        if j_status != "completed":
                            any_in_progress = True
                        elif j_concl not in ("success", "skipped"):
                            any_failed = True
                        run_entry["jobs"].append(
                            {
                                "id": job.get("id"),
                                "name": job.get("name"),
                                "status": j_status,
                                "conclusion": j_concl,
                                "html_url": job.get("html_url"),
                                "failed_steps": failed_steps,
                            }
                        )
                except Exception as exc:
                    run_entry["jobs_error"] = str(exc)
            else:
                run_entry["jobs_error"] = j_res.error or f"HTTP {j_res.status}"

        summarized_runs.append(run_entry)

    if rate_limited_midway and not any_failed:
        return {
            "sha": resolved_sha,
            "repo": repo,
            "status": "rate_limited",
            "all_passed": False,
            "rate_limited": True,
            "reset_epoch": reset_epoch_midway,
            "browser_url": web_checks_url,
            "fallback_note": _rate_limit_fallback_note(web_checks_url, reset_epoch_midway),
            "runs": summarized_runs,
        }

    if any_failed:
        overall = "failure"
    elif any_in_progress:
        overall = "in_progress"
    else:
        overall = "success"

    result: dict[str, Any] = {
        "sha": resolved_sha,
        "repo": repo,
        "status": overall,
        "all_passed": overall == "success",
        "browser_url": web_checks_url,
        "runs": summarized_runs,
    }
    if overall == "failure":
        result["fallback_note"] = (
            f"One or more CI jobs failed. Use the `browser` subagent to read verbatim failing step logs at {web_checks_url}."
        )
    return result


# ---------------------------------------------------------------------------
# Mode 2: --version X.Y.Z (7-stage live release check)
# ---------------------------------------------------------------------------
def _check_stage3_github_release(version: str, repo: str, do_fetch: FetchFn) -> dict[str, Any]:
    tag = f"v{version}"
    web_url = f"https://github.com/{repo}/releases/tag/{tag}"
    url = f"https://api.github.com/repos/{repo}/releases/tags/{tag}"
    res = do_fetch(url, _github_headers())

    if res.rate_limited:
        return {
            "status": "RATE_LIMITED",
            "tag": tag,
            "url": web_url,
            "rate_limited": True,
            "reset_epoch": res.reset_epoch,
            "fallback_note": _rate_limit_fallback_note(web_url, res.reset_epoch),
        }
    if res.status == 404:
        return {"status": "PENDING", "tag": tag, "url": web_url, "detail": "GitHub Release not found yet (HTTP 404)"}
    if res.status != 200:
        return {"status": "FAIL", "tag": tag, "url": web_url, "error": res.error or f"HTTP {res.status}"}

    try:
        doc = json.loads(res.body.decode("utf-8"))
    except Exception as exc:
        return {"status": "FAIL", "tag": tag, "url": web_url, "error": f"Invalid JSON: {exc}"}

    asset_names = sorted(
        str(a.get("name", "")) for a in (doc.get("assets") or []) if isinstance(a, dict) and a.get("name")
    )
    wheels = [n for n in asset_names if fnmatch.fnmatch(n, f"vericrate-{version}-*.whl")]
    required_exact = {
        f"vericrate-{version}.tar.gz",
        f"vericrate-{version}.tgz",
        f"vericrate-mcp-{version}.tgz",
        "SHA256SUMS.txt",
    }
    missing = sorted(required_exact - set(asset_names))
    if len(wheels) != 1:
        missing.append(f"vericrate-{version}-*.whl (found {len(wheels)})")
    extra = sorted(set(asset_names) - required_exact - set(wheels))

    issues: list[str] = []
    if doc.get("tag_name") != tag:
        issues.append(f"tag_name={doc.get('tag_name')!r} != {tag!r}")
    if doc.get("draft") is not False:
        issues.append("release is draft")
    if doc.get("prerelease") is not False:
        issues.append("release is prerelease")
    if missing:
        issues.append(f"missing assets: {missing}")
    if extra:
        issues.append(f"unexpected extra assets: {extra}")
    elif not missing and len(asset_names) != 5:
        issues.append(f"expected exact 5 assets, found {len(asset_names)}")

    return {
        "status": "PASS" if not issues else "FAIL",
        "tag": tag,
        "url": doc.get("html_url") or web_url,
        "published_at": doc.get("published_at"),
        "assets": asset_names,
        "issues": issues,
    }


def _check_stage4_registries(version: str, do_fetch: FetchFn) -> dict[str, Any]:
    # 1. PyPI vericrate
    pypi_url = f"https://pypi.org/pypi/vericrate/{version}/json"
    p_res = do_fetch(pypi_url, {"Accept": "application/json"})
    pypi_info: dict[str, Any] = {"url": f"https://pypi.org/project/vericrate/{version}/", "http_status": p_res.status}
    if p_res.status == 200:
        try:
            p_doc = json.loads(p_res.body.decode("utf-8"))
            got_ver = (p_doc.get("info") or {}).get("version")
            pypi_info["version"] = got_ver
            pypi_info["live"] = got_ver == version
        except Exception as exc:
            pypi_info["live"] = False
            pypi_info["error"] = str(exc)
    else:
        pypi_info["live"] = False
        if p_res.error:
            pypi_info["error"] = p_res.error

    # 2. npm vericrate & @vericrate/mcp (abbreviated install-v1 metadata; scoped /@scope%2Fname/<ver> is 405 on npm)
    def _check_npm(pkg_label: str, encoded_name: str) -> dict[str, Any]:
        n_url = f"https://registry.npmjs.org/{encoded_name}"
        n_res = do_fetch(n_url, {"Accept": NPM_ABBREV_ACCEPT})
        info: dict[str, Any] = {"package": pkg_label, "http_status": n_res.status}
        if n_res.status == 200:
            try:
                n_doc = json.loads(n_res.body.decode("utf-8"))
                versions = n_doc.get("versions") or {}
                dist_tags = n_doc.get("dist-tags") or {}
                info["latest"] = dist_tags.get("latest")
                info["live"] = isinstance(versions, dict) and version in versions
            except Exception as exc:
                info["live"] = False
                info["error"] = str(exc)
        else:
            info["live"] = False
            if n_res.error:
                info["error"] = n_res.error
        return info

    npm_cli = _check_npm("vericrate", "vericrate")
    npm_mcp = _check_npm("@vericrate/mcp", "@vericrate%2Fmcp")

    all_live = bool(pypi_info.get("live") and npm_cli.get("live") and npm_mcp.get("live"))
    any_error = any(
        x.get("http_status") not in (200, 404)
        or (x.get("http_status") == 200 and bool(x.get("error")))
        for x in (pypi_info, npm_cli, npm_mcp)
    )
    status = "LIVE" if all_live else ("FAIL" if any_error else "PENDING")
    return {
        "status": status,
        "pypi": pypi_info,
        "npm_cli": npm_cli,
        "npm_mcp": npm_mcp,
    }


def _check_stage5_mcp_registry(version: str, do_fetch: FetchFn) -> dict[str, Any]:
    url = f"https://registry.modelcontextprotocol.io/v0/servers?search={urllib.parse.quote(MCP_SERVER_NAME, safe='')}"
    res = do_fetch(url, {"Accept": "application/json"})
    if res.status != 200:
        return {
            "status": "FAIL" if res.status not in (404,) else "PENDING",
            "server_name": MCP_SERVER_NAME,
            "http_status": res.status,
            "error": res.error or f"HTTP {res.status}",
        }
    try:
        doc = json.loads(res.body.decode("utf-8"))
    except Exception as exc:
        return {"status": "FAIL", "server_name": MCP_SERVER_NAME, "error": f"Invalid JSON: {exc}"}

    raw_servers = doc.get("servers") if isinstance(doc, dict) else None
    if not isinstance(raw_servers, list):
        return {"status": "FAIL", "server_name": MCP_SERVER_NAME, "error": "Unexpected MCP Registry payload shape"}

    matched_versions: list[str] = []
    for entry in raw_servers:
        if not isinstance(entry, dict):
            continue
        srv = entry.get("server") if isinstance(entry.get("server"), dict) else entry
        if srv.get("name") == MCP_SERVER_NAME:
            v = srv.get("version")
            if isinstance(v, str) and v:
                matched_versions.append(v)

    live = version in matched_versions
    return {
        "status": "LIVE" if live else "PENDING",
        "server_name": MCP_SERVER_NAME,
        "expected_version": version,
        "observed_versions": sorted(set(matched_versions)),
    }


def _check_stage6_hosted_web(version: str, repo_root: Path | None, do_fetch: FetchFn) -> dict[str, Any]:
    expected_engine = f"vericrate-cli/{version}"
    cat_res = do_fetch("https://vericrate.pages.dev/catalog.json", {"Accept": "application/json"})
    og_res = do_fetch("https://vericrate.pages.dev/og-card.png", {"Accept": "image/png"})

    cat_info: dict[str, Any] = {"url": "https://vericrate.pages.dev/catalog.json", "http_status": cat_res.status}
    cat_ok = False
    if cat_res.status == 200:
        try:
            live_cat = json.loads(cat_res.body.decode("utf-8"))
            got_engine = live_cat.get("engine_version")
            cat_info["engine_version"] = got_engine
            cat_info["total_items"] = (live_cat.get("counts") or {}).get("total")
            engine_ok = got_engine == expected_engine

            fallback_parity: bool | None = None
            if repo_root is not None:
                fb_path = repo_root / "packages" / "mcp" / "catalog.fallback.json"
                if fb_path.is_file():
                    local_fb = json.loads(fb_path.read_text(encoding="utf-8-sig"))
                    if local_fb.get("engine_version") == expected_engine:
                        a = dict(live_cat)
                        b = dict(local_fb)
                        a.pop("generated_at", None)
                        b.pop("generated_at", None)
                        fallback_parity = a == b
            cat_info["fallback_semantic_parity"] = fallback_parity
            cat_ok = engine_ok and (fallback_parity is not False)
        except Exception as exc:
            cat_info["error"] = str(exc)
    elif cat_res.error:
        cat_info["error"] = cat_res.error

    og_info: dict[str, Any] = {
        "url": "https://vericrate.pages.dev/og-card.png",
        "http_status": og_res.status,
        "content_type": og_res.headers.get("content-type"),
        "bytes": len(og_res.body),
    }
    og_ok = False
    if og_res.status == 200:
        ct = (og_res.headers.get("content-type") or "").lower()
        dims = parse_png_dimensions(og_res.body)
        if dims is not None:
            og_info["dimensions"] = f"{dims[0]}x{dims[1]}"
        og_ok = ct.startswith("image/png") and dims == (1200, 630)
    elif og_res.error:
        og_info["error"] = og_res.error

    if cat_ok and og_ok:
        status = "LIVE"
    elif cat_res.status == 200 and cat_info.get("engine_version") and cat_info.get("engine_version") != expected_engine:
        status = "PENDING"
    else:
        status = "FAIL"

    return {
        "status": status,
        "expected_engine_version": expected_engine,
        "catalog": cat_info,
        "og_card": og_info,
    }


def inspect_release_live(
    version: str,
    *,
    sha: str | None = None,
    repo: str = DEFAULT_REPO,
    repo_root: Path | None = None,
    fetch_fn: FetchFn | None = None,
) -> dict[str, Any]:
    clean_ver = version.removeprefix("v").strip()
    if not VERSION_RE.fullmatch(clean_ver):
        raise ValueError(f"Invalid SemVer version {version!r}")
    validate_repo_slug(repo)

    do_fetch = fetch_fn or fetch_https_get

    stage2: dict[str, Any]
    if sha is not None:
        ci = inspect_commit_ci(sha, repo=repo, fetch_fn=do_fetch)
        s2_map = {
            "success": "PASS",
            "failure": "FAIL",
            "in_progress": "PENDING",
            "pending": "PENDING",
            "rate_limited": "RATE_LIMITED",
            "error": "FAIL",
        }
        stage2 = {"status": s2_map.get(ci["status"], "FAIL"), "ci": ci}
    else:
        stage2 = {"status": "SKIPPED_NO_SHA", "note": "Pass --sha <COMMIT_SHA> to inspect Stage 2 GitHub Actions CI."}

    stage3 = _check_stage3_github_release(clean_ver, repo, do_fetch)
    stage4 = _check_stage4_registries(clean_ver, do_fetch)
    stage5 = _check_stage5_mcp_registry(clean_ver, do_fetch)
    stage6 = _check_stage6_hosted_web(clean_ver, repo_root, do_fetch)

    stages = {
        "stage_1_local": {
            "status": "LOCAL_ONLY",
            "note": "Run `scripts/vc_audit.py` + `vc-verify-all` locally (not queried remotely).",
        },
        "stage_2_main_ci": stage2,
        "stage_3_github_release": stage3,
        "stage_4_package_registries": stage4,
        "stage_5_official_mcp_registry": stage5,
        "stage_6_hosted_web_sync": stage6,
        "stage_7_live_smoke_and_docs": {
            "status": "LOCAL_SMOKE_REQUIRED",
            "note": (
                "Ready for clean %TEMP% uvx/npx/@vericrate/mcp smoke tests & docs/LAUNCH_KIT.md §6 closure."
                if stage6["status"] == "LIVE"
                else "Blocked until Stage 6 hosted web sync is LIVE (Fail-Closed Stage 6 Gate)."
            ),
        },
    }

    checked_statuses = [stage3["status"], stage4["status"], stage5["status"], stage6["status"]]
    if sha is not None:
        checked_statuses.append(stage2["status"])

    if any(s == "FAIL" for s in checked_statuses):
        overall = "fail"
    elif any(s in ("PENDING", "RATE_LIMITED") for s in checked_statuses):
        overall = "pending"
    else:
        overall = "live"

    return {
        "version": clean_ver,
        "repo": repo,
        "overall": overall,
        "ok": overall == "live",
        "allowed_hosts": sorted(ALLOWED_HOSTS),
        "stages": stages,
    }


def main(argv: list[str] | None = None) -> int:
    _configure_stdio()
    parser = argparse.ArgumentParser(
        description="Read-only live release & CI inspector for VeriCrate (strict 5-host HTTPS allowlist, zero secrets)."
    )
    parser.add_argument("--sha", default=None, help="Commit SHA (7-40 hex chars) to inspect GitHub Actions runs/jobs.")
    parser.add_argument("--version", default=None, help="Release version X.Y.Z (e.g. 0.3.0) for 7-stage live check.")
    parser.add_argument("--repo", default=DEFAULT_REPO, help=f"GitHub owner/repo (default: {DEFAULT_REPO}).")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Optional local repo root for Stage 6 fallback catalog semantic comparison.",
    )
    args = parser.parse_args(argv)

    if not args.sha and not args.version:
        parser.error("Provide at least one of --sha <SHA> or --version <X.Y.Z>.")

    try:
        if args.version:
            report = inspect_release_live(
                args.version,
                sha=args.sha,
                repo=args.repo,
                repo_root=args.root,
            )
            print(json.dumps(report, indent=2, ensure_ascii=True))
            if report["overall"] == "live":
                return 0
            if report["overall"] == "pending":
                return 2
            return 1

        report = inspect_commit_ci(args.sha, repo=args.repo)
        print(json.dumps(report, indent=2, ensure_ascii=True))
        if report["status"] == "success":
            return 0
        if report["status"] in ("pending", "in_progress", "rate_limited"):
            return 2
        return 1
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2, ensure_ascii=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
