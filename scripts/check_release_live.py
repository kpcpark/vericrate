"""Read-only live release, CI & registry-candidate inspector for VeriCrate (pure stdlib).

Security invariants:
  - Strict 8-host HTTPS allowlist:
      api.github.com, pypi.org, registry.npmjs.org,
      registry.modelcontextprotocol.io, vericrate.dev, vericrate.pages.dev,
      gate.vericrate.dev, vericrate-gate.kpcpark.workers.dev
  - Strict same-host HTTPS redirect policy (no cross-host redirects, max 3 hops),
    plus strict zero-redirect (`allow_redirects=False`) enforcement on all Stage 6
    dual-domain web and License Gate probes (catching any accidental 301/302).
  - Explicitly bypasses proxy env vars (`ProxyHandler({})`).
  - Zero secret-file or process-environment access (unauthenticated public GET only).
  - Bounded response reads (5 MiB cap) and 15s network timeout.
  - Clean GitHub API 403/429 rate-limit fallback note directing agents to the
    `browser` subagent for public GitHub web inspection (never asking users).

Usage:
  uv run --no-project python scripts/check_release_live.py --sha <COMMIT_SHA>
  uv run --no-project python scripts/check_release_live.py --version 0.3.3
  uv run --no-project python scripts/check_release_live.py --check-registry-candidates
  uv run --no-project python scripts/check_release_live.py --sha <SHA> --version 0.3.3 --check-registry-candidates

Exit codes:
  0 — All inspected live checks passed / LIVE (advisory candidates do not fail unless --fail-on-candidates)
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
        "vericrate.dev",
        "vericrate.pages.dev",
        "gate.vericrate.dev",
        "vericrate-gate.kpcpark.workers.dev",
    }
)

DEFAULT_OWNER = "kpcpark"
DEFAULT_REPO = "kpcpark/vericrate"
PRIMARY_WEB_ORIGIN = "https://vericrate.dev"
LEGACY_WEB_ORIGIN = "https://vericrate.pages.dev"
WEB_ORIGINS: tuple[str, ...] = (PRIMARY_WEB_ORIGIN, LEGACY_WEB_ORIGIN)
PRIMARY_GATE_ORIGIN = "https://gate.vericrate.dev"
LEGACY_GATE_ORIGIN = "https://vericrate-gate.kpcpark.workers.dev"
GATE_ORIGINS: tuple[str, ...] = (PRIMARY_GATE_ORIGIN, LEGACY_GATE_ORIGIN)

MCP_SERVER_NAME = "io.github.kpcpark/vericrate"
USER_AGENT = "VeriCrate-Release-Inspector/1.1"
GITHUB_API_VERSION = "2022-11-28"
NPM_ABBREV_ACCEPT = "application/vnd.npm.install-v1+json"

DEFAULT_TIMEOUT_SEC = 15.0
MAX_RESPONSE_BYTES = 5 * 1024 * 1024  # 5 MiB
MAX_RUN_JOB_QUERIES = 10
MAX_CANDIDATE_PAGES = 10

LEAN_CANDIDATE_TOPICS: frozenset[str] = frozenset(
    {"lean", "lean4", "lean-4", "formalization", "formal-verification"}
)
ELIGIBLE_OSS_SPDX: frozenset[str] = frozenset(
    {"MIT", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "ISC"}
)
GATED_FORBIDDEN_KEYS: tuple[str, ...] = ("public_files", "public_preview", "files")
ENGINE_VERSION_RE = re.compile(r"^vericrate-cli/\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?$")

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
    """Validate strict HTTPS URL against the 8-host allowlist; return (url, host)."""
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
        raise ValueError(f"Host {host!r} is outside the strict {len(ALLOWED_HOSTS)}-host allowlist")
    if expected_host is not None and host != expected_host.lower():
        raise ValueError(f"Cross-host redirect blocked: {expected_host!r} -> {host!r}")
    return url, host


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse ALL HTTP redirects so 3xx status and Location header surface directly as HTTPError."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        return None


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


def build_strict_opener(*, allow_redirects: bool = True) -> urllib.request.OpenerDirector:
    """Build an isolated urllib opener with zero proxy env access and strict redirect controls."""
    redirect_handler = _SameHostHttpsRedirectHandler() if allow_redirects else _NoRedirectHandler()
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        redirect_handler,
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
    allow_redirects: bool = True,
) -> HttpResult:
    """Execute a bounded read-only HTTPS GET against the strict allowlist."""
    validated_url, _ = validate_allowed_url(url)
    req_headers = {"User-Agent": USER_AGENT}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(validated_url, headers=req_headers, method="GET")
    active_opener = opener if opener is not None else build_strict_opener(allow_redirects=allow_redirects)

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


def _call_fetch(
    do_fetch: FetchFn,
    url: str,
    headers: dict[str, str] | None = None,
    *,
    allow_redirects: bool = True,
) -> HttpResult:
    """Invoke live fetch_https_get with redirect control while staying compatible with 2-arg mock FetchFns."""
    if do_fetch is fetch_https_get:
        return fetch_https_get(url, headers, allow_redirects=allow_redirects)
    return do_fetch(url, headers)


def _compute_catalog_counts(items: list[dict[str, Any]]) -> dict[str, int]:
    return {
        "total": len(items),
        "registry": sum(1 for i in items if i.get("kind") == "registry"),
        "library": sum(1 for i in items if i.get("kind") == "pack"),
        "formal_spec": sum(1 for i in items if i.get("track") == "formal-spec"),
        "enterprise_sop": sum(1 for i in items if i.get("track") == "enterprise-sop"),
        "technical_verification": sum(1 for i in items if i.get("track") == "technical-verification"),
    }


def check_catalog_subset_parity(
    live_cat: dict[str, Any],
    local_fb: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Validate structural invariants, zero gated payload leaks, and public open-core subset parity."""
    issues: list[str] = []
    if not isinstance(live_cat, dict):
        return {"ok": False, "parity_mode": "invalid", "public_count": 0, "gated_count": 0, "issues": ["live catalog root is not a JSON object"]}

    live_items = live_cat.get("items")
    if not isinstance(live_items, list):
        return {"ok": False, "parity_mode": "invalid", "public_count": 0, "gated_count": 0, "issues": ["live catalog missing items list"]}

    live_public: dict[str, dict[str, Any]] = {}
    live_gated: dict[str, dict[str, Any]] = {}
    seen_ids: set[str] = set()
    valid_dicts: list[dict[str, Any]] = []

    for idx, item in enumerate(live_items):
        if not isinstance(item, dict):
            issues.append(f"live catalog item[{idx}] is not an object")
            continue
        item_id = item.get("id")
        if not isinstance(item_id, str) or not item_id.strip():
            issues.append(f"live catalog item[{idx}] missing string id")
            continue
        if item_id in seen_ids:
            issues.append(f"duplicate live catalog id: {item_id!r}")
            continue
        seen_ids.add(item_id)
        valid_dicts.append(item)

        payload = item.get("payload")
        is_gated = isinstance(payload, dict) and payload.get("gated") is True
        if is_gated:
            if item.get("kind") != "pack":
                issues.append(f"gated item {item_id!r} must have kind=='pack' (got {item.get('kind')!r})")
            for leak_key in GATED_FORBIDDEN_KEYS:
                if leak_key in item:
                    issues.append(f"gated item {item_id!r} leaked forbidden key {leak_key!r}")
            live_gated[item_id] = item
        else:
            live_public[item_id] = item

    expected_counts = _compute_catalog_counts(valid_dicts)
    if live_cat.get("counts") != expected_counts:
        issues.append(f"live catalog counts mismatch: got={live_cat.get('counts')!r}, expected={expected_counts!r}")

    parity_mode = "structural_only"
    if local_fb is not None:
        if not isinstance(local_fb, dict) or not isinstance(local_fb.get("items"), list):
            issues.append("local catalog.fallback.json has invalid structure")
        else:
            for meta_key in ("schema_version", "engine_version", "base_url", "gate_url"):
                if live_cat.get(meta_key) != local_fb.get(meta_key):
                    issues.append(
                        f"top-level {meta_key} mismatch: live={live_cat.get(meta_key)!r} vs fallback={local_fb.get(meta_key)!r}"
                    )

            fb_by_id: dict[str, dict[str, Any]] = {}
            for idx, fb_item in enumerate(local_fb["items"]):
                if not isinstance(fb_item, dict) or not isinstance(fb_item.get("id"), str):
                    issues.append(f"local fallback item[{idx}] invalid")
                    continue
                fb_id = fb_item["id"]
                if fb_id in fb_by_id:
                    issues.append(f"duplicate local fallback id: {fb_id!r}")
                    continue
                fb_payload = fb_item.get("payload")
                if isinstance(fb_payload, dict) and fb_payload.get("gated") is True:
                    issues.append(f"local fallback must not contain gated item {fb_id!r}")
                    continue
                fb_by_id[fb_id] = fb_item

            missing_public = sorted(set(fb_by_id) - set(live_public))
            extra_public = sorted(set(live_public) - set(fb_by_id))
            mutated_public = sorted(
                i for i in (set(fb_by_id) & set(live_public)) if live_public[i] != fb_by_id[i]
            )
            if missing_public:
                issues.append(f"missing public open-core items in live catalog: {missing_public[:5]}")
            if extra_public:
                issues.append(f"unexpected extra non-gated items in live catalog: {extra_public[:5]}")
            if mutated_public:
                issues.append(f"public open-core items diverged from fallback: {mutated_public[:5]}")

            parity_mode = "exact" if len(live_gated) == 0 else "public_subset"

    return {
        "ok": len(issues) == 0,
        "parity_mode": parity_mode,
        "public_count": len(live_public),
        "gated_count": len(live_gated),
        "issues": issues,
    }


def _inspect_web_origin(
    origin: str,
    expected_engine: str,
    local_fb: dict[str, Any] | None,
    do_fetch: FetchFn,
) -> tuple[dict[str, Any], dict[str, Any] | None]:
    root_url = f"{origin}/"
    cat_url = f"{origin}/catalog.json"
    og_url = f"{origin}/og-card.png"

    root_res = _call_fetch(do_fetch, root_url, {"Accept": "text/html"}, allow_redirects=False)
    cat_res = _call_fetch(do_fetch, cat_url, {"Accept": "application/json"}, allow_redirects=False)
    og_res = _call_fetch(do_fetch, og_url, {"Accept": "image/png"}, allow_redirects=False)

    redirect_issues: list[str] = []
    for label, res in (("/", root_res), ("/catalog.json", cat_res), ("/og-card.png", og_res)):
        if res.status is not None and 300 <= res.status < 400:
            loc = res.headers.get("location", "")
            redirect_issues.append(f"{origin}{label} returned forbidden HTTP {res.status} redirect -> {loc!r}")

    root_info: dict[str, Any] = {
        "url": root_url,
        "http_status": root_res.status,
        "ok": root_res.status == 200,
    }
    if root_res.status is not None and 300 <= root_res.status < 400:
        root_info["location"] = root_res.headers.get("location")
    if root_res.error and root_res.status != 200:
        root_info["error"] = root_res.error

    cat_info: dict[str, Any] = {"url": cat_url, "http_status": cat_res.status}
    parsed_cat: dict[str, Any] | None = None
    stale_engine = False
    cat_hard_fail = False

    if cat_res.status == 200:
        try:
            live_cat = json.loads(cat_res.body.decode("utf-8"))
            if not isinstance(live_cat, dict):
                raise ValueError("Catalog JSON root must be a JSON object")
            parsed_cat = live_cat
            got_engine = live_cat.get("engine_version")
            cat_info["engine_version"] = got_engine
            cat_info["total_items"] = (live_cat.get("counts") or {}).get("total")
            cat_info["base_url"] = live_cat.get("base_url")
            cat_info["gate_url"] = live_cat.get("gate_url")

            if got_engine == expected_engine:
                parity = check_catalog_subset_parity(live_cat, local_fb)
                cat_info["fallback_semantic_parity"] = parity["ok"] if local_fb is not None else None
                cat_info["parity_mode"] = parity["parity_mode"]
                cat_info["public_count"] = parity["public_count"]
                cat_info["gated_count"] = parity["gated_count"]
                if parity["issues"]:
                    cat_info["issues"] = parity["issues"]
                    cat_hard_fail = True
            else:
                # Always run structural/leak checks even when live site still serves older version
                struct_check = check_catalog_subset_parity(live_cat, None)
                cat_info["fallback_semantic_parity"] = False
                cat_info["parity_mode"] = struct_check["parity_mode"]
                cat_info["public_count"] = struct_check["public_count"]
                cat_info["gated_count"] = struct_check["gated_count"]
                if struct_check["issues"]:
                    cat_info["issues"] = struct_check["issues"]
                    cat_hard_fail = True
                elif isinstance(got_engine, str) and ENGINE_VERSION_RE.fullmatch(got_engine):
                    stale_engine = True
                else:
                    cat_info["error"] = f"Unexpected engine_version {got_engine!r}"
                    cat_hard_fail = True
        except Exception as exc:
            cat_info["error"] = str(exc)
            cat_hard_fail = True
    else:
        if cat_res.status is not None and 300 <= cat_res.status < 400:
            cat_info["location"] = cat_res.headers.get("location")
        if cat_res.error:
            cat_info["error"] = cat_res.error
        cat_hard_fail = True

    og_info: dict[str, Any] = {
        "url": og_url,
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
    else:
        if og_res.status is not None and 300 <= og_res.status < 400:
            og_info["location"] = og_res.headers.get("location")
        if og_res.error:
            og_info["error"] = og_res.error

    if redirect_issues or not root_info["ok"] or cat_hard_fail or not og_ok:
        origin_status = "FAIL"
    elif stale_engine:
        origin_status = "PENDING"
    else:
        origin_status = "LIVE"

    return (
        {
            "origin": origin,
            "status": origin_status,
            "no_301": len(redirect_issues) == 0,
            "redirect_issues": redirect_issues,
            "root": root_info,
            "catalog": cat_info,
            "og_card": og_info,
        },
        parsed_cat,
    )


def _inspect_gate_origin(origin: str, do_fetch: FetchFn) -> dict[str, Any]:
    health_url = f"{origin}/health"
    res = _call_fetch(do_fetch, health_url, {"Accept": "application/json"}, allow_redirects=False)
    info: dict[str, Any] = {"origin": origin, "url": health_url, "http_status": res.status, "no_301": True}
    if res.status is not None and 300 <= res.status < 400:
        info["no_301"] = False
        info["location"] = res.headers.get("location")
        info["status"] = "FAIL"
        info["error"] = f"Forbidden HTTP {res.status} redirect on License Gate -> {res.headers.get('location')!r}"
        return info
    if res.status != 200:
        info["status"] = "FAIL"
        info["error"] = res.error or f"HTTP {res.status}"
        return info
    try:
        doc = json.loads(res.body.decode("utf-8"))
        if not isinstance(doc, dict):
            raise ValueError("Gate /health root must be a JSON object")
        ok = doc.get("ok") is True and doc.get("service") == "vericrate-gate"
        got_base = str(doc.get("catalog_base_url") or "").strip().rstrip("/")
        info["version"] = doc.get("version")
        info["catalog_base_url"] = got_base or None
        info["kv_bound"] = doc.get("kv_bound")
        info["signing_configured"] = doc.get("signing_configured")
        info["email_delivery_configured"] = doc.get("email_delivery_configured")
        if not ok:
            info["status"] = "FAIL"
            info["error"] = "Unexpected /health payload"
        elif got_base == PRIMARY_WEB_ORIGIN:
            info["status"] = "LIVE"
        elif got_base == LEGACY_WEB_ORIGIN:
            info["status"] = "PENDING"
            info["note"] = f"Gate /health still reports legacy catalog_base_url {got_base!r} (expected {PRIMARY_WEB_ORIGIN!r})"
        else:
            info["status"] = "FAIL"
            info["error"] = f"Unexpected gate catalog_base_url {got_base!r} (expected {PRIMARY_WEB_ORIGIN!r})"
        return info
    except Exception as exc:
        info["status"] = "FAIL"
        info["error"] = f"Invalid JSON from /health: {exc}"
        return info


def _check_stage6_hosted_web(
    version: str,
    repo_root: Path | None,
    do_fetch: FetchFn,
    *,
    skip_fallback_parity: bool = False,
) -> dict[str, Any]:
    expected_engine = f"vericrate-cli/{version}"
    local_fb: dict[str, Any] | None = None
    fallback_load_error: str | None = None

    if not skip_fallback_parity and repo_root is not None:
        fb_path = repo_root / "packages" / "mcp" / "catalog.fallback.json"
        if not fb_path.is_file() or fb_path.is_symlink():
            fallback_load_error = f"Missing or symlink local fallback catalog: {fb_path}"
        else:
            try:
                loaded = json.loads(fb_path.read_text(encoding="utf-8-sig"))
                if loaded.get("engine_version") != expected_engine:
                    fallback_load_error = (
                        f"Local catalog.fallback.json engine_version ({loaded.get('engine_version')!r}) "
                        f"!= expected ({expected_engine!r}); pass --skip-fallback-parity only for historical queries"
                    )
                else:
                    local_fb = loaded
            except Exception as exc:
                fallback_load_error = f"Invalid local catalog.fallback.json: {exc}"

    origins_report: dict[str, dict[str, Any]] = {}
    parsed_catalogs: dict[str, dict[str, Any]] = {}
    for origin in WEB_ORIGINS:
        rep, parsed = _inspect_web_origin(origin, expected_engine, local_fb, do_fetch)
        origins_report[origin] = rep
        if parsed is not None:
            parsed_catalogs[origin] = parsed

    cross_origin_parity: bool | None = None
    cross_origin_issue: str | None = None
    if (
        len(parsed_catalogs) == len(WEB_ORIGINS)
        and isinstance(parsed_catalogs[PRIMARY_WEB_ORIGIN], dict)
        and isinstance(parsed_catalogs[LEGACY_WEB_ORIGIN], dict)
    ):
        a = dict(parsed_catalogs[PRIMARY_WEB_ORIGIN])
        b = dict(parsed_catalogs[LEGACY_WEB_ORIGIN])
        a.pop("generated_at", None)
        b.pop("generated_at", None)
        cross_origin_parity = a == b
        if not cross_origin_parity:
            cross_origin_issue = f"Catalog divergence between {PRIMARY_WEB_ORIGIN} and {LEGACY_WEB_ORIGIN}"

    gate_report: dict[str, dict[str, Any]] = {
        origin: _inspect_gate_origin(origin, do_fetch) for origin in GATE_ORIGINS
    }

    web_statuses = [r["status"] for r in origins_report.values()]
    gate_statuses = [r["status"] for r in gate_report.values()]
    dual_domain_no_301 = all(r["no_301"] for r in origins_report.values()) and all(
        r["no_301"] for r in gate_report.values()
    )

    if (
        fallback_load_error
        or cross_origin_parity is False
        or any(s == "FAIL" for s in web_statuses)
        or any(s == "FAIL" for s in gate_statuses)
    ):
        status = "FAIL"
    elif any(s == "PENDING" for s in web_statuses) or any(s == "PENDING" for s in gate_statuses):
        status = "PENDING"
    else:
        status = "LIVE"

    primary_rep = origins_report[PRIMARY_WEB_ORIGIN]
    out: dict[str, Any] = {
        "status": status,
        "expected_engine_version": expected_engine,
        "dual_domain_no_301": dual_domain_no_301,
        "cross_origin_parity": cross_origin_parity,
        "catalog": primary_rep["catalog"],
        "og_card": primary_rep["og_card"],
        "origins": origins_report,
        "gate": gate_report,
    }
    if fallback_load_error:
        out["fallback_load_error"] = fallback_load_error
    if cross_origin_issue:
        out["cross_origin_issue"] = cross_origin_issue
    return out


# ---------------------------------------------------------------------------
# Mode 3: --check-registry-candidates (unindexed public Lean 4 repos)
# ---------------------------------------------------------------------------
def _normalize_repo_url(url: str) -> str:
    return str(url or "").strip().rstrip("/").removesuffix(".git").lower()


def inspect_registry_candidates(
    repo_root: Path,
    *,
    owner: str = DEFAULT_OWNER,
    fetch_fn: FetchFn | None = None,
    max_pages: int = MAX_CANDIDATE_PAGES,
) -> dict[str, Any]:
    """Discover public non-fork, non-archived Lean repos under `owner` not yet indexed in `registry/*.json`."""
    if not isinstance(owner, str) or not OWNER_RE.fullmatch(owner):
        raise ValueError(f"Invalid GitHub owner {owner!r}")
    if max_pages < 1 or max_pages > 20:
        raise ValueError(f"max_pages must be in 1..20 (got {max_pages})")

    registry_dir = repo_root / "registry"
    if not registry_dir.is_dir() or registry_dir.is_symlink():
        raise ValueError(f"Invalid registry directory: {registry_dir}")

    registered_slugs: set[str] = set()
    registered_urls: set[str] = set()
    registered_file_count = 0
    for rf in sorted(registry_dir.glob("*.json")):
        if not rf.is_file() or rf.is_symlink():
            continue
        registered_file_count += 1
        registered_slugs.add(rf.stem.lower())
        try:
            rec = json.loads(rf.read_text(encoding="utf-8-sig"))
        except Exception:
            continue
        if isinstance(rec, dict):
            rid = rec.get("id")
            if isinstance(rid, str) and rid.strip():
                registered_slugs.add(rid.strip().lower())
            repo_obj = rec.get("repository")
            if isinstance(repo_obj, dict) and isinstance(repo_obj.get("url"), str):
                norm_u = _normalize_repo_url(repo_obj["url"])
                if norm_u:
                    registered_urls.add(norm_u)

    do_fetch = fetch_fn or fetch_https_get
    web_repos_url = f"https://github.com/{owner}?tab=repositories"
    all_repos: list[dict[str, Any]] = []
    truncated = False

    for page in range(1, max_pages + 1):
        api_url = (
            f"https://api.github.com/users/{owner}/repos"
            f"?type=public&per_page=100&sort=updated&page={page}"
        )
        res = do_fetch(api_url, _github_headers())
        if res.rate_limited:
            return {
                "status": "rate_limited",
                "owner": owner,
                "registered_count": registered_file_count,
                "rate_limited": True,
                "reset_epoch": res.reset_epoch,
                "browser_url": web_repos_url,
                "fallback_note": _rate_limit_fallback_note(web_repos_url, res.reset_epoch),
                "candidate_count": 0,
                "candidates": [],
            }
        if res.status != 200:
            return {
                "status": "error",
                "owner": owner,
                "registered_count": registered_file_count,
                "http_status": res.status,
                "error": res.error or f"Unexpected HTTP {res.status}",
                "browser_url": web_repos_url,
                "candidate_count": 0,
                "candidates": [],
            }
        try:
            page_doc = json.loads(res.body.decode("utf-8"))
        except Exception as exc:
            return {
                "status": "error",
                "owner": owner,
                "registered_count": registered_file_count,
                "error": f"Invalid JSON from GitHub repos API: {exc}",
                "browser_url": web_repos_url,
                "candidate_count": 0,
                "candidates": [],
            }
        if not isinstance(page_doc, list):
            return {
                "status": "error",
                "owner": owner,
                "registered_count": registered_file_count,
                "error": "Unexpected GitHub repos API payload (expected JSON array)",
                "browser_url": web_repos_url,
                "candidate_count": 0,
                "candidates": [],
            }
        all_repos.extend(r for r in page_doc if isinstance(r, dict))
        if len(page_doc) < 100:
            break
        if page == max_pages:
            truncated = True

    excluded_names = {"vericrate", owner.lower()}
    candidates: list[dict[str, Any]] = []
    for rp in all_repos:
        if rp.get("private") or rp.get("fork") or rp.get("archived") or rp.get("disabled"):
            continue
        name = str(rp.get("name") or "").strip()
        if not name:
            continue
        name_low = name.lower()
        if name_low in excluded_names:
            continue
        html_url = str(rp.get("html_url") or f"https://github.com/{owner}/{name}").strip()
        norm_url = _normalize_repo_url(html_url)
        if name_low in registered_slugs or norm_url in registered_urls:
            continue

        lang = str(rp.get("language") or "").strip()
        raw_topics = rp.get("topics")
        topics = [str(t).strip().lower() for t in raw_topics if isinstance(t, str)] if isinstance(raw_topics, list) else []
        match_reasons: list[str] = []
        if lang.lower() == "lean":
            match_reasons.append("language:Lean")
        for topic in sorted(set(topics)):
            if topic in LEAN_CANDIDATE_TOPICS:
                match_reasons.append(f"topic:{topic}")
        if not match_reasons:
            continue

        lic_obj = rp.get("license")
        spdx_id = lic_obj.get("spdx_id") if isinstance(lic_obj, dict) else None
        if isinstance(spdx_id, str):
            spdx_id = spdx_id.strip() or None
        else:
            spdx_id = None

        if spdx_id in ELIGIBLE_OSS_SPDX:
            license_status = "eligible_oss"
            review_note = (
                "MIT Lean repo ready for `vericrate check lean` & `/registry` indexing review"
                if spdx_id == "MIT"
                else f"OSI license {spdx_id}; verify clean-room `/registry` policy before indexing"
            )
        elif spdx_id is None or spdx_id == "NOASSERTION":
            license_status = "needs_license_check"
            review_note = "SPDX license is missing or NOASSERTION; inspect LICENSE file for MIT/Apache-2.0 eligibility before indexing"
        else:
            license_status = "incompatible"
            review_note = f"License {spdx_id!r} requires explicit open-source compatibility review"

        candidates.append(
            {
                "name": name,
                "full_name": str(rp.get("full_name") or f"{owner}/{name}"),
                "html_url": html_url,
                "language": lang or None,
                "spdx_id": spdx_id,
                "license_status": license_status,
                "match_reasons": match_reasons,
                "default_branch": rp.get("default_branch"),
                "pushed_at": rp.get("pushed_at"),
                "review_note": review_note,
            }
        )

    candidates.sort(key=lambda c: c["name"].lower())
    return {
        "status": "ok",
        "owner": owner,
        "registered_count": registered_file_count,
        "public_repos_scanned": len(all_repos),
        "truncated": truncated,
        "candidate_count": len(candidates),
        "candidates": candidates,
    }


def inspect_release_live(
    version: str,
    *,
    sha: str | None = None,
    repo: str = DEFAULT_REPO,
    repo_root: Path | None = None,
    fetch_fn: FetchFn | None = None,
    skip_fallback_parity: bool = False,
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
    stage6 = _check_stage6_hosted_web(
        clean_ver,
        repo_root,
        do_fetch,
        skip_fallback_parity=skip_fallback_parity,
    )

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
                "Ready for clean %TEMP% uvx/npx/@vericrate/mcp smoke tests & ROADMAP.md release closure."
                if stage6["status"] == "LIVE"
                else "Blocked until Stage 6 dual-domain hosted web & gate sync is LIVE (Fail-Closed Stage 6 Gate)."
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
        description=(
            f"Read-only live release, CI & registry-candidate inspector for VeriCrate "
            f"(strict {len(ALLOWED_HOSTS)}-host HTTPS allowlist, zero secrets)."
        )
    )
    parser.add_argument("--sha", default=None, help="Commit SHA (7-40 hex chars) to inspect GitHub Actions runs/jobs.")
    parser.add_argument("--version", default=None, help="Release version X.Y.Z (e.g. 0.3.3) for 7-stage live check.")
    parser.add_argument(
        "--check-registry-candidates",
        action="store_true",
        help="Scan public GitHub repos under --owner for unindexed Lean 4 /registry candidates.",
    )
    parser.add_argument(
        "--owner",
        default=DEFAULT_OWNER,
        help=f"GitHub owner for --check-registry-candidates (default: {DEFAULT_OWNER}).",
    )
    parser.add_argument(
        "--fail-on-candidates",
        action="store_true",
        help="Return exit code 1 when --check-registry-candidates discovers >=1 unindexed repo.",
    )
    parser.add_argument(
        "--skip-fallback-parity",
        action="store_true",
        help="Skip Stage 6 local catalog.fallback.json parity comparison (for historical version queries).",
    )
    parser.add_argument("--repo", default=DEFAULT_REPO, help=f"GitHub owner/repo (default: {DEFAULT_REPO}).")
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Local repo root for Stage 6 fallback catalog subset parity & registry candidate comparison.",
    )
    args = parser.parse_args(argv)

    if not args.sha and not args.version and not args.check_registry_candidates:
        parser.error("Provide at least one of --sha <SHA>, --version <X.Y.Z>, or --check-registry-candidates.")

    try:
        cand_report: dict[str, Any] | None = None
        cand_exit = 0
        if args.check_registry_candidates:
            cand_report = inspect_registry_candidates(args.root, owner=args.owner)
            if cand_report["status"] == "rate_limited":
                cand_exit = 2
            elif cand_report["status"] != "ok":
                cand_exit = 1
            elif args.fail_on_candidates and cand_report["candidate_count"] > 0:
                cand_exit = 1

        if args.version:
            report = inspect_release_live(
                args.version,
                sha=args.sha,
                repo=args.repo,
                repo_root=args.root,
                skip_fallback_parity=args.skip_fallback_parity,
            )
            if cand_report is not None:
                report["registry_candidates"] = cand_report
            print(json.dumps(report, indent=2, ensure_ascii=True))
            base_exit = 0 if report["overall"] == "live" else (2 if report["overall"] == "pending" else 1)
            if base_exit == 1 or cand_exit == 1:
                return 1
            if base_exit == 2 or cand_exit == 2:
                return 2
            return 0

        if args.sha:
            report = inspect_commit_ci(args.sha, repo=args.repo)
            if cand_report is not None:
                report["registry_candidates"] = cand_report
            print(json.dumps(report, indent=2, ensure_ascii=True))
            base_exit = (
                0
                if report["status"] == "success"
                else (2 if report["status"] in ("pending", "in_progress", "rate_limited") else 1)
            )
            if base_exit == 1 or cand_exit == 1:
                return 1
            if base_exit == 2 or cand_exit == 2:
                return 2
            return 0

        assert cand_report is not None
        print(json.dumps(cand_report, indent=2, ensure_ascii=True))
        return cand_exit
    except ValueError as exc:
        print(json.dumps({"ok": False, "error": str(exc)}, indent=2, ensure_ascii=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
