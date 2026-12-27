"""Untrusted PR remote shallow static `check lean` and GitHub OIDC attestation verifier.

Security boundary:
- Never executes untrusted Lean code (`lake`/`lean` are never invoked; only static `check_lean_repo`).
- Safe shallow git fetch disables hooks, fsmonitor, submodules, symlinks, LFS filters, and file://.
- Distinguishes SLSA subject (`receipt_file_sha256`) from `bound_receipt_digest_sha256` and record `bundle_sha256`.
- Fails closed on any mismatch, self-hosted runner, missing 4-tuple, signature failure, or API error.
"""

from __future__ import annotations

import base64
import json
import os
import re
import stat
import subprocess
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable
from urllib.parse import quote, urlparse

from . import ENGINE_VERSION, __version__
from .lean_checker import check_lean_repo
from .lean_common import IGNORED_LEAN_DIRS, WINDOWS_DRIVE_RE, is_within_root
from .lean_kernel_checker import compute_toolchain_binding
from .registry_ingest import detect_osi_license, licenses_compatible, load_and_validate_tier2_receipt
from .registry_record import (
    COMMIT_SHA_RE, OIDC_ANCHOR_FIELDS, ZERO_COMMIT_SHA, _HEX64_RE, _ZERO_SHA256,
    _extract_github_owner_repo, _is_path_component_linked, _is_valid_gh_owner,
    _OIDC_ATTESTATION_URL_RE, _OIDC_SIGNER_WORKFLOW_RE, normalize_registry_repository_url,
)
from .sigstore_p256 import (
    _P256_G, _P256_N, _der_oid, _p256_mul, extract_bundle_leaf_cert_b64 as _extract_bundle_leaf_cert_b64,
    has_valid_sigstore_proof as _has_valid_sigstore_proof, parse_fulcio_cert_der,
    verify_dsse_ecdsa_p256, workflow_uri_matches as _workflow_uri_matches,
)
from .yaml_lite import parse_yaml_lite

SAFE_GIT_CONFIG: tuple[str, ...] = (
    "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false", "-c", "submodule.recurse=false",
    "-c", "protocol.allow=never", "-c", "protocol.https.allow=always", "-c", "core.symlinks=false",
    "-c", "filter.lfs.smudge=", "-c", "filter.lfs.process=", "-c", "filter.lfs.required=false",
)
_ALLOWED_GIT_ENV: frozenset[str] = frozenset({
    "PATH", "HOME", "USERPROFILE", "TEMP", "TMP", "TMPDIR", "SYSTEMROOT", "COMSPEC", "WINDIR",
    "SSL_CERT_FILE", "SSL_CERT_DIR", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE", "HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY",
})
_ALLOWED_GH_HOSTS: frozenset[str] = frozenset({"github.com", "api.github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com"})
MAX_ATTESTATION_BUNDLE_BYTES, MAX_WORKFLOW_FILE_BYTES, MAX_BUNDLE_URL_FETCHES = 4 * 1024 * 1024, 512 * 1024, 20
_SLSA_V1, _GH_ISSUER = "https://slsa.dev/provenance/v1", "https://token.actions.githubusercontent.com"
_WF_VC_USES_RE = re.compile(r"^kpcpark/vericrate@(?:[0-9a-f]{40}|v[0-9]+\.[0-9]+\.[0-9]+)$")
_WF_ATTEST_USES_RE = re.compile(r"^actions/attest-build-provenance@(?:[0-9a-f]{40}|v[0-9]+(?:\.[0-9]+\.[0-9]+)?)$")
_WF_CLI_CMD_RE = re.compile(r"^(?:(?:[A-Za-z_][A-Za-z0-9_]*=\S+\s+)*(?:(?:uvx|uv\s+run(?:\s+--\S+)*|python3?|\"\$PYTHON_BIN\"|\$PYTHON_BIN)\s+(?:-m\s+vericrate_cli|(?:\"[^\"]+\"|vericrate))|vericrate))\s+check\s+lean-kernel\b")

CmdRunner = Callable[[list[str], Path | None, dict[str, str], int], subprocess.CompletedProcess[str]]
HttpFetcher = Callable[[str, dict[str, str], int], bytes]


def _err(code: str, message: str, file_label: str = ".") -> dict[str, Any]:
    return {"severity": "error", "code": code, "file": file_label, "line": 1, "message": message}


def _default_runner(argv: list[str], cwd: Path | None, env: dict[str, str], timeout_sec: int) -> subprocess.CompletedProcess[str]:
    return subprocess.run(argv, cwd=str(cwd) if cwd is not None else None, env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=timeout_sec, check=False)


def safe_shallow_checkout(
    repo_url: str, commit_sha: str, dest_dir: Path, *, runner: CmdRunner | None = None, timeout_sec: int = 120
) -> Path:
    """Safely shallow-fetch an exact 40-hex commit SHA with zero hooks, submodules, or code execution."""
    canonical_url = normalize_registry_repository_url(repo_url)
    if not isinstance(commit_sha, str) or not COMMIT_SHA_RE.fullmatch(commit_sha) or commit_sha == ZERO_COMMIT_SHA:
        raise ValueError(f"Invalid 40-hex commit_sha: {commit_sha!r}")
    exec_cmd = runner or _default_runner
    dest_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="vericrate-gitcfg-") as cfg_dir:
        empty_cfg = Path(cfg_dir) / "gitconfig"
        empty_cfg.write_text("", encoding="utf-8")
        env = {k: v for k, v in os.environ.items() if k.upper() in _ALLOWED_GIT_ENV}
        env.update({"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": str(empty_cfg)})
        def _run_git(label: str, argv: list[str], to: int = timeout_sec) -> str:
            proc = exec_cmd(argv, None, env, to)
            if proc.returncode != 0:
                raise RuntimeError(f"Safe shallow checkout failed at {label} (exit {proc.returncode}): {(proc.stderr or proc.stdout).strip()[:300]}")
            return proc.stdout

        _run_git("git init", ["git", *SAFE_GIT_CONFIG, "init", "--quiet", "--template=", str(dest_dir)])
        _run_git("git remote add", ["git", "-C", str(dest_dir), *SAFE_GIT_CONFIG, "remote", "add", "origin", "--", canonical_url])
        _run_git("git fetch", ["git", "-C", str(dest_dir), *SAFE_GIT_CONFIG, "fetch", "--depth", "1", "--no-tags", "--no-recurse-submodules", "origin", commit_sha])
        fh_sha = _run_git("git rev-parse FETCH_HEAD", ["git", "-C", str(dest_dir), *SAFE_GIT_CONFIG, "rev-parse", "--verify", "FETCH_HEAD"], 30).strip()
        if fh_sha != commit_sha:
            raise RuntimeError(f"Fetched FETCH_HEAD ({fh_sha!r}) != expected commit_sha ({commit_sha!r})")
        for entry in _run_git("git ls-tree", ["git", "-C", str(dest_dir), *SAFE_GIT_CONFIG, "ls-tree", "-r", "-z", "FETCH_HEAD"], 30).split("\0"):
            if not entry:
                continue
            meta, _, path_part = entry.partition("\t")
            mode = meta.split(" ", 1)[0]
            if mode == "120000":
                raise RuntimeError(f"Disallowed git symlink (mode 120000) in fetched commit: {path_part!r}")
            if mode == "160000":
                raise RuntimeError(f"Disallowed gitlink/submodule (mode 160000) in fetched commit: {path_part!r}")
            if mode not in ("100644", "100755"):
                raise RuntimeError(f"Disallowed git tree mode {mode!r} in fetched commit: {path_part!r}")
        _run_git("git checkout", ["git", "-C", str(dest_dir), *SAFE_GIT_CONFIG, "checkout", "--detach", "--force", "FETCH_HEAD"])
        head_sha = _run_git("git rev-parse HEAD", ["git", "-C", str(dest_dir), *SAFE_GIT_CONFIG, "rev-parse", "--verify", "HEAD"], 30).strip()
        if head_sha != commit_sha:
            raise RuntimeError(f"Checked-out HEAD ({head_sha!r}) != expected commit_sha ({commit_sha!r})")
    return dest_dir


def _has_linked_component_under(target: Path, root: Path) -> bool:
    cur = target
    while cur != root and cur.parent != cur:
        if _is_path_component_linked(cur):
            return True
        cur = cur.parent
    return False


def _is_valid_statement_relpath(raw: str) -> bool:
    if not raw or len(raw) > 200 or raw != raw.strip() or "\\" in raw or raw.startswith("/") or "//" in raw or WINDOWS_DRIVE_RE.match(raw) or not raw.endswith(".lean"):
        return False
    if any(ord(ch) < 0x20 or ord(ch) >= 0x7F for ch in raw):
        return False
    parts = raw.split("/")
    return not any(p in ("", ".", "..") or p in IGNORED_LEAN_DIRS for p in parts) and parts[0].lower() != "scripts"


def verify_remote_lean_checkout(
    record: dict[str, Any], checkout_dir: Path, *, file_label: str = "."
) -> tuple[bool, dict[str, Any], list[dict[str, Any]]]:
    """Run static `check_lean_repo` on checked-out commit and cross-check every declared metric."""
    findings: list[dict[str, Any]] = []
    ver = record.get("verification") if isinstance(record.get("verification"), dict) else {}
    dm = ver.get("metrics") if isinstance(ver.get("metrics"), dict) else {}
    lean_report = check_lean_repo(checkout_dir, allow_meta_scripts=(dm.get("allow_meta_scripts") is True))
    am = dict(lean_report.get("metrics") or {})
    a_sorry, a_files, a_lines = int(am.get("sorry_count", 0)), int(am.get("lean_files", 0)), int(am.get("lean_lines", 0))
    a_ax, a_nd, a_tc = int(am.get("custom_axiom_count", 0)), int(am.get("native_decide_count", 0)), lean_report.get("toolchain")

    if not lean_report.get("ok"):
        errs = [f"{e.get('code')}@{e.get('file')}:{e.get('line')}" for e in (lean_report.get("findings") or []) if e.get("severity") == "error"]
        findings.append(_err("remote_lean_check_failed", f"Remote static `check lean` failed: {'; '.join(errs[:5]) or lean_report.get('error')}", file_label))
    if a_sorry != 0:
        findings.append(_err("remote_sorry_detected", f"Remote repository contains non-zero sorry_count={a_sorry} outside *Challenge.lean", file_label))
    for mkey, actual, code in (("sorry_count", a_sorry, "remote_sorry_mismatch"), ("lean_files", a_files, "remote_lean_files_mismatch"), ("lean_lines", a_lines, "remote_lean_lines_mismatch"), ("custom_axioms", a_ax, "remote_custom_axiom_mismatch"), ("native_decide_count", a_nd, "remote_native_decide_mismatch")):
        if mkey in dm and (isinstance(dm[mkey], bool) or dm[mkey] != actual):
            findings.append(_err(code, f"Declared {mkey}={dm[mkey]!r} != measured {mkey}={actual}", file_label))
    if a_ax != 0:
        findings.append(_err("remote_custom_axiom_detected", f"Remote repository declares {a_ax} custom axiom(s)", file_label))
    if a_nd != 0:
        findings.append(_err("remote_native_decide_detected", f"Remote repository uses native_decide ({a_nd})", file_label))

    decl_tc = ver.get("toolchain")
    if isinstance(decl_tc, str) and decl_tc.strip():
        if not a_tc:
            findings.append(_err("remote_toolchain_missing", f"Record declares toolchain {decl_tc!r} but repo lacks lean-toolchain", file_label))
        elif a_tc.strip() != decl_tc.strip():
            findings.append(_err("remote_toolchain_mismatch", f"Declared toolchain {decl_tc!r} != checked-out {a_tc!r}", file_label))

    measured_tc_sha: str | None = None
    decl_tc_sha = ver.get("toolchain_sha256")
    if decl_tc_sha is not None:
        if not isinstance(decl_tc_sha, str) or not _HEX64_RE.fullmatch(decl_tc_sha) or decl_tc_sha == _ZERO_SHA256:
            findings.append(_err("remote_toolchain_sha256_mismatch", f"Declared toolchain_sha256={decl_tc_sha!r} is not a valid lowercase non-zero 64-hex SHA-256", file_label))
        else:
            tc_binding, tc_errs = compute_toolchain_binding(checkout_dir, a_tc)
            measured_tc_sha = tc_binding.get("toolchain_sha256")
            if tc_errs:
                findings.append(_err("remote_toolchain_binding_error", f"Remote toolchain binding failed: {tc_errs[0].get('message')}", file_label))
            elif measured_tc_sha != decl_tc_sha:
                findings.append(_err("remote_toolchain_sha256_mismatch", f"Declared toolchain_sha256={decl_tc_sha!r} != measured {measured_tc_sha!r}", file_label))

    det_lic = detect_osi_license(checkout_dir)
    decl_lic = str(record.get("license") or "").strip()
    if det_lic is None:
        findings.append(_err("remote_license_missing", "No OSI-approved LICENSE/COPYING file detected in checked-out repo", file_label))
    elif not licenses_compatible(det_lic, decl_lic):
        findings.append(_err("remote_license_mismatch", f"Declared license {decl_lic!r} != detected OSI LICENSE {det_lic!r}", file_label))

    stmt_rel = (record.get("repository") or {}).get("statement_path") if isinstance(record.get("repository"), dict) else None
    if isinstance(stmt_rel, str) and stmt_rel.strip():
        if not _is_valid_statement_relpath(stmt_rel):
            findings.append(_err("remote_statement_path_invalid", f"Declared statement_path {stmt_rel!r} is not a safe non-script repo-relative .lean path", file_label))
        else:
            sp = checkout_dir / stmt_rel
            try:
                is_reg = stat.S_ISREG(os.lstat(sp).st_mode)
            except OSError:
                is_reg = False
            if _has_linked_component_under(sp, checkout_dir) or not is_within_root(sp, checkout_dir) or not is_reg:
                findings.append(_err("remote_statement_path_missing", f"Declared statement_path {stmt_rel!r} not found safely inside commit", file_label))

    measured = {"lean_files": a_files, "lean_lines": a_lines, "sorry_count": a_sorry, "custom_axiom_count": a_ax, "native_decide_count": a_nd, "toolchain": a_tc, "toolchain_sha256": measured_tc_sha, "detected_license": det_lic}
    return len(findings) == 0, measured, findings


def _validate_allowed_gh_url(url: str) -> str:
    if not isinstance(url, str) or not url or "\\" in url or any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in url):
        raise ValueError(f"Disallowed characters in GitHub URL: {url!r}")
    try:
        p = urlparse(url)
        host, port = (p.hostname or "").lower(), p.port
    except ValueError as exc:
        raise ValueError(f"Invalid GitHub URL: {url!r}") from exc
    if p.scheme != "https" or host not in _ALLOWED_GH_HOSTS or port not in (None, 443) or p.username is not None or p.password is not None or "@" in p.netloc:
        raise ValueError(f"Disallowed GitHub attestation URL/host: {host!r}")
    return host


class _SafeGitHubRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: urllib.request.Request, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> urllib.request.Request | None:
        try:
            host = _validate_allowed_gh_url(newurl)
        except ValueError as exc:
            raise urllib.error.URLError(str(exc)) from exc
        new_req = super().redirect_request(req, fp, code, msg, headers, newurl)
        if new_req is not None and host != "api.github.com":
            for hdr_map in (new_req.headers, new_req.unredirected_hdrs):
                for k in [hk for hk in hdr_map if hk.lower() == "authorization"]:
                    del hdr_map[k]
        return new_req


def _fetch_github_bytes(url: str, headers: dict[str, str], timeout_sec: int) -> bytes:
    host = _validate_allowed_gh_url(url)
    safe_hdrs = {k: v for k, v in headers.items() if host == "api.github.com" or k.lower() != "authorization"}
    with urllib.request.build_opener(_SafeGitHubRedirect()).open(urllib.request.Request(url, headers=safe_hdrs), timeout=timeout_sec) as resp:
        raw = resp.read(MAX_ATTESTATION_BUNDLE_BYTES + 1)
    if len(raw) > MAX_ATTESTATION_BUNDLE_BYTES:
        raise ValueError(f"Attestation response exceeds {MAX_ATTESTATION_BUNDLE_BYTES} bytes limit")
    return bytes(raw)


def _verify_receipt_with_gh(
    receipt_path: Path, ver: dict[str, Any], gh_repo: str, norm_url: str, commit_sha: str,
    token: str | None, exec_gh: CmdRunner, timeout_sec: int, file_label: str,
) -> tuple[str | None, list[dict[str, Any]]]:
    att_url, signer_wf = str(ver["attestation_url"]), str(ver["signer_workflow"])
    try:
        rinfo = load_and_validate_tier2_receipt(receipt_path, expected_commit_sha=commit_sha, repo_url=norm_url, attestation_url=att_url, signer_workflow=signer_wf)
    except Exception as exc:
        return None, [_err("oidc_receipt_invalid", f"Supplied Tier 2 receipt invalid: {exc}", file_label)]
    if rinfo["toolchain_sha256"] != ver["toolchain_sha256"]:
        return None, [_err("oidc_toolchain_sha_mismatch", "Receipt toolchain_sha256 != record verification.toolchain_sha256", file_label)]
    if rinfo["bound_receipt_digest_sha256"] != ver["bound_receipt_digest_sha256"]:
        return None, [_err("oidc_bound_digest_mismatch", "Receipt bound_receipt_digest_sha256 != record verification.bound_receipt_digest_sha256", file_label)]
    subj = rinfo["receipt_file_sha256"]
    gh_env = dict(os.environ)
    if token is not None:
        gh_env["GH_TOKEN"] = token if token else gh_env.pop("GH_TOKEN", "")
        if not token:
            gh_env.pop("GH_TOKEN", None)
    argv = ["gh", "attestation", "verify", str(Path(receipt_path).resolve()), "--repo", gh_repo, "--signer-workflow", signer_wf, "--cert-oidc-issuer", _GH_ISSUER, "--predicate-type", _SLSA_V1, "--deny-self-hosted-runners", "--format", "json"]
    try:
        proc = exec_gh(argv, None, gh_env, timeout_sec)
    except (OSError, subprocess.SubprocessError) as exc:
        return None, [_err("oidc_gh_verify_error", f"`gh attestation verify` execution failed: {exc}", file_label)]
    if proc.returncode != 0:
        return None, [_err("oidc_gh_verify_failed", f"`gh attestation verify --deny-self-hosted-runners` failed ({proc.returncode}): {(proc.stderr or proc.stdout).strip()[:240]}", file_label)]
    try:
        entries = json.loads(proc.stdout)
    except Exception as exc:
        return None, [_err("oidc_gh_json_invalid", f"`gh attestation verify` invalid JSON: {exc}", file_label)]
    if not isinstance(entries, list) or not entries:
        return None, [_err("oidc_gh_empty_result", "`gh attestation verify` returned no verified attestations", file_label)]
    for entry in entries:
        vr = entry.get("verificationResult") if isinstance(entry, dict) else None
        sig = vr.get("signature") if isinstance(vr, dict) else None
        cert, stmt = sig.get("certificate") if isinstance(sig, dict) else None, vr.get("statement") if isinstance(vr, dict) else None
        if not isinstance(cert, dict) or not isinstance(stmt, dict):
            continue
        subjs = [str(d.get("sha256") or "").lower() for s in (stmt.get("subject") if isinstance(stmt.get("subject"), list) else []) if isinstance(s, dict) and isinstance(d := s.get("digest"), dict)]
        if (
            str(cert.get("issuer") or "") == _GH_ISSUER and stmt.get("_type") in (None, "https://in-toto.io/Statement/v1")
            and stmt.get("predicateType") == _SLSA_V1 and str(cert.get("runnerEnvironment") or "").lower() == "github-hosted"
            and str(cert.get("sourceRepositoryDigest") or "").lower() == commit_sha
            and str(cert.get("sourceRepositoryURI") or "").lower() == f"https://github.com/{gh_repo}".lower()
            and _workflow_uri_matches(cert.get("buildSignerURI"), signer_wf) and subj in subjs
        ):
            return subj, []
    return None, [_err("oidc_gh_claim_mismatch", "`gh attestation verify` claims did not match issuer/predicateType/repo/commit_sha/signer_workflow/github-hosted/receipt_file_sha256", file_label)]


def verify_remote_oidc_attestation(
    record: dict[str, Any], *, receipt_path: Path | None = None, github_token: str | None = None,
    http_fetch: HttpFetcher | None = None, gh_runner: CmdRunner | None = None, timeout_sec: int = 60, file_label: str = ".",
) -> tuple[bool, str, dict[str, Any], list[dict[str, Any]]]:
    """Trustlessly cross-verify GitHub OIDC attestation claims when `checks.oidc_attested == True`."""
    ver = record.get("verification") if isinstance(record.get("verification"), dict) else {}
    checks = ver.get("checks") if isinstance(ver.get("checks"), dict) else {}
    if checks.get("oidc_attested") is not True:
        return True, "not_applicable", {}, []

    missing = [k for k in OIDC_ANCHOR_FIELDS if not ver.get(k)]
    if missing:
        return False, "fail", {}, [_err("oidc_4tuple_incomplete", f"oidc_attested=true requires complete 4-tuple; missing: {missing}", file_label)]
    tier = ver.get("tier_reached")
    if not (isinstance(tier, int) and not isinstance(tier, bool) and tier >= 2) or checks.get("kernel_check") != "pass":
        return False, "fail", {}, [_err("oidc_tier_precondition_failed", "oidc_attested=true requires tier_reached >= 2 and kernel_check == 'pass'", file_label)]

    repo_obj = record.get("repository") if isinstance(record.get("repository"), dict) else {}
    raw_commit_sha = repo_obj.get("commit_sha")
    if not isinstance(raw_commit_sha, str) or not COMMIT_SHA_RE.fullmatch(raw_commit_sha) or raw_commit_sha == ZERO_COMMIT_SHA:
        return False, "fail", {}, [_err("oidc_invalid_commit_sha", f"Invalid, uppercase, or all-zero 40-hex commit_sha: {raw_commit_sha!r}", file_label)]
    commit_sha = raw_commit_sha
    try:
        norm_url = normalize_registry_repository_url(repo_obj.get("url"))
    except ValueError as exc:
        return False, "fail", {}, [_err("oidc_invalid_repo_url", str(exc), file_label)]

    gh_repo = _extract_github_owner_repo(norm_url)
    att_url, signer_wf, tc_sha, bd_sha = ver.get("attestation_url"), ver.get("signer_workflow"), ver.get("toolchain_sha256"), ver.get("bound_receipt_digest_sha256")
    if not all(isinstance(v, str) for v in (att_url, signer_wf, tc_sha, bd_sha)) or len(att_url) > 240 or not (25 <= len(signer_wf) <= 260):
        return False, "fail", {}, [_err("oidc_anchor_format_invalid", "Invalid type or length for OIDC 4-tuple fields (attestation_url <=240, signer_workflow 25..260)", file_label)]
    rec_bundle_sha = str(record.get("bundle_sha256") or "").lower()
    if any("\n" in s or "\r" in s for s in (tc_sha, bd_sha)) or not _HEX64_RE.fullmatch(tc_sha) or tc_sha == _ZERO_SHA256 or not _HEX64_RE.fullmatch(bd_sha) or bd_sha == _ZERO_SHA256 or (rec_bundle_sha and bd_sha == rec_bundle_sha):
        return False, "fail", {}, [_err("oidc_anchor_format_invalid", "Invalid, all-zero, or self-referential toolchain_sha256 / bound_receipt_digest_sha256", file_label)]
    bad_ctrl = any(ch in s for s in (att_url, signer_wf) for ch in ("\n", "\r")) or ".." in att_url or ".." in signer_wf
    m_att = None if bad_ctrl else _OIDC_ATTESTATION_URL_RE.fullmatch(att_url)
    m_sw = None if bad_ctrl else _OIDC_SIGNER_WORKFLOW_RE.fullmatch(signer_wf)
    if gh_repo is None or m_att is None or m_sw is None or not _is_valid_gh_owner(m_att.group(1)) or not _is_valid_gh_owner(m_sw.group(1)):
        return False, "fail", {}, [_err("oidc_anchor_format_invalid", "Malformed GitHub repository.url, attestation_url, or signer_workflow", file_label)]
    if f"{m_att.group(1)}/{m_att.group(2)}".lower() != gh_repo.lower() or f"{m_sw.group(1)}/{m_sw.group(2)}".lower() != gh_repo.lower():
        return False, "fail", {}, [_err("oidc_repo_mismatch", f"OIDC anchor repos do not match repository.url ({gh_repo!r})", file_label)]

    token = github_token if github_token is not None else (os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or "")
    fetcher, exec_gh = http_fetch or _fetch_github_bytes, gh_runner or _default_runner
    expected_subj: str | None = None
    gh_verified = False
    if receipt_path is not None:
        expected_subj, gh_errs = _verify_receipt_with_gh(receipt_path, ver, gh_repo, norm_url, commit_sha, github_token if github_token is not None else (token or None), exec_gh, timeout_sec, file_label)
        if gh_errs:
            return False, "fail", {}, gh_errs
        gh_verified = True

    ua = f"VeriCrate-PR-Verifier/{__version__} ({ENGINE_VERSION})"
    try:
        bundle = json.loads(fetcher(f"{att_url}/download", {"User-Agent": ua, "Accept": "application/json"}, timeout_sec).decode("utf-8"))
    except Exception as exc:
        return False, "fail", {}, [_err("oidc_bundle_fetch_failed", f"Failed to fetch Sigstore bundle from {att_url}/download: {exc}", file_label)]
    if not isinstance(bundle, dict) or not str(bundle.get("mediaType") or "").startswith("application/vnd.dev.sigstore.bundle."):
        return False, "fail", {}, [_err("oidc_bundle_invalid", "Attestation payload is not a valid Sigstore bundle", file_label)]

    vm = bundle.get("verificationMaterial") if isinstance(bundle.get("verificationMaterial"), dict) else {}
    dsse = bundle.get("dsseEnvelope") if isinstance(bundle.get("dsseEnvelope"), dict) else {}
    cert_b64 = _extract_bundle_leaf_cert_b64(vm)
    if not isinstance(cert_b64, str) or not _has_valid_sigstore_proof(vm):
        return False, "fail", {}, [_err("oidc_bundle_missing_material", "Sigstore bundle missing Fulcio leaf cert or transparency/timestamp proof", file_label)]
    try:
        cc = parse_fulcio_cert_der(base64.b64decode(cert_b64, validate=True))
    except Exception as exc:
        return False, "fail", {}, [_err("oidc_cert_parse_failed", f"Failed to parse Fulcio X.509 cert DER: {exc}", file_label)]
    if not verify_dsse_ecdsa_p256(dsse, cc["pubkey_xy"]):
        return False, "fail", {}, [_err("oidc_dsse_signature_invalid", "Sigstore DSSE ECDSA P-256 signature verification failed", file_label)]

    findings: list[dict[str, Any]] = []
    if cc.get("issuer_v2") != _GH_ISSUER:
        findings.append(_err("oidc_issuer_mismatch", f"Fulcio issuer {cc.get('issuer_v2')!r} != {_GH_ISSUER!r}", file_label))
    if (cc.get("runner_environment") or "").lower() != "github-hosted":
        findings.append(_err("oidc_self_hosted_rejected", f"Disallowed runner_environment {cc.get('runner_environment')!r} (github-hosted required)", file_label))
    if (cc.get("source_repository_uri") or "").lower() != f"https://github.com/{gh_repo}".lower():
        findings.append(_err("oidc_cert_repo_mismatch", f"Fulcio source_repository_uri {cc.get('source_repository_uri')!r} != https://github.com/{gh_repo}", file_label))
    if (cc.get("source_repository_digest") or "").lower() != commit_sha:
        findings.append(_err("oidc_cert_commit_mismatch", f"Fulcio source_repository_digest {cc.get('source_repository_digest')!r} != {commit_sha!r}", file_label))
    if not _workflow_uri_matches(cc.get("build_signer_uri"), signer_wf):
        findings.append(_err("oidc_cert_workflow_mismatch", f"Fulcio build_signer_uri {cc.get('build_signer_uri')!r} != {signer_wf!r}", file_label))

    if dsse.get("payloadType") != "application/vnd.in-toto+json":
        return False, "fail", {}, findings + [_err("oidc_payload_type_invalid", f"Unexpected DSSE payloadType {dsse.get('payloadType')!r}", file_label)]
    try:
        stmt = json.loads(base64.b64decode(dsse["payload"], validate=True).decode("utf-8"))
    except Exception as exc:
        return False, "fail", {}, findings + [_err("oidc_statement_invalid", f"Invalid in-toto statement: {exc}", file_label)]
    if not isinstance(stmt, dict) or stmt.get("_type") != "https://in-toto.io/Statement/v1" or stmt.get("predicateType") != _SLSA_V1:
        return False, "fail", {}, findings + [_err("oidc_predicate_invalid", "Expected SLSA v1 in-toto provenance statement", file_label)]

    raw_subjs = stmt.get("subject") if isinstance(stmt.get("subject"), list) else []
    subj_shas = [d["sha256"].lower() for s in raw_subjs if isinstance(s, dict) and isinstance(d := s.get("digest"), dict) and isinstance(d.get("sha256"), str) and _HEX64_RE.fullmatch(d["sha256"].lower()) and d["sha256"].lower() != _ZERO_SHA256]
    if not subj_shas:
        return False, "fail", {}, findings + [_err("oidc_subject_digest_invalid", f"Invalid or empty SLSA subject sha256 list: {raw_subjs!r}", file_label)]
    if rec_bundle_sha and rec_bundle_sha in subj_shas:
        findings.append(_err("oidc_subject_self_ref", "SLSA subject sha256 must not equal registry record bundle_sha256", file_label))
    if expected_subj is not None and expected_subj not in subj_shas:
        findings.append(_err("oidc_subject_receipt_mismatch", f"Attestation SLSA subjects ({subj_shas}) do not contain receipt_file_sha256 ({expected_subj})", file_label))
    subj_sha = expected_subj if expected_subj is not None else subj_shas[0]

    pred = stmt.get("predicate") if isinstance(stmt.get("predicate"), dict) else {}
    bd = pred.get("buildDefinition") if isinstance(pred.get("buildDefinition"), dict) else {}
    ep = bd.get("externalParameters") if isinstance(bd.get("externalParameters"), dict) else {}
    wf = ep.get("workflow") if isinstance(ep.get("workflow"), dict) else {}
    exp_wf_path = ".github/workflows/" + signer_wf.split("/.github/workflows/", 1)[1]
    if str(wf.get("repository") or "").lower() != f"https://github.com/{gh_repo}".lower() or wf.get("path") != exp_wf_path:
        findings.append(_err("oidc_slsa_workflow_mismatch", f"SLSA workflow {wf!r} does not match signer_workflow {signer_wf!r}", file_label))
    deps = bd.get("resolvedDependencies") if isinstance(bd.get("resolvedDependencies"), list) else []
    repo_dep_prefix = f"git+https://github.com/{gh_repo}".lower()
    if not any(isinstance(d, dict) and isinstance(d.get("digest"), dict) and str(d.get("uri") or "").lower().split("@", 1)[0] == repo_dep_prefix and str(d["digest"].get("gitCommit") or d["digest"].get("sha1") or "").lower() == commit_sha for d in deps):
        findings.append(_err("oidc_slsa_commit_mismatch", f"SLSA resolvedDependencies does not bind {gh_repo}@{commit_sha}", file_label))
    if findings:
        return False, "fail", {"slsa_subject_sha256": subj_sha}, findings

    owner, repo = gh_repo.split("/", 1)
    api_url = f"https://api.github.com/repos/{owner}/{repo}/attestations/sha256:{subj_sha}?predicate_type={quote(_SLSA_V1, safe='')}&per_page=100"
    api_hdrs = {"User-Agent": ua, "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"}
    if token:
        api_hdrs["Authorization"] = f"Bearer {token}"
    try:
        api_data = json.loads(fetcher(api_url, api_hdrs, timeout_sec).decode("utf-8"))
    except Exception as exc:
        return False, "fail", {"slsa_subject_sha256": subj_sha}, [_err("oidc_api_query_failed", f"GitHub Attestations API failed: {exc}", file_label)]
    atts = api_data.get("attestations") if isinstance(api_data, dict) else None
    if not isinstance(atts, list) or not atts:
        return False, "fail", {"slsa_subject_sha256": subj_sha}, [_err("oidc_api_not_found", f"GitHub Attestations API returned 0 attestations for {gh_repo} sha256:{subj_sha}", file_label)]
    api_matched, url_fetches = False, 0
    for a in atts:
        if not isinstance(a, dict):
            continue
        b = a.get("bundle")
        if not isinstance(b, dict) and isinstance(a.get("bundle_url"), str) and a["bundle_url"].strip() and url_fetches < MAX_BUNDLE_URL_FETCHES:
            url_fetches += 1
            b_url = a["bundle_url"].strip()
            try:
                _validate_allowed_gh_url(b_url)
                b = json.loads(fetcher(b_url, {"User-Agent": ua, "Accept": "application/json"}, timeout_sec).decode("utf-8"))
            except Exception:
                b = None
        if isinstance(b, dict) and b.get("dsseEnvelope") == dsse and _extract_bundle_leaf_cert_b64(b.get("verificationMaterial")) == cert_b64:
            api_matched = True
            break
    if not api_matched:
        return False, "fail", {"slsa_subject_sha256": subj_sha}, [_err("oidc_api_bundle_mismatch", "Downloaded attestation bundle does not match GitHub Attestations API index", file_label)]

    binding_mode = "receipt_bound" if gh_verified else "provenance_only"
    return True, "pass", {"slsa_subject_sha256": subj_sha, "bound_receipt_digest_sha256": ver["bound_receipt_digest_sha256"], "runner_environment": "github-hosted", "gh_cli_verified": gh_verified, "binding_mode": binding_mode}, []


def _is_false_if(val: Any) -> bool:
    return val is False or (isinstance(val, str) and val.strip().lower().removeprefix("${{").removesuffix("}}").strip() in ("false", "0", "!true"))


def _if_bypasses_success(val: Any) -> bool:
    return isinstance(val, str) and bool(re.search(r"\b(?:always|failure)\s*\(", val, re.IGNORECASE))


def _is_truthy_coe(val: Any) -> bool:
    return val is True or (isinstance(val, str) and val.strip().lower().removeprefix("${{").removesuffix("}}").strip() == "true")


def _step_invokes_vericrate_tier2(step: dict[str, Any], owner_repo: str) -> bool:
    uses_s = str(step.get("uses") or "").strip()
    if uses_s and (_WF_VC_USES_RE.fullmatch(uses_s) or (uses_s == "./" and owner_repo.lower() == "kpcpark/vericrate")):
        w = step.get("with")
        if not isinstance(w, dict) or str(w.get("mode") or "").strip() != "lean-kernel":
            return False
        foe = w.get("fail-on-error", True)
        return foe is not False and str(foe).strip().lower() != "false"
    run_s = step.get("run")
    if isinstance(run_s, str):
        for raw_ln in run_s.splitlines():
            ln = re.sub(r"(?:^|\s)#.*$", "", raw_ln).strip()
            if ln and not re.search(r"\|\|\s*(?:true|:)\b", ln):
                if any(_WF_CLI_CMD_RE.match(seg.strip()) for seg in re.split(r"&&|;", ln)):
                    return True
    return False


def _verify_signer_workflow_in_checkout(record: dict[str, Any], checkout_dir: Path, *, file_label: str = ".") -> list[dict[str, Any]]:
    """Verify declared signer_workflow file exists safely and structurally runs VeriCrate lean-kernel before attestation in one job."""
    ver = record.get("verification") if isinstance(record.get("verification"), dict) else {}
    if not (isinstance(ver.get("checks"), dict) and ver["checks"].get("oidc_attested") is True):
        return []
    signer_wf = ver.get("signer_workflow")
    m_sw = _OIDC_SIGNER_WORKFLOW_RE.fullmatch(signer_wf) if (isinstance(signer_wf, str) and 25 <= len(signer_wf) <= 260 and "\n" not in signer_wf and "\r" not in signer_wf and ".." not in signer_wf) else None
    if m_sw is None:
        return []
    owner_repo, rel_wf = f"{m_sw.group(1)}/{m_sw.group(2)}", ".github/workflows/" + signer_wf.split("/.github/workflows/", 1)[1]
    wf_path = checkout_dir / rel_wf
    try:
        st = os.lstat(wf_path)
    except OSError:
        st = None
    if st is None or not stat.S_ISREG(st.st_mode) or _has_linked_component_under(wf_path, checkout_dir) or not is_within_root(wf_path, checkout_dir):
        return [_err("remote_signer_workflow_missing", f"Declared signer_workflow file {rel_wf!r} not found safely inside checked-out commit", file_label)]
    if st.st_size > MAX_WORKFLOW_FILE_BYTES:
        return [_err("remote_signer_workflow_unverified", f"Declared signer_workflow file {rel_wf!r} exceeds {MAX_WORKFLOW_FILE_BYTES} bytes", file_label)]
    try:
        wf_doc = parse_yaml_lite(wf_path.read_text(encoding="utf-8-sig", errors="replace"), reject_duplicate_keys=False)
    except Exception as exc:
        return [_err("remote_signer_workflow_unverified", f"Failed to parse signer_workflow YAML {rel_wf!r}: {exc}", file_label)]
    jobs = wf_doc.get("jobs") if isinstance(wf_doc, dict) else None
    for job in (jobs.values() if isinstance(jobs, dict) else ()):
        if not isinstance(job, dict) or _is_false_if(job.get("if")) or not isinstance(job.get("steps"), list):
            continue
        vc_idx: int | None = None
        for idx, stp in enumerate(job["steps"]):
            if not isinstance(stp, dict) or _is_false_if(stp.get("if")):
                continue
            if vc_idx is None and not _is_truthy_coe(stp.get("continue-on-error")) and _step_invokes_vericrate_tier2(stp, owner_repo):
                vc_idx = idx
            elif vc_idx is not None and not _if_bypasses_success(stp.get("if")) and _WF_ATTEST_USES_RE.fullmatch(str(stp.get("uses") or "").strip()):
                return []
    return [_err("remote_signer_workflow_unverified", f"Declared signer_workflow {rel_wf!r} must run VeriCrate Tier 2 `lean-kernel` (fail-on-error enabled) before `actions/attest-build-provenance@` in the same active job", file_label)]


def _check_receipt_vs_checkout(
    rinfo: dict[str, Any], ver: dict[str, Any], checked_dir: Path, measured: dict[str, Any], file_label: str
) -> list[dict[str, Any]]:
    errs: list[dict[str, Any]] = []
    tc_binding, tc_errs = compute_toolchain_binding(checked_dir, measured.get("toolchain"))
    if tc_errs:
        errs.append(_err("remote_toolchain_binding_error", f"Remote toolchain binding failed: {tc_errs[0].get('message')}", file_label))
    elif tc_binding.get("toolchain_sha256") != rinfo["toolchain_sha256"]:
        errs.append(_err("remote_receipt_toolchain_mismatch", f"Receipt toolchain_sha256 ({rinfo['toolchain_sha256']!r}) != checked-out repo ({tc_binding.get('toolchain_sha256')!r})", file_label))
    if rinfo.get("toolchain") and measured.get("toolchain") and rinfo["toolchain"].strip() != str(measured["toolchain"]).strip():
        errs.append(_err("remote_receipt_toolchain_mismatch", f"Receipt toolchain ({rinfo['toolchain']!r}) != checked-out ({measured['toolchain']!r})", file_label))
    rm = rinfo.get("metrics") or {}
    for mk in ("lean_files", "lean_lines"):
        if mk in rm and rm[mk] is not None and mk in measured and rm[mk] != measured[mk]:
            errs.append(_err(f"remote_receipt_{mk}_mismatch", f"Receipt {mk}={rm[mk]} != checked-out {measured[mk]}", file_label))
    if ver.get("toolchain_sha256") and rinfo["toolchain_sha256"] != ver.get("toolchain_sha256"):
        errs.append(_err("remote_receipt_toolchain_mismatch", "Receipt toolchain_sha256 != record verification.toolchain_sha256", file_label))
    if ver.get("bound_receipt_digest_sha256") and rinfo["bound_receipt_digest_sha256"] != ver.get("bound_receipt_digest_sha256"):
        errs.append(_err("remote_receipt_digest_mismatch", "Receipt bound_receipt_digest_sha256 != record verification.bound_receipt_digest_sha256", file_label))
    return errs


def verify_remote_registry_record(
    record: dict[str, Any], *, file_label: str = ".", checkout_dir: Path | None = None,
    receipt_path: Path | None = None, github_token: str | None = None,
    git_runner: CmdRunner | None = None, http_fetch: HttpFetcher | None = None,
    gh_runner: CmdRunner | None = None, timeout_sec: int = 120,
) -> dict[str, Any]:
    """Run safe shallow remote static `check lean` + trustless GitHub OIDC attestation verification."""
    findings: list[dict[str, Any]] = []
    repo_obj = record.get("repository") if isinstance(record.get("repository"), dict) else {}
    ver = record.get("verification") if isinstance(record.get("verification"), dict) else {}
    ver_checks = ver.get("checks") if isinstance(ver.get("checks"), dict) else {}
    measured: dict[str, Any] = {}
    remote_lean_ok, checkout_ok = False, False
    signer_wf_findings: list[dict[str, Any]] = []
    tier_val = ver.get("tier_reached")
    claims_tier2 = (isinstance(tier_val, int) and not isinstance(tier_val, bool) and tier_val >= 2) or (ver_checks.get("kernel_check") == "pass")

    def _audit_dir(checked_dir: Path) -> None:
        nonlocal remote_lean_ok, checkout_ok, measured, signer_wf_findings
        checkout_ok = True
        remote_lean_ok, measured, lf = verify_remote_lean_checkout(record, checked_dir, file_label=file_label)
        findings.extend(lf)
        signer_wf_findings = _verify_signer_workflow_in_checkout(record, checked_dir, file_label=file_label)
        findings.extend(signer_wf_findings)
        if receipt_path is not None:
            try:
                rinfo = load_and_validate_tier2_receipt(
                    receipt_path, expected_commit_sha=str(repo_obj.get("commit_sha") or ""),
                    repo_url=str(repo_obj.get("url") or ""),
                    attestation_url=ver.get("attestation_url") if ver_checks.get("oidc_attested") is True else None,
                    signer_workflow=ver.get("signer_workflow") if ver_checks.get("oidc_attested") is True else None,
                )
            except Exception as exc:
                if ver_checks.get("oidc_attested") is not True:
                    findings.append(_err("remote_receipt_invalid", f"Supplied Tier 2 receipt invalid: {exc}", file_label))
            else:
                findings.extend(_check_receipt_vs_checkout(rinfo, ver, checked_dir, measured, file_label))

    if checkout_dir is not None:
        _audit_dir(checkout_dir)
    else:
        with tempfile.TemporaryDirectory(prefix="vericrate-remote-") as tmp:
            dest = Path(tmp) / "repo"
            try:
                safe_shallow_checkout(str(repo_obj.get("url") or ""), str(repo_obj.get("commit_sha") or ""), dest, runner=git_runner, timeout_sec=timeout_sec)
            except Exception as exc:
                findings.append(_err("remote_checkout_failed", f"Safe shallow checkout failed: {exc}", file_label))
            else:
                _audit_dir(dest)

    if claims_tier2 and ver_checks.get("oidc_attested") is not True and receipt_path is None:
        findings.append(_err("remote_unattested_tier2_rejected", "Unattested self-claimed Tier 2 / kernel_check='pass' without oidc_attested=true or --receipt-file is rejected in remote PR verification", file_label))
    if ver_checks.get("oidc_attested") is True and not checkout_ok:
        signer_wf_findings = [_err("remote_signer_workflow_unverified", "Cannot verify signer_workflow inside commit because safe shallow checkout failed", file_label)]
        findings.extend(signer_wf_findings)

    oidc_ok, oidc_status, oidc_meta, of = verify_remote_oidc_attestation(record, receipt_path=receipt_path, github_token=github_token, http_fetch=http_fetch, gh_runner=gh_runner, timeout_sec=min(timeout_sec, 60), file_label=file_label)
    findings.extend(of)
    if signer_wf_findings:
        oidc_ok, oidc_status = False, "fail"
    oidc_binding = ("receipt_bound" if oidc_meta.get("gh_cli_verified") else "provenance_only") if oidc_status == "pass" else ("not_applicable" if oidc_status == "not_applicable" else "unverified")
    return {"ok": remote_lean_ok and oidc_ok and not findings, "checks": {"remote_lean": "pass" if remote_lean_ok else "fail", "remote_oidc": oidc_status, "remote_oidc_binding": oidc_binding}, "measured": measured, "oidc": oidc_meta, "findings": findings}
