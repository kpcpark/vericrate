"""Maintainer-approved `$0/month` Issue -> automated verified `/registry` PR intake.

Security invariants:
- Runs ONLY on maintainer-approved `issues` (`intake-approved` label by OWNER/MEMBER/COLLABORATOR)
  or `workflow_dispatch`. Never runs on `pull_request_target` or unapproved issue creation.
- Reads issue bodies strictly via environment variables or files (zero shell interpolation).
- Performs safe shallow git checkout (hooks/fsmonitor/submodules disabled) and static `check lean`
  ONLY (never invokes `lake` or `lean` on untrusted repositories).
- Uses a temporary directory for `build-catalog --sync-fallbacks` so zero orphan files remain.
"""

from __future__ import annotations

import argparse
import contextlib
import json
import os
import re
import stat
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import quote

from . import ENGINE_VERSION, __version__
from .catalog_builder import build_catalog
from .init_cmd import _slugify, init_manifest
from .lean_common import IGNORED_LEAN_DIRS, WINDOWS_DRIVE_RE, find_hidden_or_control_char
from .pr_remote_verify import CmdRunner, HttpFetcher, _fetch_github_bytes, safe_shallow_checkout, verify_remote_registry_record
from .pr_verifier import verify_pr_submissions
from .registry_ingest import validate_osi_spdx
from .registry_record import (
    COMMIT_SHA_RE, ERR_RECORD_ALREADY_EXISTS, ERR_SYMLINK_REJECTED, SLUG_RE, ZERO_COMMIT_SHA,
    RegistryRecordError, _is_path_component_linked, _is_registry_path_linked, _is_valid_gh_owner,
    _OIDC_ATTESTATION_URL_RE, _OIDC_SIGNER_WORKFLOW_RE, normalize_registry_repository_url,
)

APPROVED_INTAKE_LABEL = "intake-approved"
ALLOWED_INTAKE_EVENTS: frozenset[str] = frozenset({"issues", "workflow_dispatch"})
ALLOWED_MAINTAINER_ASSOCIATIONS: frozenset[str] = frozenset({"OWNER", "MEMBER", "COLLABORATOR"})
ALLOWED_MAINTAINER_PERMS: frozenset[str] = frozenset({"admin", "write"})
ALLOWED_MAINTAINER_ROLES: frozenset[str] = frozenset({"admin", "maintain", "write"})
MAX_ISSUE_BODY_BYTES = 256 * 1024
MAX_EVENT_FILE_BYTES = 4 * 1024 * 1024

_SECTION_LINE_RE = re.compile(r"^###\s+(.+?)\s*$")
_FENCE_OPEN_RE = re.compile(r"^ {0,3}(`{3,}|~{3,})(.*)$")
_NO_RESPONSE_VALS: frozenset[str] = frozenset({"", "_no response_", "none", "n/a", "null"})
_ARXIV_ID_RE = re.compile(r"\b([0-9]{4}\.[0-9]{4,5}(?:v[0-9]+)?)\b")
_ZENODO_DOI_RE = re.compile(r"\b(10\.5281/zenodo\.[0-9]+)\b", re.IGNORECASE)
_PALOMAR_ID_RE = re.compile(r"\b(PALOMAR-[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{4,})\b")
_GH_LOGIN_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
_GH_REPO_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})/[A-Za-z0-9][A-Za-z0-9_.-]{0,99}$")


def _clean_field(raw: str | None) -> str | None:
    if raw is None:
        return None
    val = raw.strip()
    if val.lower() in _NO_RESPONSE_VALS:
        return None
    if len(val) >= 2 and val.startswith("`") and val.endswith("`") and "\n" not in val and "\r" not in val:
        val = val[1:-1].strip()
    return val if val.lower() not in _NO_RESPONSE_VALS else None


def _reject_hidden_unicode(val: str, field_name: str) -> str:
    bad = find_hidden_or_control_char(val, allow_whitespace=False, allow_leading_bom=False)
    if bad is not None:
        raise ValueError(f"Intake field {field_name!r} contains disallowed Unicode/control char U+{bad[1]:04X}")
    return val


def _single_line(raw: str, field_name: str) -> str:
    if "\n" in raw or "\r" in raw:
        raise ValueError(f"Intake field {field_name!r} must be a single line (fail-closed)")
    return _reject_hidden_unicode(raw.strip(), field_name)


def verify_intake_authorization(
    *,
    event_name: str,
    actor: str,
    label_name: str = "",
    actor_association: str | None = None,
    github_repository: str | None = None,
    github_token: str | None = None,
    http_fetch: HttpFetcher | None = None,
    timeout_sec: int = 30,
) -> dict[str, Any]:
    """Fail-closed maintainer trigger and permission gate for automated Issue -> PR intake."""
    ev = str(event_name or "").strip()
    if ev not in ALLOWED_INTAKE_EVENTS:
        raise PermissionError(
            f"Refusing intake trigger event {ev!r}: only {sorted(ALLOWED_INTAKE_EVENTS)} are permitted (pull_request_target is forbidden)"
        )

    act = str(actor or "").strip()
    if not act or not _GH_LOGIN_RE.fullmatch(act):
        raise PermissionError(f"Refusing intake with invalid or missing actor login: {act!r}")

    if ev == "issues":
        if str(label_name or "").strip() != APPROVED_INTAKE_LABEL:
            raise PermissionError(
                f"Refusing issues trigger with label {label_name!r}: only maintainer label {APPROVED_INTAKE_LABEL!r} is authorized"
            )

    if actor_association is not None:
        assoc = str(actor_association).strip().upper()
        if assoc not in ALLOWED_MAINTAINER_ASSOCIATIONS:
            raise PermissionError(
                f"Actor {act!r} with association {assoc!r} is not an authorized maintainer ({sorted(ALLOWED_MAINTAINER_ASSOCIATIONS)})"
            )
        return {"authorized": True, "event": ev, "actor": act, "verified_via": "actor_association", "association": assoc}

    # For both `issues` labeled and `workflow_dispatch`, verify actor permission via GitHub API (fail-closed)
    repo_slug = str(github_repository or "").strip()
    if not _GH_REPO_RE.fullmatch(repo_slug):
        raise PermissionError(f"Cannot verify maintainer permission: invalid github_repository {repo_slug!r}")
    token = str(github_token or "").strip()
    if not token:
        raise PermissionError(f"Cannot verify maintainer permission for {ev!r} without GH_TOKEN or actor_association (fail-closed)")

    owner, repo = repo_slug.split("/", 1)
    url = f"https://api.github.com/repos/{owner}/{repo}/collaborators/{quote(act, safe='')}/permission"
    headers = {
        "User-Agent": f"VeriCrate-Issue-Intake/{__version__} ({ENGINE_VERSION})",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "Authorization": f"Bearer {token}",
    }
    fetcher = http_fetch or _fetch_github_bytes
    try:
        payload = json.loads(fetcher(url, headers, timeout_sec).decode("utf-8"))
    except Exception as exc:
        raise PermissionError(f"Failed to verify maintainer permission for {act!r} via GitHub API (fail-closed): {exc}") from exc

    perm = str(payload.get("permission") or "").lower() if isinstance(payload, dict) else ""
    role = str(payload.get("role_name") or "").lower() if isinstance(payload, dict) else ""
    if perm not in ALLOWED_MAINTAINER_PERMS and role not in ALLOWED_MAINTAINER_ROLES:
        raise PermissionError(
            f"Actor {act!r} has repository permission={perm!r} / role={role!r} (maintainer write/maintain/admin required)"
        )
    return {"authorized": True, "event": ev, "actor": act, "verified_via": "github_collaborator_api", "permission": perm, "role_name": role}


def _parse_markdown_h3_sections(body: str) -> dict[str, str]:
    """Parse top-level Markdown `###` sections, ignoring fenced code blocks and rejecting duplicates."""
    sections: dict[str, str] = {}
    cur_heading: str | None = None
    cur_lines: list[str] = []
    fence_char: str | None = None
    fence_len = 0

    for line in body.splitlines():
        if fence_char is not None:
            close_m = re.match(rf"^ {{0,3}}{re.escape(fence_char)}{{{fence_len},}}\s*$", line)
            if close_m:
                fence_char, fence_len = None, 0
            if cur_heading is not None:
                cur_lines.append(line)
            continue

        open_m = _FENCE_OPEN_RE.match(line)
        if open_m:
            marker, info = open_m.group(1), open_m.group(2)
            if not (marker[0] == "`" and "`" in info):
                fence_char, fence_len = marker[0], len(marker)
                if cur_heading is not None:
                    cur_lines.append(line)
                continue

        h_m = _SECTION_LINE_RE.match(line)
        if h_m:
            if cur_heading is not None:
                sections[cur_heading] = "\n".join(cur_lines).strip()
            heading = h_m.group(1).strip().lower()
            if heading in sections:
                raise ValueError(f"Duplicate issue form heading {heading!r} (fail-closed)")
            cur_heading = heading
            cur_lines = []
        elif cur_heading is not None:
            cur_lines.append(line)

    if cur_heading is not None:
        sections[cur_heading] = "\n".join(cur_lines).strip()
    return sections


def parse_registry_issue_body(
    body: str, *, overridden_fields: frozenset[str] | set[str] = frozenset()
) -> dict[str, Any]:
    """Safely parse structured fields from a GitHub `[Registry Spec]` issue form body (fail-closed)."""
    if not isinstance(body, str) or not body.strip():
        raise ValueError("Issue body is empty")
    if len(body.encode("utf-8")) > MAX_ISSUE_BODY_BYTES:
        raise ValueError(f"Issue body exceeds maximum size ({MAX_ISSUE_BODY_BYTES} bytes)")

    overridden = frozenset(overridden_fields)
    sections = _parse_markdown_h3_sections(body)

    def _find_section(field_label: str, *needles: str) -> str | None:
        matched = [(h, val) for h, val in sections.items() if any(n in h for n in needles)]
        if len(matched) > 1:
            raise ValueError(f"Ambiguous duplicate issue form sections for {field_label!r}: {[h for h, _ in matched]} (fail-closed)")
        return _clean_field(matched[0][1]) if matched else None

    raw_url = _find_section("repo_url", "public github repository url", "repository url", "repo url")
    raw_sha = _find_section("commit_sha", "pinned commit sha", "commit sha")
    raw_slug = _find_section("slug", "registry slug", "slug")
    raw_lic = _find_section("license", "open-source license", "license")
    raw_stmt = _find_section("statement_path", "statement file path", "statement_path")
    raw_ext = _find_section("external_refs", "external archival", "external_refs", "archival")
    raw_att_url = _find_section("attestation_url", "attestation url", "attestation_url")
    raw_signer_wf = _find_section("signer_workflow", "signer workflow", "signer_workflow")

    repo_url: str | None = None
    if "repo_url" not in overridden:
        if not raw_url:
            raise ValueError("Issue body is missing required 'Public GitHub Repository URL' field")
        repo_url = normalize_registry_repository_url(_single_line(raw_url, "repo_url"))

    sha_token: str | None = None
    if "commit_sha" not in overridden:
        if not raw_sha:
            raise ValueError("Issue body is missing required 'Pinned Commit SHA (40-hex)' field")
        sha_line = _single_line(raw_sha, "commit_sha").lower()
        sha_cand = sha_line.split()[0] if sha_line.split() else ""
        if not COMMIT_SHA_RE.fullmatch(sha_cand) or sha_cand == ZERO_COMMIT_SHA:
            raise ValueError(f"Invalid 40-hex commit SHA in issue body: {raw_sha!r}")
        sha_token = sha_cand

    slug: str | None = None
    if "slug" not in overridden and raw_slug:
        cand_slug = _single_line(raw_slug, "slug").lower()
        if not SLUG_RE.fullmatch(cand_slug):
            raise ValueError(f"Invalid slug in issue body: {cand_slug!r}")
        slug = cand_slug

    lic: str | None = None
    if "license" not in overridden and raw_lic:
        lic = validate_osi_spdx(_single_line(raw_lic, "license"))

    stmt_path: str | None = None
    if "statement_path" not in overridden and raw_stmt:
        sp = _single_line(raw_stmt, "statement_path").replace("\\", "/")
        parts = [p for p in sp.split("/") if p]
        if (
            len(sp) > 200 or sp.startswith("/") or WINDOWS_DRIVE_RE.match(sp)
            or "." in parts or ".." in parts or any(p in IGNORED_LEAN_DIRS for p in parts)
            or (parts and parts[0].lower() == "scripts") or not sp.endswith(".lean")
        ):
            raise ValueError(f"Invalid statement_path in issue body (fail-closed): {raw_stmt!r}")
        stmt_path = sp

    ext_refs: dict[str, Any] = {}
    if raw_ext:
        arxiv_ids = list(dict.fromkeys(
            aid for ln in raw_ext.splitlines() if "arxiv" in ln.lower() for aid in _ARXIV_ID_RE.findall(ln) if len(aid) <= 40
        ))
        zdois = list(dict.fromkeys(f"10.5281/zenodo.{d.rsplit('.', 1)[1]}" for d in _ZENODO_DOI_RE.findall(raw_ext)))
        pids = _PALOMAR_ID_RE.findall(raw_ext)
        if arxiv_ids:
            ext_refs["arxiv_ids"] = arxiv_ids
        if zdois:
            ext_refs["zenodo_concept_doi"] = zdois[0]
        if len(zdois) > 1:
            ext_refs["zenodo_version_doi"] = zdois[1]
        if pids:
            ext_refs["palomar_id"] = pids[0]
            ext_refs["palomar_url"] = f"https://palomar-registry.org/entry.html?id={pids[0]}"

    att_url: str | None = None
    if "attestation_url" not in overridden and raw_att_url:
        cand_att = _single_line(raw_att_url, "attestation_url")
        m_att = _OIDC_ATTESTATION_URL_RE.fullmatch(cand_att) if len(cand_att) <= 240 and ".." not in cand_att else None
        if m_att is None or not _is_valid_gh_owner(m_att.group(1)):
            raise ValueError(f"Invalid attestation_url in issue body: {cand_att!r}")
        att_url = cand_att

    signer_wf: str | None = None
    if "signer_workflow" not in overridden and raw_signer_wf:
        cand_sw = _single_line(raw_signer_wf, "signer_workflow")
        m_sw = _OIDC_SIGNER_WORKFLOW_RE.fullmatch(cand_sw) if 25 <= len(cand_sw) <= 260 and ".." not in cand_sw else None
        if m_sw is None or not _is_valid_gh_owner(m_sw.group(1)):
            raise ValueError(f"Invalid signer_workflow in issue body: {cand_sw!r}")
        signer_wf = cand_sw

    if "attestation_url" not in overridden and "signer_workflow" not in overridden and bool(att_url) != bool(signer_wf):
        raise ValueError("Issue body must supply both attestation_url and signer_workflow together (fail-closed)")

    return {
        "repo_url": repo_url, "commit_sha": sha_token, "slug": slug, "license": lic,
        "statement_path": stmt_path, "external_refs": ext_refs or None,
        "attestation_url": att_url, "signer_workflow": signer_wf,
    }


def _fetch_issue_body(github_repository: str, issue_number: int, token: str, http_fetch: HttpFetcher | None) -> str:
    if not _GH_REPO_RE.fullmatch(github_repository) or issue_number <= 0:
        raise ValueError(f"Invalid repository ({github_repository!r}) or issue_number ({issue_number!r})")
    owner, repo = github_repository.split("/", 1)
    url = f"https://api.github.com/repos/{owner}/{repo}/issues/{issue_number}"
    headers = {
        "User-Agent": f"VeriCrate-Issue-Intake/{__version__} ({ENGINE_VERSION})",
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    fetcher = http_fetch or _fetch_github_bytes
    data = json.loads(fetcher(url, headers, 30).decode("utf-8"))
    if not isinstance(data, dict) or not isinstance(data.get("body"), str):
        raise ValueError(f"GitHub API did not return a text body for issue #{issue_number}")
    if "pull_request" in data:
        raise ValueError(f"GitHub #{issue_number} is a pull request, not a registry intake issue (fail-closed)")
    return data["body"]


def run_registry_issue_intake(
    repo_root: Path,
    *,
    event_name: str,
    actor: str,
    label_name: str = "",
    actor_association: str | None = None,
    github_repository: str | None = None,
    github_token: str | None = None,
    issue_number: int | None = None,
    issue_body: str | None = None,
    repo_url: str | None = None,
    commit_sha: str | None = None,
    slug: str | None = None,
    license_spdx: str | None = None,
    statement_path: str | None = None,
    receipt_path: Path | None = None,
    attestation_url: str | None = None,
    signer_workflow: str | None = None,
    allow_meta_scripts: bool = False,
    sync_fallbacks: bool = True,
    catalog_out_dir: Path | None = None,
    checkout_dir: Path | None = None,
    git_runner: CmdRunner | None = None,
    http_fetch: HttpFetcher | None = None,
    gh_runner: CmdRunner | None = None,
    timeout_sec: int = 120,
) -> dict[str, Any]:
    """Execute maintainer-approved Issue -> static check lean + OIDC verify -> registry/<slug>.json + fallback sync."""
    auth_info = verify_intake_authorization(
        event_name=event_name,
        actor=actor,
        label_name=label_name,
        actor_association=actor_association,
        github_repository=github_repository,
        github_token=github_token,
        http_fetch=http_fetch,
    )

    override_pairs = (
        ("repo_url", repo_url), ("commit_sha", commit_sha), ("slug", slug), ("license", license_spdx),
        ("statement_path", statement_path), ("attestation_url", attestation_url), ("signer_workflow", signer_workflow),
    )
    for k, v in override_pairs:
        if v is not None and (not isinstance(v, str) or not v.strip()):
            raise ValueError(f"Explicit override {k!r} must be a non-empty string (fail-closed)")
    overridden: set[str] = {k for k, v in override_pairs if v is not None}
    parsed: dict[str, Any] = {}
    raw_body = issue_body if (issue_body is not None and issue_body.strip()) else None
    if raw_body is None and issue_number is not None:
        if not github_repository:
            raise ValueError("github_repository is required to fetch issue_number body when issue_body is not provided")
        raw_body = _fetch_issue_body(github_repository, issue_number, github_token or "", http_fetch)
    if raw_body is not None and raw_body.strip():
        parsed = parse_registry_issue_body(raw_body, overridden_fields=overridden)
    elif repo_url is None or commit_sha is None:
        if raw_body is not None:
            raise ValueError("Issue body is empty")
        raise ValueError("Provide either issue_body / issue_number or explicit repo_url + commit_sha")

    final_url = normalize_registry_repository_url(_single_line(repo_url, "repo_url") if repo_url is not None else parsed["repo_url"])
    final_sha = (_single_line(commit_sha, "commit_sha") if commit_sha is not None else parsed["commit_sha"]).lower()
    if not COMMIT_SHA_RE.fullmatch(final_sha) or final_sha == ZERO_COMMIT_SHA:
        raise ValueError(f"Invalid 40-hex commit_sha: {final_sha!r}")

    repo_name = final_url.rstrip("/").rsplit("/", 1)[-1]
    final_slug = (_single_line(slug, "slug") if slug is not None else (parsed.get("slug") or _slugify(repo_name, kind="registry"))).lower()
    if not SLUG_RE.fullmatch(final_slug):
        raise ValueError(f"Invalid registry slug: {final_slug!r}")

    final_license = validate_osi_spdx(_single_line(license_spdx, "license")) if license_spdx is not None else parsed.get("license")
    final_statement_path = _single_line(statement_path, "statement_path") if statement_path is not None else parsed.get("statement_path")
    final_att_url = _single_line(attestation_url, "attestation_url") if attestation_url is not None else parsed.get("attestation_url")
    final_signer_wf = _single_line(signer_workflow, "signer_workflow") if signer_workflow is not None else parsed.get("signer_workflow")
    if (final_att_url is None) != (final_signer_wf is None):
        raise ValueError("OIDC attestation_url and signer_workflow must be provided together (fail-closed)")
    if (final_att_url is not None or final_signer_wf is not None) and receipt_path is None:
        raise ValueError("OIDC attestation_url / signer_workflow require a verified Tier 2 --receipt file (fail-closed)")
    final_ext_refs = parsed.get("external_refs")

    repo_root = repo_root.resolve()
    reg_path = repo_root / "registry" / f"{final_slug}.json"
    if _is_registry_path_linked(reg_path):
        msg = f"Symlink or junction rejected for target record path: {reg_path}"
        raise RegistryRecordError(msg, findings=[{"code": ERR_SYMLINK_REJECTED, "message": msg}])
    if reg_path.exists():
        msg = f"Registry record already exists for slug {final_slug!r}: {reg_path}"
        raise RegistryRecordError(msg, findings=[{"code": ERR_RECORD_ALREADY_EXISTS, "message": msg}])

    def _run_with_checkout(checked_out: Path) -> dict[str, Any]:
        init_res = init_manifest(
            str(checked_out), output_path=reg_path, force=False, kind="registry",
            repo_url=final_url, commit_sha=final_sha, slug=final_slug, license_spdx=final_license,
            receipt_path=receipt_path, attestation_url=final_att_url, signer_workflow=final_signer_wf,
            allow_meta_scripts=allow_meta_scripts, statement_path=final_statement_path, extra_external_refs=final_ext_refs,
        )
        manifest = init_res["manifest"]
        try:
            remote_res = verify_remote_registry_record(
                manifest, file_label=f"registry/{final_slug}.json", checkout_dir=checked_out,
                receipt_path=receipt_path, github_token=github_token,
                http_fetch=http_fetch, gh_runner=gh_runner, timeout_sec=timeout_sec,
            )
            if not remote_res["ok"]:
                errs = "; ".join(f"{f['code']}: {f['message']}" for f in remote_res.get("findings", [])[:5])
                raise ValueError(f"Remote verification failed (fail-closed): {errs}")

            pr_res = verify_pr_submissions(repo_root, [f"registry/{final_slug}.json"], verify_remote=False)
            if not pr_res["ok"]:
                errs = "; ".join(f"{f['code']}: {f['message']}" for rec in pr_res.get("records", []) for f in rec.get("findings", [])[:5])
                raise ValueError(f"PR submission integrity check failed: {errs or pr_res.get('global_errors')}")

            if catalog_out_dir is not None:
                cat_res = build_catalog(repo_root, out_dir=catalog_out_dir, sync_fallbacks=sync_fallbacks)
            else:
                with tempfile.TemporaryDirectory(prefix="vericrate-intake-catalog-") as tmp_cat:
                    cat_res = build_catalog(repo_root, out_dir=Path(tmp_cat), sync_fallbacks=sync_fallbacks)
            if not cat_res.get("ok"):
                raise ValueError(f"build-catalog failed: {cat_res.get('errors')}")
        except Exception:
            with contextlib.suppress(OSError):
                reg_path.unlink(missing_ok=True)
            raise

        changed_files = [f"registry/{final_slug}.json"]
        if sync_fallbacks:
            changed_files.extend(["packages/mcp/catalog.fallback.json", "plugins/vericrate/scripts/catalog.fallback.json"])
        branch_name = f"intake/registry-{final_slug}"
        issue_ref = f"Closes #{issue_number}\n\n" if issue_number else ""
        pr_title = f"feat(registry): index {final_slug} ({final_sha[:12]})"
        pr_body = (
            f"## Automated `/registry` Intake — `{final_slug}`\n\n"
            f"{issue_ref}"
            f"- **Approved by:** `@{actor}` (`{event_name}`)\n"
            f"- **Repository:** {final_url}\n"
            f"- **Pinned Commit SHA:** `{final_sha}`\n"
            f"- **License:** `{manifest['license']}`\n"
            f"- **Tier Reached:** `Tier {manifest['verification']['tier_reached']}`\n"
            f"- **Bundle SHA-256:** `{manifest['bundle_sha256']}`\n"
            f"- **Static `check lean`:** PASS (code never executed; `0 sorry`, standard axioms only)\n"
            f"- **OIDC Verification:** `{remote_res['checks']['remote_oidc']}`\n"
            f"- **Fallback Catalogs Synced:** `{bool(sync_fallbacks)}`\n\n"
            f"> **Maintainer Note:** PRs created with `GITHUB_TOKEN` require repository Actions PR permission and do not auto-trigger `pull_request` workflows; close/reopen or push an update to trigger required status checks if branch protection is enabled.\n"
        )
        return {
            "ok": True, "slug": final_slug, "record_path": str(reg_path),
            "branch_name": branch_name, "pr_title": pr_title, "pr_body": pr_body,
            "changed_files": changed_files, "bundle_sha256": manifest["bundle_sha256"],
            "tier_reached": manifest["verification"]["tier_reached"],
            "authorization": auth_info, "remote_checks": remote_res["checks"], "manifest": manifest,
        }

    if checkout_dir is not None:
        return _run_with_checkout(checkout_dir)
    with tempfile.TemporaryDirectory(prefix="vericrate-intake-repo-") as tmp_repo:
        checked_out = safe_shallow_checkout(final_url, final_sha, Path(tmp_repo) / "repo", runner=git_runner, timeout_sec=timeout_sec)
        return _run_with_checkout(checked_out)


def _env_opt(name: str) -> str | None:
    val = (os.environ.get(name) or "").strip()
    return val or None


def _read_issue_body_from_event_path(event_path_raw: str | None) -> str | None:
    if not event_path_raw or not event_path_raw.strip():
        return None
    ep = Path(event_path_raw.strip())
    if _is_path_component_linked(ep):
        return None
    try:
        st = os.lstat(ep)
    except OSError:
        return None
    if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_EVENT_FILE_BYTES:
        return None
    data = json.loads(ep.read_text(encoding="utf-8-sig"))
    issue = data.get("issue") if isinstance(data, dict) else None
    body = issue.get("body") if isinstance(issue, dict) else None
    return body if isinstance(body, str) else None


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="vericrate-issue-intake", description="Maintainer-approved Issue -> verified /registry PR intake.")
    parser.add_argument("--repo-root", type=Path, default=Path.cwd())
    parser.add_argument("--event-name", default=(os.environ.get("EVENT_NAME") or "").strip())
    parser.add_argument("--actor", default=(os.environ.get("EVENT_SENDER") or "").strip())
    parser.add_argument("--label-name", default=(os.environ.get("LABEL_NAME") or "").strip())
    parser.add_argument("--github-repository", default=(os.environ.get("GITHUB_REPOSITORY") or "").strip())
    parser.add_argument("--issue-number", type=int, default=None)
    parser.add_argument("--issue-body-file", type=Path, default=None)
    parser.add_argument("--repo-url", default=_env_opt("INPUT_REPO_URL"))
    parser.add_argument("--commit-sha", default=_env_opt("INPUT_COMMIT_SHA"))
    parser.add_argument("--slug", default=_env_opt("INPUT_SLUG"))
    parser.add_argument("--license", default=_env_opt("INPUT_LICENSE"))
    parser.add_argument("--statement-path", default=_env_opt("INPUT_STATEMENT_PATH"))
    parser.add_argument("--receipt", type=Path, default=None)
    parser.add_argument("--attestation-url", default=None)
    parser.add_argument("--signer-workflow", default=None)
    parser.add_argument("--allow-meta-scripts", action="store_true")
    parser.add_argument("--no-sync-fallbacks", action="store_true")
    parser.add_argument("--result-out", type=Path, default=None)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    try:
        raw_issue_num = args.issue_number
        if raw_issue_num is not None:
            if raw_issue_num <= 0:
                raise ValueError(f"Invalid --issue-number: {raw_issue_num!r} (expected positive integer)")
        else:
            env_num = _env_opt("ISSUE_NUMBER") or _env_opt("INPUT_ISSUE_NUMBER")
            if env_num is not None:
                if not (env_num.isascii() and env_num.isdigit() and int(env_num) > 0):
                    raise ValueError(f"Invalid ISSUE_NUMBER / INPUT_ISSUE_NUMBER: {env_num!r} (expected positive ASCII integer)")
                raw_issue_num = int(env_num)

        issue_body = (
            args.issue_body_file.read_text(encoding="utf-8-sig")
            if args.issue_body_file is not None
            else (os.environ.get("ISSUE_BODY") or _read_issue_body_from_event_path(os.environ.get("GITHUB_EVENT_PATH")))
        )
        token = (os.environ.get("GH_TOKEN") or os.environ.get("GITHUB_TOKEN") or "").strip()
        allow_meta = bool(args.allow_meta_scripts or (os.environ.get("INPUT_ALLOW_META_SCRIPTS") or "").strip().lower() == "true")
        res = run_registry_issue_intake(
            args.repo_root,
            event_name=args.event_name,
            actor=args.actor,
            label_name=args.label_name,
            github_repository=args.github_repository or None,
            github_token=token or None,
            issue_number=raw_issue_num,
            issue_body=issue_body,
            repo_url=(args.repo_url.strip() or None) if isinstance(args.repo_url, str) else None,
            commit_sha=(args.commit_sha.strip() or None) if isinstance(args.commit_sha, str) else None,
            slug=(args.slug.strip() or None) if isinstance(args.slug, str) else None,
            license_spdx=(args.license.strip() or None) if isinstance(args.license, str) else None,
            statement_path=(args.statement_path.strip() or None) if isinstance(args.statement_path, str) else None,
            receipt_path=args.receipt,
            attestation_url=(args.attestation_url.strip() or None) if isinstance(args.attestation_url, str) else None,
            signer_workflow=(args.signer_workflow.strip() or None) if isinstance(args.signer_workflow, str) else None,
            allow_meta_scripts=allow_meta,
            sync_fallbacks=not args.no_sync_fallbacks,
        )
    except Exception as exc:
        out_err = {"ok": False, "error": str(exc)}
        if args.json:
            print(json.dumps(out_err, indent=2, ensure_ascii=False))
        else:
            print(f"[VeriCrate issue-intake ERROR] {exc}")
        return 1

    if args.result_out is not None:
        args.result_out.parent.mkdir(parents=True, exist_ok=True)
        args.result_out.write_text(json.dumps(res, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    if args.json:
        print(json.dumps(res, indent=2, ensure_ascii=False))
    else:
        print(f"[VeriCrate issue-intake] PASS: {res['slug']} -> {res['record_path']} (branch={res['branch_name']})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
