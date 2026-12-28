"""Pull-request submission verifier for external VeriCrate contributions.

Detects modified `packs/<slug>/` directories and `registry/<slug>.json` records,
runs Tier 0+1 `check_pack`, `VerifiedItem` v1 schema checks, global duplicate ID
and bundle SHA-256 uniqueness audits, and writes a structured Markdown receipt
table suitable for `$GITHUB_STEP_SUMMARY`.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

from . import ENGINE_VERSION
from .hashing import CANONICAL_PACK_MANIFEST, _is_link_or_junction
from .pack_checker import check_pack
from .pr_remote_verify import verify_remote_registry_record
from .registry_record import (
    ERR_INVALID_OIDC_ANCHOR,
    ERR_INVALID_RECORD,
    ERR_JSON_PARSE,
    ERR_RECORD_SHA256_MISMATCH,
    ERR_SCHEMA_VIOLATION,
    ERR_SYMLINK_REJECTED,
    OIDC_ANCHOR_FIELDS,
    load_registry_record_json,
    validate_registry_record_integrity,
)

MAX_REMOTE_CHECKOUTS_PER_PR = 10


def _escape_md(val: Any) -> str:
    return str(val).replace("|", "\\|").replace("\r\n", " ").replace("\n", " ")


def detect_changed_files_git(repo_root: Path, base_sha: str, head_sha: str) -> list[str]:
    """Return POSIX relative paths added/copied/modified/renamed between base_sha and head_sha."""
    proc = subprocess.run(
        ["git", "diff", "--name-only", "--diff-filter=ACMR", f"{base_sha}...{head_sha}"],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )
    if proc.returncode != 0:
        # Fallback to two-dot diff when merge-base is unavailable (e.g., shallow clone)
        proc = subprocess.run(
            ["git", "diff", "--name-only", "--diff-filter=ACMR", base_sha, head_sha],
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            check=False,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"git diff failed ({proc.returncode}): {proc.stderr.strip()}")
    return [line.strip().replace("\\", "/") for line in proc.stdout.splitlines() if line.strip()]


def detect_directly_changed_registry_slugs(
    repo_root: Path,
    changed_files: list[str],
) -> list[str]:
    """Return ONLY registry/<slug>.json slugs directly added/modified in `changed_files` (excludes schema_changed fan-out)."""
    direct_slugs: set[str] = set()
    reg_dir = repo_root / "registry"
    for raw in changed_files:
        norm = raw.strip().replace("\\", "/").lstrip("./")
        if not norm:
            continue
        parts = norm.split("/")
        if len(parts) == 2 and parts[0] == "registry" and parts[1].endswith(".json"):
            slug = parts[1][:-5]
            reg_cand = reg_dir / parts[1]
            if _is_link_or_junction(reg_dir) or reg_cand.exists() or _is_link_or_junction(reg_cand):
                direct_slugs.add(slug)
    return sorted(direct_slugs)


def classify_changed_submissions(
    repo_root: Path,
    changed_files: list[str],
) -> tuple[list[str], list[str], bool]:
    """Identify changed pack slugs, changed registry slugs, and whether core schema changed."""
    pack_slugs: set[str] = set()
    registry_slugs: set[str] = set()
    schema_changed = False

    for raw in changed_files:
        norm = raw.strip().replace("\\", "/").lstrip("./")
        if not norm:
            continue
        if norm in (
            "schemas/verified-item.schema.json",
            "packages/cli/vericrate_cli/schemas/verified-item.schema.json",
        ):
            schema_changed = True
            continue
        parts = norm.split("/")
        if len(parts) >= 2 and parts[0] == "packs":
            slug = parts[1]
            packs_dir = repo_root / "packs"
            pack_cand = packs_dir / slug
            if _is_link_or_junction(packs_dir) or pack_cand.is_dir() or _is_link_or_junction(pack_cand):
                pack_slugs.add(slug)
        elif len(parts) >= 2 and parts[0] == "registry" and parts[1].endswith(".json"):
            slug = parts[1][:-5]
            reg_dir = repo_root / "registry"
            reg_cand = reg_dir / parts[1]
            if _is_link_or_junction(reg_dir) or reg_cand.exists() or _is_link_or_junction(reg_cand):
                registry_slugs.add(slug)

    if schema_changed:
        packs_dir = repo_root / "packs"
        if packs_dir.is_dir() and not _is_link_or_junction(packs_dir):
            for p in packs_dir.iterdir():
                if p.is_dir():
                    pack_slugs.add(p.name)
        reg_dir = repo_root / "registry"
        if reg_dir.is_dir() and not _is_link_or_junction(reg_dir):
            for f in reg_dir.glob("*.json"):
                registry_slugs.add(f.stem)

    return sorted(pack_slugs), sorted(registry_slugs), schema_changed


def _build_global_uniqueness_index(
    repo_root: Path,
) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
    """Scan all packs/*/vericrate.json and registry/*.json to index IDs and bundle_sha256 digests."""
    id_locations: dict[str, list[str]] = {}
    hash_locations: dict[str, list[str]] = {}

    packs_dir = repo_root / "packs"
    if packs_dir.is_dir() and not _is_link_or_junction(packs_dir):
        for pack_dir in sorted(p for p in packs_dir.iterdir() if p.is_dir()):
            if _is_link_or_junction(pack_dir):
                continue
            mpath = pack_dir / CANONICAL_PACK_MANIFEST
            if _is_link_or_junction(mpath) or not mpath.is_file():
                continue
            rel = f"packs/{pack_dir.name}/{CANONICAL_PACK_MANIFEST}"
            try:
                data = json.loads(mpath.read_text(encoding="utf-8-sig"))
            except Exception:
                continue
            if not isinstance(data, dict):
                continue
            item_id = data.get("id")
            if isinstance(item_id, str) and item_id:
                id_locations.setdefault(item_id, []).append(rel)
            digest = data.get("bundle_sha256")
            if isinstance(digest, str) and len(digest) == 64:
                hash_locations.setdefault(digest.lower(), []).append(rel)

    reg_dir = repo_root / "registry"
    if reg_dir.is_dir() and not _is_link_or_junction(reg_dir):
        for reg_file in sorted(reg_dir.glob("*.json")):
            if _is_link_or_junction(reg_file) or not reg_file.is_file():
                continue
            rel = f"registry/{reg_file.name}"
            try:
                data = load_registry_record_json(reg_file.read_bytes())
            except Exception:
                continue
            if not isinstance(data, dict):
                continue
            item_id = data.get("id")
            if isinstance(item_id, str) and item_id:
                id_locations.setdefault(item_id, []).append(rel)
            digest = data.get("bundle_sha256")
            if isinstance(digest, str) and len(digest) == 64:
                hash_locations.setdefault(digest.lower(), []).append(rel)

    return id_locations, hash_locations


def verify_pr_submissions(
    repo_root: Path,
    changed_files: list[str],
    *,
    schema_path: Path | None = None,
    verify_remote: bool = False,
    receipt_files: dict[str, Path] | None = None,
    github_token: str | None = None,
    remote_verifier: Callable[..., dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Verify changed /library packs and /registry records in a PR."""
    repo_root = repo_root.resolve()
    schema = schema_path or (repo_root / "schemas" / "verified-item.schema.json")
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    pack_slugs, registry_slugs, schema_changed = classify_changed_submissions(
        repo_root, changed_files
    )
    direct_registry_slugs = set(detect_directly_changed_registry_slugs(repo_root, changed_files))
    remote_checked_registry = 0
    id_locations, hash_locations = _build_global_uniqueness_index(repo_root)

    records: list[dict[str, Any]] = []
    global_errors: list[str] = []

    if _is_link_or_junction(repo_root / "packs"):
        global_errors.append("Symlink or junction rejected for packs directory: packs/")
    if _is_link_or_junction(repo_root / "registry"):
        global_errors.append("Symlink or junction rejected for registry directory: registry/")
    if _is_link_or_junction(repo_root / "schemas") or _is_link_or_junction(schema):
        global_errors.append(f"Symlink or junction rejected for schema path: {schema}")

    remote_cap_exceeded = bool(verify_remote and len(direct_registry_slugs) > MAX_REMOTE_CHECKOUTS_PER_PR)
    if remote_cap_exceeded:
        global_errors.append(
            f"PR modifies {len(direct_registry_slugs)} directly changed /registry records, exceeding "
            f"MAX_REMOTE_CHECKOUTS_PER_PR={MAX_REMOTE_CHECKOUTS_PER_PR} (fail-closed; split into smaller PRs)"
        )

    # Check global ID collisions across entire repo (always Fail-Closed)
    for item_id, locs in sorted(id_locations.items()):
        if len(locs) > 1:
            global_errors.append(f"Duplicate item ID {item_id!r} found in: {', '.join(locs)}")

    # 1. Audit changed /library packs
    for slug in pack_slugs:
        pack_dir = repo_root / "packs" / slug
        report = check_pack(pack_dir, schema_path=schema, update_hash=False, run_tests=True)
        findings = list(report.get("findings") or [])
        declared_id = report.get("id")
        rel_manifest = f"packs/{slug}/{CANONICAL_PACK_MANIFEST}"

        if declared_id and declared_id != slug:
            findings.append(
                {
                    "severity": "error",
                    "code": "slug_directory_mismatch",
                    "file": rel_manifest,
                    "line": 1,
                    "message": f"Manifest id {declared_id!r} does not match directory name {slug!r}",
                }
            )
        if declared_id and len(id_locations.get(declared_id, [])) > 1:
            findings.append(
                {
                    "severity": "error",
                    "code": "duplicate_id",
                    "file": rel_manifest,
                    "line": 1,
                    "message": f"Duplicate id {declared_id!r} across {id_locations[declared_id]}",
                }
            )
        bundle_sha = str(report.get("bundle_sha256") or "").lower()
        declared_pack_sha = ""
        manifest_file = pack_dir / CANONICAL_PACK_MANIFEST
        if manifest_file.is_file() and not _is_link_or_junction(manifest_file):
            try:
                m_obj = json.loads(manifest_file.read_text(encoding="utf-8-sig"))
                if isinstance(m_obj, dict):
                    if m_obj.get("kind") != "pack":
                        findings.append(
                            {
                                "severity": "error",
                                "code": "invalid_pack_kind",
                                "file": rel_manifest,
                                "line": 1,
                                "message": f"Pack manifest must have kind='pack', got {m_obj.get('kind')!r}",
                            }
                        )
                    if isinstance(m_obj.get("bundle_sha256"), str):
                        declared_pack_sha = m_obj["bundle_sha256"].lower()
            except Exception:
                pass
        checked_shas = {s for s in (bundle_sha, declared_pack_sha) if len(s) == 64}
        for candidate_sha in sorted(checked_shas):
            others = [loc for loc in hash_locations.get(candidate_sha, []) if loc != rel_manifest]
            if others:
                findings.append(
                    {
                        "severity": "error",
                        "code": "duplicate_bundle_sha256",
                        "file": rel_manifest,
                        "line": 1,
                        "message": f"bundle_sha256 {candidate_sha[:16]}... collides with {others}",
                    }
                )
                break

        item_ok = bool(report.get("ok")) and not any(
            f.get("severity") == "error" for f in findings
        )
        records.append(
            {
                "wing": "library",
                "slug": slug,
                "path": f"packs/{slug}/",
                "ok": item_ok,
                "tier_reached": report.get("tier_reached", 0) if item_ok else 0,
                "bundle_sha256": bundle_sha,
                "checks": report.get("checks") or {},
                "findings": findings,
            }
        )

    # 2. Audit changed /registry JSON records
    for slug in registry_slugs:
        reg_file = repo_root / "registry" / f"{slug}.json"
        rel_reg = f"registry/{slug}.json"
        findings = []
        bundle_sha = ""
        tier_reached = 0
        checks: dict[str, Any] = {
            "schema_valid": "fail",
            "registry_integrity": "fail",
            "record_hash": "fail",
            "uniqueness": "pass",
        }

        data: Any = None
        if _is_link_or_junction(reg_file.parent) or _is_link_or_junction(reg_file):
            findings.append(
                {
                    "severity": "error",
                    "code": ERR_SYMLINK_REJECTED,
                    "file": rel_reg,
                    "line": 1,
                    "message": f"Symlink or junction rejected for registry record: {rel_reg}",
                }
            )
        elif not reg_file.is_file():
            findings.append(
                {
                    "severity": "error",
                    "code": ERR_INVALID_RECORD,
                    "file": rel_reg,
                    "line": 1,
                    "message": f"Registry record path is not a regular file: {rel_reg}",
                }
            )
        else:
            try:
                data = load_registry_record_json(reg_file.read_bytes())
            except Exception as exc:
                findings.append(
                    {
                        "severity": "error",
                        "code": ERR_JSON_PARSE,
                        "file": rel_reg,
                        "line": 1,
                        "message": f"Invalid JSON: {exc}",
                    }
                )
                data = None

        if isinstance(data, dict):
            integrity_errs = validate_registry_record_integrity(
                data,
                record_path=reg_file,
                expected_slug=slug,
                schema_path=schema,
                check_schema=True,
                check_hash=True,
            )
            for err in integrity_errs:
                findings.append(
                    {
                        "severity": "error",
                        "code": err["code"],
                        "file": rel_reg,
                        "line": 1,
                        "message": err["message"],
                    }
                )
            checks["schema_valid"] = (
                "fail" if any(e["code"] == ERR_SCHEMA_VIOLATION for e in integrity_errs) else "pass"
            )
            checks["record_hash"] = (
                "fail" if any(e["code"] == ERR_RECORD_SHA256_MISMATCH for e in integrity_errs) else "pass"
            )
            checks["registry_integrity"] = (
                "fail"
                if any(
                    e["code"] not in (ERR_SCHEMA_VIOLATION, ERR_RECORD_SHA256_MISMATCH)
                    for e in integrity_errs
                )
                else "pass"
            )

            declared_id = data.get("id")
            if isinstance(declared_id, str) and len(id_locations.get(declared_id, [])) > 1:
                checks["uniqueness"] = "fail"
                findings.append(
                    {
                        "severity": "error",
                        "code": "duplicate_id",
                        "file": rel_reg,
                        "line": 1,
                        "message": f"Duplicate id {declared_id!r} across {id_locations[declared_id]}",
                    }
                )

            declared_sha = str(data.get("bundle_sha256") or "").lower()
            bundle_sha = declared_sha
            if declared_sha and len(hash_locations.get(declared_sha, [])) > 1:
                others = [loc for loc in hash_locations[declared_sha] if loc != rel_reg]
                if others:
                    checks["uniqueness"] = "fail"
                    findings.append(
                        {
                            "severity": "error",
                            "code": "duplicate_bundle_sha256",
                            "file": rel_reg,
                            "line": 1,
                            "message": f"bundle_sha256 {declared_sha[:16]}... collides with {others}",
                        }
                    )

            ver_obj = data.get("verification")
            if (
                isinstance(ver_obj, dict)
                and isinstance(ver_obj.get("tier_reached"), int)
                and not isinstance(ver_obj.get("tier_reached"), bool)
            ):
                tier_reached = int(ver_obj["tier_reached"])

            if slug in direct_registry_slugs and isinstance(ver_obj, dict):
                checks_oidc = ver_obj.get("checks") if isinstance(ver_obj.get("checks"), dict) else {}
                if checks_oidc.get("oidc_attested") is True:
                    missing_oidc = [k for k in OIDC_ANCHOR_FIELDS if not ver_obj.get(k)]
                    tier_v = ver_obj.get("tier_reached")
                    bad_tier = not (isinstance(tier_v, int) and not isinstance(tier_v, bool) and tier_v >= 2)
                    bad_kernel = checks_oidc.get("kernel_check") != "pass"
                    if missing_oidc or bad_tier or bad_kernel:
                        checks["registry_integrity"] = "fail"
                        reasons: list[str] = []
                        if missing_oidc:
                            reasons.append(f"missing OIDC 4-tuple fields {missing_oidc}")
                        if bad_tier:
                            reasons.append(f"tier_reached={tier_v!r} (< 2)")
                        if bad_kernel:
                            reasons.append(f"checks.kernel_check={checks_oidc.get('kernel_check')!r} (!= 'pass')")
                        findings.append(
                            {
                                "severity": "error",
                                "code": ERR_INVALID_OIDC_ANCHOR,
                                "file": rel_reg,
                                "line": 1,
                                "message": "Directly changed record with checks.oidc_attested=true failed symmetry check: " + "; ".join(reasons),
                            }
                        )
        elif data is not None:
            findings.append(
                {
                    "severity": "error",
                    "code": ERR_INVALID_RECORD,
                    "file": rel_reg,
                    "line": 1,
                    "message": "Registry record must be a JSON object",
                }
            )

        if verify_remote:
            if slug not in direct_registry_slugs:
                checks["remote_verify"] = "skipped_unchanged"
            elif remote_cap_exceeded:
                checks["remote_verify"] = "skipped_fanout_cap"
            elif isinstance(data, dict) and not findings:
                remote_checked_registry += 1
                rpath = (receipt_files or {}).get(slug) or (receipt_files or {}).get("*")
                vfn = remote_verifier or verify_remote_registry_record
                remote_res = vfn(
                    data,
                    file_label=rel_reg,
                    receipt_path=rpath,
                    github_token=github_token,
                )
                rchecks = remote_res.get("checks") or {}
                checks["remote_lean"] = rchecks.get("remote_lean", "fail")
                checks["remote_oidc"] = rchecks.get("remote_oidc", "fail")
                if "remote_oidc_binding" in rchecks:
                    checks["remote_oidc_binding"] = rchecks["remote_oidc_binding"]
                remote_findings = list(remote_res.get("findings") or [])
                findings.extend(remote_findings)
                if not remote_res.get("ok") and not any(
                    isinstance(f, dict) and f.get("severity") == "error" for f in remote_findings
                ):
                    findings.append(
                        {
                            "severity": "error",
                            "code": "remote_verify_failed",
                            "file": rel_reg,
                            "line": 1,
                            "message": "Remote verification returned ok=false without structured error findings (fail-closed)",
                        }
                    )
            else:
                checks["remote_verify"] = "skipped_local_fail"

        item_ok = len(findings) == 0
        records.append(
            {
                "wing": "registry",
                "slug": slug,
                "path": rel_reg,
                "ok": item_ok,
                "tier_reached": tier_reached if item_ok else 0,
                "bundle_sha256": bundle_sha,
                "checks": checks,
                "findings": findings,
            }
        )

    all_ok = len(global_errors) == 0 and all(r["ok"] for r in records)
    return {
        "ok": all_ok,
        "verified_at": now_iso,
        "engine_version": ENGINE_VERSION,
        "schema_changed": schema_changed,
        "verify_remote": bool(verify_remote),
        "checked_packs": len(pack_slugs),
        "checked_registry": len(registry_slugs),
        "remote_checked_registry": remote_checked_registry,
        "global_errors": global_errors,
        "records": records,
    }


def render_pr_summary_markdown(report: dict[str, Any]) -> str:
    """Render structured Markdown receipt table for $GITHUB_STEP_SUMMARY / PR comment."""
    ok = bool(report.get("ok"))
    icon = "✅" if ok else "❌"
    status = "PASS" if ok else "FAIL"
    records = report.get("records") or []

    lines: list[str] = [
        f"## {icon} VeriCrate PR Submission Verification — {status}",
        "",
        f"- **Engine:** `{_escape_md(report.get('engine_version', ENGINE_VERSION))}`",
        f"- **Verified At:** `{_escape_md(report.get('verified_at', ''))}`",
        f"- **Audited Submissions:** `{report.get('checked_packs', 0)}` `/library` pack(s), "
        f"`{report.get('checked_registry', 0)}` `/registry` record(s)",
    ]
    if report.get("verify_remote"):
        lines.append(
            f"- **Remote Verification:** `enabled` (`{report.get('remote_checked_registry', 0)}` directly changed `/registry` record(s) verified remotely)"
        )
        bindings = {
            str((rec.get("checks") or {}).get("remote_oidc_binding"))
            for rec in records
            if (rec.get("checks") or {}).get("remote_oidc_binding") in ("provenance_only", "receipt_bound")
        }
        if "receipt_bound" in bindings:
            lines.append(
                "- **OIDC Binding (`receipt_bound`):** Tier 2 receipt bytes and `bound_receipt_digest_sha256` cryptographically bound via `gh attestation verify --deny-self-hosted-runners`."
            )
        if "provenance_only" in bindings:
            lines.append(
                "- **OIDC Binding (`provenance_only`):** GitHub-hosted Sigstore Fulcio/SLSA workflow & commit provenance verified; exact `bound_receipt_digest_sha256` receipt-byte linkage requires `--receipt-file` (`receipt_bound`)."
            )
    lines.append("")

    if report.get("global_errors"):
        lines.append("### Global Integrity Errors")
        lines.append("")
        for err in report["global_errors"]:
            lines.append(f"- ❌ {_escape_md(err)}")
        lines.append("")

    if not records:
        lines.append("_No `packs/<slug>/` or `registry/<slug>.json` submissions were modified in this PR._")
        lines.append("")
        return "\n".join(lines)

    lines.extend(
        [
            "### Verification Receipt Table",
            "",
            "| Wing | Slug | Status | Tier | Pinned SHA-256 | Checks | Findings |",
            "| :--- | :--- | :---: | :---: | :--- | :--- | :---: |",
        ]
    )
    for rec in records:
        st = "✅ PASS" if rec["ok"] else "❌ FAIL"
        sha_short = f"`{rec['bundle_sha256'][:16]}...`" if rec.get("bundle_sha256") else "`-`"
        checks_str = ", ".join(f"{k}={v}" for k, v in (rec.get("checks") or {}).items())
        err_count = sum(1 for f in rec.get("findings", []) if f.get("severity") == "error")
        lines.append(
            f"| `/{_escape_md(rec['wing'])}` | `{_escape_md(rec['slug'])}` | {st} | "
            f"`Tier {rec['tier_reached']}` | {sha_short} | `{_escape_md(checks_str)}` | `{err_count}` |"
        )
    lines.append("")

    failed_findings: list[tuple[str, dict[str, Any]]] = []
    for rec in records:
        for f in rec.get("findings") or []:
            failed_findings.append((rec["slug"], f))

    if failed_findings:
        lines.extend(
            [
                "### Findings Detail",
                "",
                "| Submission | Severity | Location | Code | Message |",
                "| :--- | :---: | :--- | :--- | :--- |",
            ]
        )
        for slug, f in failed_findings[:40]:
            loc = f"{f.get('file', '.')}:{f.get('line', 1)}"
            lines.append(
                f"| `{_escape_md(slug)}` | `{_escape_md(str(f.get('severity', 'error')).upper())}` "
                f"| `{_escape_md(loc)}` | `{_escape_md(f.get('code', ''))}` "
                f"| {_escape_md(f.get('message', ''))} |"
            )
        lines.append("")

    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="vericrate-pr-verifier",
        description="Verify changed packs/ and registry/ submissions in a pull request.",
    )
    parser.add_argument("--repo-root", type=Path, default=Path.cwd())
    parser.add_argument("--base-sha", default="")
    parser.add_argument("--head-sha", default="")
    parser.add_argument(
        "--changed-file",
        action="append",
        dest="changed_files",
        help="Explicit changed relative file path (skips git diff when provided)",
    )
    parser.add_argument(
        "--verify-remote",
        action="store_true",
        help="Run safe shallow remote static `check lean` and GitHub OIDC attestation cross-verification on directly changed registry/<slug>.json records (default: offline)",
    )
    parser.add_argument(
        "--receipt-file",
        action="append",
        dest="receipt_files",
        help="Optional Tier 2 receipt JSON file (<slug>=<path> or <path>) for `gh attestation verify` linkage with --verify-remote",
    )
    parser.add_argument("--summary-out", type=Path, help="Append Markdown receipt table to file")
    parser.add_argument("--comment-out", type=Path, help="Write Markdown receipt comment to file")
    parser.add_argument("--json", action="store_true", help="Emit JSON report to stdout")
    args = parser.parse_args(argv)

    if args.changed_files is not None:
        changed = list(args.changed_files)
    elif args.base_sha and args.head_sha:
        changed = detect_changed_files_git(args.repo_root, args.base_sha, args.head_sha)
    else:
        changed = []

    parsed_receipts: dict[str, Path] = {}
    for raw_rf in args.receipt_files or []:
        if "=" in raw_rf:
            k, v = raw_rf.split("=", 1)
            k_s, v_s = k.strip(), v.strip()
            if not k_s or not v_s:
                parser.error(f"Invalid --receipt-file value {raw_rf!r}: expected <slug>=<path> with non-empty slug and path")
            parsed_receipts[k_s] = Path(v_s)
        else:
            v_s = raw_rf.strip()
            if not v_s:
                parser.error("Invalid empty --receipt-file path")
            parsed_receipts["*"] = Path(v_s)

    report = verify_pr_submissions(
        args.repo_root,
        changed,
        verify_remote=args.verify_remote,
        receipt_files=parsed_receipts or None,
    )
    summary_md = render_pr_summary_markdown(report)

    summary_target = args.summary_out or (
        Path(os.environ["GITHUB_STEP_SUMMARY"]) if os.environ.get("GITHUB_STEP_SUMMARY") else None
    )
    if summary_target is not None:
        summary_target.parent.mkdir(parents=True, exist_ok=True)
        with summary_target.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(summary_md)

    if args.comment_out is not None:
        args.comment_out.parent.mkdir(parents=True, exist_ok=True)
        args.comment_out.write_text(summary_md, encoding="utf-8")

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(summary_md)

    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
