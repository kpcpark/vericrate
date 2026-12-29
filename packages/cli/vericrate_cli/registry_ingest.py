"""Palomar formalization.yaml v0.4, static check lean, and Tier 2 receipt ingestion for /registry."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
import stat
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from .hashing import compute_record_sha256
from .lean_checker import check_lean_repo
from .lean_common import ALLOWED_STANDARD_AXIOMS, IGNORED_LEAN_DIRS, WINDOWS_DRIVE_RE, is_within_root
from .lean_toolchain_binding import TOOLCHAIN_BINDING_FILES, compute_toolchain_binding, validate_runtime_versions
from .palomar_yaml import PALOMAR_V04_VERSION, validate_formalization_yaml
from .registry_record import (
    COMMIT_SHA_RE, ERR_INVALID_OIDC_ANCHOR, ERR_SYMLINK_REJECTED, ZERO_COMMIT_SHA,
    _HEX64_RE, _ZERO_SHA256, RegistryRecordError, _extract_github_owner_repo,
    _is_path_component_linked, _is_registry_path_linked, _is_valid_gh_owner,
    _no_dup_pairs_hook, _OIDC_ATTESTATION_URL_RE, _OIDC_SIGNER_WORKFLOW_RE,
    _reject_non_finite_json_constant, normalize_registry_repository_url,
)
from .yaml_lite import parse_yaml_lite

MAX_TIER2_RECEIPT_BYTES = 5 * 1024 * 1024
_ORCID_RE = re.compile(r"^[0-9]{4}-[0-9]{4}-[0-9]{4}-[0-9]{3}[0-9X]$")
_HANDLE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{1,39}$")
_TAG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,31}$")
_ARXIV_ID_RE = re.compile(r"\b([0-9]{4}\.[0-9]{4,5}(?:v[0-9]+)?)\b")
_ZENODO_DOI_RE = re.compile(r"\b(10\.5281/zenodo\.[0-9]+)\b", re.IGNORECASE)
_PALOMAR_ID_RE = re.compile(r"\b(PALOMAR-[0-9]{4}-[0-9]{2}-[0-9]{2}-[0-9]{4,})\b")

OSI_SPDX_LICENSES: frozenset[str] = frozenset({
    "MIT", "Apache-2.0", "BSD-3-Clause", "BSD-2-Clause", "BSD-3-Clause-Clear",
    "ISC", "GPL-3.0-only", "GPL-3.0-or-later", "LGPL-3.0-only", "LGPL-3.0-or-later",
    "GPL-2.0-only", "GPL-2.0-or-later", "MPL-2.0", "0BSD", "BSL-1.0", "Zlib", "Unlicense", "EUPL-1.2",
})
_ARXIV_TAG_MAP: dict[str, str] = {
    "math.co": "combinatorics", "math.nt": "number-theory", "math.ag": "algebraic-geometry",
    "math.lo": "logic", "math.gt": "game-theory", "math.oc": "optimization",
    "math.pr": "probability", "math.fa": "functional-analysis", "math.ca": "analysis",
    "math.gr": "group-theory", "cs.lo": "logic", "cs.cc": "complexity",
    "cs.gt": "game-theory", "cs.ds": "algorithms", "cs.it": "information-theory",
    "cs.lg": "machine-learning", "cs.ai": "ai-safety", "econ.th": "economic-theory",
}


def _is_safe_regular_file(path: Path, is_linked_fn: Any = None) -> bool:
    check_link = is_linked_fn or _is_path_component_linked
    if check_link(path):
        return False
    try:
        return stat.S_ISREG(os.lstat(path).st_mode)
    except OSError:
        return False


_OSI_ANY: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("0BSD", ("zero-clause bsd", "bsd zero clause")),
    ("BSD-3-Clause-Clear", ("bsd 3-clause clear", "no express or implied licenses to any party's patent rights")),
    ("MIT", ("mit license", "permission is hereby granted, free of charge")), ("BSD-3-Clause", ("bsd 3-clause",)),
    ("BSD-2-Clause", ("bsd 2-clause",)), ("ISC", ("isc license",)), ("Zlib", ("zlib license",)),
    ("MPL-2.0", ("mozilla public license version 2.0", "mozilla public license, v. 2.0")),
    ("BSL-1.0", ("boost software license - version 1.0", "boost software license 1.0")),
    ("EUPL-1.2", ("eupl v.1.2", "eupl v1.2", "eupl-1.2")),
    ("Unlicense", ("this is free and unencumbered software released into the public domain", "the unlicense")),
)
_OSI_ALL: tuple[tuple[str, tuple[str, str]], ...] = (
    ("ISC", ("permission to use, copy, modify, and/or distribute this software", "provided that the above copyright notice and this permission notice appear in all copies")),
    ("Apache-2.0", ("apache license", "version 2.0")),
    ("EUPL-1.2", ("european union public licen", "1.2")),
    ("BSD-3-Clause", ("redistribution and use in source and binary forms", "neither the name of")),
    ("BSD-2-Clause", ("redistributions of source code must retain", "redistributions in binary form must reproduce")),
    ("Zlib", ("this software is provided 'as-is'", "altered source versions must be plainly marked as such")),
    ("LGPL-3.0-only", ("gnu lesser general public license", "version 3")),
    ("GPL-3.0-only", ("gnu general public license", "version 3")), ("GPL-2.0-only", ("gnu general public license", "version 2")),
)
_COMPAT_LICENSE_PAIRS: frozenset[tuple[str, str]] = frozenset({
    ("GPL-3.0-only", "GPL-3.0-or-later"), ("LGPL-3.0-only", "LGPL-3.0-or-later"), ("GPL-2.0-only", "GPL-2.0-or-later"),
})


def _oidc_err(msg: str) -> None:
    raise RegistryRecordError(msg, findings=[{"code": ERR_INVALID_OIDC_ANCHOR, "message": msg}])


def detect_osi_license(directory: Path, *, is_linked_fn: Any = None) -> str | None:
    """Detect an OSI-approved SPDX license identifier from root LICENSE/COPYING files."""
    for name in ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING", "COPYING.md", "COPYING.txt"):
        p = directory / name
        if not _is_safe_regular_file(p, is_linked_fn=is_linked_fn):
            continue
        try:
            with p.open("r", encoding="utf-8", errors="replace") as fh:
                txt = " ".join(fh.read(4096).lower().split())
        except OSError:
            continue
        for spdx, needles in _OSI_ANY:
            if any(n in txt for n in needles):
                return spdx
        if "permission to use, copy, modify, and/or distribute this software" in txt:
            if "provided that the above copyright notice and this permission notice appear in all copies" in txt:
                return "ISC"
            if "provided that the above copyright notice" not in txt:
                return "0BSD"
        for spdx, (a, b) in _OSI_ALL:
            if a in txt and b in txt:
                return spdx
    return None


def licenses_compatible(detected_osi: str | None, declared: str | None) -> bool:
    """Return True if declared OSI SPDX license is compatible with detected LICENSE file."""
    if not detected_osi or not declared:
        return False
    d1, d2 = detected_osi.strip(), declared.strip()
    return d2 in OSI_SPDX_LICENSES and (d1 == d2 or (d1, d2) in _COMPAT_LICENSE_PAIRS)


def validate_osi_spdx(raw: Any, *, require_osi: bool = True) -> str:
    if not isinstance(raw, str):
        raise ValueError("License must be a valid SPDX string")
    val = raw.strip()
    if not (2 <= len(val) <= 64) or not all(0x20 <= ord(ch) < 0x7F for ch in val) or val.upper() in ("NOASSERTION", "NONE", "TBD", "TODO", "N/A"):
        raise ValueError(f"Invalid SPDX license identifier {raw!r}")
    if require_osi and val not in OSI_SPDX_LICENSES:
        raise ValueError(f"License {val!r} is not in VeriCrate's approved OSI SPDX license allowlist")
    return val


def _sanitize_handle(raw: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]", "", str(raw or "")).lstrip("_-")[:40]
    return cleaned if _HANDLE_RE.fullmatch(cleaned) else "contributor"


def _normalize_tag(raw: str) -> str | None:
    slug = re.sub(r"[^a-z0-9]+", "-", str(raw or "").lower()).strip("-")[:32].rstrip("-")
    return slug if _TAG_RE.fullmatch(slug) else None


def _extract_unique(pattern: re.Pattern[str], text: str, max_len: int, norm_zenodo: bool = False) -> list[str]:
    vals = [f"10.5281/zenodo.{m.group(1).rsplit('.', 1)[1]}" if norm_zenodo else m.group(1) for m in pattern.finditer(text)]
    return [v for v in dict.fromkeys(vals) if len(v) <= max_len]


def _valid_https_url(raw: Any, max_len: int = 240) -> str | None:
    if not isinstance(raw, str) or not (val := raw.strip()) or len(val) > max_len or "\\" in val or any(ch.isspace() or ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in val):
        return None
    try:
        p = urlparse(val)
        host, port = (p.hostname or "").lower(), p.port
    except ValueError:
        return None
    if p.scheme != "https" or not p.netloc or not host or "." not in host or host == "localhost" or host.endswith(".localhost") or p.username is not None or p.password is not None or "@" in p.netloc or (port is not None and not (1 <= port <= 65535)):
        return None
    return val


def _extract_author_from_v04(authors_raw: Any, fallback: dict[str, str] | None = None) -> dict[str, str] | None:
    if not isinstance(authors_raw, list) or not authors_raw:
        return None
    first, fb = authors_raw[0], fallback or {}
    if isinstance(first, str):
        if len(name := first.strip()[:100]) < 2:
            return None
        out: dict[str, str] = {"name": name, "handle": _sanitize_handle(fb.get("handle") or name)}
        if fb.get("url"):
            out["url"] = fb["url"]
        return out
    if not (isinstance(first, dict) and isinstance(first.get("name"), str) and len(first["name"].strip()) >= 2):
        return None
    name = first["name"].strip()[:100]
    raw_gh = first.get("github") or first.get("handle")
    gh = raw_gh.strip().removeprefix("https://github.com/").removeprefix("http://github.com/").strip("/").lstrip("@") if isinstance(raw_gh, str) and raw_gh.strip() else ""
    out = {"name": name, "handle": _sanitize_handle(gh or fb.get("handle") or name)}
    if isinstance(first.get("orcid"), str) and _ORCID_RE.fullmatch(orcid := first["orcid"].strip().removeprefix("https://orcid.org/").strip("/")):
        out["orcid"] = orcid
    url = _valid_https_url(first.get("url")) or (f"https://github.com/{gh}" if gh and _HANDLE_RE.fullmatch(gh) else fb.get("url"))
    if url:
        out["url"] = url
    return out


def parse_formalization_metadata(repo_dir: Path, *, check_files: bool = True) -> dict[str, Any]:
    """Validate and extract Palomar `formalization.yaml` (v0.4 or legacy) fail-closed."""
    repo_dir = repo_dir.resolve()
    yaml_path = repo_dir / "formalization.yaml"
    if not os.path.lexists(yaml_path):
        return {"present": False, "version": None}
    if _is_path_component_linked(yaml_path) or not is_within_root(yaml_path, repo_dir):
        raise ValueError("formalization.yaml is a symlink or escapes repository root (fail-closed)")

    version, findings = validate_formalization_yaml(yaml_path, repo_dir, check_files=check_files)
    errors = [f for f in findings if f.get("severity") == "error"]
    if errors:
        detail = "; ".join(f"{e.get('code')}: {e.get('message')}" for e in errors[:5])
        raise ValueError(f"Invalid formalization.yaml (fail-closed): {detail}")

    data = parse_yaml_lite(yaml_path.read_text(encoding="utf-8-sig"), reject_duplicate_keys=True)
    if not isinstance(data, dict):
        raise ValueError("formalization.yaml root must be a mapping (fail-closed)")

    meta: dict[str, Any] = {
        "present": True, "version": version, "title": None, "description": None, "license": None,
        "authors_raw": None, "arxiv_classes": [], "arxiv_ids": [], "zenodo_concept_doi": None,
        "zenodo_version_doi": None, "zenodo_dois": [], "source_dois": [],
        "main_results": [], "statement_file": None, "palomar_id": None, "palomar_url": None, "tags": [],
    }
    if version != PALOMAR_V04_VERSION:
        for src_keys, mkey, lo, hi in ((("title", "name"), "title", 4, 140), (("description", "summary"), "description", 16, 600)):
            val = next((data.get(k) for k in src_keys if isinstance(data.get(k), str) and len(data[k].strip()) >= lo), None)
            if val is not None:
                meta[mkey] = val.strip()[:hi]
        if isinstance(data.get("palomar_id"), str) and data["palomar_id"].strip():
            meta["palomar_id"] = data["palomar_id"].strip()[:80]
        meta["palomar_url"] = _valid_https_url(data.get("palomar_url"))
        return meta

    proj = data.get("project") if isinstance(data.get("project"), dict) else {}
    if isinstance(proj.get("name"), str) and proj["name"].strip():
        meta["title"] = proj["name"].strip()[:140]
    if isinstance(proj.get("description"), str) and proj["description"].strip():
        meta["description"] = proj["description"].strip()[:600]
    if isinstance(proj.get("license"), str) and proj["license"].strip():
        meta["license"] = validate_osi_spdx(proj["license"])
    if isinstance(proj.get("authors"), list):
        meta["authors_raw"] = proj["authors"]

    cls_obj = data.get("classification") if isinstance(data.get("classification"), dict) else {}
    for cls_item in (cls_obj.get("arxiv") if isinstance(cls_obj.get("arxiv"), list) else []):
        if isinstance(cls_item, str) and (c := cls_item.strip()):
            if c not in meta["arxiv_classes"]:
                meta["arxiv_classes"].append(c)
            if (mapped := _ARXIV_TAG_MAP.get(c.lower()) or _normalize_tag(c)) and mapped not in meta["tags"]:
                meta["tags"].append(mapped)

    for src in (data.get("sources") if isinstance(data.get("sources"), list) else []):
        if not isinstance(src, dict):
            continue
        for key in ("arxiv", "arxiv_id", "url", "id", "doi", "identifier"):
            val = src.get(key)
            if not isinstance(val, str) or not val.strip():
                continue
            if key in ("arxiv", "arxiv_id") or "arxiv" in val.lower():
                meta["arxiv_ids"].extend(a for a in _extract_unique(_ARXIV_ID_RE, val, 40) if a not in meta["arxiv_ids"])
            meta["zenodo_dois"].extend(z for z in _extract_unique(_ZENODO_DOI_RE, val, 120, norm_zenodo=True) if z not in meta["zenodo_dois"])
            if key == "doi" and val.strip().startswith("10.") and val.strip() not in meta["source_dois"]:
                meta["source_dois"].append(val.strip()[:120])

    status = data.get("status") if isinstance(data.get("status"), dict) else {}
    meta["main_results"] = [
        {"declaration": mr["declaration"].strip(), "file": mr["file"].strip().replace("\\", "/")}
        for mr in (status.get("main_results") if isinstance(status.get("main_results"), list) else [])
        if isinstance(mr, dict) and isinstance(mr.get("declaration"), str) and isinstance(mr.get("file"), str)
    ]
    alignment = data.get("alignment") if isinstance(data.get("alignment"), dict) else {}
    if isinstance(alignment.get("statement_file"), str) and 0 < len(alignment["statement_file"].strip()) <= 200:
        meta["statement_file"] = alignment["statement_file"].strip().replace("\\", "/")

    repo_meta = data.get("repository") if isinstance(data.get("repository"), dict) else {}
    for container in (repo_meta, data):
        pid, purl = container.get("palomar_id"), _valid_https_url(container.get("palomar_url"))
        if isinstance(pid, str) and pid.strip() and not meta["palomar_id"]:
            meta["palomar_id"] = pid.strip()[:80]
        if purl is not None and not meta["palomar_url"]:
            meta["palomar_url"] = purl
        for zkey, mkey in (("zenodo_concept_doi", "zenodo_concept_doi"), ("zenodo_version_doi", "zenodo_version_doi"), ("zenodo_doi", "zenodo_concept_doi")):
            if isinstance(container.get(zkey), str) and not meta[mkey]:
                if vals := _extract_unique(_ZENODO_DOI_RE, container[zkey], 120, norm_zenodo=True):
                    meta[mkey] = vals[0]

    if meta["palomar_id"] and not meta["palomar_url"] and _PALOMAR_ID_RE.fullmatch(meta["palomar_id"]):
        meta["palomar_url"] = f"https://palomar-registry.org/entry.html?id={meta['palomar_id']}"
    return meta


def recompute_tier2_receipt_digests(receipt: dict[str, Any]) -> tuple[str, str]:
    """Recompute canonical receipt_digest_sha256 and bound_receipt_digest_sha256 from receipt fields."""
    metrics = receipt.get("metrics") if isinstance(receipt.get("metrics"), dict) else {}
    tc_sha = receipt.get("toolchain_sha256")
    if tc_sha is None and isinstance(receipt.get("attestation"), dict):
        tc_sha = receipt["attestation"].get("toolchain_sha256")
    dp = {"ok": receipt.get("ok"), "commit_sha": receipt.get("commit_sha"), "toolchain": receipt.get("toolchain"), "checks": receipt.get("checks"), "axioms_by_theorem": receipt.get("axioms_by_theorem")}
    bp = {**dp, "toolchain_sha256": tc_sha, "lean4checker_mode": metrics.get("lean4checker_mode")}
    return (
        hashlib.sha256(json.dumps(dp, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest(),
        hashlib.sha256(json.dumps(bp, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest(),
    )


def _is_nonneg_int(val: Any) -> bool:
    return isinstance(val, int) and not isinstance(val, bool) and val >= 0


def _validate_receipt_oidc_anchors(
    att: dict[str, Any], repo_url: str | None, attestation_url: str | None, signer_workflow: str | None
) -> tuple[str | None, str | None, bool]:
    att_gh_repo = att.get("github_repository")
    if repo_url is not None and isinstance(att_gh_repo, str) and att_gh_repo.strip():
        norm_chk = normalize_registry_repository_url(repo_url)
        gh_chk = _extract_github_owner_repo(norm_chk)
        if gh_chk is None or gh_chk.lower() != att_gh_repo.strip().lower():
            raise ValueError(f"Receipt attestation.github_repository ({att_gh_repo!r}) != target repository.url ({norm_chk!r})")

    raw_att_url = attestation_url if attestation_url is not None else att.get("attestation_url")
    raw_sw = signer_workflow if signer_workflow is not None else att.get("signer_workflow")
    wf_ref = att.get("github_workflow_ref")
    wf_ref_head = wf_ref.split("@", 1)[0].strip() if isinstance(wf_ref, str) and "@" in wf_ref else None
    if raw_att_url is not None and raw_sw is None and wf_ref_head and "/.github/workflows/" in wf_ref_head:
        raw_sw = wf_ref_head
    if raw_att_url is None and raw_sw is None:
        return None, None, False

    if wf_ref is not None and (not isinstance(wf_ref, str) or (wf_ref.strip() and ("@" not in wf_ref or not wf_ref.split("@", 1)[1].strip() or "/.github/workflows/" not in wf_ref.split("@", 1)[0]))):
        _oidc_err(f"Malformed receipt attestation.github_workflow_ref: {wf_ref!r}")
    if not raw_att_url or not raw_sw:
        _oidc_err("OIDC attestation requires both attestation_url and signer_workflow (complete 4-tuple)")
    m_att = _OIDC_ATTESTATION_URL_RE.fullmatch(raw_att_url) if isinstance(raw_att_url, str) and len(raw_att_url) <= 240 and "\n" not in raw_att_url and "\r" not in raw_att_url and ".." not in raw_att_url else None
    m_sw = _OIDC_SIGNER_WORKFLOW_RE.fullmatch(raw_sw) if isinstance(raw_sw, str) and 25 <= len(raw_sw) <= 260 and "\n" not in raw_sw and "\r" not in raw_sw and ".." not in raw_sw else None
    if m_att is None or not _is_valid_gh_owner(m_att.group(1)):
        _oidc_err(f"Invalid attestation_url: {raw_att_url!r}")
    if m_sw is None or not _is_valid_gh_owner(m_sw.group(1)):
        _oidc_err(f"Invalid signer_workflow: {raw_sw!r}")
    assert m_att is not None and m_sw is not None
    att_repo, sw_repo = f"{m_att.group(1)}/{m_att.group(2)}", f"{m_sw.group(1)}/{m_sw.group(2)}"
    if att_repo.lower() != sw_repo.lower():
        _oidc_err(f"signer_workflow repo ({sw_repo!r}) != attestation_url repo ({att_repo!r})")
    if isinstance(att_gh_repo, str) and att_gh_repo.strip() and att_gh_repo.strip().lower() != att_repo.lower():
        _oidc_err(f"Receipt attestation.github_repository ({att_gh_repo!r}) != OIDC repo ({att_repo!r})")
    if wf_ref_head:
        a_wf, b_wf = wf_ref_head.split("/.github/workflows/", 1), raw_sw.split("/.github/workflows/", 1)
        if a_wf[0].lower() != b_wf[0].lower() or a_wf[1] != b_wf[1]:
            _oidc_err(f"Explicit signer_workflow ({raw_sw!r}) != receipt github_workflow_ref ({wf_ref_head!r})")
    if repo_url is not None:
        norm_repo = normalize_registry_repository_url(repo_url)
        gh_repo = _extract_github_owner_repo(norm_repo)
        if gh_repo is None or gh_repo.lower() != att_repo.lower():
            _oidc_err(f"OIDC anchor repo ({att_repo!r}) != repository.url ({norm_repo!r})")
    return raw_att_url, raw_sw, True


def load_and_validate_tier2_receipt(
    receipt_path: Path, *, expected_commit_sha: str | None = None, repo_url: str | None = None,
    attestation_url: str | None = None, signer_workflow: str | None = None,
) -> dict[str, Any]:
    """Load and cryptographically self-check an upstream Tier 2 `check lean-kernel` JSON receipt."""
    path = Path(receipt_path)
    if _is_registry_path_linked(path):
        msg = f"Symlink or junction rejected for Tier 2 receipt: {path}"
        raise RegistryRecordError(msg, findings=[{"code": ERR_SYMLINK_REJECTED, "message": msg}])
    if not path.exists():
        raise FileNotFoundError(f"Tier 2 receipt file not found: {path}")
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_TIER2_RECEIPT_BYTES:
        raise ValueError(f"Tier 2 receipt is not a regular file or exceeds {MAX_TIER2_RECEIPT_BYTES} bytes: {path}")

    raw_bytes = path.read_bytes()
    receipt_file_sha256 = hashlib.sha256(raw_bytes).hexdigest()
    try:
        receipt = json.loads(raw_bytes.decode("utf-8-sig"), object_pairs_hook=_no_dup_pairs_hook, parse_constant=_reject_non_finite_json_constant)
    except Exception as exc:
        raise ValueError(f"Invalid Tier 2 receipt JSON: {exc}") from exc

    if not isinstance(receipt, dict) or receipt.get("receipt_type") != "lean-kernel-tier2" or receipt.get("ok") is not True:
        raise ValueError("Unsupported, malformed, or failed Tier 2 receipt (expected receipt_type='lean-kernel-tier2', ok=true)")
    tier = receipt.get("tier_reached")
    if not (_is_nonneg_int(tier) and tier >= 2):
        raise ValueError(f"Tier 2 receipt must have tier_reached >= 2, got {tier!r}")
    checks = receipt.get("checks")
    if not isinstance(checks, dict):
        raise ValueError("Tier 2 receipt is missing 'checks' mapping")
    for req_check in ("static_preflight", "lake_build", "kernel_check", "axiom_audit"):
        if checks.get(req_check) != "pass":
            raise ValueError(f"Tier 2 receipt check {req_check!r} must be 'pass', got {checks.get(req_check)!r}")
    comp_chk = checks.get("comparator_check")
    if comp_chk == "structural_fallback":
        raise ValueError("Tier 2 receipt check 'comparator_check' is 'structural_fallback' (rejected fail-closed; re-run `check lean-kernel --require-comparator` with a real Lean comparator)")
    if comp_chk not in ("pass", "not_applicable", None):
        raise ValueError(f"Tier 2 receipt check 'comparator_check' invalid: {comp_chk!r} (fail-closed)")

    disallowed, axioms_by_theorem = receipt.get("disallowed_axioms"), receipt.get("axioms_by_theorem")
    if not isinstance(disallowed, list) or disallowed or not isinstance(axioms_by_theorem, dict) or not axioms_by_theorem:
        raise ValueError("Tier 2 receipt must have empty disallowed_axioms and non-empty axioms_by_theorem")
    for thm, axs in axioms_by_theorem.items():
        if not isinstance(thm, str) or not thm.strip() or not isinstance(axs, list) or any(not isinstance(a, str) or a not in ALLOWED_STANDARD_AXIOMS for a in axs):
            raise ValueError(f"Tier 2 receipt contains malformed or non-standard axiom entry for {thm!r}")
    if isinstance(receipt.get("findings"), list) and any(isinstance(f, dict) and f.get("severity") == "error" for f in receipt["findings"]):
        raise ValueError("Tier 2 receipt contains error-severity findings (fail-closed)")

    metrics = receipt.get("metrics")
    if not isinstance(metrics, dict):
        raise ValueError("Tier 2 receipt is missing 'metrics' mapping")
    for zkey in ("sorry_count", "custom_axiom_count", "native_decide_count", "disallowed_axiom_count"):
        if zkey in metrics and not (_is_nonneg_int(metrics[zkey]) and metrics[zkey] == 0):
            raise ValueError(f"Tier 2 receipt reports non-zero or invalid {zkey}: {metrics[zkey]!r}")
    for ikey in ("lean_files", "lean_lines", "theorems_audited"):
        if ikey in metrics and metrics[ikey] is not None and not _is_nonneg_int(metrics[ikey]):
            raise ValueError(f"Tier 2 receipt metric {ikey!r} must be a non-negative integer, got {metrics[ikey]!r}")

    rec_sha = receipt.get("commit_sha")
    if not isinstance(rec_sha, str) or not COMMIT_SHA_RE.fullmatch(rec_sha) or rec_sha == ZERO_COMMIT_SHA:
        raise ValueError(f"Tier 2 receipt has missing or invalid 40-hex commit_sha: {rec_sha!r}")
    if expected_commit_sha is not None and rec_sha != expected_commit_sha:
        raise ValueError(f"Tier 2 receipt commit_sha ({rec_sha}) != target commit_sha ({expected_commit_sha})")

    att = receipt.get("attestation")
    if not isinstance(att, dict):
        raise ValueError("Tier 2 receipt is missing 'attestation' object")
    if att.get("subject_commit_sha") is not None and att.get("subject_commit_sha") != rec_sha:
        raise ValueError(f"Tier 2 receipt attestation.subject_commit_sha ({att.get('subject_commit_sha')!r}) != commit_sha ({rec_sha!r})")
    top_tc, att_tc = receipt.get("toolchain_sha256"), att.get("toolchain_sha256")
    if top_tc is not None and att_tc is not None and top_tc != att_tc:
        raise ValueError("Tier 2 receipt toolchain_sha256 disagrees with attestation.toolchain_sha256")
    tc_sha = top_tc if top_tc is not None else att_tc
    if metrics.get("toolchain_sha256") is not None and metrics.get("toolchain_sha256") != tc_sha:
        raise ValueError("Tier 2 receipt metrics.toolchain_sha256 disagrees with toolchain_sha256")
    if receipt.get("toolchain") is not None and not isinstance(receipt.get("toolchain"), str):
        raise ValueError(f"Tier 2 receipt toolchain must be a string or null, got {receipt.get('toolchain')!r}")
    tc_binding = receipt.get("toolchain_binding")
    if tc_binding is not None:
        if not isinstance(tc_binding, dict) or tc_binding.get("toolchain_sha256") != tc_sha:
            raise ValueError("Tier 2 receipt toolchain_binding.toolchain_sha256 disagrees with toolchain_sha256")
        has_binding_body = "files" in tc_binding or "schema_version" in tc_binding
        if "toolchain" in tc_binding or has_binding_body:
            if tc_binding.get("toolchain") != receipt.get("toolchain"):
                raise ValueError("Tier 2 receipt toolchain_binding.toolchain disagrees with receipt toolchain")
        if has_binding_body:
            tc_files = tc_binding.get("files")
            if tc_binding.get("schema_version") != "1.0" or not isinstance(tc_files, dict):
                raise ValueError("Tier 2 receipt toolchain_binding has unsupported schema_version or malformed files")
            for fk, fv in tc_files.items():
                if not (isinstance(fk, str) and fk in TOOLCHAIN_BINDING_FILES and isinstance(fv, str) and _HEX64_RE.fullmatch(fv)):
                    raise ValueError(f"Tier 2 receipt toolchain_binding.files contains invalid entry {fk!r}")
            if "manifest_locked" in tc_binding:
                if not isinstance(tc_binding["manifest_locked"], bool) or tc_binding["manifest_locked"] != ("lake-manifest.json" in tc_files):
                    raise ValueError("Tier 2 receipt toolchain_binding.manifest_locked disagrees with files")
            tc_canon = hashlib.sha256(
                json.dumps(
                    {"schema_version": tc_binding["schema_version"], "toolchain": tc_binding.get("toolchain"), "files": tc_files},
                    sort_keys=True, separators=(",", ":"), ensure_ascii=False,
                ).encode("utf-8")
            ).hexdigest()
            if tc_canon != tc_sha:
                raise ValueError("Tier 2 receipt toolchain_binding canonical hash disagrees with toolchain_sha256")
        if "runtime_versions" in tc_binding:
            rv = tc_binding["runtime_versions"]
            validate_runtime_versions(rv)
            rv_lchk = rv.get("leanchecker")
            m_mode = metrics.get("lean4checker_mode")
            if isinstance(rv_lchk, dict):
                if not isinstance(m_mode, str) or not m_mode.strip():
                    raise ValueError(
                        f"Tier 2 receipt toolchain_binding.runtime_versions.leanchecker.mode "
                        f"({rv_lchk.get('mode')!r}) requires a matching non-empty string "
                        f"metrics.lean4checker_mode (got {m_mode!r})"
                    )
                if rv_lchk.get("mode") != m_mode.strip():
                    raise ValueError(
                        f"Tier 2 receipt toolchain_binding.runtime_versions.leanchecker.mode "
                        f"({rv_lchk.get('mode')!r}) disagrees with metrics.lean4checker_mode ({m_mode.strip()!r})"
                    )
    bound_digest = att.get("bound_receipt_digest_sha256")
    if not isinstance(tc_sha, str) or not _HEX64_RE.fullmatch(tc_sha) or tc_sha == _ZERO_SHA256:
        raise ValueError(f"Tier 2 receipt has invalid or all-zero toolchain_sha256: {tc_sha!r}")
    if not isinstance(bound_digest, str) or not _HEX64_RE.fullmatch(bound_digest) or bound_digest == _ZERO_SHA256:
        raise ValueError(f"Tier 2 receipt has invalid or all-zero bound_receipt_digest_sha256: {bound_digest!r}")
    recomp_digest, recomp_bound = recompute_tier2_receipt_digests(receipt)
    if (att.get("receipt_digest_sha256") is not None and att["receipt_digest_sha256"] != recomp_digest) or bound_digest != recomp_bound:
        raise ValueError("Tier 2 receipt digest mismatch (tampered payload)")

    resolved_att_url, resolved_sw, oidc_attested = _validate_receipt_oidc_anchors(att, repo_url, attestation_url, signer_workflow)
    return {
        "receipt": receipt, "receipt_file_sha256": receipt_file_sha256, "commit_sha": rec_sha,
        "toolchain": receipt.get("toolchain") if isinstance(receipt.get("toolchain"), str) else None,
        "toolchain_sha256": tc_sha, "bound_receipt_digest_sha256": bound_digest,
        "signer_workflow": resolved_sw, "attestation_url": resolved_att_url,
        "oidc_attested": oidc_attested, "metrics": metrics, "theorems_audited": len(axioms_by_theorem),
    }


def _is_safe_statement_in_repo(stmt_rel: str, repo_dir: Path | None) -> bool:
    if not stmt_rel or len(stmt_rel) > 200 or stmt_rel.startswith("/") or "\\" in stmt_rel or WINDOWS_DRIVE_RE.match(stmt_rel) or not stmt_rel.endswith(".lean"):
        return False
    parts = stmt_rel.split("/")
    if any(p in ("", ".", "..") or p in IGNORED_LEAN_DIRS for p in parts) or parts[0].lower() == "scripts":
        return False
    if repo_dir is None:
        return True
    sp = repo_dir / stmt_rel
    cur = sp
    while cur != repo_dir and cur.parent != cur:
        if _is_path_component_linked(cur):
            return False
        cur = cur.parent
    return is_within_root(sp, repo_dir) and _is_safe_regular_file(sp)


def enrich_registry_manifest(
    manifest: dict[str, Any], *, repo_dir: Path | None = None, allow_meta_scripts: bool = False,
    formalization_meta: dict[str, Any] | None = None, lean_report: dict[str, Any] | None = None,
    receipt_info: dict[str, Any] | None = None, extra_external_refs: dict[str, Any] | None = None,
    preserve_statement_path: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Enrich a starter `/registry` manifest with formalization.yaml v0.4, check lean, and Tier 2 receipt."""
    if manifest.get("kind") != "registry":
        raise ValueError("enrich_registry_manifest only supports kind='registry' records (disallowed on /library packs)")
    out = copy.deepcopy(manifest)
    info: dict[str, Any] = {
        "formalization_yaml_version": None, "static_lean_checked": False,
        "tier2_receipt_absorbed": False, "oidc_attested": False,
    }

    if repo_dir is not None:
        lean_report = lean_report if lean_report is not None else check_lean_repo(repo_dir, allow_meta_scripts=allow_meta_scripts)
        if not lean_report.get("ok"):
            errs = [f"{f.get('code')}:{f.get('file')}:{f.get('line')} ({f.get('message')})" for f in (lean_report.get("findings") or []) if f.get("severity") == "error"]
            raise ValueError("Static `check lean` failed (fail-closed; *Challenge.lean sorry boundary enforced): " + "; ".join(errs[:5] or [str(lean_report.get("error") or "unknown")]))
        info["static_lean_checked"] = True
        formalization_meta = formalization_meta if formalization_meta is not None else parse_formalization_metadata(repo_dir, check_files=True)

    fmeta = formalization_meta or {"present": False, "version": None}
    if fmeta.get("present"):
        info["formalization_yaml_version"] = fmeta.get("version")
        if fmeta.get("title"):
            cand_title = str(fmeta["title"]).strip()[:140]
            out["title"] = cand_title if len(cand_title) >= 4 else f"{cand_title} Formalization"[:140]
        if fmeta.get("description") and len((desc := " ".join(str(fmeta["description"]).split()))[:400].strip()) >= 16:
            out["summary"], out["public_spec"]["problem"] = desc[:400].strip(), desc[:600].strip()
        if (v04_author := _extract_author_from_v04(fmeta.get("authors_raw"), out.get("author"))) is not None:
            out["author"] = v04_author
        if not preserve_statement_path and fmeta.get("statement_file"):
            cand_sf = str(fmeta["statement_file"]).strip().replace("\\", "/")
            if _is_safe_statement_in_repo(cand_sf, repo_dir):
                out["repository"]["statement_path"] = out["payload"]["entrypoint"] = cand_sf

    ver, metrics = out["verification"], dict(out["verification"].get("metrics") or {})
    if lean_report is not None:
        lm = lean_report.get("metrics") or {}
        if lm.get("sorry_count", 0) != 0:
            raise ValueError(f"Static `check lean` detected non-zero sorry_count={lm.get('sorry_count')}")
        ver["tier_reached"] = max(int(ver.get("tier_reached", 0)), 1)
        if lean_report.get("toolchain") and len(str(lean_report["toolchain"])) <= 80:
            ver["toolchain"] = str(lean_report["toolchain"]).strip()
        metrics.update({"lean_files": int(lm.get("lean_files", 0)), "lean_lines": int(lm.get("lean_lines", 0)), "sorry_count": int(lm.get("sorry_count", 0)), "custom_axioms": int(lm.get("custom_axiom_count", 0)), "native_decide_count": int(lm.get("native_decide_count", 0)), "standard_axioms_only": True, "review_guide": bool(lm.get("has_review_guide", False))})
        for opt_k in ("formalization_yaml_version", "allow_meta_scripts"):
            if lm.get(opt_k):
                metrics[opt_k] = lm[opt_k]
        if repo_dir is not None and out["repository"].get("statement_path") and _is_safe_statement_in_repo(out["repository"]["statement_path"], repo_dir):
            metrics["statement_lines"] = len((repo_dir / out["repository"]["statement_path"]).read_text(encoding="utf-8-sig", errors="replace").splitlines())
        if not fmeta.get("description") and metrics.get("lean_files") and (len(out["summary"]) < 40 or out["summary"].startswith("Audit-ready VeriCrate")):
            topic_s = f" ({', '.join(fmeta['arxiv_classes'])})" if fmeta.get("arxiv_classes") else ""
            out["summary"] = f"Lean 4 formalization ({metrics['lean_lines']:,} lines across {metrics['lean_files']} files, 0 sorry, standard axioms only){topic_s}."[:400]
            out["public_spec"]["problem"] = f"Machine-checked Lean 4 specification and proof for '{out['title']}'."[:600]

    if fmeta.get("main_results"):
        metrics["main_results_count"] = len(fmeta["main_results"])
    if fmeta.get("arxiv_classes"):
        metrics["topic"] = ", ".join(fmeta["arxiv_classes"])

    if receipt_info is not None:
        rm = receipt_info["metrics"]
        if lean_report is not None:
            lm = lean_report.get("metrics") or {}
            for k in ("lean_files", "lean_lines"):
                if k in rm:
                    if not _is_nonneg_int(rm[k]):
                        raise ValueError(f"Tier 2 receipt metric {k!r} must be a non-negative integer, got {rm[k]!r}")
                    if rm[k] != int(lm.get(k, -1)):
                        raise ValueError(f"Tier 2 receipt {k} ({rm[k]}) != local repo ({lm.get(k)})")
            if receipt_info.get("toolchain") and lean_report.get("toolchain") and receipt_info["toolchain"].strip() != str(lean_report["toolchain"]).strip():
                raise ValueError(f"Tier 2 receipt toolchain ({receipt_info['toolchain']!r}) != local repo ({lean_report['toolchain']!r})")
        if repo_dir is not None:
            tc_binding, tc_errs = compute_toolchain_binding(repo_dir, lean_report.get("toolchain") if lean_report else receipt_info.get("toolchain"))
            if tc_errs or tc_binding["toolchain_sha256"] != receipt_info["toolchain_sha256"]:
                raise ValueError(f"Local repo toolchain_sha256 binding error or mismatch with Tier 2 receipt: {tc_errs[0].get('message') if tc_errs else tc_binding['toolchain_sha256']}")
        ver["tier_reached"] = 2
        if receipt_info.get("toolchain") and len(receipt_info["toolchain"]) <= 80:
            ver["toolchain"] = receipt_info["toolchain"]
        ver["checks"]["kernel_check"], ver["checks"]["oidc_attested"] = "pass", bool(receipt_info["oidc_attested"])
        ver["toolchain_sha256"], ver["bound_receipt_digest_sha256"] = receipt_info["toolchain_sha256"], receipt_info["bound_receipt_digest_sha256"]
        if receipt_info["oidc_attested"]:
            ver["signer_workflow"], ver["attestation_url"] = receipt_info["signer_workflow"], receipt_info["attestation_url"]
        for k_src, k_dst in (("lean_files", "lean_files"), ("lean_lines", "lean_lines"), ("sorry_count", "sorry_count"), ("custom_axiom_count", "custom_axioms"), ("native_decide_count", "native_decide_count"), ("theorems_audited", "theorems_audited")):
            if k_src in rm and rm[k_src] is not None:
                if not _is_nonneg_int(rm[k_src]):
                    raise ValueError(f"Tier 2 receipt metric {k_src!r} must be a non-negative integer, got {rm[k_src]!r}")
                metrics[k_dst] = rm[k_src]
        for k_src in ("lean4checker_mode", "comparator_mode"):
            if isinstance(rm.get(k_src), str):
                metrics[k_src] = rm[k_src]
        if isinstance(rm.get("transitive_fresh_replay"), bool):
            metrics["transitive_fresh_replay"] = rm["transitive_fresh_replay"]
        metrics["standard_axioms_only"] = True
        info["tier2_receipt_absorbed"], info["oidc_attested"] = True, bool(receipt_info["oidc_attested"])
    else:
        ver["checks"].setdefault("kernel_check", "not_applicable")
    if metrics:
        ver["metrics"] = metrics

    ext_refs: dict[str, Any] = dict(out.get("external_refs") or {})
    arxiv_ids = list(dict.fromkeys([*(ext_refs.get("arxiv_ids") or []), *(a for a in (list(fmeta.get("arxiv_ids") or []) + list((extra_external_refs or {}).get("arxiv_ids") or [])) if isinstance(a, str) and len(a) <= 40)]))
    for src_map in (fmeta, extra_external_refs if isinstance(extra_external_refs, dict) else {}):
        for k in ("zenodo_concept_doi", "zenodo_version_doi", "palomar_id", "palomar_url"):
            val = _valid_https_url(src_map.get(k)) if k == "palomar_url" else (src_map.get(k).strip() if isinstance(src_map.get(k), str) and src_map.get(k).strip() else None)
            if val is not None and k not in ext_refs:
                ext_refs[k] = val
    if "zenodo_concept_doi" not in ext_refs and "zenodo_version_doi" not in ext_refs and (zdois := list(fmeta.get("zenodo_dois") or [])):
        ext_refs["zenodo_concept_doi"] = zdois[0]
        if len(zdois) > 1:
            ext_refs["zenodo_version_doi"] = zdois[1]
    if arxiv_ids:
        ext_refs["arxiv_ids"] = arxiv_ids
    if ext_refs:
        out["external_refs"] = ext_refs

    stmt_p = out["repository"].get("statement_path")
    fmp = ["Unchecked proof gaps (sorry) or undocumented custom axioms in formal claims", "Floating branch references without 40-hex commit-SHA pinning"]
    if stmt_p:
        fmp.append(f"Proof-tactic leakage inside isolated statement file ({stmt_p})")
    if receipt_info and receipt_info["oidc_attested"]:
        fmp.append("Unverified CI provenance claims without GitHub OIDC Sigstore attestation")
    out["public_spec"]["failure_modes_prevented"] = [x[:200] for x in fmp[:10]]

    iface_lines = [f"Repository: {out['repository']['url']} @ {out['repository']['commit_sha'][:12]}"]
    if ver.get("toolchain"):
        iface_lines.append(f"Toolchain: {ver['toolchain']}")
    if stmt_p:
        iface_lines.append(f"Statement: {stmt_p}" + (f" ({metrics['statement_lines']} lines)" if "statement_lines" in metrics else ""))
    if fmeta.get("main_results"):
        iface_lines.append("Main results: " + ", ".join(f"{r['declaration']} ({r['file']})" for r in fmeta["main_results"][:5]))
    if fmeta.get("source_dois"):
        iface_lines.append("Source DOIs: " + ", ".join(fmeta["source_dois"][:3]))
    out["public_spec"]["sample_interface"] = "\n".join(iface_lines)[:1200]

    tags = list(out.get("tags") or ["lean4", "formal-spec"])
    for cond, tname in ((bool(stmt_p), "proof-free-spec"), (bool(ext_refs.get("palomar_id")), "palomar-indexed"), (bool(receipt_info and receipt_info["oidc_attested"]), "oidc-attested")):
        if cond and tname not in tags:
            tags.append(tname)
    tags.extend(nt for t in (fmeta.get("tags") or []) if (nt := _normalize_tag(t)) and nt not in tags)
    out["tags"] = tags[:12]

    if ver.get("bound_receipt_digest_sha256") == compute_record_sha256(out):
        _oidc_err("verification.bound_receipt_digest_sha256 must not equal canonical record bundle_sha256")
    return out, info
