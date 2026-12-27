"""Shared /registry record integrity validation, canonical install snippets, and sealing."""

from __future__ import annotations

import contextlib
import copy
import errno
import ipaddress
import json
import math
import os
import re
import secrets
import stat
import sys
from pathlib import Path
from typing import Any, Callable, NoReturn
from urllib.parse import urlparse

from .hashing import (
    _is_link_or_junction as _default_is_link_or_junction,
    compute_bundle_sha256,
    compute_record_sha256,
)
from .schema_validator import default_schema_path, validate_verified_item

_is_link_or_junction = _default_is_link_or_junction

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,63}$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}$")
ZERO_COMMIT_SHA = "0" * 40
_HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
    r"(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_PUBLIC_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9](?:[a-z0-9-]{0,57}[a-z0-9])?)$")
_PORT_RE = re.compile(r"^[1-9][0-9]{0,4}$")
_SHELL_META_CHARS = frozenset(";&|$`(){}[]<>?*#!~'\"\\%^=,")
MAX_REGISTRY_RECORD_BYTES = 1_048_576  # 1 MiB

SUPPORTED_PACK_TARGETS: tuple[str, ...] = ("claude", "cursor", "codex", "antigravity", "mcp")
ALLOWED_REGISTRY_TARGETS: frozenset[str] = frozenset({"lean4", "mcp"})

ERR_SYMLINK_REJECTED = "registry_symlink_rejected"
ERR_INVALID_RECORD = "invalid_registry_record"
ERR_JSON_PARSE = "json_parse_error"
ERR_SCHEMA_VIOLATION = "schema_violation"
ERR_INVALID_KIND = "invalid_registry_kind"
ERR_INVALID_ID = "invalid_registry_id"
ERR_SLUG_FILENAME_MISMATCH = "slug_filename_mismatch"
ERR_GATED_DISALLOWED = "registry_gated_disallowed"
ERR_INVALID_TRACK = "invalid_registry_track"
ERR_INVALID_TARGETS = "invalid_registry_targets"
ERR_SECRETS_ACCESS_DISALLOWED = "registry_secrets_access_disallowed"
ERR_INVALID_REPOSITORY_URL = "invalid_repository_url"
ERR_INVALID_COMMIT_SHA = "invalid_repository_commit_sha"
ERR_RECORD_SHA256_MISMATCH = "record_sha256_mismatch"
ERR_RECORD_ALREADY_EXISTS = "registry_record_already_exists"
ERR_INVALID_OIDC_ANCHOR = "invalid_oidc_anchor"

OIDC_ANCHOR_FIELDS: tuple[str, ...] = (
    "toolchain_sha256",
    "bound_receipt_digest_sha256",
    "signer_workflow",
    "attestation_url",
)
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_ZERO_SHA256 = "0" * 64
_OIDC_SIGNER_WORKFLOW_RE = re.compile(
    r"^([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9][A-Za-z0-9_.-]{0,99})/\.github/workflows/[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.ya?ml$"
)
_OIDC_ATTESTATION_URL_RE = re.compile(
    r"^https://github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,38}))/([A-Za-z0-9][A-Za-z0-9_.-]{0,99})/attestations/[1-9][0-9]{0,19}$"
)

_WIN_LINK_REPARSE_TAGS = frozenset(
    t for t in (getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0), getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0)) if t
)


class RegistryRecordError(ValueError):
    """Fail-closed /registry record error carrying structured machine-readable findings."""

    def __init__(self, message: str, *, findings: list[dict[str, str]] | None = None) -> None:
        super().__init__(message)
        self.findings: list[dict[str, str]] = list(findings) if findings else []


def _raise_record_error(code: str, message: str) -> NoReturn:
    raise RegistryRecordError(message, findings=[{"code": code, "message": message}])


def _no_dup_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON object key {k!r} (fail-closed)")
        out[k] = v
    return out


def _reject_non_finite_json_constant(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant {token!r} is disallowed (fail-closed)")


def _check_json_record_serializable(obj: Any) -> str | None:
    if isinstance(obj, float) and not math.isfinite(obj):
        return "Registry record contains non-finite numeric value (NaN/Infinity)"
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                return f"Registry record contains non-string object key {k!r}"
            err = _check_json_record_serializable(v)
            if err:
                return err
    elif isinstance(obj, (list, tuple)):
        for item in obj:
            err = _check_json_record_serializable(item)
            if err:
                return err
    return None


def load_registry_record_json(raw_bytes: bytes) -> Any:
    """Strictly parse UTF-8 JSON bytes, rejecting oversize inputs, duplicate keys, and NaN/Infinity."""
    if not isinstance(raw_bytes, (bytes, bytearray)):
        _raise_record_error(ERR_JSON_PARSE, "Registry record input must be bytes")
    if len(raw_bytes) > MAX_REGISTRY_RECORD_BYTES:
        _raise_record_error(ERR_INVALID_RECORD, f"Registry record exceeds maximum allowed size ({len(raw_bytes)} > {MAX_REGISTRY_RECORD_BYTES} bytes)")
    try:
        return json.loads(
            bytes(raw_bytes).decode("utf-8-sig"),
            object_pairs_hook=_no_dup_pairs_hook,
            parse_constant=_reject_non_finite_json_constant,
        )
    except RegistryRecordError:
        raise
    except Exception as exc:
        _raise_record_error(ERR_JSON_PARSE, f"Invalid JSON in registry record: {exc}")


def _is_path_component_linked(path: Path) -> bool:
    """Check symlink/NTFS junction specifically to avoid Windows cloud-file reparse false positives."""
    if _is_link_or_junction is not _default_is_link_or_junction and _is_link_or_junction(path):
        return True
    with contextlib.suppress(OSError):
        if path.is_symlink():
            return True
    if hasattr(path, "is_junction"):
        with contextlib.suppress(OSError):
            if path.is_junction():
                return True
    if _WIN_LINK_REPARSE_TAGS:
        with contextlib.suppress(OSError):
            if getattr(os.lstat(path), "st_reparse_tag", 0) in _WIN_LINK_REPARSE_TAGS:
                return True
    return False


def _is_registry_path_linked(path: Path) -> bool:
    """Return True if path or any lexical/resolved ancestor is a symlink or NTFS junction."""
    p = Path(path)
    if _is_path_component_linked(p):
        return True
    darwin_sys = {"/var", "/tmp", "/etc"} if sys.platform == "darwin" else set()

    def _walk_ancestors(start: Path) -> bool:
        cur = start
        while True:
            if str(cur) not in darwin_sys and _is_path_component_linked(cur):
                return True
            if cur == cur.parent:
                break
            cur = cur.parent
        return False

    if p.parent != p and _walk_ancestors(p.parent):
        return True
    if not p.is_absolute():
        abs_p = Path.cwd() / p
        if _walk_ancestors(abs_p):
            return True
    try:
        resolved_parent = p.parent.resolve(strict=False)
    except OSError:
        resolved_parent = None
    if resolved_parent is not None and _walk_ancestors(resolved_parent):
        return True
    return False


def normalize_registry_repository_url(url: Any) -> str:
    """Validate an https:// repository URL and return a canonical base URL without trailing '/' or '.git'."""
    if not isinstance(url, str) or not url:
        raise ValueError("Registry repository.url must be a non-empty https:// string")
    if url != url.strip():
        raise ValueError(f"Registry repository.url must not have leading or trailing whitespace: {url!r}")
    if any(ord(ch) <= 0x20 or ord(ch) >= 0x7F or ch.isspace() for ch in url):
        raise ValueError(f"Registry repository.url contains disallowed whitespace, control, or non-ASCII characters: {url!r}")
    if any(ch in _SHELL_META_CHARS for ch in url):
        raise ValueError(f"Registry repository.url contains disallowed shell metacharacters: {url!r}")
    if not url.startswith("https://"):
        raise ValueError(f"Registry repository.url must use https:// scheme: {url!r}")

    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise ValueError(f"Invalid https:// registry repository.url: {url!r}")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc or "@" in url:
        raise ValueError(f"Registry repository.url must not contain userinfo or '@': {url!r}")
    if parsed.params or parsed.query or parsed.fragment:
        raise ValueError(f"Registry repository.url must not contain params, query, or fragment: {url!r}")

    host = (parsed.hostname or "").lower()
    if not host or len(host) > 253 or not _HOSTNAME_RE.fullmatch(host):
        raise ValueError(f"Registry repository.url must use a public DNS hostname: {url!r}")
    if host == "localhost" or host.endswith(".localhost"):
        raise ValueError(f"Registry repository.url must not target localhost: {url!r}")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError(f"Registry repository.url must not use an IP literal hostname: {url!r}")
    tld = host.rsplit(".", 1)[1]
    if not _PUBLIC_TLD_RE.fullmatch(tld):
        raise ValueError(f"Registry repository.url hostname has invalid or numeric TLD {tld!r}: {url!r}")

    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError(f"Registry repository.url has invalid port: {url!r}") from exc
    if ":" in parsed.netloc:
        raw_port = parsed.netloc.rsplit(":", 1)[1]
        if not _PORT_RE.fullmatch(raw_port) or port is None or not (1 <= port <= 65535):
            raise ValueError(f"Registry repository.url has invalid port {raw_port!r}: {url!r}")

    canonical_netloc = host if (port is None or port == 443) else f"{host}:{port}"

    if "//" in parsed.path:
        raise ValueError(f"Registry repository.url contains empty or traversal path segment: {url!r}")
    trimmed_path = parsed.path[:-1] if parsed.path.endswith("/") else parsed.path
    if not trimmed_path.startswith("/") or len(trimmed_path) <= 1:
        raise ValueError(f"Registry repository.url must include a non-empty repository path: {url!r}")

    segments = trimmed_path[1:].split("/")
    if any(seg in ("", ".", "..") for seg in segments):
        raise ValueError(f"Registry repository.url contains empty or traversal path segment: {url!r}")

    last = segments[-1]
    while last.lower().endswith(".git"):
        last = last[:-4]
    if not last or last in (".", ".."):
        raise ValueError(f"Registry repository.url has empty or invalid repository name after stripping '.git': {url!r}")
    segments[-1] = last
    return f"https://{canonical_netloc}/{'/'.join(segments)}"


def _is_valid_gh_owner(owner: str) -> bool:
    return bool(owner) and not owner.endswith("-") and "--" not in owner


def _extract_github_owner_repo(normalized_repo_url: str | None) -> str | None:
    if not normalized_repo_url:
        return None
    parsed = urlparse(normalized_repo_url)
    if parsed.scheme != "https" or (parsed.hostname or "").lower() != "github.com" or parsed.port not in (None, 443):
        return None
    parts = parsed.path.strip("/").split("/")
    if len(parts) != 2 or not parts[0] or not parts[1]:
        return None
    return f"{parts[0]}/{parts[1]}"


def _validate_oidc_anchors(
    record: dict[str, Any],
    repo_base_url: str | None,
    add_finding: Callable[[str, str], None],
) -> None:
    ver = record.get("verification")
    if not isinstance(ver, dict):
        return

    declared_bundle_sha = record.get("bundle_sha256")
    for sha_key in ("toolchain_sha256", "bound_receipt_digest_sha256"):
        if sha_key in ver:
            val = ver[sha_key]
            if not isinstance(val, str) or "\n" in val or "\r" in val or not _HEX64_RE.fullmatch(val):
                add_finding(
                    ERR_INVALID_OIDC_ANCHOR,
                    f"verification.{sha_key} must be a 64-character lowercase hex SHA-256 string, got {val!r}",
                )
            elif val == _ZERO_SHA256:
                add_finding(
                    ERR_INVALID_OIDC_ANCHOR,
                    f"verification.{sha_key} must not be the all-zero SHA-256 placeholder",
                )
            elif sha_key == "bound_receipt_digest_sha256" and isinstance(declared_bundle_sha, str) and val == declared_bundle_sha:
                add_finding(
                    ERR_INVALID_OIDC_ANCHOR,
                    "verification.bound_receipt_digest_sha256 must be the upstream Tier 2 attestation digest and must not equal bundle_sha256",
                )

    sw_owner_repo: str | None = None
    if "signer_workflow" in ver:
        sw = ver["signer_workflow"]
        m_sw = (
            _OIDC_SIGNER_WORKFLOW_RE.fullmatch(sw)
            if isinstance(sw, str) and 25 <= len(sw) <= 260 and "\n" not in sw and "\r" not in sw and ".." not in sw
            else None
        )
        if m_sw is None or not _is_valid_gh_owner(m_sw.group(1)):
            add_finding(
                ERR_INVALID_OIDC_ANCHOR,
                f"verification.signer_workflow is malformed or contains disallowed owner/traversal pattern: {sw!r}",
            )
        else:
            sw_owner_repo = f"{m_sw.group(1)}/{m_sw.group(2)}"

    att_owner_repo: str | None = None
    if "attestation_url" in ver:
        att_url = ver["attestation_url"]
        m_att = (
            _OIDC_ATTESTATION_URL_RE.fullmatch(att_url)
            if isinstance(att_url, str) and len(att_url) <= 240 and "\n" not in att_url and "\r" not in att_url and ".." not in att_url
            else None
        )
        if m_att is None or not _is_valid_gh_owner(m_att.group(1)):
            add_finding(
                ERR_INVALID_OIDC_ANCHOR,
                f"verification.attestation_url is malformed or contains disallowed owner/traversal pattern: {att_url!r}",
            )
        else:
            att_owner_repo = f"{m_att.group(1)}/{m_att.group(2)}"

    checks = ver.get("checks")
    oidc_attested = isinstance(checks, dict) and checks.get("oidc_attested") is True
    has_oidc_url_or_wf = ("attestation_url" in ver) or ("signer_workflow" in ver)
    has_bound_digest = "bound_receipt_digest_sha256" in ver

    if has_oidc_url_or_wf or has_bound_digest:
        tier_reached = ver.get("tier_reached")
        if not (isinstance(tier_reached, int) and not isinstance(tier_reached, bool) and tier_reached >= 2):
            add_finding(
                ERR_INVALID_OIDC_ANCHOR,
                f"Tier 2 OIDC/receipt anchor fields require verification.tier_reached >= 2, got {tier_reached!r}",
            )
        if not (isinstance(checks, dict) and checks.get("kernel_check") == "pass"):
            add_finding(
                ERR_INVALID_OIDC_ANCHOR,
                "Tier 2 OIDC/receipt anchor fields require verification.checks.kernel_check == 'pass'",
            )
        if has_bound_digest and "toolchain_sha256" not in ver and not has_oidc_url_or_wf:
            add_finding(
                ERR_INVALID_OIDC_ANCHOR,
                "verification.bound_receipt_digest_sha256 requires verification.toolchain_sha256",
            )

    if has_oidc_url_or_wf:
        if not oidc_attested:
            add_finding(
                ERR_INVALID_OIDC_ANCHOR,
                "verification.attestation_url and verification.signer_workflow require verification.checks.oidc_attested = true",
            )
        missing_anchors = [k for k in OIDC_ANCHOR_FIELDS if k not in ver]
        if missing_anchors:
            add_finding(
                ERR_INVALID_OIDC_ANCHOR,
                f"OIDC attestation anchor requires complete 4-tuple {list(OIDC_ANCHOR_FIELDS)}; missing: {missing_anchors}",
            )
        repo_owner_repo = _extract_github_owner_repo(repo_base_url)
        if repo_base_url is not None and repo_owner_repo is None:
            add_finding(
                ERR_INVALID_OIDC_ANCHOR,
                f"GitHub OIDC anchors require a https://github.com/<owner>/<repo> repository.url, got {repo_base_url!r}",
            )
        if sw_owner_repo is not None and att_owner_repo is not None and sw_owner_repo.lower() != att_owner_repo.lower():
            add_finding(
                ERR_INVALID_OIDC_ANCHOR,
                f"verification.signer_workflow repo ({sw_owner_repo!r}) does not match verification.attestation_url repo ({att_owner_repo!r})",
            )
        if repo_owner_repo is not None:
            if sw_owner_repo is not None and sw_owner_repo.lower() != repo_owner_repo.lower():
                add_finding(
                    ERR_INVALID_OIDC_ANCHOR,
                    f"verification.signer_workflow repo ({sw_owner_repo!r}) does not match repository.url ({repo_owner_repo!r})",
                )
            if att_owner_repo is not None and att_owner_repo.lower() != repo_owner_repo.lower():
                add_finding(
                    ERR_INVALID_OIDC_ANCHOR,
                    f"verification.attestation_url repo ({att_owner_repo!r}) does not match repository.url ({repo_owner_repo!r})",
                )


def validate_registry_record_integrity(
    record: Any,
    *,
    record_path: Path | None = None,
    expected_slug: str | None = None,
    schema_path: Path | None = None,
    check_schema: bool = True,
    check_hash: bool = True,
) -> list[dict[str, str]]:
    """Validate fail-closed integrity invariants for a /registry VerifiedItem record.

    Returns a list of `{"code": str, "message": str}` findings (empty list means pass).
    """
    findings: list[dict[str, str]] = []

    def _add(code: str, message: str) -> None:
        findings.append({"code": code, "message": message})

    if record_path is not None:
        if _is_registry_path_linked(record_path):
            _add(ERR_SYMLINK_REJECTED, f"Symlink or junction rejected for registry record: {record_path}")
        elif record_path.exists():
            try:
                st = os.lstat(record_path)
            except OSError as exc:
                _add(ERR_INVALID_RECORD, f"Cannot stat registry record path {record_path}: {exc}")
            else:
                if not stat.S_ISREG(st.st_mode):
                    _add(ERR_INVALID_RECORD, f"Registry record path is not a regular file: {record_path}")

    if not isinstance(record, dict):
        _add(ERR_INVALID_RECORD, "Registry record must be a JSON object")
        return findings

    ser_err = _check_json_record_serializable(record)
    if ser_err is None:
        try:
            json.dumps(record, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
        except (TypeError, ValueError, UnicodeEncodeError) as exc:
            ser_err = f"Registry record is not strictly UTF-8 JSON-serializable: {exc}"
    if ser_err is not None:
        _add(ERR_INVALID_RECORD, ser_err)

    if check_schema and ser_err is None:
        effective_schema = schema_path if schema_path is not None else default_schema_path()
        if _is_registry_path_linked(effective_schema):
            _add(ERR_SYMLINK_REJECTED, f"Symlink or junction rejected for schema path: {effective_schema}")
        else:
            for err in validate_verified_item(record, schema_path=effective_schema):
                _add(ERR_SCHEMA_VIOLATION, err)

    kind = record.get("kind")
    if kind != "registry":
        _add(ERR_INVALID_KIND, f"Registry record must have kind='registry', got {kind!r}")

    track = record.get("track")
    if track != "formal-spec":
        _add(ERR_INVALID_TRACK, f"Registry record must have track='formal-spec', got {track!r}")

    targets = record.get("targets")
    if (
        not isinstance(targets, list)
        or not targets
        or not all(isinstance(t, str) for t in targets)
        or len(targets) != len(set(targets))
        or not set(targets).issubset(ALLOWED_REGISTRY_TARGETS)
        or "lean4" not in targets
    ):
        _add(
            ERR_INVALID_TARGETS,
            f"Registry record targets must be a unique subset of {sorted(ALLOWED_REGISTRY_TARGETS)} containing 'lean4', got {targets!r}",
        )

    perms = record.get("permissions")
    if not isinstance(perms, dict) or perms.get("secrets_access") is not False:
        _add(ERR_SECRETS_ACCESS_DISALLOWED, "Registry records must declare permissions.secrets_access = false")

    record_id = record.get("id")
    if not isinstance(record_id, str) or not SLUG_RE.fullmatch(record_id):
        _add(ERR_INVALID_ID, f"Registry record id {record_id!r} must match {SLUG_RE.pattern}")
    else:
        filename_mismatch = record_path is not None and record_path.name != f"{record_id}.json"
        if filename_mismatch:
            _add(ERR_SLUG_FILENAME_MISMATCH, f"Record id {record_id!r} does not match filename {record_path.name!r}")
        if expected_slug is not None and record_id != expected_slug:
            if not (filename_mismatch and record_path is not None and record_path.name == f"{expected_slug}.json"):
                _add(ERR_SLUG_FILENAME_MISMATCH, f"Record id {record_id!r} does not match expected slug {expected_slug!r}")

    payload = record.get("payload")
    if not isinstance(payload, dict) or payload.get("gated") is not False:
        _add(ERR_GATED_DISALLOWED, "Registry records must declare payload.gated = false")

    repo = record.get("repository")
    repo_base_url: str | None = None
    if not isinstance(repo, dict):
        _add(ERR_INVALID_REPOSITORY_URL, "Registry record is missing required 'repository' object with https:// url and 40-hex commit_sha")
        _add(ERR_INVALID_COMMIT_SHA, "Registry record is missing required 40-hex repository.commit_sha")
    else:
        try:
            repo_base_url = normalize_registry_repository_url(repo.get("url"))
        except ValueError as exc:
            _add(ERR_INVALID_REPOSITORY_URL, str(exc))
        commit_sha = repo.get("commit_sha")
        if (
            not isinstance(commit_sha, str)
            or not COMMIT_SHA_RE.fullmatch(commit_sha)
            or commit_sha == ZERO_COMMIT_SHA
        ):
            _add(
                ERR_INVALID_COMMIT_SHA,
                f"Invalid repository.commit_sha {commit_sha!r}: must be a non-zero 40-character lowercase hex string",
            )

    _validate_oidc_anchors(record, repo_base_url, _add)

    if check_hash and ser_err is None:
        declared_sha = record.get("bundle_sha256")
        expected_sha = compute_record_sha256(record)
        if not isinstance(declared_sha, str) or declared_sha != expected_sha:
            _add(ERR_RECORD_SHA256_MISMATCH, f"bundle_sha256 ({declared_sha!r}) does not match canonical record digest ({expected_sha})")

    return findings


def build_install_snippets(item: dict[str, Any]) -> dict[str, str]:
    """Build canonical, fail-closed install snippets for /registry specs and /library packs."""
    if not isinstance(item, dict):
        raise ValueError("Catalog item must be a JSON object")
    slug = item.get("id")
    if not isinstance(slug, str) or not SLUG_RE.fullmatch(slug):
        raise ValueError(f"Invalid VeriCrate item id {slug!r}: must match {SLUG_RE.pattern}")

    kind = item.get("kind")
    if kind == "registry":
        payload = item.get("payload")
        if payload is not None and (not isinstance(payload, dict) or payload.get("gated") is not False):
            raise ValueError(f"Registry item {slug!r} must declare payload.gated = false (gated registry items are disallowed)")
        repo = item.get("repository")
        if not isinstance(repo, dict):
            raise ValueError(f"Registry item {slug!r} is missing required 'repository' object (default URL fallback is disallowed)")
        base_url = normalize_registry_repository_url(repo.get("url"))
        commit_sha = repo.get("commit_sha")
        if (
            not isinstance(commit_sha, str)
            or not COMMIT_SHA_RE.fullmatch(commit_sha)
            or commit_sha == ZERO_COMMIT_SHA
        ):
            raise ValueError(
                f"Registry item {slug!r} has invalid repository.commit_sha {commit_sha!r}: expected non-zero 40 lowercase hex characters"
            )
        return {
            "lean4": f"git clone {base_url}.git {slug} && cd {slug} && git checkout {commit_sha} && uvx vericrate check lean .",
            "mcp": f"uvx vericrate add {slug} --target mcp",
        }

    if kind == "pack":
        payload = item.get("payload")
        if payload is not None and not isinstance(payload, dict):
            raise ValueError(f"Pack item {slug!r} has malformed non-object payload: {type(payload).__name__}")
        gated_val = payload.get("gated", False) if isinstance(payload, dict) else False
        if not isinstance(gated_val, bool):
            raise ValueError(f"Pack item {slug!r} has non-boolean payload.gated: {gated_val!r}")
        token_flag = " --license-token <YOUR_TOKEN>" if gated_val is True else ""
        return {
            target: f"uvx vericrate add {slug} --target {target}{'' if target == 'mcp' else token_flag}"
            for target in SUPPORTED_PACK_TARGETS
        }

    raise ValueError(f"Unsupported VeriCrate item kind {kind!r} for {slug!r}")


def resolve_canonical_install_snippets(item: dict[str, Any]) -> dict[str, str]:
    """Derive canonical install_snippets and fail closed if pre-populated snippets disagree."""
    canonical = build_install_snippets(item)
    if "install_snippets" in item:
        declared = item["install_snippets"]
        if not isinstance(declared, dict) or declared != canonical:
            raise ValueError(
                f"Catalog item {item.get('id')!r} carries non-canonical or poisoned install_snippets"
            )
    return canonical


def _is_posix() -> bool:
    return os.name != "nt"


def _target_file_mode(existing_mode: int | None) -> int:
    return 0o644 if existing_mode is None else ((stat.S_IMODE(existing_mode) & 0o666) | 0o600)


def _lstat_regular_or_missing(path: Path, *, require_exists: bool) -> os.stat_result | None:
    if _is_registry_path_linked(path):
        _raise_record_error(ERR_SYMLINK_REJECTED, f"Symlink or junction rejected for registry record: {path}")
    try:
        st = os.lstat(path)
    except FileNotFoundError as exc:
        if require_exists:
            raise FileNotFoundError(f"Registry record file not found: {path}") from exc
        return None
    except OSError as exc:
        _raise_record_error(ERR_INVALID_RECORD, f"Cannot stat registry record path {path}: {exc}")
    if stat.S_ISLNK(st.st_mode):
        _raise_record_error(ERR_SYMLINK_REJECTED, f"Symlink rejected for registry record: {path}")
    if not stat.S_ISREG(st.st_mode):
        _raise_record_error(ERR_INVALID_RECORD, f"Registry record path is not a regular file: {path}")
    return st


def _read_regular_registry_bytes(path: Path) -> bytes:
    """Open and read a regular registry record fail-closed against symlink, TOCTOU, and oversize."""
    lstat_res = _lstat_regular_or_missing(path, require_exists=True)
    assert lstat_res is not None
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd: int | None = None
    try:
        try:
            fd = os.open(str(path), flags)
        except FileNotFoundError as exc:
            raise FileNotFoundError(f"Registry record file not found: {path}") from exc
        except OSError as exc:
            if getattr(exc, "errno", None) == getattr(errno, "ELOOP", -1):
                _raise_record_error(ERR_SYMLINK_REJECTED, f"Symlink rejected for registry record: {path}")
            _raise_record_error(ERR_INVALID_RECORD, f"Cannot open registry record {path}: {exc}")

        fstat_res = os.fstat(fd)
        if not stat.S_ISREG(fstat_res.st_mode):
            _raise_record_error(ERR_INVALID_RECORD, f"Registry record path is not a regular file: {path}")
        if (fstat_res.st_dev, fstat_res.st_ino) != (lstat_res.st_dev, lstat_res.st_ino):
            _raise_record_error(ERR_INVALID_RECORD, f"Registry record changed concurrently during read (TOCTOU): {path}")
        if fstat_res.st_size > MAX_REGISTRY_RECORD_BYTES:
            _raise_record_error(ERR_INVALID_RECORD, f"Registry record {path} exceeds maximum allowed size ({fstat_res.st_size} > {MAX_REGISTRY_RECORD_BYTES} bytes)")

        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_REGISTRY_RECORD_BYTES:
                _raise_record_error(ERR_INVALID_RECORD, f"Registry record {path} exceeds maximum allowed size ({MAX_REGISTRY_RECORD_BYTES} bytes)")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)


def _atomic_write_utf8_lf(path: Path, text: str, *, allow_overwrite: bool = True) -> None:
    st = _lstat_regular_or_missing(path, require_exists=False)
    if st is not None and not allow_overwrite:
        _raise_record_error(ERR_RECORD_ALREADY_EXISTS, f"Registry record already exists (pass force=True to overwrite): {path}")

    target_mode = _target_file_mode(st.st_mode if st is not None else None)
    payload = text.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    tmp_path = path.parent / f".{path.stem}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    fd: int | None = None
    try:
        fd = os.open(str(tmp_path), flags, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fd = None
            fh.write(payload)
            fh.flush()
        if _is_posix():
            os.chmod(tmp_path, target_mode)
        if _is_registry_path_linked(path):
            _raise_record_error(ERR_SYMLINK_REJECTED, f"Refusing to overwrite symlink or junction registry record: {path}")
        if not allow_overwrite:
            try:
                os.link(tmp_path, path)
            except FileExistsError:
                _raise_record_error(ERR_RECORD_ALREADY_EXISTS, f"Registry record already exists (pass force=True to overwrite): {path}")
            except (NotImplementedError, OSError) as exc:
                fallback_errnos = (errno.EPERM, errno.EACCES, errno.EXDEV, errno.EINVAL, getattr(errno, "ENOTSUP", -1), getattr(errno, "EOPNOTSUPP", -1))
                if isinstance(exc, OSError) and getattr(exc, "errno", None) not in fallback_errnos:
                    raise
                if os.path.lexists(path):
                    _raise_record_error(ERR_RECORD_ALREADY_EXISTS, f"Registry record already exists (pass force=True to overwrite): {path}")
                os.replace(tmp_path, path)
            else:
                with contextlib.suppress(OSError):
                    tmp_path.unlink(missing_ok=True)
        else:
            os.replace(tmp_path, path)
    except Exception:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def seal_registry_record(
    record: dict[str, Any], *, record_path: Path | None = None,
    expected_slug: str | None = None, schema_path: Path | None = None,
) -> tuple[dict[str, Any], str]:
    """Pure in-memory validation and canonical sealing; never mutates the caller's dict."""
    if not isinstance(record, dict):
        _raise_record_error(ERR_INVALID_RECORD, "Registry record must be a JSON object")
    sealed = copy.deepcopy(record)
    label = record_path.name if record_path is not None else str(sealed.get("id") or "<record>")
    pre_errs = validate_registry_record_integrity(
        sealed, record_path=record_path, expected_slug=expected_slug,
        schema_path=schema_path, check_schema=False, check_hash=False,
    )
    if pre_errs:
        raise RegistryRecordError(f"Cannot seal invalid registry record {label}: " + "; ".join(e["message"] for e in pre_errs), findings=pre_errs)
    new_sha = compute_record_sha256(sealed)
    sealed["bundle_sha256"] = new_sha
    post_errs = validate_registry_record_integrity(
        sealed, record_path=record_path, expected_slug=expected_slug,
        schema_path=schema_path, check_schema=True, check_hash=True,
    )
    if post_errs:
        raise RegistryRecordError(f"Sealed registry record {label} failed validation: " + "; ".join(e["message"] for e in post_errs), findings=post_errs)
    return sealed, new_sha


def write_registry_record_file(
    record_path: Path, record: dict[str, Any], *,
    schema_path: Path | None = None, force: bool = False, write: bool = True,
) -> dict[str, Any]:
    """Validate, seal, and atomically create/write a registry/<slug>.json record (refuses overwrite unless force=True)."""
    path = Path(record_path)
    st = _lstat_regular_or_missing(path, require_exists=False)
    existing_bytes: bytes | None = None
    previous_sha: str | None = None
    if st is not None:
        if not force:
            _raise_record_error(ERR_RECORD_ALREADY_EXISTS, f"Registry record already exists (pass force=True to overwrite): {path}")
        if st.st_size <= MAX_REGISTRY_RECORD_BYTES:
            existing_bytes = _read_regular_registry_bytes(path)
            with contextlib.suppress(Exception):
                prev_obj = load_registry_record_json(existing_bytes)
                if isinstance(prev_obj, dict) and isinstance(prev_obj.get("bundle_sha256"), str):
                    previous_sha = prev_obj["bundle_sha256"]

    sealed, new_sha = seal_registry_record(record, record_path=path, schema_path=schema_path)
    rendered = json.dumps(sealed, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    needs_write = existing_bytes is None or existing_bytes != rendered.encode("utf-8")
    written = False
    if write and needs_write:
        if not path.parent.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
        _atomic_write_utf8_lf(path, rendered, allow_overwrite=force)
        written = True
    return {
        "ok": True, "id": sealed["id"], "path": str(path), "previous_sha256": previous_sha,
        "bundle_sha256": new_sha, "changed": existing_bytes is None or previous_sha != new_sha,
        "needs_write": needs_write, "written": written,
    }


def seal_registry_record_file(
    record_path: Path, *, schema_path: Path | None = None, write: bool = True,
) -> dict[str, Any]:
    """Validate and seal an existing registry/<slug>.json record with canonical compute_record_sha256."""
    path = Path(record_path)
    raw_bytes = _read_regular_registry_bytes(path)
    record = load_registry_record_json(raw_bytes)
    previous_sha = record.get("bundle_sha256") if isinstance(record, dict) and isinstance(record.get("bundle_sha256"), str) else None
    sealed, new_sha = seal_registry_record(record, record_path=path, schema_path=schema_path)
    rendered = json.dumps(sealed, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    needs_write = raw_bytes != rendered.encode("utf-8")
    written = False
    if write and needs_write:
        _atomic_write_utf8_lf(path, rendered, allow_overwrite=True)
        written = True
    return {
        "ok": True, "id": sealed["id"], "path": str(path), "previous_sha256": previous_sha,
        "bundle_sha256": new_sha, "changed": previous_sha != new_sha,
        "needs_write": needs_write, "written": written,
    }


def scan_local_manifests(
    root: Path,
    *,
    is_link_fn: Callable[[Path], bool] | None = None,
) -> list[dict[str, Any]]:
    """Scan local packs/ and registry/ manifests fail-closed against links, spoofing, and hash drift."""
    check_link = is_link_fn or _is_link_or_junction
    if check_link(root) or _is_registry_path_linked(root):
        raise ValueError(f"Symlink or junction rejected for local source root: {root}")
    packs_sub = root / "packs"
    if check_link(packs_sub):
        raise ValueError(f"Symlink or junction rejected for packs directory: {packs_sub}")
    rdir = root / "registry"
    if check_link(rdir):
        raise ValueError(f"Symlink or junction rejected for registry directory: {rdir}")

    items: list[dict[str, Any]] = []
    seen: set[str] = set()
    packs_dirs = [packs_sub] if packs_sub.is_dir() else [root]
    for pdir in packs_dirs:
        if check_link(pdir):
            raise ValueError(f"Symlink or junction rejected for packs directory: {pdir}")
        if not pdir.is_dir():
            continue
        for child in sorted(pdir.iterdir()):
            if child.name.startswith(".") or check_link(child) or not child.is_dir():
                continue
            mpath = child / "vericrate.json"
            if check_link(mpath) or not mpath.is_file():
                continue
            try:
                data = json.loads(mpath.read_text(encoding="utf-8-sig"))
            except (ValueError, OSError):
                continue
            if not isinstance(data, dict) or data.get("kind") != "pack":
                continue
            item_id = data.get("id")
            if not isinstance(item_id, str) or item_id != child.name or not SLUG_RE.fullmatch(item_id):
                continue
            try:
                computed_sha, _ = compute_bundle_sha256(child)
            except (ValueError, OSError):
                continue
            if computed_sha != data.get("bundle_sha256"):
                continue
            if item_id not in seen:
                seen.add(item_id)
                items.append(data)

    schema_cand = root / "schemas" / "verified-item.schema.json"
    if check_link(schema_cand.parent) or check_link(schema_cand):
        raise ValueError(f"Symlink or junction rejected for schema path: {schema_cand}")
    schema_for_reg = schema_cand if schema_cand.is_file() else None
    if rdir.is_dir():
        for reg_file in sorted(rdir.glob("*.json")):
            if check_link(reg_file) or not reg_file.is_file():
                continue
            try:
                data = load_registry_record_json(_read_regular_registry_bytes(reg_file))
            except (ValueError, OSError):
                continue
            if not isinstance(data, dict) or validate_registry_record_integrity(
                data, record_path=reg_file, schema_path=schema_for_reg, check_schema=True, check_hash=True
            ):
                continue
            item_id = data["id"]
            if item_id not in seen:
                seen.add(item_id)
                items.append(data)

    track_order = {"enterprise-sop": 0, "technical-verification": 1, "formal-spec": 2}
    items.sort(key=lambda i: (track_order.get(i.get("track", ""), 9), str(i.get("id", ""))))
    return items
