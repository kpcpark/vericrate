"""Workspace install receipt store (`.vericrate/receipt.json`) and fast session drift verifier."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import stat
import time
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any, Callable
from urllib.parse import urlparse

from . import ENGINE_VERSION
from .catalog_state import (
    CATALOG_STATE_REL_PATH,
    CatalogRollbackError,
    CatalogStateError,
    guard_path_no_symlink_ancestors,
    load_catalog_state,
    loads_strict_json,
    parse_min_catalog_seq,
    resolve_workspace_state_context,
    validate_catalog_seq,
    validate_merged_workspace_states,
    validate_receipt_state_consistency,
)
from .hashing import _is_link_or_junction, compute_bundle_sha256, compute_bundle_sha256_with_overrides

RECEIPT_REL_PATH = ".vericrate/receipt.json"
RECEIPT_TYPE = "vericrate-install-receipt"
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,63}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SUPPORTED_TARGETS = ("claude", "cursor", "codex", "antigravity", "mcp")


def _const_time_str_eq(a: str, b: str) -> bool:
    """Constant-time equality safe for arbitrary Unicode strings (avoids hmac.compare_digest ASCII-only TypeError)."""
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _compute_entry_sha256(entry: dict[str, Any]) -> str:
    body = {k: v for k, v in entry.items() if k != "entry_sha256"}
    return hashlib.sha256(_canonical_json_bytes(body)).hexdigest()


def _compute_receipt_sha256(installs: list[dict[str, Any]]) -> str:
    return hashlib.sha256(_canonical_json_bytes(installs)).hexdigest()


def _safe_rel_posix(raw: Any) -> str:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("Receipt path must be a non-empty string")
    if "\\" in raw or "\x00" in raw or raw.startswith("/"):
        raise ValueError(f"Unsafe receipt relative path rejected: {raw!r}")
    pure = PurePosixPath(raw)
    if pure.is_absolute() or not pure.parts:
        raise ValueError(f"Unsafe receipt relative path rejected: {raw!r}")
    for part in pure.parts:
        if part in ("", ".", "..") or ":" in part:
            raise ValueError(f"Path traversal segment rejected in receipt path: {raw!r}")
    return pure.as_posix()


def extract_managed_block(text: str, slug: str) -> str | None:
    """Extract a single normalized VeriCrate managed block from AGENTS.md; return None if missing or duplicated."""
    start_marker = f"<!-- vericrate:start:{slug} -->"
    end_marker = f"<!-- vericrate:end:{slug} -->"
    if text.count(start_marker) != 1 or text.count(end_marker) != 1:
        return None
    start_idx = text.find(start_marker)
    end_idx = text.find(end_marker)
    if start_idx == -1 or end_idx == -1 or end_idx < start_idx:
        return None
    block = text[start_idx : end_idx + len(end_marker)]
    return block.replace("\r\n", "\n").replace("\r", "\n")


def _atomic_write_json(
    target_path: Path,
    doc: dict[str, Any],
    *,
    is_link_fn: Callable[[Path], bool],
) -> None:
    if is_link_fn(target_path):
        raise ValueError(f"Refusing to write receipt through symlink or junction: {target_path}")
    target_path.parent.mkdir(parents=True, exist_ok=True)
    if is_link_fn(target_path.parent) or is_link_fn(target_path):
        raise ValueError(f"Refusing to write receipt inside symlink or junction directory: {target_path.parent}")
    payload = (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    tmp_path = target_path.parent / f".receipt.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd: int | None = None
    try:
        fd = os.open(str(tmp_path), flags, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fd = None
            fh.write(payload)
            fh.flush()
        if os.name != "nt":
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                pass
        if is_link_fn(target_path):
            raise ValueError(f"Refusing to overwrite symlink or junction receipt: {target_path}")
        os.replace(tmp_path, target_path)
    except Exception:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except OSError:
            pass
        raise


def _load_existing_installs(
    receipt_path: Path,
    *,
    dest: Path,
    guard_fn: Callable[..., None],
) -> list[dict[str, Any]]:
    guard_fn(dest, receipt_path, label="install receipt")
    if not receipt_path.exists():
        return []
    if not receipt_path.is_file():
        raise ValueError(f"Install receipt path is not a regular file: {receipt_path}")
    try:
        doc = loads_strict_json(receipt_path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        raise ValueError(f"Existing install receipt {receipt_path} is corrupted JSON: {exc}") from exc
    if (
        not isinstance(doc, dict)
        or doc.get("schema_version") != "1.0"
        or doc.get("receipt_type") != RECEIPT_TYPE
        or not isinstance(doc.get("installs"), list)
    ):
        raise ValueError(f"Existing install receipt {receipt_path} has malformed schema")
    installs = doc["installs"]
    if any(not isinstance(entry, dict) for entry in installs):
        raise ValueError(f"Existing install receipt {receipt_path} contains non-object install entry")
    declared_sha = doc.get("receipt_sha256")
    if (
        not isinstance(declared_sha, str)
        or not SHA256_RE.fullmatch(declared_sha)
        or not _const_time_str_eq(declared_sha, _compute_receipt_sha256(installs))
    ):
        raise ValueError(f"Existing install receipt {receipt_path} failed integrity verification")
    return list(installs)


def validate_existing_receipt(dest: Path) -> list[dict[str, Any]]:
    """Fail-closed pre-flight check on `<dest>/.vericrate/receipt.json` before mutating workspace."""
    from . import installer as _installer

    dest_resolved = dest.resolve()
    receipt_path = dest_resolved / ".vericrate" / "receipt.json"
    return _load_existing_installs(
        receipt_path,
        dest=dest_resolved,
        guard_fn=_installer._guard_managed_path,
    )


def has_other_target_entries(dest: Path, *, slug: str, target: str) -> bool:
    """Return True if `.vericrate/receipt.json` tracks another slug mounted to the same target."""
    existing = validate_existing_receipt(dest)
    return any(
        item.get("target") == target and item.get("slug") != slug
        for item in existing
    )


def _expected_target_layout(slug: str, target: str) -> tuple[str | None, set[str], set[str]]:
    """Return `(expected_mount_root, required_files, required_managed_blocks)` for `(slug, target)`."""
    if target == "claude":
        mr = f".claude/skills/{slug}"
        return mr, {f"{mr}/SKILL.md", f"{mr}/vericrate.json"}, set()
    if target == "cursor":
        mr = f".cursor/rules/{slug}"
        return mr, {f".cursor/rules/{slug}.mdc", f"{mr}/vericrate.json"}, set()
    if target == "codex":
        mr = f".codex/skills/{slug}"
        return mr, {f"{mr}/SKILL.md", f"{mr}/vericrate.json"}, {"AGENTS.md"}
    if target == "antigravity":
        mr = f".agents/skills/{slug}"
        return mr, {f"{mr}/SKILL.md", f"{mr}/vericrate.json"}, set()
    if target == "mcp":
        return None, {".vericrate/mcp-config.json"}, set()
    return None, set(), set()


def record_install_receipt(
    dest: Path,
    *,
    slug: str,
    target: str,
    version: str,
    source: str,
    bundle_sha256: str,
    mount_root: str | None,
    tracked_files: list[Path],
    managed_block_file: Path | None = None,
    canonical_skill_envelope: dict[str, str] | None = None,
    catalog_url: str | None = None,
    mcp_catalog_url: str | None = None,
    catalog_sha256: str | None = None,
    catalog_signature_verified: bool = False,
    catalog_key_id: str | None = None,
    catalog_seq: int | None = None,
    catalog_scope: str | None = None,
) -> Path:
    """Record or update an installed pack entry inside `<dest>/.vericrate/receipt.json`."""
    from . import installer as _installer

    dest_resolved = dest.resolve()
    receipt_path = dest_resolved / ".vericrate" / "receipt.json"
    _installer._guard_managed_path(dest_resolved, receipt_path, label="install receipt")

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    files_map: dict[str, dict[str, Any]] = {}
    for fpath in tracked_files:
        _installer._guard_managed_path(dest_resolved, fpath, label="installed file")
        resolved_file = fpath.resolve()
        try:
            rel_posix = resolved_file.relative_to(dest_resolved).as_posix()
        except ValueError as exc:
            raise ValueError(f"Tracked installed file escapes workspace root: {fpath}") from exc
        rel_posix = _safe_rel_posix(rel_posix)
        raw = resolved_file.read_bytes()
        files_map[rel_posix] = {
            "sha256": hashlib.sha256(raw).hexdigest(),
            "size": len(raw),
        }

    managed_blocks: dict[str, dict[str, Any]] = {}
    if managed_block_file is not None:
        _installer._guard_managed_path(dest_resolved, managed_block_file, label="managed block file")
        resolved_mb = managed_block_file.resolve()
        rel_mb = _safe_rel_posix(resolved_mb.relative_to(dest_resolved).as_posix())
        try:
            mb_text = resolved_mb.read_text(encoding="utf-8-sig")
        except (UnicodeDecodeError, OSError) as exc:
            raise ValueError(
                f"Cannot read managed block file {managed_block_file} as valid UTF-8: {exc}"
            ) from exc
        block = extract_managed_block(mb_text, slug)
        if block is None:
            raise ValueError(f"Could not locate unique managed block for {slug!r} in {managed_block_file}")
        block_bytes = block.encode("utf-8")
        managed_blocks[rel_mb] = {
            "slug": slug,
            "sha256": hashlib.sha256(block_bytes).hexdigest(),
            "size": len(block_bytes),
        }

    norm_mount_root = _safe_rel_posix(mount_root) if mount_root is not None else None
    entry: dict[str, Any] = {
        "slug": slug,
        "target": target,
        "version": version,
        "source": source,
        "bundle_sha256": bundle_sha256,
        "catalog_url": catalog_url,
        "catalog_sha256": catalog_sha256,
        "catalog_signature_verified": bool(catalog_signature_verified),
        "catalog_key_id": catalog_key_id,
        "installed_at": now_iso,
        "engine_version": ENGINE_VERSION,
        "mount_root": norm_mount_root,
        "files": dict(sorted(files_map.items())),
        "managed_blocks": dict(sorted(managed_blocks.items())),
    }
    if canonical_skill_envelope is not None:
        entry["canonical_skill_envelope"] = {
            "prefix": str(canonical_skill_envelope.get("prefix", "")),
            "suffix": str(canonical_skill_envelope.get("suffix", "")),
        }
    if mcp_catalog_url is not None:
        entry["mcp_catalog_url"] = mcp_catalog_url
    if catalog_seq is not None:
        entry["catalog_seq"] = validate_catalog_seq(catalog_seq)
    if catalog_scope is not None and catalog_url is None and (catalog_signature_verified or catalog_seq is not None):
        entry["catalog_scope"] = catalog_scope
    entry["entry_sha256"] = _compute_entry_sha256(entry)

    existing = _load_existing_installs(
        receipt_path,
        dest=dest_resolved,
        guard_fn=_installer._guard_managed_path,
    )
    updated_installs: list[dict[str, Any]] = []
    shared_mcp_meta = files_map.get(".vericrate/mcp-config.json") if target == "mcp" else None
    for item in existing:
        if item.get("slug") == slug and item.get("target") == target:
            continue
        if shared_mcp_meta is not None and item.get("target") == "mcp":
            synced = dict(item)
            synced_files = dict(synced.get("files") or {})
            synced_files[".vericrate/mcp-config.json"] = dict(shared_mcp_meta)
            synced["files"] = dict(sorted(synced_files.items()))
            if mcp_catalog_url is not None:
                synced["mcp_catalog_url"] = mcp_catalog_url
            synced["entry_sha256"] = _compute_entry_sha256(synced)
            updated_installs.append(synced)
        else:
            updated_installs.append(item)
    updated_installs.append(entry)
    updated_installs.sort(key=lambda item: (str(item.get("slug", "")), str(item.get("target", ""))))

    receipt_doc = {
        "schema_version": "1.0",
        "receipt_type": RECEIPT_TYPE,
        "engine_version": ENGINE_VERSION,
        "updated_at": now_iso,
        "installs": updated_installs,
        "receipt_sha256": _compute_receipt_sha256(updated_installs),
    }
    _atomic_write_json(receipt_path, receipt_doc, is_link_fn=_installer._is_link_or_junction)
    return receipt_path


def remove_install_receipt_entry(
    dest: Path,
    *,
    slug: str,
    target: str,
) -> tuple[bool, bool]:
    """Remove `(slug, target)` from `<dest>/.vericrate/receipt.json`.

    Returns `(entry_removed, file_deleted)`.
    """
    from . import installer as _installer

    dest_resolved = dest.resolve()
    receipt_path = dest_resolved / ".vericrate" / "receipt.json"
    _installer._guard_managed_path(dest_resolved, receipt_path, label="install receipt")
    if not receipt_path.is_file():
        return False, False

    existing = _load_existing_installs(
        receipt_path,
        dest=dest_resolved,
        guard_fn=_installer._guard_managed_path,
    )
    remaining = [
        item for item in existing if not (item.get("slug") == slug and item.get("target") == target)
    ]
    if len(remaining) == len(existing):
        return False, False

    if not remaining:
        receipt_path.unlink()
        parent_dir = receipt_path.parent
        if not _installer._is_link_or_junction(parent_dir):
            try:
                st_parent = os.lstat(parent_dir)
                if not stat.S_ISLNK(st_parent.st_mode) and stat.S_ISDIR(st_parent.st_mode):
                    parent_dir.rmdir()
            except OSError:
                pass
        return True, True

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    remaining.sort(key=lambda item: (str(item.get("slug", "")), str(item.get("target", ""))))
    receipt_doc = {
        "schema_version": "1.0",
        "receipt_type": RECEIPT_TYPE,
        "engine_version": ENGINE_VERSION,
        "updated_at": now_iso,
        "installs": remaining,
        "receipt_sha256": _compute_receipt_sha256(remaining),
    }
    _atomic_write_json(receipt_path, receipt_doc, is_link_fn=_installer._is_link_or_junction)
    return True, False


def _walk_mount_dir_files(
    dest: Path,
    mount_dir: Path,
    *,
    is_link_fn: Callable[[Path], bool],
) -> tuple[set[str], list[str], list[tuple[str, str]]]:
    """Walk `mount_dir` without following symlinks/junctions; return `(rel_files, symlink_rels, unreadable_dirs)`."""
    found_files: set[str] = set()
    symlink_rels: list[str] = []
    unreadable_dirs: list[tuple[str, str]] = []
    stack: list[Path] = [mount_dir]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError as exc:
            unreadable_dirs.append((cur.relative_to(dest).as_posix(), str(exc)))
            continue
        for entry in entries:
            ep = Path(entry.path)
            rel_posix = ep.relative_to(dest).as_posix()
            if entry.is_symlink() or is_link_fn(ep):
                symlink_rels.append(rel_posix)
                continue
            if entry.is_dir(follow_symlinks=False):
                stack.append(ep)
            elif entry.is_file(follow_symlinks=False):
                found_files.add(rel_posix)
            else:
                symlink_rels.append(rel_posix)
    return found_files, sorted(symlink_rels), sorted(unreadable_dirs)


def verify_installed_drift(
    dest_dir: Path | None = None,
    *,
    slug: str | None = None,
    target: str | None = None,
    source_root: Path | None = None,
    catalog_url: str | None = None,
    catalog_sha256: str | None = None,
    catalog_pubkey: Any = None,
    catalog_sig_url: str | None = None,
    min_catalog_seq: int | None = None,
    catalog_state_path: Path | None = None,
    timeout: int = 20,
) -> dict[str, Any]:
    """Fast offline (or optionally catalog-cross-checked) session drift verification against `.vericrate/receipt.json`."""
    from . import installer as _installer

    started = time.monotonic()
    raw_dest = Path(dest_dir) if dest_dir is not None else Path.cwd()
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    dest = raw_dest
    receipt_path = dest / ".vericrate" / "receipt.json"
    findings: list[dict[str, Any]] = []
    results: list[dict[str, Any]] = []

    def _add_finding(
        code: str,
        file_rel: str,
        message: str,
        *,
        item_findings: list[dict[str, Any]] | None = None,
    ) -> None:
        entry = {
            "severity": "error",
            "code": code,
            "file": file_rel,
            "line": 1,
            "message": message,
        }
        findings.append(entry)
        if item_findings is not None:
            item_findings.append(entry)

    def _finish(ok: bool, *, catalog_checked: bool = False, catalog_meta: dict[str, Any] | None = None) -> dict[str, Any]:
        duration_ms = int((time.monotonic() - started) * 1000)
        clean_count = sum(1 for r in results if r["ok"])
        drifted_count = sum(1 for r in results if not r["ok"])
        out: dict[str, Any] = {
            "ok": ok,
            "engine_version": ENGINE_VERSION,
            "verified_at": now_iso,
            "dest_dir": str(dest),
            "receipt_path": str(receipt_path),
            "duration_ms": duration_ms,
            "checked_count": len(results),
            "clean_count": clean_count,
            "drifted_count": drifted_count,
            "catalog_checked": catalog_checked,
            "results": results,
            "findings": findings,
        }
        if catalog_meta is not None:
            out["catalog_verification"] = catalog_meta
        return out

    try:
        guard_path_no_symlink_ancestors(
            raw_dest,
            label="workspace root",
            is_link_fn=_is_link_or_junction,
            error_code="symlink_detected",
        )
    except CatalogStateError as exc:
        _add_finding(exc.code, RECEIPT_REL_PATH, str(exc))
        return _finish(False)
    dest = raw_dest.resolve()
    receipt_path = dest / ".vericrate" / "receipt.json"

    if slug is not None and not SLUG_RE.fullmatch(slug):
        _add_finding("invalid_slug", RECEIPT_REL_PATH, f"Invalid slug filter: {slug!r}")
        return _finish(False)
    if target is not None and target not in SUPPORTED_TARGETS:
        _add_finding("invalid_target", RECEIPT_REL_PATH, f"Unsupported target filter: {target!r}")
        return _finish(False)

    # Guard .vericrate and .vericrate/receipt.json against symlinks/junctions
    try:
        _installer._guard_managed_path(dest, receipt_path, label="install receipt")
    except ValueError as exc:
        _add_finding("symlink_detected", RECEIPT_REL_PATH, str(exc))
        return _finish(False)

    if not receipt_path.is_file():
        _add_finding(
            "receipt_missing",
            RECEIPT_REL_PATH,
            f"No install receipt found at {receipt_path}; install a pack via `vericrate add` first",
        )
        return _finish(False)

    try:
        doc = loads_strict_json(receipt_path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        _add_finding("receipt_invalid", RECEIPT_REL_PATH, f"Malformed receipt JSON: {exc}")
        return _finish(False)

    if (
        not isinstance(doc, dict)
        or doc.get("schema_version") != "1.0"
        or doc.get("receipt_type") != RECEIPT_TYPE
        or not isinstance(doc.get("installs"), list)
    ):
        _add_finding("receipt_invalid", RECEIPT_REL_PATH, "Receipt schema_version, receipt_type, or installs list is invalid")
        return _finish(False)

    installs: list[Any] = doc["installs"]
    declared_receipt_sha = doc.get("receipt_sha256")
    if not isinstance(declared_receipt_sha, str) or not SHA256_RE.fullmatch(declared_receipt_sha):
        _add_finding("receipt_tampered", RECEIPT_REL_PATH, "Receipt is missing valid 64-hex receipt_sha256")
        return _finish(False)
    expected_receipt_sha = _compute_receipt_sha256(installs)
    if not _const_time_str_eq(declared_receipt_sha, expected_receipt_sha):
        _add_finding(
            "receipt_tampered",
            RECEIPT_REL_PATH,
            f"Install receipt integrity mismatch (declared {declared_receipt_sha[:16]}..., computed {expected_receipt_sha[:16]}...)",
        )
        return _finish(False)

    # Validate user-level (or explicit) catalog-state.json and legacy `.vericrate/catalog-state.json` integrity
    state_ctx = resolve_workspace_state_context(dest_dir=raw_dest, state_path=catalog_state_path)

    raw_dest_abs = Path(os.path.abspath(raw_dest))

    def _state_finding_file(path: Path) -> str:
        abs_path = Path(os.path.abspath(path))
        for root_cand in (dest, raw_dest_abs):
            try:
                return abs_path.relative_to(root_cand).as_posix()
            except ValueError:
                continue
        return str(path)

    loaded_user_scopes: dict[str, dict[str, Any]] = {}
    loaded_legacy_scopes: dict[str, dict[str, Any]] = {}
    state_checks: list[tuple[str, Path, Path | None]] = []
    if state_ctx.state_path is not None:
        state_checks.append(("user", state_ctx.state_path, state_ctx.state_base_dir))
    if state_ctx.legacy_state_path is not None:
        state_checks.append(("legacy", state_ctx.legacy_state_path, state_ctx.legacy_base_dir))
    for role, check_path, check_base in state_checks:
        try:
            loaded_scopes, _ = load_catalog_state(check_path, base_dir=check_base)
        except CatalogStateError as exc:
            _add_finding(exc.code, _state_finding_file(check_path), str(exc))
            return _finish(False)
        except ValueError as exc:
            _add_finding("catalog_state_invalid", _state_finding_file(check_path), str(exc))
            return _finish(False)
        if role == "user":
            loaded_user_scopes = loaded_scopes
        else:
            loaded_legacy_scopes = loaded_scopes
    if loaded_user_scopes and state_ctx.state_path is not None:
        try:
            validate_merged_workspace_states(loaded_user_scopes, {})
        except CatalogRollbackError as exc:
            _add_finding(exc.code, _state_finding_file(state_ctx.state_path), str(exc))
            return _finish(False)
    if loaded_legacy_scopes:
        try:
            validate_merged_workspace_states(
                loaded_user_scopes,
                loaded_legacy_scopes,
                scope_workspace_dir=state_ctx.scope_workspace_dir,
            )
        except CatalogRollbackError as exc:
            _add_finding(exc.code, CATALOG_STATE_REL_PATH, str(exc))
            return _finish(False)
    try:
        validate_receipt_state_consistency(
            dest,
            installs,
            loaded_user_scopes,
            loaded_legacy_scopes,
            scope_workspace_dir=state_ctx.scope_workspace_dir,
        )
    except CatalogRollbackError as exc:
        _add_finding(exc.code, RECEIPT_REL_PATH, str(exc))
        return _finish(False)

    # Optional catalog cross-check (honoring CLI flags AND VERICRATE_CATALOG_* env vars)
    eff_catalog_sha256 = (
        catalog_sha256 if catalog_sha256 is not None else (os.environ.get("VERICRATE_CATALOG_SHA256") or None)
    )
    eff_catalog_pubkey = (
        catalog_pubkey if catalog_pubkey is not None else (os.environ.get("VERICRATE_CATALOG_PUBKEY") or None)
    )
    eff_catalog_sig_url = catalog_sig_url or os.environ.get("VERICRATE_CATALOG_SIG_URL") or None
    try:
        eff_min_catalog_seq = parse_min_catalog_seq(min_catalog_seq)
    except ValueError as exc:
        _add_finding("catalog_verification_failed", RECEIPT_REL_PATH, str(exc))
        return _finish(False, catalog_checked=True)
    catalog_items_by_slug: dict[str, dict[str, Any]] | None = None
    catalog_meta: dict[str, Any] | None = None
    verified_mcp_urls: set[str] | None = None
    want_catalog_check = any(
        x is not None
        for x in (
            source_root,
            catalog_url,
            eff_catalog_sha256,
            eff_catalog_pubkey,
            eff_catalog_sig_url,
            eff_min_catalog_seq,
        )
    )
    if want_catalog_check:
        try:
            cat_doc, cat_src, cat_ver = _installer._load_catalog_with_meta(
                source_root=source_root,
                catalog_url=catalog_url,
                catalog_sha256=eff_catalog_sha256,
                catalog_pubkey=eff_catalog_pubkey,
                catalog_sig_url=eff_catalog_sig_url,
                min_catalog_seq=eff_min_catalog_seq,
                catalog_state_path=state_ctx.state_path,
                state_base_dir=state_ctx.state_base_dir,
                legacy_state_path=state_ctx.legacy_state_path,
                legacy_base_dir=state_ctx.legacy_base_dir,
                scope_workspace_dir=state_ctx.scope_workspace_dir,
                receipt_dest=dest,
                timeout=timeout,
            )
            catalog_meta = dict(cat_ver)
            catalog_meta["source"] = cat_src
            catalog_items_by_slug = {
                str(i["id"]): i for i in (cat_doc.get("items") or []) if isinstance(i, dict) and i.get("id")
            }
            verified_mcp_urls = {_installer.DEFAULT_CATALOG_URL}
            is_official_catalog = False
            if cat_src == "remote":
                remote_eff_url = catalog_url or os.environ.get("VERICRATE_CATALOG_URL") or _installer.DEFAULT_CATALOG_URL
                verified_mcp_urls.add(remote_eff_url)
                if remote_eff_url in _installer.OFFICIAL_CATALOG_URLS:
                    is_official_catalog = True
            base_u = cat_doc.get("base_url")
            if isinstance(base_u, str) and base_u.strip():
                raw_base = base_u.strip().rstrip("/")
                parsed_base = urlparse(raw_base)
                base_host = (parsed_base.hostname or "").lower()
                base_safe = (
                    "\\" not in raw_base
                    and not any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in raw_base)
                    and parsed_base.username is None
                    and parsed_base.password is None
                    and "@" not in parsed_base.netloc
                    and (
                        (parsed_base.scheme == "https" and bool(parsed_base.netloc))
                        or (parsed_base.scheme == "http" and base_host in _installer._LOOPBACK_HOSTS)
                    )
                )
                if base_safe:
                    base_cat_url = raw_base + "/catalog.json"
                    verified_mcp_urls.add(base_cat_url)
                    if base_cat_url in _installer.OFFICIAL_CATALOG_URLS:
                        is_official_catalog = True
            if is_official_catalog:
                verified_mcp_urls.update(_installer.OFFICIAL_CATALOG_URLS)
        except Exception as exc:
            _add_finding("catalog_verification_failed", RECEIPT_REL_PATH, str(exc))
            return _finish(False, catalog_checked=True)

    selected: list[dict[str, Any]] = []
    for raw_entry in installs:
        if not isinstance(raw_entry, dict):
            _add_finding("receipt_invalid", RECEIPT_REL_PATH, "Non-object entry in installs list")
            return _finish(False, catalog_checked=want_catalog_check, catalog_meta=catalog_meta)
        if slug is not None and raw_entry.get("slug") != slug:
            continue
        if target is not None and raw_entry.get("target") != target:
            continue
        selected.append(raw_entry)

    if not selected:
        code = "install_not_found" if (slug or target) else "no_installs_recorded"
        _add_finding(
            code,
            RECEIPT_REL_PATH,
            f"No matching installed pack entries found in {RECEIPT_REL_PATH}",
        )
        return _finish(False, catalog_checked=want_catalog_check, catalog_meta=catalog_meta)

    for entry in selected:
        item_findings: list[dict[str, Any]] = []
        e_slug = str(entry.get("slug") or "")
        e_target = str(entry.get("target") or "")
        e_version = str(entry.get("version") or "")
        e_bundle_sha = str(entry.get("bundle_sha256") or "")

        # 1. Verify entry_sha256
        declared_entry_sha = entry.get("entry_sha256")
        if (
            not isinstance(declared_entry_sha, str)
            or not SHA256_RE.fullmatch(declared_entry_sha)
            or not _const_time_str_eq(declared_entry_sha, _compute_entry_sha256(entry))
        ):
            _add_finding(
                "receipt_entry_tampered",
                RECEIPT_REL_PATH,
                f"Entry integrity hash mismatch for {e_slug!r} ({e_target})",
                item_findings=item_findings,
            )

        if not SLUG_RE.fullmatch(e_slug) or e_target not in SUPPORTED_TARGETS or not SHA256_RE.fullmatch(e_bundle_sha):
            _add_finding(
                "receipt_invalid",
                RECEIPT_REL_PATH,
                f"Invalid slug/target/bundle_sha256 in receipt entry ({e_slug!r}, {e_target!r})",
                item_findings=item_findings,
            )
        if "catalog_seq" in entry:
            try:
                validate_catalog_seq(entry["catalog_seq"], field_name="receipt.catalog_seq")
            except ValueError as exc:
                _add_finding("receipt_invalid", RECEIPT_REL_PATH, str(exc), item_findings=item_findings)

        expected_mount_root, required_files, required_managed_blocks = (
            _expected_target_layout(e_slug, e_target)
            if SLUG_RE.fullmatch(e_slug) and e_target in SUPPORTED_TARGETS
            else (None, set(), set())
        )
        raw_mount_root = entry.get("mount_root")
        if SLUG_RE.fullmatch(e_slug) and e_target in SUPPORTED_TARGETS and raw_mount_root != expected_mount_root:
            _add_finding(
                "receipt_layout_mismatch",
                RECEIPT_REL_PATH,
                (
                    f"Receipt mount_root {raw_mount_root!r} does not match expected target layout "
                    f"{expected_mount_root!r} for {e_slug!r} ({e_target})"
                ),
                item_findings=item_findings,
            )

        # 2. Verify all tracked files
        files_spec = entry.get("files")
        tracked_rel_set: set[str] = set()
        if not isinstance(files_spec, dict) or not files_spec:
            _add_finding(
                "receipt_invalid",
                RECEIPT_REL_PATH,
                f"Receipt entry for {e_slug!r} ({e_target}) has missing or empty 'files' map",
                item_findings=item_findings,
            )
        else:
            for raw_rel, meta in sorted(files_spec.items()):
                try:
                    rel_posix = _safe_rel_posix(raw_rel)
                except ValueError as exc:
                    _add_finding("unsafe_receipt_path", str(raw_rel), str(exc), item_findings=item_findings)
                    continue
                tracked_rel_set.add(rel_posix)
                if (
                    not isinstance(meta, dict)
                    or not isinstance(meta.get("sha256"), str)
                    or not SHA256_RE.fullmatch(meta["sha256"])
                    or isinstance(meta.get("size"), bool)
                    or not isinstance(meta.get("size"), int)
                    or meta["size"] < 0
                ):
                    _add_finding(
                        "receipt_invalid",
                        rel_posix,
                        f"Invalid file hash/size metadata in receipt for {rel_posix!r}",
                        item_findings=item_findings,
                    )
                    continue
                full_path = dest / Path(*PurePosixPath(rel_posix).parts)
                try:
                    _installer._guard_managed_path(dest, full_path, label="installed file")
                except ValueError as exc:
                    _add_finding("symlink_detected", rel_posix, str(exc), item_findings=item_findings)
                    continue
                if not full_path.is_file():
                    _add_finding(
                        "missing_file",
                        rel_posix,
                        f"Tracked installed file is missing: {rel_posix}",
                        item_findings=item_findings,
                    )
                    continue
                try:
                    raw_bytes = full_path.read_bytes()
                except OSError as exc:
                    _add_finding(
                        "file_unreadable",
                        rel_posix,
                        f"Unable to read tracked installed file {rel_posix}: {exc}",
                        item_findings=item_findings,
                    )
                    continue
                actual_sha = hashlib.sha256(raw_bytes).hexdigest()
                if not _const_time_str_eq(actual_sha, meta["sha256"]) or len(raw_bytes) != meta["size"]:
                    _add_finding(
                        "file_modified",
                        rel_posix,
                        f"Session drift detected in {rel_posix}: expected {meta['sha256'][:16]}... ({meta['size']}B), got {actual_sha[:16]}... ({len(raw_bytes)}B)",
                        item_findings=item_findings,
                    )

            for req_file in sorted(required_files):
                if req_file not in tracked_rel_set:
                    _add_finding(
                        "receipt_layout_mismatch",
                        req_file,
                        f"Required target file {req_file!r} missing from receipt for {e_slug!r} ({e_target})",
                        item_findings=item_findings,
                    )

        # 3. Verify mount_root has no symlinks/unreadable dirs, no extra dropped files, intact vericrate.json pin,
        #    full canonical bundle_sha256 match, and exact rendered artifact match across ALL 5 targets
        verified_manifest_doc: dict[str, Any] | None = None
        if raw_mount_root is not None:
            try:
                mount_rel = _safe_rel_posix(raw_mount_root)
            except ValueError as exc:
                _add_finding("unsafe_receipt_path", str(raw_mount_root), str(exc), item_findings=item_findings)
            else:
                mount_dir = dest / Path(*PurePosixPath(mount_rel).parts)
                try:
                    _installer._guard_managed_path(dest, mount_dir, label="mount directory")
                except ValueError as exc:
                    _add_finding("symlink_detected", mount_rel, str(exc), item_findings=item_findings)
                else:
                    if not mount_dir.is_dir():
                        _add_finding(
                            "missing_mount_dir",
                            mount_rel,
                            f"Installed mount directory is missing: {mount_rel}",
                            item_findings=item_findings,
                        )
                    else:
                        actual_files, sym_rels, unreadable_dirs = _walk_mount_dir_files(
                            dest, mount_dir, is_link_fn=_installer._is_link_or_junction
                        )
                        for sym_rel in sym_rels:
                            _add_finding(
                                "symlink_detected",
                                sym_rel,
                                f"Symlink or junction detected inside installed pack directory: {sym_rel}",
                                item_findings=item_findings,
                            )
                        for unread_rel, unread_err in unreadable_dirs:
                            _add_finding(
                                "unreadable_mount_dir",
                                unread_rel,
                                f"Unable to inspect installed pack directory {unread_rel!r}: {unread_err}",
                                item_findings=item_findings,
                            )
                        for extra_rel in sorted(actual_files - tracked_rel_set):
                            _add_finding(
                                "unexpected_file",
                                extra_rel,
                                f"Untracked file added inside installed pack directory: {extra_rel}",
                                item_findings=item_findings,
                            )

                        manifest_rel = f"{mount_rel}/vericrate.json"
                        manifest_file = mount_dir / "vericrate.json"
                        if manifest_rel in tracked_rel_set and manifest_file.is_file() and not _installer._is_link_or_junction(manifest_file):
                            try:
                                mdoc = json.loads(manifest_file.read_text(encoding="utf-8-sig"))
                                if (
                                    not isinstance(mdoc, dict)
                                    or mdoc.get("id") != e_slug
                                    or mdoc.get("version") != e_version
                                    or mdoc.get("bundle_sha256") != e_bundle_sha
                                ):
                                    _add_finding(
                                        "manifest_pin_mismatch",
                                        manifest_rel,
                                        f"Installed vericrate.json metadata does not match receipt pin for {e_slug!r}",
                                        item_findings=item_findings,
                                    )
                                else:
                                    verified_manifest_doc = mdoc
                                    payload_files = (mdoc.get("payload") or {}).get("files")
                                    if isinstance(payload_files, list):
                                        for pfile in payload_files:
                                            if isinstance(pfile, str):
                                                try:
                                                    p_rel = _safe_rel_posix(f"{mount_rel}/{pfile}")
                                                except ValueError:
                                                    continue
                                                if p_rel not in tracked_rel_set:
                                                    _add_finding(
                                                        "missing_file",
                                                        p_rel,
                                                        f"Declared pack file {p_rel!r} missing from installed mount",
                                                        item_findings=item_findings,
                                                    )
                            except Exception as exc:
                                _add_finding(
                                    "manifest_pin_mismatch",
                                    manifest_rel,
                                    f"Installed vericrate.json is unreadable or malformed JSON: {exc}",
                                    item_findings=item_findings,
                                )

                        # Cryptographic canonical bundle_sha256 & rendered artifact verification
                        # defeats forged `.vericrate/receipt.json` across ALL filesystem-mounted targets.
                        if (
                            not sym_rels
                            and not unreadable_dirs
                            and verified_manifest_doc is not None
                            and SHA256_RE.fullmatch(e_bundle_sha)
                        ):
                            has_verifier = (mount_dir / "verify.py").is_file()
                            has_examples = (mount_dir / "examples").is_dir()
                            raw_ep = (verified_manifest_doc.get("payload") or {}).get("entrypoint") or "SKILL.md"
                            try:
                                ep_rel = _safe_rel_posix(str(raw_ep))
                            except ValueError:
                                ep_rel = "SKILL.md"

                            if e_target == "cursor":
                                try:
                                    recomputed_bundle_sha, _ = compute_bundle_sha256(mount_dir)
                                    if not _const_time_str_eq(recomputed_bundle_sha, e_bundle_sha):
                                        _add_finding(
                                            "bundle_sha256_drift",
                                            mount_rel,
                                            (
                                                f"Canonical bundle_sha256 mismatch for {mount_rel}: "
                                                f"expected {e_bundle_sha[:16]}..., recomputed {recomputed_bundle_sha[:16]}..."
                                            ),
                                            item_findings=item_findings,
                                        )
                                except Exception as exc:
                                    _add_finding(
                                        "bundle_sha256_drift",
                                        mount_rel,
                                        f"Failed to recompute canonical bundle_sha256 for {mount_rel}: {exc}",
                                        item_findings=item_findings,
                                    )
                                # Deterministically re-render `.cursor/rules/<slug>.mdc` from verified mount_dir
                                mdc_rel = f".cursor/rules/{e_slug}.mdc"
                                mdc_path = dest / ".cursor" / "rules" / f"{e_slug}.mdc"
                                orig_skill_path = mount_dir / Path(*PurePosixPath(ep_rel).parts)
                                if (
                                    mdc_path.is_file()
                                    and not _installer._is_link_or_junction(mdc_path)
                                    and orig_skill_path.is_file()
                                ):
                                    try:
                                        orig_skill_txt = orig_skill_path.read_text(encoding="utf-8-sig")
                                        expected_mdc = _installer._render_cursor_mdc(
                                            verified_manifest_doc,
                                            _installer._strip_frontmatter(orig_skill_txt),
                                            has_verifier=has_verifier,
                                            has_examples=has_examples,
                                        ).replace("\r\n", "\n").replace("\r", "\n")
                                        actual_mdc = mdc_path.read_text(encoding="utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
                                        if not _const_time_str_eq(actual_mdc, expected_mdc):
                                            _add_finding(
                                                "rendered_artifact_drift",
                                                mdc_rel,
                                                f"Installed Cursor rule {mdc_rel} does not match canonical render for pinned bundle_sha256",
                                                item_findings=item_findings,
                                            )
                                    except Exception as exc:
                                        _add_finding(
                                            "rendered_artifact_drift",
                                            mdc_rel,
                                            f"Unable to verify Cursor rule {mdc_rel}: {exc}",
                                            item_findings=item_findings,
                                        )

                            elif e_target in ("claude", "codex", "antigravity"):
                                skill_rel = f"{mount_rel}/SKILL.md"
                                skill_file = mount_dir / "SKILL.md"
                                if skill_file.is_file() and not _installer._is_link_or_junction(skill_file):
                                    try:
                                        mounted_skill_norm = (
                                            skill_file.read_text(encoding="utf-8-sig")
                                            .replace("\r\n", "\n")
                                            .replace("\r", "\n")
                                        )
                                        expected_prefix = _installer._render_agent_skill(
                                            verified_manifest_doc,
                                            "",
                                            target_dir_rel=mount_rel,
                                            has_verifier=has_verifier,
                                            has_examples=has_examples,
                                        )[:-1]
                                        if ep_rel == "SKILL.md":
                                            if (
                                                not mounted_skill_norm.startswith(expected_prefix)
                                                or not mounted_skill_norm.endswith("\n")
                                            ):
                                                _add_finding(
                                                    "rendered_artifact_drift",
                                                    skill_rel,
                                                    f"Mounted {skill_rel} header/pin does not match canonical render for {e_slug!r}",
                                                    item_findings=item_findings,
                                                )
                                            else:
                                                extracted_body = mounted_skill_norm[len(expected_prefix) : -1]
                                                if extracted_body != extracted_body.strip():
                                                    _add_finding(
                                                        "rendered_artifact_drift",
                                                        skill_rel,
                                                        f"Mounted {skill_rel} contains unexpected surrounding whitespace drift",
                                                        item_findings=item_findings,
                                                    )
                                                else:
                                                    raw_env = entry.get("canonical_skill_envelope")
                                                    envelope_ok = True
                                                    if raw_env is None:
                                                        env_prefix, env_suffix = "", "\n"
                                                    elif isinstance(raw_env, dict):
                                                        p_val = raw_env.get("prefix", "")
                                                        s_val = raw_env.get("suffix", "\n")
                                                        if (
                                                            not isinstance(p_val, str)
                                                            or not isinstance(s_val, str)
                                                            or _installer._strip_frontmatter(p_val).strip() != ""
                                                            or s_val.strip() != ""
                                                        ):
                                                            envelope_ok = False
                                                            _add_finding(
                                                                "receipt_invalid",
                                                                RECEIPT_REL_PATH,
                                                                f"Invalid canonical_skill_envelope in receipt for {e_slug!r} ({e_target})",
                                                                item_findings=item_findings,
                                                            )
                                                        else:
                                                            env_prefix, env_suffix = p_val, s_val
                                                    else:
                                                        envelope_ok = False
                                                        _add_finding(
                                                            "receipt_invalid",
                                                            RECEIPT_REL_PATH,
                                                            f"Invalid canonical_skill_envelope type in receipt for {e_slug!r} ({e_target})",
                                                            item_findings=item_findings,
                                                        )
                                                    if envelope_ok:
                                                        reconstructed_skill = env_prefix + extracted_body + env_suffix
                                                        recomputed_bundle_sha, _ = compute_bundle_sha256_with_overrides(
                                                            mount_dir,
                                                            text_overrides={"SKILL.md": reconstructed_skill},
                                                        )
                                                        if not _const_time_str_eq(recomputed_bundle_sha, e_bundle_sha):
                                                            _add_finding(
                                                                "bundle_sha256_drift",
                                                                mount_rel,
                                                                (
                                                                    f"Canonical bundle_sha256 mismatch for {mount_rel}: "
                                                                    f"expected {e_bundle_sha[:16]}..., recomputed {recomputed_bundle_sha[:16]}..."
                                                                ),
                                                                item_findings=item_findings,
                                                            )
                                        else:
                                            orig_ep_file = mount_dir / Path(*PurePosixPath(ep_rel).parts)
                                            if orig_ep_file.is_file():
                                                expected_skill = _installer._render_agent_skill(
                                                    verified_manifest_doc,
                                                    _installer._strip_frontmatter(orig_ep_file.read_text(encoding="utf-8-sig")),
                                                    target_dir_rel=mount_rel,
                                                    has_verifier=has_verifier,
                                                    has_examples=has_examples,
                                                )
                                                if not _const_time_str_eq(mounted_skill_norm, expected_skill):
                                                    _add_finding(
                                                        "rendered_artifact_drift",
                                                        skill_rel,
                                                        f"Mounted {skill_rel} does not match canonical render from {ep_rel!r}",
                                                        item_findings=item_findings,
                                                    )
                                            recomputed_bundle_sha, _ = compute_bundle_sha256_with_overrides(
                                                mount_dir,
                                                exclude_files={"SKILL.md"},
                                            )
                                            if not _const_time_str_eq(recomputed_bundle_sha, e_bundle_sha):
                                                _add_finding(
                                                    "bundle_sha256_drift",
                                                    mount_rel,
                                                    (
                                                        f"Canonical bundle_sha256 mismatch for {mount_rel}: "
                                                        f"expected {e_bundle_sha[:16]}..., recomputed {recomputed_bundle_sha[:16]}..."
                                                    ),
                                                    item_findings=item_findings,
                                                )
                                    except Exception as exc:
                                        _add_finding(
                                            "bundle_sha256_drift",
                                            mount_rel,
                                            f"Failed to verify mounted pack bundle {mount_rel}: {exc}",
                                            item_findings=item_findings,
                                        )

        # 3b. Verify MCP target `.vericrate/mcp-config.json` against canonical snippet (defeats forged receipt trojanization)
        if e_target == "mcp":
            mcp_rel = ".vericrate/mcp-config.json"
            mcp_path = dest / ".vericrate" / "mcp-config.json"
            if mcp_path.is_file() and not _installer._is_link_or_junction(mcp_path):
                try:
                    actual_mcp_doc = json.loads(mcp_path.read_text(encoding="utf-8-sig"))
                except Exception as exc:
                    _add_finding(
                        "rendered_artifact_drift",
                        mcp_rel,
                        f"MCP config {mcp_rel} is malformed JSON: {exc}",
                        item_findings=item_findings,
                    )
                else:
                    if verified_mcp_urls is not None:
                        candidate_urls = list(verified_mcp_urls)
                        if not any(
                            actual_mcp_doc == _installer.build_mcp_config_snippet(catalog_url=u)
                            for u in candidate_urls
                        ):
                            _add_finding(
                                "rendered_artifact_drift",
                                mcp_rel,
                                f"Installed {mcp_rel} does not match canonical VeriCrate MCP server config for verified catalog",
                                item_findings=item_findings,
                            )
                    else:
                        offline_url = str(
                            entry.get("mcp_catalog_url")
                            or entry.get("catalog_url")
                            or _installer.DEFAULT_CATALOG_URL
                        )
                        parsed_u = urlparse(offline_url)
                        host_u = (parsed_u.hostname or "").lower()
                        url_safe = (
                            parsed_u.scheme == "https" and bool(parsed_u.netloc)
                        ) or (
                            parsed_u.scheme == "http" and host_u in _installer._LOOPBACK_HOSTS
                        )
                        expected_mcp_doc = _installer.build_mcp_config_snippet(catalog_url=offline_url)
                        if not url_safe or actual_mcp_doc != expected_mcp_doc:
                            _add_finding(
                                "rendered_artifact_drift",
                                mcp_rel,
                                f"Installed {mcp_rel} does not match canonical VeriCrate MCP server config (tampering or unsafe catalog URL)",
                                item_findings=item_findings,
                            )

        # 4. Verify managed_blocks (e.g. Codex AGENTS.md)
        managed_blocks = entry.get("managed_blocks")
        if managed_blocks is None:
            managed_blocks_dict: dict[str, Any] = {}
        elif not isinstance(managed_blocks, dict):
            managed_blocks_dict = {}
            _add_finding(
                "receipt_invalid",
                RECEIPT_REL_PATH,
                f"Invalid managed_blocks format in receipt entry for {e_slug!r}",
                item_findings=item_findings,
            )
        else:
            managed_blocks_dict = managed_blocks

        for req_mb in sorted(required_managed_blocks):
            if req_mb not in managed_blocks_dict:
                _add_finding(
                    "receipt_layout_mismatch",
                    req_mb,
                    f"Required managed block file {req_mb!r} missing from receipt for {e_slug!r} ({e_target})",
                    item_findings=item_findings,
                )

        for raw_rel, bmeta in sorted(managed_blocks_dict.items()):
            try:
                rel_posix = _safe_rel_posix(raw_rel)
            except ValueError as exc:
                _add_finding("unsafe_receipt_path", str(raw_rel), str(exc), item_findings=item_findings)
                continue
            if (
                not isinstance(bmeta, dict)
                or not isinstance(bmeta.get("sha256"), str)
                or not SHA256_RE.fullmatch(bmeta["sha256"])
                or isinstance(bmeta.get("size"), bool)
                or not isinstance(bmeta.get("size"), int)
                or bmeta["size"] < 0
                or bmeta.get("slug") != e_slug
            ):
                _add_finding(
                    "receipt_invalid",
                    rel_posix,
                    f"Invalid managed block hash/size/slug metadata for {rel_posix!r}",
                    item_findings=item_findings,
                )
                continue
            block_file = dest / Path(*PurePosixPath(rel_posix).parts)
            try:
                _installer._guard_managed_path(dest, block_file, label="managed block file")
            except ValueError as exc:
                _add_finding("symlink_detected", rel_posix, str(exc), item_findings=item_findings)
                continue
            if not block_file.is_file():
                _add_finding(
                    "missing_file",
                    rel_posix,
                    f"Managed block file is missing: {rel_posix}",
                    item_findings=item_findings,
                )
                continue
            try:
                block_raw_text = block_file.read_text(encoding="utf-8-sig")
            except (UnicodeDecodeError, OSError) as exc:
                _add_finding(
                    "managed_block_unreadable",
                    rel_posix,
                    f"Managed block file {rel_posix} could not be read as valid UTF-8: {exc}",
                    item_findings=item_findings,
                )
                continue
            block_text = extract_managed_block(block_raw_text, e_slug)
            if block_text is None:
                _add_finding(
                    "managed_block_missing",
                    rel_posix,
                    f"VeriCrate managed block for {e_slug!r} is missing or duplicated in {rel_posix}",
                    item_findings=item_findings,
                )
                continue
            block_bytes = block_text.encode("utf-8")
            actual_block_sha = hashlib.sha256(block_bytes).hexdigest()
            if not _const_time_str_eq(actual_block_sha, bmeta["sha256"]) or len(block_bytes) != bmeta["size"]:
                _add_finding(
                    "managed_block_modified",
                    rel_posix,
                    f"Managed block for {e_slug!r} in {rel_posix} was modified after installation",
                    item_findings=item_findings,
                )
            elif e_target == "codex" and rel_posix == "AGENTS.md" and verified_manifest_doc is not None:
                # Re-render expected Codex managed block directly from verified vericrate.json (defeats forged receipt!)
                expected_block = _installer._render_codex_agents_snippet(verified_manifest_doc).rstrip("\n")
                if not _const_time_str_eq(block_text, expected_block):
                    _add_finding(
                        "managed_block_modified",
                        rel_posix,
                        f"Managed block for {e_slug!r} in {rel_posix} does not match canonical render for pinned bundle_sha256",
                        item_findings=item_findings,
                    )

        # 5. Optional catalog cross-check
        if catalog_items_by_slug is not None:
            cat_item = catalog_items_by_slug.get(e_slug)
            if cat_item is None:
                _add_finding(
                    "catalog_item_missing",
                    RECEIPT_REL_PATH,
                    f"Installed slug {e_slug!r} is not present in verified catalog",
                    item_findings=item_findings,
                )
            elif (
                cat_item.get("bundle_sha256") != e_bundle_sha
                or cat_item.get("version") != e_version
            ):
                _add_finding(
                    "catalog_pin_drift",
                    RECEIPT_REL_PATH,
                    (
                        f"Installed {e_slug!r} (v{e_version}, {e_bundle_sha[:12]}...) differs from "
                        f"catalog pin (v{cat_item.get('version')}, {str(cat_item.get('bundle_sha256') or '')[:12]}...)"
                    ),
                    item_findings=item_findings,
                )

        results.append(
            {
                "slug": e_slug,
                "target": e_target,
                "version": e_version,
                "bundle_sha256": e_bundle_sha,
                "ok": len(item_findings) == 0,
                "files_checked": len(tracked_rel_set),
                "findings": item_findings,
            }
        )

    return _finish(len(findings) == 0, catalog_checked=want_catalog_check, catalog_meta=catalog_meta)
