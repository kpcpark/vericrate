"""Write-once, mount-everywhere 5-target installer (`vericrate add <slug> --target ...`).

Supports both local monorepo packs and zero-clone remote installation from
`https://vericrate.dev/catalog.json` (with legacy `https://vericrate.pages.dev/catalog.json`
coexistence, or `--catalog-url` / `VERICRATE_CATALOG_URL`)
with mandatory Fail-Closed SHA-256 verification before mounting any file, plus
non-custodial License Gate exchange for gated packs (`--license-token` / `--gate-url`).
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import os
import re
import shutil
import stat
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urljoin, urlparse
from urllib.request import HTTPRedirectHandler, Request, build_opener, urlopen

from . import ENGINE_VERSION
from .catalog_signing import (
    load_signature_doc as _load_signature_doc_core,
    verify_catalog_bytes as _verify_catalog_bytes_core,
)
from .catalog_state import (
    OFFICIAL_CANONICAL_SCOPE,
    check_catalog_meta_rollback,
    guard_path_no_symlink_ancestors,
    guard_unsigned_local_scopes,
    loads_strict_json,
    normalize_catalog_scope,
    parse_min_catalog_seq,
    persist_catalog_meta_state,
    resolve_catalog_state_path,
)
from .hashing import IGNORED_DIRS, IGNORED_FILES, _is_link_or_junction, compute_bundle_sha256
from .receipt_store import (
    has_other_target_entries,
    record_install_receipt,
    remove_install_receipt_entry,
    validate_existing_receipt,
)
from .registry_record import (
    build_install_snippets,
    load_registry_record_json,
    resolve_canonical_install_snippets,
    scan_local_manifests,
    validate_registry_record_integrity,
)

SUPPORTED_TARGETS = ("claude", "cursor", "codex", "antigravity", "mcp")
DEFAULT_CATALOG_URL = "https://vericrate.dev/catalog.json"
LEGACY_CATALOG_URL = "https://vericrate.pages.dev/catalog.json"
OFFICIAL_CATALOG_URLS = frozenset({DEFAULT_CATALOG_URL, LEGACY_CATALOG_URL})
DEFAULT_GATE_URL = "https://gate.vericrate.dev"
LEGACY_GATE_URL = "https://vericrate-gate.kpcpark.workers.dev"
TRUSTED_DEFAULT_GATE_URLS = frozenset({DEFAULT_GATE_URL, LEGACY_GATE_URL})
_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,63}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?$")
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_BUNDLE_BYTES = 20 * 1024 * 1024


def _validate_slug(slug: str) -> str:
    if not SLUG_RE.fullmatch(slug):
        raise ValueError(
            f"Invalid VeriCrate slug {slug!r}: must match {SLUG_RE.pattern}"
        )
    return slug


def _validate_version(version: str, label: str = "pack") -> str:
    cleaned = str(version or "").strip()
    if not SEMVER_RE.fullmatch(cleaned):
        raise ValueError(
            f"Invalid SemVer version for {label}: {version!r} (expected MAJOR.MINOR.PATCH[-prerelease])"
        )
    return cleaned


def _unlink_or_rmdir_link(path: Path) -> None:
    """Remove a symlink or Windows NTFS junction itself without touching its target."""
    if path.is_symlink():
        try:
            path.unlink()
            return
        except OSError:
            if os.name == "nt":
                path.rmdir()
                return
            raise
    if hasattr(path, "is_junction") and path.is_junction():
        path.rmdir()
        return
    if os.name == "nt":
        try:
            path.rmdir()
            return
        except OSError:
            pass
    path.unlink()


def _safe_remove_path(path: Path) -> None:
    """Remove a file, symlink, junction, or directory tree without ever following links."""
    if _is_link_or_junction(path):
        _unlink_or_rmdir_link(path)
        return
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        return
    if stat.S_ISDIR(st.st_mode):
        if not (st.st_mode & stat.S_IWUSR) and not _is_link_or_junction(path):
            try:
                os.chmod(path, st.st_mode | stat.S_IWUSR | stat.S_IXUSR)
            except OSError:
                pass
        for child in sorted(path.iterdir(), key=lambda p: p.name):
            _safe_remove_path(child)
        try:
            path.rmdir()
        except PermissionError:
            if not _is_link_or_junction(path):
                os.chmod(path, stat.S_IWRITE | stat.S_IREAD | stat.S_IEXEC)
                path.rmdir()
            else:
                raise
    else:
        try:
            path.unlink()
        except PermissionError:
            if not _is_link_or_junction(path):
                os.chmod(path, stat.S_IWRITE)
                path.unlink()
            else:
                raise


def _guard_managed_path(dest: Path, target_path: Path, *, label: str = "target path") -> None:
    """Reject symlinks or NTFS junctions on target_path or any managed parent below dest."""
    try:
        rel = target_path.relative_to(dest)
    except ValueError:
        rel = None
    if rel is not None:
        cur = dest
        for part in rel.parts[:-1]:
            cur = cur / part
            if _is_link_or_junction(cur):
                raise ValueError(f"Refusing to traverse symlink or junction directory: {cur}")
    if _is_link_or_junction(target_path):
        raise ValueError(f"Refusing to modify symlink or junction {label}: {target_path}")


def _validate_http_url(url: str, label: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise ValueError(f"Invalid {label} URL {url!r}: must be an http:// or https:// URL")
    return url


def _validate_gate_url(url: str) -> str:
    cleaned = _validate_http_url(str(url or "").strip(), "gate")
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise ValueError(f"Refusing gate URL containing control or whitespace characters: {url!r}")
    parsed = urlparse(cleaned)
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError(f"Invalid gate URL {url!r}: missing hostname")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError(f"Refusing gate URL with embedded credentials: {url!r}")
    if parsed.query or parsed.fragment or "?" in cleaned or "#" in cleaned:
        raise ValueError(f"Refusing gate URL with query or fragment component: {url!r}")
    if parsed.scheme == "http" and host not in _LOOPBACK_HOSTS:
        raise ValueError(
            f"Refusing insecure plaintext http:// gate URL {url!r}: "
            "Bearer license tokens require https:// (http:// is permitted only for loopback 127.0.0.1/localhost/::1)"
        )
    return cleaned


def _safe_rel_path(rel_path: str) -> PurePosixPath:
    if not isinstance(rel_path, str) or not rel_path.strip():
        raise ValueError("Bundle file path must be a non-empty string")
    if "\\" in rel_path or "\x00" in rel_path or rel_path.startswith("/"):
        raise ValueError(f"Unsafe bundle relative path rejected: {rel_path!r}")
    pure = PurePosixPath(rel_path)
    if pure.is_absolute() or not pure.parts:
        raise ValueError(f"Unsafe bundle relative path rejected: {rel_path!r}")
    for part in pure.parts:
        if part in ("", ".", "..") or ":" in part:
            raise ValueError(f"Path traversal segment rejected in bundle path: {rel_path!r}")
    return pure


def _resolve_staging_path(staging_dir: Path, rel_path: str) -> Path:
    pure = _safe_rel_path(rel_path)
    root = staging_dir.resolve()
    target = (root / Path(*pure.parts)).resolve()
    try:
        target.relative_to(root)
    except ValueError as exc:
        raise ValueError(f"Resolved bundle path escapes staging directory: {rel_path!r}") from exc
    return target


class _AuthSafeRedirectHandler(HTTPRedirectHandler):
    """Prevent Authorization Bearer tokens from leaking across hosts or HTTPS->HTTP downgrades."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[override]
        if not isinstance(newurl, str) or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in newurl):
            raise ValueError(f"Refusing redirect with control or whitespace characters: {newurl!r}")
        orig = urlparse(req.full_url)
        dest = urlparse(newurl)
        dest_host = (dest.hostname or "").lower()
        orig_host = (orig.hostname or "").lower()
        if dest.scheme not in ("http", "https") or not dest.netloc or not dest_host:
            raise ValueError(f"Refusing redirect to unsupported scheme: {newurl!r}")
        if dest.username is not None or dest.password is not None or "@" in dest.netloc:
            raise ValueError(
                f"Refusing redirect with embedded credentials for authenticated request: {newurl!r}"
            )
        if orig.scheme == "https" and dest.scheme != "https":
            raise ValueError(
                f"Refusing HTTPS->HTTP downgrade redirect for authenticated request: {newurl!r}"
            )
        if dest.scheme == "http" and dest_host not in _LOOPBACK_HOSTS:
            raise ValueError(
                f"Refusing insecure plaintext http:// redirect for authenticated request: {newurl!r}"
            )
        if dest_host != orig_host or (dest.port or (443 if dest.scheme == "https" else 80)) != (
            orig.port or (443 if orig.scheme == "https" else 80)
        ):
            raise ValueError(
                f"Refusing cross-origin redirect for authenticated request from {orig.netloc!r} to {dest.netloc!r}"
            )
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _http_get_bytes(
    url: str,
    *,
    headers: dict[str, str] | None = None,
    timeout: int = 20,
    max_bytes: int = MAX_FILE_BYTES,
) -> tuple[bytes, str]:
    _validate_http_url(url, "remote")
    req_headers = {
        "User-Agent": f"VeriCrate-CLI ({ENGINE_VERSION})",
        "Accept": "*/*",
    }
    if headers:
        req_headers.update(headers)
    has_auth = any(k.lower() == "authorization" for k in req_headers)
    req = Request(url, headers=req_headers, method="GET")
    try:
        open_ctx = (
            build_opener(_AuthSafeRedirectHandler()).open(req, timeout=timeout)
            if has_auth
            else urlopen(req, timeout=timeout)
        )
        with open_ctx as resp:
            content_type = resp.headers.get("Content-Type", "")
            data = resp.read(max_bytes + 1)
            if len(data) > max_bytes:
                raise ValueError(f"Remote response exceeded {max_bytes} byte safety limit: {url}")
            return data, content_type
    except HTTPError as exc:
        body_preview = ""
        try:
            body_preview = exc.read(4096).decode("utf-8", errors="replace").strip()
        except Exception:
            pass
        finally:
            try:
                exc.close()
            except Exception:
                pass
        detail = ""
        if body_preview:
            try:
                parsed_err = json.loads(body_preview)
                if isinstance(parsed_err, dict) and parsed_err.get("error"):
                    detail = f" ({parsed_err['error']})"
            except Exception:
                detail = f" ({body_preview[:160]})"
        if exc.code in (401, 403):
            raise PermissionError(f"Authorization failed (HTTP {exc.code}) for {url}{detail}") from exc
        if exc.code == 404:
            raise FileNotFoundError(f"Remote resource not found (HTTP 404): {url}{detail}") from exc
        raise RuntimeError(f"HTTP {exc.code} fetching {url}{detail}") from exc
    except URLError as exc:
        raise RuntimeError(f"Network error fetching {url}: {exc.reason}") from exc


_FRONTMATTER_RE = re.compile(
    r"\A---[ \t]*\r?\n(?:.*?\r?\n)?---[ \t]*(?:\r?\n|$)",
    re.DOTALL,
)


def _strip_frontmatter(md_text: str) -> str:
    match = _FRONTMATTER_RE.match(md_text)
    if match:
        return md_text[match.end() :].lstrip("\r\n")
    return md_text


def _extract_canonical_skill_envelope(raw_skill: str) -> dict[str, str]:
    """Extract normalized frontmatter/whitespace prefix & suffix around trimmed SKILL.md body."""
    norm_skill = raw_skill.replace("\r\n", "\n").replace("\r", "\n")
    stripped_fm = _strip_frontmatter(norm_skill)
    trimmed_body = stripped_fm.strip()
    if trimmed_body:
        fm_prefix_len = len(norm_skill) - len(stripped_fm)
        leading_ws_len = len(stripped_fm) - len(stripped_fm.lstrip())
        prefix_len = fm_prefix_len + leading_ws_len
        prefix = norm_skill[:prefix_len]
        suffix = norm_skill[prefix_len + len(trimmed_body) :]
    else:
        prefix = norm_skill
        suffix = ""
    return {"prefix": prefix, "suffix": suffix}


def _find_repo_root(start: Path | None = None) -> Path | None:
    candidates = [start.resolve()] if start is not None else [Path.cwd().resolve(), Path(__file__).resolve()]
    for base in candidates:
        for parent in [base, *base.parents]:
            if (parent / "schemas" / "verified-item.schema.json").is_file():
                return parent
    return None


def _try_resolve_local_source(
    slug: str,
    source_root: Path | None = None,
) -> tuple[Path, dict[str, Any], Path] | None:
    repo_root = _find_repo_root(source_root)
    candidates: list[Path] = []
    if source_root is not None:
        guard_path_no_symlink_ancestors(source_root, label="local source", is_link_fn=_is_link_or_junction)
        sr = source_root.resolve()
        candidates.extend([sr / slug, sr / "packs" / slug])
    if repo_root is not None:
        candidates.extend([repo_root / "packs" / slug, repo_root / "packages" / "web" / "public" / "packs" / slug])

    for candidate in candidates:
        guard_path_no_symlink_ancestors(candidate.parent, label="local pack directory", is_link_fn=_is_link_or_junction)
        manifest_path = candidate / "vericrate.json"
        if _is_link_or_junction(candidate) and (candidate.parent.name == "packs" or manifest_path.exists()):
            raise ValueError(f"Symlink rejected as local pack directory: {candidate}")
        if _is_link_or_junction(manifest_path):
            raise ValueError(f"Symlink rejected for local pack manifest: {manifest_path}")
        if manifest_path.is_file():
            manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
            if not isinstance(manifest, dict):
                raise ValueError(f"Local pack manifest must be a JSON object: {manifest_path}")
            return candidate, manifest, manifest_path

    registry_candidates: list[Path] = []
    if source_root is not None:
        sr = source_root.resolve()
        registry_candidates.extend([sr / f"{slug}.json", sr / "registry" / f"{slug}.json"])
    if repo_root is not None:
        registry_candidates.append(repo_root / "registry" / f"{slug}.json")

    for reg_file in registry_candidates:
        guard_path_no_symlink_ancestors(reg_file, label="local registry manifest", is_link_fn=_is_link_or_junction)
        if reg_file.exists() and not reg_file.is_file():
            raise ValueError(f"Local registry manifest is not a regular file: {reg_file}")
        if reg_file.is_file():
            manifest = load_registry_record_json(reg_file.read_bytes())
            if not isinstance(manifest, dict):
                raise ValueError(f"Local registry manifest must be a JSON object: {reg_file}")
            return reg_file.parent, manifest, reg_file

    return None


def _load_signature_doc(
    *,
    origin: str,
    catalog_sig_url: str | None,
    local_catalog_path: Path | None,
    timeout: int,
) -> dict[str, Any]:
    return _load_signature_doc_core(
        origin=origin,
        catalog_sig_url=catalog_sig_url,
        local_catalog_path=local_catalog_path,
        timeout=timeout,
        fetch_bytes=_http_get_bytes,
        max_bytes=MAX_FILE_BYTES,
    )


def _verify_catalog_bytes(
    raw: bytes,
    doc: dict[str, Any],
    *,
    origin: str,
    catalog_sha256: str | None = None,
    catalog_pubkey: Any = None,
    catalog_sig_url: str | None = None,
    local_catalog_path: Path | None = None,
    timeout: int = 20,
) -> dict[str, Any]:
    return _verify_catalog_bytes_core(
        raw,
        doc,
        origin=origin,
        catalog_sha256=catalog_sha256,
        catalog_pubkey=catalog_pubkey,
        catalog_sig_url=catalog_sig_url,
        local_catalog_path=local_catalog_path,
        timeout=timeout,
        fetch_bytes=_http_get_bytes,
        max_bytes=MAX_FILE_BYTES,
    )


def _fetch_remote_catalog_with_meta(
    catalog_url: str,
    *,
    timeout: int = 20,
    catalog_sha256: str | None = None,
    catalog_pubkey: Any = None,
    catalog_sig_url: str | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    raw, _ = _http_get_bytes(
        catalog_url,
        headers={"Accept": "application/json"},
        timeout=timeout,
        max_bytes=MAX_BUNDLE_BYTES,
    )
    try:
        doc = loads_strict_json(raw.decode("utf-8-sig"))
    except Exception as exc:
        raise ValueError(f"Invalid catalog JSON from {catalog_url}: {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("items"), list):
        raise ValueError(f"Malformed VeriCrate catalog from {catalog_url}: missing 'items' list")
    meta = _verify_catalog_bytes(
        raw, doc, origin=catalog_url, catalog_sha256=catalog_sha256,
        catalog_pubkey=catalog_pubkey, catalog_sig_url=catalog_sig_url,
        local_catalog_path=None, timeout=timeout,
    )
    meta["catalog_scope"] = normalize_catalog_scope(catalog_url)
    return doc, meta


def _fetch_remote_catalog(catalog_url: str, *, timeout: int = 20) -> dict[str, Any]:
    doc, _ = _fetch_remote_catalog_with_meta(catalog_url, timeout=timeout)
    return doc


def _public_file_list(item: dict[str, Any]) -> list[str]:
    if isinstance(item.get("public_files"), list) and item["public_files"]:
        raw_list = list(item["public_files"])
    else:
        payload = item.get("payload") or {}
        declared = payload.get("files")
        if isinstance(declared, list) and declared:
            raw_list = ["vericrate.json", *declared]
        else:
            raw_list = ["vericrate.json", payload.get("entrypoint", "SKILL.md"), "verify.py"]

    ordered: list[str] = []
    seen: set[str] = set()
    for entry in raw_list:
        posix = _safe_rel_path(str(entry)).as_posix()
        if posix not in seen:
            seen.add(posix)
            ordered.append(posix)
    if "vericrate.json" not in seen:
        ordered.insert(0, "vericrate.json")
    return ordered


def _download_public_pack(
    slug: str,
    item: dict[str, Any],
    catalog_url: str,
    staging_dir: Path,
    *,
    timeout: int = 20,
) -> dict[str, Any]:
    expected_sha = str(item.get("bundle_sha256") or "")
    if not SHA256_RE.fullmatch(expected_sha):
        raise ValueError(f"Remote catalog entry for {slug!r} has invalid bundle_sha256: {expected_sha!r}")
    expected_version = _validate_version(str(item.get("version") or ""), f"catalog entry {slug!r}")

    files_to_fetch = _public_file_list(item)
    pack_base = urljoin(catalog_url, f"packs/{quote(slug, safe='')}/")

    total_bytes = 0
    for rel_posix in files_to_fetch:
        encoded_rel = "/".join(quote(part, safe="") for part in PurePosixPath(rel_posix).parts)
        file_url = urljoin(pack_base, encoded_rel)
        data, content_type = _http_get_bytes(file_url, timeout=timeout, max_bytes=MAX_FILE_BYTES)
        total_bytes += len(data)
        if total_bytes > MAX_BUNDLE_BYTES:
            raise ValueError(f"Remote bundle for {slug!r} exceeded {MAX_BUNDLE_BYTES} byte safety limit")

        if "text/html" in content_type.lower() and not rel_posix.endswith((".html", ".htm")):
            raise FileNotFoundError(
                f"Remote pack asset {rel_posix!r} for {slug!r} returned HTML fallback instead of pack file ({file_url})"
            )

        dst = _resolve_staging_path(staging_dir, rel_posix)
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(data)

    manifest_path = staging_dir / "vericrate.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Downloaded pack {slug!r} is missing vericrate.json")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        raise ValueError(f"Downloaded vericrate.json for {slug!r} is not valid JSON: {exc}") from exc
    if not isinstance(manifest, dict):
        raise ValueError(f"Downloaded vericrate.json for {slug!r} must be a JSON object")

    if manifest.get("id") != slug:
        raise ValueError(
            f"Integrity check failed for {slug!r}: manifest id {manifest.get('id')!r} does not match requested slug"
        )
    if manifest.get("version") != expected_version:
        raise ValueError(
            f"Integrity check failed for {slug!r}: manifest version {manifest.get('version')!r} "
            f"does not match catalog pin {expected_version!r}"
        )
    if manifest.get("bundle_sha256") != expected_sha:
        raise ValueError(
            f"Integrity check failed for {slug!r}: manifest bundle_sha256 {manifest.get('bundle_sha256')} "
            f"does not match catalog pin {expected_sha}"
        )

    computed_sha, _ = compute_bundle_sha256(staging_dir)
    if computed_sha != expected_sha:
        raise ValueError(
            f"Integrity check failed for {slug!r}: expected bundle_sha256 {expected_sha}, "
            f"computed {computed_sha}"
        )

    return manifest


def _decode_bundle_file_entry(rel_posix: str, value: Any) -> bytes:
    if isinstance(value, str):
        return value.encode("utf-8")
    if isinstance(value, dict) and value.get("encoding") == "base64" and isinstance(value.get("content"), str):
        try:
            return base64.b64decode(value["content"], validate=True)
        except Exception as exc:
            raise ValueError(f"Invalid base64 payload for bundle file {rel_posix!r}: {exc}") from exc
    raise ValueError(f"Unsupported bundle file payload format for {rel_posix!r}")


def _download_gated_pack(
    slug: str,
    item: dict[str, Any],
    gate_url: str,
    license_token: str,
    staging_dir: Path,
    *,
    timeout: int = 20,
) -> dict[str, Any]:
    expected_sha = str(item.get("bundle_sha256") or "")
    if not SHA256_RE.fullmatch(expected_sha):
        raise ValueError(f"Catalog entry for gated pack {slug!r} has invalid bundle_sha256: {expected_sha!r}")
    expected_version = _validate_version(str(item.get("version") or ""), f"gated catalog entry {slug!r}")

    _validate_gate_url(gate_url)
    endpoint = (
        f"{gate_url.rstrip('/')}/api/v1/packs/{quote(slug, safe='')}/bundle"
        f"?version={quote(expected_version, safe='')}"
    )
    raw, _ = _http_get_bytes(
        endpoint,
        headers={
            "Authorization": f"Bearer {license_token}",
            "Accept": "application/json",
        },
        timeout=timeout,
        max_bytes=MAX_BUNDLE_BYTES,
    )
    try:
        envelope = json.loads(raw.decode("utf-8-sig"))
    except Exception as exc:
        raise ValueError(f"Invalid JSON response from license gate {endpoint}: {exc}") from exc

    if not isinstance(envelope, dict) or envelope.get("ok") is not True:
        err_msg = envelope.get("error") if isinstance(envelope, dict) else "unexpected gate response"
        raise PermissionError(f"License gate rejected download for {slug!r}: {err_msg}")

    if envelope.get("pack_id") != slug:
        raise ValueError(
            f"Integrity check failed for {slug!r}: gate returned pack_id {envelope.get('pack_id')!r}"
        )
    if envelope.get("version") != expected_version:
        raise ValueError(
            f"Integrity check failed for {slug!r}: gate returned version {envelope.get('version')!r}, "
            f"expected {expected_version!r}"
        )
    if envelope.get("bundle_sha256") != expected_sha:
        raise ValueError(
            f"Integrity check failed for {slug!r}: gate bundle_sha256 {envelope.get('bundle_sha256')} "
            f"does not match catalog pin {expected_sha}"
        )

    files_map = envelope.get("files")
    if not isinstance(files_map, dict) or not files_map:
        raise ValueError(f"License gate returned empty file bundle for {slug!r}")

    total_bytes = 0
    for rel_key, raw_entry in files_map.items():
        pure = _safe_rel_path(str(rel_key))
        data = _decode_bundle_file_entry(pure.as_posix(), raw_entry)
        if len(data) > MAX_FILE_BYTES:
            raise ValueError(f"Gated bundle file {pure.as_posix()!r} exceeded size safety limit")
        total_bytes += len(data)
        if total_bytes > MAX_BUNDLE_BYTES:
            raise ValueError(f"Gated bundle for {slug!r} exceeded {MAX_BUNDLE_BYTES} byte safety limit")
        dst = _resolve_staging_path(staging_dir, pure.as_posix())
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(data)

    manifest_path = staging_dir / "vericrate.json"
    if not manifest_path.is_file():
        raise FileNotFoundError(f"Gated bundle for {slug!r} is missing vericrate.json")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        raise ValueError(f"Gated vericrate.json for {slug!r} is not valid JSON: {exc}") from exc
    if not isinstance(manifest, dict):
        raise ValueError(f"Gated vericrate.json for {slug!r} must be a JSON object")
    if manifest.get("id") != slug:
        raise ValueError(
            f"Integrity check failed for gated pack {slug!r}: manifest id {manifest.get('id')!r} "
            f"does not match requested slug"
        )
    if manifest.get("version") != expected_version:
        raise ValueError(
            f"Integrity check failed for gated pack {slug!r}: manifest version {manifest.get('version')!r} "
            f"does not match catalog pin {expected_version!r}"
        )
    if manifest.get("bundle_sha256") != expected_sha:
        raise ValueError(
            f"Integrity check failed for gated pack {slug!r}: manifest bundle_sha256 "
            f"{manifest.get('bundle_sha256')} does not match catalog pin {expected_sha}"
        )

    computed_sha, _ = compute_bundle_sha256(staging_dir)
    if computed_sha != expected_sha:
        raise ValueError(
            f"Integrity check failed for gated pack {slug!r}: expected bundle_sha256 {expected_sha}, "
            f"computed {computed_sha}"
        )

    return manifest


def _render_cursor_mdc(
    manifest: dict[str, Any],
    skill_body: str,
    *,
    has_verifier: bool = True,
    has_examples: bool = False,
) -> str:
    slug = manifest["id"]
    desc = _yaml_safe_description(manifest["summary"])
    header = (
        "---\n"
        f'description: "{desc}"\n'
        "globs: []\n"
        "alwaysApply: false\n"
        f'vericrate_id: "{slug}"\n'
        f'vericrate_version: "{manifest["version"]}"\n'
        f'vericrate_sha256: "{manifest["bundle_sha256"]}"\n'
        "---\n\n"
    )
    asset_lines = [
        f"<!-- VeriCrate pinned bundle_sha256: {manifest['bundle_sha256']} (v{manifest['version']}) -->",
        f"> **VeriCrate Cursor Assets Directory:** `.cursor/rules/{slug}/` (`vericrate.json`"
        + (", `verify.py`" if has_verifier else "")
        + (", `examples/`" if has_examples else "")
        + ")",
    ]
    if has_verifier:
        asset_lines.append(
            f"> **Run deterministic verifier:** `python .cursor/rules/{slug}/verify.py --self-test`"
        )
    assets_note = "\n".join(asset_lines) + "\n\n"
    return header + assets_note + skill_body.strip() + "\n"


_YAML_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\ufffe\uffff]+")


def _yaml_safe_description(summary: str) -> str:
    cleaned = _YAML_CTRL_RE.sub(" ", str(summary))
    return " ".join(cleaned.split()).replace("\\", "\\\\").replace('"', "'")


def _render_agent_skill(
    manifest: dict[str, Any],
    skill_body: str,
    *,
    target_dir_rel: str,
    has_verifier: bool = True,
    has_examples: bool = False,
) -> str:
    desc = _yaml_safe_description(manifest["summary"])
    header = (
        "---\n"
        f'name: {manifest["id"]}\n'
        f'description: "{desc}"\n'
        "---\n\n"
    )
    asset_lines = [
        f"<!-- VeriCrate pinned bundle_sha256: {manifest['bundle_sha256']} (v{manifest['version']}) -->",
        f"> **VeriCrate Skill Assets Directory:** `{target_dir_rel}/` (`vericrate.json`"
        + (", `verify.py`" if has_verifier else "")
        + (", `examples/`" if has_examples else "")
        + ")",
    ]
    if has_verifier:
        asset_lines.append(
            f"> **Run deterministic verifier:** `python3 {target_dir_rel}/verify.py --self-test`"
        )
    assets_note = "\n".join(asset_lines) + "\n\n"
    return header + assets_note + skill_body.strip() + "\n"


def _render_antigravity_skill(
    manifest: dict[str, Any],
    skill_body: str,
    *,
    has_verifier: bool = True,
    has_examples: bool = False,
) -> str:
    return _render_agent_skill(
        manifest,
        skill_body,
        target_dir_rel=f".agents/skills/{manifest['id']}",
        has_verifier=has_verifier,
        has_examples=has_examples,
    )


def _render_codex_agents_snippet(manifest: dict[str, Any]) -> str:
    slug = manifest["id"]
    start_marker = f"<!-- vericrate:start:{slug} -->"
    end_marker = f"<!-- vericrate:end:{slug} -->"
    summary = " ".join(_YAML_CTRL_RE.sub(" ", str(manifest["summary"])).split())
    summary = summary.replace("<!--", "< !--").replace("-->", "-- >")
    perms = manifest["permissions"]
    body = (
        f"{start_marker}\n"
        f"### VeriCrate Pack: `{slug}` (v{manifest['version']})\n"
        f"- **Summary:** {summary}\n"
        f"- **Pinned SHA-256:** `{manifest['bundle_sha256'][:16]}...`\n"
        f"- **Permissions:** network=`{perms['network']}`, shell=`{perms['shell']}`, "
        f"filesystem=`{perms['filesystem']}`, secrets_access=`{perms['secrets_access']}`\n"
        f"- **Skill Instructions:** `.codex/skills/{slug}/SKILL.md`\n"
        f"- **Verifier:** `python3 .codex/skills/{slug}/verify.py --self-test` (or pass an input file)\n"
        f"{end_marker}\n"
    )
    return body


def build_mcp_config_snippet(
    slug: str | None = None,
    manifest: dict[str, Any] | None = None,
    *,
    catalog_url: str = DEFAULT_CATALOG_URL,
) -> dict[str, Any]:
    """Generate a standard drop-in MCP client config (`mcpServers`) for VeriCrate discovery."""
    del slug, manifest  # Server config is catalog-scoped; no unused per-item env vars
    return {
        "mcpServers": {
            "vericrate": {
                "command": "npx",
                "args": [
                    "-y",
                    "@vericrate/mcp",
                    "--catalog-url",
                    catalog_url,
                ],
            }
        }
    }


def _read_agents_md_state(agents_md: Path) -> tuple[str, str, bool]:
    """Read AGENTS.md raw bytes safely, returning `(lf_text, line_ending, has_bom)`."""
    if _is_link_or_junction(agents_md):
        raise ValueError(f"Refusing to modify symlink or junction target file: {agents_md}")
    st = os.lstat(agents_md)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refusing to modify non-regular AGENTS.md target: {agents_md}")
    raw = agents_md.read_bytes()
    has_bom = raw.startswith(b"\xef\xbb\xbf")
    body = raw[3:] if has_bom else raw
    crlf_count = body.count(b"\r\n")
    lf_only_count = body.count(b"\n") - crlf_count
    line_ending = "\r\n" if crlf_count > 0 and crlf_count >= lf_only_count else "\n"
    text = body.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    return text, line_ending, has_bom


def _atomic_write_agents_md(agents_md: Path, updated: str, *, line_ending: str, has_bom: bool) -> None:
    """Atomically write AGENTS.md via sibling temp file + os.replace without following symlinks."""
    if _is_link_or_junction(agents_md) or _is_link_or_junction(agents_md.parent):
        raise ValueError(f"Refusing to modify symlink or junction target file: {agents_md}")
    payload = (b"\xef\xbb\xbf" if has_bom else b"") + updated.replace("\n", line_ending).encode("utf-8")
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb", dir=agents_md.parent, prefix=".agents.", suffix=".tmp", delete=False
        ) as fh:
            tmp_path = Path(fh.name)
            fh.write(payload)
        if _is_link_or_junction(agents_md):
            raise ValueError(f"Refusing to modify symlink or junction target file: {agents_md}")
        os.replace(tmp_path, agents_md)
    except Exception:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)
        raise


def _validate_agents_md_markers(agents_md: Path, slug: str) -> tuple[str, str, bool] | None:
    """Fail closed if AGENTS.md is unsafe or has malformed markers; return state once if present."""
    if _is_link_or_junction(agents_md):
        raise ValueError(f"Refusing to modify symlink or junction target file: {agents_md}")
    try:
        st = os.lstat(agents_md)
    except FileNotFoundError:
        return None
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Refusing to modify non-regular AGENTS.md target: {agents_md}")
    state = _read_agents_md_state(agents_md)
    existing = state[0]
    start_marker = f"<!-- vericrate:start:{slug} -->"
    end_marker = f"<!-- vericrate:end:{slug} -->"
    s_cnt = existing.count(start_marker)
    e_cnt = existing.count(end_marker)
    if (s_cnt == 0 and e_cnt == 0) or (
        s_cnt == 1 and e_cnt == 1 and existing.find(start_marker) < existing.find(end_marker)
    ):
        return state
    raise ValueError(
        f"Malformed, duplicated, or reversed VeriCrate managed block markers for {slug!r} in {agents_md}"
    )


def _upsert_managed_block(agents_md: Path, slug: str, snippet: str) -> None:
    state = _validate_agents_md_markers(agents_md, slug)
    start_marker = f"<!-- vericrate:start:{slug} -->"
    end_marker = f"<!-- vericrate:end:{slug} -->"
    snippet_norm = snippet.replace("\r\n", "\n").replace("\r", "\n")
    if not snippet_norm.endswith("\n"):
        snippet_norm += "\n"
    if state is not None:
        existing, line_ending, has_bom = state
        if start_marker in existing and end_marker in existing:
            before = existing.split(start_marker, 1)[0].rstrip("\r\n")
            after = existing.split(end_marker, 1)[1].lstrip("\r\n")
            prefix = before + "\n\n" if before else ""
            updated = prefix + snippet_norm + ("\n" + after if after else "")
        else:
            before = existing.rstrip("\r\n")
            prefix = before + "\n\n" if before else ""
            updated = prefix + snippet_norm
    else:
        line_ending, has_bom = "\n", False
        updated = "# Project Agent Instructions\n\n" + snippet_norm
    _atomic_write_agents_md(agents_md, updated, line_ending=line_ending, has_bom=has_bom)


def _remove_managed_block(agents_md: Path, slug: str) -> tuple[bool, bool]:
    """Safely remove a single VeriCrate managed block from AGENTS.md.

    Returns (block_removed, file_deleted).
    """
    state = _validate_agents_md_markers(agents_md, slug)
    if state is None:
        return False, False
    existing, line_ending, has_bom = state
    start_marker = f"<!-- vericrate:start:{slug} -->"
    end_marker = f"<!-- vericrate:end:{slug} -->"
    start_idx = existing.find(start_marker)
    if start_idx == -1:
        return False, False
    end_idx = existing.find(end_marker, start_idx + len(start_marker))
    if end_idx == -1:
        return False, False

    before = existing[:start_idx].rstrip("\r\n")
    after = existing[end_idx + len(end_marker) :].lstrip("\r\n")
    if before and after:
        updated = before + "\n\n" + after
    elif before:
        updated = before + "\n"
    elif after:
        updated = after
    else:
        updated = ""

    if not updated.strip():
        if _is_link_or_junction(agents_md):
            raise ValueError(f"Refusing to modify symlink or junction target file: {agents_md}")
        agents_md.unlink()
        return True, True

    _atomic_write_agents_md(agents_md, updated, line_ending=line_ending, has_bom=has_bom)
    return True, False


def _collect_pack_assets(
    pack_dir: Path,
    *,
    exclude: set[str] | None = None,
) -> list[tuple[str, Path]]:
    """Pre-validate and collect all canonical pack assets, rejecting file/dir symlinks and junctions."""
    if _is_link_or_junction(pack_dir):
        raise ValueError(f"Symlink rejected as pack root directory: {pack_dir}")
    pack_root = pack_dir.resolve()
    if not pack_root.is_dir():
        raise FileNotFoundError(f"Pack directory does not exist: {pack_dir}")

    excluded = exclude or set()
    collected: list[tuple[str, Path]] = []

    def _walk(current: Path) -> None:
        for entry in sorted(current.iterdir(), key=lambda p: p.name):
            rel_parts = entry.relative_to(pack_root).parts
            rel_posix = PurePosixPath(*rel_parts).as_posix()
            if _is_link_or_junction(entry):
                raise ValueError(f"Symlink rejected in pack assets: {rel_posix!r}")
            if entry.is_dir():
                if entry.name in IGNORED_DIRS:
                    continue
                resolved_dir = entry.resolve()
                try:
                    resolved_dir.relative_to(pack_root)
                except ValueError as exc:
                    raise ValueError(
                        f"Directory escaping pack root rejected: {rel_posix!r}"
                    ) from exc
                _walk(entry)
            elif entry.is_file():
                if entry.name in IGNORED_FILES or entry.name.endswith((".pyc", ".pyo")):
                    continue
                _safe_rel_path(rel_posix)
                resolved_file = entry.resolve()
                try:
                    resolved_file.relative_to(pack_root)
                except ValueError as exc:
                    raise ValueError(
                        f"File escaping pack root rejected: {rel_posix!r}"
                    ) from exc
                if rel_posix not in excluded:
                    collected.append((rel_posix, entry))
            else:
                raise ValueError(f"Unsupported non-regular file in pack assets: {rel_posix!r}")

    _walk(pack_root)
    collected.sort(key=lambda pair: pair[0])
    return collected


def _clean_stale_dir(target_dir: Path) -> None:
    """Remove an existing target directory cleanly before writing fresh pack assets."""
    if _is_link_or_junction(target_dir):
        raise ValueError(f"Refusing to overwrite symlink or junction target directory: {target_dir}")
    if target_dir.exists():
        _safe_remove_path(target_dir)


def _copy_pack_assets(
    pack_dir: Path,
    target_dir: Path,
    *,
    exclude: set[str] | None = None,
    clean: bool = True,
    prevalidated: list[tuple[str, Path]] | None = None,
) -> list[str]:
    assets = prevalidated if prevalidated is not None else _collect_pack_assets(pack_dir, exclude=exclude)
    if clean:
        _clean_stale_dir(target_dir)
    target_dir.mkdir(parents=True, exist_ok=True)
    written: list[str] = []
    for rel_posix, src in assets:
        if _is_link_or_junction(src):
            raise ValueError(f"Symlink rejected in pack assets: {rel_posix!r}")
        dst = target_dir / Path(*PurePosixPath(rel_posix).parts)
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst, follow_symlinks=False)
        written.append(str(dst))
    return written


def install_pack(
    slug: str,
    target: str,
    *,
    dest_dir: Path | None = None,
    source_root: Path | None = None,
    dry_run: bool = False,
    license_token: str | None = None,
    catalog_url: str | None = None,
    catalog_sha256: str | None = None,
    catalog_pubkey: Any = None,
    catalog_sig_url: str | None = None,
    min_catalog_seq: int | None = None,
    catalog_state_path: Path | None = None,
    gate_url: str | None = None,
    timeout: int = 20,
) -> dict[str, Any]:
    """Install a verified VeriCrate pack into one of the 5 supported agent targets."""
    _validate_slug(slug)
    if target not in SUPPORTED_TARGETS:
        raise ValueError(
            f"Unsupported target {target!r}; choose from {', '.join(SUPPORTED_TARGETS)}"
        )

    dest = (dest_dir or Path.cwd()).resolve()
    resolved_token = license_token or os.environ.get("VERICRATE_LICENSE_TOKEN") or None
    env_catalog_url = os.environ.get("VERICRATE_CATALOG_URL") or None
    explicit_remote_url = catalog_url or env_catalog_url
    effective_catalog_url = explicit_remote_url or DEFAULT_CATALOG_URL
    effective_catalog_sha256 = (
        catalog_sha256 if catalog_sha256 is not None else (os.environ.get("VERICRATE_CATALOG_SHA256") or None)
    )
    effective_catalog_pubkey = (
        catalog_pubkey if catalog_pubkey is not None else (os.environ.get("VERICRATE_CATALOG_PUBKEY") or None)
    )
    effective_catalog_sig_url = catalog_sig_url or os.environ.get("VERICRATE_CATALOG_SIG_URL") or None
    eff_min_seq = parse_min_catalog_seq(min_catalog_seq)
    eff_state_path = resolve_catalog_state_path(dest_dir=dest, state_path=catalog_state_path)
    state_base_dir = (
        dest if (catalog_state_path is None and not (os.environ.get("VERICRATE_CATALOG_STATE_PATH") or "").strip()) else None
    )
    if effective_catalog_sig_url and effective_catalog_pubkey is None:
        raise ValueError(
            "--catalog-sig-url requires --catalog-pubkey (or env VERICRATE_CATALOG_PUBKEY)"
        )
    require_catalog_verification = bool(
        effective_catalog_sha256 is not None or effective_catalog_pubkey is not None or eff_min_seq is not None
    )

    with contextlib.ExitStack() as stack:
        pack_dir: Path | None = None
        manifest: dict[str, Any] | None = None
        manifest_path: Path | None = None
        source_mode = "local"
        catalog_meta: dict[str, Any] | None = None
        verified_catalog_item: dict[str, Any] | None = None
        local_base: Path | None = None

        # When --catalog-sha256 or --catalog-pubkey is requested with --source, verify local catalog.json first (fail-closed)
        if require_catalog_verification and source_root is not None:
            catalog_doc, _, catalog_meta = _load_catalog_with_meta(
                source_root=source_root, catalog_sha256=effective_catalog_sha256,
                catalog_pubkey=effective_catalog_pubkey, catalog_sig_url=effective_catalog_sig_url,
                min_catalog_seq=eff_min_seq, catalog_state_path=eff_state_path,
                state_base_dir=state_base_dir, receipt_dest=dest, timeout=timeout,
            )
            verified_catalog_item = next(
                (entry for entry in catalog_doc["items"] if entry.get("id") == slug),
                None,
            )
            if verified_catalog_item is None:
                raise FileNotFoundError(
                    f"Could not find VeriCrate item {slug!r} in verified local catalog under {source_root}"
                )
            if target == "mcp":
                manifest = verified_catalog_item
                source_mode = "local"
            elif verified_catalog_item.get("kind") != "pack":
                raise ValueError(
                    f"Item {slug!r} is a /registry formal-spec record, not a mountable /library pack. "
                    "Use --target mcp to configure MCP discovery or clone its repository URL."
                )
            else:
                local_base = source_root.parent if source_root.is_file() else source_root
                local = _try_resolve_local_source(slug, source_root=local_base)
                if local is None:
                    raise FileNotFoundError(
                        f"Could not find local pack files for {slug!r} under {local_base}"
                    )
                pack_dir, manifest, manifest_path = local
                source_mode = "local"
                if manifest.get("version") != verified_catalog_item.get("version"):
                    raise ValueError(
                        f"Integrity check failed for {slug!r}: local manifest version {manifest.get('version')!r} "
                        f"does not match verified catalog pin {verified_catalog_item.get('version')!r}"
                    )
                if manifest.get("bundle_sha256") != verified_catalog_item.get("bundle_sha256"):
                    raise ValueError(
                        f"Integrity check failed for {slug!r}: local manifest bundle_sha256 "
                        f"{manifest.get('bundle_sha256')} does not match verified catalog pin "
                        f"{verified_catalog_item.get('bundle_sha256')}"
                    )
        else:
            # Prefer local source when --source is passed, or when no explicit remote URL / catalog pin is set and item exists locally
            use_local_first = (
                source_root is not None
                or (explicit_remote_url is None and not require_catalog_verification)
            )
            if use_local_first:
                if source_root is not None:
                    guard_path_no_symlink_ancestors(source_root, label="local source", is_link_fn=_is_link_or_junction)
                    sr_local = source_root.resolve()
                    local_base = sr_local.parent if sr_local.is_file() else sr_local
                    local_cands, local_scopes = (
                        ((sr_local,), [normalize_catalog_scope(sr_local), *_guarded_local_scopes(local_base, include_ancestors=True)[1]])
                        if sr_local.is_file()
                        else _guarded_local_scopes(sr_local, include_ancestors=True)
                    )
                    guard_unsigned_local_scopes(
                        local_scopes, state_path=eff_state_path, base_dir=state_base_dir,
                        receipt_dest=dest, min_catalog_seq=eff_min_seq,
                    )
                    for cand in local_cands:
                        if cand.is_file():
                            _load_local_catalog_file(cand, timeout=timeout)
                            break
                else:
                    local_base = None
                    repo_root = _find_repo_root()
                    repo_scopes = [OFFICIAL_CANONICAL_SCOPE]
                    if repo_root is not None:
                        repo_scopes.extend(_guarded_local_scopes(repo_root)[1])
                    guard_unsigned_local_scopes(
                        repo_scopes, state_path=eff_state_path, base_dir=state_base_dir,
                        receipt_dest=dest, min_catalog_seq=eff_min_seq,
                    )
                local = _try_resolve_local_source(slug, source_root=local_base)
                if local is not None:
                    pack_dir, manifest, manifest_path = local
                    source_mode = "local"
                elif source_root is not None:
                    raise FileNotFoundError(
                        f"Could not find VeriCrate item {slug!r} under local source {source_root}"
                    )

        if manifest is None:
            catalog_doc, catalog_meta = _fetch_remote_catalog_with_meta(
                effective_catalog_url, timeout=timeout, catalog_sha256=effective_catalog_sha256,
                catalog_pubkey=effective_catalog_pubkey, catalog_sig_url=effective_catalog_sig_url,
            )
            check_catalog_meta_rollback(
                catalog_meta, state_path=eff_state_path, base_dir=state_base_dir,
                receipt_dest=dest, min_catalog_seq=eff_min_seq,
            )
            item = next(
                (entry for entry in catalog_doc["items"] if entry.get("id") == slug),
                None,
            )
            if item is None:
                raise FileNotFoundError(
                    f"Could not find VeriCrate item {slug!r} locally or in remote catalog ({effective_catalog_url})"
                )

            is_gated = isinstance(item.get("payload"), dict) and item["payload"].get("gated") is True
            if is_gated and not resolved_token and target != "mcp":
                checkout_hint = ""
                checkout_url = (item.get("pricing") or {}).get("checkout_url")
                if checkout_url:
                    checkout_hint = f" Purchase a license at {checkout_url} or"
                raise PermissionError(
                    f"Pack {slug!r} has a gated payload.{checkout_hint} pass --license-token (or set VERICRATE_LICENSE_TOKEN)."
                )

            if target == "mcp":
                manifest = item
                source_mode = "remote-gated" if is_gated else "remote"
                if manifest.get("kind") == "registry":
                    reg_errs = validate_registry_record_integrity(
                        manifest, expected_slug=slug, check_schema=False, check_hash=False
                    )
                    if reg_errs:
                        raise ValueError(f"Integrity check failed for {slug!r}: {'; '.join(e['message'] for e in reg_errs)}")
            elif item.get("kind") != "pack":
                raise ValueError(
                    f"Item {slug!r} is a /registry formal-spec record, not a mountable /library pack. "
                    "Use --target mcp to configure MCP discovery or clone its repository URL."
                )
            else:
                staging_dir = Path(
                    stack.enter_context(tempfile.TemporaryDirectory(prefix=f"vericrate-{slug}-"))
                )
                if is_gated:
                    explicit_gate = gate_url or os.environ.get("VERICRATE_GATE_URL") or None
                    if explicit_gate:
                        resolved_gate = explicit_gate
                    else:
                        cat_gate = catalog_doc.get("gate_url")
                        if isinstance(cat_gate, str) and cat_gate.strip():
                            norm_cat_gate = cat_gate.strip().rstrip("/")
                            sig_verified = bool(catalog_meta and catalog_meta.get("signature_verified"))
                            if norm_cat_gate not in TRUSTED_DEFAULT_GATE_URLS and not sig_verified:
                                raise ValueError(
                                    f"Refusing untrusted non-default gate_url {cat_gate!r} from unsigned catalog: "
                                    "verify the catalog with --catalog-pubkey or pass --gate-url / VERICRATE_GATE_URL explicitly"
                                )
                            resolved_gate = norm_cat_gate
                        else:
                            resolved_gate = DEFAULT_GATE_URL
                    manifest = _download_gated_pack(
                        slug,
                        item,
                        str(resolved_gate),
                        str(resolved_token),
                        staging_dir,
                        timeout=timeout,
                    )
                    source_mode = "remote-gated"
                else:
                    manifest = _download_public_pack(
                        slug,
                        item,
                        effective_catalog_url,
                        staging_dir,
                        timeout=timeout,
                    )
                    source_mode = "remote"
                pack_dir = staging_dir
        else:
            # Local source path: enforce Public Spec / Gated Payload boundary & Fail-Closed SHA-256 check
            if manifest.get("id") != slug:
                raise ValueError(f"Integrity check failed for {slug!r}: manifest id {manifest.get('id')!r} does not match requested slug")
            payload_obj = manifest.get("payload")
            if manifest.get("kind") == "pack" and isinstance(payload_obj, dict) and payload_obj.get("gated") is True and not resolved_token and target != "mcp":
                raise PermissionError(f"Pack {slug!r} has a gated payload. Inspect its public_spec or pass --license-token.")
            if manifest_path is not None and manifest_path.name == "vericrate.json":
                if manifest.get("kind") != "pack" or pack_dir is None:
                    raise ValueError(f"Integrity check failed for {slug!r}: pack manifest must have kind='pack', got {manifest.get('kind')!r}")
                _collect_pack_assets(pack_dir)
                computed_sha, _ = compute_bundle_sha256(pack_dir)
                if computed_sha != manifest.get("bundle_sha256"):
                    raise ValueError(f"Integrity check failed for {slug!r}: expected bundle_sha256 {manifest.get('bundle_sha256')}, computed {computed_sha}")
            elif manifest_path is not None or manifest.get("kind") == "registry":
                local_schema = (local_base / "schemas" / "verified-item.schema.json") if local_base is not None else None
                if local_schema is not None and (_is_link_or_junction(local_schema.parent) or _is_link_or_junction(local_schema)):
                    raise ValueError(f"Symlink or junction rejected for local schema path: {local_schema}")
                reg_errs = validate_registry_record_integrity(
                    manifest, record_path=manifest_path, expected_slug=slug,
                    schema_path=local_schema if (local_schema is not None and local_schema.is_file()) else None,
                    check_schema=(verified_catalog_item is None), check_hash=(verified_catalog_item is None),
                )
                if reg_errs:
                    raise ValueError(f"Integrity check failed for {slug!r}: {'; '.join(e['message'] for e in reg_errs)}")
            elif manifest.get("kind") != "pack":
                raise ValueError(f"Integrity check failed for {slug!r}: unsupported manifest kind {manifest.get('kind')!r}")

        receipt_dst = dest / ".vericrate" / "receipt.json"
        recorded_catalog_url = (
            effective_catalog_url if source_mode in ("remote", "remote-gated") else None
        )

        if target == "mcp":
            mcp_ver = _validate_version(str(manifest.get("version") or ""), f"manifest for {slug!r}")
            mcp_sha = str(manifest.get("bundle_sha256") or "")
            if not SHA256_RE.fullmatch(mcp_sha):
                raise ValueError(f"Integrity check failed for {slug!r}: invalid bundle_sha256 {mcp_sha!r}")
            snippet = build_mcp_config_snippet(slug, manifest, catalog_url=effective_catalog_url)
            out_file = dest / ".vericrate" / "mcp-config.json"
            written_mcp: list[str] = []
            written_receipt: str | None = None
            if not dry_run:
                _guard_managed_path(dest, out_file, label="target file")
                _guard_managed_path(dest, receipt_dst, label="install receipt")
                validate_existing_receipt(dest)
                out_file.parent.mkdir(parents=True, exist_ok=True)
                out_file.write_text(
                    json.dumps(snippet, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8",
                    newline="\n",
                )
                written_mcp.append(str(out_file))
                persist_catalog_meta_state(
                    catalog_meta, state_path=eff_state_path, base_dir=state_base_dir, receipt_dest=dest, min_catalog_seq=eff_min_seq
                )
                rpath = record_install_receipt(
                    dest, slug=slug, target="mcp", version=mcp_ver, source=source_mode,
                    bundle_sha256=mcp_sha, mount_root=None, tracked_files=[out_file],
                    catalog_url=recorded_catalog_url, mcp_catalog_url=effective_catalog_url,
                    catalog_sha256=catalog_meta["catalog_sha256"] if catalog_meta else None,
                    catalog_signature_verified=bool(catalog_meta and catalog_meta["signature_verified"]),
                    catalog_key_id=catalog_meta["key_id"] if catalog_meta else None,
                    catalog_seq=catalog_meta.get("catalog_seq") if catalog_meta else None,
                    catalog_scope=catalog_meta.get("catalog_scope") if catalog_meta else None,
                )
                written_receipt = str(rpath)
                written_mcp.append(written_receipt)
            next_step = (
                "Copy the `mcpServers` block into Claude Code (`.mcp.json`) or "
                "Cursor (`.cursor/mcp.json`), then restart your client."
            )
            mcp_result: dict[str, Any] = {
                "ok": True,
                "slug": slug,
                "target": "mcp",
                "source": source_mode,
                "version": mcp_ver,
                "bundle_sha256": mcp_sha,
                "written_files": written_mcp,
                "receipt_path": written_receipt,
                "mcp_config": snippet,
                "next_step": next_step,
                "dry_run": dry_run,
            }
            if catalog_meta is not None:
                mcp_result["catalog_sha256"] = catalog_meta["catalog_sha256"]
                mcp_result["catalog_verification"] = catalog_meta
            return mcp_result

        if manifest.get("kind") != "pack" or pack_dir is None:
            raise ValueError(
                f"Item {slug!r} is a /registry formal-spec record, not a mountable /library pack. "
                "Use --target mcp to configure MCP discovery or clone its repository URL."
            )

        _validate_version(str(manifest.get("version") or ""), f"manifest for {slug!r}")

        payload_files = manifest.get("payload", {}).get("files")
        if isinstance(payload_files, list):
            for decl_entry in payload_files:
                _resolve_staging_path(pack_dir, str(decl_entry))

        asset_exclude = set() if target == "cursor" else {"SKILL.md"}
        prevalidated_assets = _collect_pack_assets(pack_dir, exclude=asset_exclude)

        entrypoint_pure = _safe_rel_path(str(manifest["payload"]["entrypoint"]))
        raw_skill_candidate = pack_dir / Path(*entrypoint_pure.parts)
        if _is_link_or_junction(raw_skill_candidate):
            raise ValueError(f"Symlink rejected as pack entrypoint: {entrypoint_pure.as_posix()!r}")
        skill_path = _resolve_staging_path(pack_dir, entrypoint_pure.as_posix())
        if not skill_path.is_file():
            raise FileNotFoundError(f"Pack entrypoint not found: {skill_path}")
        raw_skill = skill_path.read_text(encoding="utf-8-sig")
        skill_body = _strip_frontmatter(raw_skill)
        skill_envelope = _extract_canonical_skill_envelope(raw_skill)
        has_verifier = (pack_dir / "verify.py").is_file()
        has_examples = any(rel.startswith("examples/") for rel, _ in prevalidated_assets)

        written_files: list[str] = []
        tracked_files: list[Path] = []
        mount_root_rel: str | None = None
        managed_block_file: Path | None = None
        next_step = ""

        if not dry_run:
            _guard_managed_path(dest, receipt_dst, label="install receipt")
            validate_existing_receipt(dest)

        if target == "claude":
            out_dir = dest / ".claude" / "skills" / slug
            skill_dst = out_dir / "SKILL.md"
            mount_root_rel = f".claude/skills/{slug}"
            claude_content = _render_agent_skill(
                manifest,
                skill_body,
                target_dir_rel=mount_root_rel,
                has_verifier=has_verifier,
                has_examples=has_examples,
            )
            if not dry_run:
                _guard_managed_path(dest, out_dir, label="target directory")
                _clean_stale_dir(out_dir)
                out_dir.mkdir(parents=True, exist_ok=True)
                skill_dst.write_text(claude_content, encoding="utf-8", newline="\n")
                written_files.append(str(skill_dst))
                copied = _copy_pack_assets(pack_dir, out_dir, clean=False, prevalidated=prevalidated_assets)
                written_files.extend(copied)
                tracked_files = [skill_dst, *(Path(p) for p in copied)]
            else:
                written_files.append(str(skill_dst))
            next_step = (
                f"python3 .claude/skills/{slug}/verify.py --self-test"
                if has_verifier
                else f"Inspect .claude/skills/{slug}/SKILL.md"
            )

        elif target == "cursor":
            rules_dir = dest / ".cursor" / "rules"
            assets_dir = rules_dir / slug
            mdc_dst = rules_dir / f"{slug}.mdc"
            mount_root_rel = f".cursor/rules/{slug}"
            mdc_content = _render_cursor_mdc(
                manifest,
                skill_body,
                has_verifier=has_verifier,
                has_examples=has_examples,
            )
            if not dry_run:
                _guard_managed_path(dest, mdc_dst, label="target file")
                _guard_managed_path(dest, assets_dir, label="target directory")
                _clean_stale_dir(assets_dir)
                rules_dir.mkdir(parents=True, exist_ok=True)
                mdc_dst.write_text(mdc_content, encoding="utf-8", newline="\n")
                written_files.append(str(mdc_dst))
                copied = _copy_pack_assets(pack_dir, assets_dir, clean=False, prevalidated=prevalidated_assets)
                written_files.extend(copied)
                tracked_files = [mdc_dst, *(Path(p) for p in copied)]
            else:
                written_files.append(str(mdc_dst))
            next_step = (
                f"python3 .cursor/rules/{slug}/verify.py --self-test"
                if has_verifier
                else f"Inspect .cursor/rules/{slug}.mdc"
            )

        elif target == "codex":
            out_dir = dest / ".codex" / "skills" / slug
            skill_dst = out_dir / "SKILL.md"
            agents_md = dest / "AGENTS.md"
            mount_root_rel = f".codex/skills/{slug}"
            codex_content = _render_agent_skill(
                manifest,
                skill_body,
                target_dir_rel=mount_root_rel,
                has_verifier=has_verifier,
                has_examples=has_examples,
            )
            snippet = _render_codex_agents_snippet(manifest)
            if not dry_run:
                _guard_managed_path(dest, agents_md, label="target file")
                _validate_agents_md_markers(agents_md, slug)
                _guard_managed_path(dest, out_dir, label="target directory")
                _clean_stale_dir(out_dir)
                out_dir.mkdir(parents=True, exist_ok=True)
                skill_dst.write_text(codex_content, encoding="utf-8", newline="\n")
                written_files.append(str(skill_dst))
                copied = _copy_pack_assets(pack_dir, out_dir, clean=False, prevalidated=prevalidated_assets)
                written_files.extend(copied)
                _upsert_managed_block(agents_md, slug, snippet)
                written_files.append(str(agents_md))
                tracked_files = [skill_dst, *(Path(p) for p in copied)]
                managed_block_file = agents_md
            else:
                written_files.extend([str(skill_dst), str(agents_md)])
            next_step = (
                f"python3 .codex/skills/{slug}/verify.py --self-test"
                if has_verifier
                else f"Inspect .codex/skills/{slug}/SKILL.md"
            )

        elif target == "antigravity":
            out_dir = dest / ".agents" / "skills" / slug
            skill_dst = out_dir / "SKILL.md"
            mount_root_rel = f".agents/skills/{slug}"
            ag_content = _render_antigravity_skill(
                manifest,
                skill_body,
                has_verifier=has_verifier,
                has_examples=has_examples,
            )
            if not dry_run:
                _guard_managed_path(dest, out_dir, label="target directory")
                _clean_stale_dir(out_dir)
                out_dir.mkdir(parents=True, exist_ok=True)
                skill_dst.write_text(ag_content, encoding="utf-8", newline="\n")
                written_files.append(str(skill_dst))
                copied = _copy_pack_assets(pack_dir, out_dir, clean=False, prevalidated=prevalidated_assets)
                written_files.extend(copied)
                tracked_files = [skill_dst, *(Path(p) for p in copied)]
            else:
                written_files.append(str(skill_dst))
            next_step = (
                f"python3 .agents/skills/{slug}/verify.py --self-test"
                if has_verifier
                else f"Inspect .agents/skills/{slug}/SKILL.md"
            )

        written_receipt_path: str | None = None
        if not dry_run:
            persist_catalog_meta_state(
                catalog_meta, state_path=eff_state_path, base_dir=state_base_dir, receipt_dest=dest, min_catalog_seq=eff_min_seq
            )
            rpath = record_install_receipt(
                dest, slug=slug, target=target, version=manifest["version"], source=source_mode,
                bundle_sha256=manifest["bundle_sha256"], mount_root=mount_root_rel,
                tracked_files=tracked_files, managed_block_file=managed_block_file,
                canonical_skill_envelope=skill_envelope if target in ("claude", "codex", "antigravity") else None,
                catalog_url=recorded_catalog_url,
                catalog_sha256=catalog_meta["catalog_sha256"] if catalog_meta else None,
                catalog_signature_verified=bool(catalog_meta and catalog_meta["signature_verified"]),
                catalog_key_id=catalog_meta["key_id"] if catalog_meta else None,
                catalog_seq=catalog_meta.get("catalog_seq") if catalog_meta else None,
                catalog_scope=catalog_meta.get("catalog_scope") if catalog_meta else None,
            )
            written_receipt_path = str(rpath)
            written_files.append(written_receipt_path)

        install_result: dict[str, Any] = {
            "ok": True,
            "slug": slug,
            "target": target,
            "source": source_mode,
            "version": manifest["version"],
            "bundle_sha256": manifest["bundle_sha256"],
            "written_files": written_files,
            "receipt_path": written_receipt_path,
            "next_step": next_step,
            "dry_run": dry_run,
        }
        if catalog_meta is not None:
            install_result["catalog_sha256"] = catalog_meta["catalog_sha256"]
            install_result["catalog_verification"] = catalog_meta
        return install_result


def remove_pack(
    slug: str,
    target: str,
    *,
    dest_dir: Path | None = None,
) -> dict[str, Any]:
    """Remove an installed VeriCrate pack from one of the 5 supported agent targets."""
    _validate_slug(slug)
    if target not in SUPPORTED_TARGETS:
        raise ValueError(
            f"Unsupported target {target!r}; choose from {', '.join(SUPPORTED_TARGETS)}"
        )

    dest = (dest_dir or Path.cwd()).resolve()
    removed_paths: list[str] = []
    updated_files: list[str] = []
    receipt_path = dest / ".vericrate" / "receipt.json"
    _guard_managed_path(dest, receipt_path, label="install receipt")
    if receipt_path.exists():
        validate_existing_receipt(dest)

    if target == "claude":
        out_dir = dest / ".claude" / "skills" / slug
        _guard_managed_path(dest, out_dir, label="target directory")
        if out_dir.exists():
            _safe_remove_path(out_dir)
            removed_paths.append(str(out_dir))

    elif target == "cursor":
        rules_dir = dest / ".cursor" / "rules"
        mdc_dst = rules_dir / f"{slug}.mdc"
        assets_dir = rules_dir / slug
        _guard_managed_path(dest, mdc_dst, label="target file")
        _guard_managed_path(dest, assets_dir, label="target directory")
        if mdc_dst.is_file():
            mdc_dst.unlink()
            removed_paths.append(str(mdc_dst))
        if assets_dir.exists():
            _safe_remove_path(assets_dir)
            removed_paths.append(str(assets_dir))

    elif target == "codex":
        out_dir = dest / ".codex" / "skills" / slug
        agents_md = dest / "AGENTS.md"
        _guard_managed_path(dest, out_dir, label="target directory")
        _guard_managed_path(dest, agents_md, label="target file")
        _validate_agents_md_markers(agents_md, slug)
        if out_dir.exists():
            _safe_remove_path(out_dir)
            removed_paths.append(str(out_dir))
        block_removed, file_deleted = _remove_managed_block(agents_md, slug)
        if file_deleted:
            removed_paths.append(str(agents_md))
        elif block_removed:
            updated_files.append(str(agents_md))

    elif target == "antigravity":
        out_dir = dest / ".agents" / "skills" / slug
        _guard_managed_path(dest, out_dir, label="target directory")
        if out_dir.exists():
            _safe_remove_path(out_dir)
            removed_paths.append(str(out_dir))

    elif target == "mcp":
        cfg_file = dest / ".vericrate" / "mcp-config.json"
        _guard_managed_path(dest, cfg_file, label="target file")
        if cfg_file.is_file() and not has_other_target_entries(dest, slug=slug, target="mcp"):
            cfg_file.unlink()
            removed_paths.append(str(cfg_file))

    entry_removed, receipt_deleted = remove_install_receipt_entry(dest, slug=slug, target=target)
    if receipt_deleted:
        removed_paths.append(str(receipt_path))
    elif entry_removed:
        updated_files.append(str(receipt_path))

    if target == "mcp":
        try:
            (dest / ".vericrate").rmdir()
        except OSError:
            pass

    if not removed_paths and not updated_files:
        raise FileNotFoundError(
            f"No installed VeriCrate files found for {slug!r} (target={target}) under {dest}"
        )

    return {
        "ok": True,
        "engine_version": ENGINE_VERSION,
        "slug": slug,
        "target": target,
        "removed_paths": removed_paths,
        "updated_files": updated_files,
    }


def _scan_local_manifests(root: Path) -> list[dict[str, Any]]:
    return scan_local_manifests(root, is_link_fn=_is_link_or_junction)


def _local_catalog_candidates(root: Path) -> tuple[Path, Path, Path]:
    return (
        root / "catalog.json",
        root / "dist" / "public" / "catalog.json",
        root / "packages" / "web" / "public" / "catalog.json",
    )


def _guarded_local_scopes(root: Path, *, include_ancestors: bool = False) -> tuple[tuple[Path, Path, Path], list[str]]:
    cands = _local_catalog_candidates(root)
    roots = [root]
    if include_ancestors:
        for cand_r in (
            _find_repo_root(root),
            root.parent if root.name == "packs" else None,
            root.parent.parent if (root.name == "public" and root.parent.name == "dist") else None,
        ):
            if cand_r is not None and cand_r not in roots:
                roots.append(cand_r)
    scopes: list[str] = []
    for r in roots:
        for c in _local_catalog_candidates(r):
            guard_path_no_symlink_ancestors(c, label="local catalog file", base_dir=r, is_link_fn=_is_link_or_junction)
            sc = normalize_catalog_scope(c)
            if sc not in scopes:
                scopes.append(sc)
    return cands, scopes


def _load_local_catalog_file(
    path: Path,
    *,
    catalog_sha256: str | None = None,
    catalog_pubkey: Any = None,
    catalog_sig_url: str | None = None,
    timeout: int = 20,
) -> tuple[dict[str, Any], dict[str, Any]]:
    guard_path_no_symlink_ancestors(path, label="local catalog file", is_link_fn=_is_link_or_junction)
    raw = path.read_bytes()
    doc = loads_strict_json(raw.decode("utf-8-sig"))
    if not isinstance(doc, dict) or not isinstance(doc.get("items"), list):
        raise ValueError(f"Malformed VeriCrate catalog file: {path}")
    meta = _verify_catalog_bytes(
        raw, doc, origin=str(path), catalog_sha256=catalog_sha256,
        catalog_pubkey=catalog_pubkey, catalog_sig_url=catalog_sig_url,
        local_catalog_path=path, timeout=timeout,
    )
    meta["catalog_scope"] = normalize_catalog_scope(path)
    return doc, meta


def _load_catalog_with_meta(
    *,
    source_root: Path | None = None,
    catalog_url: str | None = None,
    catalog_sha256: str | None = None,
    catalog_pubkey: Any = None,
    catalog_sig_url: str | None = None,
    min_catalog_seq: int | None = None,
    catalog_state_path: Path | None = None,
    state_base_dir: Path | None = None,
    receipt_dest: Path | None = None,
    timeout: int = 20,
) -> tuple[dict[str, Any], str, dict[str, Any]]:
    """Load catalog.json with optional SHA-256 pin, Ed25519 keyring signature, and rollback verification."""
    env_catalog_url = os.environ.get("VERICRATE_CATALOG_URL") or None
    explicit_remote_url = catalog_url or env_catalog_url
    effective_catalog_url = explicit_remote_url or DEFAULT_CATALOG_URL
    effective_sha256 = (
        catalog_sha256 if catalog_sha256 is not None else (os.environ.get("VERICRATE_CATALOG_SHA256") or None)
    )
    effective_pubkey = (
        catalog_pubkey if catalog_pubkey is not None else (os.environ.get("VERICRATE_CATALOG_PUBKEY") or None)
    )
    effective_sig_url = catalog_sig_url or os.environ.get("VERICRATE_CATALOG_SIG_URL") or None
    eff_min_seq = parse_min_catalog_seq(min_catalog_seq)
    eff_state_path = resolve_catalog_state_path(state_path=catalog_state_path)
    if effective_sig_url and effective_pubkey is None:
        raise ValueError("--catalog-sig-url requires --catalog-pubkey (or env VERICRATE_CATALOG_PUBKEY)")
    require_catalog_file = bool(effective_sha256 is not None or effective_pubkey is not None or eff_min_seq is not None)

    def _finish(doc: dict[str, Any], src: str, meta: dict[str, Any]) -> tuple[dict[str, Any], str, dict[str, Any]]:
        check_catalog_meta_rollback(
            meta, state_path=eff_state_path, base_dir=state_base_dir, receipt_dest=receipt_dest, min_catalog_seq=eff_min_seq
        )
        return doc, src, meta

    def _guard_unsigned(scopes: list[str]) -> None:
        guard_unsigned_local_scopes(
            scopes, state_path=eff_state_path, base_dir=state_base_dir, receipt_dest=receipt_dest, min_catalog_seq=eff_min_seq
        )

    if source_root is not None:
        guard_path_no_symlink_ancestors(source_root, label="local source", is_link_fn=_is_link_or_junction)
        sr = source_root.resolve()
        if sr.is_file():
            if effective_pubkey is None:
                _guard_unsigned([normalize_catalog_scope(sr), *_guarded_local_scopes(sr.parent, include_ancestors=True)[1]])
            doc, meta = _load_local_catalog_file(
                sr, catalog_sha256=effective_sha256, catalog_pubkey=effective_pubkey,
                catalog_sig_url=effective_sig_url, timeout=timeout,
            )
            return _finish(doc, "local", meta)
        local_cands, local_scopes = _guarded_local_scopes(sr, include_ancestors=True)
        for candidate in local_cands:
            if candidate.is_file():
                if effective_pubkey is None:
                    _guard_unsigned(local_scopes)
                doc, meta = _load_local_catalog_file(
                    candidate, catalog_sha256=effective_sha256, catalog_pubkey=effective_pubkey,
                    catalog_sig_url=effective_sig_url, timeout=timeout,
                )
                return _finish(doc, "local", meta)
        if require_catalog_file:
            raise FileNotFoundError(f"Cannot verify --catalog-sha256 / --catalog-pubkey: no catalog.json found under {sr}")
        scanned = _scan_local_manifests(sr)
        if scanned:
            _guard_unsigned(local_scopes)
            return ({"items": scanned}, "local", {"catalog_sha256": None, "sha256_pinned": False, "signature_verified": False, "key_id": None})
        fallback_catalog = sr / "packages" / "mcp" / "catalog.fallback.json"
        guard_path_no_symlink_ancestors(fallback_catalog, label="local catalog file", base_dir=sr, is_link_fn=_is_link_or_junction)
        if fallback_catalog.is_file():
            _guard_unsigned([*local_scopes, normalize_catalog_scope(fallback_catalog)])
            doc, meta = _load_local_catalog_file(fallback_catalog, timeout=timeout)
            return _finish(doc, "local", meta)
        raise FileNotFoundError(f"No VeriCrate catalog or manifests found under {sr}")

    if explicit_remote_url is None and not require_catalog_file:
        repo_root = _find_repo_root()
        if repo_root is not None:
            repo_cands, rc_scopes = _guarded_local_scopes(repo_root)
            repo_scopes = [OFFICIAL_CANONICAL_SCOPE, *rc_scopes]
            for local_catalog in (repo_cands[2], repo_cands[1]):
                if local_catalog.is_file():
                    _guard_unsigned(repo_scopes)
                    doc, meta = _load_local_catalog_file(local_catalog, timeout=timeout)
                    return _finish(doc, "local", meta)
            scanned = _scan_local_manifests(repo_root)
            if scanned:
                _guard_unsigned(repo_scopes)
                return ({"items": scanned}, "local", {"catalog_sha256": None, "sha256_pinned": False, "signature_verified": False, "key_id": None})
            fallback_catalog = repo_root / "packages" / "mcp" / "catalog.fallback.json"
            guard_path_no_symlink_ancestors(fallback_catalog, label="local catalog file", base_dir=repo_root, is_link_fn=_is_link_or_junction)
            if fallback_catalog.is_file():
                _guard_unsigned([*repo_scopes, normalize_catalog_scope(fallback_catalog)])
                doc, meta = _load_local_catalog_file(fallback_catalog, timeout=timeout)
                return _finish(doc, "local", meta)

    doc, meta = _fetch_remote_catalog_with_meta(
        effective_catalog_url, timeout=timeout, catalog_sha256=effective_sha256,
        catalog_pubkey=effective_pubkey, catalog_sig_url=effective_sig_url,
    )
    return _finish(doc, "remote", meta)


def load_catalog(
    *,
    source_root: Path | None = None,
    catalog_url: str | None = None,
    catalog_sha256: str | None = None,
    catalog_pubkey: Any = None,
    catalog_sig_url: str | None = None,
    min_catalog_seq: int | None = None,
    catalog_state_path: Path | None = None,
    timeout: int = 20,
) -> tuple[dict[str, Any], str]:
    """Load catalog.json from an explicit source, local monorepo, or remote URL."""
    doc, source_mode, _ = _load_catalog_with_meta(
        source_root=source_root, catalog_url=catalog_url, catalog_sha256=catalog_sha256,
        catalog_pubkey=catalog_pubkey, catalog_sig_url=catalog_sig_url,
        min_catalog_seq=min_catalog_seq, catalog_state_path=catalog_state_path, timeout=timeout,
    )
    return doc, source_mode


def list_catalog_items(
    *,
    kind: str | None = None,
    query: str | None = None,
    source_root: Path | None = None,
    catalog_url: str | None = None,
    catalog_sha256: str | None = None,
    catalog_pubkey: Any = None,
    catalog_sig_url: str | None = None,
    min_catalog_seq: int | None = None,
    catalog_state_path: Path | None = None,
    timeout: int = 20,
) -> dict[str, Any]:
    """List and filter verified VeriCrate items from local or remote catalog.json."""
    if kind is not None and kind not in ("pack", "registry"):
        raise ValueError(f"Unsupported kind {kind!r}; choose from 'pack', 'registry'")

    doc, source_mode, catalog_meta = _load_catalog_with_meta(
        source_root=source_root, catalog_url=catalog_url, catalog_sha256=catalog_sha256,
        catalog_pubkey=catalog_pubkey, catalog_sig_url=catalog_sig_url,
        min_catalog_seq=min_catalog_seq, catalog_state_path=catalog_state_path, timeout=timeout,
    )
    items = doc.get("items") or []
    tokens = [tok for tok in (query or "").strip().lower().split() if tok]

    matched: list[dict[str, Any]] = []
    for item in items:
        if kind and item.get("kind") != kind:
            continue
        if tokens:
            hay = " ".join(
                [
                    str(item.get("id", "")),
                    str(item.get("title", "")),
                    str(item.get("summary", "")),
                    str(item.get("track", "")),
                    str((item.get("public_spec") or {}).get("problem", "")),
                    " ".join(str(t) for t in (item.get("tags") or [])),
                ]
            ).lower()
            if not all(tok in hay for tok in tokens):
                continue
        matched.append(
            {
                "id": item["id"],
                "kind": item["kind"],
                "track": item["track"],
                "version": item["version"],
                "title": item["title"],
                "summary": item["summary"],
                "tier_reached": int((item.get("verification") or {}).get("tier_reached", 0)),
                "languages": list(item.get("languages") or []),
                "gated": bool((item.get("payload") or {}).get("gated", False)),
                "bundle_sha256": item["bundle_sha256"],
            }
        )

    out: dict[str, Any] = {
        "ok": True,
        "engine_version": ENGINE_VERSION,
        "source": source_mode,
        "kind": kind,
        "query": query or "",
        "total": len(matched),
        "items": matched,
    }
    if catalog_meta.get("catalog_sha256"):
        out["catalog_sha256"] = catalog_meta["catalog_sha256"]
        out["catalog_verification"] = catalog_meta
    return out


def _fallback_install_snippets(item: dict[str, Any]) -> dict[str, str]:
    return build_install_snippets(item)


def get_item_info(
    slug: str,
    *,
    source_root: Path | None = None,
    catalog_url: str | None = None,
    catalog_sha256: str | None = None,
    catalog_pubkey: Any = None,
    catalog_sig_url: str | None = None,
    min_catalog_seq: int | None = None,
    catalog_state_path: Path | None = None,
    timeout: int = 20,
) -> dict[str, Any]:
    """Return pre-install metadata, permissions, tier, SHA-256, and install commands for a slug."""
    _validate_slug(slug)
    doc, source_mode, catalog_meta = _load_catalog_with_meta(
        source_root=source_root, catalog_url=catalog_url, catalog_sha256=catalog_sha256,
        catalog_pubkey=catalog_pubkey, catalog_sig_url=catalog_sig_url,
        min_catalog_seq=min_catalog_seq, catalog_state_path=catalog_state_path, timeout=timeout,
    )
    item = next((entry for entry in (doc.get("items") or []) if entry.get("id") == slug), None)
    if item is None:
        raise FileNotFoundError(f"Unknown VeriCrate item slug: {slug!r}")

    verification = item.get("verification") or {}
    public_spec = item.get("public_spec") or {}
    snippets = resolve_canonical_install_snippets(item)
    primary_install = (
        snippets.get("lean4")
        if item.get("kind") == "registry"
        else snippets.get("claude")
    ) or public_spec.get("install_command", "")

    out: dict[str, Any] = {
        "ok": True,
        "engine_version": ENGINE_VERSION,
        "source": source_mode,
        "id": item["id"],
        "kind": item["kind"],
        "track": item["track"],
        "version": item["version"],
        "title": item["title"],
        "summary": item["summary"],
        "languages": list(item.get("languages") or []),
        "license": item.get("license"),
        "tier_reached": int(verification.get("tier_reached", 0)),
        "verified_at": verification.get("verified_at"),
        "bundle_sha256": item["bundle_sha256"],
        "permissions": item["permissions"],
        "targets": list(item.get("targets") or []),
        "gated": bool((item.get("payload") or {}).get("gated", False)),
        "pricing": item.get("pricing") or {},
        "public_spec": public_spec,
        "install_command": primary_install,
        "install_snippets": snippets,
        "repository": item.get("repository"),
        "external_refs": item.get("external_refs"),
    }
    if catalog_meta.get("catalog_sha256"):
        out["catalog_sha256"] = catalog_meta["catalog_sha256"]
        out["catalog_verification"] = catalog_meta
    return out
