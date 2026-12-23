"""Write-once, mount-everywhere 5-target installer (`vericrate add <slug> --target ...`).

Supports both local monorepo packs and zero-clone remote installation from
`https://vericrate.pages.dev/catalog.json` (or `--catalog-url` / `VERICRATE_CATALOG_URL`)
with mandatory Fail-Closed SHA-256 verification before mounting any file, plus
non-custodial License Gate exchange for gated packs (`--license-token` / `--gate-url`).
"""

from __future__ import annotations

import base64
import contextlib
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
from urllib.request import Request, urlopen

from . import ENGINE_VERSION
from .hashing import IGNORED_DIRS, IGNORED_FILES, compute_bundle_sha256

SUPPORTED_TARGETS = ("claude", "cursor", "codex", "antigravity", "mcp")
DEFAULT_CATALOG_URL = "https://vericrate.pages.dev/catalog.json"
DEFAULT_GATE_URL = "https://vericrate-gate.kpcpark.workers.dev"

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


def _is_link_or_junction(path: Path) -> bool:
    try:
        if path.is_symlink():
            return True
    except OSError:
        pass
    if hasattr(path, "is_junction"):
        try:
            if path.is_junction():
                return True
        except OSError:
            pass
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    if reparse_flag:
        try:
            st = os.lstat(path)
            if getattr(st, "st_file_attributes", 0) & reparse_flag:
                return True
        except OSError:
            return False
    return False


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
    req = Request(url, headers=req_headers, method="GET")
    try:
        with urlopen(req, timeout=timeout) as resp:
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


def _find_repo_root(start: Path | None = None) -> Path | None:
    candidates = [start.resolve()] if start else []
    candidates.extend([Path.cwd().resolve(), Path(__file__).resolve()])
    for base in candidates:
        for parent in [base, *base.parents]:
            if (parent / "schemas" / "verified-item.schema.json").is_file():
                return parent
    return None


def _try_resolve_local_source(
    slug: str,
    source_root: Path | None = None,
) -> tuple[Path, dict[str, Any]] | None:
    repo_root = _find_repo_root(source_root)
    candidates: list[Path] = []
    if source_root is not None:
        sr = source_root.resolve()
        candidates.extend([sr / slug, sr / "packs" / slug])
    if repo_root is not None:
        candidates.extend(
            [
                repo_root / "packs" / slug,
                repo_root / "packages" / "web" / "public" / "packs" / slug,
            ]
        )

    for candidate in candidates:
        manifest_path = candidate / "vericrate.json"
        if _is_link_or_junction(candidate) and manifest_path.exists():
            raise ValueError(f"Symlink rejected as local pack directory: {candidate}")
        if _is_link_or_junction(manifest_path):
            raise ValueError(f"Symlink rejected for local pack manifest: {manifest_path}")
        if manifest_path.is_file():
            manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
            return candidate, manifest

    registry_candidates: list[Path] = []
    if source_root is not None:
        sr = source_root.resolve()
        registry_candidates.extend([sr / f"{slug}.json", sr / "registry" / f"{slug}.json"])
    if repo_root is not None:
        registry_candidates.append(repo_root / "registry" / f"{slug}.json")

    for reg_file in registry_candidates:
        if _is_link_or_junction(reg_file):
            raise ValueError(f"Symlink rejected for local registry manifest: {reg_file}")
        if reg_file.is_file():
            manifest = json.loads(reg_file.read_text(encoding="utf-8-sig"))
            return reg_file.parent, manifest

    return None


def _fetch_remote_catalog(catalog_url: str, *, timeout: int = 20) -> dict[str, Any]:
    raw, _ = _http_get_bytes(
        catalog_url,
        headers={"Accept": "application/json"},
        timeout=timeout,
        max_bytes=MAX_BUNDLE_BYTES,
    )
    try:
        doc = json.loads(raw.decode("utf-8-sig"))
    except Exception as exc:
        raise ValueError(f"Invalid catalog JSON from {catalog_url}: {exc}") from exc
    if not isinstance(doc, dict) or not isinstance(doc.get("items"), list):
        raise ValueError(f"Malformed VeriCrate catalog from {catalog_url}: missing 'items' list")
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

    _validate_http_url(gate_url, "gate")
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
    desc = manifest["summary"].replace('"', "'")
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


def _yaml_safe_description(summary: str) -> str:
    return " ".join(str(summary).split()).replace("\\", "\\\\").replace('"', "'")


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
    perms = manifest["permissions"]
    body = (
        f"{start_marker}\n"
        f"### VeriCrate Pack: `{slug}` (v{manifest['version']})\n"
        f"- **Summary:** {manifest['summary']}\n"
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


def _upsert_managed_block(agents_md: Path, slug: str, snippet: str) -> None:
    if _is_link_or_junction(agents_md):
        raise ValueError(f"Refusing to modify symlink or junction target file: {agents_md}")
    start_marker = f"<!-- vericrate:start:{slug} -->"
    end_marker = f"<!-- vericrate:end:{slug} -->"
    if agents_md.is_file():
        existing = agents_md.read_text(encoding="utf-8")
        if start_marker in existing and end_marker in existing:
            before = existing.split(start_marker, 1)[0]
            after = existing.split(end_marker, 1)[1].lstrip("\r\n")
            updated = before.rstrip("\r\n") + "\n\n" + snippet + ("\n" + after if after else "")
        else:
            updated = existing.rstrip("\r\n") + "\n\n" + snippet
    else:
        updated = "# Project Agent Instructions\n\n" + snippet
    agents_md.write_text(updated, encoding="utf-8")


def _remove_managed_block(agents_md: Path, slug: str) -> tuple[bool, bool]:
    """Safely remove a single VeriCrate managed block from AGENTS.md.

    Returns (block_removed, file_deleted).
    """
    if _is_link_or_junction(agents_md):
        raise ValueError(f"Refusing to modify symlink or junction target file: {agents_md}")
    if not agents_md.is_file():
        return False, False
    start_marker = f"<!-- vericrate:start:{slug} -->"
    end_marker = f"<!-- vericrate:end:{slug} -->"
    existing = agents_md.read_text(encoding="utf-8")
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
        agents_md.unlink()
        return True, True

    agents_md.write_text(updated, encoding="utf-8")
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
                if entry.name in IGNORED_FILES or entry.suffix in (".pyc", ".pyo"):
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

    with contextlib.ExitStack() as stack:
        pack_dir: Path | None = None
        manifest: dict[str, Any] | None = None
        source_mode = "local"

        # Prefer local source when --source is passed, or when no explicit remote URL is set and item exists locally
        use_local_first = source_root is not None or explicit_remote_url is None
        if use_local_first:
            local = _try_resolve_local_source(slug, source_root=source_root)
            if local is not None:
                pack_dir, manifest = local
                source_mode = "local"
            elif source_root is not None:
                raise FileNotFoundError(
                    f"Could not find VeriCrate item {slug!r} under local source {source_root}"
                )

        if manifest is None:
            catalog_doc = _fetch_remote_catalog(effective_catalog_url, timeout=timeout)
            item = next(
                (entry for entry in catalog_doc["items"] if entry.get("id") == slug),
                None,
            )
            if item is None:
                raise FileNotFoundError(
                    f"Could not find VeriCrate item {slug!r} locally or in remote catalog ({effective_catalog_url})"
                )

            is_gated = item.get("payload", {}).get("gated") is True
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
                    resolved_gate = (
                        gate_url
                        or os.environ.get("VERICRATE_GATE_URL")
                        or catalog_doc.get("gate_url")
                        or DEFAULT_GATE_URL
                    )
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
            if manifest.get("payload", {}).get("gated") is True and not resolved_token and target != "mcp":
                raise PermissionError(
                    f"Pack {slug!r} has a gated payload. Inspect its public_spec or pass --license-token."
                )
            if manifest.get("kind") == "pack" and pack_dir is not None and (pack_dir / "vericrate.json").is_file():
                _collect_pack_assets(pack_dir)
                computed_sha, _ = compute_bundle_sha256(pack_dir)
                if computed_sha != manifest.get("bundle_sha256"):
                    raise ValueError(
                        f"Integrity check failed for {slug!r}: expected bundle_sha256 "
                        f"{manifest.get('bundle_sha256')}, computed {computed_sha}"
                    )

        if target == "mcp":
            snippet = build_mcp_config_snippet(slug, manifest, catalog_url=effective_catalog_url)
            out_file = dest / ".vericrate" / "mcp-config.json"
            if not dry_run:
                _guard_managed_path(dest, out_file, label="target file")
                out_file.parent.mkdir(parents=True, exist_ok=True)
                out_file.write_text(
                    json.dumps(snippet, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8",
                )
            next_step = (
                "Copy the `mcpServers` block into Claude Code (`.mcp.json`) or "
                "Cursor (`.cursor/mcp.json`), then restart your client."
            )
            return {
                "ok": True,
                "slug": slug,
                "target": "mcp",
                "source": source_mode,
                "version": manifest["version"],
                "bundle_sha256": manifest["bundle_sha256"],
                "written_files": [] if dry_run else [str(out_file)],
                "mcp_config": snippet,
                "next_step": next_step,
                "dry_run": dry_run,
            }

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
        has_verifier = (pack_dir / "verify.py").is_file()
        has_examples = (pack_dir / "examples").is_dir()

        written_files: list[str] = []
        next_step = ""

        if target == "claude":
            out_dir = dest / ".claude" / "skills" / slug
            skill_dst = out_dir / "SKILL.md"
            claude_content = _render_agent_skill(
                manifest,
                skill_body,
                target_dir_rel=f".claude/skills/{slug}",
                has_verifier=has_verifier,
                has_examples=has_examples,
            )
            if not dry_run:
                _guard_managed_path(dest, out_dir, label="target directory")
                _clean_stale_dir(out_dir)
                out_dir.mkdir(parents=True, exist_ok=True)
                skill_dst.write_text(claude_content, encoding="utf-8")
                written_files.append(str(skill_dst))
                written_files.extend(
                    _copy_pack_assets(pack_dir, out_dir, clean=False, prevalidated=prevalidated_assets)
                )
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
                mdc_dst.write_text(mdc_content, encoding="utf-8")
                written_files.append(str(mdc_dst))
                written_files.extend(
                    _copy_pack_assets(pack_dir, assets_dir, clean=False, prevalidated=prevalidated_assets)
                )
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
            codex_content = _render_agent_skill(
                manifest,
                skill_body,
                target_dir_rel=f".codex/skills/{slug}",
                has_verifier=has_verifier,
                has_examples=has_examples,
            )
            snippet = _render_codex_agents_snippet(manifest)
            if not dry_run:
                _guard_managed_path(dest, agents_md, label="target file")
                _guard_managed_path(dest, out_dir, label="target directory")
                _clean_stale_dir(out_dir)
                out_dir.mkdir(parents=True, exist_ok=True)
                skill_dst.write_text(codex_content, encoding="utf-8")
                written_files.append(str(skill_dst))
                written_files.extend(
                    _copy_pack_assets(pack_dir, out_dir, clean=False, prevalidated=prevalidated_assets)
                )
                _upsert_managed_block(agents_md, slug, snippet)
                written_files.append(str(agents_md))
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
                skill_dst.write_text(ag_content, encoding="utf-8")
                written_files.append(str(skill_dst))
                written_files.extend(
                    _copy_pack_assets(pack_dir, out_dir, clean=False, prevalidated=prevalidated_assets)
                )
            else:
                written_files.append(str(skill_dst))
            next_step = (
                f"python3 .agents/skills/{slug}/verify.py --self-test"
                if has_verifier
                else f"Inspect .agents/skills/{slug}/SKILL.md"
            )

        return {
            "ok": True,
            "slug": slug,
            "target": target,
            "source": source_mode,
            "version": manifest["version"],
            "bundle_sha256": manifest["bundle_sha256"],
            "written_files": written_files,
            "next_step": next_step,
            "dry_run": dry_run,
        }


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
        if cfg_file.is_file():
            cfg_file.unlink()
            removed_paths.append(str(cfg_file))
            try:
                cfg_file.parent.rmdir()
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
    items: list[dict[str, Any]] = []
    packs_dirs = [root / "packs"] if (root / "packs").is_dir() else [root]
    seen: set[str] = set()
    for pdir in packs_dirs:
        if not pdir.is_dir():
            continue
        for child in sorted(pdir.iterdir()):
            if child.name.startswith("."):
                continue
            mpath = child / "vericrate.json"
            if child.is_dir() and not _is_link_or_junction(child) and not _is_link_or_junction(mpath) and mpath.is_file():
                data = json.loads(mpath.read_text(encoding="utf-8-sig"))
                item_id = data.get("id")
                if item_id and item_id not in seen:
                    seen.add(item_id)
                    items.append(data)
    reg_dirs = [root / "registry"] if (root / "registry").is_dir() else []
    for rdir in reg_dirs:
        for reg_file in sorted(rdir.glob("*.json")):
            data = json.loads(reg_file.read_text(encoding="utf-8-sig"))
            item_id = data.get("id")
            if item_id and item_id not in seen:
                seen.add(item_id)
                items.append(data)
    track_order = {"enterprise-sop": 0, "technical-verification": 1, "formal-spec": 2}
    items.sort(key=lambda i: (track_order.get(i.get("track", ""), 9), str(i.get("id", ""))))
    return items


def load_catalog(
    *,
    source_root: Path | None = None,
    catalog_url: str | None = None,
    timeout: int = 20,
) -> tuple[dict[str, Any], str]:
    """Load catalog.json from an explicit source, local monorepo, or remote URL."""
    env_catalog_url = os.environ.get("VERICRATE_CATALOG_URL") or None
    explicit_remote_url = catalog_url or env_catalog_url
    effective_catalog_url = explicit_remote_url or DEFAULT_CATALOG_URL

    if source_root is not None:
        sr = source_root.resolve()
        if sr.is_file():
            doc = json.loads(sr.read_text(encoding="utf-8-sig"))
            if not isinstance(doc, dict) or not isinstance(doc.get("items"), list):
                raise ValueError(f"Malformed VeriCrate catalog file: {sr}")
            return doc, "local"
        for candidate in (sr / "catalog.json", sr / "packages" / "web" / "public" / "catalog.json"):
            if candidate.is_file():
                doc = json.loads(candidate.read_text(encoding="utf-8-sig"))
                if not isinstance(doc, dict) or not isinstance(doc.get("items"), list):
                    raise ValueError(f"Malformed VeriCrate catalog file: {candidate}")
                return doc, "local"
        scanned = _scan_local_manifests(sr)
        if scanned:
            return {"items": scanned}, "local"
        fallback_catalog = sr / "packages" / "mcp" / "catalog.fallback.json"
        if fallback_catalog.is_file():
            doc = json.loads(fallback_catalog.read_text(encoding="utf-8-sig"))
            if not isinstance(doc, dict) or not isinstance(doc.get("items"), list):
                raise ValueError(f"Malformed VeriCrate catalog file: {fallback_catalog}")
            return doc, "local"
        raise FileNotFoundError(f"No VeriCrate catalog or manifests found under {sr}")

    if explicit_remote_url is None:
        repo_root = _find_repo_root()
        if repo_root is not None:
            local_catalog = repo_root / "packages" / "web" / "public" / "catalog.json"
            if local_catalog.is_file():
                doc = json.loads(local_catalog.read_text(encoding="utf-8-sig"))
                if isinstance(doc, dict) and isinstance(doc.get("items"), list):
                    return doc, "local"
            scanned = _scan_local_manifests(repo_root)
            if scanned:
                return {"items": scanned}, "local"
            fallback_catalog = repo_root / "packages" / "mcp" / "catalog.fallback.json"
            if fallback_catalog.is_file():
                doc = json.loads(fallback_catalog.read_text(encoding="utf-8-sig"))
                if isinstance(doc, dict) and isinstance(doc.get("items"), list):
                    return doc, "local"

    return _fetch_remote_catalog(effective_catalog_url, timeout=timeout), "remote"


def list_catalog_items(
    *,
    kind: str | None = None,
    query: str | None = None,
    source_root: Path | None = None,
    catalog_url: str | None = None,
    timeout: int = 20,
) -> dict[str, Any]:
    """List and filter verified VeriCrate items from local or remote catalog.json."""
    if kind is not None and kind not in ("pack", "registry"):
        raise ValueError(f"Unsupported kind {kind!r}; choose from 'pack', 'registry'")

    doc, source_mode = load_catalog(
        source_root=source_root,
        catalog_url=catalog_url,
        timeout=timeout,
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

    return {
        "ok": True,
        "engine_version": ENGINE_VERSION,
        "source": source_mode,
        "kind": kind,
        "query": query or "",
        "total": len(matched),
        "items": matched,
    }


def _fallback_install_snippets(item: dict[str, Any]) -> dict[str, str]:
    slug = item["id"]
    if item.get("kind") == "registry":
        repo = item.get("repository") or {}
        repo_url = str(repo.get("url") or f"https://github.com/kpcpark/{slug}").rstrip("/")
        commit_sha = repo.get("commit_sha")
        lean4_cmd = (
            f"git clone {repo_url}.git && cd {slug} && git checkout {commit_sha} && uvx vericrate check lean ."
            if commit_sha
            else f"git clone {repo_url}.git && cd {slug} && uvx vericrate check lean ."
        )
        return {"lean4": lean4_cmd, "mcp": f"uvx vericrate add {slug} --target mcp"}
    token_flag = " --license-token <YOUR_TOKEN>" if (item.get("payload") or {}).get("gated") else ""
    return {
        "claude": f"uvx vericrate add {slug} --target claude{token_flag}",
        "cursor": f"uvx vericrate add {slug} --target cursor{token_flag}",
        "codex": f"uvx vericrate add {slug} --target codex{token_flag}",
        "antigravity": f"uvx vericrate add {slug} --target antigravity{token_flag}",
        "mcp": f"uvx vericrate add {slug} --target mcp",
    }


def get_item_info(
    slug: str,
    *,
    source_root: Path | None = None,
    catalog_url: str | None = None,
    timeout: int = 20,
) -> dict[str, Any]:
    """Return pre-install metadata, permissions, tier, SHA-256, and install commands for a slug."""
    _validate_slug(slug)
    doc, source_mode = load_catalog(
        source_root=source_root,
        catalog_url=catalog_url,
        timeout=timeout,
    )
    item = next((entry for entry in (doc.get("items") or []) if entry.get("id") == slug), None)
    if item is None:
        raise FileNotFoundError(f"Unknown VeriCrate item slug: {slug!r}")

    verification = item.get("verification") or {}
    public_spec = item.get("public_spec") or {}
    snippets = item.get("install_snippets") or _fallback_install_snippets(item)
    primary_install = (
        snippets.get("lean4")
        if item.get("kind") == "registry"
        else snippets.get("claude")
    ) or public_spec.get("install_command", "")

    return {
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
