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
import tempfile
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urljoin, urlparse
from urllib.request import Request, urlopen

from . import ENGINE_VERSION
from .hashing import compute_bundle_sha256

SUPPORTED_TARGETS = ("claude", "cursor", "codex", "antigravity", "mcp")
DEFAULT_CATALOG_URL = "https://vericrate.pages.dev/catalog.json"
DEFAULT_GATE_URL = "https://vericrate-gate.kpcpark.workers.dev"

SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,63}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_BUNDLE_BYTES = 20 * 1024 * 1024


def _validate_slug(slug: str) -> str:
    if not SLUG_RE.fullmatch(slug):
        raise ValueError(
            f"Invalid VeriCrate slug {slug!r}: must match {SLUG_RE.pattern}"
        )
    return slug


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


def _strip_frontmatter(md_text: str) -> str:
    if md_text.startswith("---"):
        parts = md_text.split("---", 2)
        if len(parts) == 3:
            return parts[2].lstrip("\r\n")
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
        if manifest_path.is_file():
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            return candidate, manifest

    registry_candidates: list[Path] = []
    if source_root is not None:
        sr = source_root.resolve()
        registry_candidates.extend([sr / f"{slug}.json", sr / "registry" / f"{slug}.json"])
    if repo_root is not None:
        registry_candidates.append(repo_root / "registry" / f"{slug}.json")

    for reg_file in registry_candidates:
        if reg_file.is_file():
            manifest = json.loads(reg_file.read_text(encoding="utf-8"))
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
        doc = json.loads(raw.decode("utf-8"))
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
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise ValueError(f"Downloaded vericrate.json for {slug!r} is not valid JSON: {exc}") from exc

    if manifest.get("id") != slug:
        raise ValueError(
            f"Integrity check failed for {slug!r}: manifest id {manifest.get('id')!r} does not match requested slug"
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

    _validate_http_url(gate_url, "gate")
    endpoint = f"{gate_url.rstrip('/')}/api/v1/packs/{quote(slug, safe='')}/bundle"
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
        envelope = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise ValueError(f"Invalid JSON response from license gate {endpoint}: {exc}") from exc

    if not isinstance(envelope, dict) or envelope.get("ok") is not True:
        err_msg = envelope.get("error") if isinstance(envelope, dict) else "unexpected gate response"
        raise PermissionError(f"License gate rejected download for {slug!r}: {err_msg}")

    if envelope.get("pack_id") != slug:
        raise ValueError(
            f"Integrity check failed for {slug!r}: gate returned pack_id {envelope.get('pack_id')!r}"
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
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    if manifest.get("id") != slug or manifest.get("bundle_sha256") != expected_sha:
        raise ValueError(
            f"Integrity check failed for gated pack {slug!r}: manifest does not match catalog pin {expected_sha}"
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


def _render_antigravity_skill(manifest: dict[str, Any], skill_body: str) -> str:
    desc = manifest["summary"].replace('"', "'")
    header = (
        "---\n"
        f'name: {manifest["id"]}\n'
        f'description: "{desc}"\n'
        "---\n\n"
        f"<!-- VeriCrate pinned bundle_sha256: {manifest['bundle_sha256']} (v{manifest['version']}) -->\n\n"
    )
    return header + skill_body.strip() + "\n"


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
        f"- **Verifier:** `.codex/skills/{slug}/verify.py` (run with `--self-test` or input JSON)\n"
        f"{end_marker}\n"
    )
    return body


def build_mcp_config_snippet(
    slug: str,
    manifest: dict[str, Any],
    *,
    catalog_url: str = DEFAULT_CATALOG_URL,
) -> dict[str, Any]:
    """Generate a drop-in MCP client config JSON snippet for VeriCrate discovery."""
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
                "env": {
                    "VERICRATE_DEFAULT_ITEM": slug,
                },
            }
        },
        "item": {
            "id": manifest["id"],
            "version": manifest["version"],
            "bundle_sha256": manifest["bundle_sha256"],
            "tier_reached": manifest["verification"]["tier_reached"],
        },
    }


def _upsert_managed_block(agents_md: Path, slug: str, snippet: str) -> None:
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


def _copy_pack_assets(pack_dir: Path, target_dir: Path) -> list[str]:
    written: list[str] = []
    target_dir.mkdir(parents=True, exist_ok=True)
    for name in ("vericrate.json", "verify.py"):
        src = pack_dir / name
        if src.is_file():
            dst = target_dir / name
            shutil.copy2(src, dst)
            written.append(str(dst))
    examples_src = pack_dir / "examples"
    if examples_src.is_dir():
        examples_dst = target_dir / "examples"
        if examples_dst.exists():
            shutil.rmtree(examples_dst)
        shutil.copytree(examples_src, examples_dst)
        written.append(str(examples_dst))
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
                out_file.parent.mkdir(parents=True, exist_ok=True)
                out_file.write_text(
                    json.dumps(snippet, indent=2, ensure_ascii=False) + "\n",
                    encoding="utf-8",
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
                "dry_run": dry_run,
            }

        if manifest.get("kind") != "pack" or pack_dir is None:
            raise ValueError(
                f"Item {slug!r} is a /registry formal-spec record, not a mountable /library pack. "
                "Use --target mcp to configure MCP discovery or clone its repository URL."
            )

        payload_files = manifest.get("payload", {}).get("files")
        if isinstance(payload_files, list):
            for decl_entry in payload_files:
                _resolve_staging_path(pack_dir, str(decl_entry))

        skill_path = _resolve_staging_path(pack_dir, str(manifest["payload"]["entrypoint"]))
        if not skill_path.is_file():
            raise FileNotFoundError(f"Pack entrypoint not found: {skill_path}")
        raw_skill = skill_path.read_text(encoding="utf-8")
        skill_body = _strip_frontmatter(raw_skill)

        written_files: list[str] = []

        if target == "claude":
            out_dir = dest / ".claude" / "skills" / slug
            skill_dst = out_dir / "SKILL.md"
            if not dry_run:
                out_dir.mkdir(parents=True, exist_ok=True)
                skill_dst.write_text(raw_skill, encoding="utf-8")
                written_files.append(str(skill_dst))
                written_files.extend(_copy_pack_assets(pack_dir, out_dir))
            else:
                written_files.append(str(skill_dst))

        elif target == "cursor":
            rules_dir = dest / ".cursor" / "rules"
            assets_dir = rules_dir / slug
            mdc_dst = rules_dir / f"{slug}.mdc"
            mdc_content = _render_cursor_mdc(
                manifest,
                skill_body,
                has_verifier=(pack_dir / "verify.py").is_file(),
                has_examples=(pack_dir / "examples").is_dir(),
            )
            if not dry_run:
                rules_dir.mkdir(parents=True, exist_ok=True)
                mdc_dst.write_text(mdc_content, encoding="utf-8")
                written_files.append(str(mdc_dst))
                written_files.extend(_copy_pack_assets(pack_dir, assets_dir))
            else:
                written_files.append(str(mdc_dst))

        elif target == "codex":
            out_dir = dest / ".codex" / "skills" / slug
            skill_dst = out_dir / "SKILL.md"
            agents_md = dest / "AGENTS.md"
            snippet = _render_codex_agents_snippet(manifest)
            if not dry_run:
                out_dir.mkdir(parents=True, exist_ok=True)
                skill_dst.write_text(raw_skill, encoding="utf-8")
                written_files.append(str(skill_dst))
                written_files.extend(_copy_pack_assets(pack_dir, out_dir))
                _upsert_managed_block(agents_md, slug, snippet)
                written_files.append(str(agents_md))
            else:
                written_files.extend([str(skill_dst), str(agents_md)])

        elif target == "antigravity":
            out_dir = dest / ".agents" / "skills" / slug
            skill_dst = out_dir / "SKILL.md"
            ag_content = _render_antigravity_skill(manifest, skill_body)
            if not dry_run:
                out_dir.mkdir(parents=True, exist_ok=True)
                skill_dst.write_text(ag_content, encoding="utf-8")
                written_files.append(str(skill_dst))
                written_files.extend(_copy_pack_assets(pack_dir, out_dir))
            else:
                written_files.append(str(skill_dst))

        return {
            "ok": True,
            "slug": slug,
            "target": target,
            "source": source_mode,
            "version": manifest["version"],
            "bundle_sha256": manifest["bundle_sha256"],
            "written_files": written_files,
            "dry_run": dry_run,
        }
