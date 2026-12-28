"""Deterministic static catalog, SVG badge, llms.txt, and sitemap builder (`vericrate build-catalog`)."""

from __future__ import annotations

import contextlib
import errno
import hashlib
import html
import json
import os
import secrets
import shutil
import stat
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import ENGINE_VERSION
from .catalog_signing import load_ed25519_private_seed, sign_catalog_bytes
from .catalog_state import validate_catalog_seq
from .hashing import CANONICAL_PACK_MANIFEST, compute_bundle_sha256
from .installer import _guard_managed_path, _is_link_or_junction, _safe_remove_path
from .pack_checker import check_pack
from .registry_record import (
    OIDC_ANCHOR_FIELDS,
    _is_path_component_linked,
    _is_registry_path_linked,
    build_install_snippets,
    load_registry_record_json,
    validate_registry_record_integrity,
)
from .schema_validator import default_schema_path

_default_is_link_or_junction = _is_link_or_junction


def _is_sync_path_linked(path: Path) -> bool:
    """OneDrive-safe symlink/NTFS-junction check for `--sync-fallbacks` preserving mockability."""
    p = Path(path)
    if _is_link_or_junction is not _default_is_link_or_junction:
        if _is_link_or_junction(p):
            return True
        cur = p.parent
        while cur != cur.parent:
            if _is_link_or_junction(cur):
                return True
            cur = cur.parent
    return _is_registry_path_linked(p)

DEFAULT_BASE_URL = "https://vericrate.dev"
DEFAULT_GATE_URL = "https://gate.vericrate.dev"
FALLBACK_CATALOG_REL_PATHS: tuple[tuple[str, ...], ...] = (
    ("packages", "mcp", "catalog.fallback.json"),
    ("plugins", "vericrate", "scripts", "catalog.fallback.json"),
)

TIER_COLORS: dict[int, str] = {
    0: "#d97706",  # Amber — Tier 0 Safety Gate
    1: "#0284c7",  # Sky — Tier 1 Mechanical Check
    2: "#059669",  # Emerald — Tier 2 Kernel / OIDC Attested
    3: "#4f46e5",  # Indigo — Tier 3 Semantic Scope Audited
}

TIER_LABELS: dict[int, str] = {
    0: "Tier 0 Safety",
    1: "Tier 1 Verified",
    2: "Tier 2 Kernel",
    3: "Tier 3 Audited",
}


def render_badge_svg(item: dict[str, Any]) -> str:
    """Render a deterministic flat SVG verification badge pinned to short digest."""
    tier = int(item["verification"]["tier_reached"])
    color = TIER_COLORS.get(tier, "#475569")
    left_text = "VeriCrate"
    repo = item.get("repository") or {}
    pin = (repo.get("commit_sha") or item["bundle_sha256"])[:8]
    right_text = f"{TIER_LABELS.get(tier, f'Tier {tier}')} · {pin}"

    left_width = 74
    right_width = max(124, len(right_text) * 6 + 22)
    total_width = left_width + right_width
    left_x = left_width // 2
    right_x = left_width + right_width // 2
    title = html.escape(f"{left_text}: {right_text} ({item['id']} v{item['version']})")

    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{total_width}" height="20" role="img" aria-label="{title}">'
        f"<title>{title}</title>"
        '<linearGradient id="vc-grad" x2="0" y2="100%">'
        '<stop offset="0" stop-color="#fff" stop-opacity=".12"/>'
        '<stop offset="1" stop-opacity=".12"/>'
        "</linearGradient>"
        '<clipPath id="vc-clip">'
        f'<rect width="{total_width}" height="20" rx="3" fill="#fff"/>'
        "</clipPath>"
        '<g clip-path="url(#vc-clip)">'
        f'<rect width="{left_width}" height="20" fill="#0f172a"/>'
        f'<rect x="{left_width}" width="{right_width}" height="20" fill="{color}"/>'
        f'<rect width="{total_width}" height="20" fill="url(#vc-grad)"/>'
        "</g>"
        '<g fill="#fff" text-anchor="middle" font-family="Verdana,Geneva,DejaVu Sans,sans-serif" '
        'text-rendering="geometricPrecision" font-size="11">'
        f'<text x="{left_x}" y="14" fill="#010101" fill-opacity=".3">{html.escape(left_text)}</text>'
        f'<text x="{left_x}" y="13">{html.escape(left_text)}</text>'
        f'<text x="{right_x}" y="14" fill="#010101" fill-opacity=".3">{html.escape(right_text)}</text>'
        f'<text x="{right_x}" y="13">{html.escape(right_text)}</text>'
        "</g>"
        "</svg>\n"
    )


def _install_snippets_for_item(item: dict[str, Any]) -> dict[str, str]:
    return build_install_snippets(item)


def _render_llms_txt(
    items: list[dict[str, Any]],
    base_url: str,
    generated_at: str,
) -> str:
    reg_items = [i for i in items if i["kind"] == "registry"]
    pack_items = [i for i in items if i["kind"] == "pack"]

    lines: list[str] = [
        "# VeriCrate",
        "",
        "> The verified registry and package manager for formal specifications and audit-ready AI agent packs.",
        "",
        f"- Canonical URL: {base_url}",
        f"- Machine Catalog JSON: {base_url}/catalog.json",
        f"- Discovery Metadata: {base_url}/.well-known/vericrate.json",
        f"- Generated At: {generated_at}",
        f"- Engine: {ENGINE_VERSION}",
        f"- Total Verified Items: {len(items)} ({len(reg_items)} /registry formal specs + {len(pack_items)} /library AI agent packs)",
        "",
        "## Verification CLI (5 Check Modes) & Package Manager",
        "",
        "Run zero-install via `uvx vericrate ...` (or `vericrate ...` after `pip install vericrate` / `npm i -g vericrate`):",
        "",
        "- `uvx vericrate check pack <dir>` — Tier 0 Safety Gate (AST scan, hidden Unicode/bidi, prompt injection, permissions, SHA-256) + Tier 1 isolated sandbox self-tests",
        "- `uvx vericrate check citations <file>` — Live arXiv / CrossRef / DataCite citation & scope auditor",
        "- `uvx vericrate check lean <repo-dir>` — Static Lean 4 / Palomar proof-free Statement.lean & axiom hygiene pre-flight",
        "- `uvx vericrate check lean-kernel <repo-dir>` — Tier 2 Lean 4 `lake build`, dependency-env `lean4checker`/`leanchecker` & `#print axioms`, toolchain SHA-256 binding, Comparator & OIDC receipt",
        "- `uvx vericrate check semantic <target> --provider openai|anthropic|gemini` — Tier 3 model-neutral BYOK semantic scope audit (Open Rubric v1)",
        "- `uvx vericrate init <dir-or-github-url> [--kind auto|registry|pack] [--receipt <tier2-receipt.json>]` — Scaffold a schema-valid `vericrate.json` pack manifest or `/registry/<slug>.json` record",
        "- `uvx vericrate registry seal <registry/<slug>.json> [--check|--dry-run]` — Validate integrity invariants and canonically re-seal `bundle_sha256` on a `/registry` record",
        "- `uvx vericrate build-catalog --root . --out <dir> [--sync-fallbacks] [--catalog-seq <N>] [--sign-key <key>]` — Validate all `/registry` + `/library` items, emit static catalog/badges/receipts/llms.txt/sitemap, and optionally sync public fallback catalogs",
        "- `uvx vericrate verify [--dest <dir>]` (alias `check drift`) — Fast offline session drift & cryptographic bundle verification against `.vericrate/receipt.json`",
        "- `uvx vericrate catalog keygen [--out-private <key.json>] [--out-public <pub.json>]` — Generate an offline Ed25519 signing keypair",
        "- `uvx vericrate catalog sign <catalog.json> [--key <key>] [--catalog-seq <N>]` — Sign `catalog.json` offline with an Ed25519 private key",
        "- `uvx vericrate catalog verify <catalog.json> [--pubkey <key>] [--catalog-sha256 <sha>] [--min-catalog-seq <N>] [--catalog-state <path>]` — Offline Ed25519 signature, SHA-256 pin & anti-rollback verification for `catalog.json`",
        "- `uvx vericrate list [--kind pack|registry] [--query <text>]` — List or search verified catalog items (supports `--catalog-sha256` / `--catalog-pubkey`)",
        "- `uvx vericrate info <slug>` — Inspect summary, permissions, tier, pinned SHA-256, and install commands",
        "- `uvx vericrate add <slug> --target claude|cursor|codex|antigravity|mcp` — Mount any verified pack into 5 agent runtimes and record `.vericrate/receipt.json`",
        "- `uvx vericrate remove <slug> --target claude|cursor|codex|antigravity|mcp` — Remove a mounted pack, its managed blocks, and its receipt entry",
        "",
        "## Wing 2: /library — Audit-Ready AI Agent Packs",
        "",
    ]

    for item in pack_items:
        perms = item["permissions"]
        langs = ",".join(item["languages"])
        install_cmd = (item.get("install_snippets") or {}).get("claude") or item["public_spec"]["install_command"]
        lines.append(
            f"- [{item['title']}]({base_url}/library/{item['id']}): "
            f"`{item['id']}` (track={item['track']}, tier={item['verification']['tier_reached']}, "
            f"lang={langs}, net={perms['network']}, shell={perms['shell']}, fs={perms['filesystem']}, "
            f"secrets={perms['secrets_access']}) — {item['summary']} "
            f"| Install: `{install_cmd}`"
        )

    lines.extend(["", "## Wing 1: /registry — Verified Formal Specifications", ""])
    for item in reg_items:
        repo = item.get("repository") or {}
        pin = (repo.get("commit_sha") or item["bundle_sha256"])[:10]
        ext = item.get("external_refs") or {}
        doi_str = f", doi={ext['zenodo_version_doi']}" if ext.get("zenodo_version_doi") else ""
        verify_cmd = (item.get("install_snippets") or {}).get("lean4")
        verify_str = f" | Verify: `{verify_cmd}`" if verify_cmd else ""
        lines.append(
            f"- [{item['title']}]({base_url}/registry/{item['id']}): "
            f"`{item['id']}` (tier={item['verification']['tier_reached']}, pin={pin}{doi_str}) "
            f"— {item['summary']}{verify_str}"
        )

    lines.append("")
    return "\n".join(lines)


def _render_sitemap_xml(items: list[dict[str, Any]], base_url: str, generated_at: str) -> str:
    lastmod = generated_at[:10]
    urls = [
        f"{base_url}/",
        f"{base_url}/registry",
        f"{base_url}/library",
        f"{base_url}/wanted",
        f"{base_url}/submit",
    ]
    if any(isinstance(i.get("payload"), dict) and i["payload"].get("gated") is True for i in items):
        urls.append(f"{base_url}/bundles")
    for item in items:
        wing = "registry" if item["kind"] == "registry" else "library"
        urls.append(f"{base_url}/{wing}/{item['id']}")

    entries = "\n".join(
        f"  <url><loc>{html.escape(u)}</loc><lastmod>{lastmod}</lastmod></url>" for u in urls
    )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
        f"{entries}\n"
        "</urlset>\n"
    )


def _validate_http_url(url: str, label: str) -> str:
    cleaned = str(url or "").strip().rstrip("/")
    parsed = urlparse(cleaned)
    if parsed.scheme not in ("https", "http") or not parsed.netloc:
        raise ValueError(f"Invalid {label} URL {url!r}: must be an http:// or https:// URL")
    return cleaned


def _write_text_guarded(path: Path, content: str) -> None:
    if _is_link_or_junction(path):
        raise ValueError(f"Refusing to write catalog output through symlink or junction: {path}")
    path.write_bytes(content.replace("\r\n", "\n").encode("utf-8"))


def _validate_sync_fallback_targets(
    raw_repo_path: Path,
    orig_repo_abs: Path,
    repo_root: Path,
    *,
    extra_packs_dirs: list[Path] | tuple[Path, ...] | None,
    base_url: str,
    gate_url: str,
    signing_key: str | Path | None,
    catalog_seq: int | None,
) -> tuple[Path, Path]:
    """Fail-closed pre-check for `build-catalog --sync-fallbacks` (0 bytes written on any violation)."""
    if extra_packs_dirs:
        raise ValueError(
            "Refusing --sync-fallbacks when --extra-packs-dir is provided (public/paid isolation; 0 bytes written)"
        )
    if signing_key is not None:
        raise ValueError(
            "Refusing --sync-fallbacks when catalog signing key is provided (0 bytes written)"
        )
    if catalog_seq is not None:
        raise ValueError(
            "Refusing --sync-fallbacks when --catalog-seq is provided (0 bytes written)"
        )
    if base_url != DEFAULT_BASE_URL:
        raise ValueError(
            f"Refusing --sync-fallbacks with non-default base_url {base_url!r} (expected {DEFAULT_BASE_URL!r}; 0 bytes written)"
        )
    if gate_url != DEFAULT_GATE_URL:
        raise ValueError(
            f"Refusing --sync-fallbacks with non-default gate_url {gate_url!r} (expected {DEFAULT_GATE_URL!r}; 0 bytes written)"
        )
    if _is_sync_path_linked(raw_repo_path) or _is_sync_path_linked(orig_repo_abs):
        raise ValueError(
            f"Refusing --sync-fallbacks: repository root is or traverses a symlink/junction: {raw_repo_path}"
        )

    targets: list[Path] = []
    for rel_parts in FALLBACK_CATALOG_REL_PATHS:
        cur = repo_root
        for dir_part in rel_parts[:-1]:
            cur = cur / dir_part
            if _is_sync_path_linked(cur) or _is_path_component_linked(cur):
                raise ValueError(
                    f"Refusing --sync-fallbacks: symlink or junction rejected in fallback directory: {cur}"
                )
            try:
                st_dir = os.lstat(cur)
            except FileNotFoundError as exc:
                raise ValueError(
                    f"Refusing --sync-fallbacks: required fallback directory does not exist: {cur}"
                ) from exc
            except OSError as exc:
                raise ValueError(
                    f"Refusing --sync-fallbacks: cannot stat fallback directory {cur}: {exc}"
                ) from exc
            if not stat.S_ISDIR(st_dir.st_mode):
                raise ValueError(
                    f"Refusing --sync-fallbacks: fallback parent path is not a directory: {cur}"
                )

        target = cur / rel_parts[-1]
        if _is_sync_path_linked(target) or _is_path_component_linked(target):
            raise ValueError(
                f"Refusing --sync-fallbacks: symlink or junction rejected for fallback target: {target}"
            )
        try:
            st_file = os.lstat(target)
        except FileNotFoundError:
            pass
        except OSError as exc:
            raise ValueError(
                f"Refusing --sync-fallbacks: cannot stat fallback target {target}: {exc}"
            ) from exc
        else:
            if stat.S_ISLNK(st_file.st_mode):
                raise ValueError(
                    f"Refusing --sync-fallbacks: symlink rejected for fallback target: {target}"
                )
            if not stat.S_ISREG(st_file.st_mode):
                raise ValueError(
                    f"Refusing --sync-fallbacks: fallback target is not a regular file: {target}"
                )
        targets.append(target)

    return targets[0], targets[1]


MAX_FALLBACK_READ_BYTES = 20 * 1024 * 1024  # 20 MiB


def _read_regular_file_nofollow(path: Path, *, max_bytes: int = MAX_FALLBACK_READ_BYTES) -> bytes:
    """Read a regular file fail-closed against symlinks, FIFOs, TOCTOU swaps, and oversize reads."""
    if _is_sync_path_linked(path):
        raise ValueError(f"Refusing --sync-fallbacks through symlink or junction: {path}")
    lstat_res = os.lstat(path)
    if stat.S_ISLNK(lstat_res.st_mode) or not stat.S_ISREG(lstat_res.st_mode):
        raise ValueError(f"Refusing --sync-fallbacks: path is not a regular file: {path}")
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd: int | None = None
    try:
        try:
            fd = os.open(str(path), flags)
        except OSError as exc:
            if getattr(exc, "errno", None) == getattr(errno, "ELOOP", -1):
                raise ValueError(f"Refusing --sync-fallbacks through symlink: {path}") from exc
            raise
        fstat_res = os.fstat(fd)
        if not stat.S_ISREG(fstat_res.st_mode):
            raise ValueError(f"Refusing --sync-fallbacks: path is not a regular file: {path}")
        if (fstat_res.st_dev, fstat_res.st_ino) != (lstat_res.st_dev, lstat_res.st_ino):
            raise ValueError(f"Fallback catalog changed concurrently during read (TOCTOU): {path}")
        if fstat_res.st_size > max_bytes:
            raise ValueError(f"Fallback catalog exceeds maximum allowed size ({fstat_res.st_size} > {max_bytes} bytes): {path}")
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise ValueError(f"Fallback catalog exceeds maximum allowed size ({max_bytes} bytes): {path}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)


def _write_temp_file_exclusive(parent: Path, stem: str, raw_bytes: bytes, *, mode: int) -> Path:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    tmp_path = parent / f".{stem}.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    fd: int | None = None
    try:
        fd = os.open(str(tmp_path), flags, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fd = None
            fh.write(raw_bytes)
            fh.flush()
        if os.name != "nt":
            os.chmod(tmp_path, mode)
    except Exception:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise
    return tmp_path


def _stage_atomic_bytes(
    target: Path,
    raw_bytes: bytes,
    *,
    capture_prev: bool = False,
) -> tuple[Path, bytes | None, int | None]:
    """Write `raw_bytes` to an exclusive temp file beside `target` and optionally capture previous bytes."""
    if _is_sync_path_linked(target):
        raise ValueError(f"Refusing --sync-fallbacks through symlink or junction: {target}")
    existing_mode: int | None = None
    prev_bytes: bytes | None = None
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        pass
    else:
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing --sync-fallbacks: fallback target is not a regular file: {target}")
        existing_mode = st.st_mode
        if capture_prev:
            prev_bytes = _read_regular_file_nofollow(target)

    target_mode = 0o644 if existing_mode is None else ((stat.S_IMODE(existing_mode) & 0o666) | 0o600)
    tmp_path = _write_temp_file_exclusive(target.parent, target.stem, raw_bytes, mode=target_mode)
    return tmp_path, prev_bytes, existing_mode


def _sync_fallback_files_atomic(
    targets: tuple[Path, Path],
    raw_bytes: bytes,
    *,
    expected_sha256: str,
) -> None:
    """Atomically write identical UTF-8 LF (no BOM) bytes to both fallback catalog files."""
    if not raw_bytes:
        raise ValueError("Refusing --sync-fallbacks: catalog bytes are empty")
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise ValueError("Refusing --sync-fallbacks: UTF-8 BOM is disallowed")
    if b"\r" in raw_bytes:
        raise ValueError("Refusing --sync-fallbacks: CRLF/CR line endings are disallowed")
    if hashlib.sha256(raw_bytes).hexdigest() != expected_sha256:
        raise ValueError("Refusing --sync-fallbacks: catalog SHA-256 digest mismatch")

    staged_tmps: list[Path] = []
    backup_tmp: Path | None = None
    first_existed = False
    replaced_first = False
    replaced_second = False
    try:
        for idx, target in enumerate(targets):
            tmp_path, prev_bytes, existing_mode = _stage_atomic_bytes(
                target,
                raw_bytes,
                capture_prev=(idx == 0),
            )
            staged_tmps.append(tmp_path)
            if _read_regular_file_nofollow(tmp_path) != raw_bytes:
                raise RuntimeError(f"Staged fallback file byte verification failed: {tmp_path}")
            if idx == 0 and prev_bytes is not None:
                first_existed = True
                rb_mode = 0o644 if existing_mode is None else ((stat.S_IMODE(existing_mode) & 0o666) | 0o600)
                backup_tmp = _write_temp_file_exclusive(
                    target.parent,
                    f"{target.stem}.rollback",
                    prev_bytes,
                    mode=rb_mode,
                )
                if _read_regular_file_nofollow(backup_tmp) != prev_bytes:
                    raise RuntimeError(f"Staged rollback backup verification failed: {backup_tmp}")

        for target in targets:
            if _is_sync_path_linked(target):
                raise ValueError(f"Refusing --sync-fallbacks through symlink or junction: {target}")

        os.replace(staged_tmps[0], targets[0])
        replaced_first = True
        if _read_regular_file_nofollow(targets[0]) != raw_bytes:
            raise RuntimeError(f"Fallback catalog post-write byte-identity verification failed for {targets[0]}")

        os.replace(staged_tmps[1], targets[1])
        replaced_second = True
        if (
            _read_regular_file_nofollow(targets[0]) != raw_bytes
            or _read_regular_file_nofollow(targets[1]) != raw_bytes
        ):
            raise RuntimeError("Fallback catalog post-write byte-identity verification failed")
    except Exception as primary_exc:
        if replaced_first:
            try:
                if not first_existed:
                    targets[0].unlink(missing_ok=True)
                else:
                    assert backup_tmp is not None
                    os.replace(backup_tmp, targets[0])
                    backup_tmp = None
            except Exception as rollback_exc:
                raise RuntimeError(
                    f"Split-brain fallback catalog divergence: primary sync error ({primary_exc}) "
                    f"and rollback of {targets[0]} failed ({rollback_exc}); "
                    "re-run `vericrate build-catalog --sync-fallbacks` to restore parity"
                ) from primary_exc
            if replaced_second:
                raise RuntimeError(
                    f"Split-brain fallback catalog warning: post-write verification failed ({primary_exc}) "
                    f"after both targets were replaced; {targets[0]} was rolled back but {targets[1]} may differ; "
                    "re-run `vericrate build-catalog --sync-fallbacks` to restore parity"
                ) from primary_exc
        raise
    finally:
        for tmp_path in staged_tmps:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)
        if backup_tmp is not None:
            with contextlib.suppress(OSError):
                backup_tmp.unlink(missing_ok=True)


def build_catalog(
    repo_root: Path,
    *,
    out_dir: Path | None = None,
    extra_packs_dirs: list[Path] | tuple[Path, ...] | None = None,
    base_url: str = DEFAULT_BASE_URL,
    gate_url: str = DEFAULT_GATE_URL,
    schema_path: Path | None = None,
    signing_key: str | Path | None = None,
    catalog_seq: int | None = None,
    sync_fallbacks: bool = False,
) -> dict[str, Any]:
    """Validate all registry/ and packs/ items and generate deterministic static artifacts."""
    base_url = _validate_http_url(base_url, "base")
    gate_url = _validate_http_url(gate_url, "gate")

    raw_repo_path = Path(repo_root)
    orig_repo_abs = Path(os.path.abspath(str(raw_repo_path)))
    repo_root = raw_repo_path.resolve()
    fallback_targets: tuple[Path, Path] | None = None
    if sync_fallbacks:
        fallback_targets = _validate_sync_fallback_targets(
            raw_repo_path,
            orig_repo_abs,
            repo_root,
            extra_packs_dirs=extra_packs_dirs,
            base_url=base_url,
            gate_url=gate_url,
            signing_key=signing_key,
            catalog_seq=catalog_seq,
        )

    validated_seq: int | None = validate_catalog_seq(catalog_seq) if catalog_seq is not None else None
    signing_seed: bytes | None = None
    if signing_key is not None:
        signing_seed = load_ed25519_private_seed(signing_key)
    if out_dir is not None:
        raw_out = Path(out_dir)
    elif (repo_root / "packages" / "web").is_dir():
        raw_out = repo_root / "packages" / "web" / "public"
    else:
        raw_out = repo_root / "dist" / "public"

    # Guard raw_out and any intermediate components under repo_root BEFORE calling .resolve()
    if _is_link_or_junction(raw_out):
        raise ValueError(f"Refusing to write catalog output through symlink or junction: {raw_out}")
    abs_raw_out = Path(os.path.abspath(str(raw_out)))
    for base_root in (repo_root, orig_repo_abs):
        try:
            abs_raw_out.relative_to(base_root)
        except ValueError:
            continue
        _guard_managed_path(base_root, abs_raw_out, label="catalog output directory")
        break
    out_root = raw_out.resolve()
    if out_root == repo_root:
        raise ValueError(
            f"Refusing to build catalog directly into repository root ({repo_root}); "
            "specify a separate --out directory (e.g. --out dist/public or --out tmp/ci-catalog)"
        )
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    registry_dir = repo_root / "registry"
    packs_dir = repo_root / "packs"
    if schema_path is not None:
        schema = schema_path
    else:
        repo_schema = repo_root / "schemas" / "verified-item.schema.json"
        if _is_link_or_junction(repo_schema.parent) or _is_link_or_junction(repo_schema):
            return {
                "ok": False,
                "generated_at": now_iso,
                "engine_version": ENGINE_VERSION,
                "errors": [
                    {
                        "file": str(repo_schema),
                        "error": f"Symlink or junction schema path rejected: {repo_schema}",
                    }
                ],
            }
        schema = repo_schema if repo_schema.is_file() else default_schema_path()

    errors: list[dict[str, Any]] = []
    catalog_items: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    # 1. Load & validate /registry JSON files
    if _is_link_or_junction(registry_dir):
        errors.append(
            {
                "file": str(registry_dir),
                "error": f"Symlink or junction registry directory rejected: {registry_dir}",
            }
        )
    elif registry_dir.is_dir():
        for reg_file in sorted(registry_dir.glob("*.json")):
            if _is_link_or_junction(reg_file):
                errors.append(
                    {
                        "file": str(reg_file),
                        "error": f"Symlink or junction registry record rejected: {reg_file}",
                    }
                )
                continue
            if not reg_file.is_file():
                errors.append(
                    {
                        "file": str(reg_file),
                        "error": f"Registry record path is not a regular file: {reg_file}",
                    }
                )
                continue
            try:
                record = load_registry_record_json(reg_file.read_bytes())
            except Exception as exc:
                errors.append({"file": str(reg_file), "error": f"JSON parse error: {exc}"})
                continue
            integrity_errs = validate_registry_record_integrity(
                record,
                record_path=reg_file,
                schema_path=schema,
                check_schema=True,
                check_hash=True,
            )
            if integrity_errs:
                errors.append(
                    {
                        "file": str(reg_file),
                        "errors": [e["message"] for e in integrity_errs],
                    }
                )
                continue
            item_id = record["id"]
            if item_id in seen_ids:
                errors.append({"file": str(reg_file), "error": f"Duplicate id {item_id!r}"})
                continue
            seen_ids.add(item_id)

            record["verification"]["receipt_path"] = f"/receipts/{item_id}.json"
            record["verification"]["badge_path"] = f"/badge/{item_id}.svg"
            enriched = dict(record)
            enriched["install_snippets"] = build_install_snippets(record)
            catalog_items.append(enriched)

    # 2. Validate & run Tier 0+1 checks on all /library packs (root packs/ + optional --extra-packs-dir)
    pack_sources: dict[str, Path] = {}
    pack_roots: list[Path] = []
    seen_pack_roots: set[Path] = set()
    if _is_link_or_junction(packs_dir):
        errors.append(
            {
                "pack": "packs",
                "error": f"Symlink or junction packs directory rejected: {packs_dir}",
            }
        )
    elif packs_dir.is_dir():
        resolved_packs = packs_dir.resolve()
        pack_roots.append(resolved_packs)
        seen_pack_roots.add(resolved_packs)
    for raw_extra in extra_packs_dirs or []:
        raw_extra_path = Path(raw_extra)
        if _is_link_or_junction(raw_extra_path) or _is_registry_path_linked(raw_extra_path):
            errors.append(
                {
                    "extra_packs_dir": str(raw_extra_path),
                    "error": f"Symlink or junction extra packs directory rejected: {raw_extra_path}",
                }
            )
            continue
        extra_resolved = raw_extra_path.resolve()
        if not extra_resolved.is_dir():
            errors.append(
                {
                    "extra_packs_dir": str(extra_resolved),
                    "error": f"Extra packs directory does not exist: {extra_resolved}",
                }
            )
            continue
        if extra_resolved not in seen_pack_roots:
            seen_pack_roots.add(extra_resolved)
            pack_roots.append(extra_resolved)

    for current_packs_dir in pack_roots:
        for pack_dir in sorted(
            p for p in current_packs_dir.iterdir() if p.is_dir() and not p.name.startswith(".")
        ):
            if _is_link_or_junction(pack_dir):
                errors.append(
                    {
                        "pack": pack_dir.name,
                        "error": f"Symlink or junction pack directory rejected: {pack_dir}",
                    }
                )
                continue
            report = check_pack(pack_dir, schema_path=schema, update_hash=False, run_tests=True)
            if not report["ok"]:
                errors.append(
                    {
                        "pack": pack_dir.name,
                        "findings": report.get("findings", []),
                        "checks": report.get("checks", {}),
                    }
                )
                continue
            manifest = json.loads((pack_dir / CANONICAL_PACK_MANIFEST).read_text(encoding="utf-8-sig"))
            if not isinstance(manifest, dict) or manifest.get("kind") != "pack":
                errors.append(
                    {
                        "pack": pack_dir.name,
                        "error": (
                            f"Pack manifest must have kind='pack', got "
                            f"{manifest.get('kind') if isinstance(manifest, dict) else type(manifest).__name__!r}"
                        ),
                    }
                )
                continue
            ver_manifest = manifest.get("verification")
            if isinstance(ver_manifest, dict):
                forged_anchors = [k for k in OIDC_ANCHOR_FIELDS if k in ver_manifest]
                if forged_anchors:
                    errors.append(
                        {
                            "pack": pack_dir.name,
                            "error": (
                                f"OIDC attestation anchor field(s) {forged_anchors} are disallowed "
                                "on /library packs (fail-closed)"
                            ),
                        }
                    )
                    continue
            item_id = manifest.get("id")
            if not isinstance(item_id, str) or item_id != pack_dir.name:
                errors.append(
                    {
                        "pack": pack_dir.name,
                        "error": f"Manifest id {item_id!r} does not match pack directory name {pack_dir.name!r}",
                    }
                )
                continue
            if item_id in seen_ids:
                errors.append({"pack": pack_dir.name, "error": f"Duplicate id {item_id!r}"})
                continue
            seen_ids.add(item_id)
            pack_sources[item_id] = pack_dir

            manifest["verification"]["receipt_path"] = f"/receipts/{item_id}.json"
            manifest["verification"]["badge_path"] = f"/badge/{item_id}.svg"
            enriched = dict(manifest)
            enriched["install_snippets"] = _install_snippets_for_item(manifest)

            # Respect Public Spec / Gated Payload separation strictly
            computed_sha, included_files = compute_bundle_sha256(pack_dir)
            if computed_sha != manifest.get("bundle_sha256"):
                errors.append(
                    {
                        "pack": pack_dir.name,
                        "error": (
                            f"bundle_sha256 mismatch during catalog build: "
                            f"expected {manifest.get('bundle_sha256')}, computed {computed_sha}"
                        ),
                    }
                )
                continue

            if not manifest["payload"]["gated"]:
                enriched["public_files"] = included_files
                entrypoint_rel = str(manifest["payload"]["entrypoint"]).lstrip("/")
                entry_path = pack_dir / entrypoint_rel
                example_files = [
                    rel for rel in included_files if rel.startswith("examples/")
                ]
                if entry_path.is_file():
                    enriched["public_preview"] = {
                        "skill_path": f"/packs/{item_id}/{entrypoint_rel}",
                        "has_verifier": (pack_dir / "verify.py").is_file(),
                        "example_files": example_files,
                    }
            catalog_items.append(enriched)

    if errors:
        return {
            "ok": False,
            "generated_at": now_iso,
            "engine_version": ENGINE_VERSION,
            "errors": errors,
        }

    if sync_fallbacks:
        if not catalog_items:
            raise ValueError(
                "Refusing --sync-fallbacks: catalog contains 0 items (refusing to wipe public fallback catalogs; 0 bytes written)"
            )
        public_violations: list[str] = []
        for i in catalog_items:
            item_id = str(i.get("id"))
            payload_obj = i.get("payload")
            pricing_obj = i.get("pricing")
            if not isinstance(payload_obj, dict) or payload_obj.get("gated") is not False:
                public_violations.append(f"{item_id}:payload.gated!=false")
                continue
            if not isinstance(pricing_obj, dict):
                public_violations.append(f"{item_id}:missing_pricing")
                continue
            price_usd = pricing_obj.get("price_usd")
            price_is_zero = (
                not isinstance(price_usd, bool)
                and isinstance(price_usd, (int, float))
                and price_usd == 0
            )
            if pricing_obj.get("mode") != "free":
                public_violations.append(f"{item_id}:pricing.mode={pricing_obj.get('mode')!r}")
            elif not price_is_zero:
                public_violations.append(f"{item_id}:pricing.price_usd={price_usd!r}")
            elif "checkout_url" in pricing_obj:
                public_violations.append(f"{item_id}:pricing.checkout_url_present")
        if public_violations:
            raise ValueError(
                f"Refusing --sync-fallbacks: non-public, gated, or paid items are disallowed in public fallback catalogs ({public_violations}; 0 bytes written)"
            )

    # Deterministic ordering: packs first (Track A then Track B), then registry alphabetically
    track_order = {"enterprise-sop": 0, "technical-verification": 1, "formal-spec": 2}
    catalog_items.sort(key=lambda i: (track_order.get(i["track"], 9), i["id"]))

    # Prepare output directories
    badge_dir = out_root / "badge"
    receipts_dir = out_root / "receipts"
    well_known_dir = out_root / ".well-known"
    public_packs_dir = out_root / "packs"
    for d in (out_root, badge_dir, receipts_dir, well_known_dir, public_packs_dir):
        if _is_link_or_junction(d):
            raise ValueError(f"Refusing to write catalog output through symlink or junction: {d}")
        d.mkdir(parents=True, exist_ok=True)

    # Write per-item SVG badges, Verification Receipts, and free public pack assets
    exported_public_slugs: set[str] = set()
    for item in catalog_items:
        slug = item["id"]
        _write_text_guarded(badge_dir / f"{slug}.svg", render_badge_svg(item))

        receipt = {
            "schema_version": "1.0",
            "id": slug,
            "kind": item["kind"],
            "track": item["track"],
            "version": item["version"],
            "title": item["title"],
            "bundle_sha256": item["bundle_sha256"],
            "commit_sha": (item.get("repository") or {}).get("commit_sha"),
            "repository_url": (item.get("repository") or {}).get("url"),
            "permissions": item["permissions"],
            "verification": item["verification"],
            "external_refs": item.get("external_refs"),
            "badge_url": f"{base_url}/badge/{slug}.svg",
        }
        ver_obj = item.get("verification") or {}
        if item["kind"] == "registry":
            for anchor_key in OIDC_ANCHOR_FIELDS:
                anchor_val = ver_obj.get(anchor_key)
                if isinstance(anchor_val, str) and anchor_val:
                    receipt[anchor_key] = anchor_val
        elif any(anchor_key in ver_obj for anchor_key in OIDC_ANCHOR_FIELDS):
            raise ValueError(
                f"Refusing to emit receipt for pack {slug!r} carrying disallowed OIDC anchor field(s)"
            )
        _write_text_guarded(
            receipts_dir / f"{slug}.json",
            json.dumps(receipt, indent=2, ensure_ascii=False) + "\n",
        )

        # Export ALL canonical bundle_sha256 files for non-gated free packs (including examples/)
        if slug in pack_sources and not item["payload"]["gated"]:
            src = pack_sources[slug]
            dst = public_packs_dir / slug
            _safe_remove_path(dst)
            dst.mkdir(parents=True, exist_ok=True)
            _, included_files = compute_bundle_sha256(src)
            for rel_posix in included_files:
                src_file = src / rel_posix
                if _is_link_or_junction(src_file):
                    raise ValueError(f"Symlink or junction rejected in pack export: {src_file}")
                dst_file = dst / rel_posix
                dst_file.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src_file, dst_file, follow_symlinks=False)
            exported_sha, _ = compute_bundle_sha256(dst)
            if exported_sha != item["bundle_sha256"]:
                raise RuntimeError(
                    f"Exported static pack {slug!r} failed Fail-Closed SHA-256 verification: "
                    f"expected {item['bundle_sha256']}, got {exported_sha}"
                )
            exported_public_slugs.add(slug)
        elif slug in pack_sources and item["payload"]["gated"]:
            # Ensure no stale public directory exists for gated packs
            stale_dst = public_packs_dir / slug
            _safe_remove_path(stale_dst)

    # Prune any stale/removed/flipped directories or files left under out_root/packs/
    for existing in sorted(public_packs_dir.iterdir()):
        if existing.name not in exported_public_slugs:
            _safe_remove_path(existing)

    counts = {
        "total": len(catalog_items),
        "registry": sum(1 for i in catalog_items if i["kind"] == "registry"),
        "library": sum(1 for i in catalog_items if i["kind"] == "pack"),
        "formal_spec": sum(1 for i in catalog_items if i["track"] == "formal-spec"),
        "enterprise_sop": sum(1 for i in catalog_items if i["track"] == "enterprise-sop"),
        "technical_verification": sum(
            1 for i in catalog_items if i["track"] == "technical-verification"
        ),
    }

    catalog_doc: dict[str, Any] = {
        "schema_version": "1.0",
        "generated_at": now_iso,
        "engine_version": ENGINE_VERSION,
        "base_url": base_url,
        "gate_url": gate_url,
        "counts": counts,
        "items": catalog_items,
    }
    if validated_seq is not None:
        catalog_doc["catalog_seq"] = validated_seq
    catalog_text = json.dumps(catalog_doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    catalog_raw_bytes = catalog_text.replace("\r\n", "\n").encode("utf-8")
    catalog_path = out_root / "catalog.json"
    _write_text_guarded(catalog_path, catalog_text)
    catalog_sha256 = hashlib.sha256(catalog_raw_bytes).hexdigest()

    sig_path = out_root / "catalog.json.sig"
    sig_envelope: dict[str, Any] | None = None
    if signing_seed is not None:
        sig_envelope = sign_catalog_bytes(
            catalog_raw_bytes,
            signing_seed,
            signed_at=now_iso,
            catalog_seq=validated_seq,
        )
        _write_text_guarded(
            sig_path,
            json.dumps(sig_envelope, indent=2, ensure_ascii=False) + "\n",
        )
    elif sig_path.exists() or _is_link_or_junction(sig_path):
        _safe_remove_path(sig_path)

    _write_text_guarded(
        out_root / "llms.txt",
        _render_llms_txt(catalog_items, base_url, now_iso),
    )

    _write_text_guarded(
        out_root / "sitemap.xml",
        _render_sitemap_xml(catalog_items, base_url, now_iso),
    )

    well_known_endpoints: dict[str, str] = {
        "catalog": f"{base_url}/catalog.json",
        "llms_txt": f"{base_url}/llms.txt",
        "sitemap": f"{base_url}/sitemap.xml",
        "badge_template": f"{base_url}/badge/{{slug}}.svg",
        "receipt_template": f"{base_url}/receipts/{{slug}}.json",
        "public_pack_template": f"{base_url}/packs/{{slug}}/",
        "license_gate": gate_url,
    }
    if sig_envelope is not None:
        well_known_endpoints["catalog_signature"] = f"{base_url}/catalog.json.sig"

    well_known: dict[str, Any] = {
        "name": "VeriCrate",
        "version": "1.0",
        "engine_version": ENGINE_VERSION,
        "generated_at": now_iso,
        "base_url": base_url,
        "endpoints": well_known_endpoints,
        "supported_targets": ["claude", "cursor", "codex", "antigravity", "mcp", "lean4"],
        "counts": counts,
    }
    if sig_envelope is not None:
        well_known_signing: dict[str, Any] = {
            "algorithm": "ed25519",
            "key_id": sig_envelope["key_id"],
            "public_key": sig_envelope["public_key"],
            "catalog_sha256": catalog_sha256,
        }
        if validated_seq is not None:
            well_known_signing["catalog_seq"] = validated_seq
        well_known["catalog_signing"] = well_known_signing
    _write_text_guarded(
        well_known_dir / "vericrate.json",
        json.dumps(well_known, indent=2, ensure_ascii=False) + "\n",
    )

    result: dict[str, Any] = {
        "ok": True,
        "generated_at": now_iso,
        "engine_version": ENGINE_VERSION,
        "out_dir": str(out_root),
        "catalog_sha256": catalog_sha256,
        "counts": counts,
    }
    if fallback_targets is not None:
        _sync_fallback_files_atomic(
            fallback_targets,
            catalog_raw_bytes,
            expected_sha256=catalog_sha256,
        )
        result["synced_fallbacks"] = [str(fallback_targets[0]), str(fallback_targets[1])]
        result["fallback_sha256"] = catalog_sha256
    if validated_seq is not None:
        result["catalog_seq"] = validated_seq
    if sig_envelope is not None:
        result["signed"] = True
        result["catalog_sig_path"] = str(sig_path)
        result["key_id"] = sig_envelope["key_id"]
        result["public_key"] = sig_envelope["public_key"]
    return result
