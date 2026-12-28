"""Deterministic cross-platform SHA-256 content pinning for VeriCrate bundles."""

from __future__ import annotations

import copy
import hashlib
import json
import os
import stat
from pathlib import Path
from typing import Any

IGNORED_DIRS = {
    ".git",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "node_modules",
    ".venv",
    "venv",
}

IGNORED_FILES = {".DS_Store", "Thumbs.db", "desktop.ini"}

TEXT_EXTENSIONS = {
    ".md",
    ".txt",
    ".json",
    ".yaml",
    ".yml",
    ".py",
    ".lean",
    ".toml",
    ".mdc",
    ".svg",
    ".xml",
    ".csv",
    ".tsv",
}

TEXT_FILENAMES = {"lean-toolchain", "LICENSE"}

CANONICAL_PACK_MANIFEST = "vericrate.json"
LEGACY_PACK_MANIFEST_NAMES = frozenset({"pack.json", "pack.yaml", "pack.yml"})
MANIFEST_NAMES = {CANONICAL_PACK_MANIFEST}


def resolve_pack_manifest_path(pack_dir: Path) -> Path:
    """Resolve exact-case `vericrate.json` in `pack_dir`, failing closed on legacy or wrong-case manifests."""
    exact_present = False
    wrong_case: list[str] = []
    legacy_found: list[str] = []
    with os.scandir(pack_dir) as it:
        for entry in sorted(it, key=lambda e: e.name):
            low = entry.name.lower()
            if entry.name == CANONICAL_PACK_MANIFEST:
                if entry.is_file(follow_symlinks=False):
                    exact_present = True
            elif low == CANONICAL_PACK_MANIFEST:
                wrong_case.append(entry.name)
            elif low in LEGACY_PACK_MANIFEST_NAMES:
                legacy_found.append(entry.name)
    if legacy_found:
        raise ValueError(
            f"Legacy manifest {legacy_found[0]!r} is unsupported in {pack_dir}; "
            f"use canonical {CANONICAL_PACK_MANIFEST!r} only"
        )
    if wrong_case:
        raise ValueError(
            f"Manifest filename must be exact-case {CANONICAL_PACK_MANIFEST!r}, found {wrong_case[0]!r}"
        )
    if not exact_present:
        raise FileNotFoundError(f"No {CANONICAL_PACK_MANIFEST} found in {pack_dir}")
    return pack_dir / CANONICAL_PACK_MANIFEST


def _is_link_or_junction(path: Path) -> bool:
    """Return True iff `path` is a symlink or Windows NTFS junction/reparse point."""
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


def canonical_manifest_for_hash(manifest: dict[str, Any]) -> bytes:
    """Strip self-referential seal metadata before hashing so sealing is idempotent."""
    cloned = copy.deepcopy(manifest)
    cloned.pop("bundle_sha256", None)
    ver = cloned.get("verification")
    if isinstance(ver, dict):
        ver.pop("verified_at", None)
        ver.pop("engine_version", None)
        ver.pop("receipt_path", None)
        ver.pop("badge_path", None)
    text = json.dumps(cloned, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False)
    return text.encode("utf-8")


def compute_bundle_sha256_with_overrides(
    pack_dir: Path,
    *,
    text_overrides: dict[str, str] | None = None,
    exclude_files: set[str] | None = None,
) -> tuple[str, list[str]]:
    """Compute a deterministic SHA-256 digest over all normalized pack files with optional overrides."""
    pack_dir = pack_dir.resolve()
    if not pack_dir.is_dir():
        raise FileNotFoundError(f"Pack directory does not exist: {pack_dir}")

    overrides = text_overrides or {}
    excluded = exclude_files or set()

    rel_files: list[tuple[str, Path]] = []
    for path in pack_dir.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(pack_dir)
        if any(part in IGNORED_DIRS for part in rel.parts[:-1]):
            continue
        if path.name in IGNORED_FILES or path.name.endswith((".pyc", ".pyo")):
            continue
        rel_posix = rel.as_posix()
        if rel_posix in excluded:
            continue
        rel_files.append((rel_posix, path))

    rel_files.sort(key=lambda pair: pair[0])

    hasher = hashlib.sha256()
    included: list[str] = []
    for rel_posix, full_path in rel_files:
        included.append(rel_posix)
        if rel_posix in overrides:
            normalized = overrides[rel_posix].replace("\r\n", "\n").replace("\r", "\n")
            payload = normalized.encode("utf-8")
        elif "/" not in rel_posix and full_path.name in MANIFEST_NAMES:
            raw_manifest = json.loads(full_path.read_text(encoding="utf-8-sig"))
            payload = canonical_manifest_for_hash(raw_manifest)
        elif (
            full_path.suffix.lower() in TEXT_EXTENSIONS
            or full_path.name in TEXT_FILENAMES
        ):
            text = full_path.read_text(encoding="utf-8-sig")
            normalized = text.replace("\r\n", "\n").replace("\r", "\n")
            payload = normalized.encode("utf-8")
        else:
            payload = full_path.read_bytes()

        header = f"FILE:{rel_posix}\nSIZE:{len(payload)}\n".encode("utf-8")
        hasher.update(header)
        hasher.update(payload)
        hasher.update(b"\n")

    return hasher.hexdigest(), included


def compute_bundle_sha256(pack_dir: Path) -> tuple[str, list[str]]:
    """Compute a deterministic SHA-256 digest over all normalized pack files."""
    return compute_bundle_sha256_with_overrides(pack_dir)


def compute_record_sha256(record: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 digest for a single /registry JSON record."""
    return hashlib.sha256(canonical_manifest_for_hash(record)).hexdigest()
