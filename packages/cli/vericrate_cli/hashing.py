"""Deterministic cross-platform SHA-256 content pinning for VeriCrate bundles."""

from __future__ import annotations

import copy
import hashlib
import json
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

TEXT_FILENAMES = {"lean-toolchain"}

MANIFEST_NAMES = {"vericrate.json", "pack.json"}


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
    text = json.dumps(cloned, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return text.encode("utf-8")


def compute_bundle_sha256(pack_dir: Path) -> tuple[str, list[str]]:
    """Compute a deterministic SHA-256 digest over all normalized pack files."""
    pack_dir = pack_dir.resolve()
    if not pack_dir.is_dir():
        raise FileNotFoundError(f"Pack directory does not exist: {pack_dir}")

    rel_files: list[tuple[str, Path]] = []
    for path in pack_dir.rglob("*"):
        if not path.is_file():
            continue
        rel = path.relative_to(pack_dir)
        if any(part in IGNORED_DIRS for part in rel.parts):
            continue
        if path.name in IGNORED_FILES or path.suffix in (".pyc", ".pyo"):
            continue
        rel_files.append((rel.as_posix(), path))

    rel_files.sort(key=lambda pair: pair[0])

    hasher = hashlib.sha256()
    included: list[str] = []
    for rel_posix, full_path in rel_files:
        included.append(rel_posix)
        if "/" not in rel_posix and full_path.name in MANIFEST_NAMES:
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


def compute_record_sha256(record: dict[str, Any]) -> str:
    """Compute a deterministic SHA-256 digest for a single /registry JSON record."""
    return hashlib.sha256(canonical_manifest_for_hash(record)).hexdigest()
