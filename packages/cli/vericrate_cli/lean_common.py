"""Shared path-safety, Unicode, identifier, and axiom constants for VeriCrate Lean checkers."""

from __future__ import annotations

import re
import unicodedata
from pathlib import Path

IGNORED_LEAN_DIRS: frozenset[str] = frozenset({".lake", ".git", "build", "node_modules"})

ALLOWED_STANDARD_AXIOMS: frozenset[str] = frozenset(
    {"propext", "Classical.choice", "Quot.sound"}
)

WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")

LEAN_IDENT_SEGMENT = r"[^\W\d][\w'!?]*"
LEAN_IDENT_PATTERN = rf"{LEAN_IDENT_SEGMENT}(?:\.{LEAN_IDENT_SEGMENT})*"
LEAN_IDENT_FULL_RE = re.compile(rf"^{LEAN_IDENT_PATTERN}$")
LAKE_NAME_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_-]*$")

HIDDEN_UNICODE_RANGES: tuple[tuple[int, int], ...] = (
    (0x202A, 0x202E),  # Bidi embedding/override
    (0x2066, 0x2069),  # Bidi isolate
    (0x200B, 0x200F),  # Zero-width / directional marks
    (0x2060, 0x2064),  # Word joiner / invisible operators
    (0xFE00, 0xFE0F),  # Variation Selectors
    (0xE0000, 0xE007F),  # Unicode Tag Block
    (0xE0100, 0xE01EF),  # Variation Selectors Supplement
)
HIDDEN_UNICODE_SINGLES: frozenset[int] = frozenset({0x061C, 0x180E, 0xFEFF})


def is_variation_selector(ch: str) -> bool:
    cp = ord(ch)
    return (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF)


def has_disallowed_control_or_vs(text: str) -> bool:
    return any(unicodedata.category(ch)[0] == "C" or is_variation_selector(ch) for ch in text)


def find_hidden_or_control_char(
    text: str,
    *,
    allow_whitespace: bool = True,
    allow_leading_bom: bool = True,
) -> tuple[int, int] | None:
    """Return `(1-based line, codepoint)` for the first disallowed Unicode/control char, or None."""
    for idx, ch in enumerate(text):
        cp = ord(ch)
        if allow_leading_bom and cp == 0xFEFF and idx == 0:
            continue
        if allow_whitespace and ch in ("\n", "\r", "\t"):
            continue
        if (
            cp in HIDDEN_UNICODE_SINGLES
            or unicodedata.category(ch)[0] == "C"
            or any(lo <= cp <= hi for lo, hi in HIDDEN_UNICODE_RANGES)
        ):
            return text.count("\n", 0, idx) + 1, cp
    return None


def is_within_root(path: Path, root: Path) -> bool:
    """Return True iff `path` and every intermediate symlink inside `root` resolve within `root`."""
    try:
        resolved_root = root.resolve(strict=False)
        resolved_loose = path.resolve(strict=False)
    except (OSError, RuntimeError):
        return False
    if not resolved_loose.is_relative_to(resolved_root):
        return False

    try:
        cur = path
        while True:
            if cur.is_symlink():
                try:
                    cur_target = cur.resolve(strict=True)
                except (OSError, RuntimeError):
                    return False
                if not cur_target.is_relative_to(resolved_root):
                    return False
            if (
                cur == root
                or cur == resolved_root
                or cur.parent == cur
                or (
                    not cur.is_symlink()
                    and ".." not in cur.parts
                    and cur.resolve(strict=False) == resolved_root
                )
            ):
                break
            cur = cur.parent
    except (OSError, RuntimeError):
        return False

    try:
        resolved_strict = path.resolve(strict=True)
    except FileNotFoundError:
        return True
    except (OSError, RuntimeError):
        return False
    return resolved_strict.is_relative_to(resolved_root)


def is_scripts_module_name(mod_name: str) -> bool:
    cleaned = ".".join(part.strip("«»") for part in mod_name.strip().split("."))
    return bool(cleaned) and cleaned.split(".", 1)[0].lower() == "scripts"


def is_scripts_rel_path(rel_path: Path) -> bool:
    return bool(rel_path.parts) and rel_path.parts[0].lower() == "scripts"
