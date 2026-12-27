"""Offline stdlib governance auditor for VeriCrate public open-core.

Zero network access, fast (<2s), never executes test suites or pack self-tests
(avoids CPU contention by using unittest discovery `countTestCases()` and static
line-anchored `test(` counting on `tests/test_*.mjs`).

Checks run in one command:
  1. `AGENTS.md` (warn 18 KB / fail 22 KB) & `ROADMAP.md` (warn 20 KB / fail 30 KB) byte budgets
  2. 6-file / 7-field release version & MCP identity parity
  3. `schemas/` byte parity & strict UTF-8 (no BOM) JSON validation
  4. `packages/mcp/catalog.fallback.json` static semantic parity (in-process, zero subprocesses)
  5. Open-core `docs/` allowlist & migrated-doc boundary (`CANONICALIZATION.md` only in public `docs/`)
  6. Antigravity partner plugin (`plugins/vericrate/`) strict manifest, bridge-skill & MCP byte-parity gate
  7. Static test discovery & cross-doc test-count consistency across `ROADMAP.md` & `README.md` (`--strict-docs`)
  8. Git `user.email`, `.agents/local/` ignore/untracked hygiene & sensitive tracked-file check
  9. Runtime `.agents/local/blocklist.json` scan (never echoes raw terms)
 10. Runtime `.agents/local/milestones.json` due-date reminder check (`WARN`-only when due; skipped when absent)
 11. `tmp/` size warning (+ opt-in `--prune-tmp`, symlink/junction safe)
 12. Optional `--verify-archives <dir>` 4-archive release hygiene check (1:1 with `release.yml`,
     eliminating inline `.env` literals in shell commands)
 13. Optional `--check-launch-kit <path>` X 280-char `t.co` weighted limit check
 14. Standalone `--check-devto-draft <path>` fail-closed DEV.to outbound draft public open-core gate
"""

from __future__ import annotations

import argparse
import fnmatch
import importlib
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
import time
import tomllib
import unittest
import xml.etree.ElementTree as ET
import zipfile
from datetime import date, datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Any

EXPECTED_GIT_EMAIL = "362097895+kpcpark@users.noreply.github.com"

AGENTS_WARN_BYTES = 18 * 1024
AGENTS_FAIL_BYTES = 22 * 1024
ROADMAP_WARN_BYTES = 20 * 1024
ROADMAP_FAIL_BYTES = 30 * 1024
DEFAULT_TMP_WARN_MB = 10.0
MAX_ARCHIVE_MEMBER_BYTES = 10 * 1024 * 1024  # 10 MiB decompression cap per checked member
MAX_ARCHIVE_TOTAL_BYTES = 50 * 1024 * 1024   # 50 MiB cumulative uncompressed wheel cap
MAX_DEVTO_DRAFT_BYTES = 512 * 1024           # 512 KiB cap for DEV.to drafts & local blocklist
_WIN_LINK_REPARSE_TAGS = frozenset(
    tag
    for tag in (
        getattr(stat, "IO_REPARSE_TAG_SYMLINK", 0),
        getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0),
    )
    if tag
)

DEFAULT_BASE_URL = "https://vericrate.dev"
DEFAULT_GATE_URL = "https://gate.vericrate.dev"

ALLOWED_ENV_TEMPLATES = frozenset({".env.example", ".env.sample", ".env.template"})
REQUIRED_CLI_SCHEMAS = ("verified-item.schema.json", "tier0-prompt-injection-rules.json")
ALLOWED_PUBLIC_DOCS = frozenset({"CANONICALIZATION.md"})
MIGRATED_PRIVATE_DOC_PATHS = (
    "docs/LAUNCH_KIT.md",
    "docs/PHASE0_BLUEPRINT.md",
    "docs/PHASE1A_DISTRIBUTION.md",
    "docs/PHASE1B_MONETIZATION.md",
)
FORBIDDEN_PRIVATE_DOC_GLOBS = (
    "LAUNCH_KIT*",
    "PHASE*_BLUEPRINT*",
    "PHASE*_DISTRIBUTION*",
    "PHASE1B_MONETIZATION*",
)
VALID_MILESTONE_STATUSES = frozenset({"pending", "awaiting_launch_date", "done", "dismissed"})
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

ANTIGRAVITY_PLUGIN_REL = "plugins/vericrate"
ANTIGRAVITY_PLUGIN_ALLOWED_KEYS = frozenset(
    {
        "$schema",
        "name",
        "displayName",
        "description",
        "version",
        "disabled",
        "logo",
        "suggestedPrompts",
        "skills",
        "author",
        "homepage",
        "repository",
        "license",
        "keywords",
        "extensions",
    }
)
ANTIGRAVITY_PLUGIN_KEBAB_RE = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
ANTIGRAVITY_SEMVER_RE = re.compile(r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?$")
ANTIGRAVITY_LOGO_EXTS = frozenset({".svg", ".png", ".jpg", ".jpeg", ".webp"})
ANTIGRAVITY_FORBIDDEN_DISPLAY_PREFIXES = ("antigravity", "gemini", "claude", "cursor")
ANTIGRAVITY_FORBIDDEN_DISPLAY_SUFFIXES = ("plugin", "mcp")
ANTIGRAVITY_PLUGIN_ROOT_VAR = "${PLUGIN_ROOT}"
ANTIGRAVITY_PLUGIN_DATA_VAR = "${PLUGIN_DATA}"
ANTIGRAVITY_PLUGIN_SCHEMA_URL = "https://antigravity.google/schemas/v1/plugin.json"
ANTIGRAVITY_OFFICIAL_CATALOG_URLS = frozenset(
    {
        "https://vericrate.dev/catalog.json",
        "https://vericrate.pages.dev/catalog.json",
    }
)
ANTIGRAVITY_HIDDEN_UNICODE_RANGES = (
    (0x202A, 0x202E),  # Bidi embedding / override
    (0x2066, 0x2069),  # Bidi isolates
    (0x200B, 0x200F),  # Zero-width / LRM / RLM
    (0x2060, 0x2064),  # Word joiner / invisible math
    (0xE0000, 0xE007F),  # Unicode Tag Block
    (0xFE00, 0xFE0F),  # Variation Selectors
    (0xE0100, 0xE01EF),  # Variation Selectors Supplement
)
ANTIGRAVITY_HIDDEN_UNICODE_SINGLES = frozenset({0x061C, 0x180E, 0xFEFF})
ANTIGRAVITY_FORBIDDEN_SVG_TAGS = frozenset(
    {"script", "foreignobject", "image", "iframe", "object", "embed", "style", "use", "a", "feimage"}
)

URL_RE = re.compile(r"https?://\S+")
TRAILING_URL_PUNCT_RE = re.compile(r"[.,:;!?)\]}'\"`]+$")
NODE_TEST_CALL_RE = re.compile(r"^\s*test\s*\(", re.MULTILINE)
NODE_TEST_MODIFIER_RE = re.compile(r"^\s*test\.(skip|only|todo)\s*\(", re.MULTILINE)

# Cross-doc test-count claim patterns across public ROADMAP.md & README.md
DOC_TOTAL_PATTERNS = (
    re.compile(r"(?:\*\*|`)?(\d+)(?:\*\*|`)?\s+automated\s+open-core\s+tests\b"),
)
DOC_PYTHON_PATTERNS = (
    re.compile(r"(?:\*\*|`)?(\d+)(?:\*\*|`)?\s+Python(?:\s+tests|\s+including|\s*\+)"),
)
DOC_NODE_PATTERNS = (
    re.compile(r"(?:\*\*|`)?(\d+)(?:\*\*|`)?\s+Node\b"),
)
DOC_GUARD_PATTERNS = (
    re.compile(r"(?:\*\*|`)?(\d+)(?:\*\*|`)?\s+workspace\s+guard(?:\s+tests)?\b"),
)
DOC_MCP_PATTERNS = (
    re.compile(r"(?:\*\*|`)?(\d+)(?:\*\*|`)?\s+MCP\s+server\s+tests\b"),
)

# Standalone DEV.to outbound draft public open-core gate patterns
DEVTO_LOCAL_PATH_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Windows user path", re.compile(r"(?i)(?<![A-Za-z0-9_])[a-z]:[\\/]+users[\\/]")),
    ("file:// URI", re.compile(r"(?i)\bfile://")),
    ("Unix home/Users path", re.compile(r"(?<![A-Za-z0-9._-])/(?:Users|home)/")),
)
DEVTO_EMAIL_RE = re.compile(
    r"(?<![A-Za-z0-9._%+-])"
    r"([A-Za-z0-9._%+-]{1,64})@"
    r"([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*"
    r"\.[A-Za-z]{2,63})\b"
)
DEVTO_SEMVER_DOMAIN_RE = re.compile(r"^v?\d+(?:\.\d+)+-[0-9A-Za-z.-]+$", re.IGNORECASE)
DEVTO_ALLOWED_EMAIL_DOMAINS = frozenset({"users.noreply.github.com"})
DEVTO_CREDENTIAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GitHub classic token (ghp_)", re.compile(r"(?<![A-Za-z0-9_])ghp_[A-Za-z0-9]{4,}")),
    ("GitHub fine-grained token (github_pat_)", re.compile(r"(?<![A-Za-z0-9_])github_pat_[A-Za-z0-9_]{4,}")),
    ("npm access token (npm_)", re.compile(r"(?<![A-Za-z0-9_])npm_[A-Za-z0-9]{12,}\b")),
    (
        "PyPI API token (pypi-)",
        re.compile(r"(?<![A-Za-z0-9_-])pypi-(?:AgE[A-Za-z0-9_-]*|[A-Za-z0-9]{12,}[A-Za-z0-9_-]*)"),
    ),
    ("Polar API token (polar_oat_)", re.compile(r"(?<![A-Za-z0-9_])polar_oat_")),
    ("Polar webhook secret (polar_whs_)", re.compile(r"(?<![A-Za-z0-9_])polar_whs_")),
    ("Webhook secret (whsec_)", re.compile(r"(?<![A-Za-z0-9_])whsec_[A-Za-z0-9+/=_-]{12,}")),
    (
        "VeriCrate signed license token (vc1.)",
        re.compile(r"(?<![A-Za-z0-9_.-])vc1\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,}"),
    ),
    ("OpenAI project key (sk-proj-)", re.compile(r"(?<![A-Za-z0-9_-])sk-proj-[A-Za-z0-9_-]{4,}")),
    ("Anthropic API key (sk-ant-)", re.compile(r"(?<![A-Za-z0-9_-])sk-ant-[A-Za-z0-9_-]{4,}")),
    ("Google API key (AIza)", re.compile(r"(?<![A-Za-z0-9_-])AIza[0-9A-Za-z_-]{12,}")),
    ("PEM / uppercase PRIVATE KEY", re.compile(r"\bPRIVATE KEY\b")),
)
DEVTO_NONPUBLIC_TERM_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("polar.sh / buy.polar.sh", re.compile(r"(?i)\b(?:buy\.)?polar\.sh\b")),
    ("paddle.com", re.compile(r"(?i)\bpaddle\.com\b")),
    ("lemonsqueezy.com", re.compile(r"(?i)\blemonsqueezy\.com\b")),
    ("paid pack", re.compile(r"(?i)\bpaid[\s-]+packs?\b")),
    ("mor-paid", re.compile(r"(?i)(?<![A-Za-z0-9_])mor-paid(?![A-Za-z0-9_])")),
    ("checkout_url", re.compile(r"(?i)\bcheckout_url\b")),
    ("gate.vericrate.dev", re.compile(r"(?i)\bgate\.vericrate\.dev\b")),
    ("vericrate-gate", re.compile(r"(?i)(?<![A-Za-z0-9_])vericrate-gate(?![A-Za-z0-9_])")),
    ("license gate", re.compile(r"(?i)\blicense[\s-]+gates?\b")),
    ("--license-token", re.compile(r"(?i)(?<![A-Za-z0-9_-])--license-token(?![A-Za-z0-9_-])")),
    ("VERICRATE_LICENSE_TOKEN", re.compile(r"(?i)\bVERICRATE_LICENSE_TOKEN\b")),
    ("bundle licensing", re.compile(r"(?i)\bbundle[\s-]+licensing\b")),
    ("private hosting", re.compile(r"(?i)\bprivate[\s-]+hosting\b")),
    ("private ops", re.compile(r"(?i)\bprivate[\s-]+ops\b")),
    ("LAUNCH_KIT", re.compile(r"(?i)\bLAUNCH_KIT\b")),
    ("PHASE0_BLUEPRINT", re.compile(r"(?i)\bPHASE0_BLUEPRINT\b")),
    ("PHASE1A_DISTRIBUTION", re.compile(r"(?i)\bPHASE1A_DISTRIBUTION\b")),
    ("PHASE1B_MONETIZATION", re.compile(r"(?i)\bPHASE1B_MONETIZATION\b")),
    (
        ".agents/",
        re.compile(
            r"(?i)(?<![A-Za-z0-9_])\.agents[/\\]"
            r"(?!skills[/\\](?:<slug>|(?!vc-)[a-z0-9][a-z0-9-]{0,63})"
            r"(?:"
            r"[/\\](?:SKILL\.md|verify\.py|manifest\.json|examples"
            r"(?:[/\\][a-z0-9][a-z0-9_-]*){0,2}"
            r"(?:[/\\](?:(?!latest\.json(?![a-z0-9_-]))(?![a-z0-9_.-]*-bundle\.json(?![a-z0-9_-]))"
            r"[a-z0-9][a-z0-9_-]*(?:\.[a-z0-9_-]+)*\.(?:md|txt|json|yaml|yml|mdc|csv|tsv|lean|toml|py)"
            r"|[a-z0-9][a-z0-9_-]*))?"
            r")(?![A-Za-z0-9_/\\-]|\.[A-Za-z0-9_./\\-])"
            r"|[/\\](?:examples(?:[/\\][a-z0-9][a-z0-9_-]*){0,2}[/\\])?(?![A-Za-z0-9_./\\-])"
            r"|(?![A-Za-z0-9_/\\-]|\.[A-Za-z0-9_./\\-])"
            r"))"
        ),
    ),
    ("vc-sentinel", re.compile(r"(?i)(?<![A-Za-z0-9_])vc-sentinel(?![A-Za-z0-9_])")),
    ("vc-verifier", re.compile(r"(?i)(?<![A-Za-z0-9_])vc-verifier(?![A-Za-z0-9_])")),
    ("vc-ops-check", re.compile(r"(?i)(?<![A-Za-z0-9_])vc-ops-check(?![A-Za-z0-9_])")),
    ("vc-release-sync", re.compile(r"(?i)(?<![A-Za-z0-9_])vc-release-sync(?![A-Za-z0-9_])")),
    ("vericrate_guard", re.compile(r"(?i)\bvericrate_guard\b")),
    ("browser_sandbox", re.compile(r"(?i)\bbrowser_sandbox\b")),
    ("/scratch/", re.compile(r"(?i)[/\\]scratch[/\\]")),
)
DEVTO_OPEN_FENCE_RE = re.compile(r"^[ ]{0,3}(`{3,}|~{3,})(.*)$")


def _configure_stdio() -> None:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    if hasattr(sys.stderr, "reconfigure"):
        try:
            sys.stderr.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def _ensure_cli_on_path() -> None:
    cli_path = str((Path(__file__).resolve().parent.parent / "packages" / "cli").resolve())
    if cli_path not in sys.path:
        sys.path.insert(0, cli_path)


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


def _is_ancestor_link_or_junction(path: Path) -> bool:
    """Check symlink/NTFS junction specifically so non-link Windows cloud reparse points do not false-fail."""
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
    if _WIN_LINK_REPARSE_TAGS:
        try:
            st = os.lstat(path)
            if getattr(st, "st_reparse_tag", 0) in _WIN_LINK_REPARSE_TAGS:
                return True
        except OSError:
            return False
    return False


def _make_check(name: str, status: str, summary: str, details: dict[str, Any] | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"name": name, "status": status, "summary": summary}
    if details is not None:
        out["details"] = details
    return out


# ---------------------------------------------------------------------------
# 1. AGENTS.md & ROADMAP.md byte budgets
# ---------------------------------------------------------------------------
def check_doc_byte_budgets(repo_root: Path) -> dict[str, Any]:
    specs = [
        ("AGENTS.md", AGENTS_WARN_BYTES, AGENTS_FAIL_BYTES),
        ("ROADMAP.md", ROADMAP_WARN_BYTES, ROADMAP_FAIL_BYTES),
    ]
    status = "PASS"
    files_info: dict[str, Any] = {}
    notes: list[str] = []

    for rel, warn_b, fail_b in specs:
        p = repo_root / rel
        if not p.is_file() or _is_link_or_junction(p):
            status = "FAIL"
            files_info[rel] = {"exists": False, "status": "FAIL"}
            notes.append(f"{rel}: missing or symlink")
            continue
        size = p.stat().st_size
        kb = round(size / 1024.0, 2)
        if size > fail_b:
            f_status = "FAIL"
            status = "FAIL"
        elif size > warn_b:
            f_status = "WARN"
            if status != "FAIL":
                status = "WARN"
        else:
            f_status = "PASS"
        files_info[rel] = {
            "bytes": size,
            "kb": kb,
            "warn_bytes": warn_b,
            "fail_bytes": fail_b,
            "status": f_status,
        }
        notes.append(f"{rel}={size}B ({kb:.2f}KB) [{f_status}]")

    return _make_check("doc_byte_budgets", status, "; ".join(notes), {"files": files_info})


# ---------------------------------------------------------------------------
# 2. 6-file / 7-field version & MCP identity parity
# ---------------------------------------------------------------------------
def read_manifest_versions(repo_root: Path) -> tuple[dict[str, str], dict[str, Any], list[str]]:
    versions: dict[str, str] = {}
    identity: dict[str, Any] = {}
    errors: list[str] = []

    def _read_utf8(rel: str) -> str | None:
        p = repo_root / rel
        if not p.is_file() or _is_link_or_junction(p):
            errors.append(f"{rel}: missing or symlink")
            return None
        try:
            return p.read_text(encoding="utf-8-sig")
        except Exception as exc:
            errors.append(f"{rel}: read error ({exc})")
            return None

    def _accept_version(key: str, val: Any) -> None:
        if isinstance(val, str) and val and val.strip() == val:
            versions[key] = val
        else:
            errors.append(f"{key}: invalid or whitespace-padded version {val!r}")

    py_text = _read_utf8("packages/cli/pyproject.toml")
    if py_text is not None:
        try:
            _accept_version("packages/cli/pyproject.toml", tomllib.loads(py_text)["project"]["version"])
        except Exception as exc:
            errors.append(f"packages/cli/pyproject.toml: parse error ({exc})")

    init_text = _read_utf8("packages/cli/vericrate_cli/__init__.py")
    if init_text is not None:
        m = re.search(r'__version__\s*=\s*"([^"]+)"', init_text)
        if m:
            _accept_version("packages/cli/vericrate_cli/__init__.py", m.group(1))
        else:
            errors.append("packages/cli/vericrate_cli/__init__.py: missing __version__")

    cli_pkg_text = _read_utf8("packages/cli/package.json")
    if cli_pkg_text is not None:
        try:
            _accept_version("packages/cli/package.json", json.loads(cli_pkg_text).get("version"))
        except Exception as exc:
            errors.append(f"packages/cli/package.json: parse error ({exc})")

    mcp_pkg: dict[str, Any] | None = None
    mcp_pkg_text = _read_utf8("packages/mcp/package.json")
    if mcp_pkg_text is not None:
        try:
            mcp_pkg = json.loads(mcp_pkg_text)
            _accept_version("packages/mcp/package.json", mcp_pkg.get("version"))
        except Exception as exc:
            errors.append(f"packages/mcp/package.json: parse error ({exc})")

    srv_mjs_text = _read_utf8("packages/mcp/server.mjs")
    if srv_mjs_text is not None:
        m_srv = re.search(
            r'export\s+const\s+SERVER_INFO\s*=\s*\{[^}]*\bversion\s*:\s*"([^"]+)"',
            srv_mjs_text,
            flags=re.DOTALL,
        )
        if m_srv:
            _accept_version("packages/mcp/server.mjs", m_srv.group(1))
        else:
            errors.append("packages/mcp/server.mjs: missing SERVER_INFO.version")

    srv_json: dict[str, Any] | None = None
    srv_json_text = _read_utf8("server.json")
    if srv_json_text is not None:
        try:
            srv_json = json.loads(srv_json_text)
            _accept_version("server.json (version)", srv_json.get("version"))
            pkgs = srv_json.get("packages")
            v_pkg0 = pkgs[0].get("version") if isinstance(pkgs, list) and pkgs and isinstance(pkgs[0], dict) else None
            _accept_version("server.json (packages[0].version)", v_pkg0)
        except Exception as exc:
            errors.append(f"server.json: parse error ({exc})")

    if isinstance(mcp_pkg, dict) and isinstance(srv_json, dict):
        srv_name = srv_json.get("name")
        mcp_name = mcp_pkg.get("mcpName")
        pkg_name = mcp_pkg.get("name")
        pkgs = srv_json.get("packages")
        srv_ident = pkgs[0].get("identifier") if isinstance(pkgs, list) and pkgs and isinstance(pkgs[0], dict) else None
        identity = {
            "server_name": srv_name,
            "mcp_name": mcp_name,
            "package_name": pkg_name,
            "server_identifier": srv_ident,
        }
        if not (isinstance(srv_name, str) and srv_name.strip()):
            errors.append("server.json: missing non-empty name")
        elif mcp_name != srv_name:
            errors.append(f"mcpName mismatch: packages/mcp/package.json ({mcp_name!r}) != server.json ({srv_name!r})")
        if not (isinstance(pkg_name, str) and pkg_name.strip()):
            errors.append("packages/mcp/package.json: missing non-empty name")
        elif srv_ident != pkg_name:
            errors.append(
                f"identifier mismatch: server.json packages[0].identifier ({srv_ident!r}) != packages/mcp/package.json name ({pkg_name!r})"
            )

    return versions, identity, errors


def check_release_manifest_parity(repo_root: Path, *, expected_version: str | None = None) -> dict[str, Any]:
    versions, identity, errors = read_manifest_versions(repo_root)
    if len(versions) != 7 and not errors:
        errors.append(f"Expected 7 version fields across 6 files, got {len(versions)}")
    unique = sorted(set(versions.values()))
    if len(unique) > 1:
        errors.append(f"Version mismatch across 6 files / 7 fields: {versions}")
    unified = unique[0] if len(unique) == 1 else None
    if expected_version is not None:
        exp = expected_version.removeprefix("v").strip()
        if unified != exp:
            errors.append(f"Unified manifest version ({unified!r}) != expected ({exp!r})")

    if errors:
        return _make_check(
            "release_manifest_parity",
            "FAIL",
            "; ".join(errors),
            {"versions": versions, "identity": identity, "errors": errors},
        )
    return _make_check(
        "release_manifest_parity",
        "PASS",
        f"6 files / 7 fields + MCP identity aligned at v{unified}",
        {"version": unified, "versions": versions, "identity": identity},
    )


# ---------------------------------------------------------------------------
# 3. schemas/ byte parity (mirrors release.yml exactly)
# ---------------------------------------------------------------------------
def check_schemas_byte_parity(repo_root: Path) -> dict[str, Any]:
    root_dir = repo_root / "schemas"
    cli_dir = repo_root / "packages" / "cli" / "vericrate_cli" / "schemas"
    errors: list[str] = []

    if not root_dir.is_dir() or _is_link_or_junction(root_dir):
        errors.append("Root schemas/ directory missing or symlink")
    if not cli_dir.is_dir() or _is_link_or_junction(cli_dir):
        errors.append("CLI packages/cli/vericrate_cli/schemas/ directory missing or symlink")
    if errors:
        return _make_check("schemas_byte_parity", "FAIL", "; ".join(errors), {"errors": errors})

    root_files = sorted(p.name for p in root_dir.glob("*.json"))
    cli_files = sorted(p.name for p in cli_dir.glob("*.json"))

    if not root_files or "verified-item.schema.json" not in root_files:
        errors.append("Missing root schemas/verified-item.schema.json")
    for req in REQUIRED_CLI_SCHEMAS:
        if req not in cli_files:
            errors.append(f"Missing required CLI schema: {req}")

    cli_bytes: dict[str, bytes] = {}
    for name in cli_files:
        p = cli_dir / name
        if not p.is_file() or _is_link_or_junction(p):
            errors.append(f"Invalid CLI schema (symlink/non-file): {name}")
            continue
        raw = p.read_bytes()
        if not raw:
            errors.append(f"Empty CLI schema: {name}")
            continue
        if raw.startswith(b"\xef\xbb\xbf"):
            errors.append(f"UTF-8 BOM disallowed in CLI schema: {name}")
            continue
        try:
            json.loads(raw.decode("utf-8"))
        except Exception as exc:
            errors.append(f"Invalid UTF-8/JSON in CLI schema {name}: {exc}")
            continue
        cli_bytes[name] = raw

    for name in root_files:
        rp = root_dir / name
        if not rp.is_file() or _is_link_or_junction(rp):
            errors.append(f"Invalid root schema (symlink/non-file): {name}")
            continue
        raw = rp.read_bytes()
        if not raw:
            errors.append(f"Empty root schema: {name}")
            continue
        if raw.startswith(b"\xef\xbb\xbf"):
            errors.append(f"UTF-8 BOM disallowed in root schema: {name}")
            continue
        try:
            json.loads(raw.decode("utf-8"))
        except Exception as exc:
            errors.append(f"Invalid UTF-8/JSON in root schema {name}: {exc}")
            continue
        if name not in cli_bytes:
            errors.append(f"Root schemas/{name} missing from packages/cli/vericrate_cli/schemas/")
        elif raw != cli_bytes[name]:
            errors.append(f"Byte mismatch: schemas/{name} != packages/cli/vericrate_cli/schemas/{name}")

    if errors:
        return _make_check(
            "schemas_byte_parity",
            "FAIL",
            "; ".join(errors),
            {"root_schemas": root_files, "cli_schemas": cli_files, "errors": errors},
        )
    return _make_check(
        "schemas_byte_parity",
        "PASS",
        f"schemas/ ({len(root_files)}) byte-equal to CLI schemas/ ({len(cli_files)}), strict UTF-8 no BOM",
        {"root_schemas": root_files, "cli_schemas": cli_files},
    )


# ---------------------------------------------------------------------------
# 4. packages/mcp/catalog.fallback.json static semantic parity (0 subprocesses)
# ---------------------------------------------------------------------------
def _install_snippets_for_item(item: dict[str, Any]) -> dict[str, str]:
    _ensure_cli_on_path()
    from vericrate_cli.registry_record import build_install_snippets

    return build_install_snippets(item)


def check_mcp_fallback_parity(repo_root: Path) -> dict[str, Any]:
    _ensure_cli_on_path()
    from vericrate_cli.hashing import compute_bundle_sha256
    from vericrate_cli.registry_record import (
        build_install_snippets,
        load_registry_record_json,
        validate_registry_record_integrity,
    )

    fb_path = repo_root / "packages" / "mcp" / "catalog.fallback.json"
    if not fb_path.is_file() or _is_link_or_junction(fb_path):
        return _make_check("mcp_fallback_parity", "FAIL", "packages/mcp/catalog.fallback.json missing or symlink")

    raw_fb = fb_path.read_bytes()
    if not raw_fb:
        return _make_check("mcp_fallback_parity", "FAIL", "packages/mcp/catalog.fallback.json is empty")
    if raw_fb.startswith(b"\xef\xbb\xbf"):
        return _make_check("mcp_fallback_parity", "FAIL", "UTF-8 BOM disallowed in packages/mcp/catalog.fallback.json")

    try:
        fallback = json.loads(raw_fb.decode("utf-8"))
    except Exception as exc:
        return _make_check("mcp_fallback_parity", "FAIL", f"Invalid UTF-8/JSON in catalog.fallback.json: {exc}")

    if not isinstance(fallback, dict):
        return _make_check("mcp_fallback_parity", "FAIL", "catalog.fallback.json root must be a JSON object")
    gen_at = fallback.get("generated_at")
    if not (isinstance(gen_at, str) and gen_at.strip()):
        return _make_check("mcp_fallback_parity", "FAIL", "catalog.fallback.json missing non-empty generated_at")

    # Read target repo's CLI version (not cached module global) so isolated temp roots work cleanly.
    init_path = repo_root / "packages" / "cli" / "vericrate_cli" / "__init__.py"
    if not init_path.is_file():
        return _make_check("mcp_fallback_parity", "FAIL", "Missing packages/cli/vericrate_cli/__init__.py")
    m_ver = re.search(r'__version__\s*=\s*"([^"]+)"', init_path.read_text(encoding="utf-8-sig"))
    if not m_ver:
        return _make_check("mcp_fallback_parity", "FAIL", "Missing __version__ in __init__.py")
    engine_version = f"vericrate-cli/{m_ver.group(1)}"

    errors: list[str] = []
    items: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    registry_dir = repo_root / "registry"
    repo_schema = repo_root / "schemas" / "verified-item.schema.json"
    if _is_link_or_junction(repo_schema.parent) or _is_link_or_junction(repo_schema):
        return _make_check("mcp_fallback_parity", "FAIL", "schemas/verified-item.schema.json: symlink/junction rejected")
    schema_for_reg = repo_schema if repo_schema.is_file() else None
    if _is_link_or_junction(registry_dir):
        errors.append("registry/: symlink/junction rejected")
    elif registry_dir.is_dir():
        for rf in sorted(registry_dir.glob("*.json")):
            if _is_link_or_junction(rf):
                errors.append(f"registry/{rf.name}: symlink/junction rejected")
                continue
            if not rf.is_file():
                errors.append(f"registry/{rf.name}: not a regular file")
                continue
            try:
                rec = load_registry_record_json(rf.read_bytes())
                integrity_errs = validate_registry_record_integrity(
                    rec,
                    record_path=rf,
                    schema_path=schema_for_reg,
                    check_schema=True,
                    check_hash=True,
                )
                if integrity_errs:
                    raise ValueError("; ".join(e["message"] for e in integrity_errs))
                if not isinstance(rec.get("verification"), dict):
                    raise ValueError("missing verification object")
                item_id = rec["id"]
                if item_id in seen_ids:
                    raise ValueError(f"duplicate id {item_id!r}")
                seen_ids.add(item_id)
                rec["verification"]["receipt_path"] = f"/receipts/{item_id}.json"
                rec["verification"]["badge_path"] = f"/badge/{item_id}.svg"
                enriched = dict(rec)
                enriched["install_snippets"] = build_install_snippets(rec)
                items.append(enriched)
            except Exception as exc:
                errors.append(f"registry/{rf.name}: {exc}")
                continue

    packs_dir = repo_root / "packs"
    if _is_link_or_junction(packs_dir):
        errors.append("packs/: symlink/junction rejected")
    elif packs_dir.is_dir():
        for pd in sorted(p for p in packs_dir.iterdir() if p.is_dir() and not p.name.startswith(".")):
            if _is_link_or_junction(pd):
                errors.append(f"packs/{pd.name}: symlink/junction rejected")
                continue
            manifest_path = pd / "vericrate.json"
            if not manifest_path.is_file() or _is_link_or_junction(manifest_path):
                errors.append(f"packs/{pd.name}: missing vericrate.json")
                continue
            try:
                manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
                if not isinstance(manifest, dict) or not isinstance(manifest.get("verification"), dict) or not isinstance(manifest.get("payload"), dict):
                    raise ValueError("missing verification or payload object")
                if manifest.get("kind") != "pack":
                    raise ValueError(f"pack manifest must have kind='pack', got {manifest.get('kind')!r}")
                item_id = manifest.get("id")
                if not isinstance(item_id, str) or item_id != pd.name:
                    raise ValueError(f"manifest id {item_id!r} does not match directory name {pd.name!r}")
                if item_id in seen_ids:
                    raise ValueError(f"duplicate id {item_id!r}")
                seen_ids.add(item_id)
                computed_sha, included_files = compute_bundle_sha256(pd)
                if computed_sha != manifest.get("bundle_sha256"):
                    errors.append(
                        f"packs/{pd.name}: bundle_sha256 drift (manifest={manifest.get('bundle_sha256')}, computed={computed_sha})"
                    )
                    continue
                manifest["verification"]["receipt_path"] = f"/receipts/{item_id}.json"
                manifest["verification"]["badge_path"] = f"/badge/{item_id}.svg"
                enriched = dict(manifest)
                enriched["install_snippets"] = _install_snippets_for_item(manifest)
                if not manifest["payload"].get("gated"):
                    enriched["public_files"] = included_files
                    entry_rel = str(manifest["payload"]["entrypoint"]).lstrip("/")
                    if (pd / entry_rel).is_file():
                        enriched["public_preview"] = {
                            "skill_path": f"/packs/{item_id}/{entry_rel}",
                            "has_verifier": (pd / "verify.py").is_file(),
                            "example_files": [rel for rel in included_files if rel.startswith("examples/")],
                        }
                items.append(enriched)
            except Exception as exc:
                errors.append(f"packs/{pd.name}: {exc}")
                continue

    if errors:
        return _make_check("mcp_fallback_parity", "FAIL", "; ".join(errors[:5]), {"errors": errors})

    track_order = {"enterprise-sop": 0, "technical-verification": 1, "formal-spec": 2}
    items.sort(key=lambda i: (track_order.get(i.get("track", ""), 9), i["id"]))

    counts = {
        "total": len(items),
        "registry": sum(1 for i in items if i["kind"] == "registry"),
        "library": sum(1 for i in items if i["kind"] == "pack"),
        "formal_spec": sum(1 for i in items if i["track"] == "formal-spec"),
        "enterprise_sop": sum(1 for i in items if i["track"] == "enterprise-sop"),
        "technical_verification": sum(1 for i in items if i["track"] == "technical-verification"),
    }

    expected = {
        "schema_version": "1.0",
        "engine_version": engine_version,
        "base_url": DEFAULT_BASE_URL,
        "gate_url": DEFAULT_GATE_URL,
        "counts": counts,
        "items": items,
    }
    fb_cmp = dict(fallback)
    fb_cmp.pop("generated_at", None)

    if expected != fb_cmp:
        diffs: list[str] = []
        for k in ("schema_version", "engine_version", "base_url", "gate_url", "counts"):
            if expected.get(k) != fb_cmp.get(k):
                diffs.append(f"{k}: expected={expected.get(k)!r} vs fallback={fb_cmp.get(k)!r}")
        exp_map = {it["id"]: it for it in expected["items"]}
        fb_map = {it["id"]: it for it in fb_cmp.get("items", []) if isinstance(it, dict) and "id" in it}
        missing_in_fb = sorted(set(exp_map) - set(fb_map))
        extra_in_fb = sorted(set(fb_map) - set(exp_map))
        changed_ids = sorted(i for i in (set(exp_map) & set(fb_map)) if exp_map[i] != fb_map[i])
        if missing_in_fb:
            diffs.append(f"missing_in_fallback={missing_in_fb}")
        if extra_in_fb:
            diffs.append(f"extra_in_fallback={extra_in_fb}")
        if changed_ids:
            diffs.append(f"changed_items={changed_ids}")
        return _make_check(
            "mcp_fallback_parity",
            "FAIL",
            "packages/mcp/catalog.fallback.json out of sync: " + "; ".join(diffs[:5]),
            {"diffs": diffs},
        )

    return _make_check(
        "mcp_fallback_parity",
        "PASS",
        f"Static semantic parity verified ({counts['total']} items: {counts['registry']} /registry + {counts['library']} /library, {engine_version}; note: does not replace check pack Tier 0/1 execution)",
        {"counts": counts, "engine_version": engine_version},
    )


# ---------------------------------------------------------------------------
# 5. Open-core docs/ allowlist & migrated private-doc boundary (Option A)
# ---------------------------------------------------------------------------
def check_open_core_boundary(
    repo_root: Path,
    *,
    tracked_files: list[str] | None = None,
) -> dict[str, Any]:
    errors: list[str] = []
    docs_dir = repo_root / "docs"
    if not docs_dir.is_dir() or _is_link_or_junction(docs_dir):
        return _make_check("open_core_boundary", "FAIL", "Public docs/ directory missing or symlink")

    found_docs: list[str] = []
    for entry in sorted(docs_dir.iterdir(), key=lambda p: p.name):
        found_docs.append(entry.name)
        if _is_link_or_junction(entry):
            errors.append(f"docs/{entry.name}: symlink/junction disallowed in public docs/")
        elif entry.is_dir():
            errors.append(f"docs/{entry.name}/: unexpected subdirectory in public docs/")
        elif entry.name not in ALLOWED_PUBLIC_DOCS:
            errors.append(
                f"docs/{entry.name}: disallowed in public open-core docs/ (allowlist: {sorted(ALLOWED_PUBLIC_DOCS)})"
            )

    for req in sorted(ALLOWED_PUBLIC_DOCS):
        rp = docs_dir / req
        if not rp.is_file() or _is_link_or_junction(rp):
            errors.append(f"docs/{req}: required public technical spec missing")

    # Repo-wide forbidden marketing/blueprint filename check
    rel_paths: list[str] = []
    if tracked_files is not None:
        rel_paths.extend(tracked_files)
    elif (repo_root / ".git").exists():
        proc = _run_git(repo_root, ["ls-files", "-co", "--exclude-standard", "-z"])
        if proc.returncode == 0:
            rel_paths.extend(p for p in proc.stdout.decode("utf-8", errors="replace").split("\x00") if p)
    if not rel_paths:
        skip_dirs = {".git", "tmp", "node_modules", "__pycache__", ".venv", "venv"}
        for dirpath, dirnames, filenames in os.walk(repo_root):
            dirnames[:] = [
                d for d in dirnames if d not in skip_dirs and not _is_link_or_junction(Path(dirpath) / d)
            ]
            for fn in filenames:
                rel_paths.append(Path(dirpath, fn).relative_to(repo_root).as_posix())

    for rel in sorted(set(rel_paths)):
        norm = rel.replace("\\", "/")
        if norm.lower().startswith((".agents/local/", "tmp/", ".git/")):
            continue
        full_p = repo_root / norm
        if not full_p.exists() and not _is_link_or_junction(full_p):
            continue
        base = PurePosixPath(norm).name
        for pat in FORBIDDEN_PRIVATE_DOC_GLOBS:
            if fnmatch.fnmatch(base.upper(), pat.upper()):
                errors.append(f"{norm}: private marketing/blueprint doc must not exist in public open-core repo")

    # Check active public docs, skills, refs & scripts for dangling references to migrated docs
    ref_candidates: list[Path] = [
        repo_root / "AGENTS.md",
        repo_root / "ROADMAP.md",
        repo_root / "README.md",
        repo_root / "packages" / "cli" / "README.md",
        repo_root / "packages" / "mcp" / "README.md",
        repo_root / "scripts" / "rollout_registry_badges.py",
        repo_root / "scripts" / "check_release_live.py",
    ]
    agents_dir = repo_root / ".agents"
    if agents_dir.is_dir() and not _is_link_or_junction(agents_dir):
        for p in sorted(agents_dir.rglob("*.md")):
            rel_a = p.relative_to(repo_root).as_posix().lower()
            if rel_a.startswith(".agents/local/"):
                continue
            ref_candidates.append(p)

    plugin_dir = repo_root / ANTIGRAVITY_PLUGIN_REL
    if plugin_dir.is_dir() and not _is_link_or_junction(plugin_dir):
        for p in sorted(plugin_dir.rglob("*.md")):
            if not _is_link_or_junction(p):
                ref_candidates.append(p)

    dangling_hits: list[str] = []
    for cand in ref_candidates:
        if not cand.is_file() or _is_link_or_junction(cand):
            continue
        rel_c = cand.relative_to(repo_root).as_posix()
        txt = cand.read_text(encoding="utf-8-sig")
        for line_no, line in enumerate(txt.splitlines(), start=1):
            for migrated in MIGRATED_PRIVATE_DOC_PATHS:
                if migrated in line:
                    dangling_hits.append(f"{rel_c}:{line_no} references migrated {migrated}")

    errors.extend(dangling_hits)

    details = {
        "allowed_public_docs": sorted(ALLOWED_PUBLIC_DOCS),
        "found_docs": found_docs,
        "dangling_references": dangling_hits,
        "errors": errors,
    }
    if errors:
        return _make_check("open_core_boundary", "FAIL", "; ".join(errors[:5]), details)
    return _make_check(
        "open_core_boundary",
        "PASS",
        f"Public docs/ allowlist verified ({', '.join(sorted(ALLOWED_PUBLIC_DOCS))}); 0 migrated-doc leaks or dangling refs",
        details,
    )


# ---------------------------------------------------------------------------
# 5a. Antigravity partner plugin (plugins/vericrate/) manifest, skills & MCP byte parity
# ---------------------------------------------------------------------------
def _find_hidden_unicode_codepoints(text: str) -> list[int]:
    hits: list[int] = []
    for ch in text:
        cp = ord(ch)
        if cp in ANTIGRAVITY_HIDDEN_UNICODE_SINGLES or any(
            lo <= cp <= hi for lo, hi in ANTIGRAVITY_HIDDEN_UNICODE_RANGES
        ):
            hits.append(cp)
    return hits


def _resolve_safe_plugin_subpath(
    plugin_dir: Path,
    raw_rel: Any,
    label: str,
    errors: list[str],
) -> Path | None:
    """Validate a strict POSIX relative path under plugin_dir with pre-resolve symlink/junction checks."""
    if not isinstance(raw_rel, str) or not raw_rel or raw_rel != raw_rel.strip():
        errors.append(f"{label}: invalid relative path {raw_rel!r}")
        return None
    if "\\" in raw_rel or "\x00" in raw_rel or ":" in raw_rel or raw_rel.startswith("/"):
        errors.append(f"{label}: unsafe or non-POSIX relative path {raw_rel!r}")
        return None
    pure = PurePosixPath(raw_rel)
    if pure.is_absolute() or not pure.parts or any(part in ("", ".", "..") for part in pure.parts):
        errors.append(f"{label}: unsafe path segment in {raw_rel!r}")
        return None

    cur = plugin_dir
    for part in pure.parts:
        cur = cur / part
        if _is_link_or_junction(cur):
            errors.append(f"{label}: symlink/junction disallowed in path {raw_rel!r}")
            return None

    resolved_root = plugin_dir.resolve()
    resolved = cur.resolve()
    try:
        resolved.relative_to(resolved_root)
    except ValueError:
        errors.append(f"{label}: path escapes plugin root ({raw_rel!r})")
        return None
    if not resolved.is_file():
        errors.append(f"{label}: target file missing ({raw_rel!r})")
        return None
    return resolved


def _check_static_svg_hygiene(svg_path: Path, label: str, errors: list[str]) -> None:
    raw = _read_strict_utf8_no_bom(svg_path, label, errors)
    if raw is None:
        return
    try:
        root = ET.fromstring(raw.decode("utf-8"))
    except ET.ParseError as exc:
        errors.append(f"{label}: invalid SVG XML ({exc})")
        return
    if root.tag.rsplit("}", 1)[-1].lower() != "svg":
        errors.append(f"{label}: root XML element is not <svg>")
        return
    for el in root.iter():
        local_tag = el.tag.rsplit("}", 1)[-1].lower()
        if local_tag in ANTIGRAVITY_FORBIDDEN_SVG_TAGS:
            errors.append(f"{label}: forbidden SVG element <{local_tag}>")
        for attr_k, attr_v in el.attrib.items():
            attr_local = attr_k.rsplit("}", 1)[-1].lower()
            val_low = attr_v.lower()
            if attr_local.startswith("on") or attr_local == "href":
                errors.append(f"{label}: forbidden SVG attribute {attr_k!r}")
            if "javascript:" in val_low or "data:" in val_low or "url(" in val_low:
                errors.append(f"{label}: forbidden SVG URI/script value in {attr_k!r}")
            if "http://" in val_low or "https://" in val_low:
                errors.append(f"{label}: external URL disallowed in SVG attribute {attr_k!r}")


def _extract_skill_frontmatter_and_body(md_text: str) -> tuple[dict[str, str] | None, str, str | None]:
    """Parse strict column-0 YAML frontmatter and return (data, body, error)."""
    norm = md_text.lstrip("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    lines = norm.split("\n")
    if not lines or lines[0].rstrip(" \t") != "---":
        return None, "", "missing opening YAML frontmatter delimiter '---' at column 0"
    end_idx: int | None = None
    for idx in range(1, len(lines)):
        if lines[idx].rstrip(" \t") == "---":
            end_idx = idx
            break
    if end_idx is None:
        return None, "", "missing closing YAML frontmatter delimiter '---' at column 0"

    fm_lines = lines[1:end_idx]
    body = "\n".join(lines[end_idx + 1 :]).strip()
    data: dict[str, str] = {}
    i = 0
    while i < len(fm_lines):
        raw = fm_lines[i]
        stripped = raw.strip()
        if not stripped or stripped.startswith("#"):
            i += 1
            continue
        if raw[0].isspace():
            return None, body, f"unexpected indented line in YAML frontmatter: {raw!r}"
        m = re.match(r"^([A-Za-z0-9_-]+)\s*:\s*(.*)$", raw)
        if not m:
            return None, body, f"malformed YAML frontmatter line: {raw!r}"
        key, val = m.group(1), m.group(2).strip()
        if key in data:
            return None, body, f"duplicate YAML frontmatter key {key!r}"
        if val in (">", ">-", "|", "|-"):
            fold = val.startswith(">")
            block: list[str] = []
            i += 1
            while i < len(fm_lines):
                sub = fm_lines[i]
                if not sub.strip():
                    block.append("")
                    i += 1
                    continue
                if sub[0].isspace():
                    block.append(sub.strip() if fold else sub.lstrip())
                    i += 1
                    continue
                break
            joined = " ".join(part for part in block if part) if fold else "\n".join(block)
            data[key] = joined.strip()
            continue
        if (len(val) >= 2) and ((val[0] == '"' and val[-1] == '"') or (val[0] == "'" and val[-1] == "'")):
            val = val[1:-1]
        data[key] = val.strip()
        i += 1
    return data, body, None


def parse_skill_frontmatter(md_text: str) -> tuple[dict[str, str] | None, str | None]:
    """Parse minimal YAML frontmatter (single-line scalars & folded/literal blocks) using stdlib only."""
    data, _, err = _extract_skill_frontmatter_and_body(md_text)
    return data, err


def _read_strict_utf8_no_bom(path: Path, label: str, errors: list[str]) -> bytes | None:
    if not path.is_file() or _is_link_or_junction(path):
        errors.append(f"{label}: missing, non-regular, or symlink/junction")
        return None
    raw = path.read_bytes()
    if not raw:
        errors.append(f"{label}: empty file")
        return None
    if raw.startswith(b"\xef\xbb\xbf"):
        errors.append(f"{label}: UTF-8 BOM disallowed")
        return None
    try:
        raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        errors.append(f"{label}: invalid UTF-8 ({exc})")
        return None
    return raw


def check_antigravity_plugin_parity(repo_root: Path) -> dict[str, Any]:
    plugin_dir = repo_root / ANTIGRAVITY_PLUGIN_REL
    if not plugin_dir.is_dir() or _is_link_or_junction(plugin_dir):
        return _make_check(
            "antigravity_plugin_parity",
            "FAIL",
            f"{ANTIGRAVITY_PLUGIN_REL}/ missing or symlink/junction",
            {"present": False},
        )

    errors: list[str] = []
    # Reject forbidden components / multi-tool shadow files at plugin root
    forbidden_top = {
        "hooks.json",
        "rules",
        "sidecars",
        "node_modules",
        ".mcp.json",
        "mcp.json",
        "agents.md",
        "gemini.md",
        ".antigravity-plugin",
    }
    for entry in sorted(plugin_dir.iterdir(), key=lambda p: p.name):
        if entry.name.lower() in forbidden_top:
            errors.append(f"{ANTIGRAVITY_PLUGIN_REL}/{entry.name}: unexpected component in lightweight plugin bundle")

    for dirpath, dirnames, filenames in os.walk(plugin_dir, followlinks=False):
        dp = Path(dirpath)
        for d in list(dirnames):
            child = dp / d
            if _is_link_or_junction(child):
                errors.append(f"{child.relative_to(repo_root).as_posix()}: symlink/junction disallowed")
                dirnames.remove(d)
        for fn in filenames:
            fp = dp / fn
            rel_p = fp.relative_to(repo_root).as_posix()
            if _is_link_or_junction(fp):
                errors.append(f"{rel_p}: symlink/junction disallowed")
            low = fn.lower()
            if (
                low == ".env"
                or low.startswith(".env.")
                or low == "latest.json"
                or low.endswith((".pem", ".key", ".p12", "-bundle.json"))
            ):
                errors.append(f"{rel_p}: forbidden sensitive or gated file in plugin bundle")

    # 1. Strict plugin.json validation (https://antigravity.google/schemas/v1/plugin.json)
    manifest_raw = _read_strict_utf8_no_bom(plugin_dir / "plugin.json", f"{ANTIGRAVITY_PLUGIN_REL}/plugin.json", errors)
    plugin_ver: str | None = None
    if manifest_raw is not None:
        manifest_text = manifest_raw.decode("utf-8")
        if _find_hidden_unicode_codepoints(manifest_text):
            errors.append(f"{ANTIGRAVITY_PLUGIN_REL}/plugin.json: hidden/bidi/Tag/VS Unicode disallowed")
        try:
            manifest = json.loads(manifest_text)
        except Exception as exc:
            errors.append(f"{ANTIGRAVITY_PLUGIN_REL}/plugin.json: JSON parse error ({exc})")
            manifest = None
        if not isinstance(manifest, dict):
            if manifest is not None:
                errors.append(f"{ANTIGRAVITY_PLUGIN_REL}/plugin.json: root must be a JSON object")
        else:
            unknown = sorted(set(manifest.keys()) - ANTIGRAVITY_PLUGIN_ALLOWED_KEYS)
            if unknown:
                errors.append(f"plugin.json: disallowed/unknown keys {unknown}")
            if manifest.get("$schema") != ANTIGRAVITY_PLUGIN_SCHEMA_URL:
                errors.append(
                    f"plugin.json: $schema must equal {ANTIGRAVITY_PLUGIN_SCHEMA_URL!r} (got {manifest.get('$schema')!r})"
                )
            if "skills" in manifest:
                errors.append("plugin.json: omit 'skills' override when using default skills/ directory")
            if "disabled" in manifest and not isinstance(manifest["disabled"], bool):
                errors.append("plugin.json: 'disabled' must be boolean")
            if "extensions" in manifest:
                exts = manifest["extensions"]
                if not isinstance(exts, dict) or not all(isinstance(v, dict) for v in exts.values()):
                    errors.append("plugin.json: 'extensions' must be an object mapping namespace to object")
            if "keywords" in manifest:
                kws = manifest["keywords"]
                if not (isinstance(kws, list) and all(isinstance(k, str) and k.strip() and k == k.lower() for k in kws)):
                    errors.append("plugin.json: 'keywords' must be a list of non-empty lowercase strings")
            name = manifest.get("name")
            if not (isinstance(name, str) and ANTIGRAVITY_PLUGIN_KEBAB_RE.fullmatch(name)):
                errors.append(f"plugin.json: invalid kebab-case name {name!r}")
            disp = manifest.get("displayName")
            if not (isinstance(disp, str) and disp.strip()):
                errors.append("plugin.json: missing non-empty displayName")
            else:
                low_disp = disp.strip().lower()
                if any(low_disp.startswith(p) for p in ANTIGRAVITY_FORBIDDEN_DISPLAY_PREFIXES):
                    errors.append(f"plugin.json: displayName {disp!r} uses disallowed platform prefix")
                if any(low_disp.endswith(s) for s in ANTIGRAVITY_FORBIDDEN_DISPLAY_SUFFIXES):
                    errors.append(f"plugin.json: displayName {disp!r} uses disallowed generic suffix")
            desc = manifest.get("description")
            if not (isinstance(desc, str) and desc.strip()):
                errors.append("plugin.json: missing non-empty description")
            ver = manifest.get("version")
            if not (isinstance(ver, str) and ANTIGRAVITY_SEMVER_RE.fullmatch(ver)):
                errors.append(f"plugin.json: invalid SemVer version {ver!r}")
            else:
                plugin_ver = ver
            logo = manifest.get("logo")
            logo_resolved = _resolve_safe_plugin_subpath(plugin_dir, logo, "plugin.json logo", errors)
            if logo_resolved is not None:
                if logo_resolved.suffix.lower() not in ANTIGRAVITY_LOGO_EXTS:
                    errors.append(f"plugin.json: unsupported logo extension {logo_resolved.suffix!r}")
                elif logo_resolved.stat().st_size == 0:
                    errors.append(f"plugin.json: logo file empty ({logo!r})")
                elif logo_resolved.suffix.lower() == ".svg":
                    _check_static_svg_hygiene(logo_resolved, f"{ANTIGRAVITY_PLUGIN_REL}/{logo}", errors)
            prompts = manifest.get("suggestedPrompts")
            if not (isinstance(prompts, list) and 1 <= len(prompts) <= 3 and all(isinstance(s, str) and s.strip() for s in prompts)):
                errors.append("plugin.json: suggestedPrompts must contain 1..3 non-empty strings")
            author = manifest.get("author")
            if isinstance(author, dict):
                extra_author = sorted(set(author.keys()) - {"name", "email", "url"})
                if extra_author:
                    errors.append(f"plugin.json: disallowed author keys {extra_author}")
                if not (isinstance(author.get("name"), str) and author["name"].strip()):
                    errors.append("plugin.json: author.name must be a non-empty string")
                if "email" in author:
                    errors.append("plugin.json: author.email disallowed (clean-room hygiene)")
                a_url = author.get("url")
                if a_url is not None and not (isinstance(a_url, str) and a_url.startswith("https://")):
                    errors.append(f"plugin.json: author.url must be https:// ({a_url!r})")
            elif not (isinstance(author, str) and author.strip()):
                errors.append("plugin.json: author must be non-empty string or object")
            for url_key in ("homepage", "repository"):
                uval = manifest.get(url_key)
                if not (isinstance(uval, str) and uval.startswith("https://")):
                    errors.append(f"plugin.json: {url_key} must be an https:// string URL ({uval!r})")
            if not (isinstance(manifest.get("license"), str) and manifest["license"].strip()):
                errors.append("plugin.json: missing non-empty license")

    # 2. README.md & LICENSE parity
    readme_raw = _read_strict_utf8_no_bom(plugin_dir / "README.md", f"{ANTIGRAVITY_PLUGIN_REL}/README.md", errors)
    if readme_raw is not None and _find_hidden_unicode_codepoints(readme_raw.decode("utf-8")):
        errors.append(f"{ANTIGRAVITY_PLUGIN_REL}/README.md: hidden/bidi/Tag/VS Unicode disallowed")
    lic_raw = _read_strict_utf8_no_bom(plugin_dir / "LICENSE", f"{ANTIGRAVITY_PLUGIN_REL}/LICENSE", errors)
    root_lic = repo_root / "LICENSE"
    if lic_raw is not None and root_lic.is_file() and not _is_link_or_junction(root_lic):
        if lic_raw != root_lic.read_bytes():
            errors.append(f"{ANTIGRAVITY_PLUGIN_REL}/LICENSE differs from root LICENSE")

    # 3. mcp_config.json strict portable ${PLUGIN_ROOT} validation
    mcp_raw = _read_strict_utf8_no_bom(plugin_dir / "mcp_config.json", f"{ANTIGRAVITY_PLUGIN_REL}/mcp_config.json", errors)
    if mcp_raw is not None:
        mcp_text = mcp_raw.decode("utf-8")
        if _find_hidden_unicode_codepoints(mcp_text):
            errors.append(f"{ANTIGRAVITY_PLUGIN_REL}/mcp_config.json: hidden/bidi/Tag/VS Unicode disallowed")
        try:
            mcp_cfg = json.loads(mcp_text)
        except Exception as exc:
            errors.append(f"{ANTIGRAVITY_PLUGIN_REL}/mcp_config.json: JSON parse error ({exc})")
            mcp_cfg = None
        if isinstance(mcp_cfg, dict) and set(mcp_cfg.keys()) != {"mcpServers"}:
            errors.append(
                f"mcp_config.json: top-level keys must be strictly ['mcpServers'] (found {sorted(mcp_cfg.keys())})"
            )
        servers = mcp_cfg.get("mcpServers") if isinstance(mcp_cfg, dict) else None
        if not isinstance(servers, dict) or not servers:
            errors.append("mcp_config.json: missing non-empty mcpServers object")
        else:
            expected_entry = f"{ANTIGRAVITY_PLUGIN_ROOT_VAR}/scripts/server.mjs"
            for srv_name, srv in servers.items():
                if not isinstance(srv, dict):
                    errors.append(f"mcp_config.json: server {srv_name!r} must be an object")
                    continue
                if srv.get("command") != "node":
                    errors.append(f"mcp_config.json: server {srv_name!r} must use portable 'node' command")
                if "variables" in srv:
                    errors.append(f"mcp_config.json: server {srv_name!r} must not declare variables (keeps plugin enabled on install)")
                env_map = srv.get("env")
                if isinstance(env_map, dict) and ({"PLUGIN_ROOT", "PLUGIN_DATA"} & set(env_map.keys())):
                    errors.append(f"mcp_config.json: server {srv_name!r} duplicates PLUGIN_ROOT/PLUGIN_DATA in env")
                args = srv.get("args")
                if not isinstance(args, list) or not args or not all(isinstance(a, str) for a in args):
                    errors.append(f"mcp_config.json: server {srv_name!r} requires non-empty string args")
                else:
                    if args[0] != expected_entry:
                        errors.append(
                            f"mcp_config.json: server {srv_name!r} args[0] must be {expected_entry!r} (got {args[0]!r})"
                        )
                    idx = 0
                    while idx < len(args):
                        a = args[idx]
                        low_a = a.strip().lower()
                        if low_a in ("-e", "--eval") or low_a.startswith("--eval="):
                            errors.append(f"mcp_config.json: server {srv_name!r} disallows inline eval flag {a!r}")
                        if a == "--cache-path" or a.startswith("--cache-path=") or ANTIGRAVITY_PLUGIN_DATA_VAR in a:
                            errors.append(f"mcp_config.json: server {srv_name!r} must not hardcode --cache-path / ${{PLUGIN_DATA}}")
                        if a == "--catalog-url":
                            if idx + 1 >= len(args) or args[idx + 1] not in ANTIGRAVITY_OFFICIAL_CATALOG_URLS:
                                val = args[idx + 1] if idx + 1 < len(args) else None
                                errors.append(f"mcp_config.json: server {srv_name!r} --catalog-url must be official VeriCrate URL (got {val!r})")
                            idx += 2
                            continue
                        if a.startswith("--catalog-url="):
                            val = a[len("--catalog-url=") :]
                            if val not in ANTIGRAVITY_OFFICIAL_CATALOG_URLS:
                                errors.append(f"mcp_config.json: server {srv_name!r} --catalog-url must be official VeriCrate URL (got {val!r})")
                        if a.startswith(ANTIGRAVITY_PLUGIN_ROOT_VAR):
                            if not a.startswith(ANTIGRAVITY_PLUGIN_ROOT_VAR + "/"):
                                errors.append(f"mcp_config.json: server {srv_name!r} malformed ${{PLUGIN_ROOT}} arg {a!r}")
                            else:
                                rel_part = a[len(ANTIGRAVITY_PLUGIN_ROOT_VAR) + 1 :]
                                _resolve_safe_plugin_subpath(
                                    plugin_dir, rel_part, f"mcp_config.json server {srv_name!r} arg", errors
                                )
                        idx += 1

    # 4. Byte-exact copy parity for bundled MCP server & fallback catalog (+ 0 gated items)
    for rel_src, rel_dst in (
        ("packages/mcp/server.mjs", f"{ANTIGRAVITY_PLUGIN_REL}/scripts/server.mjs"),
        ("packages/mcp/catalog.fallback.json", f"{ANTIGRAVITY_PLUGIN_REL}/scripts/catalog.fallback.json"),
    ):
        src_raw = _read_strict_utf8_no_bom(repo_root / rel_src, rel_src, errors)
        dst_raw = _read_strict_utf8_no_bom(repo_root / rel_dst, rel_dst, errors)
        if src_raw is not None and dst_raw is not None and src_raw != dst_raw:
            errors.append(f"Byte mismatch: {rel_dst} != {rel_src}")
        if rel_dst.endswith("catalog.fallback.json") and dst_raw is not None:
            try:
                fb_doc = json.loads(dst_raw.decode("utf-8"))
                gated_ids = [
                    it.get("id")
                    for it in (fb_doc.get("items") or [])
                    if isinstance(it, dict) and isinstance(it.get("payload"), dict) and it["payload"].get("gated")
                ]
                if gated_ids:
                    errors.append(f"{rel_dst}: contains gated payload items {gated_ids}")
            except Exception as exc:
                errors.append(f"{rel_dst}: JSON parse error ({exc})")

    # 5. Bridge skills YAML frontmatter, hidden Unicode, non-empty body & zero pack-slug collision
    skills_dir = plugin_dir / "skills"
    skill_names: list[str] = []
    pack_slugs: set[str] = set()
    packs_dir = repo_root / "packs"
    if packs_dir.is_dir() and not _is_link_or_junction(packs_dir):
        pack_slugs = {p.name for p in packs_dir.iterdir() if p.is_dir() and not p.name.startswith(".")}

    if not skills_dir.is_dir() or _is_link_or_junction(skills_dir):
        errors.append(f"{ANTIGRAVITY_PLUGIN_REL}/skills/: missing or symlink")
    else:
        skill_dirs = sorted(p for p in skills_dir.iterdir() if p.is_dir())
        if not skill_dirs:
            errors.append(f"{ANTIGRAVITY_PLUGIN_REL}/skills/: no bridge skills found")
        for sd in skill_dirs:
            if _is_link_or_junction(sd):
                errors.append(f"{ANTIGRAVITY_PLUGIN_REL}/skills/{sd.name}: symlink/junction disallowed")
                continue
            skill_names.append(sd.name)
            if sd.name in pack_slugs:
                errors.append(f"{ANTIGRAVITY_PLUGIN_REL}/skills/{sd.name}: collides with /library pack slug")
            sm_raw = _read_strict_utf8_no_bom(sd / "SKILL.md", f"{ANTIGRAVITY_PLUGIN_REL}/skills/{sd.name}/SKILL.md", errors)
            if sm_raw is None:
                continue
            sm_text = sm_raw.decode("utf-8")
            if _find_hidden_unicode_codepoints(sm_text):
                errors.append(f"skills/{sd.name}/SKILL.md: hidden/bidi/Tag/VS Unicode disallowed")
            fm, body, fm_err = _extract_skill_frontmatter_and_body(sm_text)
            if fm_err or fm is None:
                errors.append(f"skills/{sd.name}/SKILL.md: {fm_err}")
                continue
            if not body:
                errors.append(f"skills/{sd.name}/SKILL.md: empty markdown body after YAML frontmatter")
            fm_name = fm.get("name", "")
            fm_desc = fm.get("description", "")
            if fm_name != sd.name or not (1 <= len(fm_name) <= 64 and ANTIGRAVITY_PLUGIN_KEBAB_RE.fullmatch(fm_name)):
                errors.append(f"skills/{sd.name}/SKILL.md: frontmatter name {fm_name!r} must match directory {sd.name!r}")
            if not (1 <= len(fm_desc) <= 1024):
                errors.append(f"skills/{sd.name}/SKILL.md: frontmatter description length {len(fm_desc)} outside 1..1024")

    details = {
        "present": True,
        "plugin_version": plugin_ver,
        "skills": skill_names,
        "errors": errors,
    }
    if errors:
        return _make_check("antigravity_plugin_parity", "FAIL", "; ".join(errors[:5]), details)
    return _make_check(
        "antigravity_plugin_parity",
        "PASS",
        f"plugins/vericrate v{plugin_ver} strict schema, {len(skill_names)} bridge skills & MCP byte parity verified",
        details,
    )


# ---------------------------------------------------------------------------
# 5b. Opt-in Launch Kit X 280-char t.co weighted length check
# ---------------------------------------------------------------------------
def x_weighted_length(text: str) -> int:
    """Compute X (Twitter) v3 weighted character length with 23-char t.co URL replacement."""
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    if normalized.endswith("\n"):
        normalized = normalized[:-1]

    def _replace_url(match: re.Match[str]) -> str:
        raw = match.group(0)
        punct_m = TRAILING_URL_PUNCT_RE.search(raw)
        if punct_m:
            return ("x" * 23) + punct_m.group(0)
        return "x" * 23

    replaced = URL_RE.sub(_replace_url, normalized)
    weight = 0
    for ch in replaced:
        cp = ord(ch)
        if (
            cp <= 0x10FF
            or 0x2000 <= cp <= 0x200D
            or 0x2010 <= cp <= 0x201F
            or 0x2032 <= cp <= 0x2037
        ):
            weight += 1
        else:
            weight += 2
    return weight


def check_launch_kit_x_length(repo_root: Path, *, launch_kit_path: Path | None = None) -> dict[str, Any]:
    lk_path = launch_kit_path if launch_kit_path is not None else (repo_root / "docs" / "LAUNCH_KIT.md")
    if not lk_path.is_file() or _is_link_or_junction(lk_path):
        return _make_check("launch_kit_x_length", "FAIL", f"{lk_path} missing or symlink")

    text = lk_path.read_text(encoding="utf-8-sig").replace("\r\n", "\n").replace("\r", "\n")
    sec_m = re.search(r"^##\s+4\.\s+X\b[^\n]*\n(.*?)(?=^##\s+|\Z)", text, flags=re.MULTILINE | re.DOTALL)
    if not sec_m:
        return _make_check("launch_kit_x_length", "FAIL", f"Could not locate Section 4 (X) in {lk_path.name}")

    section = sec_m.group(1)
    fence_re = re.compile(r"```[A-Za-z0-9_-]*\n(.*?)```", flags=re.DOTALL)
    blocks = fence_re.findall(section)
    if not blocks:
        return _make_check("launch_kit_x_length", "FAIL", "No fenced X post blocks found under Section 4")

    posts: list[dict[str, Any]] = []
    over_limit: list[str] = []
    for idx, raw_block in enumerate(blocks, start=1):
        wlen = x_weighted_length(raw_block)
        ok = wlen <= 280
        posts.append({"index": idx, "weighted_chars": wlen, "ok": ok})
        if not ok:
            over_limit.append(f"post#{idx}={wlen}/280")

    if over_limit:
        return _make_check(
            "launch_kit_x_length",
            "FAIL",
            f"X post(s) exceed 280-char t.co limit: {', '.join(over_limit)}",
            {"posts": posts},
        )
    max_len = max(p["weighted_chars"] for p in posts)
    return _make_check(
        "launch_kit_x_length",
        "PASS",
        f"All {len(posts)} X posts <= 280 t.co weighted chars (max {max_len}/280)",
        {"posts": posts, "max_weighted_chars": max_len},
    )


# ---------------------------------------------------------------------------
# 6. Static test discovery & cross-doc test-count consistency (NEVER runs tests)
# ---------------------------------------------------------------------------
def _strip_js_comments_preserve_lines(source: str) -> str:
    """Strip JS // and /* */ comments while preserving string/template literals and line structure."""
    out: list[str] = []
    i = 0
    n = len(source)
    quote: str | None = None
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if quote is not None:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(nxt)
                i += 2
                continue
            if ch == quote:
                quote = None
            i += 1
            continue
        if ch in ("'", '"', "`"):
            quote = ch
            out.append(ch)
            i += 1
            continue
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (source[i] == "*" and source[i + 1] == "/"):
                if source[i] == "\n":
                    out.append("\n")
                i += 1
            i += 2
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def _walk_failed_tests(suite: unittest.TestSuite) -> list[str]:
    failed: list[str] = []
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            failed.extend(_walk_failed_tests(item))
        else:
            cls_name = type(item).__name__
            if cls_name in ("_FailedTest", "ModuleImportFailure", "LoadTestsFailure"):
                failed.append(f"{cls_name}:{item.id()}")
    return failed


def discover_static_test_counts(repo_root: Path) -> tuple[dict[str, Any], list[str], list[str]]:
    """Discover Python unittest count via countTestCases() + static test( count on tests/test_*.mjs."""
    tests_dir = repo_root / "tests"
    errors: list[str] = []
    warnings: list[str] = []

    if not tests_dir.is_dir():
        return {}, ["tests/ directory missing"], []

    _ensure_cli_on_path()
    cli_path = str((repo_root / "packages" / "cli").resolve())
    inserted_cli = False
    if (repo_root / "packages" / "cli" / "vericrate_cli" / "hashing.py").is_file() and cli_path not in sys.path:
        sys.path.insert(0, cli_path)
        inserted_cli = True
    try:
        importlib.invalidate_caches()
        loader = unittest.TestLoader()
        suite = loader.discover(
            start_dir=str(tests_dir.resolve()),
            pattern="test_*.py",
            top_level_dir=str(tests_dir.resolve()),
        )
        if loader.errors:
            errors.extend(f"unittest discovery error: {e}" for e in loader.errors)
        failed_nodes = _walk_failed_tests(suite)
        if failed_nodes:
            errors.extend(f"unittest import/load failure: {f}" for f in failed_nodes)
        py_count = suite.countTestCases()
    except Exception as exc:
        errors.append(f"unittest discovery exception: {exc}")
        py_count = 0
    finally:
        if inserted_cli and cli_path in sys.path:
            sys.path.remove(cli_path)

    node_by_file: dict[str, int] = {}
    for mjs in sorted(tests_dir.glob("test_*.mjs")):
        if _is_link_or_junction(mjs):
            errors.append(f"tests/{mjs.name}: symlink/junction rejected")
            continue
        raw = mjs.read_text(encoding="utf-8-sig")
        stripped = _strip_js_comments_preserve_lines(raw)
        count = len(NODE_TEST_CALL_RE.findall(stripped))
        node_by_file[mjs.name] = count
        mods = NODE_TEST_MODIFIER_RE.findall(stripped)
        if mods:
            warnings.append(f"tests/{mjs.name}: found test.{','.join(sorted(set(mods)))}( modifier(s)")

    node_total = sum(node_by_file.values())
    counts = {
        "python": py_count,
        "node": node_total,
        "node_by_file": node_by_file,
        "guard": node_by_file.get("test_agent_guard.mjs", 0),
        "mcp": node_by_file.get("test_mcp_server.mjs", 0),
        "total": py_count + node_total,
    }
    return counts, errors, warnings


def _extract_doc_test_claims(repo_root: Path) -> dict[str, list[dict[str, Any]]]:
    claims: dict[str, list[dict[str, Any]]] = {
        "total": [],
        "python": [],
        "node": [],
        "guard": [],
        "mcp": [],
    }
    pattern_map = (
        ("total", DOC_TOTAL_PATTERNS),
        ("python", DOC_PYTHON_PATTERNS),
        ("node", DOC_NODE_PATTERNS),
        ("guard", DOC_GUARD_PATTERNS),
        ("mcp", DOC_MCP_PATTERNS),
    )
    for rel in ("ROADMAP.md", "README.md"):
        p = repo_root / rel
        if not p.is_file() or _is_link_or_junction(p):
            continue
        for line_no, line in enumerate(p.read_text(encoding="utf-8-sig").splitlines(), start=1):
            for kind, patterns in pattern_map:
                for pat in patterns:
                    for m in pat.finditer(line):
                        claims[kind].append({"file": rel, "line": line_no, "value": int(m.group(1))})
    return claims


def check_test_counts_consistency(repo_root: Path, *, strict_docs: bool = False) -> tuple[dict[str, Any], dict[str, Any]]:
    counts, disc_errors, disc_warnings = discover_static_test_counts(repo_root)
    if disc_errors:
        return (
            _make_check("test_counts_consistency", "FAIL", "; ".join(disc_errors), {"counts": counts, "errors": disc_errors}),
            counts,
        )

    claims = _extract_doc_test_claims(repo_root)
    errors: list[str] = []
    warnings: list[str] = list(disc_warnings)

    # Require total & python claims in BOTH ROADMAP.md and README.md individually so silent drift cannot pass
    for req_doc in ("ROADMAP.md", "README.md"):
        if not any(c["file"] == req_doc for c in claims["total"]):
            errors.append(f"Expected automated open-core test total claim in {req_doc} but found none")
        if not any(c["file"] == req_doc for c in claims["python"]):
            errors.append(f"Expected Python test count claim in {req_doc} but found none")

    # 1. Internal cross-doc consistency: every mention of the same metric across docs must agree
    doc_values: dict[str, int | None] = {}
    for kind in ("total", "python", "node", "guard", "mcp"):
        vals = sorted({c["value"] for c in claims[kind]})
        if len(vals) > 1:
            locs = [f"{c['file']}:{c['line']}={c['value']}" for c in claims[kind]]
            errors.append(f"Cross-doc {kind} count mismatch: {', '.join(locs)}")
            doc_values[kind] = None
        elif len(vals) == 1:
            doc_values[kind] = vals[0]
        else:
            doc_values[kind] = None

    # 2. Arithmetic consistency across claimed doc values
    if doc_values["guard"] is not None and doc_values["mcp"] is not None and doc_values["node"] is not None:
        if doc_values["guard"] + doc_values["mcp"] != doc_values["node"]:
            errors.append(
                f"Doc arithmetic mismatch: guard({doc_values['guard']}) + mcp({doc_values['mcp']}) != node({doc_values['node']})"
            )
    derived_node = (
        doc_values["node"]
        if doc_values["node"] is not None
        else (
            doc_values["guard"] + doc_values["mcp"]
            if doc_values["guard"] is not None and doc_values["mcp"] is not None
            else None
        )
    )
    if doc_values["total"] is not None and doc_values["python"] is not None and derived_node is not None:
        if doc_values["python"] + derived_node != doc_values["total"]:
            errors.append(
                f"Doc arithmetic mismatch: python({doc_values['python']}) + node({derived_node}) != total({doc_values['total']})"
            )

    # 3. Compare doc claims against live statically discovered counts
    for kind in ("total", "python", "node", "guard", "mcp"):
        claimed = doc_values[kind]
        if claimed is None:
            continue
        actual = counts[kind]
        if claimed > actual:
            errors.append(f"Doc overclaims {kind} tests: docs={claimed} > discovered={actual}")
        elif claimed < actual:
            msg = f"Doc snapshot trails HEAD for {kind} tests: docs={claimed} < discovered={actual}"
            if strict_docs:
                errors.append(msg)
            else:
                warnings.append(msg)

    details = {
        "discovered": counts,
        "doc_values": doc_values,
        "claims_matched": {k: len(v) for k, v in claims.items()},
        "strict_docs": strict_docs,
        "errors": errors,
        "warnings": warnings,
    }
    if errors:
        return _make_check("test_counts_consistency", "FAIL", "; ".join(errors), details), counts
    if warnings:
        return (
            _make_check(
                "test_counts_consistency",
                "WARN",
                f"Discovered {counts['total']} ({counts['python']} Py + {counts['node']} Node); "
                + "; ".join(warnings[:3]),
                details,
            ),
            counts,
        )
    return (
        _make_check(
            "test_counts_consistency",
            "PASS",
            f"Discovered {counts['total']} ({counts['python']} Py + {counts['node']} Node: {counts['guard']} guard + {counts['mcp']} MCP); docs aligned",
            details,
        ),
        counts,
    )


# ---------------------------------------------------------------------------
# 7. Git user.email & .agents/local/ hygiene
# ---------------------------------------------------------------------------
def _run_git(repo_root: Path, args: list[str]) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-c", "core.quotePath=false", *args],
        cwd=str(repo_root),
        capture_output=True,
        timeout=5,
        check=False,
    )


def _is_sensitive_tracked_path(rel_posix: str) -> bool:
    norm = rel_posix.replace("\\", "/").strip().lstrip("./")
    if not norm:
        return False
    low = norm.lower()
    base = PurePosixPath(low).name
    if base not in ALLOWED_ENV_TEMPLATES and (base == ".env" or base.startswith(".env.")):
        return True
    if base.endswith((".pem", ".key", ".p12")):
        return True
    if (
        low.startswith(("packs/", "dist/public/packs/", "packages/web/public/packs/", "tmp/"))
        and (base.endswith("-bundle.json") or (not low.startswith("tmp/") and base == "latest.json"))
    ):
        return True
    return False


def check_git_hygiene(repo_root: Path) -> tuple[dict[str, Any], list[str] | None]:
    errors: list[str] = []

    if not (repo_root / ".git").exists():
        return _make_check("git_hygiene", "FAIL", "Not a git repository (.git missing)"), None

    email_proc = _run_git(repo_root, ["config", "--get", "user.email"])
    email = email_proc.stdout.decode("utf-8", errors="replace").strip() if email_proc.returncode == 0 else ""
    if email != EXPECTED_GIT_EMAIL:
        errors.append(f"git user.email is {email!r} (expected {EXPECTED_GIT_EMAIL!r})")

    for env_key in ("GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL"):
        env_val = os.environ.get(env_key, "").strip()
        if env_val and env_val != EXPECTED_GIT_EMAIL:
            errors.append(f"env {env_key} is {env_val!r} (expected {EXPECTED_GIT_EMAIL!r})")

    # Test a path INSIDE .agents/local/ so trailing-slash .gitignore works even when dir is absent on CI
    ignore_proc = _run_git(repo_root, ["check-ignore", "-q", ".agents/local/blocklist.json"])
    if ignore_proc.returncode != 0:
        errors.append(".agents/local/ is NOT ignored by .gitignore")

    # Single tracked + staged listing reused for .agents/local/, sensitive-file & blocklist checks
    all_tracked_proc = _run_git(repo_root, ["ls-files", "-z"])
    tracked_list = (
        [p for p in all_tracked_proc.stdout.decode("utf-8", errors="replace").split("\x00") if p]
        if all_tracked_proc.returncode == 0
        else []
    )
    all_staged_proc = _run_git(repo_root, ["diff", "--cached", "--name-only", "-z"])
    staged_list = (
        [p for p in all_staged_proc.stdout.decode("utf-8", errors="replace").split("\x00") if p]
        if all_staged_proc.returncode == 0
        else []
    )

    local_tracked_list = [p for p in tracked_list if p.lower() == ".agents/local" or p.lower().startswith(".agents/local/")]
    if local_tracked_list:
        errors.append(f"Tracked files under .agents/local/: {local_tracked_list}")

    local_staged_list = [p for p in staged_list if p.lower() == ".agents/local" or p.lower().startswith(".agents/local/")]
    if local_staged_list:
        errors.append(f"Staged files under .agents/local/: {local_staged_list}")

    sensitive_hits = sorted({p for p in (*tracked_list, *staged_list) if _is_sensitive_tracked_path(p)})
    if sensitive_hits:
        errors.append(f"Tracked/staged sensitive or gated files: {sensitive_hits}")

    details = {
        "user_email": email,
        "local_ignored": ignore_proc.returncode == 0,
        "tracked_local": local_tracked_list,
        "staged_local": local_staged_list,
        "sensitive_hits": sensitive_hits,
    }
    if errors:
        return _make_check("git_hygiene", "FAIL", "; ".join(errors), details), tracked_list
    return (
        _make_check(
            "git_hygiene",
            "PASS",
            "user.email verified, .agents/local/ ignored & clean, 0 sensitive tracked files",
            details,
        ),
        tracked_list,
    )


# ---------------------------------------------------------------------------
# 8. Runtime local blocklist scan (NEVER echoes raw terms)
# ---------------------------------------------------------------------------
def _load_local_blocklist(repo_root: Path) -> tuple[bool, list[str], str | None]:
    """Load optional gitignored .agents/local/blocklist.json safely (fail-closed on corruption)."""
    agents_dir = repo_root / ".agents"
    local_dir = agents_dir / "local"
    bl_path = local_dir / "blocklist.json"

    for ancestor in (agents_dir, local_dir):
        if _is_ancestor_link_or_junction(ancestor):
            return True, [], "Symlink/junction disallowed on .agents/local/blocklist.json ancestor (fail-closed)"
        try:
            anc_st = os.lstat(ancestor)
        except FileNotFoundError:
            return False, [], None
        except OSError:
            return True, [], "Failed to stat .agents/local/blocklist.json ancestor (fail-closed)"
        if not stat.S_ISDIR(anc_st.st_mode):
            return True, [], ".agents/local/blocklist.json ancestor is not a directory (fail-closed)"

    if _is_link_or_junction(bl_path):
        return True, [], ".agents/local/blocklist.json is not a regular file"

    try:
        st = os.lstat(bl_path)
    except FileNotFoundError:
        return False, [], None
    except OSError:
        return True, [], "Failed to stat .agents/local/blocklist.json (fail-closed)"
    if not stat.S_ISREG(st.st_mode):
        return True, [], ".agents/local/blocklist.json is not a regular file"
    if st.st_size > MAX_DEVTO_DRAFT_BYTES:
        return True, [], f".agents/local/blocklist.json exceeds {MAX_DEVTO_DRAFT_BYTES} byte cap (fail-closed)"

    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(bl_path, open_flags)
    except OSError:
        return True, [], "Failed to open .agents/local/blocklist.json (fail-closed)"
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or fst.st_size > MAX_DEVTO_DRAFT_BYTES:
            return True, [], ".agents/local/blocklist.json is not a valid bounded regular file (fail-closed)"
        if (st.st_ino or fst.st_ino) and (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
            return True, [], ".agents/local/blocklist.json changed during open (fail-closed)"
        fh = os.fdopen(fd, "rb")
        fd = -1
        with fh:
            raw = fh.read(MAX_DEVTO_DRAFT_BYTES + 1)
    except OSError:
        return True, [], "Failed to read .agents/local/blocklist.json (fail-closed)"
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass

    if len(raw) > MAX_DEVTO_DRAFT_BYTES or b"\x00" in raw:
        return True, [], ".agents/local/blocklist.json invalid or exceeds size cap (fail-closed)"
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except Exception:
        return True, [], "Failed to parse .agents/local/blocklist.json (fail-closed)"

    if not isinstance(parsed, dict) or not isinstance(parsed.get("caseInsensitiveTerms"), list):
        return (
            True,
            [],
            "Invalid .agents/local/blocklist.json schema (expected caseInsensitiveTerms array; fail-closed)",
        )

    terms: list[str] = []
    for entry in parsed["caseInsensitiveTerms"]:
        if not isinstance(entry, str):
            return (
                True,
                [],
                "Invalid .agents/local/blocklist.json schema (non-string entry in caseInsensitiveTerms; fail-closed)",
            )
        stripped = entry.strip().lower()
        if stripped:
            terms.append(stripped)
    return True, terms, None


def check_local_blocklist(repo_root: Path, *, tracked_files: list[str] | None = None) -> dict[str, Any]:
    present, terms, load_err = _load_local_blocklist(repo_root)
    if not present:
        return _make_check("local_blocklist_scan", "PASS", ".agents/local/blocklist.json absent (skipped)", {"present": False})
    if load_err is not None:
        return _make_check("local_blocklist_scan", "FAIL", load_err, {"present": True})
    if not terms:
        return _make_check("local_blocklist_scan", "PASS", "Local blocklist loaded (0 active terms)", {"present": True, "term_count": 0})

    # Enumerate tracked + non-ignored untracked files via git when available
    rel_paths: list[str] = []
    if (repo_root / ".git").exists():
        if tracked_files is not None:
            rel_paths.extend(tracked_files)
            untracked = _run_git(repo_root, ["ls-files", "-o", "--exclude-standard", "-z"])
            if untracked.returncode == 0:
                rel_paths.extend(p for p in untracked.stdout.decode("utf-8", errors="replace").split("\x00") if p)
        else:
            proc = _run_git(repo_root, ["ls-files", "-co", "--exclude-standard", "-z"])
            if proc.returncode == 0:
                rel_paths = [p for p in proc.stdout.decode("utf-8", errors="replace").split("\x00") if p]
    if not rel_paths:
        skip_dirs = {".git", "tmp", "node_modules", "__pycache__", ".venv", "venv"}
        for dirpath, dirnames, filenames in os.walk(repo_root):
            dirnames[:] = [
                d
                for d in dirnames
                if d not in skip_dirs and not _is_link_or_junction(Path(dirpath) / d)
            ]
            for fn in filenames:
                rel = Path(dirpath, fn).relative_to(repo_root).as_posix()
                if not rel.lower().startswith(".agents/local/"):
                    rel_paths.append(rel)

    hits: list[str] = []
    scanned = 0
    for rel in sorted(set(rel_paths)):
        norm_low = rel.replace("\\", "/").lower()
        if norm_low == ".agents/local/blocklist.json" or norm_low.startswith(".agents/local/"):
            continue
        full = repo_root / rel
        if not full.is_file() or _is_link_or_junction(full):
            continue
        try:
            raw = full.read_bytes()
        except OSError:
            continue
        if b"\x00" in raw[:4096]:
            continue
        text = raw.decode("utf-8", errors="ignore").lower()
        scanned += 1
        for idx, term in enumerate(terms, start=1):
            if term in text:
                # Find first matching line number without ever echoing the raw term
                line_no = 1
                for ln_idx, line in enumerate(text.splitlines(), start=1):
                    if term in line:
                        line_no = ln_idx
                        break
                hits.append(f"{rel}:{line_no} (entry #{idx})")

    if hits:
        return _make_check(
            "local_blocklist_scan",
            "FAIL",
            f"Matched {len(hits)} local clean-room blocklist policy violation(s) across {scanned} files",
            {"present": True, "term_count": len(terms), "files_scanned": scanned, "hits": hits},
        )
    return _make_check(
        "local_blocklist_scan",
        "PASS",
        f"0 matches across {scanned} tracked/untracked text files ({len(terms)} policy entries)",
        {"present": True, "term_count": len(terms), "files_scanned": scanned},
    )


# ---------------------------------------------------------------------------
# 8b. Runtime local milestones reminder (.agents/local/milestones.json, WARN-only when due)
# ---------------------------------------------------------------------------
def check_local_milestones(
    repo_root: Path,
    *,
    today_utc: date | None = None,
) -> dict[str, Any]:
    ms_path = repo_root / ".agents" / "local" / "milestones.json"
    if not ms_path.exists() and not _is_link_or_junction(ms_path):
        return _make_check(
            "local_milestones",
            "PASS",
            ".agents/local/milestones.json absent (skipped)",
            {"present": False},
        )
    if _is_link_or_junction(ms_path) or not ms_path.is_file():
        return _make_check(
            "local_milestones",
            "FAIL",
            ".agents/local/milestones.json is not a regular file",
            {"present": True},
        )

    try:
        parsed = json.loads(ms_path.read_text(encoding="utf-8-sig"))
    except Exception:
        return _make_check(
            "local_milestones",
            "FAIL",
            "Failed to parse .agents/local/milestones.json (fail-closed)",
            {"present": True},
        )
    if not isinstance(parsed, dict) or not isinstance(parsed.get("milestones"), list):
        return _make_check(
            "local_milestones",
            "FAIL",
            "Invalid .agents/local/milestones.json schema (expected milestones array; fail-closed)",
            {"present": True},
        )

    today = today_utc if today_utc is not None else datetime.now(timezone.utc).date()
    due: list[dict[str, str]] = []
    status_counts: dict[str, int] = {}

    for idx, entry in enumerate(parsed["milestones"]):
        if not isinstance(entry, dict):
            return _make_check(
                "local_milestones",
                "FAIL",
                f"Invalid milestone entry #{idx + 1} in .agents/local/milestones.json (expected object)",
                {"present": True},
            )
        mid = entry.get("id")
        status = entry.get("status")
        trig_raw = entry.get("trigger_after_utc")
        if not isinstance(mid, str) or not mid.strip():
            return _make_check(
                "local_milestones",
                "FAIL",
                f"Milestone entry #{idx + 1} missing non-empty string id",
                {"present": True},
            )
        if status not in VALID_MILESTONE_STATUSES:
            return _make_check(
                "local_milestones",
                "FAIL",
                f"Milestone {mid!r} has invalid status {status!r}",
                {"present": True},
            )
        status_counts[status] = status_counts.get(status, 0) + 1

        trig_date: date | None = None
        if trig_raw is not None:
            if not isinstance(trig_raw, str) or not ISO_DATE_RE.fullmatch(trig_raw):
                return _make_check(
                    "local_milestones",
                    "FAIL",
                    f"Milestone {mid!r} has invalid trigger_after_utc {trig_raw!r} (expected YYYY-MM-DD)",
                    {"present": True},
                )
            try:
                trig_date = date.fromisoformat(trig_raw)
            except ValueError:
                return _make_check(
                    "local_milestones",
                    "FAIL",
                    f"Milestone {mid!r} has out-of-range trigger_after_utc {trig_raw!r}",
                    {"present": True},
                )
        if status == "pending":
            if trig_date is None:
                return _make_check(
                    "local_milestones",
                    "FAIL",
                    f"Pending milestone {mid!r} requires valid trigger_after_utc (YYYY-MM-DD)",
                    {"present": True},
                )
            if today >= trig_date:
                due.append({"id": mid.strip(), "trigger_after_utc": trig_date.isoformat()})

    details = {
        "present": True,
        "today_utc": today.isoformat(),
        "status_counts": status_counts,
        "due": due,
    }
    if due:
        due_str = ", ".join(f"{d['id']} (due {d['trigger_after_utc']})" for d in due)
        return _make_check(
            "local_milestones",
            "WARN",
            f"{len(due)} local milestone(s) reached trigger date: {due_str}",
            details,
        )
    return _make_check(
        "local_milestones",
        "PASS",
        f"0 due milestones on {today.isoformat()} (tracked={len(parsed['milestones'])})",
        details,
    )


# ---------------------------------------------------------------------------
# 9. tmp/ size warning (+ opt-in --prune-tmp, symlink/junction safe)
# ---------------------------------------------------------------------------
def _unlink_or_rmdir_link(entry: Path) -> None:
    """Remove a symlink or Windows NTFS junction without traversing its target."""
    if hasattr(entry, "is_junction"):
        try:
            if entry.is_junction():
                entry.rmdir()
                return
        except OSError:
            pass
    try:
        entry.unlink()
    except OSError:
        if os.name == "nt":
            entry.rmdir()
        else:
            raise


def _safe_remove_tree_entry(entry: Path) -> None:
    if _is_link_or_junction(entry):
        _unlink_or_rmdir_link(entry)
        return
    try:
        st = os.lstat(entry)
    except FileNotFoundError:
        return
    if stat.S_ISDIR(st.st_mode):
        for child in list(entry.iterdir()):
            _safe_remove_tree_entry(child)
        try:
            entry.rmdir()
        except PermissionError:
            os.chmod(entry, stat.S_IRWXU)
            entry.rmdir()
    else:
        try:
            entry.unlink()
        except PermissionError:
            os.chmod(entry, stat.S_IRUSR | stat.S_IWUSR)
            entry.unlink()


def _measure_dir_safe(root_dir: Path) -> tuple[int, int]:
    total_bytes = 0
    file_count = 0
    for dirpath, dirnames, filenames in os.walk(root_dir, followlinks=False):
        dp = Path(dirpath)
        dirnames[:] = [d for d in dirnames if not _is_link_or_junction(dp / d)]
        for fn in filenames:
            fp = dp / fn
            if _is_link_or_junction(fp):
                continue
            try:
                total_bytes += fp.stat().st_size
                file_count += 1
            except OSError:
                continue
    return total_bytes, file_count


def check_tmp_hygiene(
    repo_root: Path,
    *,
    warn_mb: float = DEFAULT_TMP_WARN_MB,
    prune_tmp: bool = False,
) -> dict[str, Any]:
    tmp_dir = repo_root / "tmp"
    warn_bytes = int(warn_mb * 1024 * 1024)

    if not tmp_dir.exists() and not _is_link_or_junction(tmp_dir):
        return _make_check("tmp_size", "PASS", "tmp/ absent (0 B)", {"exists": False, "bytes": 0, "files": 0})
    if _is_link_or_junction(tmp_dir):
        return _make_check("tmp_size", "FAIL", "tmp/ is a symlink or junction (refused)", {"exists": True, "symlink": True})
    if not tmp_dir.is_dir():
        return _make_check("tmp_size", "WARN", "tmp exists but is not a directory", {"exists": True})

    resolved_root = repo_root.resolve()
    resolved_tmp = tmp_dir.resolve()
    try:
        resolved_tmp.relative_to(resolved_root)
    except ValueError:
        return _make_check("tmp_size", "FAIL", "tmp/ resolves outside repository root (refused)")

    before_bytes, before_files = _measure_dir_safe(tmp_dir)
    pruned_entries = 0
    if prune_tmp:
        for child in sorted(tmp_dir.iterdir(), key=lambda p: p.name):
            _safe_remove_tree_entry(child)
            pruned_entries += 1
        after_bytes, after_files = _measure_dir_safe(tmp_dir)
        return _make_check(
            "tmp_size",
            "PASS",
            f"Pruned {pruned_entries} top-level entry(ies) under tmp/ (freed {before_bytes} B; remaining {after_bytes} B)",
            {
                "pruned": True,
                "pruned_entries": pruned_entries,
                "freed_bytes": before_bytes - after_bytes,
                "before_files": before_files,
                "bytes": after_bytes,
                "files": after_files,
            },
        )

    mb = round(before_bytes / (1024.0 * 1024.0), 2)
    if before_bytes > warn_bytes:
        return _make_check(
            "tmp_size",
            "WARN",
            f"tmp/ is {mb:.2f} MB ({before_files} files) > {warn_mb:g} MB threshold; run with --prune-tmp to clean",
            {"bytes": before_bytes, "mb": mb, "files": before_files, "warn_bytes": warn_bytes},
        )
    return _make_check(
        "tmp_size",
        "PASS",
        f"tmp/ is {mb:.2f} MB ({before_files} files, threshold {warn_mb:g} MB)",
        {"bytes": before_bytes, "mb": mb, "files": before_files, "warn_bytes": warn_bytes},
    )


# ---------------------------------------------------------------------------
# 10. --verify-archives <dir>: 4-archive release hygiene (1:1 with release.yml)
# ---------------------------------------------------------------------------
def _normalize_safe_member(raw_name: str, archive_name: str) -> PurePosixPath:
    if not raw_name:
        raise AssertionError(f"Empty member name in {archive_name}")
    if "\x00" in raw_name:
        raise AssertionError(f"NUL byte in member {raw_name!r} in {archive_name}")
    if raw_name.startswith("/"):
        raise AssertionError(f"Absolute path member {raw_name!r} in {archive_name}")
    if "\\" in raw_name:
        raise AssertionError(f"Backslash path member {raw_name!r} in {archive_name}")
    p = PurePosixPath(raw_name)
    if p.is_absolute() or not p.parts:
        raise AssertionError(f"Invalid member path {raw_name!r} in {archive_name}")
    if ".." in p.parts:
        raise AssertionError(f"Path traversal member {raw_name!r} in {archive_name}")
    if any(":" in part for part in p.parts):
        raise AssertionError(f"Colon/drive-letter path member {raw_name!r} in {archive_name}")
    return p


def _assert_member_hygiene(p: PurePosixPath, archive_name: str) -> None:
    for part in p.parts:
        low = part.lower()
        if low in (".agents", "tmp", ".git"):
            raise AssertionError(f"Forbidden clean-room/temp member {p.as_posix()!r} in {archive_name}")
        if (low == ".env" or low.startswith(".env.")) and low != ".env.example":
            raise AssertionError(f"Forbidden secret .env member {p.as_posix()!r} in {archive_name}")
        if low.endswith((".pem", ".key", ".p12")):
            raise AssertionError(f"Forbidden key/cert member {p.as_posix()!r} in {archive_name}")
        if low.endswith("-bundle.json"):
            raise AssertionError(f"Forbidden gated bundle member {p.as_posix()!r} in {archive_name}")


def _assert_no_file_shadows_dir(all_paths: list[PurePosixPath], file_paths: set[str], archive_name: str) -> None:
    folded_files = {fp.casefold() for fp in file_paths}
    for p in all_paths:
        for parent in p.parents:
            if parent.parts and parent.as_posix().casefold() in folded_files:
                raise AssertionError(
                    f"File member {parent.as_posix()!r} shadows parent directory of {p.as_posix()!r} in {archive_name}"
                )


def _read_bounded_zip(zf: zipfile.ZipFile, zi: zipfile.ZipInfo, archive_name: str) -> bytes:
    if zi.file_size > MAX_ARCHIVE_MEMBER_BYTES:
        raise AssertionError(f"Member {zi.filename!r} exceeds {MAX_ARCHIVE_MEMBER_BYTES} byte cap in {archive_name}")
    with zf.open(zi, "r") as fh:
        data = fh.read(MAX_ARCHIVE_MEMBER_BYTES + 1)
    if len(data) > MAX_ARCHIVE_MEMBER_BYTES:
        raise AssertionError(f"Member {zi.filename!r} exceeds {MAX_ARCHIVE_MEMBER_BYTES} byte cap in {archive_name}")
    return data


def _read_bounded_tar(tf: tarfile.TarFile, member: tarfile.TarInfo, archive_name: str) -> bytes:
    if member.size > MAX_ARCHIVE_MEMBER_BYTES:
        raise AssertionError(f"Member {member.name!r} exceeds {MAX_ARCHIVE_MEMBER_BYTES} byte cap in {archive_name}")
    fh = tf.extractfile(member)
    if fh is None:
        raise AssertionError(f"Unable to extract {member.name!r} from {archive_name}")
    with fh:
        data = fh.read(MAX_ARCHIVE_MEMBER_BYTES + 1)
    if len(data) > MAX_ARCHIVE_MEMBER_BYTES:
        raise AssertionError(f"Member {member.name!r} exceeds {MAX_ARCHIVE_MEMBER_BYTES} byte cap in {archive_name}")
    return data


def _inspect_tarball(
    archive_path: Path, expected_root: str
) -> tuple[tarfile.TarFile, dict[str, tarfile.TarInfo], dict[str, tarfile.TarInfo]]:
    tf = tarfile.open(archive_path, "r:gz")
    try:
        seen: set[str] = set()
        seen_folded: set[str] = set()
        all_paths: list[PurePosixPath] = []
        files: dict[str, tarfile.TarInfo] = {}
        dirs: dict[str, tarfile.TarInfo] = {}
        for m in tf.getmembers():
            p = _normalize_safe_member(m.name, archive_path.name)
            norm = p.as_posix()
            folded = norm.casefold()
            if norm in seen:
                raise AssertionError(f"Duplicate tar member {m.name!r} in {archive_path.name}")
            if folded in seen_folded:
                raise AssertionError(f"Case-colliding tar member {m.name!r} in {archive_path.name}")
            seen.add(norm)
            seen_folded.add(folded)
            all_paths.append(p)
            _assert_member_hygiene(p, archive_path.name)
            if not (m.isfile() or m.isdir()):
                raise AssertionError(
                    f"Non-regular/non-directory tar member {m.name!r} (type={m.type!r}) in {archive_path.name}"
                )
            if p.parts[0] != expected_root:
                raise AssertionError(
                    f"Unexpected archive root {p.parts[0]!r} for member {m.name!r} in {archive_path.name} (expected {expected_root!r})"
                )
            if m.isfile():
                files[norm] = m
            else:
                if m.size != 0:
                    raise AssertionError(
                        f"Non-empty directory tar member {m.name!r} (size={m.size}) in {archive_path.name}"
                    )
                dirs[norm] = m
        _assert_no_file_shadows_dir(all_paths, set(files.keys()), archive_path.name)
        return tf, files, dirs
    except BaseException:
        tf.close()
        raise


def _verify_tar_schemas(
    tf: tarfile.TarFile,
    archive_name: str,
    label: str,
    schema_prefix: tuple[str, ...],
    files: dict[str, tarfile.TarInfo],
    dirs: dict[str, tarfile.TarInfo],
    expected_bytes: dict[str, bytes],
) -> None:
    prefix_len = len(schema_prefix)
    for d_norm in dirs:
        parts = PurePosixPath(d_norm).parts
        if parts[:prefix_len] == schema_prefix and len(parts) > prefix_len:
            raise AssertionError(f"Unexpected directory under {'/'.join(schema_prefix)}/: {d_norm!r} in {archive_name}")
    schema_entries: dict[str, tarfile.TarInfo] = {}
    for f_norm, m in files.items():
        parts = PurePosixPath(f_norm).parts
        if parts[:prefix_len] != schema_prefix:
            continue
        if len(parts) != prefix_len + 1:
            raise AssertionError(f"Unexpected nested {label} schema entry {m.name!r} in {archive_name}")
        schema_entries[parts[prefix_len]] = m
    if set(schema_entries.keys()) != set(expected_bytes.keys()):
        raise AssertionError(
            f"{label} schemas mismatch in {archive_name}: found={sorted(schema_entries)}, expected={sorted(expected_bytes)}"
        )
    for name, raw in expected_bytes.items():
        if _read_bounded_tar(tf, schema_entries[name], archive_name) != raw:
            raise AssertionError(f"Content mismatch for {'/'.join(schema_prefix)}/{name} in {archive_name}")


def check_release_archives(repo_root: Path, archives_dir: Path) -> dict[str, Any]:
    try:
        versions, _, ver_errors = read_manifest_versions(repo_root)
        if ver_errors or len(set(versions.values())) != 1:
            raise AssertionError(f"Manifest version parity failed before archive verification: {ver_errors or versions}")
        ver = next(iter(versions.values()))

        schema_dir = repo_root / "packages" / "cli" / "vericrate_cli" / "schemas"
        expected_schemas = sorted(p.name for p in schema_dir.glob("*.json"))
        for required in REQUIRED_CLI_SCHEMAS:
            if required not in expected_schemas:
                raise AssertionError(f"Missing required CLI schema source: {required}")
        expected_bytes: dict[str, bytes] = {}
        for name in expected_schemas:
            sp = schema_dir / name
            if not sp.is_file() or _is_link_or_junction(sp):
                raise AssertionError(f"Invalid CLI schema file: {sp}")
            raw = sp.read_bytes()
            if not raw or raw.startswith(b"\xef\xbb\xbf"):
                raise AssertionError(f"Empty or BOM CLI schema file: {sp}")
            json.loads(raw.decode("utf-8"))
            expected_bytes[name] = raw

        fb_source = repo_root / "packages" / "mcp" / "catalog.fallback.json"
        if not fb_source.is_file() or _is_link_or_junction(fb_source):
            raise AssertionError(f"Invalid fallback catalog source: {fb_source}")
        expected_fb = fb_source.read_bytes()
        if not expected_fb or expected_fb.startswith(b"\xef\xbb\xbf"):
            raise AssertionError(f"Empty or BOM fallback catalog source: {fb_source}")
        json.loads(expected_fb.decode("utf-8"))

        if not archives_dir.is_dir() or _is_link_or_junction(archives_dir):
            raise AssertionError(f"Archives directory missing or symlink: {archives_dir}")

        pypi_dir = archives_dir / "pypi"
        npm_dir = archives_dir / "npm"
        if not pypi_dir.is_dir() or _is_link_or_junction(pypi_dir):
            raise AssertionError(f"Missing or symlink PyPI archive dir: {pypi_dir}")
        if not npm_dir.is_dir() or _is_link_or_junction(npm_dir):
            raise AssertionError(f"Missing or symlink npm archive dir: {npm_dir}")

        pypi_entries = sorted(pypi_dir.iterdir())
        if len(pypi_entries) != 2:
            raise AssertionError(f"Expected exactly 2 PyPI artifacts, found: {[p.name for p in pypi_entries]}")
        for entry in pypi_entries:
            if not entry.is_file() or _is_link_or_junction(entry):
                raise AssertionError(f"Non-regular PyPI artifact: {entry}")
        wheels = [p for p in pypi_entries if fnmatch.fnmatch(p.name, f"vericrate-{ver}-*.whl")]
        if len(wheels) != 1:
            raise AssertionError(f"Expected 1 wheel matching vericrate-{ver}-*.whl, found: {[p.name for p in pypi_entries]}")
        wheel_path = wheels[0]
        sdist_path = pypi_dir / f"vericrate-{ver}.tar.gz"
        if sdist_path not in pypi_entries:
            raise AssertionError(f"Expected sdist {sdist_path.name}, found: {[p.name for p in pypi_entries]}")

        with zipfile.ZipFile(wheel_path, "r") as zf:
            seen_wheel: set[str] = set()
            seen_wheel_folded: set[str] = set()
            wheel_all_paths: list[PurePosixPath] = []
            wheel_file_paths: set[str] = set()
            wheel_schema_entries: dict[str, zipfile.ZipInfo] = {}
            total_uncompressed = 0
            for zi in zf.infolist():
                p = _normalize_safe_member(zi.filename, wheel_path.name)
                norm = p.as_posix()
                folded = norm.casefold()
                if norm in seen_wheel:
                    raise AssertionError(f"Duplicate wheel member {zi.filename!r} in {wheel_path.name}")
                if folded in seen_wheel_folded:
                    raise AssertionError(f"Case-colliding wheel member {zi.filename!r} in {wheel_path.name}")
                seen_wheel.add(norm)
                seen_wheel_folded.add(folded)
                wheel_all_paths.append(p)
                _assert_member_hygiene(p, wheel_path.name)

                if zi.file_size > MAX_ARCHIVE_MEMBER_BYTES:
                    raise AssertionError(
                        f"Member {zi.filename!r} exceeds {MAX_ARCHIVE_MEMBER_BYTES} byte cap in {wheel_path.name}"
                    )
                total_uncompressed += max(0, zi.file_size)
                if total_uncompressed > MAX_ARCHIVE_TOTAL_BYTES:
                    raise AssertionError(
                        f"Wheel {wheel_path.name} exceeds cumulative {MAX_ARCHIVE_TOTAL_BYTES} byte cap"
                    )

                mode = zi.external_attr >> 16
                fmt = stat.S_IFMT(mode)
                if zi.is_dir():
                    if fmt not in (0, stat.S_IFDIR):
                        raise AssertionError(f"Non-directory file mode {oct(mode)} on {zi.filename!r} in {wheel_path.name}")
                    if zi.file_size != 0 or _read_bounded_zip(zf, zi, wheel_path.name) != b"":
                        raise AssertionError(f"Non-empty directory entry {zi.filename!r} in {wheel_path.name}")
                else:
                    if fmt not in (0, stat.S_IFREG):
                        raise AssertionError(f"Non-regular file mode {oct(mode)} for {zi.filename!r} in {wheel_path.name}")
                    wheel_file_paths.add(norm)

                if p.parts[:2] != ("vericrate_cli", "schemas"):
                    continue
                if zi.is_dir() and len(p.parts) == 2:
                    continue
                if len(p.parts) != 3 or zi.is_dir():
                    raise AssertionError(f"Unexpected wheel schema member {zi.filename!r} in {wheel_path.name}")
                wheel_schema_entries[p.parts[2]] = zi

            # Verify zip CRC integrity only after size/hygiene caps are enforced on infolist
            bad_member = zf.testzip()
            if bad_member is not None:
                raise AssertionError(f"Corrupted zip member {bad_member!r} in {wheel_path.name}")

            _assert_no_file_shadows_dir(wheel_all_paths, wheel_file_paths, wheel_path.name)
            if set(wheel_schema_entries.keys()) != set(expected_bytes.keys()):
                raise AssertionError(
                    f"Wheel schemas mismatch in {wheel_path.name}: found={sorted(wheel_schema_entries)}, expected={sorted(expected_bytes)}"
                )
            for name, raw in expected_bytes.items():
                if _read_bounded_zip(zf, wheel_schema_entries[name], wheel_path.name) != raw:
                    raise AssertionError(f"Content mismatch for vericrate_cli/schemas/{name} in {wheel_path.name}")

        sdist_root = f"vericrate-{ver}"
        tf, sdist_files, sdist_dirs = _inspect_tarball(sdist_path, sdist_root)
        with tf:
            _verify_tar_schemas(
                tf, sdist_path.name, "Sdist", (sdist_root, "vericrate_cli", "schemas"), sdist_files, sdist_dirs, expected_bytes
            )

        npm_entries = sorted(npm_dir.iterdir())
        if len(npm_entries) != 2:
            raise AssertionError(f"Expected exactly 2 npm tarballs, found: {[p.name for p in npm_entries]}")
        for entry in npm_entries:
            if not entry.is_file() or _is_link_or_junction(entry):
                raise AssertionError(f"Non-regular npm artifact: {entry}")
        cli_tgz = npm_dir / f"vericrate-{ver}.tgz"
        mcp_tgz = npm_dir / f"vericrate-mcp-{ver}.tgz"
        if cli_tgz not in npm_entries or mcp_tgz not in npm_entries:
            raise AssertionError(f"Expected {cli_tgz.name} and {mcp_tgz.name}, found: {[p.name for p in npm_entries]}")

        tf, cli_files, cli_dirs = _inspect_tarball(cli_tgz, "package")
        with tf:
            _verify_tar_schemas(
                tf, cli_tgz.name, "CLI tarball", ("package", "vericrate_cli", "schemas"), cli_files, cli_dirs, expected_bytes
            )

        tf, mcp_files, _ = _inspect_tarball(mcp_tgz, "package")
        with tf:
            if "package/server.mjs" not in mcp_files:
                raise AssertionError(f"Missing package/server.mjs in {mcp_tgz.name}")
            if "package/catalog.fallback.json" not in mcp_files:
                raise AssertionError(f"Missing package/catalog.fallback.json in {mcp_tgz.name}")
            if _read_bounded_tar(tf, mcp_files["package/catalog.fallback.json"], mcp_tgz.name) != expected_fb:
                raise AssertionError(f"Content mismatch for package/catalog.fallback.json in {mcp_tgz.name}")

        archives = [wheel_path.name, sdist_path.name, cli_tgz.name, mcp_tgz.name]
        return _make_check(
            "release_archives",
            "PASS",
            f"Verified all 4 archives ({', '.join(archives)}): schemas, fallback catalog & archive hygiene clean",
            {"version": ver, "archives": archives},
        )
    except Exception as exc:
        return _make_check("release_archives", "FAIL", str(exc))


# ---------------------------------------------------------------------------
# 11. Standalone --check-devto-draft <path> (fail-closed public open-core gate)
# ---------------------------------------------------------------------------
def _read_devto_draft_safe(
    draft_path: Path,
    max_bytes: int = MAX_DEVTO_DRAFT_BYTES,
) -> tuple[str | None, str | None]:
    """Read an external or repo-relative DEV.to draft with symlink/junction, TOCTOU, size, NUL & UTF-8 guards."""
    raw_str = str(draft_path)
    if not raw_str or "\x00" in raw_str:
        return None, "Invalid or NUL-containing draft path (fail-closed)"

    anchored = draft_path if draft_path.is_absolute() else (Path.cwd() / draft_path)
    parts = anchored.parts
    if parts:
        cur = Path(parts[0])
        for part in parts[1:]:
            cur = cur / part
            if part not in (".", "..") and cur != cur.parent and _is_ancestor_link_or_junction(cur):
                return None, "Symlink or NTFS junction disallowed in draft path (fail-closed)"

    abs_path = Path(os.path.abspath(anchored))
    for parent in abs_path.parents:
        if parent != parent.parent and _is_ancestor_link_or_junction(parent):
            return None, "Symlink or NTFS junction disallowed in draft ancestor directory (fail-closed)"

    try:
        st = os.lstat(abs_path)
    except OSError as exc:
        err_msg = exc.strerror or type(exc).__name__
        return None, f"Draft file missing or unreadable ({err_msg})"
    if _is_link_or_junction(abs_path):
        return None, "Draft path must not be a symlink or NTFS junction (fail-closed)"
    if not stat.S_ISREG(st.st_mode):
        return None, "Draft path must be a regular file (fail-closed)"
    if st.st_size > max_bytes:
        return None, f"Draft file exceeds {max_bytes} byte cap ({st.st_size} bytes)"

    open_flags = (
        os.O_RDONLY
        | getattr(os, "O_BINARY", 0)
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(abs_path, open_flags)
    except OSError as exc:
        err_msg = exc.strerror or type(exc).__name__
        return None, f"Failed to open draft file safely ({err_msg})"
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode):
            return None, "Opened draft descriptor is not a regular file (fail-closed)"
        if fst.st_size > max_bytes:
            return None, f"Draft file exceeds {max_bytes} byte cap ({fst.st_size} bytes)"
        if (st.st_ino or fst.st_ino) and (fst.st_dev, fst.st_ino) != (st.st_dev, st.st_ino):
            return None, "Draft file identity changed during open (TOCTOU detected; fail-closed)"
        fh = os.fdopen(fd, "rb")
        fd = -1
        with fh:
            raw = fh.read(max_bytes + 1)
    except OSError as exc:
        err_msg = exc.strerror or type(exc).__name__
        return None, f"Failed to read draft file ({err_msg})"
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass

    if len(raw) > max_bytes:
        return None, f"Draft file exceeds {max_bytes} byte cap"
    if b"\x00" in raw:
        return None, "Draft file contains NUL byte (binary/corrupt content rejected)"
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        return None, f"Draft file is not valid UTF-8 ({exc})"
    if not text.strip():
        return None, "Draft file is empty or whitespace-only (fail-closed)"
    return text.replace("\r\n", "\n").replace("\r", "\n"), None


def _scan_devto_html_comments_outside_fences(lines: list[str]) -> list[dict[str, Any]]:
    """CommonMark §4.5 O(n) fenced code block state machine blocking '<!--' outside fences & unclosed fences."""
    violations: list[dict[str, Any]] = []
    in_fence = False
    fence_open_line = 0
    close_re: re.Pattern[str] | None = None

    for line_no, line in enumerate(lines, start=1):
        if not in_fence:
            m_open = DEVTO_OPEN_FENCE_RE.match(line)
            if m_open:
                marker = m_open.group(1)
                info = m_open.group(2)
                if marker[0] == "`" and "`" in info:
                    if "<!--" in line:
                        violations.append(
                            {
                                "category": "html_comment",
                                "line": line_no,
                                "message": f"line {line_no}: HTML comment ('<!--') disallowed outside fenced code blocks",
                            }
                        )
                    continue
                in_fence = True
                fence_open_line = line_no
                close_re = re.compile(rf"^[ ]{{0,3}}{re.escape(marker[0])}{{{len(marker)},}}[ \t]*$")
                if "<!--" in info:
                    violations.append(
                        {
                            "category": "html_comment",
                            "line": line_no,
                            "message": f"line {line_no}: HTML comment ('<!--') disallowed in fenced code block info string",
                        }
                    )
                continue
            if "<!--" in line:
                violations.append(
                    {
                        "category": "html_comment",
                        "line": line_no,
                        "message": f"line {line_no}: HTML comment ('<!--') disallowed outside fenced code blocks",
                    }
                )
        elif close_re is not None and close_re.match(line):
            in_fence = False
            fence_open_line = 0
            close_re = None

    if in_fence:
        violations.append(
            {
                "category": "unclosed_fence",
                "line": fence_open_line,
                "message": f"line {fence_open_line}: unclosed fenced code block opened at line {fence_open_line} (fail-closed)",
            }
        )
    return violations


def check_devto_draft(repo_root: Path, draft_path: Path) -> dict[str, Any]:
    """Fail-closed public open-core mechanical audit for any outbound DEV.to draft or reply."""
    raw_root = str(repo_root)
    if not raw_root or "\x00" in raw_root:
        err = "Invalid or NUL-containing repository root path (fail-closed)"
        return _make_check("devto_draft_audit", "FAIL", err, {"error": err})
    anchored_root = repo_root if repo_root.is_absolute() else (Path.cwd() / repo_root)
    root_parts = anchored_root.parts
    if root_parts:
        cur_r = Path(root_parts[0])
        for part in root_parts[1:]:
            cur_r = cur_r / part
            if part not in (".", "..") and cur_r != cur_r.parent and _is_ancestor_link_or_junction(cur_r):
                err = "Repository root must not be or traverse a symlink or NTFS junction (fail-closed)"
                return _make_check("devto_draft_audit", "FAIL", err, {"error": err})
    root_abs = Path(os.path.abspath(anchored_root))
    if _is_ancestor_link_or_junction(root_abs):
        err = "Repository root must not be or traverse a symlink or NTFS junction (fail-closed)"
        return _make_check("devto_draft_audit", "FAIL", err, {"error": err})
    for parent in root_abs.parents:
        if parent != parent.parent and _is_ancestor_link_or_junction(parent):
            err = "Repository root must not be or traverse a symlink or NTFS junction (fail-closed)"
            return _make_check("devto_draft_audit", "FAIL", err, {"error": err})
    try:
        root_st = os.lstat(root_abs)
    except OSError:
        err = "Repository root does not exist or is not a directory (fail-closed)"
        return _make_check("devto_draft_audit", "FAIL", err, {"error": err})
    if not stat.S_ISDIR(root_st.st_mode):
        err = "Repository root does not exist or is not a directory (fail-closed)"
        return _make_check("devto_draft_audit", "FAIL", err, {"error": err})
    resolved_root = root_abs.resolve()
    if not resolved_root.exists() or not resolved_root.is_dir():
        err = "Repository root does not exist or is not a directory (fail-closed)"
        return _make_check("devto_draft_audit", "FAIL", err, {"error": err})

    raw_draft = str(draft_path)
    if not raw_draft or "\x00" in raw_draft:
        err = "Invalid or NUL-containing draft path (fail-closed)"
        return _make_check("devto_draft_audit", "FAIL", err, {"error": err})

    target = draft_path if draft_path.is_absolute() else (resolved_root / draft_path)
    draft_name = target.name or "draft"

    text, read_err = _read_devto_draft_safe(target)
    if read_err is not None or text is None:
        return _make_check(
            "devto_draft_audit",
            "FAIL",
            read_err or "Draft file unreadable (fail-closed)",
            {"draft_name": draft_name, "error": read_err},
        )

    lines = text.split("\n")
    violations: list[dict[str, Any]] = []
    seen_keys: set[tuple[str, str, int]] = set()

    def _add_violation(category: str, key: str, line_no: int, message: str) -> None:
        dedup = (category, key, line_no)
        if dedup in seen_keys:
            return
        seen_keys.add(dedup)
        violations.append({"category": category, "line": line_no, "message": message})

    # Category (a): optional local clean-room blocklist (absent=skip, corrupt=fail-closed, never echoes raw term)
    bl_present, bl_terms, bl_err = _load_local_blocklist(resolved_root)
    if bl_err is not None:
        _add_violation("local_blocklist", "load_error", 0, bl_err)
    elif bl_present and bl_terms:
        full_low = text.lower()
        for idx, term in enumerate(bl_terms, start=1):
            if term in full_low:
                matched_lines = [ln for ln, line in enumerate(lines, start=1) if term in line.lower()]
                if matched_lines:
                    for ln in matched_lines:
                        _add_violation(
                            "local_blocklist",
                            f"entry#{idx}",
                            ln,
                            f"line {ln}: matched local clean-room blocklist (entry #{idx})",
                        )
                else:
                    pos = full_low.find(term)
                    start_ln = full_low.count("\n", 0, pos) + 1 if pos >= 0 else 1
                    _add_violation(
                        "local_blocklist",
                        f"entry#{idx}",
                        start_ln,
                        f"line {start_ln}: matched local clean-room blocklist (entry #{idx})",
                    )

    # Category (b): local absolute paths, non-noreply emails, credential token prefixes (including inside fences)
    for label, pat in DEVTO_LOCAL_PATH_PATTERNS:
        for m in pat.finditer(text):
            ln = text.count("\n", 0, m.start()) + 1
            _add_violation("local_path", label, ln, f"line {ln}: forbidden local path pattern ({label})")

    for m in DEVTO_EMAIL_RE.finditer(text):
        domain = m.group(2).lower()
        if domain in DEVTO_ALLOWED_EMAIL_DOMAINS:
            continue
        if DEVTO_SEMVER_DOMAIN_RE.match(domain):
            continue
        ln = text.count("\n", 0, m.start()) + 1
        _add_violation(
            "personal_email",
            "non_noreply_email",
            ln,
            f"line {ln}: forbidden non-noreply email address (only @users.noreply.github.com allowed)",
        )

    for label, pat in DEVTO_CREDENTIAL_PATTERNS:
        for m in pat.finditer(text):
            ln = text.count("\n", 0, m.start()) + 1
            _add_violation("credential_token", label, ln, f"line {ln}: forbidden credential pattern ({label})")

    # Category (c): commercial / gate / private-ops / internal-tool terms (including inside fences & wrapped phrases)
    for label, pat in DEVTO_NONPUBLIC_TERM_PATTERNS:
        for m in pat.finditer(text):
            ln = text.count("\n", 0, m.start()) + 1
            _add_violation("nonpublic_term", label, ln, f"line {ln}: forbidden non-public/internal term ({label})")

    # Category (d): hidden Unicode (Bidi / Tag Block / Variation Selectors / mid-file FEFF, including inside fences)
    for line_no, line in enumerate(lines, start=1):
        cps = _find_hidden_unicode_codepoints(line)
        if cps:
            fmt = ", ".join(f"U+{cp:04X}" for cp in sorted(set(cps)))
            _add_violation(
                "hidden_unicode",
                fmt,
                line_no,
                f"line {line_no}: hidden/bidi/Tag/VS Unicode disallowed ({fmt})",
            )

    # CommonMark §4.5 HTML comment check outside fenced code blocks & unclosed fence rejection
    for fv in _scan_devto_html_comments_outside_fences(lines):
        _add_violation(fv["category"], fv["message"], fv["line"], fv["message"])

    violations.sort(key=lambda v: (v["line"], v["category"], v["message"]))
    details = {
        "draft_name": draft_name,
        "line_count": len(lines),
        "char_count": len(text),
        "blocklist_present": bl_present,
        "blocklist_term_count": len(bl_terms),
        "violation_count": len(violations),
        "violations": violations,
    }
    if violations:
        head = "; ".join(v["message"] for v in violations[:5])
        if len(violations) > 5:
            head += f" (+{len(violations) - 5} more)"
        return _make_check("devto_draft_audit", "FAIL", head, details)
    return _make_check(
        "devto_draft_audit",
        "PASS",
        f"{draft_name} passed public open-core DEV.to draft gate ({len(lines)} lines, 0 violations)",
        details,
    )


# ---------------------------------------------------------------------------
# Runner & CLI
# ---------------------------------------------------------------------------
def run_audit(
    repo_root: Path,
    *,
    expected_version: str | None = None,
    strict_docs: bool = False,
    tmp_warn_mb: float = DEFAULT_TMP_WARN_MB,
    prune_tmp: bool = False,
    verify_archives: Path | None = None,
    check_launch_kit: Path | None = None,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    repo_root = repo_root.resolve()

    git_check, tracked_files = check_git_hygiene(repo_root)
    checks: list[dict[str, Any]] = [
        check_doc_byte_budgets(repo_root),
        check_release_manifest_parity(repo_root, expected_version=expected_version),
        check_schemas_byte_parity(repo_root),
        check_mcp_fallback_parity(repo_root),
        check_open_core_boundary(repo_root, tracked_files=tracked_files),
        check_antigravity_plugin_parity(repo_root),
    ]
    test_check, test_counts = check_test_counts_consistency(repo_root, strict_docs=strict_docs)
    checks.append(test_check)
    checks.append(git_check)
    checks.append(check_local_blocklist(repo_root, tracked_files=tracked_files))
    checks.append(check_local_milestones(repo_root))
    checks.append(check_tmp_hygiene(repo_root, warn_mb=tmp_warn_mb, prune_tmp=prune_tmp))
    if verify_archives is not None:
        arch_path = verify_archives if verify_archives.is_absolute() else (repo_root / verify_archives)
        checks.append(check_release_archives(repo_root, arch_path))
    if check_launch_kit is not None:
        lk_path = check_launch_kit if check_launch_kit.is_absolute() else (repo_root / check_launch_kit)
        checks.append(check_launch_kit_x_length(repo_root, launch_kit_path=lk_path))

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    summary = {
        "pass": sum(1 for c in checks if c["status"] == "PASS"),
        "warn": sum(1 for c in checks if c["status"] == "WARN"),
        "fail": sum(1 for c in checks if c["status"] == "FAIL"),
    }
    return {
        "ok": summary["fail"] == 0,
        "elapsed_ms": elapsed_ms,
        "summary": summary,
        "test_counts": test_counts,
        "checks": checks,
    }


def _format_table(report: dict[str, Any], title: str = "VeriCrate Offline Governance Audit") -> str:
    lines = [
        f"{title} ({report['elapsed_ms']} ms) — "
        f"{'PASS' if report['ok'] else 'FAIL'} "
        f"[PASS={report['summary']['pass']} WARN={report['summary']['warn']} FAIL={report['summary']['fail']}]",
        "-" * 96,
    ]
    for c in report["checks"]:
        lines.append(f"[{c['status']:4s}] {c['name']:24s} | {c['summary']}")
        if c.get("name") == "devto_draft_audit" and c.get("status") == "FAIL":
            details = c.get("details")
            if isinstance(details, dict):
                violations = details.get("violations")
                if isinstance(violations, list):
                    for idx, v in enumerate(violations, start=1):
                        if isinstance(v, dict) and isinstance(v.get("message"), str):
                            lines.append(f"  {idx}. [{v.get('category', 'violation')}] {v['message']}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    _configure_stdio()
    parser = argparse.ArgumentParser(
        description="Offline stdlib governance auditor for VeriCrate public open-core (0-network, <2s)."
    )
    parser.add_argument(
        "--root",
        type=Path,
        default=Path(__file__).resolve().parent.parent,
        help="Repository root directory (default: parent of scripts/).",
    )
    parser.add_argument(
        "--expected-version",
        default=None,
        help="Optional expected release version (e.g. 0.3.3) to assert against all 6 files / 7 fields.",
    )
    parser.add_argument(
        "--strict-docs",
        action="store_true",
        help="Fail (instead of warn) when doc test-count snapshot trails HEAD discovered counts.",
    )
    parser.add_argument(
        "--tmp-warn-mb",
        type=float,
        default=None,
        help=f"Warn when tmp/ size exceeds this threshold in MB (default: {DEFAULT_TMP_WARN_MB:g}).",
    )
    parser.add_argument(
        "--prune-tmp",
        action="store_true",
        help="Opt-in: safely remove contents inside <root>/tmp/ (never follows symlinks/junctions).",
    )
    parser.add_argument(
        "--verify-archives",
        type=Path,
        default=None,
        help="Verify built PyPI & npm archives under <dir>/{pypi,npm} (1:1 with release.yml).",
    )
    parser.add_argument(
        "--check-launch-kit",
        type=Path,
        default=None,
        help="Opt-in: validate X 280-char t.co weighted length against an external/private LAUNCH_KIT.md path.",
    )
    parser.add_argument(
        "--check-devto-draft",
        type=Path,
        default=None,
        help="Standalone mode: fail-closed public open-core audit for an outbound DEV.to draft or reply file.",
    )
    parser.add_argument("--json", action="store_true", help="Emit structured JSON report.")
    args = parser.parse_args(argv)

    if args.check_devto_draft is not None:
        conflicting: list[str] = []
        if args.expected_version is not None:
            conflicting.append("--expected-version")
        if args.strict_docs:
            conflicting.append("--strict-docs")
        if args.tmp_warn_mb is not None:
            conflicting.append("--tmp-warn-mb")
        if args.prune_tmp:
            conflicting.append("--prune-tmp")
        if args.verify_archives is not None:
            conflicting.append("--verify-archives")
        if args.check_launch_kit is not None:
            conflicting.append("--check-launch-kit")
        if conflicting:
            parser.error(
                f"--check-devto-draft is a standalone mode and cannot be combined with: {', '.join(conflicting)}"
            )
        t0 = time.perf_counter()
        chk = check_devto_draft(args.root, args.check_devto_draft)
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
        summary = {
            "pass": 1 if chk["status"] == "PASS" else 0,
            "warn": 1 if chk["status"] == "WARN" else 0,
            "fail": 1 if chk["status"] == "FAIL" else 0,
        }
        report = {
            "ok": summary["fail"] == 0,
            "elapsed_ms": elapsed_ms,
            "summary": summary,
            "checks": [chk],
        }
    else:
        report = run_audit(
            args.root,
            expected_version=args.expected_version,
            strict_docs=args.strict_docs,
            tmp_warn_mb=args.tmp_warn_mb if args.tmp_warn_mb is not None else DEFAULT_TMP_WARN_MB,
            prune_tmp=args.prune_tmp,
            verify_archives=args.verify_archives,
            check_launch_kit=args.check_launch_kit,
        )
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=True))
    else:
        table_title = (
            "VeriCrate DEV.to Draft Audit"
            if args.check_devto_draft is not None
            else "VeriCrate Offline Governance Audit"
        )
        print(_format_table(report, title=table_title))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
