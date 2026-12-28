"""Zero-friction manifest generator (`vericrate init <dir-or-github-url>`)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import subprocess
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

from . import ENGINE_VERSION, __version__
from .hashing import (
    CANONICAL_PACK_MANIFEST,
    IGNORED_DIRS,
    IGNORED_FILES,
    LEGACY_PACK_MANIFEST_NAMES,
    MANIFEST_NAMES,
    TEXT_EXTENSIONS,
    TEXT_FILENAMES,
    canonical_manifest_for_hash,
    compute_record_sha256,
)
from .registry_record import (
    COMMIT_SHA_RE,
    ERR_SYMLINK_REJECTED,
    SLUG_RE,
    ZERO_COMMIT_SHA,
    RegistryRecordError,
    _atomic_write_utf8_lf,
    _is_path_component_linked,
    _is_registry_path_linked,
    build_install_snippets,
    normalize_registry_repository_url,
    write_registry_record_file,
)
from .lean_common import IGNORED_LEAN_DIRS, WINDOWS_DRIVE_RE
from .registry_ingest import (
    detect_osi_license,
    enrich_registry_manifest,
    licenses_compatible,
    load_and_validate_tier2_receipt,
    parse_formalization_metadata,
    validate_osi_spdx,
)
from .schema_validator import validate_verified_item
from .yaml_lite import parse_yaml_lite

VALID_INIT_KINDS: frozenset[str] = frozenset({"auto", "registry", "pack"})
MAX_GITHUB_API_BYTES = 2 * 1024 * 1024  # 2 MiB
_LEAN_TOPIC_ALLOWLIST: frozenset[str] = frozenset(
    {"lean", "lean4", "lean-4", "formalization", "formal-verification"}
)
_STRIPPED_GIT_ENV_VARS: frozenset[str] = frozenset(
    {"GIT_DIR", "GIT_WORK_TREE", "GIT_COMMON_DIR", "GIT_INDEX_FILE"}
)
_PORT_DIGITS_RE = re.compile(r"^[1-9][0-9]{0,4}$")
_SCP_SSH_RE = re.compile(
    r"^(?:[^/\s?#:@]+@)?"
    r"(?P<host>[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+)"
    r":(?P<path>[^?#@]*)(?:\?[^#@]*)?(?:#[^@]*)?$"
)
_HANDLE_RE = re.compile(r"^[a-zA-Z0-9][a-zA-Z0-9_-]{1,39}$")


def _slugify(raw: str, *, kind: str = "pack") -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", raw.lower()).strip("-")
    if len(slug) < 3:
        suffix = "-spec" if kind == "registry" else "-pack"
        slug = (slug + suffix).strip("-")
    return slug[:64].rstrip("-")


def _is_safe_regular_file(path: Path) -> bool:
    if _is_path_component_linked(path):
        return False
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode)


def _detect_license(directory: Path) -> str | None:
    for name in ("LICENSE", "LICENSE.md", "LICENSE.txt"):
        p = directory / name
        if _is_safe_regular_file(p):
            try:
                with p.open("r", encoding="utf-8", errors="replace") as fh:
                    txt = fh.read(4096)[:1500]
            except OSError:
                continue
            if "MIT License" in txt or "Permission is hereby granted, free of charge" in txt:
                return "MIT"
            if "Apache License" in txt and "Version 2.0" in txt:
                return "Apache-2.0"
            if "BSD 3-Clause" in txt:
                return "BSD-3-Clause"
            if "BSD 2-Clause" in txt:
                return "BSD-2-Clause"
            if "ISC License" in txt:
                return "ISC"
            if "GNU GENERAL PUBLIC LICENSE" in txt:
                return "GPL-3.0-only"
    return None


def _validate_license_spdx_arg(raw_license: str, *, require_osi: bool = False) -> str:
    return validate_osi_spdx(raw_license, require_osi=require_osi)


def _validate_statement_path_format(raw_stmt: str) -> str:
    if not isinstance(raw_stmt, str) or "\n" in raw_stmt or "\r" in raw_stmt:
        raise ValueError(f"Invalid statement_path (must be single-line relative .lean path): {raw_stmt!r}")
    cand_stmt = raw_stmt.strip().replace("\\", "/")
    if (
        not cand_stmt
        or len(cand_stmt) > 200
        or cand_stmt.startswith("/")
        or WINDOWS_DRIVE_RE.match(cand_stmt)
        or "//" in cand_stmt
        or any(ord(ch) < 0x20 or ord(ch) >= 0x7F for ch in cand_stmt)
        or not cand_stmt.endswith(".lean")
    ):
        raise ValueError(f"Invalid statement_path (must be a safe non-script repo-relative .lean path): {raw_stmt!r}")
    parts = cand_stmt.split("/")
    if any(p in ("", ".", "..") or p in IGNORED_LEAN_DIRS for p in parts) or parts[0].lower() == "scripts":
        raise ValueError(f"Invalid statement_path (disallowed traversal/ignored/scripts path): {raw_stmt!r}")
    return cand_stmt


def _has_linked_component_under(target: Path, root: Path) -> bool:
    cur = target
    while cur != root and cur.parent != cur:
        if _is_path_component_linked(cur):
            return True
        cur = cur.parent
    return False


def _guard_pack_output_path(out: Path, *, force: bool) -> None:
    if out.name.lower() in LEGACY_PACK_MANIFEST_NAMES:
        raise ValueError(
            f"Legacy pack manifest filename {out.name!r} is unsupported; "
            f"use canonical {CANONICAL_PACK_MANIFEST!r} instead"
        )
    if _is_registry_path_linked(out):
        raise ValueError(f"Refusing to write manifest through symlink or junction: {out}")
    if os.path.lexists(out):
        try:
            st = os.lstat(out)
        except OSError as exc:
            raise ValueError(f"Cannot stat output path {out}: {exc}") from exc
        if stat.S_ISLNK(st.st_mode):
            raise ValueError(f"Refusing to write manifest through symlink: {out}")
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(f"Refusing to overwrite non-regular file: {out}")
        if not force:
            raise FileExistsError(f"Manifest already exists: {out} (use --force to overwrite)")


def _compute_pack_bundle_sha256_in_memory(
    directory: Path,
    manifest: dict[str, Any],
    *,
    output_path: Path | None = None,
) -> str:
    """Compute canonical bundle_sha256 in memory with the target manifest overridden by `manifest`."""
    root = directory.resolve()
    manifest_rel = "vericrate.json"
    skip_rels: set[str] = {"vericrate.json"}
    if output_path is not None:
        try:
            out_resolved = output_path.resolve(strict=False)
            rel_out = out_resolved.relative_to(root).as_posix()
        except (OSError, ValueError):
            rel_out = None
        if rel_out is not None:
            if "/" not in rel_out and out_resolved.name in MANIFEST_NAMES:
                manifest_rel = rel_out
                skip_rels = {manifest_rel}
            else:
                skip_rels.add(rel_out)
        elif output_path.name in MANIFEST_NAMES:
            manifest_rel = output_path.name
            skip_rels = {manifest_rel}

    entries: dict[str, bytes] = {}
    for cur_root, dirnames, filenames in os.walk(root, followlinks=False):
        cur_dir = Path(cur_root)
        dirnames[:] = [
            d
            for d in sorted(dirnames)
            if d not in IGNORED_DIRS and not _is_path_component_linked(cur_dir / d)
        ]
        for fname in sorted(filenames):
            if fname in IGNORED_FILES or fname.endswith((".pyc", ".pyo")):
                continue
            full_path = cur_dir / fname
            if not _is_safe_regular_file(full_path):
                continue
            rel_posix = full_path.relative_to(root).as_posix()
            if rel_posix in skip_rels:
                continue
            if "/" not in rel_posix and fname in MANIFEST_NAMES:
                raw_manifest = json.loads(full_path.read_text(encoding="utf-8-sig"))
                payload = canonical_manifest_for_hash(raw_manifest)
            elif full_path.suffix.lower() in TEXT_EXTENSIONS or fname in TEXT_FILENAMES:
                text = full_path.read_text(encoding="utf-8-sig")
                payload = text.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")
            else:
                payload = full_path.read_bytes()
            entries[rel_posix] = payload

    entries[manifest_rel] = canonical_manifest_for_hash(manifest)
    hasher = hashlib.sha256()
    for rel_posix in sorted(entries):
        payload = entries[rel_posix]
        hasher.update(f"FILE:{rel_posix}\nSIZE:{len(payload)}\n".encode("utf-8"))
        hasher.update(payload)
        hasher.update(b"\n")
    return hasher.hexdigest()


def _write_pack_manifest_atomic(out: Path, manifest: dict[str, Any], *, force: bool) -> None:
    _guard_pack_output_path(out, force=force)
    schema_errors = validate_verified_item(manifest)
    if schema_errors:
        raise ValueError(
            "Generated pack manifest failed schema validation (0 bytes written): "
            + "; ".join(schema_errors)
        )
    rendered = json.dumps(manifest, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    if not out.parent.exists():
        if _is_registry_path_linked(out.parent):
            raise ValueError(f"Refusing to write manifest through symlink or junction: {out}")
        out.parent.mkdir(parents=True, exist_ok=True)
    _atomic_write_utf8_lf(out, rendered, allow_overwrite=force)


def _sanitize_handle(raw: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9_-]", "", str(raw or "")).lstrip("_-")[:40]
    if _HANDLE_RE.fullmatch(cleaned):
        return cleaned
    return "contributor"


def _validate_commit_sha_arg(raw_sha: str) -> str:
    if not isinstance(raw_sha, str):
        raise ValueError("Commit SHA must be a 40-character lowercase hexadecimal string")
    sha = raw_sha.strip()
    if not COMMIT_SHA_RE.fullmatch(sha) or sha == ZERO_COMMIT_SHA:
        raise ValueError(
            "Invalid commit SHA: expected a non-zero 40-character lowercase hexadecimal Git commit SHA"
        )
    return sha


def _normalize_git_remote_url(raw_url: str) -> str:
    """Normalize a Git remote URL (HTTPS or SSH/SCP) to a credential-free public https:// URL.

    Never echoes raw userinfo, tokens, query strings, or fragments in return values or errors.
    """
    if not isinstance(raw_url, str):
        raise ValueError("Repository URL must be a string")
    cleaned = raw_url.strip()
    if not cleaned:
        raise ValueError("Repository URL must not be empty")
    if any(ord(ch) <= 0x20 or ord(ch) >= 0x7F or ch.isspace() for ch in cleaned):
        raise ValueError(
            "Repository URL contains disallowed whitespace, control, or non-ASCII characters (credentials redacted)"
        )
    if "\\" in cleaned:
        raise ValueError(
            "Repository URL contains disallowed backslash character (credentials redacted)"
        )

    lower = cleaned.lower()
    if lower.startswith(("https://", "ssh://", "git+ssh://")):
        parsed = urlsplit(cleaned)
        scheme = parsed.scheme.lower()
        raw_netloc = parsed.netloc
        if not raw_netloc:
            raise ValueError("Repository URL is missing a hostname (credentials redacted)")
        if raw_netloc.count("@") > 1 or "@" in parsed.path or "@" in parsed.query or "@" in parsed.fragment:
            raise ValueError(
                "Repository URL contains malformed userinfo or disallowed '@' (credentials redacted)"
            )
        hostport = raw_netloc.rsplit("@", 1)[-1]
        if not hostport or hostport.startswith("[") or hostport.count(":") > 1:
            raise ValueError("Repository URL must use a public DNS hostname (credentials redacted)")

        if ":" in hostport:
            host_part, raw_port = hostport.rsplit(":", 1)
            if not _PORT_DIGITS_RE.fullmatch(raw_port) or not (1 <= int(raw_port) <= 65535):
                raise ValueError("Repository URL has an invalid port (credentials redacted)")
            port_num = int(raw_port)
            host_lower = host_part.lower()
            if scheme in ("ssh", "git+ssh"):
                if host_lower.startswith(("ssh.", "altssh.")):
                    raise ValueError(
                        "Cannot map dedicated SSH host (ssh.*/altssh.*) to https://; pass --repo-url https://... (credentials redacted)"
                    )
                if port_num != 22:
                    raise ValueError(
                        "Cannot map non-standard SSH port to https://; pass --repo-url https://... (credentials redacted)"
                    )
                netloc = host_lower
            else:
                netloc = host_lower if port_num == 443 else f"{host_lower}:{port_num}"
        else:
            host_lower = hostport.lower()
            if scheme in ("ssh", "git+ssh") and host_lower.startswith(("ssh.", "altssh.")):
                raise ValueError(
                    "Cannot map dedicated SSH host (ssh.*/altssh.*) to https://; pass --repo-url https://... (credentials redacted)"
                )
            netloc = host_lower

        candidate = f"https://{netloc}{parsed.path}"
        try:
            return normalize_registry_repository_url(candidate)
        except ValueError:
            raise ValueError(
                "Repository URL is not a valid public https:// Git repository URL (credentials redacted)"
            ) from None

    if "://" not in cleaned:
        if "@" in cleaned and ":" in cleaned and cleaned.index(":") < cleaned.index("@"):
            raise ValueError(
                "Repository URL contains malformed SCP syntax with ':' before '@' (credentials redacted)"
            )
        m = _SCP_SSH_RE.fullmatch(cleaned)
        if m:
            host = m.group("host").lower()
            if host.startswith(("ssh.", "altssh.")):
                raise ValueError(
                    "Cannot map dedicated SSH host (ssh.*/altssh.*) to https://; pass --repo-url https://... (credentials redacted)"
                )
            raw_path = m.group("path")
            rel_path = raw_path[1:] if raw_path.startswith("/") else raw_path
            candidate = f"https://{host}/{rel_path}"
            try:
                return normalize_registry_repository_url(candidate)
            except ValueError:
                raise ValueError(
                    "Repository URL is not a valid public https:// Git repository URL (credentials redacted)"
                ) from None

    raise ValueError(
        "Unsupported repository URL or local-only Git remote; provide a public https:// (or SSH git@host:owner/repo) URL via --repo-url"
    )


def _run_git(directory: Path, args: list[str]) -> subprocess.CompletedProcess[str] | None:
    env = {k: v for k, v in os.environ.items() if k.upper() not in _STRIPPED_GIT_ENV_VARS}
    try:
        return subprocess.run(
            ["git", "-C", str(directory), *args],
            stdin=subprocess.DEVNULL,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=10,
            check=False,
            env=env,
        )
    except (OSError, subprocess.SubprocessError):
        return None


def _detect_local_git_metadata(directory: Path) -> dict[str, Any]:
    """Detect HEAD commit SHA and credential-stripped public remote URL iff `directory` is a git repo root."""
    info: dict[str, Any] = {
        "is_git_repo": False,
        "remote_name": None,
        "repo_url": None,
        "commit_sha": None,
        "remote_error": None,
    }
    top = _run_git(directory, ["rev-parse", "--show-toplevel"])
    if top is None or top.returncode != 0:
        return info
    top_str = top.stdout.strip()
    if not top_str:
        return info
    try:
        top_path = Path(top_str)
        try:
            same_root = os.path.samefile(top_path, directory)
        except OSError:
            same_root = top_path.resolve() == directory.resolve()
        if not same_root:
            # Do not inherit parent workspace git remote/HEAD when initializing a non-git subdirectory.
            return info
    except OSError:
        return info

    info["is_git_repo"] = True

    head = _run_git(directory, ["rev-parse", "--verify", "HEAD"])
    if head is not None and head.returncode == 0:
        cand_sha = head.stdout.strip()
        if COMMIT_SHA_RE.fullmatch(cand_sha) and cand_sha != ZERO_COMMIT_SHA:
            info["commit_sha"] = cand_sha

    remote_name: str | None = None
    origin = _run_git(directory, ["remote", "get-url", "origin"])
    raw_remote: str | None = None
    if origin is not None and origin.returncode == 0 and origin.stdout.strip():
        remote_name = "origin"
        raw_remote = origin.stdout.strip()
    else:
        remotes = _run_git(directory, ["remote"])
        if remotes is not None and remotes.returncode == 0:
            names = [line.strip() for line in remotes.stdout.splitlines() if line.strip()]
            if len(names) == 1:
                only_remote = _run_git(directory, ["remote", "get-url", "--", names[0]])
                if only_remote is not None and only_remote.returncode == 0 and only_remote.stdout.strip():
                    remote_name = names[0]
                    raw_remote = only_remote.stdout.strip()

    info["remote_name"] = remote_name
    if raw_remote is not None:
        try:
            info["repo_url"] = _normalize_git_remote_url(raw_remote)
        except ValueError as exc:
            info["remote_error"] = str(exc)

    return info


def _detect_toolchain(directory: Path) -> str | None:
    tc_path = directory / "lean-toolchain"
    if not _is_safe_regular_file(tc_path):
        return None
    try:
        with tc_path.open("r", encoding="utf-8-sig", errors="replace") as fh:
            raw_tc = fh.read(4096)
        for line in raw_tc.splitlines():
            val = line.strip()
            if val:
                if 1 <= len(val) <= 80 and all(0x20 <= ord(c) < 0x7F for c in val):
                    return val
                return None
    except OSError:
        return None
    return None


def _derive_author_from_repo_url(canonical_repo_url: str) -> dict[str, str]:
    parsed = urlsplit(canonical_repo_url)
    host = (parsed.hostname or "").lower()
    segments = [s for s in parsed.path.split("/") if s]
    if host == "github.com" and len(segments) >= 2:
        owner = segments[0]
        handle = _sanitize_handle(owner)
        name = owner if 2 <= len(owner) <= 100 else "VeriCrate Contributor"
        return {
            "name": name,
            "handle": handle,
            "url": f"https://github.com/{owner}",
        }
    return {
        "name": "VeriCrate Contributor",
        "handle": "contributor",
    }


def _build_registry_manifest(
    *,
    slug: str,
    title: str,
    summary: str,
    license_spdx: str,
    repo_url: str,
    commit_sha: str,
    author: dict[str, str],
    entrypoint: str,
    statement_path: str | None = None,
    toolchain: str | None = None,
    now_iso: str,
) -> dict[str, Any]:
    clean_title = title.strip()[:140]
    if len(clean_title) < 4:
        clean_title = f"{slug} Formal Specification"[:140]
    clean_summary = summary.strip()[:400]
    if len(clean_summary) < 16:
        clean_summary = f"Public Lean 4 formalization indexed as VeriCrate /registry record {slug}."[:400]
    repo_obj: dict[str, Any] = {
        "url": repo_url,
        "commit_sha": commit_sha,
    }
    if statement_path and len(statement_path) <= 200:
        repo_obj["statement_path"] = statement_path

    verification: dict[str, Any] = {
        "tier_reached": 0,
        "verified_at": now_iso,
        "engine_version": ENGINE_VERSION,
        "checks": {
            "safety_gate": "not_applicable",
            "schema_valid": "pass",
            "verifier_tests": "not_applicable",
            "kernel_check": "not_applicable",
            "oidc_attested": False,
        },
    }
    if toolchain:
        verification["toolchain"] = toolchain

    snippets = build_install_snippets(
        {"id": slug, "kind": "registry", "payload": {"gated": False}, "repository": repo_obj}
    )
    lean4_cmd = snippets["lean4"]
    short_clone_cmd = f"git clone {repo_url}.git {slug}"
    if len(lean4_cmd) <= 200:
        install_cmd = lean4_cmd
    elif len(short_clone_cmd) <= 200:
        install_cmd = short_clone_cmd
    else:
        install_cmd = snippets["mcp"]
    clean_entrypoint = entrypoint.strip() if isinstance(entrypoint, str) else ""
    if not clean_entrypoint or len(clean_entrypoint) > 200:
        clean_entrypoint = "README.md"

    return {
        "schema_version": "1.0",
        "id": slug,
        "kind": "registry",
        "track": "formal-spec",
        "title": clean_title,
        "summary": clean_summary,
        "languages": ["en"],
        "version": "0.1.0",
        "author": author,
        "license": license_spdx,
        "repository": repo_obj,
        "bundle_sha256": "0" * 64,
        "pricing": {"mode": "free", "price_usd": 0},
        "permissions": {
            "network": "none",
            "shell": "none",
            "filesystem": "read-only",
            "secrets_access": False,
        },
        "targets": ["lean4", "mcp"],
        "verification": verification,
        "public_spec": {
            "problem": clean_summary[:600],
            "failure_modes_prevented": [
                "Unverified specification or workflow drift without pinned digest"
            ],
            "install_command": install_cmd,
        },
        "payload": {
            "gated": False,
            "entrypoint": clean_entrypoint,
        },
        "tags": ["lean4", "formal-spec"],
    }


def _extract_heading_and_summary(md_path: Path, fallback_title: str) -> tuple[str, str]:
    if not _is_safe_regular_file(md_path):
        title = f"{fallback_title} Pack"[:140] if len(fallback_title) < 4 else fallback_title[:140]
        return title, f"Verified VeriCrate package generated from {fallback_title}."
    with md_path.open("r", encoding="utf-8-sig", errors="replace") as fh:
        text = fh.read(65536)
    # Strip YAML frontmatter if present
    if text.startswith("---"):
        parts = text.split("---", 2)
        if len(parts) == 3:
            text = parts[2]
    title = fallback_title
    summary = ""
    for line in text.splitlines():
        s = line.strip()
        if not s:
            continue
        if s.startswith("# ") and title == fallback_title:
            title = s[2:].strip()[:140]
            continue
        if not s.startswith(("#", ">", "```", "|", "-", "*")) and len(s) >= 16:
            summary = s[:400]
            break
    if len(title) < 4:
        title = f"{fallback_title} Pack"[:140]
    if len(summary) < 16:
        summary = f"Verified VeriCrate package generated from {fallback_title}."
    return title, summary


def _parse_github_target_url(url: str) -> tuple[str, str]:
    cleaned = url.strip()
    if "@" in cleaned:
        raise ValueError("GitHub repository URL must not contain userinfo or credentials")
    if "\\" in cleaned:
        raise ValueError("GitHub repository URL contains disallowed backslash character")
    if any(ord(ch) <= 0x20 or ord(ch) >= 0x7F or ch.isspace() for ch in cleaned):
        raise ValueError("GitHub repository URL contains disallowed whitespace or control characters")
    parsed = urlsplit(cleaned)
    if parsed.scheme.lower() != "https":
        raise ValueError("GitHub repository URL must use https:// scheme")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ValueError("GitHub repository URL must not contain userinfo or credentials")
    host = (parsed.hostname or "").lower()
    try:
        port = parsed.port
    except ValueError:
        raise ValueError("Invalid port in GitHub repository URL") from None
    if host != "github.com" or port not in (None, 443):
        raise ValueError("Unsupported GitHub URL: expected https://github.com/<owner>/<repo>")
    if "//" in parsed.path:
        raise ValueError("Unsupported GitHub URL: empty path segment")
    trimmed = parsed.path.rstrip("/")
    segments = [s for s in trimmed.split("/") if s]
    if len(segments) != 2:
        raise ValueError("Unsupported GitHub URL: expected https://github.com/<owner>/<repo>")
    owner, repo = segments[0], segments[1]
    while repo.lower().endswith(".git"):
        repo = repo[:-4]
    if (
        not re.fullmatch(r"[A-Za-z0-9_.-]+", owner)
        or not re.fullmatch(r"[A-Za-z0-9_.-]+", repo)
        or owner in (".", "..")
        or repo in (".", "..")
    ):
        raise ValueError("Unsupported GitHub URL: invalid owner or repository name")
    return owner, repo


def _fetch_github_json(api_url: str) -> dict[str, Any]:
    req = urllib.request.Request(
        api_url,
        headers={
            "User-Agent": f"VeriCrate-CLI/{__version__} ({ENGINE_VERSION})",
            "Accept": "application/vnd.github+json",
        },
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        raw = resp.read(MAX_GITHUB_API_BYTES + 1)
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > MAX_GITHUB_API_BYTES:
        raise ValueError(f"GitHub API response exceeds {MAX_GITHUB_API_BYTES} bytes limit")
    parsed = json.loads(bytes(raw).decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("GitHub API returned unexpected non-object JSON payload")
    return parsed


def _init_from_github_url(
    url: str,
    *,
    kind: str = "auto",
    slug_override: str | None = None,
    repo_url_override: str | None = None,
    commit_sha_override: str | None = None,
    license_override: str | None = None,
    statement_path_override: str | None = None,
    warnings_out: list[str] | None = None,
) -> tuple[dict[str, Any], str]:
    owner, repo = _parse_github_target_url(url)
    validated_commit_sha = (
        _validate_commit_sha_arg(commit_sha_override)
        if commit_sha_override is not None
        else None
    )
    canonical_repo_url = (
        _normalize_git_remote_url(repo_url_override)
        if repo_url_override is not None
        else normalize_registry_repository_url(f"https://github.com/{owner}/{repo}")
    )
    validated_license = (
        _validate_license_spdx_arg(license_override, require_osi=(kind == "registry"))
        if license_override is not None
        else None
    )
    validated_stmt = (
        _validate_statement_path_format(statement_path_override)
        if statement_path_override is not None
        else None
    )

    api_url = f"https://api.github.com/repos/{owner}/{repo}"
    repo_meta = _fetch_github_json(api_url)

    if validated_commit_sha is not None:
        raw_sha: str | None = validated_commit_sha
    else:
        raw_branch = repo_meta.get("default_branch")
        default_branch = raw_branch.strip() if isinstance(raw_branch, str) and raw_branch.strip() else "main"
        commit_url = f"https://api.github.com/repos/{owner}/{repo}/commits/{quote(default_branch, safe='')}"
        commit_meta = _fetch_github_json(commit_url)
        cand = commit_meta.get("sha")
        raw_sha = cand if isinstance(cand, str) else None

    raw_lang = repo_meta.get("language")
    language = raw_lang.strip().lower() if isinstance(raw_lang, str) else ""
    detected_is_lean = language == "lean"
    resolved_kind = ("registry" if detected_is_lean else "pack") if kind == "auto" else kind
    if kind == "auto" and resolved_kind == "pack" and warnings_out is not None:
        safe_lang_chars = "".join(ch for ch in (raw_lang if isinstance(raw_lang, str) else "") if 0x20 <= ord(ch) < 0x7F)
        safe_lang = " ".join(safe_lang_chars.split())[:40] or "unspecified"
        raw_topics = repo_meta.get("topics")
        matched_lean_topics = sorted(
            {
                t.strip().lower()
                for t in (raw_topics if isinstance(raw_topics, list) else [])
                if isinstance(t, str) and t.strip().lower() in _LEAN_TOPIC_ALLOWLIST
            }
        )
        if matched_lean_topics:
            warnings_out.append(
                f"GitHub reported primary language {safe_lang!r} (not 'Lean'), while repository topics include "
                f"{matched_lean_topics}; --kind auto defaulted to 'pack'. For multi-language Lean 4 repositories, "
                "re-run with --kind registry (or initialize from a local clone for file-level .lean detection)."
            )
        else:
            warnings_out.append(
                f"GitHub reported primary language {safe_lang!r} (not 'Lean'), so --kind auto defaulted to 'pack'. "
                "If this is a multi-language Lean 4 repository where Lean is not the top language by bytes, "
                "re-run with --kind registry (or initialize from a local clone)."
            )
    slug = slug_override if slug_override is not None else _slugify(repo, kind=resolved_kind)

    lic_obj = repo_meta.get("license")
    raw_spdx = lic_obj.get("spdx_id") if isinstance(lic_obj, dict) else None
    cand_spdx = raw_spdx.strip() if isinstance(raw_spdx, str) else ""
    detected_spdx: str | None = (
        cand_spdx
        if cand_spdx and cand_spdx.upper() not in ("NOASSERTION", "NONE")
        else None
    )
    if resolved_kind == "registry":
        if validated_license is not None:
            spdx = validate_osi_spdx(validated_license, require_osi=True)
        elif detected_spdx is not None:
            spdx = validate_osi_spdx(detected_spdx, require_osi=True)
        else:
            raise ValueError(
                "Cannot initialize /registry record fail-closed: GitHub API returned no valid OSI SPDX license "
                "(null/NOASSERTION); add an OSI LICENSE file or pass --license <SPDX> explicitly"
            )
    else:
        spdx = validated_license if validated_license is not None else (
            detected_spdx if detected_spdx and (2 <= len(detected_spdx) <= 64) else "MIT"
        )

    raw_desc = repo_meta.get("description")
    desc = raw_desc.strip() if isinstance(raw_desc, str) else ""
    if len(desc) < 16:
        desc = f"Public repository {owner}/{repo} initialized for VeriCrate verification."
    title = repo.replace("-", " ").replace("_", " ").title()[:140]
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    author = {
        "name": owner if 2 <= len(owner) <= 100 else "VeriCrate Contributor",
        "handle": _sanitize_handle(owner),
        "url": f"https://github.com/{owner}",
    }

    if resolved_kind == "registry":
        if raw_sha is None:
            raise ValueError(
                "GitHub API did not return a valid 40-hex commit SHA; pass --commit-sha <40-hex-sha> explicitly"
            )
        valid_sha = _validate_commit_sha_arg(raw_sha)
        manifest = _build_registry_manifest(
            slug=slug,
            title=title,
            summary=desc,
            license_spdx=spdx,
            repo_url=canonical_repo_url,
            commit_sha=valid_sha,
            author=author,
            entrypoint=validated_stmt or "README.md",
            statement_path=validated_stmt,
            now_iso=now_iso,
        )
        return manifest, "registry"

    pack_manifest: dict[str, Any] = {
        "schema_version": "1.0",
        "id": slug,
        "kind": "pack",
        "track": "technical-verification",
        "title": title if len(title) >= 4 else f"{slug} Pack"[:140],
        "summary": desc[:400],
        "languages": ["en"],
        "version": "0.1.0",
        "author": author,
        "license": spdx,
        "bundle_sha256": "0" * 64,
        "pricing": {"mode": "free", "price_usd": 0},
        "permissions": {
            "network": "none",
            "shell": "none",
            "filesystem": "read-only",
            "secrets_access": False,
        },
        "targets": ["claude", "cursor", "codex", "antigravity", "mcp"],
        "verification": {
            "tier_reached": 0,
            "verified_at": now_iso,
            "engine_version": ENGINE_VERSION,
            "checks": {
                "safety_gate": "pass",
                "schema_valid": "pass",
            },
        },
        "public_spec": {
            "problem": desc[:600],
            "failure_modes_prevented": [
                "Unverified specification or workflow drift without pinned digest"
            ],
            "install_command": f"uvx vericrate add {slug} --target claude",
        },
        "payload": {
            "gated": False,
            "entrypoint": "SKILL.md",
        },
        "tags": ["ai-agent", "verified-pack"],
    }
    if raw_sha and COMMIT_SHA_RE.fullmatch(raw_sha) and raw_sha != ZERO_COMMIT_SHA:
        pack_manifest["repository"] = {
            "url": canonical_repo_url,
            "commit_sha": raw_sha,
        }
    pack_manifest["bundle_sha256"] = compute_record_sha256(pack_manifest)
    return pack_manifest, "pack"


def init_manifest(
    target: str,
    *,
    output_path: Path | None = None,
    force: bool = False,
    kind: str = "auto",
    repo_url: str | None = None,
    commit_sha: str | None = None,
    slug: str | None = None,
    license_spdx: str | None = None,
    receipt_path: Path | None = None,
    attestation_url: str | None = None,
    signer_workflow: str | None = None,
    allow_meta_scripts: bool = False,
    statement_path: str | None = None,
    extra_external_refs: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Auto-detect local repo or GitHub URL and write a starter VeriCrate manifest or /registry record."""
    if kind not in VALID_INIT_KINDS:
        raise ValueError(f"Unsupported --kind {kind!r}: expected one of {sorted(VALID_INIT_KINDS)}")
    if slug is not None:
        if not isinstance(slug, str) or not SLUG_RE.fullmatch(slug):
            raise ValueError(f"Invalid --slug {slug!r}: must match {SLUG_RE.pattern}")
    if kind == "pack" and (receipt_path is not None or attestation_url is not None or signer_workflow is not None):
        raise ValueError("Tier 2 --receipt and OIDC anchors are disallowed on /library packs (kind='pack')")
    if (attestation_url is not None or signer_workflow is not None) and receipt_path is None:
        raise ValueError("--attestation-url and --signer-workflow require --receipt <tier2-receipt.json>")
    validated_license = (
        _validate_license_spdx_arg(license_spdx, require_osi=(kind == "registry"))
        if license_spdx is not None
        else None
    )
    validated_statement_path = (
        _validate_statement_path_format(statement_path)
        if statement_path is not None
        else None
    )

    target_str = str(target).strip()
    if target_str.lower().startswith(("http://", "https://")):
        if output_path is not None and _is_registry_path_linked(output_path):
            msg = f"Symlink or junction rejected for output path: {output_path}"
            raise RegistryRecordError(msg, findings=[{"code": ERR_SYMLINK_REJECTED, "message": msg}])
        gh_warnings: list[str] = []
        manifest, resolved_kind = _init_from_github_url(
            target,
            kind=kind,
            slug_override=slug,
            repo_url_override=repo_url,
            commit_sha_override=commit_sha,
            license_override=validated_license,
            statement_path_override=validated_statement_path,
            warnings_out=gh_warnings,
        )
        if resolved_kind == "registry":
            ingest_info: dict[str, Any] = {}
            if receipt_path is not None or extra_external_refs is not None:
                receipt_info = (
                    load_and_validate_tier2_receipt(
                        receipt_path,
                        expected_commit_sha=manifest["repository"]["commit_sha"],
                        repo_url=manifest["repository"]["url"],
                        attestation_url=attestation_url,
                        signer_workflow=signer_workflow,
                    )
                    if receipt_path is not None
                    else None
                )
                manifest, ingest_info = enrich_registry_manifest(
                    manifest,
                    receipt_info=receipt_info,
                    extra_external_refs=extra_external_refs,
                    preserve_statement_path=(validated_statement_path is not None),
                )
            out = output_path or (Path.cwd() / f"{manifest['id']}.json")
            write_res = write_registry_record_file(out, manifest, force=force, write=True)
            manifest["bundle_sha256"] = write_res["bundle_sha256"]
            return {
                "ok": True,
                "mode": "github",
                "kind": "registry",
                "output": str(out),
                "ingest": ingest_info,
                "warnings": gh_warnings,
                "manifest": manifest,
                "schema_errors": [],
            }

        if receipt_path is not None or attestation_url is not None or signer_workflow is not None:
            raise ValueError("Tier 2 --receipt and OIDC anchors are disallowed on /library packs (kind='pack')")
        out = output_path or (Path.cwd() / f"{manifest['id']}.vericrate.json")
        _write_pack_manifest_atomic(out, manifest, force=force)
        return {
            "ok": True,
            "mode": "github",
            "kind": "pack",
            "output": str(out),
            "warnings": gh_warnings,
            "manifest": manifest,
            "schema_errors": [],
        }

    try:
        is_existing_dir = Path(target).is_dir()
    except (OSError, ValueError):
        is_existing_dir = False
    if not is_existing_dir and (
        "://" in target_str or "@" in target_str or _SCP_SSH_RE.fullmatch(target_str) is not None
    ):
        raise ValueError(
            "Unsupported remote URL target; pass a local directory path or a credential-free "
            "https://github.com/<owner>/<repo> URL (credentials redacted)"
        )

    raw_target = Path(target)
    if output_path is None and _is_registry_path_linked(raw_target):
        msg = f"Symlink or junction rejected for target directory: {raw_target}"
        raise RegistryRecordError(msg, findings=[{"code": ERR_SYMLINK_REJECTED, "message": msg}])
    raw_target_abs = Path(os.path.abspath(str(raw_target)))
    directory = raw_target.resolve()
    if not directory.is_dir():
        raise FileNotFoundError(f"Directory does not exist: {directory}")

    skill_md = directory / "SKILL.md"
    readme_md = directory / "README.md"
    verify_py = directory / "verify.py"
    formalization_yaml = directory / "formalization.yaml"
    has_skill_md = _is_safe_regular_file(skill_md)
    has_readme_md = _is_safe_regular_file(readme_md)
    has_verify_py = _is_safe_regular_file(verify_py)
    has_formalization_yaml = _is_safe_regular_file(formalization_yaml)

    statement_files: list[Path] = []
    lean_files: list[Path] = []
    for cur_root, dirnames, filenames in os.walk(directory, followlinks=False):
        cur_dir = Path(cur_root)
        dirnames[:] = [
            d
            for d in sorted(dirnames)
            if d not in IGNORED_LEAN_DIRS and not _is_path_component_linked(cur_dir / d)
        ]
        for fname in sorted(filenames):
            if not fname.endswith(".lean"):
                continue
            fpath = cur_dir / fname
            if not _is_safe_regular_file(fpath):
                continue
            lean_files.append(fpath)
            rel_parts = fpath.relative_to(directory).parts
            if fname.endswith("Statement.lean") and (not rel_parts or rel_parts[0].lower() != "scripts"):
                statement_files.append(fpath)

    detected_is_lean = (not has_skill_md) and bool(
        statement_files or has_formalization_yaml or lean_files
    )
    resolved_kind = ("registry" if detected_is_lean else "pack") if kind == "auto" else kind
    resolved_slug = slug if slug is not None else _slugify(directory.name, kind=resolved_kind)
    fallback_title = directory.name.replace("-", " ").replace("_", " ").title()

    if resolved_kind == "pack" and has_skill_md:
        title, summary = _extract_heading_and_summary(skill_md, fallback_title)
    elif has_readme_md:
        title, summary = _extract_heading_and_summary(readme_md, fallback_title)
    elif has_skill_md:
        title, summary = _extract_heading_and_summary(skill_md, fallback_title)
    else:
        suffix = "Spec" if resolved_kind == "registry" else "Pack"
        title = f"{fallback_title} {suffix}" if len(fallback_title) < 4 else fallback_title
        summary = f"Audit-ready VeriCrate specification initialized from {directory.name}."

    detected_license = detect_osi_license(directory, is_linked_fn=_is_path_component_linked) if resolved_kind == "registry" else _detect_license(directory)
    formalization_meta: dict[str, Any] = {"present": False, "version": None}
    if resolved_kind == "registry":
        if validated_license is not None:
            validated_license = validate_osi_spdx(validated_license, require_osi=True)
        formalization_meta = parse_formalization_metadata(directory, check_files=True)
        yaml_license = formalization_meta.get("license")
        if validated_license is not None:
            if detected_license is not None and not licenses_compatible(detected_license, validated_license):
                raise ValueError(
                    f"Explicit --license ({validated_license!r}) conflicts with detected OSI LICENSE file ({detected_license!r})"
                )
            resolved_license = validated_license
        else:
            if detected_license is None:
                raise ValueError(
                    "Cannot initialize /registry record fail-closed: no OSI SPDX LICENSE file was auto-detected "
                    "in the repository; add an OSI LICENSE file (e.g., MIT, Apache-2.0) or pass --license <SPDX> explicitly"
                )
            if yaml_license is not None and not licenses_compatible(detected_license, yaml_license):
                raise ValueError(
                    f"License mismatch between LICENSE file ({detected_license!r}) and "
                    f"formalization.yaml project.license ({yaml_license!r}); pass --license explicitly"
                )
            resolved_license = yaml_license if (yaml_license and licenses_compatible(detected_license, yaml_license)) else detected_license
    else:
        if receipt_path is not None or attestation_url is not None or signer_workflow is not None:
            raise ValueError("Tier 2 --receipt and OIDC anchors are disallowed on /library packs (kind='pack')")
        resolved_license = validated_license if validated_license is not None else (detected_license or "MIT")

    detected: dict[str, Any] = {
        "skill_md": has_skill_md,
        "readme_md": has_readme_md,
        "verify_py": has_verify_py,
        "formalization_yaml": has_formalization_yaml,
        "statement_files": [p.relative_to(directory).as_posix() for p in statement_files],
        "lean_file_count": len(lean_files),
        "license": resolved_license,
    }

    if has_formalization_yaml and resolved_kind == "pack":
        try:
            fdata = parse_yaml_lite(formalization_yaml.read_text(encoding="utf-8-sig"))
            if isinstance(fdata, dict):
                raw_yaml_title = fdata.get("title")
                if isinstance(raw_yaml_title, str) and len(raw_yaml_title.strip()) >= 4:
                    title = raw_yaml_title.strip()[:140]
        except Exception:
            pass

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    if resolved_kind == "registry":
        git_meta = _detect_local_git_metadata(directory)
        detected["is_git_repo"] = git_meta["is_git_repo"]
        if git_meta["repo_url"]:
            detected["repo_url"] = git_meta["repo_url"]
        if git_meta["commit_sha"]:
            detected["commit_sha"] = git_meta["commit_sha"]

        resolved_repo_url = (
            _normalize_git_remote_url(repo_url)
            if repo_url is not None
            else git_meta["repo_url"]
        )
        resolved_commit_sha = (
            _validate_commit_sha_arg(commit_sha)
            if commit_sha is not None
            else git_meta["commit_sha"]
        )

        missing_parts: list[str] = []
        if not resolved_repo_url:
            if git_meta["remote_error"]:
                missing_parts.append(f"--repo-url ({git_meta['remote_error']})")
            else:
                missing_parts.append("--repo-url <https://host/owner/repo>")
        if not resolved_commit_sha:
            missing_parts.append("--commit-sha <40-hex-commit-sha>")
        if missing_parts:
            origin_hint = (
                "Directory is not a Git repository root"
                if not git_meta["is_git_repo"]
                else "Git repository metadata is incomplete or non-public"
            )
            raise ValueError(
                f"Cannot initialize /registry record fail-closed: {origin_hint}; "
                f"placeholder URLs and all-zero SHAs are disallowed. "
                f"Provide {' and '.join(missing_parts)} (or pass --kind pack for an AI agent pack)."
            )

        assert resolved_repo_url is not None
        assert resolved_commit_sha is not None
        statement_rel = statement_files[0].relative_to(directory).as_posix() if statement_files else None
        if validated_statement_path is not None:
            sp_target = directory / validated_statement_path
            if _has_linked_component_under(sp_target, directory) or not _is_safe_regular_file(sp_target):
                raise ValueError(f"Invalid or missing statement_path inside repository: {statement_path!r}")
            try:
                resolved_sp = sp_target.resolve(strict=True).relative_to(directory)
            except (OSError, ValueError) as exc:
                raise ValueError(f"statement_path escapes repository root: {statement_path!r}") from exc
            if any(p in IGNORED_LEAN_DIRS for p in resolved_sp.parts) or (
                resolved_sp.parts and resolved_sp.parts[0].lower() == "scripts"
            ):
                raise ValueError(f"statement_path resolves into disallowed directory: {statement_path!r}")
            statement_rel = validated_statement_path
        if statement_rel and len(statement_rel) > 200:
            statement_rel = None
        first_short_lean = next(
            (rel for p in lean_files if len(rel := p.relative_to(directory).as_posix()) <= 200),
            None,
        )
        reg_entrypoint = (
            statement_rel
            if statement_rel
            else ("README.md" if has_readme_md else (first_short_lean or "README.md"))
        )
        toolchain = _detect_toolchain(directory)
        if toolchain:
            detected["toolchain"] = toolchain

        out = output_path or (raw_target_abs / f"{resolved_slug}.json")
        manifest = _build_registry_manifest(
            slug=resolved_slug,
            title=title,
            summary=summary,
            license_spdx=resolved_license,
            repo_url=resolved_repo_url,
            commit_sha=resolved_commit_sha,
            author=_derive_author_from_repo_url(resolved_repo_url),
            entrypoint=reg_entrypoint,
            statement_path=statement_rel,
            toolchain=toolchain,
            now_iso=now_iso,
        )
        receipt_info = (
            load_and_validate_tier2_receipt(
                receipt_path,
                expected_commit_sha=resolved_commit_sha,
                repo_url=resolved_repo_url,
                attestation_url=attestation_url,
                signer_workflow=signer_workflow,
            )
            if receipt_path is not None
            else None
        )
        manifest, ingest_info = enrich_registry_manifest(
            manifest,
            repo_dir=directory,
            allow_meta_scripts=allow_meta_scripts,
            formalization_meta=formalization_meta,
            receipt_info=receipt_info,
            extra_external_refs=extra_external_refs,
            preserve_statement_path=(validated_statement_path is not None),
        )
        write_res = write_registry_record_file(out, manifest, force=force, write=True)
        manifest["bundle_sha256"] = write_res["bundle_sha256"]
        return {
            "ok": True,
            "mode": "local",
            "kind": "registry",
            "output": str(out),
            "detected": detected,
            "ingest": ingest_info,
            "manifest": manifest,
            "schema_errors": [],
        }

    pack_repository: dict[str, str] | None = None
    if repo_url is not None or commit_sha is not None:
        if repo_url is None or commit_sha is None:
            raise ValueError(
                "In --kind pack mode, --repo-url and --commit-sha must be provided together"
            )
        pack_repository = {
            "url": _normalize_git_remote_url(repo_url),
            "commit_sha": _validate_commit_sha_arg(commit_sha),
        }

    out = output_path or (raw_target_abs / CANONICAL_PACK_MANIFEST)
    _guard_pack_output_path(out, force=force)
    with os.scandir(directory) as it:
        legacy_existing = sorted(
            e.name for e in it if e.name.lower() in LEGACY_PACK_MANIFEST_NAMES
        )
    if legacy_existing:
        raise ValueError(
            f"Legacy pack manifest {legacy_existing[0]!r} already exists in {directory}; "
            f"remove or rename it to canonical {CANONICAL_PACK_MANIFEST!r} before running `vericrate init`"
        )

    entrypoint = (
        "SKILL.md"
        if has_skill_md
        else (
            statement_files[0].relative_to(directory).as_posix()
            if statement_files
            else ("README.md" if has_readme_md else "vericrate.json")
        )
    )

    files_list: list[str] = []
    for candidate in ("SKILL.md", "verify.py", "README.md", "formalization.yaml"):
        if _is_safe_regular_file(directory / candidate):
            files_list.append(candidate)

    manifest = {
        "schema_version": "1.0",
        "id": resolved_slug,
        "kind": "pack",
        "track": "technical-verification",
        "title": title,
        "summary": summary,
        "languages": ["en"],
        "version": "0.1.0",
        "author": {
            "name": "VeriCrate Contributor",
            "handle": "contributor",
        },
        "license": resolved_license,
        "bundle_sha256": "0" * 64,
        "pricing": {"mode": "free", "price_usd": 0},
        "permissions": {
            "network": "none",
            "shell": "sandboxed-verifier-only" if has_verify_py else "none",
            "filesystem": "read-only",
            "secrets_access": False,
        },
        "targets": ["claude", "cursor", "codex", "antigravity", "mcp"],
        "verification": {
            "tier_reached": 0,
            "verified_at": now_iso,
            "engine_version": ENGINE_VERSION,
            "checks": {
                "safety_gate": "pass",
                "schema_valid": "pass",
                "verifier_tests": "not_applicable",
            },
        },
        "public_spec": {
            "problem": summary[:600],
            "failure_modes_prevented": [
                "Unverified agent prompt drift or missing deterministic checks"
            ],
            "install_command": f"uvx vericrate add {resolved_slug} --target claude",
        },
        "payload": {
            "gated": False,
            "entrypoint": entrypoint,
            "files": files_list or [entrypoint],
        },
        "tags": ["ai-agent", "verified-pack"],
    }
    if pack_repository is not None:
        manifest["repository"] = pack_repository

    manifest["bundle_sha256"] = _compute_pack_bundle_sha256_in_memory(
        directory, manifest, output_path=out
    )
    _write_pack_manifest_atomic(out, manifest, force=force)

    return {
        "ok": True,
        "mode": "local",
        "kind": "pack",
        "output": str(out),
        "detected": detected,
        "manifest": manifest,
        "schema_errors": [],
    }
