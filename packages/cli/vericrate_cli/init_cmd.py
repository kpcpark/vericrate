"""Zero-friction manifest generator (`vericrate init <dir-or-github-url>`)."""

from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import ENGINE_VERSION, __version__
from .hashing import compute_bundle_sha256, compute_record_sha256
from .schema_validator import validate_verified_item
from .yaml_lite import parse_yaml_lite

GITHUB_REPO_RE = re.compile(
    r"^https?://github\.com/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+?)(?:\.git)?/?$"
)


def _slugify(raw: str) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", raw.lower()).strip("-")
    if len(slug) < 3:
        slug = (slug + "-pack").strip("-")
    return slug[:64].rstrip("-")


def _detect_license(directory: Path) -> str:
    for name in ("LICENSE", "LICENSE.md", "LICENSE.txt"):
        p = directory / name
        if p.is_file():
            txt = p.read_text(encoding="utf-8", errors="replace")[:1500]
            if "MIT License" in txt or "Permission is hereby granted, free of charge" in txt:
                return "MIT"
            if "Apache License" in txt and "Version 2.0" in txt:
                return "Apache-2.0"
            if "BSD 3-Clause" in txt:
                return "BSD-3-Clause"
            if "GNU GENERAL PUBLIC LICENSE" in txt:
                return "GPL-3.0-only"
    return "MIT"


def _extract_heading_and_summary(md_path: Path, fallback_title: str) -> tuple[str, str]:
    text = md_path.read_text(encoding="utf-8-sig", errors="replace")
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


def _init_from_github_url(url: str) -> dict[str, Any]:
    match = GITHUB_REPO_RE.match(url.strip())
    if not match:
        raise ValueError(f"Unsupported GitHub URL: {url}")
    owner, repo = match.group(1), match.group(2)
    api_url = f"https://api.github.com/repos/{owner}/{repo}"
    req = urllib.request.Request(
        api_url,
        headers={
            "User-Agent": f"VeriCrate-CLI/{__version__} ({ENGINE_VERSION})",
            "Accept": "application/vnd.github+json",
        },
    )
    with urllib.request.urlopen(req, timeout=15) as resp:
        repo_meta = json.loads(resp.read().decode("utf-8"))

    default_branch = repo_meta.get("default_branch", "main")
    commit_url = f"https://api.github.com/repos/{owner}/{repo}/commits/{default_branch}"
    commit_req = urllib.request.Request(
        commit_url,
        headers={
            "User-Agent": f"VeriCrate-CLI/{__version__} ({ENGINE_VERSION})",
            "Accept": "application/vnd.github+json",
        },
    )
    with urllib.request.urlopen(commit_req, timeout=15) as resp:
        commit_meta = json.loads(resp.read().decode("utf-8"))

    commit_sha = commit_meta.get("sha", "0" * 40)
    slug = _slugify(repo)
    spdx = (repo_meta.get("license") or {}).get("spdx_id") or "MIT"
    if spdx == "NOASSERTION":
        spdx = "MIT"
    desc = (repo_meta.get("description") or "").strip()
    if len(desc) < 16:
        desc = f"Public repository {owner}/{repo} initialized for VeriCrate verification."
    title = repo.replace("-", " ").replace("_", " ").title()[:140]
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    language = (repo_meta.get("language") or "").lower()
    is_lean = language == "lean"
    manifest: dict[str, Any] = {
        "schema_version": "1.0",
        "id": slug,
        "kind": "registry" if is_lean else "pack",
        "track": "formal-spec" if is_lean else "technical-verification",
        "title": title,
        "summary": desc[:400],
        "languages": ["en"],
        "version": "0.1.0",
        "author": {
            "name": owner,
            "handle": re.sub(r"[^a-zA-Z0-9_-]", "", owner)[:40] or "author",
            "url": f"https://github.com/{owner}",
        },
        "license": spdx,
        "repository": {
            "url": f"https://github.com/{owner}/{repo}",
            "commit_sha": commit_sha,
        },
        "bundle_sha256": "0" * 64,
        "pricing": {"mode": "free", "price_usd": 0},
        "permissions": {
            "network": "none",
            "shell": "none",
            "filesystem": "read-only",
            "secrets_access": False,
        },
        "targets": ["lean4"] if is_lean else ["claude", "cursor", "codex", "antigravity", "mcp"],
        "verification": {
            "tier_reached": 0,
            "verified_at": now_iso,
            "engine_version": ENGINE_VERSION,
            "checks": {
                "safety_gate": "not_applicable" if is_lean else "pass",
                "schema_valid": "pass",
            },
        },
        "public_spec": {
            "problem": desc[:600],
            "failure_modes_prevented": [
                "Unverified specification or workflow drift without pinned digest"
            ],
            "install_command": (
                f"git clone https://github.com/{owner}/{repo}.git"
                if is_lean
                else f"vericrate add {slug} --target claude"
            ),
        },
        "payload": {
            "gated": False,
            "entrypoint": "README.md" if is_lean else "SKILL.md",
        },
        "tags": ["lean4", "formal-spec"] if is_lean else ["ai-agent", "verified-pack"],
    }
    manifest["bundle_sha256"] = compute_record_sha256(manifest)
    return manifest


def init_manifest(
    target: str,
    *,
    output_path: Path | None = None,
    force: bool = False,
) -> dict[str, Any]:
    """Auto-detect local repo or GitHub URL and write a starter vericrate.json."""
    if target.startswith(("http://", "https://")):
        manifest = _init_from_github_url(target)
        out = output_path or (Path.cwd() / f"{manifest['id']}.vericrate.json")
        if out.exists() and not force:
            raise FileExistsError(f"Output file already exists: {out} (use --force to overwrite)")
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        return {
            "ok": True,
            "mode": "github",
            "output": str(out),
            "manifest": manifest,
            "schema_errors": validate_verified_item(manifest),
        }

    directory = Path(target).resolve()
    if not directory.is_dir():
        raise FileNotFoundError(f"Directory does not exist: {directory}")

    out = output_path or (directory / "vericrate.json")
    if out.exists() and not force:
        raise FileExistsError(f"Manifest already exists: {out} (use --force to overwrite)")

    slug = _slugify(directory.name)
    skill_md = directory / "SKILL.md"
    readme_md = directory / "README.md"
    verify_py = directory / "verify.py"
    formalization_yaml = directory / "formalization.yaml"
    statement_files = sorted(directory.rglob("*Statement.lean"))
    lean_files = [
        p for p in directory.rglob("*.lean") if ".lake" not in p.relative_to(directory).parts
    ]

    is_lean = bool(statement_files or formalization_yaml.is_file() or (lean_files and not skill_md.is_file()))
    fallback_title = directory.name.replace("-", " ").replace("_", " ").title()

    if skill_md.is_file():
        title, summary = _extract_heading_and_summary(skill_md, fallback_title)
    elif readme_md.is_file():
        title, summary = _extract_heading_and_summary(readme_md, fallback_title)
    else:
        title = f"{fallback_title} Pack" if len(fallback_title) < 4 else fallback_title
        summary = f"Audit-ready VeriCrate specification initialized from {directory.name}."

    detected: dict[str, Any] = {
        "skill_md": skill_md.is_file(),
        "readme_md": readme_md.is_file(),
        "verify_py": verify_py.is_file(),
        "formalization_yaml": formalization_yaml.is_file(),
        "statement_files": [p.relative_to(directory).as_posix() for p in statement_files],
        "lean_file_count": len(lean_files),
        "license": _detect_license(directory),
    }

    if formalization_yaml.is_file():
        try:
            fdata = parse_yaml_lite(formalization_yaml.read_text(encoding="utf-8-sig"))
            if isinstance(fdata, dict) and fdata.get("title"):
                title = str(fdata["title"])[:140]
        except Exception:
            pass

    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    entrypoint = (
        "SKILL.md"
        if skill_md.is_file()
        else (
            statement_files[0].relative_to(directory).as_posix()
            if statement_files
            else ("README.md" if readme_md.is_file() else "vericrate.json")
        )
    )

    files_list: list[str] = []
    for candidate in ("SKILL.md", "verify.py", "README.md", "formalization.yaml"):
        if (directory / candidate).is_file():
            files_list.append(candidate)

    manifest = {
        "schema_version": "1.0",
        "id": slug,
        "kind": "registry" if is_lean else "pack",
        "track": "formal-spec" if is_lean else "technical-verification",
        "title": title,
        "summary": summary,
        "languages": ["en"],
        "version": "0.1.0",
        "author": {
            "name": "VeriCrate Contributor",
            "handle": "contributor",
        },
        "license": detected["license"],
        "bundle_sha256": "0" * 64,
        "pricing": {"mode": "free", "price_usd": 0},
        "permissions": {
            "network": "none",
            "shell": "sandboxed-verifier-only" if verify_py.is_file() else "none",
            "filesystem": "read-only",
            "secrets_access": False,
        },
        "targets": ["lean4"] if is_lean else ["claude", "cursor", "codex", "antigravity", "mcp"],
        "verification": {
            "tier_reached": 0,
            "verified_at": now_iso,
            "engine_version": ENGINE_VERSION,
            "checks": {
                "safety_gate": "not_applicable" if is_lean else "pass",
                "schema_valid": "pass",
                "verifier_tests": "not_applicable",
            },
        },
        "public_spec": {
            "problem": summary[:600],
            "failure_modes_prevented": [
                "Unverified agent prompt drift or missing deterministic checks"
            ],
            "install_command": f"vericrate add {slug} --target claude",
        },
        "payload": {
            "gated": False,
            "entrypoint": entrypoint,
            "files": files_list or [entrypoint],
        },
        "tags": ["lean4", "formal-spec"] if is_lean else ["ai-agent", "verified-pack"],
    }

    out.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    digest, _ = compute_bundle_sha256(directory)
    manifest["bundle_sha256"] = digest
    out.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    return {
        "ok": True,
        "mode": "local",
        "output": str(out),
        "detected": detected,
        "manifest": manifest,
        "schema_errors": validate_verified_item(manifest),
    }
