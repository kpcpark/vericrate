"""Write-once, mount-everywhere 5-target installer (`vericrate add <slug> --target ...`)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path
from typing import Any

from .hashing import compute_bundle_sha256

SUPPORTED_TARGETS = ("claude", "cursor", "codex", "antigravity", "mcp")


def _strip_frontmatter(md_text: str) -> str:
    if md_text.startswith("---"):
        parts = md_text.split("---", 2)
        if len(parts) == 3:
            return parts[2].lstrip("\r\n")
    return md_text


def _find_repo_root(start: Path | None = None) -> Path:
    candidates = [start.resolve()] if start else []
    candidates.extend([Path.cwd().resolve(), Path(__file__).resolve()])
    for base in candidates:
        for parent in [base, *base.parents]:
            if (parent / "schemas" / "verified-item.schema.json").is_file():
                return parent
    return Path.cwd().resolve()


def _resolve_pack_source(slug: str, source_root: Path | None = None) -> tuple[Path, dict[str, Any]]:
    root = _find_repo_root(source_root)
    # 1. Direct local pack directory
    for candidate in (
        (source_root / slug) if source_root else None,
        root / "packs" / slug,
        root / "packages" / "web" / "public" / "packs" / slug,
    ):
        if candidate and (candidate / "vericrate.json").is_file():
            manifest = json.loads((candidate / "vericrate.json").read_text(encoding="utf-8"))
            return candidate, manifest

    # 2. Registry JSON record (for MCP/metadata inspection)
    reg_file = root / "registry" / f"{slug}.json"
    if reg_file.is_file():
        manifest = json.loads(reg_file.read_text(encoding="utf-8"))
        return reg_file.parent, manifest

    raise FileNotFoundError(
        f"Could not find VeriCrate item {slug!r} in local packs/ or registry/"
    )


def _render_cursor_mdc(manifest: dict[str, Any], skill_body: str) -> str:
    desc = manifest["summary"].replace('"', "'")
    header = (
        "---\n"
        f'description: "{desc}"\n'
        "globs: []\n"
        "alwaysApply: false\n"
        f'vericrate_id: "{manifest["id"]}"\n'
        f'vericrate_version: "{manifest["version"]}"\n'
        f'vericrate_sha256: "{manifest["bundle_sha256"]}"\n'
        "---\n\n"
    )
    return header + skill_body.strip() + "\n"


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


def build_mcp_config_snippet(slug: str, manifest: dict[str, Any]) -> dict[str, Any]:
    """Generate a drop-in MCP client config JSON snippet for VeriCrate discovery."""
    return {
        "mcpServers": {
            "vericrate": {
                "command": "npx",
                "args": [
                    "-y",
                    "@vericrate/mcp",
                    "--catalog-url",
                    "https://vericrate.pages.dev/catalog.json",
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
) -> dict[str, Any]:
    """Install a verified VeriCrate pack into one of the 5 supported agent targets."""
    if target not in SUPPORTED_TARGETS:
        raise ValueError(
            f"Unsupported target {target!r}; choose from {', '.join(SUPPORTED_TARGETS)}"
        )

    pack_dir, manifest = _resolve_pack_source(slug, source_root=source_root)
    dest = (dest_dir or Path.cwd()).resolve()

    # Enforce Public Spec / Gated Payload boundary
    if manifest.get("payload", {}).get("gated") is True and not license_token:
        raise PermissionError(
            f"Pack {slug!r} has a gated payload. Inspect its public_spec or pass --license-token."
        )

    # Verify bundle SHA-256 integrity for local packs before installing (Fail-Closed)
    is_pack = manifest.get("kind") == "pack"
    if is_pack and (pack_dir / "vericrate.json").is_file():
        computed_sha, _ = compute_bundle_sha256(pack_dir)
        if computed_sha != manifest.get("bundle_sha256"):
            raise ValueError(
                f"Integrity check failed for {slug!r}: expected bundle_sha256 "
                f"{manifest.get('bundle_sha256')}, computed {computed_sha}"
            )

    if target == "mcp":
        snippet = build_mcp_config_snippet(slug, manifest)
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
            "bundle_sha256": manifest["bundle_sha256"],
            "written_files": [] if dry_run else [str(out_file)],
            "mcp_config": snippet,
            "dry_run": dry_run,
        }

    if not is_pack:
        raise ValueError(
            f"Item {slug!r} is a /registry formal-spec record, not a mountable /library pack. "
            "Use --target mcp to configure MCP discovery or clone its repository URL."
        )

    skill_path = pack_dir / manifest["payload"]["entrypoint"]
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
        mdc_dst = rules_dir / f"{slug}.mdc"
        mdc_content = _render_cursor_mdc(manifest, skill_body)
        if not dry_run:
            rules_dir.mkdir(parents=True, exist_ok=True)
            mdc_dst.write_text(mdc_content, encoding="utf-8")
            written_files.append(str(mdc_dst))
            verify_src = pack_dir / "verify.py"
            if verify_src.is_file():
                verify_dst = rules_dir / f"{slug}-verify.py"
                shutil.copy2(verify_src, verify_dst)
                written_files.append(str(verify_dst))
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
        "version": manifest["version"],
        "bundle_sha256": manifest["bundle_sha256"],
        "written_files": written_files,
        "dry_run": dry_run,
    }
