"""Cohesive rendering, filesystem cleanup, and cross-platform CLI helpers for VeriCrate installer."""

from __future__ import annotations

import os
import re
import stat
from collections.abc import Iterable
from pathlib import Path
from typing import Any, Callable

DEFAULT_CATALOG_URL = "https://vericrate.dev/catalog.json"
AGENTS_MD_AUTO_STUB = "# Project Agent Instructions"

_FRONTMATTER_RE = re.compile(
    r"\A---[ \t]*\r?\n(?:.*?\r?\n)?---[ \t]*(?:\r?\n|$)",
    re.DOTALL,
)

_YAML_CTRL_RE = re.compile(r"[\x00-\x1f\x7f-\x9f\ufffe\uffff]+")


def python_cli_cmd() -> str:
    """Return the native runnable Python executable name for CLI next_step guidance."""
    return "python" if os.name == "nt" else "python3"


def _strip_frontmatter(md_text: str) -> str:
    match = _FRONTMATTER_RE.match(md_text)
    if match:
        return md_text[match.end() :].lstrip("\r\n")
    return md_text


def _extract_canonical_skill_envelope(raw_skill: str) -> dict[str, str]:
    """Extract normalized frontmatter/whitespace prefix & suffix around trimmed SKILL.md body."""
    norm_skill = raw_skill.replace("\r\n", "\n").replace("\r", "\n")
    stripped_fm = _strip_frontmatter(norm_skill)
    trimmed_body = stripped_fm.strip()
    if trimmed_body:
        fm_prefix_len = len(norm_skill) - len(stripped_fm)
        leading_ws_len = len(stripped_fm) - len(stripped_fm.lstrip())
        prefix_len = fm_prefix_len + leading_ws_len
        prefix = norm_skill[:prefix_len]
        suffix = norm_skill[prefix_len + len(trimmed_body) :]
    else:
        prefix = norm_skill
        suffix = ""
    return {"prefix": prefix, "suffix": suffix}


def _yaml_safe_description(summary: str) -> str:
    cleaned = _YAML_CTRL_RE.sub(" ", str(summary))
    return " ".join(cleaned.split()).replace("\\", "\\\\").replace('"', "'")


def _render_cursor_mdc(
    manifest: dict[str, Any],
    skill_body: str,
    *,
    has_verifier: bool = True,
    has_examples: bool = False,
) -> str:
    slug = manifest["id"]
    desc = _yaml_safe_description(manifest["summary"])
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
    summary = " ".join(_YAML_CTRL_RE.sub(" ", str(manifest["summary"])).split())
    summary = summary.replace("<!--", "< !--").replace("-->", "-- >")
    perms = manifest["permissions"]
    body = (
        f"{start_marker}\n"
        f"### VeriCrate Pack: `{slug}` (v{manifest['version']})\n"
        f"- **Summary:** {summary}\n"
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


def prune_empty_parent_dirs(
    dest: Path,
    dirs: Iterable[Path],
    *,
    is_link_fn: Callable[[Path], bool],
) -> None:
    """Safely prune a single bottom-up chain of strictly empty regular parent dirs below `dest`.

    Uses lexical absolute anchoring (without following symlinks) so relative paths and
    macOS `/var` -> `/private/var` temp paths match consistently. Never deletes `dest`
    itself, checks every intermediate ancestor segment below `dest` for symlinks/NTFS
    junctions (preventing traversal or Windows `Path.rmdir()` junction unlinking), and
    stops climbing the chain as soon as any segment is a link, non-empty, or unremovable.
    """
    dest_abs = Path(os.path.abspath(str(dest)))
    dest_resolved = dest.resolve()
    for d in dirs:
        d_abs = Path(os.path.abspath(str(d)))
        anchor = dest_abs
        try:
            rel = d_abs.relative_to(dest_abs)
        except ValueError:
            try:
                rel = d_abs.relative_to(dest_resolved)
                anchor = dest_resolved
            except ValueError:
                break
        if not rel.parts:
            break
        cur = anchor
        linked = False
        for part in rel.parts:
            cur = cur / part
            if is_link_fn(cur):
                linked = True
                break
        if linked:
            break
        try:
            st = os.lstat(cur)
        except FileNotFoundError:
            continue
        except OSError:
            break
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            break
        try:
            cur.rmdir()
        except OSError:
            break
