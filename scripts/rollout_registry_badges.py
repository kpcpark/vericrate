"""Idempotent VeriCrate SVG badge rollout script for owner-scoped public MIT /registry repos.

Reads strictly from `registry/*.json` (filtered to `--owner`, default `kpcpark`),
inserts the pinned VeriCrate SVG badge cleanly into the top badge block of each
repository's `README.md`, preserves existing badges and line endings, and uses
the clean-room noreply Git identity (`362097895+kpcpark@users.noreply.github.com`).

Usage:
  # Dry-run diff on 2 sample repos (default safe mode — never pushes)
  uv run --no-project python scripts/rollout_registry_badges.py --sample 2

  # Dry-run diff across all owner-matched registry repos
  uv run --no-project python scripts/rollout_registry_badges.py

  # Apply & push after confirming the diff
  uv run --no-project python scripts/rollout_registry_badges.py --apply
"""

from __future__ import annotations

import argparse
import difflib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

GIT_USER_NAME = "Yoon-Jong Lee"
GIT_USER_EMAIL = "362097895+kpcpark@users.noreply.github.com"
DEFAULT_OWNER = "kpcpark"
DEFAULT_BASE_URL = "https://vericrate.dev"
COEXISTING_BADGE_HOSTS = ("vericrate.dev", "vericrate.pages.dev")

OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})$")
REPO_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,100}$")
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,63}$")


def _is_badge_line(line: str) -> bool:
    stripped = line.strip()
    if not stripped:
        return False
    if not (stripped.startswith("[![") or stripped.startswith("![")):
        return False
    if not stripped.endswith(")"):
        return False
    # Reject prose paragraphs that happen to start with an inline image followed by text
    return "](" in stripped and not re.search(r"\)\s+[A-Za-z0-9]", stripped)


def _normalize_github_repo_url(raw_url: str, *, expected_owner: str) -> tuple[str, str] | None:
    """Validate and normalize an HTTPS github.com/<owner>/<repo> URL matching expected_owner."""
    parsed = urlparse(str(raw_url or "").strip())
    if parsed.scheme != "https" or (parsed.hostname or "").lower() != "github.com":
        return None
    if parsed.username is not None or parsed.password is not None or parsed.port not in (None, 443):
        return None
    parts = [p for p in parsed.path.strip("/").split("/") if p]
    if len(parts) != 2:
        return None
    owner, repo = parts[0], parts[1].removesuffix(".git")
    if owner.lower() != expected_owner.lower():
        return None
    if not OWNER_RE.fullmatch(owner) or not REPO_NAME_RE.fullmatch(repo) or repo in (".", ".."):
        return None
    return f"{owner}/{repo}", f"https://github.com/{owner}/{repo}"


def load_registry_badge_entries(
    registry_dir: Path,
    *,
    owner: str = DEFAULT_OWNER,
    base_url: str = DEFAULT_BASE_URL,
) -> list[dict[str, str]]:
    if not OWNER_RE.fullmatch(owner):
        raise ValueError(f"Invalid GitHub owner {owner!r}")
    if not registry_dir.is_dir() or registry_dir.is_symlink():
        raise ValueError(f"Invalid registry directory: {registry_dir}")
    clean_base = base_url.strip().rstrip("/")
    entries: list[dict[str, str]] = []
    for rf in sorted(registry_dir.glob("*.json")):
        if not rf.is_file() or rf.is_symlink():
            continue
        rec = json.loads(rf.read_text(encoding="utf-8-sig"))
        if not isinstance(rec, dict) or rec.get("kind") != "registry":
            continue
        slug = str(rec.get("id") or "").strip()
        if not SLUG_RE.fullmatch(slug):
            continue
        repo_obj = rec.get("repository") or {}
        norm = _normalize_github_repo_url(repo_obj.get("url", ""), expected_owner=owner)
        if norm is None:
            continue
        full_name, repo_url = norm
        badge_md = f"[![VeriCrate]({clean_base}/badge/{slug}.svg)]({clean_base}/registry/{slug})"
        entries.append(
            {
                "repo": full_name,
                "slug": slug,
                "url": repo_url,
                "badge_md": badge_md,
            }
        )
    if not entries:
        raise ValueError(f"No owner-matched ({owner}) /registry records found under {registry_dir}")
    return entries


def _has_existing_badge(readme_text: str, slug: str) -> bool:
    escaped_slug = re.escape(slug)
    hosts_alt = "|".join(re.escape(h) for h in COEXISTING_BADGE_HOSTS)
    badge_re = re.compile(
        rf"https://(?:{hosts_alt})/(?:badge/{escaped_slug}\.svg|registry/{escaped_slug})(?=[)\"'\s?#]|$)",
        re.IGNORECASE,
    )
    return bool(badge_re.search(readme_text))


def insert_badge_into_readme(readme_text: str, slug: str, badge_md: str) -> tuple[str, bool, str]:
    """Return (updated_text, changed, reason) while preserving line endings & existing badges."""
    if _has_existing_badge(readme_text, slug):
        return readme_text, False, "already_present"

    eol = "\r\n" if "\r\n" in readme_text else "\n"
    trailing_newline = readme_text.endswith(("\n", "\r\n"))
    lines = readme_text.splitlines()

    # Scan the top section (first 25 lines) for an existing Markdown badge block
    scan_limit = min(len(lines), 25)
    badge_indices: list[int] = []
    for idx in range(scan_limit):
        stripped = lines[idx].strip()
        if _is_badge_line(stripped):
            badge_indices.append(idx)
        elif badge_indices and stripped != "":
            # Stop at the first non-badge content line after seeing badges
            break

    if badge_indices:
        if len(badge_indices) == 1:
            # Check if the single badge line holds multiple inline badges separated by space
            b_idx = badge_indices[0]
            badge_count_on_line = len(re.findall(r"\[!\[|!\[", lines[b_idx]))
            if badge_count_on_line >= 2:
                lines[b_idx] = lines[b_idx].rstrip() + " " + badge_md
                reason = "appended_inline_badge_row"
            else:
                lines.insert(b_idx + 1, badge_md)
                reason = "inserted_after_single_badge_line"
        else:
            # Multi-line badge stack: insert cleanly at the end of the stack
            last_idx = badge_indices[-1]
            lines.insert(last_idx + 1, badge_md)
            reason = "appended_multiline_badge_block"
    else:
        # No Markdown badge block found: insert cleanly right after the H1 heading
        h1_idx = next((i for i, l in enumerate(lines[:10]) if l.startswith("# ")), None)
        if h1_idx is not None:
            lines.insert(h1_idx + 1, "")
            lines.insert(h1_idx + 2, badge_md)
            reason = "inserted_below_h1"
        else:
            lines.insert(0, badge_md)
            lines.insert(1, "")
            reason = "inserted_at_top"

    updated = eol.join(lines) + (eol if trailing_newline else "")
    return updated, True, reason


def run_git(args: list[str], cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def process_repo(entry: dict[str, str], *, apply: bool, workdir: Path) -> dict[str, Any]:
    slug = entry["slug"]
    repo_url = f"{entry['url']}.git"
    clone_dir = workdir / slug
    if clone_dir.exists():
        shutil.rmtree(clone_dir)

    clone = run_git(["clone", "--depth", "1", "--", repo_url, str(clone_dir)], cwd=workdir)
    if clone.returncode != 0:
        return {
            "repo": entry["repo"],
            "slug": slug,
            "status": "error",
            "error": f"git clone failed: {clone.stderr.strip()}",
        }

    readme_path = clone_dir / "README.md"
    if not readme_path.is_file():
        return {
            "repo": entry["repo"],
            "slug": slug,
            "status": "skipped_no_readme",
        }

    original = readme_path.read_text(encoding="utf-8")
    updated, changed, reason = insert_badge_into_readme(original, slug, entry["badge_md"])
    if not changed:
        return {
            "repo": entry["repo"],
            "slug": slug,
            "status": "skipped_already_present",
            "reason": reason,
        }

    diff_text = "".join(
        difflib.unified_diff(
            original.splitlines(keepends=True),
            updated.splitlines(keepends=True),
            fromfile=f"a/{entry['repo']}/README.md",
            tofile=f"b/{entry['repo']}/README.md",
            n=3,
        )
    )

    if not apply:
        return {
            "repo": entry["repo"],
            "slug": slug,
            "status": "dry_run_ready",
            "reason": reason,
            "diff": diff_text,
        }

    readme_path.write_text(updated, encoding="utf-8")

    # Enforce clean-room noreply author identity per AGENTS.md
    for cfg in (
        ["config", "user.name", GIT_USER_NAME],
        ["config", "user.email", GIT_USER_EMAIL],
    ):
        r = run_git(cfg, cwd=clone_dir)
        if r.returncode != 0:
            return {"repo": entry["repo"], "slug": slug, "status": "error", "error": r.stderr.strip()}

    add_res = run_git(["add", "README.md"], cwd=clone_dir)
    if add_res.returncode != 0:
        return {"repo": entry["repo"], "slug": slug, "status": "error", "error": add_res.stderr.strip()}

    commit_res = run_git(
        ["commit", "-m", "docs(readme): add VeriCrate verification badge"],
        cwd=clone_dir,
    )
    if commit_res.returncode != 0:
        return {
            "repo": entry["repo"],
            "slug": slug,
            "status": "error",
            "error": f"git commit failed: {commit_res.stderr.strip() or commit_res.stdout.strip()}",
        }

    push_res = run_git(["push", "origin", "HEAD"], cwd=clone_dir)
    if push_res.returncode != 0:
        return {
            "repo": entry["repo"],
            "slug": slug,
            "status": "error",
            "error": f"git push failed: {push_res.stderr.strip() or push_res.stdout.strip()}",
        }

    sha_res = run_git(["rev-parse", "--short", "HEAD"], cwd=clone_dir)
    return {
        "repo": entry["repo"],
        "slug": slug,
        "status": "pushed",
        "reason": reason,
        "commit": sha_res.stdout.strip(),
        "diff": diff_text,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Idempotently add VeriCrate SVG badges to owner-matched public MIT /registry repos."
    )
    parser.add_argument(
        "--registry-dir",
        type=Path,
        default=Path(__file__).resolve().parents[1] / "registry",
        help="Path to public registry/ JSON directory",
    )
    parser.add_argument("--owner", default=DEFAULT_OWNER, help=f"Allowed GitHub owner scope (default: {DEFAULT_OWNER})")
    parser.add_argument("--base-url", default=DEFAULT_BASE_URL, help=f"Canonical badge/registry base URL (default: {DEFAULT_BASE_URL})")
    parser.add_argument("--sample", type=int, default=0, help="Only process the first N repos")
    parser.add_argument("--repos", default="", help="Comma-separated list of repo slugs to target")
    parser.add_argument("--apply", action="store_true", help="Commit and push changes (default is dry-run)")
    parser.add_argument("--json", action="store_true", help="Emit JSON summary")
    args = parser.parse_args(argv)

    entries = load_registry_badge_entries(args.registry_dir, owner=args.owner, base_url=args.base_url)
    if args.repos:
        wanted = {s.strip() for s in args.repos.split(",") if s.strip()}
        entries = [e for e in entries if e["slug"] in wanted]
    if args.sample > 0:
        entries = entries[: args.sample]

    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="vericrate-badge-rollout-") as tmp:
        workdir = Path(tmp)
        for entry in entries:
            res = process_repo(entry, apply=args.apply, workdir=workdir)
            results.append(res)
            if not args.json:
                print(f"=== {res['repo']} [{res['status']}] ({res.get('reason', '')}) ===")
                if res.get("diff"):
                    print(res["diff"])
                if res.get("error"):
                    print(f"ERROR: {res['error']}", file=sys.stderr)

    if args.json:
        print(json.dumps({"apply": args.apply, "count": len(results), "results": results}, indent=2))
    else:
        summary: dict[str, int] = {}
        for r in results:
            summary[r["status"]] = summary.get(r["status"], 0) + 1
        print(f"Summary (apply={args.apply}, total={len(results)}): {summary}")

    return 1 if any(r["status"] == "error" for r in results) else 0


if __name__ == "__main__":
    raise SystemExit(main())
