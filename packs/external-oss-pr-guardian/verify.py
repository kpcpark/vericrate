"""Deterministic read-only verifier for external-oss-pr-guardian."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

CI_CLAIM_RE = re.compile(
    r"\b(ci\s+passed|all\s+ci\s+(?:checks\s+)?(?:green|pass(?:ed)?)|github\s+actions\s+passed|ci\s+checks?\s+(?:are\s+)?green)\b",
    re.IGNORECASE,
)
CI_EVIDENCE_MD_RE = re.compile(
    r"(?:\bgithub\.com/[^\s)]+/actions/runs/\d+|^\s*[-*]?\s*ci\s*:\s*[^\n]*(?:exit\s*0|passed|green)[^\n]*(?:\.ya?ml|workflow|run\s*#?\d+))",
    re.IGNORECASE | re.MULTILINE,
)

WIN_LOCAL_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_])[A-Za-z]:[\\/]+Users[\\/][^\s\"'`<>|()]+",
    re.IGNORECASE,
)
MAC_LOCAL_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])/Users/[A-Za-z0-9._-]+(?:/[^\s\"'`<>|()]*)?"
)
LINUX_LOCAL_PATH_RE = re.compile(
    r"(?<![A-Za-z0-9_.-])/home/[A-Za-z0-9._-]+(?:/[^\s\"'`<>|()]*)?"
)

CREDENTIAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "github_token",
        re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
    ),
    ("aws_access_key", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    (
        "api_secret_key",
        re.compile(r"\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b"),
    ),
    ("slack_token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    (
        "private_key_block",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    (
        "inline_token",
        re.compile(
            r"\b(?:bearer\s+[A-Za-z0-9_\-.=]{20,}|(?:api_token|access_token|auth_token|private_token|client_secret)\s*[:=]\s*['\"]?[A-Za-z0-9_\-.=]{16,}['\"]?)",
            re.IGNORECASE,
        ),
    ),
)

PLACEHOLDER_TOKEN_WORDS = (
    "placeholder",
    "example",
    "redacted",
    "dummy",
    "changeme",
    "your_",
)

PLACEHOLDER_PROSE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("todo_marker", re.compile(r"\b(?:TODO|FIXME|TBD|XXX)\b")),
    (
        "template_stub",
        re.compile(
            r"(?:\[(?:insert|fill\s+in|describe|add)\b[^\]]*\]|<(?:insert|fill\s+in|describe|todo)\b[^>]*>)",
            re.IGNORECASE,
        ),
    ),
    (
        "ai_slop_phrase",
        re.compile(
            r"\b(?:as an ai language model|here is the updated pr|i have updated the code as requested|lorem ipsum)\b",
            re.IGNORECASE,
        ),
    ),
)

CO_AUTHOR_LINE_RE = re.compile(
    r"^\s*Co-authored-by:\s*(.+?)\s*$", re.IGNORECASE | re.MULTILINE
)
CO_AUTHOR_VALID_RE = re.compile(r"^[^<>]+<[^<>\s@]+@[^<>\s@]+\.[^<>\s@]+>$")

FORCE_PUSH_RE = re.compile(
    r"\bgit\s+push\b[^\n]*(?:--force\b(?!-with-lease)|(?:\s|^)-f\b)",
    re.IGNORECASE,
)

TEST_CMD_RE = re.compile(
    r"(?:`[^`\n]*(?:\b(?:pytest|unittest|python|uv\s+run|lake\s+(?:build|test|exe)|npm|pnpm|yarn|vitest|jest|cargo\s+(?:test|check|clippy)|go\s+test|mypy|ruff|flake8|eslint|tsc|make|ctest|mvn|gradle|vericrate|tox|nox|phpunit|rspec)\b)[^`\n]*`"
    r"|^\s*(?:[-*]\s+)?(?:local|ci|cmd|command)?\s*[:$]?\s*(?:pytest|python\s+-m|uv\s+run|lake\s+(?:build|test)|npm\s+(?:run|test)|cargo\s+test|go\s+test|vericrate)\b)",
    re.IGNORECASE | re.MULTILINE,
)
TEST_OUTCOME_RE = re.compile(
    r"\b(?:exit\s*(?:code\s*)?0|0\s+failed|\d+\s+passed|passed\s*\(\d+|succeeded|all\s+(?:local\s+)?tests?\s+pass(?:ed)?|ok\s*:\s*true)\b",
    re.IGNORECASE,
)

DIFF_PLUS_MINUS_RE = re.compile(r"\+(\d+)\s*/\s*-(\d+)")
DIFF_LINES_CHANGED_RE = re.compile(r"\b(\d+)\s+lines?\s+changed\b", re.IGNORECASE)

VALID_SCOPES = frozenset({"exact", "subset", "conditional"})
VAGUE_COMMANDS = frozenset(
    {"n/a", "none", "todo", "tbd", "manual", "skipped", "pass", "ok", "yes"}
)
FORBIDDEN_DIR_SEGMENTS = frozenset(
    {".vscode", "node_modules", "__pycache__", "scratch", "tmp"}
)
FORBIDDEN_BASENAMES = frozenset({".ds_store", "thumbs.db", "desktop.ini"})
FORBIDDEN_SUFFIXES = (".bak", ".orig", ".rej", ".swp", ".swo", ".pyc", ".pyo")
ALLOWED_ENV_TEMPLATES = frozenset({".env.example", ".env.sample", ".env.template"})
CODE_EXTENSIONS = frozenset(
    {
        ".py",
        ".ts",
        ".tsx",
        ".js",
        ".jsx",
        ".lean",
        ".rs",
        ".go",
        ".c",
        ".cc",
        ".cpp",
        ".h",
        ".java",
        ".kt",
        ".rb",
        ".php",
        ".cs",
    }
)
PROTECTED_BRANCHES = frozenset(
    {"main", "master", "develop", "development", "release", "trunk"}
)
DEFAULT_MAX_FILES = 12
DEFAULT_MAX_DIFF_LINES = 600
NARROW_INTENT_MAX_LINES = {
    "docs": 300,
    "typo": 120,
    "hotfix": 250,
    "chore": 300,
}


def _normalize_path(raw: str) -> str:
    return raw.replace("\\", "/").strip()


def _is_forbidden_file(path_str: str) -> bool:
    norm = _normalize_path(path_str)
    parts = [p for p in norm.split("/") if p]
    if not parts:
        return False
    lower_parts = [p.lower() for p in parts]
    base = lower_parts[-1]
    if base == ".env" or (
        base.startswith(".env.") and base not in ALLOWED_ENV_TEMPLATES
    ):
        return True
    if base in FORBIDDEN_BASENAMES:
        return True
    if any(seg in FORBIDDEN_DIR_SEGMENTS for seg in lower_parts):
        return True
    if base.endswith(FORBIDDEN_SUFFIXES):
        return True
    return False


def _has_code_extension(path_str: str) -> bool:
    norm = _normalize_path(path_str).lower()
    base = norm.rsplit("/", 1)[-1]
    if "." not in base:
        return False
    ext = "." + base.rsplit(".", 1)[-1]
    return ext in CODE_EXTENSIONS


def _find_local_paths(text: str) -> list[str]:
    found: list[str] = []
    seen: set[str] = set()
    for rx in (WIN_LOCAL_PATH_RE, MAC_LOCAL_PATH_RE, LINUX_LOCAL_PATH_RE):
        for match in rx.finditer(text):
            val = match.group(0).rstrip(".,;:")
            if val not in seen:
                seen.add(val)
                found.append(val)
    return found


def _is_placeholder_token(raw: str) -> bool:
    lower = raw.lower()
    if any(w in lower for w in PLACEHOLDER_TOKEN_WORDS):
        return True
    tail = re.split(r"[:=\s]+", raw)[-1].strip("'\"")
    if len(set(tail)) <= 2 and len(tail) >= 8:
        return True
    return False


def _find_credentials(text: str) -> list[str]:
    found: list[str] = []
    for label, rx in CREDENTIAL_PATTERNS:
        for match in rx.finditer(text):
            snippet = match.group(0)
            if label == "inline_token" and _is_placeholder_token(snippet):
                continue
            if label not in found:
                found.append(label)
    return found


def _find_placeholders(text: str) -> list[str]:
    found: list[str] = []
    for label, rx in PLACEHOLDER_PROSE_PATTERNS:
        if rx.search(text) and label not in found:
            found.append(label)
    return found


def _check_co_authors(
    trailers: list[str],
    *,
    allow_co_authored_by: bool | None,
    expected_co_authors: list[str] | None,
    co_author_mismatch_flag: bool,
    errors: list[str],
) -> None:
    if co_author_mismatch_flag:
        errors.append("co_authored_by_mismatch:flagged")
    if allow_co_authored_by is False and trailers:
        errors.append("co_authored_by_mismatch:disallowed_trailer")
    for tr in trailers:
        if not CO_AUTHOR_VALID_RE.match(tr):
            errors.append("co_authored_by_mismatch:malformed_trailer")
            break
    if expected_co_authors is not None:
        exp_norm = {str(x).strip().lower() for x in expected_co_authors if str(x).strip()}
        got_norm = {t.strip().lower() for t in trailers if t.strip()}
        if exp_norm != got_norm:
            errors.append("co_authored_by_mismatch:expected_mismatch")


def _check_branch_and_force_push(
    *,
    branch: str | None,
    force_push: bool,
    text: str,
    commit_count: int | None,
    warnings: list[str],
) -> None:
    if force_push or FORCE_PUSH_RE.search(text):
        warnings.append("force_push_warning:avoid_raw_force_push")
    if branch:
        cleaned = branch.strip()
        for prefix in ("refs/heads/", "origin/", "upstream/"):
            if cleaned.startswith(prefix):
                cleaned = cleaned[len(prefix) :]
        if cleaned.lower() in PROTECTED_BRANCHES:
            warnings.append(f"branch_hygiene_warning:protected_head_branch:{cleaned}")
    if isinstance(commit_count, int) and commit_count > 15:
        warnings.append(f"branch_hygiene_warning:high_commit_count:{commit_count}")


def _resolve_diff_cap(pr_intent: str | None, explicit_max: Any) -> int:
    if explicit_max is not None:
        return int(explicit_max)
    if pr_intent:
        key = pr_intent.strip().lower()
        if key in NARROW_INTENT_MAX_LINES:
            return NARROW_INTENT_MAX_LINES[key]
    return DEFAULT_MAX_DIFF_LINES


def _check_changed_files(
    changed: list[str],
    *,
    max_files: int,
    prefixes: list[str],
    pr_intent: str | None,
    errors: list[str],
) -> None:
    if len(changed) > max_files:
        errors.append(f"diff_too_large:{len(changed)}>{max_files}")

    is_docs_intent = bool(pr_intent and pr_intent.strip().lower() == "docs")
    for fpath in changed:
        s = str(fpath).strip()
        if _is_forbidden_file(s):
            errors.append(f"forbidden_file_in_diff:{s}")
        if _find_local_paths(s):
            errors.append(f"hardcoded_local_path:{s}")
        if prefixes and not any(s.startswith(pref) for pref in prefixes):
            errors.append(f"out_of_scope_file:{s}")
        if is_docs_intent and _has_code_extension(s) and not _is_forbidden_file(s):
            errors.append(f"intent_scope_mismatch:{s}")


def verify_pr(data: dict[str, Any]) -> dict[str, Any]:
    """Verify a JSON PR audit payload (backward-compatible with v1 fixtures)."""
    errors: list[str] = []
    warnings: list[str] = []

    changed = data.get("changed_files")
    if not isinstance(changed, list) or not changed:
        return {
            "ok": False,
            "format": "json",
            "files_checked": 0,
            "claims_checked": 0,
            "errors": ["missing_changed_files"],
            "warnings": [],
        }

    changed_strs = [str(p) for p in changed]
    max_files = int(data.get("max_files", DEFAULT_MAX_FILES))
    prefixes = [str(p) for p in (data.get("allowed_prefixes") or [])]
    pr_intent = str(data.get("pr_intent") or data.get("intent") or "").strip() or None

    _check_changed_files(
        changed_strs,
        max_files=max_files,
        prefixes=prefixes,
        pr_intent=pr_intent,
        errors=errors,
    )

    # Diff line churn check (optional)
    total_lines: int | None = None
    if isinstance(data.get("diff_lines"), int):
        total_lines = int(data["diff_lines"])
    elif isinstance(data.get("diff_stats"), dict):
        stats = data["diff_stats"]
        adds = int(stats.get("additions", 0) or 0)
        dels = int(stats.get("deletions", 0) or 0)
        total_lines = adds + dels
    if total_lines is not None:
        max_diff = _resolve_diff_cap(pr_intent, data.get("max_diff_lines"))
        if total_lines > max_diff:
            errors.append(f"diff_churn_exceeded:{total_lines}>{max_diff}")

    # Verification log checks
    logs = data.get("verification_log")
    if not isinstance(logs, list) or not logs:
        errors.append("missing_verification_log")
        logs = []

    has_passing_ci = False
    for idx, entry in enumerate(logs):
        if not isinstance(entry, dict):
            errors.append(f"log[{idx}]:not_object")
            continue
        env = entry.get("environment")
        if env not in ("local", "ci"):
            errors.append(f"log[{idx}]:invalid_environment:{env}")
        cmd = str(entry.get("command") or "").strip()
        if not cmd:
            errors.append(f"log[{idx}]:missing_command")
        elif cmd.lower() in VAGUE_COMMANDS:
            errors.append(f"log[{idx}]:placeholder_command:{cmd}")
        if entry.get("exit_code") != 0:
            errors.append(f"log[{idx}]:nonzero_exit_code:{entry.get('exit_code')}")
        elif env == "ci":
            has_passing_ci = True

    title = str(data.get("pr_title") or data.get("title") or "")
    desc = str(data.get("pr_description") or "")
    diff_snippet = str(
        data.get("diff_snippet") or data.get("diff_text") or data.get("patch") or ""
    )

    if len(desc.strip()) < 15:
        errors.append("missing_pr_motivation")

    if CI_CLAIM_RE.search(desc) and not has_passing_ci:
        errors.append("false_ci_pass_claim_without_ci_log")

    # Scan title, description, and diff snippet for local paths & exposed tokens
    scan_blob = "\n".join(part for part in (title, desc, diff_snippet) if part)
    for local_path in _find_local_paths(scan_blob):
        errors.append(f"hardcoded_local_path:{local_path}")
    for cred_kind in _find_credentials(scan_blob):
        errors.append(f"leaked_credential_pattern:{cred_kind}")

    # Scan title and description for unresolved placeholders / AI slop
    prose_blob = "\n".join(part for part in (title, desc) if part)
    for ph_kind in _find_placeholders(prose_blob):
        errors.append(f"unresolved_placeholder_prose:{ph_kind}")

    # Co-authored-by checks
    trailers: list[str] = []
    raw_co = data.get("co_authored_by")
    if isinstance(raw_co, list):
        trailers.extend(str(x).strip() for x in raw_co if str(x).strip())
    elif isinstance(raw_co, str) and raw_co.strip():
        trailers.append(raw_co.strip())
    for m in CO_AUTHOR_LINE_RE.finditer(desc):
        val = m.group(1).strip()
        if val not in trailers:
            trailers.append(val)
    raw_commits = data.get("commit_messages")
    if isinstance(raw_commits, list):
        for msg in raw_commits:
            for m in CO_AUTHOR_LINE_RE.finditer(str(msg)):
                val = m.group(1).strip()
                if val not in trailers:
                    trailers.append(val)

    allow_co = data.get("allow_co_authored_by")
    if not isinstance(allow_co, bool):
        allow_co = None
    expected_co = data.get("expected_co_authors")
    if not isinstance(expected_co, list):
        expected_co = None

    _check_co_authors(
        trailers,
        allow_co_authored_by=allow_co,
        expected_co_authors=expected_co,
        co_author_mismatch_flag=bool(data.get("co_author_mismatch")),
        errors=errors,
    )

    # Branch & force-push hygiene warnings
    branch = str(data.get("head_branch") or data.get("branch") or "").strip() or None
    commit_count = data.get("commit_count") if isinstance(data.get("commit_count"), int) else None
    _check_branch_and_force_push(
        branch=branch,
        force_push=bool(data.get("force_push") or data.get("history_rewrite")),
        text=prose_blob,
        commit_count=commit_count,
        warnings=warnings,
    )

    # Claim-Scope Fidelity checks
    changed_set = set(changed_strs)
    claims = data.get("claims") or []
    for idx, claim in enumerate(claims):
        if not isinstance(claim, dict):
            errors.append(f"claim[{idx}]:not_object")
            continue
        if claim.get("scope_bound") not in VALID_SCOPES:
            errors.append(f"claim[{idx}]:invalid_scope_bound")
        ev = str(claim.get("evidence_file") or "")
        if ev not in changed_set:
            errors.append(f"claim[{idx}]:evidence_file_not_in_diff:{ev}")

    return {
        "ok": len(errors) == 0,
        "format": "json",
        "files_checked": len(changed_strs),
        "claims_checked": len(claims),
        "errors": errors,
        "warnings": warnings,
    }


def _parse_frontmatter(text: str) -> tuple[dict[str, Any], str]:
    """Parse minimal optional YAML-style frontmatter delimited by --- lines."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        return {}, text
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        return {}, text

    meta: dict[str, Any] = {}
    for line in lines[1:end_idx]:
        stripped = line.strip()
        if not stripped or stripped.startswith("#") or ":" not in stripped:
            continue
        key, raw_val = stripped.split(":", 1)
        k = key.strip().lower()
        v = raw_val.strip()
        if v.startswith("[") and v.endswith("]"):
            inner = v[1:-1].strip()
            meta[k] = [
                item.strip().strip("'\"")
                for item in inner.split(",")
                if item.strip()
            ]
        elif v.lower() in ("true", "false"):
            meta[k] = v.lower() == "true"
        elif v.isdigit():
            meta[k] = int(v)
        else:
            meta[k] = v.strip("'\"")
    body = "\n".join(lines[end_idx + 1 :])
    return meta, body


def _parse_markdown_sections(body: str) -> tuple[str, str, dict[str, str]]:
    """Split Markdown PR body into (title, intro, {heading_lower: section_text})."""
    title = ""
    intro_lines: list[str] = []
    sections: dict[str, list[str]] = {}
    current_heading: str | None = None
    in_fence = False

    for line in body.splitlines():
        stripped = line.strip()
        if stripped.startswith("```"):
            in_fence = not in_fence
        if not in_fence:
            h1 = re.match(r"^#\s+(.+)$", stripped)
            h2 = re.match(r"^#{2,3}\s+(.+)$", stripped)
            if h1 and not title and current_heading is None:
                title = h1.group(1).strip()
                continue
            if h2:
                current_heading = h2.group(1).strip().lower()
                sections.setdefault(current_heading, [])
                continue
        if current_heading is None:
            intro_lines.append(line)
        else:
            sections[current_heading].append(line)

    rendered = {k: "\n".join(v).strip() for k, v in sections.items()}
    return title, "\n".join(intro_lines).strip(), rendered


def _extract_changed_files_from_md(section_text: str) -> list[str]:
    files: list[str] = []
    for line in section_text.splitlines():
        m = re.match(r"^\s*[-*+]\s+(.+)$", line)
        if not m:
            continue
        item = m.group(1).strip()
        bt = re.search(r"`([^`\n]+)`", item)
        if bt:
            cand = bt.group(1).strip()
        else:
            cand = item.split()[0].strip("`'\"(),;:")
        if cand and ("/" in cand or "\\" in cand or "." in cand):
            files.append(cand)
    return files


def _strip_fenced_code(text: str) -> str:
    out: list[str] = []
    in_fence = False
    for line in text.splitlines():
        if line.strip().startswith("```"):
            in_fence = not in_fence
            continue
        if not in_fence:
            out.append(line)
    return "\n".join(out)


def verify_markdown(text: str) -> dict[str, Any]:
    """Verify a Markdown PR description / checklist document."""
    errors: list[str] = []
    warnings: list[str] = []

    if not text.strip():
        return {
            "ok": False,
            "format": "markdown",
            "files_checked": 0,
            "claims_checked": 0,
            "errors": ["empty_pr_description"],
            "warnings": [],
        }

    meta, body = _parse_frontmatter(text)
    title, intro, sections = _parse_markdown_sections(body)

    # 1. Motivation / Summary check
    motivation_text = ""
    for heading, content in sections.items():
        if any(
            kw in heading
            for kw in (
                "motivation",
                "summary",
                "why",
                "problem",
                "context",
                "overview",
                "description",
                "background",
            )
        ):
            motivation_text = content
            break
    if not motivation_text:
        motivation_text = intro
    motivation_plain = re.sub(r"[\s\-*#>`\[\]]+", " ", motivation_text).strip()
    if len(motivation_plain) < 15:
        errors.append("missing_pr_motivation")

    # 2. Changed files & diff hygiene
    changed_files: list[str] = []
    for heading, content in sections.items():
        if any(kw in heading for kw in ("changed file", "files changed", "modified file", "diff scope", "files")):
            changed_files.extend(_extract_changed_files_from_md(content))
    max_files = int(meta.get("max_files", DEFAULT_MAX_FILES))
    raw_prefixes = meta.get("allowed_prefixes")
    prefixes = [str(p) for p in raw_prefixes] if isinstance(raw_prefixes, list) else []
    pr_intent = str(meta.get("pr_intent") or meta.get("intent") or "").strip() or None

    if changed_files:
        _check_changed_files(
            changed_files,
            max_files=max_files,
            prefixes=prefixes,
            pr_intent=pr_intent,
            errors=errors,
        )

    # Diff line churn from frontmatter or inline stats
    total_lines: int | None = None
    if isinstance(meta.get("diff_lines"), int):
        total_lines = int(meta["diff_lines"])
    else:
        pm = DIFF_PLUS_MINUS_RE.search(body)
        if pm:
            total_lines = int(pm.group(1)) + int(pm.group(2))
        else:
            lc = DIFF_LINES_CHANGED_RE.search(body)
            if lc:
                total_lines = int(lc.group(1))
    if total_lines is not None:
        max_diff = _resolve_diff_cap(pr_intent, meta.get("max_diff_lines"))
        if total_lines > max_diff:
            errors.append(f"diff_churn_exceeded:{total_lines}>{max_diff}")

    # 3. Verification / Test Plan evidence
    verif_text = ""
    for heading, content in sections.items():
        if any(
            kw in heading
            for kw in ("verification", "test plan", "testing", "tests", "checks", "validation")
        ):
            verif_text = content
            break

    has_cmd = bool(TEST_CMD_RE.search(verif_text or body))
    has_outcome = bool(TEST_OUTCOME_RE.search(verif_text or body))
    if not verif_text or not (has_cmd and has_outcome):
        errors.append("missing_test_verification_evidence")

    # 4. Honest CI claim check
    if CI_CLAIM_RE.search(body) and not CI_EVIDENCE_MD_RE.search(body):
        errors.append("false_ci_pass_claim_without_ci_log")

    # 5. Hardcoded local paths & credential scan across full document
    for local_path in _find_local_paths(body):
        errors.append(f"hardcoded_local_path:{local_path}")
    for cred_kind in _find_credentials(body):
        errors.append(f"leaked_credential_pattern:{cred_kind}")

    # 6. Placeholder / AI-slop scan across prose (outside fenced code blocks)
    prose_only = _strip_fenced_code("\n".join(p for p in (title, body) if p))
    for ph_kind in _find_placeholders(prose_only):
        errors.append(f"unresolved_placeholder_prose:{ph_kind}")

    # 7. Co-authored-by checks
    trailers = [m.group(1).strip() for m in CO_AUTHOR_LINE_RE.finditer(body)]
    allow_co = meta.get("allow_co_authored_by")
    if not isinstance(allow_co, bool):
        allow_co = None
    expected_co = meta.get("expected_co_authors")
    if not isinstance(expected_co, list):
        expected_co = None
    _check_co_authors(
        trailers,
        allow_co_authored_by=allow_co,
        expected_co_authors=expected_co,
        co_author_mismatch_flag=bool(meta.get("co_author_mismatch")),
        errors=errors,
    )

    # 8. Branch & force-push hygiene warnings
    branch = str(meta.get("head_branch") or meta.get("branch") or "").strip() or None
    commit_count = meta.get("commit_count") if isinstance(meta.get("commit_count"), int) else None
    _check_branch_and_force_push(
        branch=branch,
        force_push=bool(meta.get("force_push")),
        text=body,
        commit_count=commit_count,
        warnings=warnings,
    )

    # Deduplicate errors preserving order
    dedup_errors: list[str] = []
    for err in errors:
        if err not in dedup_errors:
            dedup_errors.append(err)

    return {
        "ok": len(dedup_errors) == 0,
        "format": "markdown",
        "files_checked": len(changed_files),
        "claims_checked": 0,
        "errors": dedup_errors,
        "warnings": warnings,
    }


def verify_path(target: Path) -> dict[str, Any]:
    if not target.is_file():
        return {
            "ok": False,
            "format": "unknown",
            "files_checked": 0,
            "claims_checked": 0,
            "errors": [f"file_not_found:{target.name}"],
            "warnings": [],
        }
    try:
        raw = target.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        return {
            "ok": False,
            "format": "unknown",
            "files_checked": 0,
            "claims_checked": 0,
            "errors": [f"file_read_error:{exc}"],
            "warnings": [],
        }
    suffix = target.suffix.lower()
    if suffix in (".md", ".markdown", ".txt"):
        return verify_markdown(raw)
    if suffix == ".json":
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError as exc:
            return {
                "ok": False,
                "format": "json",
                "files_checked": 0,
                "claims_checked": 0,
                "errors": [f"invalid_json:{exc.msg}"],
                "warnings": [],
            }
        if not isinstance(parsed, dict):
            return {
                "ok": False,
                "format": "json",
                "files_checked": 0,
                "claims_checked": 0,
                "errors": ["json_root_must_be_object"],
                "warnings": [],
            }
        return verify_pr(parsed)
    return {
        "ok": False,
        "format": "unknown",
        "files_checked": 0,
        "claims_checked": 0,
        "errors": [f"unsupported_file_extension:{suffix or 'none'}"],
        "warnings": [],
    }


def self_test() -> dict[str, Any]:
    base = Path(__file__).resolve().parent / "examples"
    cases: list[tuple[str, bool, list[str], list[str]]] = [
        ("pass_pr.json", True, [], []),
        (
            "fail_pr.json",
            False,
            [
                "false_ci_pass_claim_without_ci_log",
                "out_of_scope_file:unrelated/script.py",
                "claim[0]:invalid_scope_bound",
                "claim[0]:evidence_file_not_in_diff:src/missing.py",
            ],
            [],
        ),
        ("pass_pr_body.md", True, [], []),
        (
            "fail_pr_body_untested.md",
            False,
            [
                "missing_test_verification_evidence",
                "false_ci_pass_claim_without_ci_log",
                "hardcoded_local_path:",
                "unresolved_placeholder_prose:",
            ],
            ["force_push_warning:"],
        ),
        (
            "fail_stray_files_and_path.json",
            False,
            [
                "forbidden_file_in_diff:",
                "diff_churn_exceeded:",
                "hardcoded_local_path:",
                "leaked_credential_pattern:",
                "co_authored_by_mismatch:",
            ],
            ["branch_hygiene_warning:"],
        ),
    ]

    passed = 0
    failed = 0
    details: list[dict[str, Any]] = []

    for filename, expect_ok, expected_error_prefixes, expected_warning_prefixes in cases:
        res = verify_path(base / filename)
        ok_match = bool(res["ok"]) is expect_ok
        errs = res.get("errors", [])
        warns = res.get("warnings", [])
        err_match = all(
            any(e == pref or e.startswith(pref) for e in errs)
            for pref in expected_error_prefixes
        )
        warn_match = all(
            any(w == pref or w.startswith(pref) for w in warns)
            for pref in expected_warning_prefixes
        )
        case_ok = ok_match and err_match and warn_match
        if case_ok:
            passed += 1
        else:
            failed += 1
        details.append(
            {
                "fixture": filename,
                "ok": case_ok,
                "actual_ok": res["ok"],
                "errors": errs,
                "warnings": warns,
            }
        )

    return {
        "ok": failed == 0,
        "passed": passed,
        "failed": failed,
        "fixtures": details,
    }


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        res = self_test()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["ok"] else 1
    if len(argv) < 2:
        print(
            json.dumps(
                {
                    "ok": False,
                    "error": "Usage: verify.py <pr_audit.json | pr_body.md> | --self-test",
                }
            )
        )
        return 1
    res = verify_path(Path(argv[1]))
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
