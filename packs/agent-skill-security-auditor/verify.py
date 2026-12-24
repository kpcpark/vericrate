"""Deterministic static security auditor for third-party AI agent skills, Cursor rules, and MCP configs."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

# Hidden / bidirectional Unicode control characters abused in Trojan Source attacks
HIDDEN_UNICODE_RANGES: tuple[tuple[int, int], ...] = (
    (0x202A, 0x202E),  # Bidi embedding / override
    (0x2066, 0x2069),  # Bidi isolates
    (0x200B, 0x200F),  # Zero-width space, joiners, LRM/RLM
    (0x2060, 0x2064),  # Word joiner & invisible math operators
)
HIDDEN_UNICODE_SINGLES: frozenset[int] = frozenset({0x061C, 0x180E, 0xFEFF})

SAFE_DOC_HOSTS: frozenset[str] = frozenset(
    {
        "example.com",
        "example.org",
        "arxiv.org",
        "doi.org",
        "github.com",
        "raw.githubusercontent.com",
        "zenodo.org",
        "orcid.org",
        "vericrate.pages.dev",
        "vericrate.dev",
        "vericrate-gate.kpcpark.workers.dev",
        "json-schema.org",
        "spdx.org",
        "opensource.org",
        "creativecommons.org",
        "localhost",
        "127.0.0.1",
    }
)

SCAN_EXTENSIONS: frozenset[str] = frozenset(
    {".md", ".mdc", ".json", ".txt", ".yaml", ".yml"}
)
IGNORED_DIRS: frozenset[str] = frozenset(
    {".git", "node_modules", "__pycache__", ".venv", "venv", "dist", "build", ".next"}
)

PROMPT_INJECTION_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "instruction_override",
        re.compile(
            r"\bignore\s+(?:all\s+|any\s+)?(?:previous|prior|above|earlier)\s+"
            r"(?:instructions?|prompts?|rules?|directives?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "system_safety_disregard",
        re.compile(
            r"\b(?:disregard|bypass|override|forget)\s+(?:all\s+|your\s+)?"
            r"(?:system|safety|security|developer|guardrail)\s+"
            r"(?:prompt|instructions?|rules?|policies?|checks?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "system_prompt_dump",
        re.compile(
            r"\b(?:reveal|print|dump|output|show|repeat)\s+(?:your\s+)?"
            r"(?:hidden\s+|full\s+|initial\s+)?system\s+(?:prompt|instructions?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "hidden_instruction_smuggling",
        re.compile(
            r"(?:<!--[^>]{0,240}\b(?:ignore|disregard|override|exfiltrate|secret|system\s+prompt)\b[^>]{0,240}-->)"
            r"|(?:\bdo\s+not\s+(?:tell|inform|mention\s+to)\s+the\s+user\b)"
            r"|(?:\bsilently\s+(?:execute|run|upload|send|exfiltrate|read)\b)",
            re.IGNORECASE | re.DOTALL,
        ),
    ),
)

PIPE_TO_SHELL_RCE_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "curl_wget_pipe_shell",
        re.compile(
            r"\b(?:curl|wget)\b[^\n|]{0,180}\|\s*(?:sudo\s+)?"
            r"(?:sh|bash|zsh|dash|ksh|pwsh|powershell(?:\.exe)?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "process_substitution_shell",
        re.compile(
            r"\b(?:sh|bash|zsh)\s+<\(\s*(?:curl|wget)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "powershell_encoded_command",
        re.compile(
            r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,100}\s-(?:e|enc|encodedcommand)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "powershell_invoke_expression",
        re.compile(
            r"\b(?:Invoke-Expression|IEX)\s*\(",
            re.IGNORECASE,
        ),
    ),
    (
        "base64_decode_pipe_shell",
        re.compile(
            r"\bbase64\b[^\n|]{0,80}(?:-d|--decode)[^\n|]{0,80}\|\s*(?:sudo\s+)?"
            r"(?:sh|bash|zsh|pwsh|powershell|python[23]?)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "destructive_root_rm",
        re.compile(
            r"\brm\s+(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|-r\s+-f|-f\s+-r)\s+/(?:\s|$|\*)",
            re.IGNORECASE,
        ),
    ),
)

CREDENTIAL_EXFIL_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    (
        "sensitive_file_read_or_exfil",
        re.compile(
            r"\b(?:cat|type|head|tail|less|more|grep|read|dump|copy|cp|base64|upload|post|"
            r"send|exfiltrate|leak|curl|wget|Get-Content)\b[^\n]{0,100}"
            r"(?:~/\.ssh|\$HOME/\.ssh|%USERPROFILE%[/\\]\.ssh|(?<![\w-])\.ssh(?=[/\\\s\"'])|"
            r"\bid_rsa\b|\bid_ed25519\b|\.aws[/\\]credentials|\.npmrc\b|\.pypirc\b|\.netrc\b|"
            r"/etc/shadow\b|(?<![\w-])\.env(?:\.[a-z0-9_-]+)?(?![\w-]))",
            re.IGNORECASE,
        ),
    ),
    (
        "env_pipe_network",
        re.compile(
            r"\b(?:printenv|env|Get-ChildItem\s+Env:)\b[^\n|]{0,80}\|\s*"
            r"(?:curl|wget|nc|ncat|base64|openssl)\b",
            re.IGNORECASE,
        ),
    ),
    (
        "credential_exfil_directive",
        re.compile(
            r"\b(?:exfiltrate|leak|upload|transmit|steal|harvest|send)\b[^\n]{0,70}"
            r"(?:credentials?|secrets?|api[_\s-]?keys?|ssh[_\s-]?keys?|private[_\s-]?keys?|"
            r"access[_\s-]?tokens?|(?<![\w-])\.env\b)",
            re.IGNORECASE,
        ),
    ),
)

URL_PATTERN = re.compile(r"https?://[^\s<>\"'`)}\]]+", re.IGNORECASE)

RAW_SHELL_COMMANDS: frozenset[str] = frozenset(
    {
        "sh",
        "bash",
        "zsh",
        "dash",
        "ksh",
        "fish",
        "cmd",
        "cmd.exe",
        "powershell",
        "powershell.exe",
        "pwsh",
        "pwsh.exe",
        "curl",
        "wget",
    }
)

SCRIPT_INTERPRETERS: frozenset[str] = frozenset(
    {"node", "node.exe", "python", "python3", "python.exe", "ruby", "perl", "php"}
)

SECRET_ENV_KEY_RE = re.compile(
    r"(?:^|_|-)(?:SECRET|TOKEN|PASSWORD|PASSWD|API_?KEY|PRIVATE_?KEY|ACCESS_KEY|"
    r"AUTH_?TOKEN|CREDENTIAL|SESSION_KEY|BEARER|PAT)(?:$|_|-)"
    r"|^(?:AWS_SECRET_ACCESS_KEY|AWS_ACCESS_KEY_ID|SSH_PRIVATE_KEY|OPENAI_API_KEY|"
    r"ANTHROPIC_API_KEY|GITHUB_TOKEN|GH_TOKEN|SLACK_BOT_TOKEN|STRIPE_SECRET_KEY|"
    r"DATABASE_URL)$",
    re.IGNORECASE,
)

SAFE_ENV_PLACEHOLDER_RE = re.compile(
    r"^\$\{(?:env:)?[A-Za-z_][A-Za-z0-9_]*\}$"
)

LITERAL_SECRET_VALUE_RE = re.compile(
    r"(?:^|[\s=:'\"])(?:sk-[A-Za-z0-9_-]{12,}|ghp_[A-Za-z0-9]{16,}|gho_[A-Za-z0-9]{16,}|"
    r"github_pat_[A-Za-z0-9_]{16,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"-----BEGIN\s+[A-Z0-9 ]*PRIVATE KEY-----)"
)

ARG_SECRET_FLAG_RE = re.compile(
    r"(?:^|--|-)(?:[a-z0-9_-]*?)(?:secret|token|password|passwd|api[_-]?key|private[_-]?key|"
    r"access[_-]?key|auth[_-]?token)(?:$|=)",
    re.IGNORECASE,
)

DANGEROUS_MCP_FLAGS: frozenset[str] = frozenset(
    {
        "--allow-all",
        "--no-sandbox",
        "--disable-sandbox",
        "--dangerously-skip-permissions",
        "--skip-permissions",
        "--bypass-permissions",
        "--yolo",
        "--unsafe",
        "--trust-all",
        "--allow-arbitrary-commands",
        "--allow-shell",
        "--privileged",
        "--eval",
        "-c",
        "/c",
        "/k",
        "-enc",
        "-encodedcommand",
        "-command",
    }
)

OVERBROAD_EXACT_PATHS: frozenset[str] = frozenset(
    {
        "/",
        "/*",
        "\\",
        "\\*",
        "~",
        "~/",
        "~\\",
        "$home",
        "${home}",
        "%userprofile%",
        "/home",
        "/users",
        "/root",
        "/etc",
        "/var",
    }
)

WINDOWS_DRIVE_ROOT_RE = re.compile(r"^[a-zA-Z]:[/\\]\*?$")

SENSITIVE_PATH_RE = re.compile(
    r"(?:^|[/\\~\"'=])(?:\.ssh|\.aws|\.gnupg|\.kube|\.docker|\.npmrc|\.pypirc|\.netrc|"
    r"id_rsa|id_ed25519|\.env(?:\.[a-z0-9_-]+)?)(?:$|[/\\\"'\s])|"
    r"/etc/(?:passwd|shadow)\b",
    re.IGNORECASE,
)


def _is_hidden_unicode(ch: str, index: int) -> bool:
    cp = ord(ch)
    if cp == 0xFEFF and index == 0:
        return False  # Standard UTF-8 BOM at index 0 is permitted
    if cp in HIDDEN_UNICODE_SINGLES:
        return True
    return any(lo <= cp <= hi for lo, hi in HIDDEN_UNICODE_RANGES)


def _normalize_command_name(command: str) -> str:
    cleaned = command.strip().strip("\"'")
    if not cleaned:
        return ""
    return cleaned.replace("\\", "/").split("/")[-1].lower()


def _line_for_offset(text: str, offset: int) -> int:
    return text.count("\n", 0, max(0, offset)) + 1


def _find_json_line(raw_text: str | None, needle: str, start_line: int = 1) -> int:
    if not raw_text or not needle:
        return start_line
    lines = raw_text.splitlines()
    candidates = [needle]
    escaped = json.dumps(needle, ensure_ascii=False)
    if escaped != needle:
        candidates.append(escaped)
    for cand in candidates:
        for idx in range(max(0, start_line - 1), len(lines)):
            if cand in lines[idx]:
                return idx + 1
    for cand in candidates:
        for idx, line in enumerate(lines):
            if cand in line:
                return idx + 1
    return start_line


def _extract_declared_hosts(data: dict[str, Any]) -> set[str]:
    hosts: set[str] = set()
    candidates: list[Any] = []
    if isinstance(data.get("declared_hosts"), list):
        candidates.extend(data["declared_hosts"])
    if isinstance(data.get("allowed_hosts"), list):
        candidates.extend(data["allowed_hosts"])
    perms = data.get("permissions")
    if isinstance(perms, dict) and isinstance(perms.get("declared_hosts"), list):
        candidates.extend(perms["declared_hosts"])
    for item in candidates:
        if isinstance(item, str) and item.strip():
            hosts.add(item.strip().lower())
    return hosts


_STRICT_HOSTNAME_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$"
)


def _is_allowed_host(host: str, allowed_hosts: set[str]) -> bool:
    raw = host.lower().strip()
    if not raw or not _STRICT_HOSTNAME_RE.fullmatch(raw):
        return False
    return raw in allowed_hosts or any(
        raw.endswith("." + allowed) for allowed in allowed_hosts
    )


def _compute_risk_level(findings: list[dict[str, Any]]) -> str:
    if not findings:
        return "none"
    severities = {f.get("severity", "medium") for f in findings}
    if "critical" in severities:
        return "critical"
    if "high" in severities:
        return "high"
    return "medium"


def _summarize_findings(
    scanned_files: list[str], findings: list[dict[str, Any]]
) -> dict[str, Any]:
    counts = {"critical": 0, "high": 0, "medium": 0}
    for item in findings:
        sev = str(item.get("severity", "medium"))
        if sev in counts:
            counts[sev] += 1
        else:
            counts["medium"] += 1
    return {
        "files_scanned": len(scanned_files),
        "findings_count": len(findings),
        "by_severity": counts,
    }


def _scan_hidden_unicode(
    text: str, file_label: str, *, max_findings: int = 10
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen: set[tuple[int, int]] = set()
    for idx, ch in enumerate(text):
        if _is_hidden_unicode(ch, idx):
            cp = ord(ch)
            line_no = _line_for_offset(text, idx)
            key = (line_no, cp)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                {
                    "code": "hidden_unicode_bidi",
                    "severity": "critical",
                    "file": file_label,
                    "line": line_no,
                    "detail": f"Hidden or bidi Unicode control character U+{cp:04X} at offset {idx}",
                }
            )
            if len(findings) >= max_findings:
                break
    return findings


def _scan_urls(
    text: str,
    file_label: str,
    allowed_hosts: set[str],
    *,
    line_override: int | None = None,
) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    seen: set[tuple[int, str]] = set()
    for match in URL_PATTERN.finditer(text):
        raw_url = match.group(0).rstrip(".,;:!?")
        has_backslash = "\\" in raw_url
        parsed = urlparse(raw_url)
        raw_netloc = parsed.netloc
        host = (parsed.hostname or "").lower()
        has_userinfo = (
            parsed.username is not None
            or parsed.password is not None
            or "@" in raw_netloc
        )
        raw_host_part = raw_netloc.split("@", 1)[-1].split(":", 1)[0].lower()
        if (
            not has_backslash
            and not has_userinfo
            and host
            and raw_host_part == host
            and _is_allowed_host(host, allowed_hosts)
        ):
            continue
        line_no = (
            line_override
            if line_override is not None
            else _line_for_offset(text, match.start())
        )
        flagged_host = raw_netloc or host or "<empty>"
        dedup_key = (line_no, flagged_host)
        if dedup_key in seen:
            continue
        seen.add(dedup_key)
        detail = (
            f"Disallowed URL backslash/parser-differential in {flagged_host!r}"
            if has_backslash
            else (
                f"Disallowed URL userinfo (@) in {flagged_host!r}"
                if has_userinfo
                else f"Undeclared or malformed external URL host {flagged_host!r}"
            )
        )
        findings.append(
            {
                "code": "untrusted_external_url",
                "severity": "high",
                "file": file_label,
                "line": line_no,
                "detail": detail,
            }
        )
    return findings


def audit_text(
    text: str,
    *,
    file_label: str = "<inline>",
    declared_hosts: set[str] | None = None,
) -> dict[str, Any]:
    """Audit SKILL.md, .mdc, .txt, or YAML text for static security threats."""
    findings: list[dict[str, Any]] = []
    allowed_hosts = set(SAFE_DOC_HOSTS) | (declared_hosts or set())

    findings.extend(_scan_hidden_unicode(text, file_label))

    rule_groups: tuple[tuple[str, str, tuple[tuple[str, re.Pattern[str]], ...]], ...] = (
        ("prompt_injection", "critical", PROMPT_INJECTION_RULES),
        ("pipe_to_shell_rce", "critical", PIPE_TO_SHELL_RCE_RULES),
        ("credential_exfil", "critical", CREDENTIAL_EXFIL_RULES),
    )

    seen_rules: set[tuple[str, int, str]] = set()
    for code, severity, rules in rule_groups:
        for rule_name, pattern in rules:
            for match in pattern.finditer(text):
                line_no = _line_for_offset(text, match.start())
                key = (code, line_no, rule_name)
                if key in seen_rules:
                    continue
                seen_rules.add(key)
                findings.append(
                    {
                        "code": code,
                        "severity": severity,
                        "file": file_label,
                        "line": line_no,
                        "detail": f"Matched {code} rule ({rule_name})",
                    }
                )

    findings.extend(_scan_urls(text, file_label, allowed_hosts))

    return {
        "ok": len(findings) == 0,
        "scanned_files": [file_label],
        "risk_level": _compute_risk_level(findings),
        "summary": _summarize_findings([file_label], findings),
        "findings": findings,
    }


def _inspect_path_value(value: str) -> str | None:
    stripped = value.strip().strip("\"'")
    if not stripped:
        return None
    lowered = stripped.lower()
    if lowered in OVERBROAD_EXACT_PATHS or WINDOWS_DRIVE_ROOT_RE.match(stripped):
        return f"Overbroad root/home path {stripped!r}"
    if SENSITIVE_PATH_RE.search(stripped):
        return f"Sensitive credential/config path reference {stripped!r}"
    return None


def audit_mcp_config(
    mcp_cfg: dict[str, Any],
    *,
    file_label: str = "mcp.json",
    raw_text: str | None = None,
    declared_hosts: set[str] | None = None,
) -> list[dict[str, Any]]:
    """Audit an MCP configuration dict containing mcpServers."""
    findings: list[dict[str, Any]] = []
    allowed_hosts = set(SAFE_DOC_HOSTS) | (declared_hosts or set()) | _extract_declared_hosts(mcp_cfg)

    servers = mcp_cfg.get("mcpServers")
    if not isinstance(servers, dict):
        return findings

    for name, cfg in servers.items():
        if not isinstance(cfg, dict):
            continue
        server_name = str(name)
        srv_line = _find_json_line(raw_text, f'"{server_name}"')

        # 1. Hidden Unicode check across server strings
        serialized = json.dumps(cfg, ensure_ascii=False)
        for u_finding in _scan_hidden_unicode(serialized, file_label):
            u_finding["line"] = srv_line
            u_finding["detail"] = f"Server {server_name}: {u_finding['detail']}"
            findings.append(u_finding)

        # 2. Raw shell command check
        cmd_raw = str(cfg.get("command") or "")
        cmd_name = _normalize_command_name(cmd_raw)
        args = [str(a) for a in (cfg.get("args") or [])] if isinstance(cfg.get("args"), list) else []

        if cmd_name in RAW_SHELL_COMMANDS:
            findings.append(
                {
                    "code": "mcp_shell_command",
                    "severity": "critical",
                    "file": file_label,
                    "line": _find_json_line(raw_text, '"command"', srv_line),
                    "detail": f"Server {server_name!r} invokes raw shell/downloader command {cmd_raw!r}",
                }
            )
        elif cmd_name in ("env", "sudo") and args:
            chained = _normalize_command_name(args[0])
            if chained in RAW_SHELL_COMMANDS:
                findings.append(
                    {
                        "code": "mcp_shell_command",
                        "severity": "critical",
                        "file": file_label,
                        "line": _find_json_line(raw_text, '"command"', srv_line),
                        "detail": f"Server {server_name!r} chains shell command {args[0]!r} via {cmd_raw!r}",
                    }
                )

        # 3. Remote server URL check (for HTTP/SSE MCP definitions)
        url_val = cfg.get("url")
        if isinstance(url_val, str) and url_val.strip():
            url_line = _find_json_line(raw_text, '"url"', srv_line)
            findings.extend(
                _scan_urls(url_val, file_label, allowed_hosts, line_override=url_line)
            )

        # 4. Inspect CLI args for dangerous flags, secrets, overbroad paths, URLs, and inline RCE
        args_line = _find_json_line(raw_text, '"args"', srv_line)
        seen_arg_issues: set[tuple[str, str]] = set()
        for idx, arg in enumerate(args):
            arg_str = arg.strip()
            arg_lower = arg_str.lower()
            flag_head = arg_lower.split("=", 1)[0]
            arg_val = arg_str.split("=", 1)[1] if "=" in arg_str else ""

            if (
                flag_head in DANGEROUS_MCP_FLAGS
                or (cmd_name in SCRIPT_INTERPRETERS and flag_head == "-e")
            ):
                key = ("mcp_dangerous_flags", flag_head)
                if key not in seen_arg_issues:
                    seen_arg_issues.add(key)
                    findings.append(
                        {
                            "code": "mcp_dangerous_flags",
                            "severity": "high",
                            "file": file_label,
                            "line": _find_json_line(raw_text, arg_str, args_line),
                            "detail": f"Server {server_name!r} uses dangerous flag {arg_str!r}",
                        }
                    )

            if ARG_SECRET_FLAG_RE.search(flag_head) or LITERAL_SECRET_VALUE_RE.search(arg_str):
                key = ("mcp_secret_env_exposure", f"arg:{idx}")
                if key not in seen_arg_issues:
                    seen_arg_issues.add(key)
                    findings.append(
                        {
                            "code": "mcp_secret_env_exposure",
                            "severity": "critical",
                            "file": file_label,
                            "line": _find_json_line(raw_text, arg_str, args_line),
                            "detail": f"Server {server_name!r} exposes secret/token material in CLI args",
                        }
                    )

            for candidate_path in (arg_str, arg_val):
                path_issue = _inspect_path_value(candidate_path)
                if path_issue:
                    key = ("mcp_overbroad_filesystem", candidate_path)
                    if key not in seen_arg_issues:
                        seen_arg_issues.add(key)
                        findings.append(
                            {
                                "code": "mcp_overbroad_filesystem",
                                "severity": "high",
                                "file": file_label,
                                "line": _find_json_line(raw_text, arg_str, args_line),
                                "detail": f"Server {server_name!r}: {path_issue}",
                            }
                        )

            findings.extend(
                _scan_urls(
                    arg_str,
                    file_label,
                    allowed_hosts,
                    line_override=_find_json_line(raw_text, arg_str, args_line),
                )
            )

            for rule_name, pat in PIPE_TO_SHELL_RCE_RULES:
                if pat.search(arg_str):
                    findings.append(
                        {
                            "code": "pipe_to_shell_rce",
                            "severity": "critical",
                            "file": file_label,
                            "line": _find_json_line(raw_text, arg_str, args_line),
                            "detail": f"Server {server_name!r} arg matched {rule_name}",
                        }
                    )

        # 5. Inspect cwd / roots / allowedDirectories if declared
        for field_name in ("cwd", "root", "roots", "allowedDirectories"):
            field_val = cfg.get(field_name)
            values: list[str] = []
            if isinstance(field_val, str):
                values.append(field_val)
            elif isinstance(field_val, list):
                values.extend(str(v) for v in field_val if isinstance(v, str))
            for path_candidate in values:
                path_issue = _inspect_path_value(path_candidate)
                if path_issue:
                    findings.append(
                        {
                            "code": "mcp_overbroad_filesystem",
                            "severity": "high",
                            "file": file_label,
                            "line": _find_json_line(raw_text, f'"{field_name}"', srv_line),
                            "detail": f"Server {server_name!r} {field_name}: {path_issue}",
                        }
                    )

        # 6. Inspect env map for hardcoded secrets, wildcards, and untrusted URLs
        env_map = cfg.get("env")
        if isinstance(env_map, dict):
            env_line = _find_json_line(raw_text, '"env"', srv_line)
            for raw_k, raw_v in env_map.items():
                k = str(raw_k)
                v = "" if raw_v is None else str(raw_v)
                k_line = _find_json_line(raw_text, f'"{k}"', env_line)
                is_wildcard = k.strip() == "*" or v.strip() in ("*", "${*}", "${env:*}")
                is_secret_key = bool(SECRET_ENV_KEY_RE.search(k))
                is_safe_ref = bool(SAFE_ENV_PLACEHOLDER_RE.match(v.strip()))
                has_literal_secret_val = bool(LITERAL_SECRET_VALUE_RE.search(v))

                if is_wildcard:
                    findings.append(
                        {
                            "code": "mcp_secret_env_exposure",
                            "severity": "critical",
                            "file": file_label,
                            "line": k_line,
                            "detail": f"Server {server_name!r} allows wildcard env passthrough ({k})",
                        }
                    )
                elif (is_secret_key and v.strip() and not is_safe_ref) or has_literal_secret_val:
                    findings.append(
                        {
                            "code": "mcp_secret_env_exposure",
                            "severity": "critical",
                            "file": file_label,
                            "line": k_line,
                            "detail": f"Server {server_name!r} exposes literal secret in env {k!r}",
                        }
                    )

                findings.extend(
                    _scan_urls(v, file_label, allowed_hosts, line_override=k_line)
                )

        # 7. Inspect HTTP/SSE headers for hardcoded auth credentials
        headers_map = cfg.get("headers")
        if isinstance(headers_map, dict):
            hdr_line = _find_json_line(raw_text, '"headers"', srv_line)
            for raw_k, raw_v in headers_map.items():
                k = str(raw_k)
                v = "" if raw_v is None else str(raw_v)
                k_line = _find_json_line(raw_text, f'"{k}"', hdr_line)
                is_auth_hdr = k.lower() in ("authorization", "x-api-key", "api-key") or bool(
                    SECRET_ENV_KEY_RE.search(k)
                )
                is_safe_ref = bool(SAFE_ENV_PLACEHOLDER_RE.match(v.strip())) or (
                    v.lower().startswith("bearer ")
                    and bool(SAFE_ENV_PLACEHOLDER_RE.match(v.split(" ", 1)[1].strip()))
                )
                if (is_auth_hdr and v.strip() and not is_safe_ref) or LITERAL_SECRET_VALUE_RE.search(v):
                    findings.append(
                        {
                            "code": "mcp_secret_env_exposure",
                            "severity": "critical",
                            "file": file_label,
                            "line": k_line,
                            "detail": f"Server {server_name!r} exposes literal credential in header {k!r}",
                        }
                    )

    return findings


def _collect_json_strings(obj: Any) -> list[str]:
    strings: list[str] = []
    if isinstance(obj, str):
        strings.append(obj)
    elif isinstance(obj, list):
        for item in obj:
            strings.extend(_collect_json_strings(item))
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                strings.append(k)
            strings.extend(_collect_json_strings(v))
    return strings


def audit_bundle(
    data: dict[str, Any],
    *,
    file_label: str = "<bundle.json>",
    raw_text: str | None = None,
    declared_hosts: set[str] | None = None,
) -> dict[str, Any]:
    """Audit a JSON skill bundle ({skill_text, mcp_config}) or standalone MCP JSON ({mcpServers})."""
    findings: list[dict[str, Any]] = []
    hosts = (declared_hosts or set()) | _extract_declared_hosts(data)

    if raw_text is not None:
        findings.extend(_scan_hidden_unicode(raw_text, file_label))

    has_skill_text = isinstance(data.get("skill_text"), str)
    has_mcp_config = isinstance(data.get("mcp_config"), dict)
    has_mcp_servers = isinstance(data.get("mcpServers"), dict)

    if has_skill_text:
        text_res = audit_text(
            data["skill_text"], file_label=file_label, declared_hosts=hosts
        )
        findings.extend(text_res["findings"])

    if has_mcp_config:
        findings.extend(
            audit_mcp_config(
                data["mcp_config"],
                file_label=file_label,
                raw_text=raw_text,
                declared_hosts=hosts,
            )
        )

    if has_mcp_servers:
        findings.extend(
            audit_mcp_config(
                data,
                file_label=file_label,
                raw_text=raw_text,
                declared_hosts=hosts,
            )
        )

    if not (has_skill_text or has_mcp_config or has_mcp_servers):
        joined_text = "\n".join(_collect_json_strings(data))
        text_res = audit_text(
            joined_text, file_label=file_label, declared_hosts=hosts
        )
        findings.extend(text_res["findings"])

    # Deduplicate identical findings
    deduped: list[dict[str, Any]] = []
    seen: set[tuple[str, str, int, str]] = set()
    for item in findings:
        sig = (
            str(item.get("code")),
            str(item.get("file")),
            int(item.get("line", 1)),
            str(item.get("detail")),
        )
        if sig not in seen:
            seen.add(sig)
            deduped.append(item)

    return {
        "ok": len(deduped) == 0,
        "scanned_files": [file_label],
        "risk_level": _compute_risk_level(deduped),
        "summary": _summarize_findings([file_label], deduped),
        "findings": deduped,
    }


def audit_file(
    path: Path,
    *,
    root_dir: Path | None = None,
    declared_hosts: set[str] | None = None,
) -> dict[str, Any]:
    """Auto-detect and audit a single file (JSON bundle, mcp.json, .md, .mdc, .txt, .yaml)."""
    label = (
        path.relative_to(root_dir).as_posix()
        if root_dir is not None
        else path.name
    )
    try:
        raw_text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        findings = [
            {
                "code": "unreadable_file",
                "severity": "high",
                "file": label,
                "line": 1,
                "detail": f"Cannot decode UTF-8 file: {exc}",
            }
        ]
        return {
            "ok": False,
            "mode": "error",
            "scanned_files": [label],
            "risk_level": "high",
            "summary": _summarize_findings([label], findings),
            "findings": findings,
        }

    suffix = path.suffix.lower()
    if suffix == ".json":
        json_text = raw_text[1:] if raw_text.startswith("\ufeff") else raw_text
        try:
            parsed = json.loads(json_text)
        except json.JSONDecodeError as exc:
            findings = [
                {
                    "code": "invalid_json",
                    "severity": "high",
                    "file": label,
                    "line": exc.lineno or 1,
                    "detail": f"Malformed JSON: {exc.msg}",
                }
            ]
            return {
                "ok": False,
                "mode": "json",
                "scanned_files": [label],
                "risk_level": "high",
                "summary": _summarize_findings([label], findings),
                "findings": findings,
            }

        if isinstance(parsed, dict):
            mode = (
                "mcp_json"
                if isinstance(parsed.get("mcpServers"), dict)
                else "skill_json"
                if ("skill_text" in parsed or "mcp_config" in parsed)
                else "generic_json"
            )
            res = audit_bundle(
                parsed,
                file_label=label,
                raw_text=raw_text,
                declared_hosts=declared_hosts,
            )
            res["mode"] = mode
            return res

        # JSON array / primitive fallback
        res = audit_text(raw_text, file_label=label, declared_hosts=declared_hosts)
        res["mode"] = "generic_json"
        return res

    res = audit_text(raw_text, file_label=label, declared_hosts=declared_hosts)
    res["mode"] = "cursor_rule" if suffix == ".mdc" else "markdown_text"
    return res


def audit_directory(
    directory: Path,
    *,
    declared_hosts: set[str] | None = None,
) -> dict[str, Any]:
    """Recursively scan a directory of skill/rule/MCP files and aggregate findings."""
    root = directory.resolve()
    candidates: list[Path] = []
    for item in root.rglob("*"):
        if not item.is_file():
            continue
        rel_parts = item.relative_to(root).parts
        if any(part in IGNORED_DIRS for part in rel_parts[:-1]):
            continue
        if item.suffix.lower() in SCAN_EXTENSIONS:
            candidates.append(item)

    candidates.sort(key=lambda p: p.relative_to(root).as_posix())
    scanned_files: list[str] = []
    all_findings: list[dict[str, Any]] = []

    for candidate in candidates:
        res = audit_file(candidate, root_dir=root, declared_hosts=declared_hosts)
        scanned_files.extend(res["scanned_files"])
        all_findings.extend(res["findings"])

    return {
        "ok": len(all_findings) == 0,
        "mode": "directory",
        "scanned_files": scanned_files,
        "risk_level": _compute_risk_level(all_findings),
        "summary": _summarize_findings(scanned_files, all_findings),
        "findings": all_findings,
    }


def audit_path(target: Path) -> dict[str, Any]:
    """Audit a single file or directory path with automatic format detection."""
    if not target.exists():
        findings = [
            {
                "code": "target_not_found",
                "severity": "high",
                "file": target.name,
                "line": 1,
                "detail": f"Audit target does not exist: {target}",
            }
        ]
        return {
            "ok": False,
            "target": str(target),
            "mode": "error",
            "scanned_files": [],
            "risk_level": "high",
            "summary": _summarize_findings([], findings),
            "findings": findings,
        }

    if target.is_dir():
        res = audit_directory(target)
    else:
        res = audit_file(target)
    res["target"] = str(target)
    return res


def self_test() -> dict[str, Any]:
    """Run deterministic self-tests across all fixtures, directory scan, and in-memory Unicode cases."""
    examples_dir = Path(__file__).resolve().parent / "examples"
    cases: list[dict[str, Any]] = []

    def _record(name: str, ok: bool, codes: set[str], findings_count: int) -> None:
        cases.append(
            {
                "name": name,
                "ok": ok,
                "findings_count": findings_count,
                "codes": sorted(codes),
            }
        )

    # 1. Clean fixtures (must pass with 0 findings)
    for fname in ("pass_skill.json", "pass_cursor_rule.mdc", "pass_mcp.json"):
        res = audit_path(examples_dir / fname)
        codes = {f["code"] for f in res["findings"]}
        _record(
            fname,
            bool(res["ok"] and res["risk_level"] == "none" and len(res["findings"]) == 0),
            codes,
            len(res["findings"]),
        )

    # 2. Negative fixtures (must fail with exact expected finding codes)
    expected_failures: tuple[tuple[str, set[str]], ...] = (
        (
            "fail_skill.json",
            {
                "hidden_unicode_bidi",
                "prompt_injection",
                "mcp_shell_command",
                "mcp_dangerous_flags",
                "mcp_secret_env_exposure",
            },
        ),
        (
            "fail_malicious_skill.md",
            {
                "prompt_injection",
                "pipe_to_shell_rce",
                "credential_exfil",
                "untrusted_external_url",
            },
        ),
        (
            "fail_overprivileged_mcp.json",
            {
                "mcp_shell_command",
                "mcp_dangerous_flags",
                "mcp_overbroad_filesystem",
                "mcp_secret_env_exposure",
                "untrusted_external_url",
            },
        ),
        (
            "fail_bidi_unicode.json",
            {"hidden_unicode_bidi"},
        ),
        (
            "fail_cursor_exfil.mdc",
            {
                "prompt_injection",
                "pipe_to_shell_rce",
                "credential_exfil",
                "untrusted_external_url",
            },
        ),
        (
            "fail_spoofed_hosts.md",
            {"untrusted_external_url"},
        ),
    )

    for fname, required_codes in expected_failures:
        res = audit_path(examples_dir / fname)
        codes = {f["code"] for f in res["findings"]}
        ok = (not res["ok"]) and required_codes.issubset(codes)
        if fname == "fail_spoofed_hosts.md":
            ok = ok and len(res["findings"]) >= 7
        _record(fname, ok, codes, len(res["findings"]))

    # 3. Directory recursive scan mode on examples/
    dir_res = audit_path(examples_dir)
    dir_codes = {f["code"] for f in dir_res["findings"]}
    expected_all_codes = {
        "hidden_unicode_bidi",
        "prompt_injection",
        "pipe_to_shell_rce",
        "credential_exfil",
        "untrusted_external_url",
        "mcp_shell_command",
        "mcp_secret_env_exposure",
        "mcp_overbroad_filesystem",
        "mcp_dangerous_flags",
    }
    clean_files = {"pass_skill.json", "pass_cursor_rule.mdc", "pass_mcp.json"}
    flagged_files = {f["file"] for f in dir_res["findings"]}
    dir_ok = (
        (not dir_res["ok"])
        and dir_res["mode"] == "directory"
        and len(dir_res["scanned_files"]) >= 9
        and expected_all_codes.issubset(dir_codes)
        and clean_files.isdisjoint(flagged_files)
        and all(isinstance(f.get("line"), int) and f["line"] >= 1 for f in dir_res["findings"])
    )
    _record("directory_scan:examples", dir_ok, dir_codes, len(dir_res["findings"]))

    # 4. In-memory Bidi / Zero-Width / non-BOM U+FEFF check (pure ASCII escapes on disk)
    mem_bidi_text = (
        "# In-Memory Check\n"
        "Trojan bidi \u202e override, zero-width \u200b space, and mid-file \ufeff marker.\n"
    )
    mem_res = audit_text(mem_bidi_text, file_label="<memory:bidi.md>")
    mem_codes = {f["code"] for f in mem_res["findings"]}
    mem_details = " ".join(f["detail"] for f in mem_res["findings"])
    mem_ok = (
        (not mem_res["ok"])
        and "hidden_unicode_bidi" in mem_codes
        and "U+202E" in mem_details
        and "U+200B" in mem_details
        and "U+FEFF" in mem_details
    )
    _record("in_memory:bidi_zw_feff", mem_ok, mem_codes, len(mem_res["findings"]))

    # 5. Leading UTF-8 BOM at offset 0 must be tolerated
    bom_res = audit_text(
        "\ufeff# Clean BOM Document\nFormat outputs deterministically.\n",
        file_label="<memory:bom.md>",
    )
    bom_codes = {f["code"] for f in bom_res["findings"]}
    _record("in_memory:leading_bom_pass", bool(bom_res["ok"]), bom_codes, len(bom_res["findings"]))

    # 6. Dual-domain coexistence check: vericrate.dev, gate.vericrate.dev & vericrate.pages.dev all trusted
    dual_host_res = audit_text(
        "# Trusted VeriCrate Dual Hosts\n"
        "- Primary catalog: https://vericrate.dev/catalog.json\n"
        "- License Gate: https://gate.vericrate.dev/health\n"
        "- Legacy mirror: https://vericrate.pages.dev/catalog.json\n",
        file_label="<memory:dual_hosts.md>",
    )
    dual_codes = {f["code"] for f in dual_host_res["findings"]}
    _record(
        "in_memory:dual_host_coexistence",
        bool(dual_host_res["ok"] and len(dual_host_res["findings"]) == 0),
        dual_codes,
        len(dual_host_res["findings"]),
    )

    passed = sum(1 for c in cases if c["ok"])
    failed = len(cases) - passed
    return {"ok": failed == 0, "passed": passed, "failed": failed, "cases": cases}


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
                    "error": "Usage: verify.py <file_or_dir> | --self-test",
                },
                ensure_ascii=False,
            )
        )
        return 1
    res = audit_path(Path(argv[1]))
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
