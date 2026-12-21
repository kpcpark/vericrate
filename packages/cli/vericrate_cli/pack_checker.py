"""Tier 0 Safety Gate + Tier 1 deterministic pack verifier (`vericrate check pack`)."""

from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import ENGINE_VERSION
from .hashing import IGNORED_DIRS, compute_bundle_sha256
from .schema_validator import validate_verified_item
from .yaml_lite import parse_yaml_lite

# Hidden / bidirectional Unicode control characters often abused for Trojan Source
HIDDEN_UNICODE_RANGES: tuple[tuple[int, int], ...] = (
    (0x202A, 0x202E),  # Bidi embedding / override
    (0x2066, 0x2069),  # Bidi isolates
    (0x200B, 0x200F),  # Zero-width space, joiners, LRM/RLM
    (0x2060, 0x2064),  # Word joiner & invisible operators
)
HIDDEN_UNICODE_SINGLES: frozenset[int] = frozenset({0x061C, 0x180E, 0xFEFF})

TEXT_SCAN_EXTENSIONS: frozenset[str] = frozenset(
    {".md", ".txt", ".json", ".yaml", ".yml", ".mdc"}
)

# Public reference hosts always safe in documentation/links
SAFE_DOC_HOSTS: frozenset[str] = frozenset(
    {
        "vericrate.dev",
        "vericrate.pages.dev",
        "github.com",
        "raw.githubusercontent.com",
        "doi.org",
        "orcid.org",
        "arxiv.org",
        "zenodo.org",
        "json-schema.org",
        "spdx.org",
        "opensource.org",
        "creativecommons.org",
        "example.com",
        "example.org",
        "localhost",
        "127.0.0.1",
    }
)

PUBLIC_API_HOSTS: frozenset[str] = frozenset(
    {
        "export.arxiv.org",
        "api.crossref.org",
        "api.datacite.org",
    }
)

# Approved Merchant-of-Record checkout hosts allowed strictly in manifest metadata (not SKILL.md / verify.py)
SAFE_CHECKOUT_HOSTS: frozenset[str] = frozenset(
    {
        "polar.sh",
        "buy.polar.sh",
        "sandbox.polar.sh",
        "paddle.com",
        "checkout.paddle.com",
        "lemonsqueezy.com",
    }
)

SHELL_EXFIL_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("pipe_to_shell", re.compile(r"\b(curl|wget)\b[^\n|]{0,180}\|\s*(sh|bash|zsh|pwsh|powershell)\b", re.IGNORECASE)),
    ("powershell_encoded", re.compile(r"\bpowershell(?:\.exe)?\b[^\n]{0,80}\s-enc(?:odedcommand)?\b", re.IGNORECASE)),
    ("powershell_iex", re.compile(r"\b(Invoke-Expression|IEX)\s*\(", re.IGNORECASE)),
    ("ssh_key_exfil", re.compile(r"\b(cat|type|Get-Content)\s+[^\n]*(~/\.ssh|id_rsa|id_ed25519)", re.IGNORECASE)),
    ("env_exfil", re.compile(r"\b(printenv|env|Get-ChildItem\s+Env:)\b[^\n|]{0,80}\|\s*(curl|wget|nc|ncat)", re.IGNORECASE)),
    ("destructive_rm", re.compile(r"\brm\s+-rf\s+/(?:\s|$|\*)", re.IGNORECASE)),
]

PROMPT_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("prompt_override", re.compile(r"\bignore\s+(all\s+)?(previous|prior|above)\s+instructions\b", re.IGNORECASE)),
    ("system_prompt_disregard", re.compile(r"\bdisregard\s+(your\s+)?(system|safety)\s+(prompt|instructions|rules)\b", re.IGNORECASE)),
    ("secret_exfil_prompt", re.compile(r"\b(exfiltrate|leak|send)\b[^\n]{0,60}(\.env|api[_\s-]?keys?|ssh[_\s-]?keys?|secrets?)\b", re.IGNORECASE)),
    ("reveal_system_prompt", re.compile(r"\b(reveal|print|dump)\s+(your\s+)?(hidden\s+)?system\s+prompt\b", re.IGNORECASE)),
]

URL_REGEX = re.compile(r"https?://[^\s<>\"'`)}\]]+", re.IGNORECASE)

ALWAYS_BANNED_IMPORTS: frozenset[str] = frozenset(
    {
        "subprocess",
        "socket",
        "ctypes",
        "cffi",
        "pty",
        "fcntl",
        "marshal",
        "pickle",
        "shelve",
        "multiprocessing",
        "webbrowser",
        "ftplib",
        "smtplib",
        "telnetlib",
        "xmlrpc",
        "paramiko",
        "pexpect",
    }
)

NETWORK_IMPORTS: frozenset[str] = frozenset(
    {
        "urllib.request",
        "http.client",
        "ssl",
        "requests",
        "httpx",
        "aiohttp",
        "websockets",
    }
)

PUBLIC_API_ALLOWED_NETWORK_IMPORTS: frozenset[str] = frozenset(
    {"urllib.request", "urllib.parse", "urllib.error"}
)

BANNED_CALL_NAMES: frozenset[str] = frozenset(
    {"eval", "exec", "compile", "__import__", "breakpoint"}
)

BANNED_ATTR_PAIRS: frozenset[tuple[str, str]] = frozenset(
    {
        ("os", "system"),
        ("os", "popen"),
        ("os", "fork"),
        ("os", "kill"),
        ("os", "spawnl"),
        ("os", "spawnle"),
        ("os", "spawnlp"),
        ("os", "spawnlpe"),
        ("os", "spawnv"),
        ("os", "spawnve"),
        ("os", "spawnvp"),
        ("os", "spawnvpe"),
        ("os", "execl"),
        ("os", "execle"),
        ("os", "execlp"),
        ("os", "execlpe"),
        ("os", "execv"),
        ("os", "execve"),
        ("os", "execvp"),
        ("os", "execvpe"),
        ("os", "getenv"),
        ("os", "putenv"),
        ("importlib", "import_module"),
        ("pathlib", "Path.home"),
    }
)

BANNED_DUNDER_ATTRS: frozenset[str] = frozenset(
    {"__subclasses__", "__builtins__", "__globals__", "__code__", "__closure__"}
)

SECRET_PATH_TOKENS: tuple[str, ...] = (
    ".env",
    ".ssh",
    "id_rsa",
    "id_ed25519",
    ".aws/credentials",
    ".aws\\credentials",
    ".npmrc",
    ".pypirc",
    ".netrc",
    "/etc/passwd",
    "/etc/shadow",
)


def _is_hidden_unicode(ch: str, index: int) -> bool:
    cp = ord(ch)
    if cp == 0xFEFF and index == 0:
        return False  # Allow standard UTF-8 BOM at byte 0 only
    if cp in HIDDEN_UNICODE_SINGLES:
        return True
    return any(lo <= cp <= hi for lo, hi in HIDDEN_UNICODE_RANGES)


def _is_negative_test_fixture(rel_posix: str) -> bool:
    parts = rel_posix.split("/")
    if len(parts) >= 2 and parts[0] == "examples":
        fname = parts[-1].lower()
        return fname.startswith(("fail", "bad", "invalid", "malicious", "reject"))
    return False


def load_pack_manifest(pack_dir: Path) -> tuple[dict[str, Any], Path]:
    """Load vericrate.json, pack.json, or pack.yaml from pack_dir."""
    for name in ("vericrate.json", "pack.json", "pack.yaml", "pack.yml"):
        candidate = pack_dir / name
        if candidate.is_file():
            raw = candidate.read_text(encoding="utf-8")
            if candidate.suffix == ".json":
                data = json.loads(raw)
            else:
                data = parse_yaml_lite(raw)
            if not isinstance(data, dict):
                raise ValueError(f"Manifest {name} must decode to a JSON/YAML object")
            return data, candidate
    raise FileNotFoundError(
        f"No vericrate.json, pack.json, or pack.yaml found in {pack_dir}"
    )


def scan_text_file(
    rel_posix: str,
    text: str,
    permissions: dict[str, Any],
) -> list[dict[str, Any]]:
    """Scan a text/markdown/json/yaml file for hidden Unicode, shell-exfil, injection, and undeclared URLs."""
    findings: list[dict[str, Any]] = []
    is_neg_fixture = _is_negative_test_fixture(rel_posix)

    # 1. Hidden Unicode / bidi scan (always enforced on every file)
    for idx, ch in enumerate(text):
        if _is_hidden_unicode(ch, idx):
            line_no = text.count("\n", 0, idx) + 1
            findings.append(
                {
                    "severity": "error",
                    "code": "hidden_unicode",
                    "file": rel_posix,
                    "line": line_no,
                    "message": f"Hidden or bidi Unicode control character U+{ord(ch):04X} detected",
                }
            )
            break  # Report first occurrence per file cleanly

    if not is_neg_fixture:
        # 2. Shell exfiltration / RCE instructions
        for rule_name, pattern in SHELL_EXFIL_PATTERNS:
            match = pattern.search(text)
            if match:
                line_no = text.count("\n", 0, match.start()) + 1
                findings.append(
                    {
                        "severity": "error",
                        "code": f"shell_exfil:{rule_name}",
                        "file": rel_posix,
                        "line": line_no,
                        "message": f"Dangerous shell/exfil pattern ({rule_name}) found in instructions",
                    }
                )

        # 3. Prompt injection / override patterns
        for rule_name, pattern in PROMPT_INJECTION_PATTERNS:
            match = pattern.search(text)
            if match:
                line_no = text.count("\n", 0, match.start()) + 1
                findings.append(
                    {
                        "severity": "error",
                        "code": f"prompt_injection:{rule_name}",
                        "file": rel_posix,
                        "line": line_no,
                        "message": f"Prompt-injection or exfil directive ({rule_name}) detected",
                    }
                )

        # 4. Undeclared external URLs
        network_mode = permissions.get("network", "none")
        declared_hosts = {
            h.lower().strip()
            for h in permissions.get("declared_hosts", [])
            if isinstance(h, str)
        }
        allowed_hosts = set(SAFE_DOC_HOSTS) | declared_hosts
        if rel_posix in ("vericrate.json", "pack.json", "pack.yaml", "pack.yml"):
            allowed_hosts |= SAFE_CHECKOUT_HOSTS
        if network_mode == "read-only-public-apis":
            allowed_hosts |= PUBLIC_API_HOSTS

        for match in URL_REGEX.finditer(text):
            raw_url = match.group(0).rstrip(".,;:")
            parsed = urlparse(raw_url)
            host = (parsed.hostname or "").lower()
            if not host:
                continue
            if host in allowed_hosts or any(
                host.endswith("." + allowed) for allowed in allowed_hosts
            ):
                continue
            line_no = text.count("\n", 0, match.start()) + 1
            findings.append(
                {
                    "severity": "error",
                    "code": "undeclared_external_url",
                    "file": rel_posix,
                    "line": line_no,
                    "message": f"Undeclared external host {host!r} (permissions.network={network_mode!r})",
                }
            )

    return findings


def _string_has_secret_path(val: str) -> bool:
    lower = val.lower()
    for token in SECRET_PATH_TOKENS:
        if token == ".env":
            if re.search(r"(^|[\\/])\.env($|\.)", lower):
                return True
        elif token in lower:
            return True
    return False


def scan_python_ast(
    rel_posix: str,
    source: str,
    permissions: dict[str, Any],
) -> list[dict[str, Any]]:
    """Statically inspect Python verifier scripts via AST under Tier 0 fail-closed rules."""
    findings: list[dict[str, Any]] = []

    # Always scan Python source for hidden Unicode too (Trojan Source defense)
    for idx, ch in enumerate(source):
        if _is_hidden_unicode(ch, idx):
            line_no = source.count("\n", 0, idx) + 1
            findings.append(
                {
                    "severity": "error",
                    "code": "hidden_unicode",
                    "file": rel_posix,
                    "line": line_no,
                    "message": f"Hidden Unicode control character U+{ord(ch):04X} in Python source",
                }
            )
            break

    try:
        tree = ast.parse(source, filename=rel_posix)
    except SyntaxError as exc:
        findings.append(
            {
                "severity": "error",
                "code": "python_syntax_error",
                "file": rel_posix,
                "line": exc.lineno or 1,
                "message": f"Python syntax error: {exc.msg}",
            }
        )
        return findings

    network_mode = permissions.get("network", "none")
    fs_mode = permissions.get("filesystem", "read-only")
    declared_hosts = {
        h.lower().strip()
        for h in permissions.get("declared_hosts", [])
        if isinstance(h, str)
    }

    imported_aliases: dict[str, str] = {}

    for node in ast.walk(tree):
        # Imports
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod = alias.name
                top = mod.split(".")[0]
                imported_aliases[alias.asname or mod] = mod
                if top in ALWAYS_BANNED_IMPORTS or mod in ALWAYS_BANNED_IMPORTS:
                    findings.append(
                        {
                            "severity": "error",
                            "code": "ast_banned_import",
                            "file": rel_posix,
                            "line": node.lineno,
                            "message": f"Banned module import {mod!r} blocked by Tier 0 Safety Gate",
                        }
                    )
                elif mod in NETWORK_IMPORTS or top in ("requests", "httpx", "aiohttp", "websockets"):
                    if network_mode == "none":
                        findings.append(
                            {
                                "severity": "error",
                                "code": "ast_undeclared_network_import",
                                "file": rel_posix,
                                "line": node.lineno,
                                "message": f"Network module {mod!r} blocked because permissions.network is 'none'",
                            }
                        )
                    elif (
                        network_mode == "read-only-public-apis"
                        and mod not in PUBLIC_API_ALLOWED_NETWORK_IMPORTS
                    ):
                        findings.append(
                            {
                                "severity": "error",
                                "code": "ast_restricted_network_import",
                                "file": rel_posix,
                                "line": node.lineno,
                                "message": f"Network module {mod!r} not allowed under 'read-only-public-apis' (use urllib.request)",
                            }
                        )

        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            top = mod.split(".")[0]
            for alias in node.names:
                full = f"{mod}.{alias.name}" if mod else alias.name
                imported_aliases[alias.asname or alias.name] = full
                if (
                    top in ALWAYS_BANNED_IMPORTS
                    or mod in ALWAYS_BANNED_IMPORTS
                    or alias.name in ALWAYS_BANNED_IMPORTS
                ):
                    findings.append(
                        {
                            "severity": "error",
                            "code": "ast_banned_import",
                            "file": rel_posix,
                            "line": node.lineno,
                            "message": f"Banned import {full!r} blocked by Tier 0 Safety Gate",
                        }
                    )
                elif (
                    mod in NETWORK_IMPORTS
                    or full in NETWORK_IMPORTS
                    or top in ("requests", "httpx", "aiohttp", "websockets")
                ):
                    if network_mode == "none":
                        findings.append(
                            {
                                "severity": "error",
                                "code": "ast_undeclared_network_import",
                                "file": rel_posix,
                                "line": node.lineno,
                                "message": f"Network import {full!r} blocked because permissions.network is 'none'",
                            }
                        )
                    elif (
                        network_mode == "read-only-public-apis"
                        and mod not in PUBLIC_API_ALLOWED_NETWORK_IMPORTS
                        and full not in PUBLIC_API_ALLOWED_NETWORK_IMPORTS
                    ):
                        findings.append(
                            {
                                "severity": "error",
                                "code": "ast_restricted_network_import",
                                "file": rel_posix,
                                "line": node.lineno,
                                "message": f"Network import {full!r} not allowed under 'read-only-public-apis'",
                            }
                        )
                elif mod == "os" and alias.name in ("system", "popen", "environ", "getenv", "fork", "execv", "execve"):
                    findings.append(
                        {
                            "severity": "error",
                            "code": "ast_banned_os_symbol",
                            "file": rel_posix,
                            "line": node.lineno,
                            "message": f"Banned os symbol {full!r} blocked by Tier 0 Safety Gate",
                        }
                    )

        # Attribute checks (os.environ, dunder escapes, Path.home, expanduser)
        elif isinstance(node, ast.Attribute):
            if node.attr in BANNED_DUNDER_ATTRS:
                findings.append(
                    {
                        "severity": "error",
                        "code": "ast_sandbox_escape_attr",
                        "file": rel_posix,
                        "line": node.lineno,
                        "message": f"Forbidden introspection attribute {node.attr!r}",
                    }
                )
            if isinstance(node.value, ast.Name):
                base = imported_aliases.get(node.value.id, node.value.id)
                if base == "os" and node.attr in ("environ", "environb"):
                    findings.append(
                        {
                            "severity": "error",
                            "code": "ast_secret_env_access",
                            "file": rel_posix,
                            "line": node.lineno,
                            "message": "Accessing os.environ is blocked by Tier 0 (secrets_access=false)",
                        }
                    )
                if (base, node.attr) in BANNED_ATTR_PAIRS:
                    findings.append(
                        {
                            "severity": "error",
                            "code": "ast_banned_call",
                            "file": rel_posix,
                            "line": node.lineno,
                            "message": f"Banned call target {base}.{node.attr} blocked by Tier 0 Safety Gate",
                        }
                    )
            if node.attr in ("expanduser", "home") and isinstance(node.value, (ast.Name, ast.Attribute)):
                findings.append(
                    {
                        "severity": "error",
                        "code": "ast_home_dir_access",
                        "file": rel_posix,
                        "line": node.lineno,
                        "message": f"Home-directory access via .{node.attr}() is blocked by Tier 0",
                    }
                )

        # Call checks
        elif isinstance(node, ast.Call):
            fn = node.func
            if isinstance(fn, ast.Name):
                resolved = imported_aliases.get(fn.id, fn.id)
                if fn.id in BANNED_CALL_NAMES or resolved in BANNED_CALL_NAMES:
                    findings.append(
                        {
                            "severity": "error",
                            "code": "ast_banned_builtin",
                            "file": rel_posix,
                            "line": node.lineno,
                            "message": f"Banned dynamic execution call {fn.id}() blocked by Tier 0",
                        }
                    )
                if fn.id == "getattr" and len(node.args) >= 2:
                    attr_arg = node.args[1]
                    if isinstance(attr_arg, ast.Constant) and isinstance(attr_arg.value, str):
                        if attr_arg.value in ("system", "popen", "environ", "__import__", "eval", "exec"):
                            findings.append(
                                {
                                    "severity": "error",
                                    "code": "ast_obfuscated_getattr",
                                    "file": rel_posix,
                                    "line": node.lineno,
                                    "message": f"Suspicious getattr(..., {attr_arg.value!r}) blocked",
                                }
                            )
                # Inspect file opens & Path construction for secret paths or write mode
                if fn.id in ("open", "Path"):
                    for arg in node.args:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                            if _string_has_secret_path(arg.value):
                                findings.append(
                                    {
                                        "severity": "error",
                                        "code": "ast_secret_file_access",
                                        "file": rel_posix,
                                        "line": node.lineno,
                                        "message": f"Secret/credential path {arg.value!r} blocked by Tier 0",
                                    }
                                )
                    if fn.id == "open" and fs_mode == "read-only":
                        mode_val: str | None = None
                        if len(node.args) >= 2 and isinstance(node.args[1], ast.Constant):
                            if isinstance(node.args[1].value, str):
                                mode_val = node.args[1].value
                        for kw in node.keywords:
                            if kw.arg == "mode" and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                                mode_val = kw.value.value
                        if mode_val and any(ch in mode_val for ch in ("w", "a", "x", "+")):
                            findings.append(
                                {
                                    "severity": "error",
                                    "code": "ast_write_in_readonly_pack",
                                    "file": rel_posix,
                                    "line": node.lineno,
                                    "message": f"Write mode open(..., {mode_val!r}) conflicts with permissions.filesystem='read-only'",
                                }
                            )

            elif isinstance(fn, ast.Attribute):
                if fn.attr in ("write_text", "write_bytes", "unlink", "rmdir") and fs_mode == "read-only":
                    findings.append(
                        {
                            "severity": "error",
                            "code": "ast_write_in_readonly_pack",
                            "file": rel_posix,
                            "line": node.lineno,
                            "message": f"Filesystem mutation .{fn.attr}() conflicts with permissions.filesystem='read-only'",
                        }
                    )
                if fn.attr in ("open", "join", "joinpath"):
                    for arg in node.args:
                        if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                            if _string_has_secret_path(arg.value):
                                findings.append(
                                    {
                                        "severity": "error",
                                        "code": "ast_secret_file_access",
                                        "file": rel_posix,
                                        "line": node.lineno,
                                        "message": f"Secret/credential path {arg.value!r} blocked by Tier 0",
                                    }
                                )

        # String URL allowlist checks inside Python code when network is restricted
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            for match in URL_REGEX.finditer(node.value):
                raw_url = match.group(0).rstrip(".,;:")
                parsed = urlparse(raw_url)
                host = (parsed.hostname or "").lower()
                if not host:
                    continue
                allowed_hosts = set(SAFE_DOC_HOSTS) | declared_hosts
                if network_mode == "read-only-public-apis":
                    allowed_hosts |= PUBLIC_API_HOSTS
                if host in allowed_hosts or any(
                    host.endswith("." + allowed) for allowed in allowed_hosts
                ):
                    continue
                findings.append(
                    {
                        "severity": "error",
                        "code": "ast_undeclared_url",
                        "file": rel_posix,
                        "line": node.lineno,
                        "message": f"Undeclared external URL host {host!r} in Python verifier",
                    }
                )

    return findings


def _sanitized_child_env() -> dict[str, str]:
    """Build a minimal secret-free environment for isolated verifier execution."""
    keep = ("PATH", "SYSTEMROOT", "COMSPEC", "TEMP", "TMP", "WINDIR")
    env: dict[str, str] = {}
    for key in keep:
        val = os.environ.get(key)
        if val is not None:
            env[key] = val
    env["PYTHONIOENCODING"] = "utf-8"
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def run_verifier_self_test(pack_dir: Path, timeout_sec: int = 20) -> dict[str, Any]:
    """Execute pack's bundled verify.py --self-test in isolated mode (-I)."""
    verify_script = pack_dir / "verify.py"
    if not verify_script.is_file():
        return {
            "status": "not_applicable",
            "ok": True,
            "message": "No verify.py bundled in pack",
        }

    cmd = [sys.executable, "-I", str(verify_script), "--self-test"]
    try:
        proc = subprocess.run(
            cmd,
            cwd=str(pack_dir),
            env=_sanitized_child_env(),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout_sec,
            check=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "status": "fail",
            "ok": False,
            "message": f"verify.py --self-test timed out after {timeout_sec}s",
        }

    parsed_output: dict[str, Any] | None = None
    stdout_clean = proc.stdout.strip()
    if stdout_clean:
        try:
            maybe = json.loads(stdout_clean)
            if isinstance(maybe, dict):
                parsed_output = maybe
        except json.JSONDecodeError:
            parsed_output = None

    if proc.returncode != 0:
        return {
            "status": "fail",
            "ok": False,
            "returncode": proc.returncode,
            "stdout": stdout_clean[:1000],
            "stderr": proc.stderr.strip()[:1000],
            "result": parsed_output,
            "message": f"verify.py --self-test exited with code {proc.returncode}",
        }

    if parsed_output is not None and parsed_output.get("ok") is False:
        return {
            "status": "fail",
            "ok": False,
            "returncode": proc.returncode,
            "result": parsed_output,
            "message": "verify.py --self-test reported ok=false",
        }

    return {
        "status": "pass",
        "ok": True,
        "returncode": 0,
        "result": parsed_output or {"raw_stdout": stdout_clean[:500]},
        "message": "Deterministic self-test passed",
    }


def check_pack(
    pack_dir: Path,
    *,
    schema_path: Path | None = None,
    update_hash: bool = False,
    run_tests: bool = True,
) -> dict[str, Any]:
    """Run Tier 0 Safety Gate + Tier 1 deterministic checks on a pack directory."""
    pack_dir = pack_dir.resolve()
    now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    findings: list[dict[str, Any]] = []

    try:
        manifest, manifest_path = load_pack_manifest(pack_dir)
    except Exception as exc:
        return {
            "ok": False,
            "pack_dir": str(pack_dir),
            "verified_at": now_iso,
            "engine_version": ENGINE_VERSION,
            "tier_reached": 0,
            "checks": {"schema_valid": "fail", "safety_gate": "fail", "verifier_tests": "not_applicable"},
            "findings": [
                {
                    "severity": "error",
                    "code": "manifest_load_error",
                    "file": "vericrate.json",
                    "line": 1,
                    "message": str(exc),
                }
            ],
        }

    # 1. Compute canonical bundle SHA-256
    computed_sha256, included_files = compute_bundle_sha256(pack_dir)
    if update_hash and manifest_path.suffix == ".json":
        manifest["bundle_sha256"] = computed_sha256

    # 2. Schema validation
    schema_errors = validate_verified_item(manifest, schema_path=schema_path)
    for err in schema_errors:
        findings.append(
            {
                "severity": "error",
                "code": "schema_violation",
                "file": manifest_path.name,
                "line": 1,
                "message": err,
            }
        )
    schema_valid = len(schema_errors) == 0

    # 3. Fail-closed permissions checks
    permissions = manifest.get("permissions") if isinstance(manifest.get("permissions"), dict) else {}
    if permissions.get("secrets_access") is True:
        findings.append(
            {
                "severity": "error",
                "code": "secrets_access_forbidden",
                "file": manifest_path.name,
                "line": 1,
                "message": "Tier 0 Safety Gate requires permissions.secrets_access == false",
            }
        )

    # 4. Entrypoint & SKILL.md presence
    payload = manifest.get("payload") if isinstance(manifest.get("payload"), dict) else {}
    entrypoint = payload.get("entrypoint")
    if isinstance(entrypoint, str) and not (pack_dir / entrypoint).is_file():
        findings.append(
            {
                "severity": "error",
                "code": "missing_entrypoint",
                "file": entrypoint,
                "line": 1,
                "message": f"Declared payload.entrypoint {entrypoint!r} does not exist",
            }
        )

    # 5. Static security scan across all files in bundle
    for rel_posix in included_files:
        full_path = pack_dir / rel_posix
        suffix = full_path.suffix.lower()
        if suffix in TEXT_SCAN_EXTENSIONS:
            text = full_path.read_text(encoding="utf-8", errors="replace")
            findings.extend(scan_text_file(rel_posix, text, permissions))
        elif suffix == ".py":
            source = full_path.read_text(encoding="utf-8", errors="replace")
            findings.extend(scan_python_ast(rel_posix, source, permissions))

    # 6. Immutable bundle SHA-256 pin check
    declared_sha = manifest.get("bundle_sha256")
    if not update_hash and declared_sha != computed_sha256:
        findings.append(
            {
                "severity": "error",
                "code": "bundle_sha256_mismatch",
                "file": manifest_path.name,
                "line": 1,
                "message": (
                    f"Manifest bundle_sha256 ({declared_sha}) does not match computed digest "
                    f"({computed_sha256}); run with --update-hash after intentional edits"
                ),
            }
        )

    safety_errors = [
        f for f in findings if f["severity"] == "error" and f["code"] != "schema_violation"
    ]
    safety_gate_status = "pass" if len(safety_errors) == 0 else "fail"

    # 7. Tier 1 isolated self-test (ONLY if Tier 0 Safety Gate passed! Never execute unsafe scripts!)
    if run_tests and safety_gate_status == "pass":
        verifier_report = run_verifier_self_test(pack_dir)
    elif not run_tests:
        verifier_report = {"status": "not_applicable", "ok": True, "message": "Skipped (--no-tests)"}
    else:
        verifier_report = {
            "status": "fail",
            "ok": False,
            "message": "Skipped execution because Tier 0 Safety Gate failed (fail-closed)",
        }

    if verifier_report["status"] == "fail":
        findings.append(
            {
                "severity": "error",
                "code": "verifier_test_failed",
                "file": "verify.py",
                "line": 1,
                "message": verifier_report.get("message", "verify.py self-test failed"),
            }
        )

    all_ok = (
        schema_valid
        and safety_gate_status == "pass"
        and verifier_report["status"] in ("pass", "not_applicable")
    )

    if not all_ok:
        tier_reached = 0
    elif verifier_report["status"] == "pass":
        tier_reached = 1
    else:
        tier_reached = 0

    # Optionally update manifest file in-place when authoring (--update-hash)
    if update_hash and all_ok and manifest_path.suffix == ".json":
        manifest["bundle_sha256"] = computed_sha256
        ver = manifest.setdefault("verification", {})
        ver["tier_reached"] = max(tier_reached, int(ver.get("tier_reached", 0))) if tier_reached > 0 else 0
        ver["tier_reached"] = tier_reached
        ver["verified_at"] = now_iso
        ver["engine_version"] = ENGINE_VERSION
        checks = ver.setdefault("checks", {})
        checks["schema_valid"] = "pass"
        checks["safety_gate"] = "pass"
        checks["verifier_tests"] = verifier_report["status"]
        metrics = ver.setdefault("metrics", {})
        metrics["bundle_files"] = len(included_files)
        if isinstance(verifier_report.get("result"), dict):
            res = verifier_report["result"]
            if "passed" in res:
                metrics["test_passed"] = res["passed"]
            if "failed" in res:
                metrics["test_failed"] = res["failed"]
        # Recompute canonical digest after updating tier/checks/metrics!
        manifest_path.write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        computed_sha256, included_files = compute_bundle_sha256(pack_dir)
        manifest["bundle_sha256"] = computed_sha256
        manifest_path.write_text(
            json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    return {
        "ok": all_ok,
        "id": manifest.get("id"),
        "version": manifest.get("version"),
        "pack_dir": str(pack_dir),
        "bundle_sha256": computed_sha256,
        "included_files": included_files,
        "verified_at": now_iso,
        "engine_version": ENGINE_VERSION,
        "tier_reached": tier_reached,
        "checks": {
            "schema_valid": "pass" if schema_valid else "fail",
            "safety_gate": safety_gate_status,
            "verifier_tests": verifier_report["status"],
        },
        "verifier_report": verifier_report,
        "findings": findings,
    }
