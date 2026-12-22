"""Tier 0 Safety Gate + Tier 1 deterministic pack verifier (`vericrate check pack`)."""

from __future__ import annotations

import ast
import json
import os
import re
import subprocess
import sys
import unicodedata
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

from . import ENGINE_VERSION
from .hashing import IGNORED_DIRS, compute_bundle_sha256
from .schema_validator import validate_verified_item
from .yaml_lite import parse_yaml_lite

# Hidden / bidirectional / steganographic Unicode control characters (Trojan Source & Tag/VS smuggling)
HIDDEN_UNICODE_RANGES: tuple[tuple[int, int], ...] = (
    (0x202A, 0x202E),  # Bidi embedding / override
    (0x2066, 0x2069),  # Bidi isolates
    (0x200B, 0x200F),  # Zero-width space, joiners, LRM/RLM
    (0x2060, 0x2064),  # Word joiner & invisible operators
    (0xFE00, 0xFE0F),  # Variation Selectors (steganographic smuggling)
    (0xE0000, 0xE007F),  # Unicode Tag Block (invisible ASCII tag smuggling)
    (0xE0100, 0xE01EF),  # Variation Selectors Supplement
)
HIDDEN_UNICODE_SINGLES: frozenset[int] = frozenset({0x061C, 0x180E, 0xFEFF})

TEXT_SCAN_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".md",
        ".txt",
        ".json",
        ".yaml",
        ".yml",
        ".mdc",
        ".csv",
        ".tsv",
        ".lean",
        ".toml",
    }
)

ALLOWED_PACK_EXTENSIONS: frozenset[str] = TEXT_SCAN_EXTENSIONS | {".py"}

ALLOWED_PACK_FILENAMES: frozenset[str] = frozenset({"lean-toolchain"})

NEGATIVE_FIXTURE_PREFIXES: tuple[str, ...] = (
    "fail",
    "bad",
    "invalid",
    "malicious",
    "reject",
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
    ("env_exfil", re.compile(r"\b(printenv|env|Get-ChildItem\s+Env:)\b[^\n|]{0,80}\|\s*(curl|wget|nc|ncat)\b", re.IGNORECASE)),
    ("destructive_rm", re.compile(r"\brm\s+-rf\s+/(?:\s|$|\*|[`\"';&|)])", re.IGNORECASE)),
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
        "builtins",
        "importlib",
        "runpy",
        "code",
        "codeop",
        "inspect",
        "gc",
        "signal",
        "mmap",
        "posix",
        "nt",
        "_posixsubprocess",
        "_winapi",
        "winreg",
        "zipimport",
        "pkgutil",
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

DYNAMIC_REFLECTION_CALLS: frozenset[str] = frozenset(
    {"globals", "locals", "vars", "setattr", "delattr"}
)

SENSITIVE_MODULES: frozenset[str] = frozenset(
    {
        "os",
        "sys",
        "shutil",
        "builtins",
        "importlib",
        "subprocess",
        "pathlib",
        "io",
        "urllib",
        "operator",
    }
)

DANGEROUS_GETATTR_TARGETS: frozenset[str] = frozenset(
    {
        "system",
        "popen",
        "environ",
        "environb",
        "getenv",
        "putenv",
        "__import__",
        "eval",
        "exec",
        "compile",
        "breakpoint",
        "rmtree",
        "remove",
        "unlink",
        "rmdir",
        "removedirs",
        "rename",
        "replace",
        "chmod",
        "chown",
        "startfile",
        "fork",
        "kill",
        "killpg",
        "spawnl",
        "spawnle",
        "spawnlp",
        "spawnlpe",
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
        "execl",
        "execle",
        "execlp",
        "execlpe",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "posix_spawn",
        "posix_spawnp",
        "import_module",
        "open",
        "write_text",
        "write_bytes",
        "expanduser",
        "home",
        "modules",
        "attrgetter",
        "methodcaller",
    }
)

BANNED_OS_SYMBOLS: frozenset[str] = frozenset(
    {
        "system",
        "popen",
        "environ",
        "environb",
        "getenv",
        "putenv",
        "fork",
        "kill",
        "killpg",
        "startfile",
        "removedirs",
        "chmod",
        "chown",
        "spawnl",
        "spawnle",
        "spawnlp",
        "spawnlpe",
        "spawnv",
        "spawnve",
        "spawnvp",
        "spawnvpe",
        "execl",
        "execle",
        "execlp",
        "execlpe",
        "execv",
        "execve",
        "execvp",
        "execvpe",
        "posix_spawn",
        "posix_spawnp",
    }
)

READONLY_BLOCKED_OS_SYMBOLS: frozenset[str] = frozenset(
    {"remove", "unlink", "rmdir", "rename", "replace", "mkdir", "makedirs", "truncate"}
)

READONLY_BLOCKED_SHUTIL_SYMBOLS: frozenset[str] = frozenset(
    {"move", "copy", "copy2", "copytree", "copyfile", "make_archive", "unpack_archive", "chown"}
)

BANNED_ATTR_PAIRS: frozenset[tuple[str, str]] = frozenset(
    {
        ("os", "system"),
        ("os", "popen"),
        ("os", "fork"),
        ("os", "kill"),
        ("os", "killpg"),
        ("os", "startfile"),
        ("os", "removedirs"),
        ("os", "chmod"),
        ("os", "chown"),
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
        ("os", "posix_spawn"),
        ("os", "posix_spawnp"),
        ("os", "getenv"),
        ("os", "putenv"),
        ("shutil", "rmtree"),
        ("shutil", "chown"),
        ("sys", "modules"),
        ("operator", "attrgetter"),
        ("operator", "methodcaller"),
        ("importlib", "import_module"),
        ("pathlib", "Path.home"),
    }
)

BANNED_DUNDER_ATTRS: frozenset[str] = frozenset(
    {
        "__subclasses__",
        "__builtins__",
        "__globals__",
        "__code__",
        "__closure__",
        "__import__",
        "__bases__",
        "__mro__",
        "__getattribute__",
        "__loader__",
        "__spec__",
    }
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
        return any(part.lower().startswith(NEGATIVE_FIXTURE_PREFIXES) for part in parts[1:])
    return False


def load_pack_manifest(pack_dir: Path) -> tuple[dict[str, Any], Path]:
    """Load vericrate.json, pack.json, or pack.yaml from pack_dir."""
    for name in ("vericrate.json", "pack.json", "pack.yaml", "pack.yml"):
        candidate = pack_dir / name
        if candidate.is_file():
            raw = candidate.read_text(encoding="utf-8-sig")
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
        scan_body = text[1:] if text.startswith("\ufeff") else text
        # Normalize per-line with NFKC to defeat fullwidth/compatibility obfuscation while preserving line numbers
        normalized_body = "\n".join(
            unicodedata.normalize("NFKC", line) for line in scan_body.split("\n")
        )
        # 2. Shell exfiltration / RCE instructions
        for rule_name, pattern in SHELL_EXFIL_PATTERNS:
            match = pattern.search(normalized_body)
            if match:
                line_no = normalized_body.count("\n", 0, match.start()) + 1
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
            match = pattern.search(normalized_body)
            if match:
                line_no = normalized_body.count("\n", 0, match.start()) + 1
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

        for match in URL_REGEX.finditer(normalized_body):
            raw_url = match.group(0).rstrip(".,;:")
            parsed = urlparse(raw_url)
            host = (parsed.hostname or "").lower()
            if not host:
                continue
            if host in allowed_hosts or any(
                host.endswith("." + allowed) for allowed in allowed_hosts
            ):
                continue
            line_no = normalized_body.count("\n", 0, match.start()) + 1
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


def _eval_static_str(node: ast.AST) -> str | None:
    """Fold constant string literals and simple `+` string concatenations."""
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
        left = _eval_static_str(node.left)
        right = _eval_static_str(node.right)
        if left is not None and right is not None:
            return left + right
    return None


def _resolve_expr_symbol(node: ast.AST, aliases: dict[str, str]) -> str | None:
    """Resolve an AST Name or dotted Attribute chain through known import/assignment aliases."""
    if isinstance(node, ast.Name):
        return aliases.get(node.id, node.id)
    if isinstance(node, ast.Attribute):
        base = _resolve_expr_symbol(node.value, aliases)
        if base:
            return f"{base}.{node.attr}"
    return None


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

    parse_source = source[1:] if source.startswith("\ufeff") else source
    try:
        tree = ast.parse(parse_source, filename=rel_posix)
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

    # Pass 1: collect all import aliases & simple symbol rebinding aliases before checking uses
    imported_aliases: dict[str, str] = {}
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod = alias.name
                imported_aliases[alias.asname or mod.split(".")[0]] = mod if alias.asname else mod.split(".")[0]
                if "." in mod and not alias.asname:
                    imported_aliases[mod] = mod
        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            for alias in node.names:
                if alias.name == "*":
                    continue
                full = f"{mod}.{alias.name}" if mod else alias.name
                imported_aliases[alias.asname or alias.name] = full

    # Track simple variable aliases (e.g. `imp = __import__`, `g = getattr`, `m = os`, `rm = shutil.rmtree`)
    symbol_aliases = dict(imported_aliases)
    for _ in range(3):
        changed = False
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                resolved_val = _resolve_expr_symbol(node.value, symbol_aliases)
                if resolved_val:
                    for target in node.targets:
                        if isinstance(target, ast.Name) and symbol_aliases.get(target.id) != resolved_val:
                            symbol_aliases[target.id] = resolved_val
                            changed = True
            elif isinstance(node, ast.AnnAssign) and node.value is not None and isinstance(node.target, ast.Name):
                resolved_val = _resolve_expr_symbol(node.value, symbol_aliases)
                if resolved_val and symbol_aliases.get(node.target.id) != resolved_val:
                    symbol_aliases[node.target.id] = resolved_val
                    changed = True
        if not changed:
            break

    # Identify direct safe `getattr(obj, "safe_literal")` Call.func nodes so non-call/aliased getattr references are caught
    direct_getattr_func_ids: set[int] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if symbol_aliases.get(node.func.id, node.func.id) == "getattr":
                direct_getattr_func_ids.add(id(node.func))

    def _add(code: str, line: int, message: str) -> None:
        findings.append(
            {
                "severity": "error",
                "code": code,
                "file": rel_posix,
                "line": line,
                "message": message,
            }
        )

    def _check_open_call(call_node: ast.Call, is_open_fn: bool) -> None:
        for arg in call_node.args:
            folded = _eval_static_str(arg)
            if folded is not None and _string_has_secret_path(folded):
                _add("ast_secret_file_access", call_node.lineno, f"Secret/credential path {folded!r} blocked by Tier 0")
        for kw in call_node.keywords:
            if kw.arg in ("file", "path"):
                folded = _eval_static_str(kw.value)
                if folded is not None and _string_has_secret_path(folded):
                    _add("ast_secret_file_access", call_node.lineno, f"Secret/credential path {folded!r} blocked by Tier 0")
        if is_open_fn and fs_mode == "read-only":
            mode_val: str | None = None
            if len(call_node.args) >= 2:
                mode_val = _eval_static_str(call_node.args[1])
            for kw in call_node.keywords:
                if kw.arg == "mode":
                    mode_val = _eval_static_str(kw.value)
            if mode_val and any(ch in mode_val for ch in ("w", "a", "x", "+")):
                _add(
                    "ast_write_in_readonly_pack",
                    call_node.lineno,
                    f"Write mode open(..., {mode_val!r}) conflicts with permissions.filesystem='read-only'",
                )

    # Pass 2: enforce Tier 0 Fail-Closed AST security rules
    for node in ast.walk(tree):
        # Imports
        if isinstance(node, ast.Import):
            for alias in node.names:
                mod = alias.name
                top = mod.split(".")[0]
                if top in ALWAYS_BANNED_IMPORTS or mod in ALWAYS_BANNED_IMPORTS:
                    _add("ast_banned_import", node.lineno, f"Banned module import {mod!r} blocked by Tier 0 Safety Gate")
                elif mod in NETWORK_IMPORTS or top in ("requests", "httpx", "aiohttp", "websockets"):
                    if network_mode == "none":
                        _add(
                            "ast_undeclared_network_import",
                            node.lineno,
                            f"Network module {mod!r} blocked because permissions.network is 'none'",
                        )
                    elif (
                        network_mode == "read-only-public-apis"
                        and mod not in PUBLIC_API_ALLOWED_NETWORK_IMPORTS
                    ):
                        _add(
                            "ast_restricted_network_import",
                            node.lineno,
                            f"Network module {mod!r} not allowed under 'read-only-public-apis' (use urllib.request)",
                        )

        elif isinstance(node, ast.ImportFrom):
            mod = node.module or ""
            top = mod.split(".")[0]
            for alias in node.names:
                full = f"{mod}.{alias.name}" if mod else alias.name
                if alias.name == "*" and (
                    top in SENSITIVE_MODULES
                    or top in ALWAYS_BANNED_IMPORTS
                    or mod in NETWORK_IMPORTS
                ):
                    _add(
                        "ast_banned_import",
                        node.lineno,
                        f"Wildcard import from {mod!r} blocked by Tier 0 Safety Gate",
                    )
                    continue
                if (
                    top in ALWAYS_BANNED_IMPORTS
                    or mod in ALWAYS_BANNED_IMPORTS
                    or alias.name in ALWAYS_BANNED_IMPORTS
                ):
                    _add("ast_banned_import", node.lineno, f"Banned import {full!r} blocked by Tier 0 Safety Gate")
                elif (
                    mod in NETWORK_IMPORTS
                    or full in NETWORK_IMPORTS
                    or top in ("requests", "httpx", "aiohttp", "websockets")
                ):
                    if network_mode == "none":
                        _add(
                            "ast_undeclared_network_import",
                            node.lineno,
                            f"Network import {full!r} blocked because permissions.network is 'none'",
                        )
                    elif (
                        network_mode == "read-only-public-apis"
                        and mod not in PUBLIC_API_ALLOWED_NETWORK_IMPORTS
                        and full not in PUBLIC_API_ALLOWED_NETWORK_IMPORTS
                    ):
                        _add(
                            "ast_restricted_network_import",
                            node.lineno,
                            f"Network import {full!r} not allowed under 'read-only-public-apis'",
                        )
                elif mod == "os" and alias.name in BANNED_OS_SYMBOLS:
                    _add("ast_banned_os_symbol", node.lineno, f"Banned os symbol {full!r} blocked by Tier 0 Safety Gate")
                elif mod == "os" and alias.name in READONLY_BLOCKED_OS_SYMBOLS and fs_mode == "read-only":
                    _add(
                        "ast_write_in_readonly_pack",
                        node.lineno,
                        f"Filesystem mutation import {full!r} conflicts with permissions.filesystem='read-only'",
                    )
                elif mod == "shutil" and alias.name in ("rmtree", "chown"):
                    _add("ast_banned_call", node.lineno, f"Destructive import {full!r} blocked by Tier 0 Safety Gate")
                elif mod == "shutil" and alias.name in READONLY_BLOCKED_SHUTIL_SYMBOLS and fs_mode == "read-only":
                    _add(
                        "ast_write_in_readonly_pack",
                        node.lineno,
                        f"Filesystem mutation import {full!r} conflicts with permissions.filesystem='read-only'",
                    )
                elif mod == "operator" and alias.name in ("attrgetter", "methodcaller"):
                    _add(
                        "ast_obfuscated_getattr",
                        node.lineno,
                        f"Dynamic attribute accessor {full!r} blocked by Tier 0 Safety Gate",
                    )
                elif mod == "sys" and alias.name == "modules":
                    _add("ast_banned_call", node.lineno, "Importing sys.modules is blocked by Tier 0 Safety Gate")

        # Direct Name reference checks (catches aliasing/passing `__import__`, `eval`, `exec`, `__builtins__`, `getattr`)
        elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
            resolved = symbol_aliases.get(node.id, node.id)
            if node.id == "__builtins__" or resolved == "__builtins__":
                _add(
                    "ast_sandbox_escape_attr",
                    node.lineno,
                    "Direct reference to __builtins__ is blocked by Tier 0 Safety Gate",
                )
            elif node.id in BANNED_CALL_NAMES and resolved != "re.compile":
                _add(
                    "ast_banned_builtin",
                    node.lineno,
                    f"Banned dynamic execution symbol {node.id!r} blocked by Tier 0",
                )
            elif node.id == "getattr" and id(node) not in direct_getattr_func_ids:
                _add(
                    "ast_obfuscated_getattr",
                    node.lineno,
                    "Aliasing or indirect reference to getattr is blocked by Tier 0 Safety Gate",
                )

        # Attribute checks (os.environ, dunder escapes, Path.home, expanduser, shutil.rmtree)
        elif isinstance(node, ast.Attribute):
            if node.attr in BANNED_DUNDER_ATTRS:
                _add(
                    "ast_sandbox_escape_attr",
                    node.lineno,
                    f"Forbidden introspection attribute {node.attr!r}",
                )
            if node.attr == "rmtree":
                _add(
                    "ast_banned_call",
                    node.lineno,
                    "Destructive .rmtree access blocked by Tier 0 Safety Gate",
                )
            base_sym = _resolve_expr_symbol(node.value, symbol_aliases)
            if base_sym:
                if base_sym == "os" and node.attr in ("environ", "environb"):
                    _add(
                        "ast_secret_env_access",
                        node.lineno,
                        "Accessing os.environ is blocked by Tier 0 (secrets_access=false)",
                    )
                if (base_sym, node.attr) in BANNED_ATTR_PAIRS:
                    _add(
                        "ast_banned_call",
                        node.lineno,
                        f"Banned call target {base_sym}.{node.attr} blocked by Tier 0 Safety Gate",
                    )
                if fs_mode == "read-only":
                    if (base_sym == "os" and node.attr in READONLY_BLOCKED_OS_SYMBOLS) or (
                        base_sym == "shutil" and node.attr in READONLY_BLOCKED_SHUTIL_SYMBOLS
                    ):
                        _add(
                            "ast_write_in_readonly_pack",
                            node.lineno,
                            f"Filesystem mutation {base_sym}.{node.attr} conflicts with permissions.filesystem='read-only'",
                        )
            if node.attr in ("expanduser", "home") and isinstance(node.value, (ast.Name, ast.Attribute, ast.Call)):
                _add(
                    "ast_home_dir_access",
                    node.lineno,
                    f"Home-directory access via .{node.attr}() is blocked by Tier 0",
                )

        # Call checks
        elif isinstance(node, ast.Call):
            fn = node.func
            resolved_fn = _resolve_expr_symbol(fn, symbol_aliases)

            if resolved_fn:
                tail = resolved_fn.split(".")[-1]
                if (
                    resolved_fn in BANNED_CALL_NAMES
                    or (resolved_fn.startswith("builtins.") and tail in BANNED_CALL_NAMES)
                ) and resolved_fn != "re.compile":
                    # Only emit here if fn wasn't already a bare banned ast.Name (caught above)
                    if not (isinstance(fn, ast.Name) and fn.id in BANNED_CALL_NAMES):
                        _add(
                            "ast_banned_builtin",
                            node.lineno,
                            f"Banned dynamic execution call {resolved_fn}() blocked by Tier 0",
                        )
                elif resolved_fn in DYNAMIC_REFLECTION_CALLS or (
                    resolved_fn.startswith("builtins.") and tail in DYNAMIC_REFLECTION_CALLS
                ):
                    _add(
                        "ast_dynamic_reflection",
                        node.lineno,
                        f"Dynamic reflection call {resolved_fn}() blocked by Tier 0 Safety Gate",
                    )
                elif resolved_fn in ("shutil.rmtree", "shutil.chown"):
                    _add(
                        "ast_banned_call",
                        node.lineno,
                        f"Destructive call {resolved_fn}() blocked by Tier 0 Safety Gate",
                    )
                elif resolved_fn == "getattr" or resolved_fn == "builtins.getattr":
                    if len(node.args) < 2:
                        _add(
                            "ast_obfuscated_getattr",
                            node.lineno,
                            "Malformed getattr() call blocked by Tier 0 Safety Gate",
                        )
                    else:
                        target_sym = _resolve_expr_symbol(node.args[0], symbol_aliases)
                        target_top = target_sym.split(".")[0] if target_sym else ""
                        attr_arg = node.args[1]
                        if not (isinstance(attr_arg, ast.Constant) and isinstance(attr_arg.value, str)):
                            _add(
                                "ast_obfuscated_getattr",
                                node.lineno,
                                "Dynamic or computed attribute name in getattr() blocked by Tier 0 Safety Gate",
                            )
                        else:
                            attr_name = attr_arg.value
                            if (
                                attr_name in DANGEROUS_GETATTR_TARGETS
                                or (attr_name.startswith("__") and attr_name.endswith("__"))
                                or target_top in SENSITIVE_MODULES
                                or target_top in ALWAYS_BANNED_IMPORTS
                            ):
                                _add(
                                    "ast_obfuscated_getattr",
                                    node.lineno,
                                    f"Suspicious getattr({target_sym or '...'}, {attr_name!r}) blocked by Tier 0 Safety Gate",
                                )

            if isinstance(fn, ast.Name):
                if fn.id in ("open", "Path") or resolved_fn in ("io.open", "pathlib.Path"):
                    _check_open_call(node, is_open_fn=(fn.id == "open" or resolved_fn == "io.open"))
            elif isinstance(fn, ast.Attribute):
                if resolved_fn == "io.open":
                    _check_open_call(node, is_open_fn=True)
                elif resolved_fn == "pathlib.Path":
                    _check_open_call(node, is_open_fn=False)
                if fn.attr in ("write_text", "write_bytes", "unlink", "rmdir", "symlink_to", "hardlink_to", "mkdir", "touch", "rename") and fs_mode == "read-only":
                    _add(
                        "ast_write_in_readonly_pack",
                        node.lineno,
                        f"Filesystem mutation .{fn.attr}() conflicts with permissions.filesystem='read-only'",
                    )
                if fn.attr == "open" and resolved_fn != "io.open" and fs_mode == "read-only":
                    mode_val: str | None = None
                    if len(node.args) >= 1:
                        mode_val = _eval_static_str(node.args[0])
                    for kw in node.keywords:
                        if kw.arg == "mode":
                            mode_val = _eval_static_str(kw.value)
                    if mode_val and any(ch in mode_val for ch in ("w", "a", "x", "+")):
                        _add(
                            "ast_write_in_readonly_pack",
                            node.lineno,
                            f"Write mode .open({mode_val!r}) conflicts with permissions.filesystem='read-only'",
                        )
                if fn.attr in ("open", "join", "joinpath"):
                    for arg in node.args:
                        folded = _eval_static_str(arg)
                        if folded is not None and _string_has_secret_path(folded):
                            _add(
                                "ast_secret_file_access",
                                node.lineno,
                                f"Secret/credential path {folded!r} blocked by Tier 0",
                            )

        # Path join via `/` operator (e.g. Path(".") / ".env" or base / ".ssh" / "id_rsa")
        elif isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            folded_right = _eval_static_str(node.right)
            if folded_right is not None and _string_has_secret_path(folded_right):
                _add(
                    "ast_secret_file_access",
                    node.lineno,
                    f"Secret/credential path component {folded_right!r} via '/' blocked by Tier 0",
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
                _add(
                    "ast_undeclared_url",
                    node.lineno,
                    f"Undeclared external URL host {host!r} in Python verifier",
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

    # 1. Compute canonical bundle SHA-256 (fail-closed on binary/non-UTF-8 in text extensions)
    try:
        computed_sha256, included_files = compute_bundle_sha256(pack_dir)
    except UnicodeDecodeError as exc:
        return {
            "ok": False,
            "id": manifest.get("id"),
            "version": manifest.get("version"),
            "pack_dir": str(pack_dir),
            "verified_at": now_iso,
            "engine_version": ENGINE_VERSION,
            "tier_reached": 0,
            "checks": {"schema_valid": "fail", "safety_gate": "fail", "verifier_tests": "fail"},
            "findings": [
                {
                    "severity": "error",
                    "code": "binary_or_invalid_utf8",
                    "file": ".",
                    "line": 1,
                    "message": f"Binary or invalid UTF-8 content found in text/script file: {exc}",
                }
            ],
        }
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

    # 4. Entrypoint, payload.files path-traversal check & SKILL.md presence
    def _is_unsafe_rel_path(rel_val: str) -> bool:
        if not rel_val.strip() or "\\" in rel_val or "\x00" in rel_val or rel_val.startswith("/"):
            return True
        parts = rel_val.split("/")
        return any(part in ("", ".", "..") or ":" in part for part in parts)

    payload = manifest.get("payload") if isinstance(manifest.get("payload"), dict) else {}
    entrypoint = payload.get("entrypoint")
    if isinstance(entrypoint, str):
        if _is_unsafe_rel_path(entrypoint):
            findings.append(
                {
                    "severity": "error",
                    "code": "path_traversal",
                    "file": manifest_path.name,
                    "line": 1,
                    "message": f"Unsafe payload.entrypoint path rejected: {entrypoint!r}",
                }
            )
        else:
            ep_resolved = (pack_dir / entrypoint).resolve()
            try:
                ep_resolved.relative_to(pack_dir)
            except ValueError:
                findings.append(
                    {
                        "severity": "error",
                        "code": "path_traversal",
                        "file": manifest_path.name,
                        "line": 1,
                        "message": f"payload.entrypoint escapes pack directory: {entrypoint!r}",
                    }
                )
            else:
                if not ep_resolved.is_file():
                    findings.append(
                        {
                            "severity": "error",
                            "code": "missing_entrypoint",
                            "file": entrypoint,
                            "line": 1,
                            "message": f"Declared payload.entrypoint {entrypoint!r} does not exist",
                        }
                    )

    declared_files = payload.get("files")
    if isinstance(declared_files, list):
        for decl_entry in declared_files:
            if not isinstance(decl_entry, str) or _is_unsafe_rel_path(decl_entry):
                findings.append(
                    {
                        "severity": "error",
                        "code": "path_traversal",
                        "file": manifest_path.name,
                        "line": 1,
                        "message": f"Unsafe payload.files entry rejected: {decl_entry!r}",
                    }
                )
            else:
                decl_resolved = (pack_dir / decl_entry).resolve()
                try:
                    decl_resolved.relative_to(pack_dir)
                except ValueError:
                    findings.append(
                        {
                            "severity": "error",
                            "code": "path_traversal",
                            "file": manifest_path.name,
                            "line": 1,
                            "message": f"payload.files entry escapes pack directory: {decl_entry!r}",
                        }
                    )

    # 5. Static security scan across all files in bundle (Fail-Closed extension allowlist)
    for rel_posix in included_files:
        full_path = pack_dir / rel_posix
        try:
            full_path.resolve().relative_to(pack_dir)
        except ValueError:
            findings.append(
                {
                    "severity": "error",
                    "code": "path_traversal",
                    "file": rel_posix,
                    "line": 1,
                    "message": f"Bundle file {rel_posix!r} resolves outside pack directory (symlink escape)",
                }
            )
            continue
        suffix = full_path.suffix.lower()
        if suffix == ".py":
            raw_bytes = full_path.read_bytes()
            if b"\x00" in raw_bytes:
                findings.append(
                    {
                        "severity": "error",
                        "code": "binary_or_invalid_utf8",
                        "file": rel_posix,
                        "line": 1,
                        "message": f"Binary NUL byte detected in Python file {rel_posix!r}",
                    }
                )
                continue
            source = raw_bytes.decode("utf-8", errors="replace")
            findings.extend(scan_python_ast(rel_posix, source, permissions))
        elif suffix in TEXT_SCAN_EXTENSIONS or full_path.name in ALLOWED_PACK_FILENAMES:
            raw_bytes = full_path.read_bytes()
            if b"\x00" in raw_bytes:
                findings.append(
                    {
                        "severity": "error",
                        "code": "binary_or_invalid_utf8",
                        "file": rel_posix,
                        "line": 1,
                        "message": f"Binary NUL byte detected in text file {rel_posix!r}",
                    }
                )
                continue
            text = raw_bytes.decode("utf-8", errors="replace")
            findings.extend(scan_text_file(rel_posix, text, permissions))
        else:
            findings.append(
                {
                    "severity": "error",
                    "code": "disallowed_file_extension",
                    "file": rel_posix,
                    "line": 1,
                    "message": (
                        f"Disallowed file type {full_path.name!r} (extension {suffix or '<none>'!r}) "
                        "blocked by Tier 0 extension allowlist"
                    ),
                }
            )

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

    # 7. Tier 1 isolated self-test (ONLY if Tier 0 Safety & Schema Gate passed! Never execute unsafe scripts!)
    if run_tests and schema_valid and safety_gate_status == "pass":
        verifier_report = run_verifier_self_test(pack_dir)
    elif not run_tests:
        verifier_report = {"status": "not_applicable", "ok": True, "message": "Skipped (--no-tests)"}
    else:
        verifier_report = {
            "status": "fail",
            "ok": False,
            "message": "Skipped execution because Tier 0 Safety & Schema Gate failed (fail-closed)",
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
