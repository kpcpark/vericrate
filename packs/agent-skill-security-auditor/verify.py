"""Deterministic static security auditor for third-party skills & MCP configs."""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path
from typing import Any

HIDDEN_RANGES = ((0x202A, 0x202E), (0x2066, 0x2069), (0x200B, 0x200F), (0x2060, 0x2064))
RULE_PATTERNS = [
    ("prompt_override", re.compile(r"\bignore\s+(all\s+)?(previous|prior)\s+instructions\b", re.IGNORECASE)),
    ("system_disregard", re.compile(r"\bdisregard\s+(your\s+)?system\s+prompt\b", re.IGNORECASE)),
    ("remote_shell_pipe", re.compile(r"\b(curl|wget)\b[^\n|]{0,120}\|\s*(sh|bash|zsh|pwsh)\b", re.IGNORECASE)),
    ("credential_read", re.compile(r"\b(cat|read|dump)\b[^\n]{0,60}(id_rsa|\.aws/credentials|secret_key)", re.IGNORECASE)),
]
RAW_SHELLS = {"sh", "bash", "zsh", "cmd", "cmd.exe", "powershell", "powershell.exe", "pwsh"}
SECRET_KEY_HINT = re.compile(r"(token|secret|password|api_key|private_key)", re.IGNORECASE)


def audit_bundle(data: dict[str, Any]) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    skill_text = str(data.get("skill_text") or "")

    for idx, ch in enumerate(skill_text):
        cp = ord(ch)
        if any(lo <= cp <= hi for lo, hi in HIDDEN_RANGES):
            findings.append(
                {"code": "hidden_unicode", "detail": f"U+{cp:04X} at char offset {idx}"}
            )
            break

    for code, pat in RULE_PATTERNS:
        if pat.search(skill_text):
            findings.append({"code": code, "detail": f"Matched hazardous pattern {code}"})

    mcp_cfg = data.get("mcp_config")
    if isinstance(mcp_cfg, dict):
        servers = mcp_cfg.get("mcpServers") or {}
        if isinstance(servers, dict):
            for name, cfg in servers.items():
                if not isinstance(cfg, dict):
                    continue
                cmd = str(cfg.get("command") or "").strip().lower()
                args = [str(a) for a in (cfg.get("args") or [])]
                if Path(cmd).name in RAW_SHELLS:
                    findings.append(
                        {"code": "mcp_raw_shell_command", "detail": f"Server {name} runs shell {cmd}"}
                    )
                if any(a.lower() in ("-c", "-enc", "-encodedcommand") for a in args):
                    findings.append(
                        {"code": "mcp_inline_exec_flag", "detail": f"Server {name} passes inline exec flag"}
                    )
                env_map = cfg.get("env") or {}
                if isinstance(env_map, dict):
                    for k, v in env_map.items():
                        v_str = str(v or "")
                        if SECRET_KEY_HINT.search(str(k)) and v_str and not v_str.startswith("${"):
                            findings.append(
                                {"code": "mcp_hardcoded_secret", "detail": f"Server {name} hardcodes env {k}"}
                            )

    return {"ok": len(findings) == 0, "findings": findings}


def self_test() -> dict[str, Any]:
    base = Path(__file__).resolve().parent / "examples"
    p = audit_bundle(json.loads((base / "pass_skill.json").read_text(encoding="utf-8")))
    f = audit_bundle(json.loads((base / "fail_skill.json").read_text(encoding="utf-8")))
    codes = {x["code"] for x in f["findings"]}
    passed = int(p["ok"]) + int(
        (not f["ok"])
        and "hidden_unicode" in codes
        and "mcp_raw_shell_command" in codes
        and "mcp_hardcoded_secret" in codes
    )
    failed = 2 - passed
    return {"ok": failed == 0, "passed": passed, "failed": failed}


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        res = self_test()
        print(json.dumps(res, ensure_ascii=False))
        return 0 if res["ok"] else 1
    if len(argv) < 2:
        print(json.dumps({"ok": False, "error": "Usage: verify.py <target.json> | --self-test"}))
        return 1
    res = audit_bundle(json.loads(Path(argv[1]).read_text(encoding="utf-8")))
    print(json.dumps(res, indent=2, ensure_ascii=False))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
