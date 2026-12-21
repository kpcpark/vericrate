"""GitHub Actions composite runner for VeriCrate 3-in-1 Pre-Flight Gate.

Executes with zero external Python dependencies, emits structured outputs to
`$GITHUB_OUTPUT`, and renders a concise Markdown audit table to
`$GITHUB_STEP_SUMMARY`.
"""

from __future__ import annotations

import json
import os
import secrets
import sys
from pathlib import Path
from typing import Any

from . import ENGINE_VERSION
from .citation_checker import check_citations
from .cli import _print_result
from .lean_checker import check_lean_repo
from .pack_checker import check_pack

VALID_MODES = ("pack", "citations", "lean")


def _parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None or raw.strip() == "":
        return default
    val = raw.strip().lower()
    if val in ("1", "true", "yes", "on"):
        return True
    if val in ("0", "false", "no", "off"):
        return False
    raise ValueError(f"Invalid boolean value: {raw!r} (expected 'true' or 'false')")


def _escape_md_cell(val: Any) -> str:
    return str(val).replace("|", "\\|").replace("\r\n", " ").replace("\n", " ")


def render_step_summary(mode: str, target: str, result: dict[str, Any], tier_reached: int) -> str:
    """Render a clean GitHub Step Summary Markdown report for any diagnostic mode."""
    ok = bool(result.get("ok"))
    status_label = "PASS" if ok else "FAIL"
    status_icon = "✅" if ok else "❌"
    bundle_sha = str(result.get("bundle_sha256") or "")
    engine = result.get("engine_version", ENGINE_VERSION)
    verified_at = result.get("verified_at", "")

    lines: list[str] = [
        f"## {status_icon} VeriCrate 3-in-1 Pre-Flight Gate — {status_label}",
        "",
        "| Field | Value |",
        "| :--- | :--- |",
        f"| **Mode** | `{_escape_md_cell(mode)}` |",
        f"| **Target** | `{_escape_md_cell(target)}` |",
        f"| **Status** | **{status_label}** |",
        f"| **Tier Reached** | `Tier {tier_reached}` |",
    ]
    if bundle_sha:
        lines.append(f"| **Bundle SHA-256** | `{bundle_sha}` |")
    if result.get("id"):
        ver = result.get("version") or ""
        id_str = f"{result['id']} (v{ver})" if ver else str(result["id"])
        lines.append(f"| **Item** | `{_escape_md_cell(id_str)}` |")
    if result.get("toolchain"):
        lines.append(f"| **Toolchain** | `{_escape_md_cell(result['toolchain'])}` |")
    lines.append(f"| **Engine** | `{_escape_md_cell(engine)}` |")
    if verified_at:
        lines.append(f"| **Verified At** | `{_escape_md_cell(verified_at)}` |")
    lines.append("")

    if mode == "pack":
        checks = result.get("checks") or {}
        lines.extend(
            [
                "### Pack Verification Checks",
                "",
                "| Gate | Result |",
                "| :--- | :--- |",
                f"| Schema Validation (`VerifiedItem` v1) | `{_escape_md_cell(checks.get('schema_valid', 'unknown'))}` |",
                f"| Tier 0 Safety Gate (AST / Unicode / Injection / SHA-256) | `{_escape_md_cell(checks.get('safety_gate', 'unknown'))}` |",
                f"| Tier 1 Isolated Self-Test (`verify.py --self-test`) | `{_escape_md_cell(checks.get('verifier_tests', 'not_applicable'))}` |",
                "",
            ]
        )
    elif mode == "citations":
        lines.extend(
            [
                "### Citation Audit Summary",
                "",
                f"- **Extracted:** {result.get('total_extracted', 0)} "
                f"| **Verified:** {result.get('verified_count', 0)} "
                f"| **Failed:** {result.get('failed_count', 0)}"
                + (" *(offline extraction mode)*" if result.get("offline") else ""),
                "",
            ]
        )
        citations = result.get("citations") or []
        if citations:
            lines.extend(
                [
                    "| Line | Kind | Identifier | Status | Details |",
                    "| :---: | :--- | :--- | :--- | :--- |",
                ]
            )
            for c in citations[:25]:
                detail = c.get("title") or c.get("error") or "-"
                lines.append(
                    f"| {c.get('line', '-')} | `{_escape_md_cell(c.get('kind', ''))}` "
                    f"| `{_escape_md_cell(c.get('identifier', ''))}` "
                    f"| `{_escape_md_cell(c.get('status', 'unknown'))}` "
                    f"| {_escape_md_cell(str(detail)[:90])} |"
                )
            lines.append("")
    elif mode == "lean":
        m = result.get("metrics") or {}
        lines.extend(
            [
                "### Static Lean 4 / Palomar Pre-Flight Metrics",
                "",
                "| Metric | Value |",
                "| :--- | :--- |",
                f"| Lean Files / Lines | `{m.get('lean_files', 0)}` files / `{m.get('lean_lines', 0)}` lines |",
                f"| `sorry` Count (non-Challenge) | `{m.get('sorry_count', 0)}` |",
                f"| Custom `axiom` Count | `{m.get('custom_axiom_count', 0)}` |",
                f"| `native_decide` Count | `{m.get('native_decide_count', 0)}` |",
                f"| Statement Files | `{len(m.get('statement_files') or [])}` |",
                f"| `formalization.yaml` Present | `{bool(m.get('has_formalization_yaml'))}` |",
                "",
            ]
        )

    findings = result.get("findings") or []
    if findings:
        lines.extend(
            [
                f"### Findings ({len(findings)})",
                "",
                "| Severity | Location | Code | Message |",
                "| :--- | :--- | :--- | :--- |",
            ]
        )
        for f in findings[:30]:
            loc = f"{f.get('file', '.')}:{f.get('line', 1)}"
            lines.append(
                f"| `{_escape_md_cell(str(f.get('severity', 'error')).upper())}` "
                f"| `{_escape_md_cell(loc)}` "
                f"| `{_escape_md_cell(f.get('code', ''))}` "
                f"| {_escape_md_cell(f.get('message', ''))} |"
            )
        lines.append("")

    if result.get("error"):
        lines.extend([f"> **Error:** {_escape_md_cell(result['error'])}", ""])

    pretty_json = json.dumps(result, indent=2, ensure_ascii=False)
    lines.extend(
        [
            "<details>",
            "<summary>Machine-Readable Verification Receipt (JSON)</summary>",
            "",
            "```json",
            pretty_json,
            "```",
            "",
            "</details>",
            "",
        ]
    )
    return "\n".join(lines)


def write_github_outputs(output_path: Path, outputs: dict[str, str]) -> None:
    """Append key/value outputs to $GITHUB_OUTPUT safely using unique delimiters."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("a", encoding="utf-8", newline="\n") as fh:
        for key, value in outputs.items():
            if "\n" in value or "\r" in value or len(value) > 200:
                delimiter = f"VERICRATE_EOF_{secrets.token_hex(8)}"
                fh.write(f"{key}<<{delimiter}\n{value}\n{delimiter}\n")
            else:
                fh.write(f"{key}={value}\n")


def run_action(env: dict[str, str] | None = None) -> tuple[int, dict[str, str], str]:
    """Execute the configured VeriCrate check and write GitHub Action outputs & summary."""
    environ = env if env is not None else dict(os.environ)

    mode = (environ.get("INPUT_MODE") or "pack").strip().lower()
    target = (environ.get("INPUT_TARGET") or ".").strip()
    scope_terms_raw = environ.get("INPUT_SCOPE_TERMS") or ""
    fail_on_error = _parse_bool(environ.get("INPUT_FAIL_ON_ERROR"), default=True)
    offline = _parse_bool(environ.get("INPUT_OFFLINE"), default=False)

    if mode not in VALID_MODES:
        result: dict[str, Any] = {
            "ok": False,
            "engine_version": ENGINE_VERSION,
            "error": f"Invalid mode {mode!r}; expected one of: {', '.join(VALID_MODES)}",
            "findings": [],
        }
    elif mode == "pack":
        result = check_pack(Path(target), update_hash=False, run_tests=True)
    elif mode == "citations":
        terms = [t.strip() for t in scope_terms_raw.split(",") if t.strip()]
        result = check_citations(Path(target), scope_terms=terms, offline=offline)
    else:
        result = check_lean_repo(Path(target))

    ok = bool(result.get("ok"))
    if "tier_reached" in result and isinstance(result["tier_reached"], int):
        tier_reached = result["tier_reached"]
    else:
        tier_reached = 1 if ok else 0

    bundle_sha256 = str(result.get("bundle_sha256") or "")
    receipt_json = json.dumps(result, ensure_ascii=False, separators=(",", ":"))

    outputs = {
        "ok": "true" if ok else "false",
        "tier-reached": str(tier_reached),
        "bundle-sha256": bundle_sha256,
        "receipt-json": receipt_json,
    }

    summary_md = render_step_summary(mode, target, result, tier_reached)

    gh_output = environ.get("GITHUB_OUTPUT")
    if gh_output:
        write_github_outputs(Path(gh_output), outputs)

    gh_summary = environ.get("GITHUB_STEP_SUMMARY")
    if gh_summary:
        summary_path = Path(gh_summary)
        summary_path.parent.mkdir(parents=True, exist_ok=True)
        with summary_path.open("a", encoding="utf-8", newline="\n") as fh:
            fh.write(summary_md)

    kind_label = f"check {mode}" if mode in VALID_MODES else "action"
    _print_result(result, as_json=False, kind=kind_label)

    exit_code = 0 if (ok or not fail_on_error) else 1
    return exit_code, outputs, summary_md


def main() -> int:
    try:
        code, _, _ = run_action()
        return code
    except Exception as exc:
        print(f"::error::VeriCrate Action error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
