"""GitHub Actions composite runner for VeriCrate 3-in-1 Pre-Flight Gate.

Executes with zero external Python dependencies, emits structured outputs to
`$GITHUB_OUTPUT`, and renders a concise Markdown audit table to
`$GITHUB_STEP_SUMMARY`.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import sys
import unicodedata
from pathlib import Path
from typing import Any

from . import ENGINE_VERSION
from .citation_checker import check_citations
from .cli import _print_result
from .lean_checker import check_lean_repo
from .lean_kernel_checker import ALLOWED_STANDARD_AXIOMS, check_lean_kernel
from .lean_kernel_replay import normalize_fresh_policy
from .pack_checker import check_pack
from .semantic_checker import check_semantic

SAFE_GH_REPO_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*$")
SAFE_ARTIFACT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]*$")
SAFE_SIGNER_WORKFLOW_RE = re.compile(
    r"^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9][A-Za-z0-9_.-]*/\.github/workflows/[A-Za-z0-9][A-Za-z0-9._-]*\.ya?ml$"
)

VALID_MODES = ("pack", "citations", "lean", "lean-kernel", "semantic")


def _parse_bool(raw: str | None, default: bool) -> bool:
    if raw is None or raw.strip() == "":
        return default
    val = raw.strip().lower()
    if val in ("1", "true", "yes", "on"):
        return True
    if val in ("0", "false", "no", "off"):
        return False
    raise ValueError(f"Invalid boolean value: {raw!r} (expected 'true' or 'false')")


def _strip_md_controls(val: Any) -> str:
    text = (
        str(val)
        .replace("\r\n", " ")
        .replace("\r", " ")
        .replace("\n", " ")
        .replace("\t", " ")
        .replace("\x0b", " ")
        .replace("\x0c", " ")
        .replace("\x85", " ")
        .replace("\u2028", " ")
        .replace("\u2029", " ")
    )
    out: list[str] = []
    for ch in text:
        cp = ord(ch)
        if unicodedata.category(ch)[0] == "C":
            continue
        if (0xFE00 <= cp <= 0xFE0F) or (0xE0100 <= cp <= 0xE01EF):
            continue
        out.append(ch)
    return "".join(out)


def _escape_md_cell(val: Any) -> str:
    text = _strip_md_controls(val)
    return (
        text.replace("&", "&amp;")
        .replace("\\", "\\\\")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace("[", "\\[")
        .replace("]", "\\]")
        .replace("|", "\\|")
        .replace("`", "\\`")
    )


def _escape_md_code(val: Any) -> str:
    """Wrap `val` in a GFM table-safe inline code span using a fence longer than any backtick run inside `val`."""
    text = re.sub(
        r"(\\*)\|",
        lambda m: m.group(1) + ("\\\\|" if len(m.group(1)) % 2 == 1 else "\\|"),
        _strip_md_controls(val),
    )
    if not text:
        return ""
    max_bt = max((len(m.group(0)) for m in re.finditer(r"`+", text)), default=0)
    fence = "`" * (max_bt + 1)
    if text.startswith("`") or text.endswith("`") or (
        text.startswith(" ") and text.endswith(" ") and text.strip()
    ):
        return f"{fence} {text} {fence}"
    return f"{fence}{text}{fence}"


def _escape_json_controls(pretty_json: str) -> str:
    """Escape non-whitespace Unicode control, line/paragraph separator, Bidi, and Variation Selector chars as JSON \\uXXXX escapes."""
    out: list[str] = []
    for ch in pretty_json:
        cp = ord(ch)
        if ch in ("\n", "\r", "\t"):
            out.append(ch)
        elif (
            unicodedata.category(ch)[0] == "C"
            or unicodedata.category(ch) in ("Zl", "Zp")
            or (0xFE00 <= cp <= 0xFE0F)
            or (0xE0100 <= cp <= 0xE01EF)
        ):
            if cp <= 0xFFFF:
                out.append(f"\\u{cp:04x}")
            else:
                cp_off = cp - 0x10000
                hi = 0xD800 + (cp_off >> 10)
                lo = 0xDC00 + (cp_off & 0x3FF)
                out.append(f"\\u{hi:04x}\\u{lo:04x}")
        else:
            out.append(ch)
    return "".join(out)


def _oidc_status_label(ok: bool, oidc_available: bool, oidc_attested: bool) -> str:
    if not ok:
        return "not_eligible (verification failed)"
    if oidc_attested:
        return "attested"
    if oidc_available:
        return "ready (attest next with actions/attest-build-provenance@v2)"
    return "unavailable (requires GitHub Actions id-token: write)"


def _sanitize_gh_repo(raw: Any) -> str:
    if not isinstance(raw, str):
        return "<owner/repo>"
    candidate = raw.strip()
    if ".." in candidate or not SAFE_GH_REPO_RE.fullmatch(candidate):
        return "<owner/repo>"
    return candidate


def _sanitize_artifact_name(receipt_path: str) -> str:
    candidate = Path(receipt_path).name if receipt_path else "tier2-lean-kernel-receipt.json"
    if ".." in candidate or not SAFE_ARTIFACT_NAME_RE.fullmatch(candidate):
        return "tier2-lean-kernel-receipt.json"
    return candidate


def _extract_signer_workflow(workflow_ref: Any) -> str:
    if not isinstance(workflow_ref, str) or not workflow_ref.strip():
        return ""
    candidate = workflow_ref.strip().split("@", 1)[0]
    if ".." in candidate or not SAFE_SIGNER_WORKFLOW_RE.fullmatch(candidate):
        return ""
    return candidate


def render_step_summary(
    mode: str,
    target: str,
    result: dict[str, Any],
    tier_reached: int,
    *,
    receipt_path: str = "",
    receipt_file_sha256: str = "",
) -> str:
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
        f"| **Mode** | {_escape_md_code(mode)} |",
        f"| **Target** | {_escape_md_code(target)} |",
        f"| **Status** | **{status_label}** |",
        f"| **Tier Reached** | {_escape_md_code(f'Tier {tier_reached}')} |",
    ]
    if bundle_sha:
        lines.append(f"| **Bundle SHA-256** | {_escape_md_code(bundle_sha)} |")
    if result.get("id"):
        ver = result.get("version") or ""
        id_str = f"{result['id']} (v{ver})" if ver else str(result["id"])
        lines.append(f"| **Item** | {_escape_md_code(id_str)} |")
    if result.get("toolchain"):
        lines.append(f"| **Toolchain** | {_escape_md_code(result['toolchain'])} |")
    if result.get("toolchain_sha256"):
        lines.append(f"| **Toolchain SHA-256** | {_escape_md_code(result['toolchain_sha256'])} |")
    if result.get("commit_sha"):
        lines.append(f"| **Commit SHA** | {_escape_md_code(result['commit_sha'])} |")
    if result.get("rubric_version"):
        lines.append(f"| **Rubric** | {_escape_md_code(result['rubric_version'])} |")
    if result.get("provider"):
        prov = f"{result['provider']} / {result.get('model') or ''}".strip(" /")
        lines.append(f"| **BYOK Provider** | {_escape_md_code(prov)} |")
    lines.append(f"| **Engine** | {_escape_md_code(engine)} |")
    if verified_at:
        lines.append(f"| **Verified At** | {_escape_md_code(verified_at)} |")
    lines.append("")

    if mode == "pack":
        checks = result.get("checks") or {}
        lines.extend(
            [
                "### Pack Verification Checks",
                "",
                "| Gate | Result |",
                "| :--- | :--- |",
                f"| Schema Validation (`VerifiedItem` v1) | {_escape_md_code(checks.get('schema_valid', 'unknown'))} |",
                f"| Tier 0 Safety Gate (AST / Unicode / Injection / SHA-256) | {_escape_md_code(checks.get('safety_gate', 'unknown'))} |",
                f"| Tier 1 Isolated Self-Test (`verify.py --self-test`) | {_escape_md_code(checks.get('verifier_tests', 'not_applicable'))} |",
                "",
            ]
        )
    elif mode == "citations":
        lines.extend(
            [
                "### Citation Audit Summary",
                "",
                f"- **Extracted:** {_escape_md_cell(result.get('total_extracted', 0))} "
                f"| **Verified:** {_escape_md_cell(result.get('verified_count', 0))} "
                f"| **Failed:** {_escape_md_cell(result.get('failed_count', 0))}"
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
                    f"| {_escape_md_cell(c.get('line', '-'))} | {_escape_md_code(c.get('kind', ''))} "
                    f"| {_escape_md_code(c.get('identifier', ''))} "
                    f"| {_escape_md_code(c.get('status', 'unknown'))} "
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
                f"| Lean Files / Lines | {_escape_md_code(m.get('lean_files', 0))} files / {_escape_md_code(m.get('lean_lines', 0))} lines |",
                f"| `sorry` Count (non-Challenge) | {_escape_md_code(m.get('sorry_count', 0))} |",
                f"| Custom `axiom` Count | {_escape_md_code(m.get('custom_axiom_count', 0))} |",
                f"| `native_decide` Count | {_escape_md_code(m.get('native_decide_count', 0))} |",
                f"| Statement Files | {_escape_md_code(len(m.get('statement_files') or []))} |",
                f"| `formalization.yaml` Present | {_escape_md_code(bool(m.get('has_formalization_yaml')))} |",
            ]
        )
        if m.get("formalization_yaml_version"):
            lines.append(
                f"| `formalization.yaml` Version | {_escape_md_code(m.get('formalization_yaml_version'))} |"
            )
        if m.get("allow_meta_scripts"):
            iso_scripts = [str(s) for s in (m.get("isolated_meta_scripts") or []) if s]
            iso_detail = ", ".join(_escape_md_code(s) for s in iso_scripts[:10]) if iso_scripts else "*(none)*"
            lines.append(
                f"| Meta-Script Isolation | `{bool(m.get('meta_scripts_isolated'))}` ({iso_detail}) |"
            )
        lines.append("")
    elif mode == "lean-kernel":
        checks = result.get("checks") or {}
        att = result.get("attestation") or {}
        m = result.get("metrics") or {}
        oidc_available = bool(att.get("oidc_available"))
        oidc_attested = bool(checks.get("oidc_attested") or att.get("oidc_attested"))
        oidc_status = _oidc_status_label(ok, oidc_available, oidc_attested)
        src_dirs = [str(s) for s in (m.get("src_dirs") or []) if s]
        audited_modules = [str(mod) for mod in (m.get("audited_modules") or []) if mod]
        l4c_mode = str(m.get("lean4checker_mode") or "not_run")
        l4c_req = bool(m.get("require_lean4checker"))
        l4c_fresh_pol = str(m.get("lean4checker_fresh_policy") or "auto")
        l4c_trans_fresh = bool(m.get("transitive_fresh_replay"))
        comp_mode = str(m.get("comparator_mode") or "not_applicable")
        comp_req = bool(m.get("require_comparator"))
        comp_src = m.get("comparator_source")
        comp_detail = f"{_escape_md_code(comp_mode)}, required=`{comp_req}`"
        if comp_src:
            comp_detail += f", source={_escape_md_code(comp_src)}"
        theorems_audited = int(m.get("theorems_audited") or len(result.get("axioms_by_theorem") or {}))

        lines.extend(
            [
                "### Tier 2 Lean 4 Kernel & OIDC Verification",
                "",
                "| Gate | Result |",
                "| :--- | :--- |",
                f"| Static Pre-Flight (`check lean`) | {_escape_md_code(checks.get('static_preflight', 'unknown'))} |",
                f"| `lake build` | {_escape_md_code(checks.get('lake_build', 'unknown'))} |",
                f"| Kernel Replay / Verification | {_escape_md_code(checks.get('kernel_check', 'unknown'))} (`lean4checker`: {_escape_md_code(l4c_mode)}, required=`{l4c_req}`, fresh_policy={_escape_md_code(l4c_fresh_pol)}, transitive_fresh=`{l4c_trans_fresh}`) |",
                f"| Standard Axioms Only (`propext`, `Classical.choice`, `Quot.sound`) | {_escape_md_code(checks.get('axiom_audit', 'unknown'))} (`{theorems_audited}` theorem(s)) |",
                f"| Challenge / Solution Comparator | {_escape_md_code(checks.get('comparator_check', 'not_applicable'))} ({comp_detail}) |",
                f"| GitHub OIDC Provenance Ready | `{oidc_available}` (attested=`{oidc_attested}`; {_escape_md_code(oidc_status)}) |",
            ]
        )
        if m.get("formalization_yaml_version"):
            lines.append(
                f"| `formalization.yaml` Version | {_escape_md_code(m.get('formalization_yaml_version'))} |"
            )
        if m.get("allow_meta_scripts"):
            iso_scripts = [str(s) for s in (m.get("isolated_meta_scripts") or []) if s]
            iso_detail = ", ".join(_escape_md_code(s) for s in iso_scripts[:10]) if iso_scripts else "*(none)*"
            lines.append(
                f"| Meta-Script Isolation | `{bool(m.get('meta_scripts_isolated'))}` ({iso_detail}) |"
            )
        if src_dirs:
            src_str = ", ".join(_escape_md_code(s) for s in src_dirs)
            lines.append(f"| Lake Source Dirs (`srcDir`) | {src_str} |")
        if audited_modules:
            mod_str = ", ".join(_escape_md_code(mod) for mod in audited_modules[:15])
            if len(audited_modules) > 15:
                mod_str += f" (+{len(audited_modules) - 15} more)"
            lines.append(f"| Audited Modules | {mod_str} |")
        lines.append("")

        axioms_by_theorem = result.get("axioms_by_theorem") or {}
        if axioms_by_theorem:
            raw_allowed = result.get("allowed_axioms")
            allowed_set = set(ALLOWED_STANDARD_AXIOMS if raw_allowed is None else raw_allowed)
            disallowed_by_thm: dict[str, list[str]] = {}
            for entry in result.get("disallowed_axioms") or []:
                if isinstance(entry, dict):
                    e_thm = entry.get("theorem")
                    e_ax = entry.get("axiom")
                    if isinstance(e_thm, str) and isinstance(e_ax, str) and e_ax:
                        lst = disallowed_by_thm.setdefault(e_thm, [])
                        if e_ax not in lst:
                            lst.append(e_ax)

            def _thm_disallowed(thm: str, used: Any) -> list[str]:
                ax_list = list(used or [])
                extra = disallowed_by_thm.get(thm, [])
                return list(dict.fromkeys([*extra, *(ax for ax in ax_list if ax not in allowed_set)]))

            ordered_theorems = sorted(
                axioms_by_theorem.items(),
                key=lambda item: 0 if _thm_disallowed(item[0], item[1]) else 1,
            )
            lines.extend(
                [
                    "### Audited Theorems & Standard Axioms",
                    "",
                    "| Theorem | Axioms | Policy |",
                    "| :--- | :--- | :--- |",
                ]
            )
            for thm_name, used_axioms in ordered_theorems[:30]:
                ax_list = list(used_axioms or [])
                disallowed = _thm_disallowed(thm_name, ax_list)
                ax_display = (
                    ", ".join(_escape_md_code(ax) for ax in ax_list)
                    if ax_list
                    else "*(none — pure kernel term)*"
                )
                policy = "✅ standard" if not disallowed else f"❌ disallowed ({', '.join(_escape_md_cell(a) for a in disallowed)})"
                lines.append(f"| {_escape_md_code(thm_name)} | {ax_display} | {policy} |")
            if len(ordered_theorems) > 30:
                lines.append(
                    f"| *(+{len(ordered_theorems) - 30} more theorem(s))* | *see JSON receipt below* | - |"
                )
            lines.append("")

        lines.extend(
            [
                "### GitHub OIDC Provenance Summary",
                "",
                "| Field | Value |",
                "| :--- | :--- |",
                f"| **OIDC Status** | {_escape_md_code(oidc_status)} |",
                f"| **OIDC Token Available** | `{oidc_available}` |",
                f"| **OIDC Attested** | `{oidc_attested}` |",
                f"| **Predicate Type** | {_escape_md_code(att.get('predicate_type', 'https://vericrate.dev/attestations/lean-kernel-v1'))} |",
                f"| **Subject Commit SHA** | {_escape_md_code(att.get('subject_commit_sha') or result.get('commit_sha') or '<unavailable>')} |",
                f"| **Receipt Payload SHA-256** | {_escape_md_code(att.get('receipt_digest_sha256') or '<unavailable>')} |",
            ]
        )
        if att.get("toolchain_sha256"):
            lines.append(f"| **Toolchain Binding SHA-256** | {_escape_md_code(att['toolchain_sha256'])} |")
        if att.get("bound_receipt_digest_sha256"):
            lines.append(
                f"| **Toolchain-Bound Receipt SHA-256** | {_escape_md_code(att['bound_receipt_digest_sha256'])} |"
            )
        tc_binding = result.get("toolchain_binding")
        rv = tc_binding.get("runtime_versions") if isinstance(tc_binding, dict) else None
        if isinstance(rv, dict) and rv:
            rv_parts: list[str] = []
            for label, raw_val in (("lean", rv.get("lean")), ("lake", rv.get("lake"))):
                if isinstance(raw_val, str):
                    clean = _strip_md_controls(raw_val).strip()
                    if clean:
                        rv_parts.append(f"{label}={_escape_md_code(clean)}")
            lchk = rv.get("leanchecker")
            if isinstance(lchk, dict) and isinstance(lchk.get("mode"), str):
                clean_mode = _strip_md_controls(lchk["mode"]).strip()
                if clean_mode:
                    rv_parts.append(f"leanchecker={_escape_md_code(clean_mode)}")
            exp_meta = rv.get("leanexport_meta")
            if isinstance(exp_meta, dict) and exp_meta:
                fmt = exp_meta.get("format")
                fmt_ver = fmt.get("version") if isinstance(fmt, dict) else None
                clean_fmt = _strip_md_controls(fmt_ver).strip() if isinstance(fmt_ver, str) else ""
                if clean_fmt:
                    rv_parts.append(f"leanexport_format={_escape_md_code(clean_fmt)}")
                else:
                    clean_meta = _strip_md_controls(
                        json.dumps(exp_meta, sort_keys=True, separators=(",", ":"), default=str)[:120]
                    ).strip()
                    if clean_meta:
                        rv_parts.append(f"leanexport_meta={_escape_md_code(clean_meta)}")
            if rv_parts:
                lines.append(f"| **Runtime Versions** | {', '.join(rv_parts)} |")
        if receipt_path:
            lines.append(f"| **Receipt Artifact Path** | {_escape_md_code(receipt_path)} |")
        if receipt_file_sha256:
            lines.append(f"| **Receipt Artifact SHA-256** | {_escape_md_code(receipt_file_sha256)} |")
        if att.get("github_repository"):
            lines.append(f"| **GitHub Repository** | {_escape_md_code(att['github_repository'])} |")
        if att.get("github_run_id"):
            attempt = att.get("github_run_attempt")
            run_label = f"{att['github_run_id']} (attempt {attempt})" if attempt else str(att["github_run_id"])
            lines.append(f"| **GitHub Run** | {_escape_md_code(run_label)} |")
        if att.get("github_workflow_ref"):
            lines.append(f"| **GitHub Workflow Ref** | {_escape_md_code(att['github_workflow_ref'])} |")
        lines.append(
            f"| **Compatible Attestation Action** | {_escape_md_code(att.get('compatible_action', 'actions/attest-build-provenance@v2'))} |"
        )
        lines.append("")

        if ok and oidc_available and receipt_path:
            signer_wf = _extract_signer_workflow(att.get("github_workflow_ref"))
            artifact_name = _sanitize_artifact_name(receipt_path)
            repo_arg = _sanitize_gh_repo(att.get("github_repository"))
            # Pin SLSA v1 provenance predicate type; omit --deny-self-hosted-runners in the
            # generic Action summary so self-hosted runner users are not broken (GitHub-hosted
            # workflows may append --deny-self-hosted-runners).
            verify_cmd = f"gh attestation verify {artifact_name} --repo {repo_arg}"
            if signer_wf:
                verify_cmd += f" --signer-workflow {signer_wf}"
            verify_cmd += " --predicate-type https://slsa.dev/provenance/v1"
            lines.extend(
                [
                    "Verify the attested receipt after `actions/attest-build-provenance@v2`:",
                    "",
                    "```bash",
                    verify_cmd,
                    "```",
                    "",
                ]
            )
    elif mode == "semantic":
        lines.extend(
            [
                "### Tier 3 Model-Neutral BYOK Semantic Audit",
                "",
                "| Metric | Value |",
                "| :--- | :--- |",
                f"| Verdict | {_escape_md_code(result.get('verdict', 'unknown'))} |",
                f"| Score | {_escape_md_code(result.get('score'))} |",
                f"| Dry-Run | `{bool(result.get('dry_run'))}` |",
                f"| Prompt SHA-256 | {_escape_md_code(result.get('prompt_sha256', ''))} |",
                f"| Input SHA-256 | {_escape_md_code(result.get('input_sha256', ''))} |",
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
                f"| {_escape_md_code(str(f.get('severity', 'error')).upper())} "
                f"| {_escape_md_code(loc)} "
                f"| {_escape_md_code(f.get('code', ''))} "
                f"| {_escape_md_cell(f.get('message', ''))} |"
            )
        lines.append("")

    if result.get("error"):
        lines.extend([f"> **Error:** {_escape_md_cell(result['error'])}", ""])

    pretty_json = _escape_json_controls(json.dumps(result, indent=2, ensure_ascii=False))
    max_json_bt = max((len(m.group(0)) for m in re.finditer(r"`+", pretty_json)), default=0)
    json_fence = "`" * max(3, max_json_bt + 1)
    lines.extend(
        [
            "<details>",
            "<summary>Machine-Readable Verification Receipt (JSON)</summary>",
            "",
            f"{json_fence}json",
            pretty_json,
            json_fence,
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
                while delimiter in value:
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
    provider = (environ.get("INPUT_PROVIDER") or "openai").strip().lower()
    model = (environ.get("INPUT_MODEL") or "").strip() or None
    base_url = (environ.get("INPUT_BASE_URL") or "").strip() or None
    dry_run = _parse_bool(environ.get("INPUT_DRY_RUN"), default=False)
    min_score_raw = (environ.get("INPUT_MIN_SCORE") or "75").strip()
    min_score = int(min_score_raw) if min_score_raw.isdigit() else 75
    receipt_out_raw = (environ.get("INPUT_RECEIPT_OUT") or "").strip()
    theorems_raw = environ.get("INPUT_THEOREMS") or ""
    skip_lean4checker = _parse_bool(environ.get("INPUT_SKIP_LEAN4CHECKER"), default=False)
    require_lean4checker = _parse_bool(environ.get("INPUT_REQUIRE_LEAN4CHECKER"), default=False)
    lean4checker_fresh = normalize_fresh_policy(environ.get("INPUT_LEAN4CHECKER_FRESH"))
    allow_meta_scripts = _parse_bool(environ.get("INPUT_ALLOW_META_SCRIPTS"), default=False)
    skip_comparator = _parse_bool(environ.get("INPUT_SKIP_COMPARATOR"), default=False)
    require_comparator = _parse_bool(environ.get("INPUT_REQUIRE_COMPARATOR"), default=False)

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
    elif mode == "lean":
        result = check_lean_repo(Path(target), allow_meta_scripts=allow_meta_scripts)
    elif mode == "lean-kernel":
        theorems = [t.strip() for t in theorems_raw.split(",") if t.strip()] or None
        result = check_lean_kernel(
            Path(target),
            target_theorems=theorems,
            use_lean4checker=not skip_lean4checker,
            require_lean4checker=require_lean4checker,
            lean4checker_fresh=lean4checker_fresh,
            allow_meta_scripts=allow_meta_scripts,
            use_comparator=not skip_comparator,
            require_comparator=require_comparator,
            oidc_env=environ,
        )
    else:
        result = check_semantic(
            Path(target),
            provider=provider,
            model=model,
            base_url=base_url,
            dry_run=dry_run,
            min_score=min_score,
            env=environ,
        )

    ok = bool(result.get("ok"))
    if "tier_reached" in result and isinstance(result["tier_reached"], int):
        tier_reached = result["tier_reached"]
    else:
        tier_reached = 1 if ok else 0

    bundle_sha256 = str(result.get("bundle_sha256") or "")
    receipt_json = json.dumps(result, ensure_ascii=False, separators=(",", ":"))
    att_obj = result.get("attestation") if isinstance(result.get("attestation"), dict) else {}
    receipt_digest_sha256 = str(att_obj.get("receipt_digest_sha256") or "")
    toolchain_sha256 = str(result.get("toolchain_sha256") or att_obj.get("toolchain_sha256") or "")
    bound_receipt_digest_sha256 = str(att_obj.get("bound_receipt_digest_sha256") or "")

    written_receipt_path = ""
    receipt_file_sha256 = ""
    if receipt_out_raw:
        out_path = Path(receipt_out_raw)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        receipt_bytes = (json.dumps(result, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        out_path.write_bytes(receipt_bytes)
        written_receipt_path = str(out_path)
        receipt_file_sha256 = hashlib.sha256(receipt_bytes).hexdigest()

    outputs = {
        "ok": "true" if ok else "false",
        "tier-reached": str(tier_reached),
        "bundle-sha256": bundle_sha256,
        "receipt-json": receipt_json,
        "receipt-path": written_receipt_path,
        "receipt-file-sha256": receipt_file_sha256,
        "receipt-digest-sha256": receipt_digest_sha256,
        "toolchain-sha256": toolchain_sha256,
        "bound-receipt-digest-sha256": bound_receipt_digest_sha256,
    }

    summary_md = render_step_summary(
        mode,
        target,
        result,
        tier_reached,
        receipt_path=written_receipt_path,
        receipt_file_sha256=receipt_file_sha256,
    )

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
