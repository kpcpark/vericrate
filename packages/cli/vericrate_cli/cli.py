"""Command-line entry point for VeriCrate (`vericrate`)."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Any

from . import ENGINE_VERSION, __version__
from .catalog_builder import DEFAULT_BASE_URL, DEFAULT_GATE_URL, build_catalog
from .catalog_signing import (
    generate_catalog_keypair_files,
    sign_catalog_file,
    verify_catalog_file,
)
from .citation_checker import check_citations
from .init_cmd import init_manifest
from .installer import (
    SUPPORTED_TARGETS,
    get_item_info,
    install_pack,
    list_catalog_items,
    remove_pack,
)
from .lean_checker import check_lean_repo
from .lean_kernel_checker import check_lean_kernel
from .pack_checker import check_pack
from .receipt_store import verify_installed_drift
from .registry_cmd import seal_registry_command
from .registry_record import RegistryRecordError
from .semantic_checker import SUPPORTED_PROVIDERS, check_semantic, get_open_rubric


def _normalize_pubkey_cli_arg(raw_vals: list[str] | None) -> str | list[str] | None:
    if raw_vals is None:
        return None
    if len(raw_vals) == 0:
        return []
    return raw_vals[0] if len(raw_vals) == 1 else list(raw_vals)


def _write_receipt_file(path: Path, data: dict[str, Any]) -> None:
    """Write a deterministic UTF-8 LF-normalized JSON verification receipt."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = (json.dumps(data, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    path.write_bytes(payload)


def _print_result(data: dict[str, Any], as_json: bool, kind: str) -> None:
    if as_json:
        print(json.dumps(data, indent=2, ensure_ascii=False))
        return

    status = "PASS" if data.get("ok") else "FAIL"
    print(f"[VeriCrate {kind}] {status} ({data.get('engine_version', ENGINE_VERSION)})")

    if kind == "check pack":
        print(f"  ID:            {data.get('id')} (v{data.get('version')})")
        print(f"  Tier Reached:  Tier {data.get('tier_reached')}")
        print(f"  Bundle SHA256: {data.get('bundle_sha256')}")
        checks = data.get("checks", {})
        print(
            f"  Checks:        schema={checks.get('schema_valid')} | "
            f"safety_gate={checks.get('safety_gate')} | "
            f"verifier_tests={checks.get('verifier_tests')}"
        )
        for f in data.get("findings", []):
            print(f"  - [{f['severity'].upper()}] {f['file']}:{f['line']} ({f['code']}): {f['message']}")

    elif kind == "check citations":
        print(f"  File:          {data.get('file')}")
        print(
            f"  Summary:       extracted={data.get('total_extracted', 0)} | "
            f"verified={data.get('verified_count', 0)} | failed={data.get('failed_count', 0)}"
        )
        for c in data.get("citations", []):
            tag = c.get("status", "unknown").upper()
            title = c.get("title") or c.get("error") or ""
            print(f"  - [{tag}] L{c['line']} {c['kind']}:{c['identifier']} — {title[:90]}")

    elif kind == "check lean":
        m = data.get("metrics", {})
        print(f"  Repo:          {data.get('repo_dir')}")
        print(
            f"  Metrics:       files={m.get('lean_files', 0)} | lines={m.get('lean_lines', 0)} | "
            f"sorry={m.get('sorry_count', 0)} | custom_axioms={m.get('custom_axiom_count', 0)} | "
            f"native_decide={m.get('native_decide_count', 0)}"
        )
        if m.get("formalization_yaml_version"):
            print(f"  Palomar YAML:  {m.get('formalization_yaml_version')}")
        if m.get("allow_meta_scripts"):
            iso_list = m.get("isolated_meta_scripts") or []
            print(
                f"  Meta Scripts:  isolated={bool(m.get('meta_scripts_isolated'))} | "
                f"scripts={len(iso_list)}"
                + (f" ({', '.join(iso_list)})" if iso_list else "")
            )
        for f in data.get("findings", []):
            print(f"  - [{f['severity'].upper()}] {f['file']}:{f['line']} ({f['code']}): {f['message']}")

    elif kind == "check lean-kernel":
        checks = data.get("checks", {})
        metrics = data.get("metrics") or {}
        att = data.get("attestation") or {}
        print(f"  Repo:          {data.get('repo_dir')}")
        print(f"  Tier Reached:  Tier {data.get('tier_reached', 0)}")
        print(f"  Commit SHA:    {data.get('commit_sha') or '<none>'}")
        print(f"  Toolchain:     {data.get('toolchain') or '<none>'}")
        if data.get("toolchain_sha256"):
            print(f"  Toolchain SHA: {data.get('toolchain_sha256')}")
        if att.get("bound_receipt_digest_sha256"):
            print(f"  Bound Digest:  {att.get('bound_receipt_digest_sha256')}")
        if metrics.get("lean4checker_mode") is not None:
            fresh_pol = metrics.get("lean4checker_fresh_policy") or "auto"
            trans_fresh = bool(metrics.get("transitive_fresh_replay"))
            print(
                f"  lean4checker:  mode={metrics.get('lean4checker_mode')} | "
                f"required={bool(metrics.get('require_lean4checker'))} | "
                f"fresh_policy={fresh_pol} | transitive_fresh={trans_fresh}"
            )
        if metrics.get("comparator_mode") is not None:
            comp_src = metrics.get("comparator_source") or "none"
            print(
                f"  Comparator:    mode={metrics.get('comparator_mode')} | "
                f"required={bool(metrics.get('require_comparator'))} | "
                f"source={comp_src} | config={bool(metrics.get('comparator_config_present'))}"
            )
        if metrics.get("formalization_yaml_version"):
            print(f"  Palomar YAML:  {metrics.get('formalization_yaml_version')}")
        if metrics.get("allow_meta_scripts"):
            iso_list = metrics.get("isolated_meta_scripts") or []
            print(
                f"  Meta Scripts:  isolated={bool(metrics.get('meta_scripts_isolated'))} | "
                f"scripts={len(iso_list)}"
                + (f" ({', '.join(iso_list)})" if iso_list else "")
            )
        print(
            f"  Checks:        static={checks.get('static_preflight')} | "
            f"build={checks.get('lake_build')} | kernel={checks.get('kernel_check')} | "
            f"axioms={checks.get('axiom_audit')} | comparator={checks.get('comparator_check')} | "
            f"oidc={checks.get('oidc_attested')}"
        )
        for thm, axs in (data.get("axioms_by_theorem") or {}).items():
            print(f"  * {thm}: {', '.join(axs) if axs else 'no axioms'}")
        for f in data.get("findings", []):
            print(f"  - [{f['severity'].upper()}] {f['file']}:{f['line']} ({f['code']}): {f['message']}")

    elif kind == "check drift":
        print(f"  Workspace:     {data.get('dest_dir')}")
        print(f"  Receipt:       {data.get('receipt_path')}")
        print(
            f"  Summary:       checked={data.get('checked_count', 0)} | "
            f"clean={data.get('clean_count', 0)} | drifted={data.get('drifted_count', 0)} "
            f"({data.get('duration_ms', 0)}ms)"
        )
        for item in data.get("results", []):
            tag = "OK" if item.get("ok") else "DRIFT"
            print(
                f"  - [{tag}] {item.get('slug')} ({item.get('target')}, v{item.get('version')}, "
                f"files={item.get('files_checked', 0)})"
            )
        for f in data.get("findings", []):
            print(f"  - [{f['severity'].upper()}] {f['file']} ({f['code']}): {f['message']}")

    elif kind == "check semantic":
        print(f"  Target:        {data.get('target')} ({data.get('target_kind')})")
        print(f"  Provider:      {data.get('provider')} / {data.get('model')}")
        print(f"  Rubric:        {data.get('rubric_version')}")
        print(
            f"  Verdict:       {data.get('verdict')} | score={data.get('score')} | "
            f"tier=Tier {data.get('tier_reached', 0)}"
            + (" (dry-run)" if data.get("dry_run") else "")
        )
        print(f"  Prompt SHA256: {data.get('prompt_sha256')}")
        print(f"  Input SHA256:  {data.get('input_sha256')}")
        for f in data.get("findings", []):
            print(
                f"  - [{f['severity'].upper()}] {f['file']}:{f['line']} "
                f"({f.get('axis', f.get('code'))}): {f['message']}"
            )

    elif kind == "init":
        print(f"  Mode:          {data.get('mode')}")
        if data.get("kind"):
            print(f"  Kind:          {data.get('kind')}")
        print(f"  Output:        {data.get('output')}")
        errs = data.get("schema_errors") or []
        print(f"  Schema Valid:  {'yes' if not errs else f'no ({len(errs)} issues)'}")
        for warn in data.get("warnings") or []:
            print(f"  Warning:       {warn}")

    elif kind == "add":
        print(f"  Pack:          {data.get('slug')} -> target={data.get('target')} (source={data.get('source', 'local')})")
        print(f"  Bundle SHA256: {data.get('bundle_sha256')}")
        for p in data.get("written_files", []):
            print(f"  + {p}")
        if data.get("target") == "mcp":
            print(json.dumps(data.get("mcp_config"), indent=2, ensure_ascii=False))
        next_step = data.get("next_step")
        if next_step:
            print(f"  Next step:     {next_step}")

    elif kind == "list":
        items = data.get("items") or []
        print(f"  Source:        {data.get('source', 'local')} | Matches: {data.get('total', len(items))}")
        if not items:
            print("  (no matching items)")
            return
        print(f"  {'SLUG':<40} {'KIND':<9} {'TIER':<5} {'TRACK':<23} TITLE")
        for item in items:
            tier_tag = f"T{item.get('tier_reached', 0)}"
            print(
                f"  {item['id']:<40} {item['kind']:<9} {tier_tag:<5} "
                f"{item['track']:<23} {item['title']}"
            )

    elif kind == "info":
        perms = data.get("permissions") or {}
        langs = ", ".join(data.get("languages") or []) or "-"
        targets = ", ".join(data.get("targets") or []) or "-"
        print(f"  ID:            {data.get('id')} (v{data.get('version')})")
        print(f"  Title:         {data.get('title')}")
        print(f"  Kind / Track:  {data.get('kind')} / {data.get('track')} (languages: {langs})")
        print(f"  Tier Reached:  Tier {data.get('tier_reached')} (verified_at: {data.get('verified_at') or '-'})")
        print(f"  Bundle SHA256: {data.get('bundle_sha256')}")
        print(f"  Summary:       {data.get('summary')}")
        print(
            f"  Permissions:   network={perms.get('network')} | shell={perms.get('shell')} | "
            f"filesystem={perms.get('filesystem')} | secrets_access={perms.get('secrets_access')}"
        )
        print(f"  Targets:       {targets}")
        if data.get("gated"):
            checkout = (data.get("pricing") or {}).get("checkout_url")
            suffix = f" ({checkout})" if checkout else ""
            print(f"  Access:        gated (license token required){suffix}")
        print(f"  Install:       {data.get('install_command')}")

    elif kind == "remove":
        print(f"  Pack:          {data.get('slug')} <- target={data.get('target')}")
        for p in data.get("removed_paths", []):
            print(f"  - removed:     {p}")
        for p in data.get("updated_files", []):
            p_obj = Path(p)
            note = (
                "(updated install receipt)"
                if p_obj.name == "receipt.json" and p_obj.parent.name == ".vericrate"
                else "(removed VeriCrate managed block)"
            )
            print(f"  ~ updated:     {p} {note}")

    elif kind == "build-catalog":
        if data.get("ok"):
            c = data.get("counts", {})
            print(
                f"  Built:         total={c.get('total')} (registry={c.get('registry')}, "
                f"library={c.get('library')})"
            )
            print(f"  Output Dir:    {data.get('out_dir')}")
            if data.get("catalog_sha256"):
                print(f"  Catalog SHA:   {data.get('catalog_sha256')}")
            if data.get("catalog_seq") is not None:
                print(f"  Catalog Seq:   {data.get('catalog_seq')}")
            if data.get("signed"):
                print(f"  Signature:     {data.get('catalog_sig_path')} (key_id={data.get('key_id')})")
            for fb in data.get("synced_fallbacks") or []:
                print(f"  Synced FB:     {fb}")
        else:
            print(json.dumps(data.get("errors", []), indent=2, ensure_ascii=False))

    elif kind == "registry seal":
        print(f"  Path:          {data.get('path')}")
        if data.get("id"):
            print(f"  ID:            {data.get('id')}")
        if data.get("previous_sha256"):
            print(f"  Previous SHA:  {data.get('previous_sha256')}")
        if data.get("bundle_sha256"):
            print(f"  Bundle SHA256: {data.get('bundle_sha256')}")
        if data.get("ok"):
            mode_note = " (dry-run)" if data.get("dry_run") else (" (check)" if data.get("check_only") else "")
            print(
                f"  Status:        changed={data.get('changed')} | "
                f"needs_write={data.get('needs_write')} | written={data.get('written')}{mode_note}"
            )
        findings = data.get("findings") or []
        for f in findings:
            print(f"  - [ERROR] ({f.get('code', 'error')}): {f.get('message', '')}")
        if not data.get("ok") and not findings and data.get("error"):
            print(f"  Error:         {data.get('error')}")

    elif kind == "catalog keygen":
        print(f"  Key ID:        {data.get('key_id')}")
        print(f"  Public Key:    {data.get('public_key')}")
        for p in data.get("written_files", []):
            print(f"  + {p}")
        if data.get("private_key"):
            print(f"  Private Key:   {data.get('private_key')}")

    elif kind == "catalog sign":
        print(f"  Catalog:       {data.get('catalog_path')}")
        print(f"  Signature:     {data.get('sig_path')}")
        print(f"  Key ID:        {data.get('key_id')}")
        print(f"  Catalog SHA:   {data.get('catalog_sha256')}")
        if data.get("catalog_seq") is not None:
            print(f"  Catalog Seq:   {data.get('catalog_seq')}")

    elif kind == "catalog verify":
        print(f"  Catalog:       {data.get('catalog_path')}")
        print(f"  Catalog SHA:   {data.get('catalog_sha256')}")
        if data.get("catalog_seq") is not None:
            print(f"  Catalog Seq:   {data.get('catalog_seq')}")
        print(
            f"  Checks:        sha256_pinned={data.get('sha256_pinned')} | "
            f"signature_verified={data.get('signature_verified')}"
            + (f" (key_id={data.get('key_id')})" if data.get("key_id") else "")
        )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vericrate",
        description="VeriCrate — Verification CLI (5 check modes + session drift), 5-target AI agent pack manager, and offline-signed catalog builder.",
    )
    parser.add_argument("--version", action="version", version=f"vericrate {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    # `vericrate check ...`
    p_check = sub.add_parser(
        "check",
        help="Run verification diagnostics (pack, citations, lean, lean-kernel, drift, semantic)",
    )
    check_sub = p_check.add_subparsers(dest="check_kind", required=True)

    p_pack = check_sub.add_parser("pack", help="Run Tier 0 Safety Gate + Tier 1 verifier on a pack")
    p_pack.add_argument("pack_dir", type=Path, help="Path to pack directory")
    p_pack.add_argument("--json", action="store_true", help="Emit JSON receipt to stdout")
    p_pack.add_argument("--receipt-out", type=Path, help="Write JSON receipt to a file")
    p_pack.add_argument("--update-hash", action="store_true", help="Re-seal bundle_sha256 in vericrate.json")
    p_pack.add_argument("--no-tests", action="store_true", help="Skip running verify.py --self-test")

    p_cit = check_sub.add_parser("citations", help="Audit arXiv & DOI citations live")
    p_cit.add_argument("file", type=Path, help="Markdown, LaTeX, or Lean file to audit")
    p_cit.add_argument("--json", action="store_true", help="Emit JSON receipt to stdout")
    p_cit.add_argument("--scope-terms", default="", help="Comma-separated scope keywords")
    p_cit.add_argument("--offline", action="store_true", help="Extract citations without live HTTP queries")

    p_lean = check_sub.add_parser("lean", help="Fast static Lean 4 / Palomar pre-flight check")
    p_lean.add_argument("repo_dir", type=Path, help="Lean 4 repository directory")
    p_lean.add_argument(
        "--allow-meta-scripts",
        action="store_true",
        help="Opt into fail-closed isolation for non-library scripts/*.lean IO calls (verifies zero library targets import scripts/)",
    )
    p_lean.add_argument("--json", action="store_true", help="Emit JSON receipt to stdout")

    p_lk = check_sub.add_parser(
        "lean-kernel",
        help="Tier 2 Lean 4 kernel build, axiom audit, Comparator, and OIDC receipt",
    )
    p_lk.add_argument("repo_dir", type=Path, help="Lean 4 Lake repository directory")
    p_lk.add_argument(
        "--theorem",
        action="append",
        dest="theorems",
        help="Optional explicit theorem name for #print axioms (repeatable)",
    )
    p_lk.add_argument(
        "--target",
        action="append",
        dest="lake_targets",
        help="Optional explicit lake build target (repeatable)",
    )
    p_lk.add_argument("--skip-lean4checker", action="store_true", help="Skip lean4checker replay")
    p_lk.add_argument(
        "--require-lean4checker",
        action="store_true",
        help="Fail closed if lean4checker / Lean 4.28+ leanchecker cannot run via lake exe or lake env",
    )
    p_lk.add_argument(
        "--lean4checker-fresh",
        choices=["auto", "always", "never"],
        default="auto",
        help="Policy for legacy .olean --fresh replay: auto (default: prefers Lean 4.35+ leanexport + leanchecker --from-export, keeps external lean4checker --fresh, omits built-in .olean --fresh), always (fail-closed transitive fresh replay), or never",
    )
    p_lk.add_argument(
        "--allow-meta-scripts",
        action="store_true",
        help="Opt into fail-closed isolation for non-library scripts/*.lean (builds only declared lean_lib targets and never executes scripts/*.lean)",
    )
    p_lk.add_argument("--skip-comparator", action="store_true", help="Skip Challenge/Solution comparator")
    p_lk.add_argument(
        "--require-comparator",
        action="store_true",
        help="Fail closed if external Lean comparator binary is unavailable or no comparator target exists (disallows structural fallback)",
    )
    p_lk.add_argument("--timeout", type=int, default=600, help="Per-command timeout in seconds (default 600)")
    p_lk.add_argument("--receipt-out", type=Path, help="Write Tier 2 JSON receipt to file (for OIDC attestation)")
    p_lk.add_argument("--json", action="store_true", help="Emit JSON receipt to stdout")

    def _add_catalog_pin_args(p: argparse.ArgumentParser, *, has_dest: bool = False) -> None:
        p.add_argument(
            "--catalog-sha256",
            help="Pin expected 64-hex SHA-256 of catalog.json bytes (or set VERICRATE_CATALOG_SHA256)",
        )
        p.add_argument(
            "--catalog-pubkey",
            action="append",
            default=None,
            help="Trusted Ed25519 public key or keyring JSON (inline or file path; repeatable up to 2 active keys; or set VERICRATE_CATALOG_PUBKEY)",
        )
        p.add_argument(
            "--catalog-sig-url",
            help="Optional explicit URL or local path for catalog.json.sig (default: <catalog>.sig)",
        )
        p.add_argument(
            "--min-catalog-seq",
            type=int,
            default=None,
            help="Require verified signed catalog_seq >= N (for ephemeral CI runners; or set VERICRATE_MIN_CATALOG_SEQ)",
        )
        state_help = (
            "Override anti-rollback catalog state file path "
            "(default: user state dir %%LOCALAPPDATA%%\\vericrate\\catalog-state.json on Windows or "
            "$XDG_STATE_HOME/vericrate/catalog-state.json on POSIX; or VERICRATE_CATALOG_STATE_PATH)"
            if has_dest
            else "Optional anti-rollback catalog state file path for read-only sequence check "
            "(enforced only when --catalog-state/--state-file or VERICRATE_CATALOG_STATE_PATH is explicitly set)"
        )
        p.add_argument(
            "--catalog-state",
            "--state-file",
            dest="catalog_state",
            type=Path,
            default=None,
            help=state_help,
        )

    def _add_drift_args(p: argparse.ArgumentParser) -> None:
        p.add_argument("--dest", type=Path, default=Path.cwd(), help="Workspace project directory (default: cwd)")
        p.add_argument("--slug", help="Optional single installed pack slug to verify")
        p.add_argument(
            "--target",
            choices=list(SUPPORTED_TARGETS),
            help="Optional single installed agent target to verify",
        )
        p.add_argument("--source", type=Path, help="Optional local catalog.json or repo root for pin cross-check")
        p.add_argument("--catalog-url", help="Optional remote catalog.json URL for pin cross-check")
        _add_catalog_pin_args(p, has_dest=True)
        p.add_argument("--json", action="store_true", help="Emit JSON drift report to stdout")

    p_drift = check_sub.add_parser(
        "drift",
        help="Fast offline session drift re-verification against .vericrate/receipt.json",
    )
    _add_drift_args(p_drift)

    p_sem = check_sub.add_parser(
        "semantic",
        help="Tier 3 model-neutral BYOK semantic scope auditor (Open Rubric v1)",
    )
    p_sem.add_argument("target", nargs="?", type=Path, help="Pack directory, Lean 4 repo, or file to audit")
    p_sem.add_argument(
        "--provider",
        default="openai",
        choices=list(SUPPORTED_PROVIDERS),
        help="BYOK LLM provider (default: openai)",
    )
    p_sem.add_argument("--model", help="Model name override (uses provider default if omitted)")
    p_sem.add_argument("--base-url", help="Optional custom or OpenAI-compatible API base URL")
    p_sem.add_argument(
        "--dry-run",
        action="store_true",
        help="Emit rubric, prompt_sha256, and input_sha256 without external HTTP requests",
    )
    p_sem.add_argument(
        "--print-rubric",
        action="store_true",
        help="Print Open Rubric v1 without external HTTP requests and exit",
    )
    p_sem.add_argument("--min-score", type=int, default=75, help="Minimum passing score 0..100 (default 75)")
    p_sem.add_argument("--timeout", type=int, default=60, help="HTTP request timeout in seconds (default 60)")
    p_sem.add_argument("--receipt-out", type=Path, help="Write Tier 3 JSON receipt to file")
    p_sem.add_argument("--json", action="store_true", help="Emit JSON receipt to stdout")

    # `vericrate init`
    p_init = sub.add_parser("init", help="Generate starter vericrate.json or /registry/<slug>.json from a dir or GitHub URL")
    p_init.add_argument("target", help="Local directory path or GitHub repository URL")
    p_init.add_argument(
        "--kind",
        choices=["auto", "registry", "pack"],
        default="auto",
        help=(
            "Target wing kind: auto (default), registry (defaults to <slug>.json), "
            "or pack (defaults to vericrate.json locally or <slug>.vericrate.json for GitHub URLs)"
        ),
    )
    p_init.add_argument("--slug", default=None, help="Optional lowercase kebab-case slug override")
    p_init.add_argument(
        "--license",
        default=None,
        help="Optional OSI SPDX license ID override (e.g., MIT, Apache-2.0; required for /registry repos without an auto-detected LICENSE file)",
    )
    p_init.add_argument(
        "--repo-url",
        default=None,
        help="Optional public https:// (or SSH git@host:owner/repo) repository URL (useful for non-git dirs)",
    )
    p_init.add_argument(
        "--commit-sha",
        default=None,
        help="Optional 40-character lowercase hex Git commit SHA (useful for non-git dirs)",
    )
    p_init.add_argument(
        "--receipt",
        type=Path,
        default=None,
        help="Optional Tier 2 `check lean-kernel` JSON receipt to validate and absorb into a /registry record",
    )
    p_init.add_argument(
        "--attestation-url",
        default=None,
        help="Optional GitHub OIDC attestation URL paired with --receipt (https://github.com/<owner>/<repo>/attestations/<id>)",
    )
    p_init.add_argument(
        "--signer-workflow",
        default=None,
        help="Optional GitHub Actions signer workflow paired with --receipt and --attestation-url",
    )
    p_init.add_argument(
        "--allow-meta-scripts",
        action="store_true",
        help="Opt into fail-closed scripts/*.lean isolation during local static `check lean` pre-flight",
    )
    p_init.add_argument(
        "--output",
        type=Path,
        help=(
            "Explicit output path (defaults: <slug>.json for registry, "
            "vericrate.json for local pack, <slug>.vericrate.json for GitHub pack)"
        ),
    )
    p_init.add_argument("--force", action="store_true", help="Overwrite existing manifest")
    p_init.add_argument("--json", action="store_true", help="Emit JSON output")

    # `vericrate add`
    p_add = sub.add_parser("add", help="Install a verified pack into an agent runtime")
    p_add.add_argument("slug", help="VeriCrate item slug")
    p_add.add_argument(
        "--target",
        required=True,
        choices=list(SUPPORTED_TARGETS),
        help="Target agent format",
    )
    p_add.add_argument("--dest", type=Path, default=Path.cwd(), help="Target project directory")
    p_add.add_argument("--source", type=Path, help="Optional local VeriCrate repo/packs root")
    p_add.add_argument(
        "--catalog-url",
        help="Remote VeriCrate catalog.json URL (default: env VERICRATE_CATALOG_URL or https://vericrate.dev/catalog.json)",
    )
    _add_catalog_pin_args(p_add, has_dest=True)
    p_add.add_argument(
        "--gate-url",
        help="License Gate base URL for gated packs (default: env VERICRATE_GATE_URL or catalog gate_url)",
    )
    p_add.add_argument("--dry-run", action="store_true", help="Preview installation without writing files")
    p_add.add_argument(
        "--license-token",
        help="License token for gated packs (or set env VERICRATE_LICENSE_TOKEN)",
    )
    p_add.add_argument("--json", action="store_true", help="Emit JSON output")

    # `vericrate verify` (ergonomic alias for `vericrate check drift`)
    p_verify = sub.add_parser(
        "verify",
        help="Fast session drift re-verification of installed packs against .vericrate/receipt.json",
    )
    _add_drift_args(p_verify)

    # `vericrate list`
    p_list = sub.add_parser("list", help="List or search verified items in local or remote catalog.json")
    p_list.add_argument(
        "--kind",
        choices=["pack", "registry"],
        help="Filter by wing ('pack' or 'registry')",
    )
    p_list.add_argument("--query", default="", help="Free-text search over slug, title, summary, problem, and tags")
    p_list.add_argument("--source", type=Path, help="Optional local catalog.json file or VeriCrate repo root")
    p_list.add_argument(
        "--catalog-url",
        help="Remote VeriCrate catalog.json URL (default: env VERICRATE_CATALOG_URL or https://vericrate.dev/catalog.json)",
    )
    _add_catalog_pin_args(p_list)
    p_list.add_argument("--json", action="store_true", help="Emit JSON output")

    # `vericrate info`
    p_info = sub.add_parser("info", help="Show summary, permissions, tier, SHA-256, and install command for a slug")
    p_info.add_argument("slug", help="VeriCrate item slug")
    p_info.add_argument("--source", type=Path, help="Optional local catalog.json file or VeriCrate repo root")
    p_info.add_argument(
        "--catalog-url",
        help="Remote VeriCrate catalog.json URL (default: env VERICRATE_CATALOG_URL or https://vericrate.dev/catalog.json)",
    )
    _add_catalog_pin_args(p_info)
    p_info.add_argument("--json", action="store_true", help="Emit JSON output")

    # `vericrate remove`
    p_remove = sub.add_parser("remove", help="Remove an installed pack from an agent runtime target")
    p_remove.add_argument("slug", help="VeriCrate item slug")
    p_remove.add_argument(
        "--target",
        required=True,
        choices=list(SUPPORTED_TARGETS),
        help="Target agent format to remove from",
    )
    p_remove.add_argument("--dest", type=Path, default=Path.cwd(), help="Target project directory")
    p_remove.add_argument("--json", action="store_true", help="Emit JSON output")

    # `vericrate build-catalog`
    p_build = sub.add_parser("build-catalog", help="Validate registry + packs and build static web catalog")
    p_build.add_argument("--root", type=Path, default=Path.cwd(), help="VeriCrate repository root")
    p_build.add_argument("--out", type=Path, help="Output public directory")
    p_build.add_argument(
        "--extra-packs-dir",
        action="append",
        type=Path,
        dest="extra_packs_dirs",
        default=[],
        help="Additional directory containing pack subdirectories (repeatable)",
    )
    p_build.add_argument(
        "--base-url",
        default=DEFAULT_BASE_URL,
        help="Public base URL for llms.txt, sitemap.xml, and receipts",
    )
    p_build.add_argument(
        "--gate-url",
        default=DEFAULT_GATE_URL,
        help="License Gate base URL recorded in catalog.json and .well-known/vericrate.json",
    )
    p_build.add_argument(
        "--sign-key",
        help="Optional offline Ed25519 private key file or inline seed (or env VERICRATE_CATALOG_SIGNING_KEY_FILE / VERICRATE_CATALOG_SIGNING_KEY) to emit catalog.json.sig",
    )
    p_build.add_argument(
        "--catalog-seq",
        type=int,
        default=None,
        help="Optional monotonic positive integer sequence number embedded in catalog.json and catalog.json.sig",
    )
    p_build.add_argument(
        "--sync-fallbacks",
        action="store_true",
        help="Atomically sync identical UTF-8 LF catalog bytes to packages/mcp/catalog.fallback.json and plugins/vericrate/scripts/catalog.fallback.json (public open-core default builds only; fail-closed otherwise)",
    )
    p_build.add_argument("--json", action="store_true", help="Emit JSON output")

    # `vericrate registry seal`
    p_reg = sub.add_parser("registry", help="Validate and canonically re-seal /registry/<slug>.json records")
    reg_sub = p_reg.add_subparsers(dest="registry_cmd", required=True)

    p_reg_seal = reg_sub.add_parser(
        "seal",
        help="Validate integrity invariants and canonically re-seal bundle_sha256 in a registry/<slug>.json record",
    )
    p_reg_seal.add_argument("record_path", type=Path, help="Path to registry/<slug>.json record")
    reg_mode = p_reg_seal.add_mutually_exclusive_group()
    reg_mode.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate and compute canonical bundle_sha256 without modifying the file",
    )
    reg_mode.add_argument(
        "--check",
        action="store_true",
        help="Read-only check: fail closed if bundle_sha256 is out of date or any invariant fails",
    )
    p_reg_seal.add_argument("--schema", type=Path, default=None, help="Optional explicit VerifiedItem v1 schema path")
    p_reg_seal.add_argument("--json", action="store_true", help="Emit JSON output")

    # `vericrate catalog keygen|sign|verify`
    p_cat = sub.add_parser("catalog", help="Offline Ed25519 catalog key generation, signing, and verification")
    cat_sub = p_cat.add_subparsers(dest="catalog_cmd", required=True)

    p_cat_kg = cat_sub.add_parser("keygen", help="Generate an offline Ed25519 signing keypair")
    p_cat_kg.add_argument("--out-private", type=Path, help="Output path for private signing key JSON")
    p_cat_kg.add_argument("--out-public", type=Path, help="Output path for public verification key JSON")
    p_cat_kg.add_argument("--json", action="store_true", help="Emit JSON output")

    p_cat_sign = cat_sub.add_parser("sign", help="Sign catalog.json offline with an Ed25519 private key")
    p_cat_sign.add_argument("catalog_path", type=Path, help="Path to catalog.json")
    p_cat_sign.add_argument(
        "--key",
        help="Ed25519 private key file path or inline seed (default: env VERICRATE_CATALOG_SIGNING_KEY_FILE / VERICRATE_CATALOG_SIGNING_KEY)",
    )
    p_cat_sign.add_argument("--out", type=Path, help="Output signature path (default: <catalog_path>.sig)")
    p_cat_sign.add_argument(
        "--catalog-seq",
        type=int,
        default=None,
        help="Optional monotonic positive integer sequence number bound into catalog.json.sig",
    )
    p_cat_sign.add_argument("--json", action="store_true", help="Emit JSON output")

    p_cat_ver = cat_sub.add_parser("verify", help="Verify catalog.json offline via --catalog-sha256 and/or Ed25519 --pubkey")
    p_cat_ver.add_argument("catalog_path", type=Path, help="Path to catalog.json")
    p_cat_ver.add_argument("--sig", type=Path, help="Detached signature file path (default: <catalog_path>.sig)")
    p_cat_ver.add_argument(
        "--pubkey",
        action="append",
        default=None,
        help="Trusted Ed25519 public key or keyring JSON (inline or file path; repeatable up to 2 active keys; or env VERICRATE_CATALOG_PUBKEY)",
    )
    p_cat_ver.add_argument(
        "--catalog-sha256",
        help="Expected 64-hex SHA-256 of catalog.json bytes (or env VERICRATE_CATALOG_SHA256)",
    )
    p_cat_ver.add_argument(
        "--min-catalog-seq",
        type=int,
        default=None,
        help="Require verified signed catalog_seq >= N (or env VERICRATE_MIN_CATALOG_SEQ)",
    )
    p_cat_ver.add_argument(
        "--catalog-state",
        "--state-file",
        dest="catalog_state",
        type=Path,
        default=None,
        help=(
            "Optional anti-rollback catalog state file path for read-only sequence check "
            "(stateless by default; enforced only when --catalog-state/--state-file or "
            "VERICRATE_CATALOG_STATE_PATH is explicitly set)"
        ),
    )
    p_cat_ver.add_argument(
        "--scope",
        default=None,
        help="Optional catalog scope URL or path override for anti-rollback state lookup (default: local catalog path)",
    )
    p_cat_ver.add_argument("--json", action="store_true", help="Emit JSON output")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "check":
            if args.check_kind == "pack":
                result = check_pack(
                    args.pack_dir,
                    update_hash=args.update_hash,
                    run_tests=not args.no_tests,
                )
                if args.receipt_out:
                    _write_receipt_file(args.receipt_out, result)
                _print_result(result, args.json, "check pack")
                return 0 if result["ok"] else 1

            if args.check_kind == "citations":
                terms = [t.strip() for t in args.scope_terms.split(",") if t.strip()]
                result = check_citations(args.file, scope_terms=terms, offline=args.offline)
                _print_result(result, args.json, "check citations")
                return 0 if result["ok"] else 1

            if args.check_kind == "lean":
                result = check_lean_repo(
                    args.repo_dir,
                    allow_meta_scripts=args.allow_meta_scripts,
                )
                _print_result(result, args.json, "check lean")
                return 0 if result["ok"] else 1

            if args.check_kind == "lean-kernel":
                result = check_lean_kernel(
                    args.repo_dir,
                    target_theorems=args.theorems,
                    lake_build_targets=args.lake_targets,
                    use_lean4checker=not args.skip_lean4checker,
                    require_lean4checker=args.require_lean4checker,
                    lean4checker_fresh=args.lean4checker_fresh,
                    allow_meta_scripts=args.allow_meta_scripts,
                    use_comparator=not args.skip_comparator,
                    require_comparator=args.require_comparator,
                    timeout_sec=args.timeout,
                )
                if args.receipt_out:
                    _write_receipt_file(args.receipt_out, result)
                _print_result(result, args.json, "check lean-kernel")
                return 0 if result["ok"] else 1

            if args.check_kind == "drift":
                result = verify_installed_drift(
                    args.dest,
                    slug=args.slug,
                    target=args.target,
                    source_root=args.source,
                    catalog_url=args.catalog_url,
                    catalog_sha256=args.catalog_sha256,
                    catalog_pubkey=_normalize_pubkey_cli_arg(args.catalog_pubkey),
                    catalog_sig_url=args.catalog_sig_url,
                    min_catalog_seq=args.min_catalog_seq,
                    catalog_state_path=args.catalog_state,
                )
                _print_result(result, args.json, "check drift")
                return 0 if result["ok"] else 1

            if args.check_kind == "semantic":
                if args.print_rubric:
                    rubric = get_open_rubric()
                    if args.target is not None:
                        dry_res = check_semantic(
                            args.target,
                            provider=args.provider,
                            model=args.model,
                            base_url=args.base_url,
                            dry_run=True,
                        )
                        rubric_out: dict[str, Any] = {
                            "ok": dry_res["ok"],
                            "rubric_version": rubric["rubric_version"],
                            "rubric": rubric,
                            "prompt_sha256": dry_res.get("prompt_sha256", ""),
                            "input_sha256": dry_res.get("input_sha256", ""),
                            "analyzed_files": dry_res.get("analyzed_files", []),
                        }
                    else:
                        rubric_out = {"ok": True, "rubric_version": rubric["rubric_version"], "rubric": rubric}
                    print(json.dumps(rubric_out, indent=2, ensure_ascii=False))
                    return 0 if rubric_out["ok"] else 1

                if args.target is None:
                    parser.error("check semantic requires <target> unless --print-rubric is specified")

                result = check_semantic(
                    args.target,
                    provider=args.provider,
                    model=args.model,
                    base_url=args.base_url,
                    dry_run=args.dry_run,
                    min_score=args.min_score,
                    timeout_sec=args.timeout,
                )
                if args.receipt_out:
                    _write_receipt_file(args.receipt_out, result)
                _print_result(result, args.json, "check semantic")
                return 0 if result["ok"] else 1

        elif args.command == "init":
            result = init_manifest(
                args.target,
                output_path=args.output,
                force=args.force,
                kind=args.kind,
                repo_url=args.repo_url,
                commit_sha=args.commit_sha,
                slug=args.slug,
                license_spdx=args.license,
                receipt_path=args.receipt,
                attestation_url=args.attestation_url,
                signer_workflow=args.signer_workflow,
                allow_meta_scripts=args.allow_meta_scripts,
            )
            _print_result(result, args.json, "init")
            return 0 if result["ok"] and not result["schema_errors"] else 1

        elif args.command == "add":
            result = install_pack(
                args.slug,
                args.target,
                dest_dir=args.dest,
                source_root=args.source,
                dry_run=args.dry_run,
                license_token=args.license_token,
                catalog_url=args.catalog_url,
                catalog_sha256=args.catalog_sha256,
                catalog_pubkey=_normalize_pubkey_cli_arg(args.catalog_pubkey),
                catalog_sig_url=args.catalog_sig_url,
                min_catalog_seq=args.min_catalog_seq,
                catalog_state_path=args.catalog_state,
                gate_url=args.gate_url,
            )
            _print_result(result, args.json, "add")
            return 0 if result["ok"] else 1

        elif args.command == "verify":
            result = verify_installed_drift(
                args.dest,
                slug=args.slug,
                target=args.target,
                source_root=args.source,
                catalog_url=args.catalog_url,
                catalog_sha256=args.catalog_sha256,
                catalog_pubkey=_normalize_pubkey_cli_arg(args.catalog_pubkey),
                catalog_sig_url=args.catalog_sig_url,
                min_catalog_seq=args.min_catalog_seq,
                catalog_state_path=args.catalog_state,
            )
            _print_result(result, args.json, "check drift")
            return 0 if result["ok"] else 1

        elif args.command == "list":
            result = list_catalog_items(
                kind=args.kind,
                query=args.query,
                source_root=args.source,
                catalog_url=args.catalog_url,
                catalog_sha256=args.catalog_sha256,
                catalog_pubkey=_normalize_pubkey_cli_arg(args.catalog_pubkey),
                catalog_sig_url=args.catalog_sig_url,
                min_catalog_seq=args.min_catalog_seq,
                catalog_state_path=args.catalog_state,
            )
            _print_result(result, args.json, "list")
            return 0 if result["ok"] else 1

        elif args.command == "info":
            result = get_item_info(
                args.slug,
                source_root=args.source,
                catalog_url=args.catalog_url,
                catalog_sha256=args.catalog_sha256,
                catalog_pubkey=_normalize_pubkey_cli_arg(args.catalog_pubkey),
                catalog_sig_url=args.catalog_sig_url,
                min_catalog_seq=args.min_catalog_seq,
                catalog_state_path=args.catalog_state,
            )
            _print_result(result, args.json, "info")
            return 0 if result["ok"] else 1

        elif args.command == "remove":
            result = remove_pack(
                args.slug,
                args.target,
                dest_dir=args.dest,
            )
            _print_result(result, args.json, "remove")
            return 0 if result["ok"] else 1

        elif args.command == "build-catalog":
            sign_key = (
                args.sign_key
                or os.environ.get("VERICRATE_CATALOG_SIGNING_KEY_FILE")
                or os.environ.get("VERICRATE_CATALOG_SIGNING_KEY")
                or None
            )
            result = build_catalog(
                args.root,
                out_dir=args.out,
                extra_packs_dirs=args.extra_packs_dirs,
                base_url=args.base_url,
                gate_url=args.gate_url,
                signing_key=sign_key,
                catalog_seq=args.catalog_seq,
                sync_fallbacks=args.sync_fallbacks,
            )
            _print_result(result, args.json, "build-catalog")
            return 0 if result["ok"] else 1

        elif args.command == "registry":
            if args.registry_cmd == "seal":
                result = seal_registry_command(
                    args.record_path,
                    schema_path=args.schema,
                    dry_run=args.dry_run,
                    check_only=args.check,
                )
                _print_result(result, args.json, "registry seal")
                return 0 if result["ok"] else 1

        elif args.command == "catalog":
            if args.catalog_cmd == "keygen":
                result = generate_catalog_keypair_files(
                    out_private=args.out_private,
                    out_public=args.out_public,
                )
                _print_result(result, args.json, "catalog keygen")
                return 0
            if args.catalog_cmd == "sign":
                key_arg = (
                    args.key
                    or os.environ.get("VERICRATE_CATALOG_SIGNING_KEY_FILE")
                    or os.environ.get("VERICRATE_CATALOG_SIGNING_KEY")
                )
                if not key_arg:
                    parser.error(
                        "catalog sign requires --key (or env VERICRATE_CATALOG_SIGNING_KEY_FILE / VERICRATE_CATALOG_SIGNING_KEY)"
                    )
                result = sign_catalog_file(
                    args.catalog_path,
                    key_arg,
                    out_sig_path=args.out,
                    catalog_seq=args.catalog_seq,
                )
                _print_result(result, args.json, "catalog sign")
                return 0
            if args.catalog_cmd == "verify":
                cli_pub = _normalize_pubkey_cli_arg(args.pubkey)
                pubkey_arg = cli_pub if cli_pub is not None else (os.environ.get("VERICRATE_CATALOG_PUBKEY") or None)
                sha_arg = (
                    args.catalog_sha256
                    if args.catalog_sha256 is not None
                    else (os.environ.get("VERICRATE_CATALOG_SHA256") or None)
                )
                result = verify_catalog_file(
                    args.catalog_path,
                    sig_path=args.sig,
                    pubkey=pubkey_arg,
                    expected_sha256=sha_arg,
                    min_catalog_seq=args.min_catalog_seq,
                    state_path=args.catalog_state,
                    scope=args.scope,
                )
                _print_result(result, args.json, "catalog verify")
                return 0

    except Exception as exc:
        if getattr(args, "json", False):
            err_payload: dict[str, Any] = {"ok": False, "error": str(exc)}
            if isinstance(exc, RegistryRecordError) and exc.findings:
                err_payload["findings"] = list(exc.findings)
            print(json.dumps(err_payload, indent=2, ensure_ascii=False))
        elif not getattr(exc, "stderr_emitted", False):
            print(f"[VeriCrate ERROR] {exc}", file=sys.stderr)
        return 1

    return 0
