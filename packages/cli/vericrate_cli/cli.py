"""Command-line entry point for VeriCrate (`vericrate`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import ENGINE_VERSION, __version__
from .catalog_builder import DEFAULT_GATE_URL, build_catalog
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
from .semantic_checker import SUPPORTED_PROVIDERS, check_semantic, get_open_rubric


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
        for f in data.get("findings", []):
            print(f"  - [{f['severity'].upper()}] {f['file']}:{f['line']} ({f['code']}): {f['message']}")

    elif kind == "check lean-kernel":
        checks = data.get("checks", {})
        print(f"  Repo:          {data.get('repo_dir')}")
        print(f"  Tier Reached:  Tier {data.get('tier_reached', 0)}")
        print(f"  Commit SHA:    {data.get('commit_sha') or '<none>'}")
        print(f"  Toolchain:     {data.get('toolchain') or '<none>'}")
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
        print(f"  Output:        {data.get('output')}")
        errs = data.get("schema_errors") or []
        print(f"  Schema Valid:  {'yes' if not errs else f'no ({len(errs)} issues)'}")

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
            print(f"  ~ updated:     {p} (removed VeriCrate managed block)")

    elif kind == "build-catalog":
        if data.get("ok"):
            c = data.get("counts", {})
            print(
                f"  Built:         total={c.get('total')} (registry={c.get('registry')}, "
                f"library={c.get('library')})"
            )
            print(f"  Output Dir:    {data.get('out_dir')}")
        else:
            print(json.dumps(data.get("errors", []), indent=2, ensure_ascii=False))


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="vericrate",
        description="VeriCrate — Verification CLI (5 check modes), 5-target AI agent pack manager, and catalog builder.",
    )
    parser.add_argument("--version", action="version", version=f"vericrate {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    # `vericrate check ...`
    p_check = sub.add_parser("check", help="Run verification diagnostics (pack, citations, lean, lean-kernel, semantic)")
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
    p_lk.add_argument("--skip-comparator", action="store_true", help="Skip Challenge/Solution comparator")
    p_lk.add_argument("--timeout", type=int, default=600, help="Per-command timeout in seconds (default 600)")
    p_lk.add_argument("--receipt-out", type=Path, help="Write Tier 2 JSON receipt to file (for OIDC attestation)")
    p_lk.add_argument("--json", action="store_true", help="Emit JSON receipt to stdout")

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
    p_init = sub.add_parser("init", help="Generate starter vericrate.json from a dir or GitHub URL")
    p_init.add_argument("target", help="Local directory path or GitHub repository URL")
    p_init.add_argument("--output", type=Path, help="Explicit output path for vericrate.json")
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
        help="Remote VeriCrate catalog.json URL (default: env VERICRATE_CATALOG_URL or https://vericrate.pages.dev/catalog.json)",
    )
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
        help="Remote VeriCrate catalog.json URL (default: env VERICRATE_CATALOG_URL or https://vericrate.pages.dev/catalog.json)",
    )
    p_list.add_argument("--json", action="store_true", help="Emit JSON output")

    # `vericrate info`
    p_info = sub.add_parser("info", help="Show summary, permissions, tier, SHA-256, and install command for a slug")
    p_info.add_argument("slug", help="VeriCrate item slug")
    p_info.add_argument("--source", type=Path, help="Optional local catalog.json file or VeriCrate repo root")
    p_info.add_argument(
        "--catalog-url",
        help="Remote VeriCrate catalog.json URL (default: env VERICRATE_CATALOG_URL or https://vericrate.pages.dev/catalog.json)",
    )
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
        default="https://vericrate.pages.dev",
        help="Public base URL for llms.txt, sitemap.xml, and receipts",
    )
    p_build.add_argument(
        "--gate-url",
        default=DEFAULT_GATE_URL,
        help="License Gate base URL recorded in catalog.json and .well-known/vericrate.json",
    )
    p_build.add_argument("--json", action="store_true", help="Emit JSON output")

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
                result = check_lean_repo(args.repo_dir)
                _print_result(result, args.json, "check lean")
                return 0 if result["ok"] else 1

            if args.check_kind == "lean-kernel":
                result = check_lean_kernel(
                    args.repo_dir,
                    target_theorems=args.theorems,
                    lake_build_targets=args.lake_targets,
                    use_lean4checker=not args.skip_lean4checker,
                    use_comparator=not args.skip_comparator,
                    timeout_sec=args.timeout,
                )
                if args.receipt_out:
                    _write_receipt_file(args.receipt_out, result)
                _print_result(result, args.json, "check lean-kernel")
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
            result = init_manifest(args.target, output_path=args.output, force=args.force)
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
                gate_url=args.gate_url,
            )
            _print_result(result, args.json, "add")
            return 0 if result["ok"] else 1

        elif args.command == "list":
            result = list_catalog_items(
                kind=args.kind,
                query=args.query,
                source_root=args.source,
                catalog_url=args.catalog_url,
            )
            _print_result(result, args.json, "list")
            return 0 if result["ok"] else 1

        elif args.command == "info":
            result = get_item_info(
                args.slug,
                source_root=args.source,
                catalog_url=args.catalog_url,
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
            result = build_catalog(
                args.root,
                out_dir=args.out,
                extra_packs_dirs=args.extra_packs_dirs,
                base_url=args.base_url,
                gate_url=args.gate_url,
            )
            _print_result(result, args.json, "build-catalog")
            return 0 if result["ok"] else 1

    except Exception as exc:
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"[VeriCrate ERROR] {exc}", file=sys.stderr)
        return 1

    return 0
