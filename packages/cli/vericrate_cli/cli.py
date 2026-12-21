"""Command-line entry point for VeriCrate (`vericrate`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from . import ENGINE_VERSION, __version__
from .catalog_builder import build_catalog
from .citation_checker import check_citations
from .init_cmd import init_manifest
from .installer import SUPPORTED_TARGETS, install_pack
from .lean_checker import check_lean_repo
from .pack_checker import check_pack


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
        description="VeriCrate — 3-in-1 pre-flight diagnostics, 5-target installer, and catalog builder.",
    )
    parser.add_argument("--version", action="version", version=f"vericrate {__version__}")

    sub = parser.add_subparsers(dest="command", required=True)

    # `vericrate check ...`
    p_check = sub.add_parser("check", help="Run 3-in-1 pre-flight diagnostics")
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

    # `vericrate build-catalog`
    p_build = sub.add_parser("build-catalog", help="Validate registry + packs and build static web catalog")
    p_build.add_argument("--root", type=Path, default=Path.cwd(), help="VeriCrate repository root")
    p_build.add_argument("--out", type=Path, help="Output public directory")
    p_build.add_argument(
        "--base-url",
        default="https://vericrate.pages.dev",
        help="Public base URL for llms.txt, sitemap.xml, and receipts",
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
                    args.receipt_out.parent.mkdir(parents=True, exist_ok=True)
                    args.receipt_out.write_text(
                        json.dumps(result, indent=2, ensure_ascii=False) + "\n",
                        encoding="utf-8",
                    )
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

        elif args.command == "build-catalog":
            result = build_catalog(args.root, out_dir=args.out, base_url=args.base_url)
            _print_result(result, args.json, "build-catalog")
            return 0 if result["ok"] else 1

    except Exception as exc:
        if getattr(args, "json", False):
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"[VeriCrate ERROR] {exc}", file=sys.stderr)
        return 1

    return 0
