"""CLI helper commands for validating and re-sealing `/registry/<slug>.json` records."""

from __future__ import annotations

from pathlib import Path
from typing import Any

from . import ENGINE_VERSION
from .registry_record import (
    ERR_INVALID_RECORD,
    ERR_RECORD_SHA256_MISMATCH,
    RegistryRecordError,
    seal_registry_record_file,
)


def seal_registry_command(
    record_path: Path,
    *,
    schema_path: Path | None = None,
    dry_run: bool = False,
    check_only: bool = False,
) -> dict[str, Any]:
    """Validate and re-seal an existing `registry/<slug>.json` file via `seal_registry_record_file`.

    Returns a structured dictionary carrying `ok`, `engine_version`, and machine-readable
    `findings` (`[{"code": str, "message": str}, ...]`) so CLI callers can emit consistent
    human and `--json` diagnostics without leaking unhandled tracebacks.
    """
    if dry_run and check_only:
        raise ValueError("--dry-run and --check cannot be combined")

    path = Path(record_path)
    write_disk = not (dry_run or check_only)

    try:
        res = seal_registry_record_file(path, schema_path=schema_path, write=write_disk)
    except RegistryRecordError as exc:
        return {
            "ok": False,
            "path": str(path),
            "dry_run": dry_run,
            "check_only": check_only,
            "engine_version": ENGINE_VERSION,
            "error": str(exc),
            "findings": list(exc.findings),
        }
    except (OSError, ValueError) as exc:
        msg = str(exc)
        return {
            "ok": False,
            "path": str(path),
            "dry_run": dry_run,
            "check_only": check_only,
            "engine_version": ENGINE_VERSION,
            "error": msg,
            "findings": [{"code": ERR_INVALID_RECORD, "message": msg}],
        }

    if check_only and res["changed"]:
        msg = (
            f"bundle_sha256 ({res['previous_sha256']!r}) does not match canonical record digest "
            f"({res['bundle_sha256']}); run `vericrate registry seal {path}` to re-seal"
        )
        return {
            **res,
            "ok": False,
            "dry_run": False,
            "check_only": True,
            "engine_version": ENGINE_VERSION,
            "error": msg,
            "findings": [{"code": ERR_RECORD_SHA256_MISMATCH, "message": msg}],
        }

    return {
        **res,
        "dry_run": dry_run,
        "check_only": check_only,
        "engine_version": ENGINE_VERSION,
        "findings": [],
    }
