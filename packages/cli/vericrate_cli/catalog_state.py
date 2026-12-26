"""Monotonic catalog sequence tracking and local anti-rollback state (`.vericrate/catalog-state.json`).

Pure Python 3.11+ stdlib leaf module with zero circular dependencies.
Persists per-scope verified Ed25519 catalog high-water marks atomically with
canonical `state_sha256` integrity verification, symlink/NTFS-junction guards,
and pre-replace monotonic re-checks to prevent rollback and equivocation attacks.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import json
import os
import posixpath
import re
import secrets
import stat
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, NoReturn
from urllib.parse import unquote, urlparse

from . import ENGINE_VERSION
from .hashing import _is_link_or_junction

CATALOG_STATE_REL_PATH = ".vericrate/catalog-state.json"
CATALOG_STATE_TYPE = "vericrate-catalog-state"
MAX_CATALOG_SEQ = (1 << 53) - 1
OFFICIAL_CANONICAL_SCOPE = "https://vericrate.dev/catalog.json"
OFFICIAL_CATALOG_SCOPES: frozenset[str] = frozenset(
    {"https://vericrate.dev/catalog.json", "https://vericrate.pages.dev/catalog.json"}
)

SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
KEY_ID_HEX_RE = re.compile(r"^[0-9a-f]{16}$")


class CatalogRollbackError(ValueError):
    """Fail-closed anti-rollback, equivocation, or unsigned-downgrade violation."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


class CatalogStateError(ValueError):
    """Fail-closed catalog-state integrity, schema, or symlink violation with typed error code."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code


def _no_dup_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON object key {k!r} (fail-closed)")
        out[k] = v
    return out


def loads_strict_json(raw: str) -> Any:
    """Parse JSON strictly rejecting duplicate object keys at any nesting depth."""
    return json.loads(raw, object_pairs_hook=_no_dup_pairs_hook)


def _const_time_str_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def compute_state_sha256(scopes: dict[str, Any]) -> str:
    """Compute canonical SHA-256 integrity hash over the `scopes` mapping."""
    return hashlib.sha256(_canonical_json_bytes(scopes)).hexdigest()


def validate_catalog_seq(value: Any, *, field_name: str = "catalog_seq") -> int:
    """Validate an opt-in positive monotonic catalog sequence integer (`1 <= v <= 2^53 - 1`)."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 1 or value > MAX_CATALOG_SEQ:
        raise ValueError(f"Invalid {field_name} {value!r}: expected positive integer in 1..{MAX_CATALOG_SEQ}")
    return value


def parse_min_catalog_seq(value: Any, *, env_raw: str | None = None) -> int | None:
    """Resolve explicit `--min-catalog-seq` or `VERICRATE_MIN_CATALOG_SEQ` fail-closed."""
    if value is not None:
        return validate_catalog_seq(value, field_name="min_catalog_seq")
    raw = env_raw if env_raw is not None else os.environ.get("VERICRATE_MIN_CATALOG_SEQ")
    if raw is None or not str(raw).strip():
        return None
    cleaned = str(raw).strip()
    if not re.fullmatch(r"[0-9]+", cleaned):
        raise ValueError(f"Invalid VERICRATE_MIN_CATALOG_SEQ {raw!r}: expected positive integer in 1..{MAX_CATALOG_SEQ}")
    return validate_catalog_seq(int(cleaned), field_name="VERICRATE_MIN_CATALOG_SEQ")


def parse_utc_timestamp(raw: Any, *, field_name: str = "timestamp") -> datetime:
    """Parse a timezone-aware ISO-8601 timestamp into UTC `datetime` (rejects naive/malformed values)."""
    if not isinstance(raw, str):
        raise ValueError(f"Invalid {field_name}: expected ISO-8601 string, got {type(raw).__name__}")
    cleaned = raw.strip()
    if not cleaned or ("T" not in cleaned and "t" not in cleaned and " " not in cleaned):
        raise ValueError(f"Invalid {field_name} {raw!r}: expected timezone-aware ISO-8601 date-time")
    if cleaned[-1] in ("Z", "z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError as exc:
        raise ValueError(f"Malformed ISO-8601 {field_name} {raw!r}: {exc}") from exc
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError(f"Naive (missing timezone) ISO-8601 {field_name} rejected (fail-closed): {raw!r}")
    return dt.astimezone(timezone.utc)


def normalize_catalog_scope(origin_or_path: str | Path) -> str:
    """Normalize a remote catalog URL or local catalog path into a canonical anti-rollback scope key."""
    if isinstance(origin_or_path, str):
        stripped = origin_or_path.strip()
        if stripped.lower().startswith(("http://", "https://")):
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in stripped):
                raise ValueError(f"Unsafe control character in catalog URL: {origin_or_path!r}")
            parsed = urlparse(stripped)
            scheme = (parsed.scheme or "").lower()
            host = (parsed.hostname or "").lower().rstrip(".")
            if scheme not in ("http", "https") or not host:
                raise ValueError(f"Invalid catalog URL for scope normalization: {origin_or_path!r}")
            port = parsed.port
            default_port = 443 if scheme == "https" else 80
            host_fmt = f"[{host}]" if ":" in host else host
            netloc = host_fmt if (port is None or port == default_port) else f"{host_fmt}:{port}"
            raw_p = unquote(parsed.path or "/", errors="strict")
            if "\\" in raw_p or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_p):
                raise ValueError(f"Unsafe control character or backslash in catalog URL path: {origin_or_path!r}")
            norm_p = posixpath.normpath(re.sub(r"/+", "/", raw_p))
            if not norm_p.startswith("/"):
                norm_p = "/" + norm_p
            if raw_p.endswith("/") and not norm_p.endswith("/"):
                norm_p += "/"
            normalized_url = f"{scheme}://{netloc}{norm_p}"
            return OFFICIAL_CANONICAL_SCOPE if normalized_url in OFFICIAL_CATALOG_SCOPES else normalized_url

    raw_path = Path(origin_or_path)
    if raw_path.is_dir() or (not raw_path.exists() and raw_path.suffix.lower() != ".json"):
        target = raw_path / "catalog.json"
    else:
        target = raw_path
    resolved = target.resolve()
    norm_str = os.path.normcase(str(resolved)) if os.name == "nt" else str(resolved)
    return "local:" + norm_str.replace("\\", "/")


def resolve_catalog_state_path(*, dest_dir: Path | None = None, state_path: Path | str | None = None) -> Path | None:
    """Resolve effective catalog-state path from explicit flag, env var, or workspace `.vericrate/`."""
    if state_path is not None and str(state_path).strip():
        return Path(state_path)
    env_path = os.environ.get("VERICRATE_CATALOG_STATE_PATH")
    if env_path and env_path.strip():
        return Path(env_path.strip())
    return dest_dir.resolve() / ".vericrate" / "catalog-state.json" if dest_dir is not None else None


def guard_path_no_symlink_ancestors(
    target: Path, *, label: str = "file", base_dir: Path | None = None,
    is_link_fn: Callable[[Path], bool] | None = None, error_code: str | None = None,
) -> None:
    """Fail closed if `target` or any ancestor directory is a symlink or NTFS junction."""
    check = is_link_fn or _is_link_or_junction

    def _fail(msg: str) -> NoReturn:
        raise CatalogStateError(error_code, msg) if error_code is not None else ValueError(msg)

    darwin_sys = {"/var", "/tmp", "/etc"} if sys.platform == "darwin" else set()

    def _walk_up(start: Path, msg_prefix: str) -> None:
        cur = start
        while True:
            if str(cur) not in darwin_sys and check(cur):
                _fail(f"{msg_prefix}: {cur}")
            if cur == cur.parent:
                break
            cur = cur.parent

    if check(target):
        _fail(f"Refusing symlink or junction for {label}: {target}")
    if base_dir is not None:
        _walk_up(base_dir, "Refusing symlink or junction workspace root")
        if not base_dir.is_absolute():
            _walk_up(Path.cwd() / base_dir, "Refusing symlink or junction workspace root")
        base_resolved = base_dir.resolve()
        try:
            rel = target.relative_to(base_resolved)
        except ValueError:
            rel = None
        if rel is not None:
            cur = base_resolved
            for part in rel.parts[:-1]:
                cur = cur / part
                if check(cur):
                    _fail(f"Refusing to traverse symlink or junction directory: {cur}")
            return
    _walk_up(target.parent, f"Refusing symlink or junction in {label} path")
    if not target.is_absolute():
        _walk_up((Path.cwd() / target).parent, f"Refusing symlink or junction in {label} path")


def _guard_state_path(state_path: Path, *, base_dir: Path | None = None) -> None:
    guard_path_no_symlink_ancestors(
        state_path, label="catalog state file", base_dir=base_dir,
        is_link_fn=_is_link_or_junction, error_code="symlink_detected",
    )


def _validate_scope_record(scope: str, rec: Any) -> dict[str, Any]:
    if not isinstance(scope, str) or not scope.strip():
        raise ValueError("Catalog state contains invalid empty scope key")
    if not isinstance(rec, dict):
        raise ValueError(f"Catalog state entry for {scope!r} must be a JSON object")

    last_seq = rec.get("last_seq")
    if last_seq is not None:
        last_seq = validate_catalog_seq(last_seq, field_name=f"scopes[{scope!r}].last_seq")

    last_sha = rec.get("last_catalog_sha256")
    if not isinstance(last_sha, str) or not SHA256_HEX_RE.fullmatch(last_sha):
        raise ValueError(f"Catalog state entry for {scope!r} has invalid last_catalog_sha256")

    last_gen = rec.get("last_generated_at")
    if not isinstance(last_gen, str):
        raise ValueError(f"Catalog state entry for {scope!r} has invalid last_generated_at")
    if last_gen:
        parse_utc_timestamp(last_gen, field_name=f"scopes[{scope!r}].last_generated_at")

    last_signed = rec.get("last_signed_at")
    if last_signed is not None:
        if not isinstance(last_signed, str) or not last_signed:
            raise ValueError(f"Catalog state entry for {scope!r} has invalid last_signed_at")
        parse_utc_timestamp(last_signed, field_name=f"scopes[{scope!r}].last_signed_at")

    last_kid = rec.get("last_key_id")
    if last_kid is not None:
        if not isinstance(last_kid, str) or not KEY_ID_HEX_RE.fullmatch(last_kid):
            raise ValueError(f"Catalog state entry for {scope!r} has invalid last_key_id")

    sig_ver = rec.get("last_signature_verified")
    if not isinstance(sig_ver, bool):
        raise ValueError(f"Catalog state entry for {scope!r} has non-boolean last_signature_verified")
    if last_seq is not None and not sig_ver:
        raise ValueError(f"Catalog state entry for {scope!r} records last_seq without last_signature_verified=true")
    if sig_ver and (last_signed is None or last_kid is None):
        raise ValueError(f"Catalog state entry for {scope!r} missing last_signed_at or last_key_id")

    updated_at = rec.get("updated_at")
    if not isinstance(updated_at, str) or not updated_at:
        raise ValueError(f"Catalog state entry for {scope!r} missing updated_at")
    parse_utc_timestamp(updated_at, field_name=f"scopes[{scope!r}].updated_at")
    return dict(rec)


def load_catalog_state(state_path: Path, *, base_dir: Path | None = None) -> tuple[dict[str, dict[str, Any]], bool]:
    """Fail-closed loader for `.vericrate/catalog-state.json`. Treats ONLY non-symlink FileNotFoundError as empty."""
    _guard_state_path(state_path, base_dir=base_dir)
    try:
        st = os.lstat(state_path)
    except FileNotFoundError:
        return {}, False
    except OSError as exc:
        raise CatalogStateError("catalog_state_invalid", f"Unable to inspect catalog state file {state_path}: {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise CatalogStateError("symlink_detected", f"Catalog state path is a symlink: {state_path}")
    if not stat.S_ISREG(st.st_mode):
        raise CatalogStateError("catalog_state_invalid", f"Catalog state path is not a regular file: {state_path}")
    try:
        doc = loads_strict_json(state_path.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        raise CatalogStateError("catalog_state_invalid", f"Catalog state file {state_path} is corrupted JSON: {exc}") from exc
    if (
        not isinstance(doc, dict)
        or doc.get("schema_version") != "1.0"
        or doc.get("state_type") != CATALOG_STATE_TYPE
        or not isinstance(doc.get("scopes"), dict)
    ):
        raise CatalogStateError("catalog_state_invalid", f"Catalog state file {state_path} has malformed schema")

    scopes_raw: dict[str, Any] = doc["scopes"]
    declared_sha = doc.get("state_sha256")
    if (
        not isinstance(declared_sha, str)
        or not SHA256_HEX_RE.fullmatch(declared_sha)
        or not _const_time_str_eq(declared_sha, compute_state_sha256(scopes_raw))
    ):
        raise CatalogStateError("catalog_state_tampered", f"Catalog state file {state_path} failed state_sha256 integrity verification")

    try:
        return {k: _validate_scope_record(k, v) for k, v in sorted(scopes_raw.items())}, True
    except ValueError as exc:
        raise CatalogStateError("catalog_state_invalid", str(exc)) from exc


def extract_receipt_scope_floor(dest: Path, scope: str) -> tuple[int | None, bool, dict[int, str]]:
    """Return `(max_seq, sig_verified_seen, sha_by_seq)` for `scope` from `.vericrate/receipt.json`."""
    from . import receipt_store as _receipt_store

    dest_resolved = dest.resolve()
    receipt_path = dest_resolved / ".vericrate" / "receipt.json"
    if _is_link_or_junction(receipt_path) or _is_link_or_junction(receipt_path.parent):
        raise ValueError(f"Refusing symlink or junction for install receipt: {receipt_path}")
    try:
        os.lstat(receipt_path)
    except FileNotFoundError:
        return None, False, {}

    installs = _receipt_store.validate_existing_receipt(dest_resolved)
    max_seq: int | None = None
    sig_verified_seen = False
    sha_by_seq: dict[int, str] = {}
    for entry in installs:
        raw_scope = entry.get("catalog_scope") or entry.get("catalog_url")
        if not isinstance(raw_scope, str) or not raw_scope.strip():
            continue
        try:
            if raw_scope.startswith("local:"):
                entry_scope = ("local:" + os.path.normcase(raw_scope[6:]).replace("\\", "/")) if os.name == "nt" else raw_scope
            else:
                entry_scope = normalize_catalog_scope(raw_scope)
        except ValueError:
            continue
        if entry_scope != scope:
            continue
        if entry.get("catalog_signature_verified") is True:
            sig_verified_seen = True
        if "catalog_seq" in entry:
            seq_val = validate_catalog_seq(entry["catalog_seq"], field_name="receipt.catalog_seq")
            if max_seq is None or seq_val > max_seq:
                max_seq = seq_val
            c_sha = entry.get("catalog_sha256")
            if isinstance(c_sha, str) and SHA256_HEX_RE.fullmatch(c_sha):
                sha_by_seq[seq_val] = c_sha
    return max_seq, sig_verified_seen, sha_by_seq


def _evaluate_rollback_transition(
    *,
    scope: str,
    prev: dict[str, Any] | None,
    receipt_max_seq: int | None,
    receipt_sig_verified: bool,
    receipt_sha_by_seq: dict[int, str],
    new_sha256: str,
    new_seq: int | None,
    new_generated_at: str,
    new_signed_at: str | None,
    new_key_id: str | None,
    signature_verified: bool,
    min_catalog_seq: int | None = None,
) -> dict[str, Any]:
    if not isinstance(new_sha256, str) or not SHA256_HEX_RE.fullmatch(new_sha256):
        raise ValueError(f"Invalid catalog SHA-256 digest: {new_sha256!r}")
    if new_seq is not None:
        new_seq = validate_catalog_seq(new_seq)
    if min_catalog_seq is not None:
        min_catalog_seq = validate_catalog_seq(min_catalog_seq, field_name="min_catalog_seq")

    new_signed_dt: datetime | None = None
    if signature_verified:
        new_signed_dt = parse_utc_timestamp(new_signed_at, field_name="signed_at")
        if not isinstance(new_key_id, str) or not KEY_ID_HEX_RE.fullmatch(new_key_id):
            raise ValueError(f"Invalid verified catalog key_id: {new_key_id!r}")

    new_gen_dt: datetime | None = None
    if new_generated_at and (signature_verified or prev is not None or min_catalog_seq is not None or receipt_sig_verified):
        new_gen_dt = parse_utc_timestamp(new_generated_at, field_name="generated_at")

    prev_state_seq: int | None = prev["last_seq"] if prev is not None else None
    seq_candidates = [s for s in (prev_state_seq, receipt_max_seq) if s is not None]
    effective_prev_seq: int | None = max(seq_candidates) if seq_candidates else None
    prev_sig_verified = bool(
        (prev is not None and prev.get("last_signature_verified") is True)
        or receipt_sig_verified
        or (effective_prev_seq is not None and effective_prev_seq >= 1)
    )

    if min_catalog_seq is not None:
        if not signature_verified:
            raise CatalogRollbackError(
                "catalog_downgrade_unsigned",
                f"--min-catalog-seq={min_catalog_seq} requires verified Ed25519 signature (--catalog-pubkey) for {scope!r}",
            )
        if new_seq is None or new_seq < min_catalog_seq:
            raise CatalogRollbackError(
                "catalog_rollback_detected",
                f"Catalog sequence {new_seq!r} for {scope!r} is below required --min-catalog-seq={min_catalog_seq}",
            )

    if prev_sig_verified and not signature_verified:
        raise CatalogRollbackError(
            "catalog_downgrade_unsigned",
            f"Refusing unsigned catalog for {scope!r}: workspace previously verified a signed catalog (pass --catalog-pubkey)",
        )

    if prev is None and effective_prev_seq is None:
        return {
            "ok": True,
            "scope": scope,
            "prev_seq": None,
            "new_seq": new_seq,
            "receipt_floor_seq": receipt_max_seq,
            "needs_update": bool(signature_verified),
        }

    if effective_prev_seq is not None:
        if new_seq is None:
            raise CatalogRollbackError(
                "catalog_rollback_detected",
                f"Strip-sequence downgrade detected for {scope!r}: previous catalog_seq={effective_prev_seq}, incoming omits catalog_seq",
            )
        if new_seq < effective_prev_seq:
            raise CatalogRollbackError(
                "catalog_rollback_detected",
                f"Catalog rollback detected for {scope!r}: incoming catalog_seq={new_seq} < previous floor {effective_prev_seq}",
            )
        if new_seq == effective_prev_seq:
            if prev is not None and prev_state_seq == effective_prev_seq:
                if not _const_time_str_eq(new_sha256, prev["last_catalog_sha256"]) or not _const_time_str_eq(
                    new_generated_at, prev["last_generated_at"]
                ):
                    raise CatalogRollbackError(
                        "catalog_equivocation_detected",
                        f"Catalog equivocation detected for {scope!r} at catalog_seq={new_seq}: digest or generated_at mismatch",
                    )
                prev_signed_dt = parse_utc_timestamp(prev["last_signed_at"], field_name="last_signed_at")
                assert new_signed_dt is not None
                if new_signed_dt < prev_signed_dt:
                    raise CatalogRollbackError(
                        "catalog_rollback_detected",
                        f"Catalog signed_at rollback for {scope!r} at catalog_seq={new_seq}: {new_signed_at!r} < {prev['last_signed_at']!r}",
                    )
                needs_update = (new_signed_dt > prev_signed_dt) or (new_key_id != prev.get("last_key_id"))
            else:
                receipt_sha = receipt_sha_by_seq.get(effective_prev_seq)
                if receipt_sha is not None and not _const_time_str_eq(new_sha256, receipt_sha):
                    raise CatalogRollbackError(
                        "catalog_equivocation_detected",
                        f"Catalog equivocation detected for {scope!r} at catalog_seq={new_seq}: digest differs from workspace receipt",
                    )
                needs_update = True
            return {
                "ok": True,
                "scope": scope,
                "prev_seq": effective_prev_seq,
                "new_seq": new_seq,
                "receipt_floor_seq": receipt_max_seq,
                "needs_update": needs_update,
            }

        if prev is not None and new_generated_at and prev.get("last_generated_at"):
            prev_gen_dt = parse_utc_timestamp(prev["last_generated_at"], field_name="last_generated_at")
            assert new_gen_dt is not None
            if new_gen_dt < prev_gen_dt:
                raise CatalogRollbackError(
                    "catalog_rollback_detected",
                    f"Catalog generated_at moved backward for {scope!r} ({new_generated_at!r} < {prev['last_generated_at']!r})",
                )
        return {
            "ok": True,
            "scope": scope,
            "prev_seq": effective_prev_seq,
            "new_seq": new_seq,
            "receipt_floor_seq": receipt_max_seq,
            "needs_update": True,
        }

    # Prior verified signed catalog had no catalog_seq (legacy unsequenced state)
    needs_update = True
    if prev is not None:
        prev_gen_str = prev.get("last_generated_at") or ""
        if prev_gen_str:
            prev_gen_dt = parse_utc_timestamp(prev_gen_str, field_name="last_generated_at")
            if not new_generated_at or new_gen_dt is None or new_gen_dt < prev_gen_dt:
                raise CatalogRollbackError(
                    "catalog_rollback_detected",
                    f"Catalog generated_at missing or moved backward for {scope!r} ({new_generated_at!r} vs {prev_gen_str!r})",
                )
        if new_seq is None and prev.get("last_signed_at") and new_signed_dt is not None:
            prev_signed_dt = parse_utc_timestamp(prev["last_signed_at"], field_name="last_signed_at")
            if new_signed_dt < prev_signed_dt:
                raise CatalogRollbackError(
                    "catalog_rollback_detected",
                    f"Catalog signed_at moved backward for {scope!r} ({new_signed_at!r} < {prev['last_signed_at']!r})",
                )
        if new_seq is None:
            needs_update = not (
                _const_time_str_eq(new_sha256, prev["last_catalog_sha256"])
                and _const_time_str_eq(new_generated_at, prev_gen_str)
                and prev.get("last_signed_at") == new_signed_at
                and prev.get("last_key_id") == new_key_id
            )

    return {
        "ok": True,
        "scope": scope,
        "prev_seq": None,
        "new_seq": new_seq,
        "receipt_floor_seq": receipt_max_seq,
        "needs_update": needs_update,
    }


def check_catalog_rollback(
    *, scope: str, catalog_sha256: str, catalog_seq: int | None, generated_at: str,
    signed_at: str | None, key_id: str | None, signature_verified: bool,
    state_path: Path | None = None, base_dir: Path | None = None,
    receipt_dest: Path | None = None, min_catalog_seq: int | None = None,
) -> dict[str, Any]:
    """Phase 1 read-only rollback check (never mutates disk; safe for `dry_run=True` and read-only CLI)."""
    scopes = load_catalog_state(state_path, base_dir=base_dir)[0] if state_path is not None else {}
    r_seq, r_sig, r_shas = extract_receipt_scope_floor(receipt_dest, scope) if receipt_dest is not None else (None, False, {})
    return _evaluate_rollback_transition(
        scope=scope, prev=scopes.get(scope), receipt_max_seq=r_seq, receipt_sig_verified=r_sig,
        receipt_sha_by_seq=r_shas, new_sha256=catalog_sha256, new_seq=catalog_seq,
        new_generated_at=generated_at, new_signed_at=signed_at, new_key_id=key_id,
        signature_verified=signature_verified, min_catalog_seq=min_catalog_seq,
    )


def _write_state_temp(state_path: Path, doc: dict[str, Any]) -> Path:
    payload = (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    tmp_path = state_path.parent / f".catalog-state.{os.getpid()}.{secrets.token_hex(6)}.tmp"
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd: int | None = None
    try:
        fd = os.open(str(tmp_path), flags, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fd = None
            fh.write(payload)
            fh.flush()
        if os.name != "nt":
            with contextlib.suppress(OSError):
                os.chmod(tmp_path, 0o600)
        return tmp_path
    except Exception:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)
        with contextlib.suppress(OSError):
            tmp_path.unlink(missing_ok=True)
        raise


def record_catalog_state(
    state_path: Path, *, scope: str, catalog_sha256: str, catalog_seq: int | None,
    generated_at: str, signed_at: str | None, key_id: str | None, signature_verified: bool,
    base_dir: Path | None = None, receipt_dest: Path | None = None, min_catalog_seq: int | None = None,
) -> Path:
    """Phase 2 atomic state update for verified Ed25519 catalog signatures with pre-replace monotonic re-check."""
    if not signature_verified:
        raise ValueError("Refusing to persist catalog state from an unsigned catalog fetch")

    _guard_state_path(state_path, base_dir=base_dir)
    state_path.parent.mkdir(parents=True, exist_ok=True)
    _guard_state_path(state_path, base_dir=base_dir)

    r_seq, r_sig, r_shas = extract_receipt_scope_floor(receipt_dest, scope) if receipt_dest is not None else (None, False, {})
    eval_common = dict(
        scope=scope, receipt_max_seq=r_seq, receipt_sig_verified=r_sig, receipt_sha_by_seq=r_shas,
        new_sha256=catalog_sha256, new_seq=catalog_seq, new_generated_at=generated_at,
        new_signed_at=signed_at, new_key_id=key_id, signature_verified=True, min_catalog_seq=min_catalog_seq,
    )

    for _attempt in range(3):
        current_scopes, existed = load_catalog_state(state_path, base_dir=base_dir)
        decision = _evaluate_rollback_transition(prev=current_scopes.get(scope), **eval_common)
        if not decision["needs_update"] and existed:
            return state_path.resolve()

        now_iso = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        updated_scopes = dict(current_scopes)
        updated_scopes[scope] = {
            "last_seq": catalog_seq,
            "last_catalog_sha256": catalog_sha256,
            "last_generated_at": generated_at,
            "last_signed_at": signed_at,
            "last_key_id": key_id,
            "last_signature_verified": True,
            "updated_at": now_iso,
        }
        sorted_scopes = dict(sorted(updated_scopes.items()))
        doc = {
            "schema_version": "1.0",
            "state_type": CATALOG_STATE_TYPE,
            "engine_version": ENGINE_VERSION,
            "updated_at": now_iso,
            "scopes": sorted_scopes,
            "state_sha256": compute_state_sha256(sorted_scopes),
        }

        tmp_path = _write_state_temp(state_path, doc)
        try:
            latest_scopes, latest_existed = load_catalog_state(state_path, base_dir=base_dir)
            if latest_scopes != current_scopes:
                _evaluate_rollback_transition(prev=latest_scopes.get(scope), **eval_common)
                tmp_path.unlink(missing_ok=True)
                continue
            if not decision["needs_update"] and latest_existed:
                tmp_path.unlink(missing_ok=True)
                return state_path.resolve()
            if _is_link_or_junction(state_path):
                raise CatalogStateError("symlink_detected", f"Refusing to overwrite symlink or junction catalog state: {state_path}")
            os.replace(tmp_path, state_path)
            return state_path.resolve()
        except Exception:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)
            raise

    raise CatalogRollbackError(
        "catalog_state_race",
        f"Concurrent modification prevented monotonic catalog state update for {scope!r}",
    )


def check_catalog_meta_rollback(
    meta: dict[str, Any] | None, *, state_path: Path | None = None, base_dir: Path | None = None,
    receipt_dest: Path | None = None, min_catalog_seq: int | None = None,
) -> dict[str, Any] | None:
    """Phase 1 read-only rollback check over a `verify_catalog_bytes` metadata dict."""
    if not meta or not meta.get("catalog_sha256") or not meta.get("catalog_scope"):
        return None
    if state_path is None and receipt_dest is None and min_catalog_seq is None:
        return None
    return check_catalog_rollback(
        scope=meta["catalog_scope"], catalog_sha256=meta["catalog_sha256"],
        catalog_seq=meta.get("catalog_seq"), generated_at=str(meta.get("generated_at") or ""),
        signed_at=meta.get("signed_at"), key_id=meta.get("key_id"),
        signature_verified=bool(meta.get("signature_verified")), state_path=state_path,
        base_dir=base_dir, receipt_dest=receipt_dest, min_catalog_seq=min_catalog_seq,
    )


def guard_unsigned_local_scopes(
    scopes: list[str], *, state_path: Path | None = None, base_dir: Path | None = None,
    receipt_dest: Path | None = None, min_catalog_seq: int | None = None,
) -> None:
    """Fail closed if an unsigned local install targets a scope previously verified as signed."""
    if not scopes or (state_path is None and receipt_dest is None and min_catalog_seq is None):
        return
    if min_catalog_seq is not None:
        raise CatalogRollbackError(
            "catalog_downgrade_unsigned",
            f"--min-catalog-seq={min_catalog_seq} requires verified Ed25519 signature (--catalog-pubkey)",
        )
    loaded = load_catalog_state(state_path, base_dir=base_dir)[0] if state_path is not None else {}
    for scope in scopes:
        prev = loaded.get(scope)
        r_seq, r_sig, _ = extract_receipt_scope_floor(receipt_dest, scope) if receipt_dest is not None else (None, False, {})
        if (prev is not None and (prev.get("last_signature_verified") is True or prev.get("last_seq") is not None)) or r_sig or r_seq is not None:
            raise CatalogRollbackError(
                "catalog_downgrade_unsigned",
                f"Refusing unsigned local install for {scope!r}: workspace previously verified a signed catalog (pass --catalog-pubkey)",
            )


def persist_catalog_meta_state(
    meta: dict[str, Any] | None, *, state_path: Path | None = None, base_dir: Path | None = None,
    receipt_dest: Path | None = None, min_catalog_seq: int | None = None,
) -> Path | None:
    """Phase 2 atomic persistence over a verified signed `verify_catalog_bytes` metadata dict."""
    if not meta or not meta.get("signature_verified") or state_path is None:
        return None
    return record_catalog_state(
        state_path, scope=meta["catalog_scope"], catalog_sha256=meta["catalog_sha256"],
        catalog_seq=meta.get("catalog_seq"), generated_at=str(meta.get("generated_at") or ""),
        signed_at=meta.get("signed_at"), key_id=meta.get("key_id"), signature_verified=True,
        base_dir=base_dir, receipt_dest=receipt_dest, min_catalog_seq=min_catalog_seq,
    )
