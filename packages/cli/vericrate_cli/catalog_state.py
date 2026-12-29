"""Monotonic catalog sequence tracking and local anti-rollback state (`catalog-state.json`).

Pure Python 3.11+ stdlib leaf module with zero circular dependencies.
Persists per-scope verified Ed25519 catalog high-water marks atomically outside
the project worktree (Windows `%LOCALAPPDATA%\\vericrate\\catalog-state.json`,
POSIX `$XDG_STATE_HOME/vericrate/catalog-state.json` or
`~/.local/state/vericrate/catalog-state.json`), with strict max-merge migration
from legacy `<dest>/.vericrate/catalog-state.json`, future-timestamp skew caps,
symlink/NTFS-junction guards, and pre-replace monotonic re-checks.

Threat-model boundary for `state_sha256`: `state_sha256` is an integrity digest
that detects accidental corruption, truncation, or malformed edits — NOT a
tamper-proof MAC/authenticity guarantee against an attacker with local write
permission to the user-writable state file (who can also recompute
`state_sha256`). When defense against a local-write attacker is required,
enforce an out-of-band floor (`--min-catalog-seq` / `VERICRATE_MIN_CATALOG_SEQ`)
or store state in a separately privileged path (`--catalog-state` /
`VERICRATE_CATALOG_STATE_PATH`).
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import hmac
import ipaddress
import json
import math
import os
import posixpath
import re
import secrets
import stat
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any, Callable, Iterator, NamedTuple, NoReturn
from urllib.parse import unquote, urlsplit

from . import ENGINE_VERSION
from .hashing import _is_link_or_junction

CATALOG_STATE_REL_PATH = ".vericrate/catalog-state.json"
CATALOG_STATE_TYPE = "vericrate-catalog-state"
MAX_CATALOG_SEQ = (1 << 53) - 1
DEFAULT_MAX_FUTURE_SKEW_SECONDS = 300
OFFICIAL_CANONICAL_SCOPE = "https://vericrate.dev/catalog.json"
OFFICIAL_CATALOG_SCOPES: frozenset[str] = frozenset(
    {"https://vericrate.dev/catalog.json", "https://vericrate.pages.dev/catalog.json"}
)

SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
KEY_ID_HEX_RE = re.compile(r"^[0-9a-f]{16}$")
WS_SCOPE_PREFIX_RE = re.compile(r"^ws:[0-9a-f]{16}\|(.+)$")


class CatalogRollbackError(ValueError):
    """Fail-closed anti-rollback, equivocation, future-clock, or unsigned-downgrade violation."""

    def __init__(self, code: str, message: str, *, stderr_emitted: bool = False) -> None:
        super().__init__(message)
        self.code = code
        self.stderr_emitted = stderr_emitted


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


def _reject_json_constant(token: str) -> NoReturn:
    raise ValueError(f"Non-standard JSON constant {token!r} rejected (fail-closed)")


def loads_strict_json(raw: str) -> Any:
    """Parse JSON strictly rejecting duplicate object keys and NaN/Infinity constants at any nesting depth."""
    return json.loads(raw, object_pairs_hook=_no_dup_pairs_hook, parse_constant=_reject_json_constant)


def _const_time_str_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a.encode("utf-8"), b.encode("utf-8"))


def _canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(
        obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False
    ).encode("utf-8")


def compute_state_sha256(scopes: dict[str, Any]) -> str:
    """Compute canonical SHA-256 integrity digest over `scopes` (accidental-corruption detection only).

    Security boundary: `state_sha256` detects accidental corruption, truncation, or malformed
    edits; it is NOT tamper-proof authenticity/MAC against an attacker with local write access
    to the user-writable state file (who can recompute `state_sha256`). Use out-of-band
    `--min-catalog-seq` / `VERICRATE_MIN_CATALOG_SEQ` or privilege-separated `--catalog-state`
    / `VERICRATE_CATALOG_STATE_PATH` when local-write defense is required.
    """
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


def _parse_iso_aware_datetime(raw: Any, *, field_name: str = "timestamp") -> datetime:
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
    return dt


def parse_utc_timestamp(raw: Any, *, field_name: str = "timestamp") -> datetime:
    """Parse a timezone-aware ISO-8601 timestamp into UTC `datetime` (rejects naive/malformed/out-of-range values)."""
    dt = _parse_iso_aware_datetime(raw, field_name=field_name)
    try:
        return dt.astimezone(timezone.utc)
    except OverflowError as exc:
        raise ValueError(f"Out-of-range ISO-8601 {field_name} {raw!r}: {exc}") from exc


def check_catalog_timestamp_skew(
    *,
    signed_at: str | None,
    generated_at: str | None,
    signature_verified: bool,
    now_utc: datetime | None = None,
    max_future_skew_seconds: int = DEFAULT_MAX_FUTURE_SKEW_SECONDS,
) -> None:
    """Fail closed if a verified signed catalog's `signed_at` or `generated_at` exceeds local UTC + skew cap.

    Emits a single `"clock is ahead"` diagnostic line to `sys.stderr` (preserving `--json` stdout purity)
    and raises `CatalogRollbackError("catalog_timestamp_future", ..., stderr_emitted=True)`.
    """
    if not signature_verified:
        return
    if (
        isinstance(max_future_skew_seconds, bool)
        or not isinstance(max_future_skew_seconds, (int, float))
        or not math.isfinite(max_future_skew_seconds)
        or max_future_skew_seconds < 0
    ):
        raise ValueError(f"Invalid max_future_skew_seconds: {max_future_skew_seconds!r}")
    if now_utc is None:
        now = datetime.now(timezone.utc)
    else:
        if now_utc.tzinfo is None or now_utc.utcoffset() is None:
            raise ValueError("Naive now_utc rejected (fail-closed): expected timezone-aware datetime")
        try:
            now = now_utc.astimezone(timezone.utc)
        except OverflowError as exc:
            raise ValueError(f"Out-of-range now_utc {now_utc!r}: {exc}") from exc

    try:
        max_allowed = now + timedelta(seconds=max_future_skew_seconds)
    except OverflowError as exc:
        raise ValueError(f"Out-of-range max_future_skew_seconds {max_future_skew_seconds!r}: {exc}") from exc

    def _check_field(raw_val: Any, field_name: str) -> tuple[str, str, int] | None:
        dt = _parse_iso_aware_datetime(raw_val, field_name=field_name)
        try:
            utc_dt = dt.astimezone(timezone.utc)
        except OverflowError as exc:
            offset = dt.utcoffset()
            if offset is not None and offset < timedelta(0) and dt.year == datetime.max.year:
                delta_sec = math.ceil((dt.replace(tzinfo=timezone.utc) - now - offset).total_seconds())
                return (field_name, str(raw_val), delta_sec)
            raise ValueError(f"Out-of-range ISO-8601 {field_name} {raw_val!r}: {exc}") from exc
        if utc_dt > max_allowed:
            return (field_name, str(raw_val), math.ceil((utc_dt - now).total_seconds()))
        return None

    violations: list[tuple[str, str, int]] = []
    signed_violation = _check_field(signed_at, "signed_at")
    if signed_violation is not None:
        violations.append(signed_violation)
    if generated_at is not None and generated_at != "":
        gen_violation = _check_field(generated_at, "generated_at")
        if gen_violation is not None:
            violations.append(gen_violation)

    if violations:
        details = ", ".join(f"{name}={val!r} (+{delta}s)" for name, val, delta in violations)
        msg = (
            f"Catalog timestamp rejected: clock is ahead of local UTC time by more than "
            f"{int(max_future_skew_seconds)}s ({details}; local now={now.strftime('%Y-%m-%dT%H:%M:%SZ')})"
        )
        print(f"[VeriCrate ERROR] {msg}", file=sys.stderr)
        raise CatalogRollbackError("catalog_timestamp_future", msg, stderr_emitted=True)


def _is_loopback_host(host: str) -> bool:
    h = host.strip().lower().rstrip(".")
    if h.startswith("[") and h.endswith("]"):
        h = h[1:-1]
    if h == "localhost" or h.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
            return ip.ipv4_mapped.is_loopback
        return ip.is_loopback
    except ValueError:
        return False


def _normalize_workspace_dir_str(workspace_dir: Path) -> str:
    resolved = workspace_dir.resolve()
    norm_str = os.path.normcase(str(resolved)) if os.name == "nt" else str(resolved)
    return norm_str.replace("\\", "/")


def _workspace_scope_prefix(workspace_dir: Path) -> str:
    digest = hashlib.sha256(_normalize_workspace_dir_str(workspace_dir).encode("utf-8")).hexdigest()[:16]
    return f"ws:{digest}|"


def _strip_workspace_scope_prefix(scope: str) -> str | None:
    m = WS_SCOPE_PREFIX_RE.fullmatch(scope)
    return m.group(1) if m else None


def normalize_catalog_scope(origin_or_path: str | Path, *, workspace_dir: Path | None = None) -> str:
    """Normalize a remote catalog URL, `ws:` loopback scope, or local catalog path into a canonical anti-rollback scope key."""
    if isinstance(origin_or_path, str):
        stripped = origin_or_path.strip()
        if stripped.lower().startswith("ws:"):
            inner = _strip_workspace_scope_prefix(stripped)
            if inner is None or not inner.lower().startswith(("http://", "https://")):
                raise ValueError(f"Invalid workspace-scoped catalog key: {origin_or_path!r}")
            norm_inner = normalize_catalog_scope(inner)
            parsed_inner = urlsplit(norm_inner)
            if not _is_loopback_host(parsed_inner.hostname or ""):
                raise ValueError(f"Workspace-scoped catalog key requires loopback host: {origin_or_path!r}")
            return f"{stripped[: len(stripped) - len(inner)]}{norm_inner}"
        if stripped.lower().startswith("local:"):
            if not stripped.startswith("local:"):
                raise ValueError(f"Invalid local catalog scope prefix (must be lowercase 'local:'): {origin_or_path!r}")
            inner_local = stripped[len("local:"):]
            if (
                not inner_local
                or inner_local != inner_local.lstrip()
                or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in inner_local)
            ):
                raise ValueError(f"Invalid local catalog scope key: {origin_or_path!r}")
            norm_local = os.path.normcase(inner_local) if os.name == "nt" else inner_local
            slashed = norm_local.replace("\\", "/")
            drive_m = re.match(r"^([a-zA-Z]:)(/.*)$", slashed)
            if drive_m:
                rest = posixpath.normpath(re.sub(r"/+", "/", drive_m.group(2)))
                if not rest.startswith("/"):
                    rest = "/" + rest
                return "local:" + drive_m.group(1) + rest
            unc_m = re.match(r"^//([^/]+/[^/]+)(/.*)?$", slashed)
            if unc_m:
                tail = posixpath.normpath(re.sub(r"/+", "/", unc_m.group(2) or "/"))
                if not tail.startswith("/"):
                    tail = "/" + tail
                return "local://" + unc_m.group(1) + ("" if tail == "/" else tail)
            if slashed.startswith("/"):
                rest = posixpath.normpath(re.sub(r"/+", "/", slashed))
                if not rest.startswith("/"):
                    rest = "/" + rest
                return "local:" + rest
            raise ValueError(f"Invalid local catalog scope key (must be an absolute path): {origin_or_path!r}")
        if stripped.lower().startswith(("http://", "https://")):
            if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in stripped):
                raise ValueError(f"Unsafe control character in catalog URL: {origin_or_path!r}")
            parsed = urlsplit(stripped)
            if "\\" in parsed.netloc:
                raise ValueError(f"Unsafe backslash in catalog URL netloc: {origin_or_path!r}")
            scheme = (parsed.scheme or "").lower()
            host = (parsed.hostname or "").lower().rstrip(".")
            if scheme not in ("http", "https") or not host:
                raise ValueError(f"Invalid catalog URL for scope normalization: {origin_or_path!r}")
            try:
                host = ipaddress.ip_address(host).compressed
            except ValueError:
                pass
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
            if normalized_url in OFFICIAL_CATALOG_SCOPES:
                return OFFICIAL_CANONICAL_SCOPE
            if workspace_dir is not None and _is_loopback_host(host):
                return f"{_workspace_scope_prefix(workspace_dir)}{normalized_url}"
            return normalized_url

    raw_path = Path(origin_or_path)
    if raw_path.is_dir() or (not raw_path.exists() and raw_path.suffix.lower() != ".json"):
        target = raw_path / "catalog.json"
    else:
        target = raw_path
    resolved = target.resolve()
    norm_str = os.path.normcase(str(resolved)) if os.name == "nt" else str(resolved)
    return "local:" + norm_str.replace("\\", "/")


class WorkspaceStateContext(NamedTuple):
    """Resolved workspace anti-rollback state paths, base-dir guards, and loopback scoping."""

    state_path: Path | None
    state_base_dir: Path | None
    legacy_state_path: Path | None
    legacy_base_dir: Path | None
    scope_workspace_dir: Path | None


def _is_windows_platform() -> bool:
    return os.name == "nt"


def resolve_default_user_catalog_state_path() -> Path:
    """Resolve the default out-of-worktree user-level `catalog-state.json` path."""
    if _is_windows_platform():
        raw = (os.environ.get("LOCALAPPDATA") or "").strip()
        if raw and not any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw) and PureWindowsPath(raw).is_absolute():
            return Path(raw) / "vericrate" / "catalog-state.json"
        return Path.home() / "AppData" / "Local" / "vericrate" / "catalog-state.json"

    raw = (os.environ.get("XDG_STATE_HOME") or "").strip()
    if raw and not any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw) and PurePosixPath(raw).is_absolute():
        return Path(raw) / "vericrate" / "catalog-state.json"
    return Path.home() / ".local" / "state" / "vericrate" / "catalog-state.json"


def resolve_legacy_workspace_state_path(dest_dir: Path) -> Path:
    """Return the legacy workspace-local `<dest>/.vericrate/catalog-state.json` path."""
    return dest_dir.resolve() / ".vericrate" / "catalog-state.json"


def resolve_catalog_state_path(*, dest_dir: Path | None = None, state_path: Path | str | None = None) -> Path | None:
    """Resolve effective catalog-state path: explicit override, env var, or out-of-worktree user state (None if stateless)."""
    if state_path is not None and str(state_path).strip():
        return Path(state_path)
    env_path = os.environ.get("VERICRATE_CATALOG_STATE_PATH")
    if env_path and env_path.strip():
        return Path(env_path.strip())
    return resolve_default_user_catalog_state_path() if dest_dir is not None else None


def resolve_workspace_state_context(
    dest_dir: Path | None = None,
    state_path: Path | str | None = None,
) -> WorkspaceStateContext:
    """Resolve unified `(state_path, state_base_dir, legacy_state_path, legacy_base_dir, scope_workspace_dir)`."""
    if state_path is not None and str(state_path).strip():
        return WorkspaceStateContext(Path(state_path), None, None, None, None)
    env_path = os.environ.get("VERICRATE_CATALOG_STATE_PATH")
    if env_path and env_path.strip():
        return WorkspaceStateContext(Path(env_path.strip()), None, None, None, None)
    if dest_dir is None:
        return WorkspaceStateContext(None, None, None, None, None)
    dest_resolved = dest_dir.resolve()
    return WorkspaceStateContext(
        state_path=resolve_default_user_catalog_state_path(),
        state_base_dir=None,
        legacy_state_path=dest_resolved / ".vericrate" / "catalog-state.json",
        legacy_base_dir=dest_dir,
        scope_workspace_dir=dest_resolved,
    )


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
        _walk_up(Path.cwd() / target, f"Refusing symlink or junction in {label} path")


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
    """Fail-closed loader for `catalog-state.json`. Treats ONLY non-symlink FileNotFoundError as empty.

    Note: `state_sha256` verifies accidental corruption/truncation/malformed edits; it is not a
    MAC against a local-write attacker (use `--min-catalog-seq` or privilege-separated `--catalog-state`).
    """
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
    raw_text: str = ""
    for read_attempt in range(5):
        try:
            raw_text = state_path.read_text(encoding="utf-8-sig")
            break
        except PermissionError as exc:
            if not _is_windows_platform() or read_attempt == 4:
                raise CatalogStateError(
                    "catalog_state_invalid", f"Unable to read catalog state file {state_path}: {exc}"
                ) from exc
            time.sleep(0.01 * (read_attempt + 1))
        except Exception as exc:
            raise CatalogStateError(
                "catalog_state_invalid", f"Catalog state file {state_path} is unreadable: {exc}"
            ) from exc
    try:
        doc = loads_strict_json(raw_text)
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


def _merge_scope_records(
    scope: str,
    user_rec: dict[str, Any] | None,
    legacy_rec: dict[str, Any] | None,
) -> dict[str, Any] | None:
    """Strict max-merge of a user-state scope record and a legacy workspace-state scope record.

    Truth table:
    - Either absent -> return copy of the present record (or None).
    - Both sequenced (`last_seq >= 1`): higher `last_seq` wins; equal `last_seq` checks equivocation
      (`last_catalog_sha256` and `last_generated_at` MUST match fail-closed) then higher `last_signed_at` wins.
    - Mixed sequenced vs unsequenced: sequenced record strictly dominates (one-way `catalog_seq` ratchet).
    - Both unsequenced: verified signed dominates unsigned; then higher UTC `last_generated_at` (non-empty > empty);
      then higher UTC `last_signed_at`; exact tie preserves `user_rec`.
    """
    if user_rec is None and legacy_rec is None:
        return None
    if user_rec is None:
        return dict(legacy_rec)
    if legacy_rec is None:
        return dict(user_rec)

    seq_a = user_rec.get("last_seq")
    seq_b = legacy_rec.get("last_seq")

    if seq_a is not None and seq_b is not None:
        if seq_a > seq_b:
            return dict(user_rec)
        if seq_b > seq_a:
            return dict(legacy_rec)
        if not _const_time_str_eq(user_rec["last_catalog_sha256"], legacy_rec["last_catalog_sha256"]) or not _const_time_str_eq(
            user_rec["last_generated_at"], legacy_rec["last_generated_at"]
        ):
            raise CatalogRollbackError(
                "catalog_equivocation_detected",
                f"Conflicting catalog state records for {scope!r} at catalog_seq={seq_a}: "
                "digest or generated_at mismatch between user state and legacy workspace state",
            )
        sa = parse_utc_timestamp(user_rec["last_signed_at"], field_name="last_signed_at")
        sb = parse_utc_timestamp(legacy_rec["last_signed_at"], field_name="last_signed_at")
        return dict(legacy_rec) if sb > sa else dict(user_rec)

    if seq_a is not None:
        return dict(user_rec)
    if seq_b is not None:
        return dict(legacy_rec)

    sig_a = bool(user_rec.get("last_signature_verified"))
    sig_b = bool(legacy_rec.get("last_signature_verified"))
    if sig_a and not sig_b:
        return dict(user_rec)
    if sig_b and not sig_a:
        return dict(legacy_rec)

    gen_a_str = user_rec.get("last_generated_at") or ""
    gen_b_str = legacy_rec.get("last_generated_at") or ""
    gen_a = parse_utc_timestamp(gen_a_str, field_name="last_generated_at") if gen_a_str else None
    gen_b = parse_utc_timestamp(gen_b_str, field_name="last_generated_at") if gen_b_str else None
    if gen_a is not None and gen_b is None:
        return dict(user_rec)
    if gen_b is not None and gen_a is None:
        return dict(legacy_rec)
    if gen_a is not None and gen_b is not None:
        if gen_a > gen_b:
            return dict(user_rec)
        if gen_b > gen_a:
            return dict(legacy_rec)

    sa_str = user_rec.get("last_signed_at")
    sb_str = legacy_rec.get("last_signed_at")
    sa_dt = parse_utc_timestamp(sa_str, field_name="last_signed_at") if sa_str else None
    sb_dt = parse_utc_timestamp(sb_str, field_name="last_signed_at") if sb_str else None
    if sa_dt is not None and sb_dt is None:
        return dict(user_rec)
    if sb_dt is not None and sa_dt is None:
        return dict(legacy_rec)
    if sa_dt is not None and sb_dt is not None and sb_dt > sa_dt:
        return dict(legacy_rec)
    return dict(user_rec)


def _normalize_stored_scope_key(k: str) -> str | None:
    stripped = k.strip()
    if stripped.lower().startswith(("ws:", "local:", "http://", "https://")):
        try:
            return normalize_catalog_scope(stripped)
        except ValueError:
            return None
    return None


def _lookup_merged_scope(
    scope: str,
    user_scopes: dict[str, dict[str, Any]],
    legacy_scopes: dict[str, dict[str, Any]],
) -> dict[str, Any] | None:
    norm_scope = _normalize_stored_scope_key(scope) or scope
    user_rec = user_scopes.get(scope)
    for k, rec in user_scopes.items():
        if k == scope:
            continue
        norm_k = _normalize_stored_scope_key(k)
        # Never match bare loopback keys against `ws:` in user_scopes (preserves workspace isolation).
        if norm_k is not None and norm_k == norm_scope:
            user_rec = _merge_scope_records(scope, user_rec, rec)

    legacy_rec = legacy_scopes.get(scope)
    bare_loopback = _strip_workspace_scope_prefix(norm_scope)
    if bare_loopback is not None:
        legacy_bare = legacy_scopes.get(bare_loopback)
        legacy_rec = _merge_scope_records(scope, legacy_rec, legacy_bare)
    for k, rec in legacy_scopes.items():
        if k == scope or k == bare_loopback:
            continue
        norm_k = _normalize_stored_scope_key(k)
        if norm_k is not None and (norm_k == norm_scope or (bare_loopback is not None and norm_k == bare_loopback)):
            legacy_rec = _merge_scope_records(scope, legacy_rec, rec)
    return _merge_scope_records(scope, user_rec, legacy_rec)


def _extract_entry_raw_scope(entry: dict[str, Any]) -> str | None:
    for field in ("catalog_scope", "catalog_url"):
        val = entry.get(field)
        if isinstance(val, str) and val.strip():
            return val.strip()
    return None


def validate_merged_workspace_states(
    user_scopes: dict[str, dict[str, Any]],
    legacy_scopes: dict[str, dict[str, Any]],
    *,
    scope_workspace_dir: Path | None = None,
) -> None:
    """Fail closed on intra-file alias or cross-file same-seq equivocation across user and legacy state."""
    if not user_scopes and not legacy_scopes:
        return
    checked_user: set[str] = set()
    for raw_key in user_scopes:
        norm_u = _normalize_stored_scope_key(raw_key) or raw_key
        if norm_u in checked_user:
            continue
        checked_user.add(norm_u)
        _lookup_merged_scope(norm_u, user_scopes, {})

    if not legacy_scopes:
        return
    checked_legacy: set[str] = set()
    for raw_key in legacy_scopes:
        candidates: list[str] = []
        stripped = raw_key.strip()
        if stripped.lower().startswith(("ws:", "http://", "https://")):
            try:
                norm_ws = normalize_catalog_scope(stripped, workspace_dir=scope_workspace_dir)
                candidates.append(norm_ws)
                if not (scope_workspace_dir is not None and norm_ws.startswith("ws:")):
                    norm_bare = normalize_catalog_scope(stripped)
                    if norm_bare not in candidates:
                        candidates.append(norm_bare)
            except ValueError:
                candidates.append(raw_key)
        elif stripped.startswith("local:"):
            try:
                candidates.append(normalize_catalog_scope(stripped))
            except ValueError:
                candidates.append(raw_key)
        else:
            candidates.append(raw_key)
        for cand in candidates:
            if cand in checked_legacy:
                continue
            checked_legacy.add(cand)
            _lookup_merged_scope(cand, user_scopes, legacy_scopes)


def validate_receipt_state_consistency(
    dest: Path,
    installs: list[Any],
    user_scopes: dict[str, dict[str, Any]],
    legacy_scopes: dict[str, dict[str, Any]],
    *,
    scope_workspace_dir: Path | None = None,
) -> None:
    """Fail closed on intra-receipt or receipt-vs-state same-seq equivocation during offline drift verification."""
    dest_resolved = dest.resolve()
    dest_ws_prefix = _workspace_scope_prefix(dest_resolved)
    seen_by_scope_seq: dict[tuple[str, int], str] = {}
    for entry in installs:
        if not isinstance(entry, dict) or "catalog_seq" not in entry:
            continue
        try:
            seq_val = validate_catalog_seq(entry["catalog_seq"], field_name="receipt.catalog_seq")
        except ValueError:
            continue
        c_sha = entry.get("catalog_sha256")
        if not isinstance(c_sha, str) or not SHA256_HEX_RE.fullmatch(c_sha):
            continue
        raw_scope = _extract_entry_raw_scope(entry)
        if raw_scope is None:
            continue
        try:
            if raw_scope.lower().startswith("ws:"):
                norm_ws = normalize_catalog_scope(raw_scope)
                norm_inner = _strip_workspace_scope_prefix(norm_ws)
                if (
                    scope_workspace_dir is None
                    and norm_inner is not None
                    and norm_ws[: len(norm_ws) - len(norm_inner)] == dest_ws_prefix
                ):
                    lookup_scope = norm_inner
                else:
                    lookup_scope = norm_ws
            elif raw_scope.lower().startswith("local:"):
                lookup_scope = normalize_catalog_scope(raw_scope)
            else:
                lookup_scope = normalize_catalog_scope(raw_scope, workspace_dir=scope_workspace_dir)
        except ValueError:
            continue
        key = (lookup_scope, seq_val)
        prev_rec_sha = seen_by_scope_seq.get(key)
        if prev_rec_sha is not None and not _const_time_str_eq(prev_rec_sha, c_sha):
            raise CatalogRollbackError(
                "catalog_equivocation_detected",
                f"Conflicting receipt entries for {lookup_scope!r} at catalog_seq={seq_val}: "
                f"catalog_sha256 mismatch ({prev_rec_sha[:16]}... vs {c_sha[:16]}...)",
            )
        seen_by_scope_seq[key] = c_sha
        merged_state = _lookup_merged_scope(lookup_scope, user_scopes, legacy_scopes)
        if (
            merged_state is not None
            and merged_state.get("last_seq") == seq_val
            and not _const_time_str_eq(merged_state["last_catalog_sha256"], c_sha)
        ):
            raise CatalogRollbackError(
                "catalog_equivocation_detected",
                f"Catalog equivocation detected for {lookup_scope!r} at catalog_seq={seq_val}: "
                "receipt digest differs from persisted catalog state",
            )


def extract_receipt_scope_floor(dest: Path, scope: str) -> tuple[int | None, bool, dict[int, str]]:
    """Return `(max_seq, sig_verified_seen, sha_by_seq)` for `scope` from `.vericrate/receipt.json`."""
    from . import receipt_store as _receipt_store

    guard_path_no_symlink_ancestors(
        Path(dest), label="workspace root", is_link_fn=_is_link_or_junction, error_code="symlink_detected"
    )
    dest_resolved = Path(dest).resolve()
    receipt_path = dest_resolved / ".vericrate" / "receipt.json"
    if _is_link_or_junction(receipt_path) or _is_link_or_junction(receipt_path.parent):
        raise ValueError(f"Refusing symlink or junction for install receipt: {receipt_path}")
    try:
        os.lstat(receipt_path)
    except FileNotFoundError:
        return None, False, {}

    installs = _receipt_store.validate_existing_receipt(dest_resolved)
    dest_ws_prefix = _workspace_scope_prefix(dest_resolved)
    norm_target_scope = _normalize_stored_scope_key(scope) or scope
    max_seq: int | None = None
    sig_verified_seen = False
    sha_by_seq: dict[int, str] = {}
    for entry in installs:
        raw_scope = _extract_entry_raw_scope(entry)
        if raw_scope is None:
            continue
        matched = False
        try:
            if raw_scope.lower().startswith("ws:"):
                entry_ws = normalize_catalog_scope(raw_scope)
                norm_inner = _strip_workspace_scope_prefix(entry_ws)
                if norm_inner is not None:
                    ws_prefix = entry_ws[: len(entry_ws) - len(norm_inner)]
                    if entry_ws == norm_target_scope or (ws_prefix == dest_ws_prefix and norm_inner == norm_target_scope):
                        matched = True
            elif raw_scope.lower().startswith("local:"):
                entry_scope = normalize_catalog_scope(raw_scope)
                matched = entry_scope == norm_target_scope
            else:
                bare_scope = normalize_catalog_scope(raw_scope)
                if bare_scope == norm_target_scope:
                    matched = True
                elif norm_target_scope.startswith("ws:"):
                    matched = normalize_catalog_scope(raw_scope, workspace_dir=dest_resolved) == norm_target_scope
        except ValueError:
            continue
        if not matched:
            continue
        if entry.get("catalog_signature_verified") is True:
            sig_verified_seen = True
        if "catalog_seq" in entry:
            seq_val = validate_catalog_seq(entry["catalog_seq"], field_name="receipt.catalog_seq")
            if max_seq is None or seq_val > max_seq:
                max_seq = seq_val
            c_sha = entry.get("catalog_sha256")
            if isinstance(c_sha, str) and SHA256_HEX_RE.fullmatch(c_sha):
                prev_sha = sha_by_seq.get(seq_val)
                if prev_sha is not None and not _const_time_str_eq(prev_sha, c_sha):
                    raise CatalogRollbackError(
                        "catalog_equivocation_detected",
                        f"Conflicting receipt entries for {scope!r} at catalog_seq={seq_val}: "
                        f"catalog_sha256 mismatch ({prev_sha[:16]}... vs {c_sha[:16]}...)",
                    )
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
        if not isinstance(new_key_id, str) or not KEY_ID_HEX_RE.fullmatch(new_key_id):
            raise ValueError(f"Invalid verified catalog key_id: {new_key_id!r}")
        check_catalog_timestamp_skew(
            signed_at=new_signed_at,
            generated_at=new_generated_at,
            signature_verified=True,
        )
        new_signed_dt = parse_utc_timestamp(new_signed_at, field_name="signed_at")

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
            f"Refusing unsigned catalog for {scope!r}: previously verified a signed catalog "
            "(pass --catalog-pubkey, or isolate with --catalog-state / VERICRATE_CATALOG_STATE_PATH)",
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
        if prev is not None and prev_state_seq is not None:
            prev_receipt_sha = receipt_sha_by_seq.get(prev_state_seq)
            if prev_receipt_sha is not None and not _const_time_str_eq(prev["last_catalog_sha256"], prev_receipt_sha):
                raise CatalogRollbackError(
                    "catalog_equivocation_detected",
                    f"Catalog equivocation detected for {scope!r} at catalog_seq={prev_state_seq}: "
                    "state digest differs from workspace receipt",
                )
        if new_seq == effective_prev_seq:
            receipt_sha = receipt_sha_by_seq.get(effective_prev_seq)
            if receipt_sha is not None and not _const_time_str_eq(new_sha256, receipt_sha):
                raise CatalogRollbackError(
                    "catalog_equivocation_detected",
                    f"Catalog equivocation detected for {scope!r} at catalog_seq={new_seq}: digest differs from workspace receipt",
                )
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
                if prev is not None and new_generated_at and prev.get("last_generated_at"):
                    prev_gen_dt = parse_utc_timestamp(prev["last_generated_at"], field_name="last_generated_at")
                    assert new_gen_dt is not None
                    if new_gen_dt < prev_gen_dt:
                        raise CatalogRollbackError(
                            "catalog_rollback_detected",
                            f"Catalog generated_at moved backward for {scope!r} ({new_generated_at!r} < {prev['last_generated_at']!r})",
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
    legacy_state_path: Path | None = None, legacy_base_dir: Path | None = None,
    receipt_dest: Path | None = None, min_catalog_seq: int | None = None,
) -> dict[str, Any]:
    """Phase 1 read-only rollback check (never mutates disk; safe for `dry_run=True` and read-only CLI)."""
    user_scopes = load_catalog_state(state_path, base_dir=base_dir)[0] if state_path is not None else {}
    legacy_scopes = (
        load_catalog_state(legacy_state_path, base_dir=legacy_base_dir)[0] if legacy_state_path is not None else {}
    )
    prev = _lookup_merged_scope(scope, user_scopes, legacy_scopes)
    r_seq, r_sig, r_shas = extract_receipt_scope_floor(receipt_dest, scope) if receipt_dest is not None else (None, False, {})
    return _evaluate_rollback_transition(
        scope=scope, prev=prev, receipt_max_seq=r_seq, receipt_sig_verified=r_sig,
        receipt_sha_by_seq=r_shas, new_sha256=catalog_sha256, new_seq=catalog_seq,
        new_generated_at=generated_at, new_signed_at=signed_at, new_key_id=key_id,
        signature_verified=signature_verified, min_catalog_seq=min_catalog_seq,
    )


def _write_state_temp(state_path: Path, doc: dict[str, Any]) -> Path:
    payload = (json.dumps(doc, indent=2, ensure_ascii=False, allow_nan=False) + "\n").encode("utf-8")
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
            if os.name != "nt" and hasattr(os, "fchmod"):
                with contextlib.suppress(OSError):
                    os.fchmod(fh.fileno(), 0o600)
        if os.name != "nt" and not hasattr(os, "fchmod"):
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


@contextlib.contextmanager
def _catalog_state_lock(
    state_path: Path, *, base_dir: Path | None = None, timeout_sec: float = 10.0
) -> Iterator[None]:
    """Short-lived stdlib cross-process advisory lock on sibling `.catalog-state.lock`."""
    lock_path = state_path.parent / ".catalog-state.lock"
    _guard_state_path(lock_path, base_dir=base_dir)
    flags = os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0)
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd: int | None = None
    locked = False
    try:
        try:
            fd = os.open(str(lock_path), flags, 0o600)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, getattr(errno, "EMLINK", -1)) or _is_link_or_junction(lock_path):
                raise CatalogStateError(
                    "symlink_detected", f"Refusing symlink or junction catalog state lock: {lock_path}"
                ) from exc
            raise
        if _is_link_or_junction(lock_path):
            raise CatalogStateError(
                "symlink_detected", f"Refusing symlink or junction catalog state lock: {lock_path}"
            )
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise CatalogStateError(
                "catalog_state_invalid", f"Catalog state lock path is not a regular file: {lock_path}"
            )
        if os.name != "nt":
            with contextlib.suppress(OSError):
                if hasattr(os, "fchmod"):
                    os.fchmod(fd, 0o600)
                else:
                    os.chmod(lock_path, 0o600)

        deadline = time.monotonic() + timeout_sec
        if os.name == "nt":
            import msvcrt

            while True:
                try:
                    os.lseek(fd, 0, os.SEEK_SET)
                    msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                    locked = True
                    break
                except OSError as exc:
                    if exc.errno not in (errno.EACCES, errno.EDEADLK, errno.EAGAIN):
                        raise
                    if time.monotonic() >= deadline:
                        raise CatalogRollbackError(
                            "catalog_state_race",
                            f"Timed out acquiring catalog state lock: {lock_path}",
                        ) from exc
                    time.sleep(0.02)
        else:
            import fcntl

            while True:
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                    locked = True
                    break
                except OSError as exc:
                    if exc.errno == errno.EINTR:
                        continue
                    if exc.errno not in (errno.EACCES, errno.EAGAIN, getattr(errno, "EWOULDBLOCK", errno.EAGAIN)):
                        raise
                    if time.monotonic() >= deadline:
                        raise CatalogRollbackError(
                            "catalog_state_race",
                            f"Timed out acquiring catalog state lock: {lock_path}",
                        ) from exc
                    time.sleep(0.02)
        yield
    finally:
        if fd is not None:
            if locked:
                if os.name == "nt":
                    import msvcrt

                    with contextlib.suppress(OSError):
                        os.lseek(fd, 0, os.SEEK_SET)
                        msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
                else:
                    import fcntl

                    with contextlib.suppress(OSError):
                        fcntl.flock(fd, fcntl.LOCK_UN)
            with contextlib.suppress(OSError):
                os.close(fd)


def record_catalog_state(
    state_path: Path, *, scope: str, catalog_sha256: str, catalog_seq: int | None,
    generated_at: str, signed_at: str | None, key_id: str | None, signature_verified: bool,
    base_dir: Path | None = None, legacy_state_path: Path | None = None,
    legacy_base_dir: Path | None = None, receipt_dest: Path | None = None,
    min_catalog_seq: int | None = None,
) -> Path:
    """Phase 2 atomic state update for verified Ed25519 catalog signatures with pre-replace monotonic re-check.

    Writes exclusively to `state_path` (never mutates `legacy_state_path`). `state_sha256` is
    computed over canonical `scopes` JSON for accidental-corruption detection only.
    """
    if not signature_verified:
        raise ValueError("Refusing to persist catalog state from an unsigned catalog fetch")

    _guard_state_path(state_path, base_dir=base_dir)
    legacy_scopes = (
        load_catalog_state(legacy_state_path, base_dir=legacy_base_dir)[0] if legacy_state_path is not None else {}
    )
    r_seq, r_sig, r_shas = extract_receipt_scope_floor(receipt_dest, scope) if receipt_dest is not None else (None, False, {})
    eval_common = dict(
        scope=scope, receipt_max_seq=r_seq, receipt_sig_verified=r_sig, receipt_sha_by_seq=r_shas,
        new_sha256=catalog_sha256, new_seq=catalog_seq, new_generated_at=generated_at,
        new_signed_at=signed_at, new_key_id=key_id, signature_verified=True, min_catalog_seq=min_catalog_seq,
    )

    # Pre-write validation runs BEFORE creating directories or acquiring `.catalog-state.lock`,
    # so refused or no-op runs create zero directories and zero files on disk.
    init_scopes, init_existed = load_catalog_state(state_path, base_dir=base_dir)
    init_merged = _lookup_merged_scope(scope, init_scopes, legacy_scopes)
    init_decision = _evaluate_rollback_transition(prev=init_merged, **eval_common)
    if not init_decision["needs_update"] and init_existed and init_scopes.get(scope) == init_merged:
        return state_path.resolve()

    state_path.parent.mkdir(parents=True, exist_ok=True)
    _guard_state_path(state_path, base_dir=base_dir)

    with _catalog_state_lock(state_path, base_dir=base_dir):
        for _attempt in range(3):
            current_scopes, existed = load_catalog_state(state_path, base_dir=base_dir)
            user_prev = current_scopes.get(scope)
            merged_prev = _lookup_merged_scope(scope, current_scopes, legacy_scopes)
            decision = _evaluate_rollback_transition(prev=merged_prev, **eval_common)
            if not decision["needs_update"] and existed and user_prev == merged_prev:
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
                latest_scopes, _ = load_catalog_state(state_path, base_dir=base_dir)
                if latest_scopes != current_scopes:
                    latest_merged = _lookup_merged_scope(scope, latest_scopes, legacy_scopes)
                    _evaluate_rollback_transition(prev=latest_merged, **eval_common)
                    tmp_path.unlink(missing_ok=True)
                    continue
                if _is_link_or_junction(state_path):
                    raise CatalogStateError(
                        "symlink_detected", f"Refusing to overwrite symlink or junction catalog state: {state_path}"
                    )
                for rep_attempt in range(5):
                    try:
                        os.replace(tmp_path, state_path)
                        break
                    except PermissionError:
                        if not _is_windows_platform() or rep_attempt == 4:
                            raise
                        time.sleep(0.01 * (rep_attempt + 1))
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
    legacy_state_path: Path | None = None, legacy_base_dir: Path | None = None,
    receipt_dest: Path | None = None, min_catalog_seq: int | None = None,
) -> dict[str, Any] | None:
    """Phase 1 read-only rollback & future-clock check over a `verify_catalog_bytes` metadata dict."""
    if not meta:
        return None
    sig_verified = bool(meta.get("signature_verified"))
    if not meta.get("catalog_sha256") or not meta.get("catalog_scope"):
        if sig_verified:
            check_catalog_timestamp_skew(
                signed_at=meta.get("signed_at"),
                generated_at=str(meta.get("generated_at") or ""),
                signature_verified=True,
            )
        return None
    if state_path is None and legacy_state_path is None and receipt_dest is None and min_catalog_seq is None:
        if sig_verified:
            check_catalog_timestamp_skew(
                signed_at=meta.get("signed_at"),
                generated_at=str(meta.get("generated_at") or ""),
                signature_verified=True,
            )
        return None
    return check_catalog_rollback(
        scope=meta["catalog_scope"], catalog_sha256=meta["catalog_sha256"],
        catalog_seq=meta.get("catalog_seq"), generated_at=str(meta.get("generated_at") or ""),
        signed_at=meta.get("signed_at"), key_id=meta.get("key_id"),
        signature_verified=sig_verified, state_path=state_path,
        base_dir=base_dir, legacy_state_path=legacy_state_path,
        legacy_base_dir=legacy_base_dir, receipt_dest=receipt_dest,
        min_catalog_seq=min_catalog_seq,
    )


def guard_unsigned_local_scopes(
    scopes: list[str], *, state_path: Path | None = None, base_dir: Path | None = None,
    legacy_state_path: Path | None = None, legacy_base_dir: Path | None = None,
    receipt_dest: Path | None = None, min_catalog_seq: int | None = None,
) -> None:
    """Fail closed if an unsigned local install targets a scope previously verified as signed."""
    if not scopes or (state_path is None and legacy_state_path is None and receipt_dest is None and min_catalog_seq is None):
        return
    if min_catalog_seq is not None:
        raise CatalogRollbackError(
            "catalog_downgrade_unsigned",
            f"--min-catalog-seq={min_catalog_seq} requires verified Ed25519 signature (--catalog-pubkey)",
        )
    user_scopes = load_catalog_state(state_path, base_dir=base_dir)[0] if state_path is not None else {}
    legacy_scopes = (
        load_catalog_state(legacy_state_path, base_dir=legacy_base_dir)[0] if legacy_state_path is not None else {}
    )
    for scope in scopes:
        prev = _lookup_merged_scope(scope, user_scopes, legacy_scopes)
        r_seq, r_sig, _ = extract_receipt_scope_floor(receipt_dest, scope) if receipt_dest is not None else (None, False, {})
        if (prev is not None and (prev.get("last_signature_verified") is True or prev.get("last_seq") is not None)) or r_sig or r_seq is not None:
            raise CatalogRollbackError(
                "catalog_downgrade_unsigned",
                f"Refusing unsigned local install for {scope!r}: previously verified a signed catalog "
                "(pass --catalog-pubkey, or isolate with --catalog-state / VERICRATE_CATALOG_STATE_PATH)",
            )


def persist_catalog_meta_state(
    meta: dict[str, Any] | None, *, state_path: Path | None = None, base_dir: Path | None = None,
    legacy_state_path: Path | None = None, legacy_base_dir: Path | None = None,
    receipt_dest: Path | None = None, min_catalog_seq: int | None = None,
) -> Path | None:
    """Phase 2 atomic persistence over a verified signed `verify_catalog_bytes` metadata dict."""
    if not meta or not meta.get("signature_verified") or state_path is None:
        return None
    return record_catalog_state(
        state_path, scope=meta["catalog_scope"], catalog_sha256=meta["catalog_sha256"],
        catalog_seq=meta.get("catalog_seq"), generated_at=str(meta.get("generated_at") or ""),
        signed_at=meta.get("signed_at"), key_id=meta.get("key_id"), signature_verified=True,
        base_dir=base_dir, legacy_state_path=legacy_state_path,
        legacy_base_dir=legacy_base_dir, receipt_dest=receipt_dest,
        min_catalog_seq=min_catalog_seq,
    )
