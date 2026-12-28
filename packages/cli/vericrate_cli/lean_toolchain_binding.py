"""Toolchain input snapshot, canonical SHA-256 binding, and post-build tamper/re-seal checks.

Guards `lean-toolchain`, `lakefile.toml`, `lakefile.lean`, and `lake-manifest.json`
fail-closed against symlinks, NTFS junctions, non-regular files, malformed JSON,
and unauthorized mutations during `lake build`. When `lake-manifest.json` was absent
before `lake build` (`manifest_locked == False`) and is newly created by `lake build`,
validates it strictly and re-seals `toolchain_binding` / `toolchain_sha256` before
kernel replay and receipt finalization.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import tomllib
from pathlib import Path
from typing import Any

from .lake_policy import LAKE_REQUIRE_HEAD_RE
from .lean_checker import strip_lean_comments_and_strings
from .lean_common import is_within_root
from .lean_comparator_structural import _has_linked_segment_within, _is_link_or_ntfs_junction

TOOLCHAIN_BINDING_FILES: tuple[str, ...] = (
    "lean-toolchain",
    "lakefile.toml",
    "lakefile.lean",
    "lake-manifest.json",
)
MAX_TOOLCHAIN_FILE_BYTES: int = 5 * 1024 * 1024  # 5 MiB


def _no_dup_pairs_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        if k in out:
            raise ValueError(f"Duplicate JSON object key {k!r} (fail-closed)")
        out[k] = v
    return out


def _reject_non_finite_json_constant(token: str) -> Any:
    raise ValueError(f"Non-finite JSON constant {token!r} is disallowed (fail-closed)")


def _hash_normalized_text(text: str) -> str:
    normalized = text.replace("\r\n", "\n").replace("\r", "\n")
    return hashlib.sha256(normalized.encode("utf-8")).hexdigest()


def _hash_normalized_text_file(path: Path) -> str:
    """Legacy helper: hash a regular non-linked UTF-8 text file with LF normalization (fail-closed)."""
    if _is_link_or_ntfs_junction(path):
        raise ValueError(f"Symlink or NTFS junction rejected for {path!s} (fail-closed)")
    st = os.lstat(path)
    if not stat.S_ISREG(st.st_mode):
        raise ValueError(f"Non-regular file rejected for {path!s} (fail-closed)")
    if st.st_size > MAX_TOOLCHAIN_FILE_BYTES:
        raise ValueError(f"File exceeds {MAX_TOOLCHAIN_FILE_BYTES} bytes: {path!s}")
    raw = path.read_bytes()
    if len(raw) > MAX_TOOLCHAIN_FILE_BYTES or b"\x00" in raw:
        raise ValueError(f"File exceeds size limit or contains NUL bytes: {path!s}")
    return _hash_normalized_text(raw.decode("utf-8-sig"))


def _err(code: str, fname: str, message: str) -> dict[str, Any]:
    return {
        "severity": "error",
        "code": code,
        "file": fname,
        "line": 1,
        "message": message,
    }


def _inspect_toolchain_file(
    fpath: Path,
    resolved_repo: Path,
    fname: str,
) -> tuple[str, bytes | None, str | None, dict[str, Any] | None]:
    """Validate and read a single toolchain/Lake file fail-closed.

    Returns `(state, raw_bytes, decoded_text, error_finding)` where `state` is
    `"absent"`, `"present"`, or `"error"`.
    """
    if not os.path.lexists(fpath):
        return "absent", None, None, None

    if (
        _is_link_or_ntfs_junction(fpath)
        or _has_linked_segment_within(fpath, resolved_repo)
        or not is_within_root(fpath, resolved_repo)
    ):
        return (
            "error",
            None,
            None,
            _err(
                "symlink_escape",
                fname,
                f"Symlink or junction {fname!r} is disallowed or resolves outside repository root (fail-closed)",
            ),
        )

    try:
        st = os.lstat(fpath)
    except OSError as exc:
        return "error", None, None, _err("toolchain_file_read_error", fname, f"Unable to stat {fname!r}: {exc}")

    if not stat.S_ISREG(st.st_mode):
        return (
            "error",
            None,
            None,
            _err("toolchain_file_not_regular", fname, f"{fname!r} must be a regular file (fail-closed)"),
        )

    if st.st_size > MAX_TOOLCHAIN_FILE_BYTES:
        return (
            "error",
            None,
            None,
            _err(
                "toolchain_file_read_error",
                fname,
                f"{fname!r} exceeds maximum allowed size ({st.st_size} > {MAX_TOOLCHAIN_FILE_BYTES} bytes)",
            ),
        )

    try:
        raw = fpath.read_bytes()
    except OSError as exc:
        return "error", None, None, _err("toolchain_file_read_error", fname, f"Unable to read {fname!r}: {exc}")

    if len(raw) > MAX_TOOLCHAIN_FILE_BYTES:
        return (
            "error",
            None,
            None,
            _err(
                "toolchain_file_read_error",
                fname,
                f"{fname!r} exceeds maximum allowed size ({len(raw)} > {MAX_TOOLCHAIN_FILE_BYTES} bytes)",
            ),
        )

    if b"\x00" in raw:
        return (
            "error",
            None,
            None,
            _err("toolchain_file_read_error", fname, f"{fname!r} contains NUL bytes (fail-closed)"),
        )

    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        return "error", None, None, _err("toolchain_file_read_error", fname, f"Unable to decode {fname!r} as UTF-8: {exc}")

    return "present", raw, text, None


def snapshot_toolchain_inputs(repo_dir: Path) -> tuple[dict[str, str | None], list[dict[str, Any]]]:
    """Capture exact raw-byte SHA-256 digests (or None if absent) for all 4 tracked toolchain files."""
    resolved_repo = repo_dir.resolve()
    snapshot: dict[str, str | None] = {fname: None for fname in TOOLCHAIN_BINDING_FILES}
    errors: list[dict[str, Any]] = []
    if not resolved_repo.is_dir():
        return snapshot, errors

    for fname in TOOLCHAIN_BINDING_FILES:
        state, raw, _, err = _inspect_toolchain_file(resolved_repo / fname, resolved_repo, fname)
        if state == "error" and err is not None:
            errors.append(err)
        elif state == "present" and raw is not None:
            snapshot[fname] = hashlib.sha256(raw).hexdigest()
    return snapshot, errors


def compute_toolchain_binding(
    repo_dir: Path,
    toolchain: str | None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Compute canonical SHA-256 hash bindings for Lean toolchain, Lakefile, and lake-manifest.json."""
    resolved_repo = repo_dir.resolve()
    errors: list[dict[str, Any]] = []
    hashed_files: dict[str, str] = {}
    dependencies: list[dict[str, Any]] = []
    manifest_locked = False
    declared_requires = False

    if resolved_repo.is_dir():
        for fname in TOOLCHAIN_BINDING_FILES:
            fpath = resolved_repo / fname
            state, _, text, err = _inspect_toolchain_file(fpath, resolved_repo, fname)
            if state == "absent":
                continue
            if state == "error" or text is None:
                if err is not None:
                    errors.append(err)
                continue

            hashed_files[fname] = _hash_normalized_text(text)

            if fname == "lake-manifest.json":
                manifest_locked = True
                try:
                    mdata = json.loads(
                        text,
                        object_pairs_hook=_no_dup_pairs_hook,
                        parse_constant=_reject_non_finite_json_constant,
                    )
                except Exception as exc:
                    errors.append(
                        _err(
                            "lake_manifest_parse_error",
                            fname,
                            f"Malformed lake-manifest.json rejected (fail-closed): {exc}",
                        )
                    )
                else:
                    if not isinstance(mdata, dict):
                        errors.append(
                            _err(
                                "lake_manifest_parse_error",
                                fname,
                                "lake-manifest.json root must be a JSON object (fail-closed)",
                            )
                        )
                    else:
                        raw_pkgs = mdata.get("packages", [])
                        if not isinstance(raw_pkgs, list):
                            errors.append(
                                _err(
                                    "lake_manifest_parse_error",
                                    fname,
                                    "lake-manifest.json 'packages' field must be a list (fail-closed)",
                                )
                            )
                        else:
                            for pkg in raw_pkgs:
                                if not isinstance(pkg, dict):
                                    errors.append(
                                        _err(
                                            "lake_manifest_parse_error",
                                            fname,
                                            "lake-manifest.json 'packages' entries must be JSON objects (fail-closed)",
                                        )
                                    )
                                    continue
                                entry: dict[str, Any] = {}
                                for key in ("name", "type", "rev", "url", "dir", "subDir"):
                                    val = pkg.get(key)
                                    if val is not None:
                                        entry[key] = val
                                if entry:
                                    dependencies.append(entry)
                            dependencies.sort(
                                key=lambda item: (
                                    str(item.get("name", "")),
                                    str(item.get("rev", "")),
                                )
                            )
            elif fname == "lakefile.toml":
                try:
                    tdata = tomllib.loads(text)
                    req_val = tdata.get("require")
                    if (isinstance(req_val, list) and len(req_val) > 0) or (
                        isinstance(req_val, dict) and len(req_val) > 0
                    ):
                        declared_requires = True
                except tomllib.TOMLDecodeError:
                    pass
            elif fname == "lakefile.lean":
                stripped_lf = strip_lean_comments_and_strings(text)
                if LAKE_REQUIRE_HEAD_RE.search(stripped_lf):
                    declared_requires = True

    canonical_input = {
        "schema_version": "1.0",
        "toolchain": toolchain,
        "files": hashed_files,
    }
    toolchain_sha256 = hashlib.sha256(
        json.dumps(canonical_input, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    ).hexdigest()

    has_external_deps = bool(dependencies or declared_requires)
    binding: dict[str, Any] = {
        "schema_version": "1.0",
        "toolchain": toolchain,
        "toolchain_sha256": toolchain_sha256,
        "files": hashed_files,
        "dependencies": dependencies,
        "has_external_dependencies": has_external_deps,
        "manifest_locked": manifest_locked,
    }
    return binding, errors


def verify_and_reseal_post_build_toolchain_binding(
    repo_dir: Path,
    toolchain: str | None,
    pre_snapshot: dict[str, str | None],
    pre_binding: dict[str, Any],
) -> tuple[dict[str, Any], list[dict[str, Any]], bool]:
    """Verify pre-existing toolchain inputs stayed byte-identical across `lake build` and conditionally re-seal.

    - Any pre-existing file among `TOOLCHAIN_BINDING_FILES` that was modified, deleted, or
      swapped for a symlink/junction/non-regular file fails closed.
    - Any newly created `lean-toolchain`, `lakefile.toml`, or `lakefile.lean` fails closed.
    - ONLY `lake-manifest.json` may transition from absent (`manifest_locked == False`) to
      present during `lake build`; when it does, it is strictly validated and `toolchain_binding`
      is re-sealed with the post-build binding.
    """
    resolved_repo = repo_dir.resolve()
    errors: list[dict[str, Any]] = []
    manifest_generated = False

    for fname in TOOLCHAIN_BINDING_FILES:
        fpath = resolved_repo / fname
        pre_hash = pre_snapshot.get(fname)
        if pre_hash is not None:
            state, raw, _, err = _inspect_toolchain_file(fpath, resolved_repo, fname)
            if state == "absent":
                errors.append(
                    _err(
                        "toolchain_input_tampered",
                        fname,
                        f"Pre-existing {fname!r} was deleted during lake build (fail-closed)",
                    )
                )
            elif state == "error" or raw is None:
                if err is not None:
                    errors.append(err)
                else:
                    errors.append(
                        _err(
                            "toolchain_input_tampered",
                            fname,
                            f"Pre-existing {fname!r} became unreadable during lake build (fail-closed)",
                        )
                    )
            else:
                post_hash = hashlib.sha256(raw).hexdigest()
                if post_hash != pre_hash:
                    errors.append(
                        _err(
                            "toolchain_input_tampered",
                            fname,
                            (
                                f"Pre-existing {fname!r} was modified during lake build "
                                f"(raw SHA-256 {pre_hash[:12]} -> {post_hash[:12]}; fail-closed)"
                            ),
                        )
                    )
        else:
            if not os.path.lexists(fpath):
                continue
            if fname != "lake-manifest.json":
                if (
                    _is_link_or_ntfs_junction(fpath)
                    or _has_linked_segment_within(fpath, resolved_repo)
                    or not is_within_root(fpath, resolved_repo)
                ):
                    errors.append(
                        _err(
                            "symlink_escape",
                            fname,
                            f"Unexpected symlink or junction {fname!r} created during lake build (fail-closed)",
                        )
                    )
                else:
                    errors.append(
                        _err(
                            "toolchain_input_tampered",
                            fname,
                            f"Unexpected {fname!r} was created during lake build (fail-closed)",
                        )
                    )
            else:
                if pre_binding.get("manifest_locked") is not False:
                    errors.append(
                        _err(
                            "toolchain_input_tampered",
                            fname,
                            "lake-manifest.json appeared post-build despite pre-build manifest_locked != False (fail-closed)",
                        )
                    )
                else:
                    manifest_generated = True

    if errors:
        return pre_binding, errors, False

    if not manifest_generated:
        return pre_binding, [], False

    post_binding, rebind_errors = compute_toolchain_binding(resolved_repo, toolchain)
    if rebind_errors:
        return pre_binding, rebind_errors, False

    post_files = post_binding.get("files") or {}
    pre_files = pre_binding.get("files") or {}
    if not post_binding.get("manifest_locked") or set(post_files) != set(pre_files) | {"lake-manifest.json"}:
        return (
            pre_binding,
            [
                _err(
                    "toolchain_input_tampered",
                    "lake-manifest.json",
                    "Post-build re-sealing file set disagrees with pre-build files plus lake-manifest.json (fail-closed)",
                )
            ],
            False,
        )

    for fname, prev_norm_hash in pre_files.items():
        if post_files.get(fname) != prev_norm_hash:
            return (
                pre_binding,
                [
                    _err(
                        "toolchain_input_tampered",
                        fname,
                        f"Pre-existing {fname!r} changed during post-build re-sealing (fail-closed)",
                    )
                ],
                False,
            )

    return post_binding, [], True
