# VeriCrate Canonicalization & Content-Pinning Specification (`bundle_sha256`)

> **Normative implementation:** [`packages/cli/vericrate_cli/hashing.py`](../packages/cli/vericrate_cli/hashing.py) and [`packages/cli/vericrate_cli/pack_checker.py`](../packages/cli/vericrate_cli/pack_checker.py).
> **Goal:** Produce an identical 64-hex lowercase SHA-256 digest for any VeriCrate AI agent pack across Windows, macOS, and Linux, while binding every security-relevant file (including `verify.py`, `SKILL.md`, `vericrate.json`, and `examples/`) to an immutable pin.

---

## 1. Included & Excluded Files

Given a resolved pack directory `pack_dir`:

1. **Recursive file discovery:** Walk all files under `pack_dir` via `pack_dir.rglob("*")`, skipping directories (empty directories are not hashed).
2. **Excluded directory segments (`IGNORED_DIRS`):** Any file whose relative path contains any of:
   `.git`, `__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `node_modules`, `.venv`, `venv`.
3. **Excluded filenames & bytecode suffixes (`IGNORED_FILES`):**
   `.DS_Store`, `Thumbs.db`, `desktop.ini`, and files ending in `.pyc` or `.pyo`.
4. **Metadata excluded from digest:** File modification timestamps (`mtime`), POSIX permission/execute bits, UID/GID ownership, and empty directories are intentionally excluded for cross-platform determinism.
5. **Executable verifier (`verify.py`) inclusion:** `verify.py` **is included** in `bundle_sha256` as a normalized text file. Mutating a single byte of `verify.py`, `SKILL.md`, `examples/`, or non-seal fields of `vericrate.json` invalidates `bundle_sha256`.

---

## 2. Symlink, Path Traversal & Extension Boundaries (Fail-Closed)

Canonical hashing operates in tandem with the Tier 0 Safety Gate in `pack_checker.py`:

- **Symlink escape guard:** Every discovered file path is resolved (`full_path.resolve().relative_to(pack_dir)`). Any symlink resolving outside `pack_dir` fails Tier 0 with `path_traversal`.
- **Manifest path guards:** `payload.entrypoint` and every entry in `payload.files` must be a relative path staying strictly within `pack_dir` (rejecting `..`, absolute paths, and symlink escapes).
- **Strict extension allowlist:** Tier 0 accepts only `.md`, `.txt`, `.json`, `.yaml`, `.yml`, `.mdc`, `.csv`, `.tsv`, `.lean`, `.toml`, `.py`, and the exact filename `lean-toolchain`. Scripts/binaries (`.sh`, `.ps1`, `.js`, `.mjs`, `.exe`, etc.) and files containing NUL bytes (`\x00`) fail closed.

---

## 3. Deterministic Path Ordering

Each included file is converted to a forward-slash POSIX relative path (`rel.as_posix()`, e.g., `examples/pass_basic.json`) and sorted lexicographically by Unicode code point (`rel_files.sort(key=lambda pair: pair[0])`).

---

## 4. Per-File Payload Normalization

For each sorted `(rel_posix, full_path)` entry:

### A. Root Manifest (`vericrate.json` or `pack.json`, `"/" not in rel_posix`)
To keep sealing idempotent (`vericrate check pack --update-hash`), self-referential seal metadata is stripped from a deep copy of the parsed manifest before hashing:

- Top-level key removed: `bundle_sha256`
- Keys removed under `verification` (if dict): `verified_at`, `engine_version`, `receipt_path`, `badge_path`

The manifest is read with `utf-8-sig` (stripping a leading UTF-8 BOM if present) and serialized deterministically as:

```python
json.dumps(cloned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
```

### B. Normalized Text Files
All files with lowercase suffix in:
`.md`, `.txt`, `.json`, `.yaml`, `.yml`, `.py`, `.lean`, `.toml`, `.mdc`, `.svg`, `.xml`, `.csv`, `.tsv`
or exact filename `lean-toolchain` are:

1. Decoded as `utf-8-sig` (stripping a single leading UTF-8 BOM `0xEF 0xBB 0xBF` so Windows-saved UTF-8 BOM files hash identically to Linux/macOS UTF-8 files; mid-file `U+FEFF` is still rejected as `hidden_unicode` by Tier 0).
2. Line-ending normalized: `\r\n` → `\n` and standalone `\r` → `\n`.
3. Encoded as UTF-8 bytes.

### C. Binary / Unlisted Extensions
Any remaining file (if `compute_bundle_sha256` is invoked directly outside Tier 0) is hashed as raw bytes (`full_path.read_bytes()`). Note that Tier 0 rejects disallowed extensions and NUL bytes before indexing or execution.

---

## 5. Framing & SHA-256 Digest Calculation

Each file is fed into a single `hashlib.sha256()` instance with explicit length-prefixed framing to prevent concatenation ambiguity:

```text
FILE:<rel_posix>\n
SIZE:<len(payload)>\n
<payload_bytes>\n
```

Where `<len(payload)>` is the exact decimal byte length of `<payload_bytes>`. The resulting `hasher.hexdigest()` (64 lowercase hexadecimal characters) is the canonical `bundle_sha256`.

### Single `/registry` Record Digest (`compute_record_sha256`)
For single-JSON `/registry` entries, `compute_record_sha256(record)` computes:

```python
hashlib.sha256(canonical_manifest_for_hash(record)).hexdigest()
```

---

## 6. Tier 0 Zero-Execution & Install-Time Verification Invariants

1. **Zero-Execution on Tier 0 Failure:** `vericrate check pack` validates schema, file extensions, symlinks, hidden Unicode (Bidi, zero-width, Variation Selectors `U+FE00–FE0F` / `U+E0100–E01EF`, Unicode Tag Block `U+E0000–E007F`), NFKC-normalized shell-exfil/prompt-injection patterns, Python AST rules, and `bundle_sha256` **before** spawning `python -I verify.py --self-test`. If any Tier 0 or schema check fails, `verify.py` is never executed.
2. **Fail-Closed Remote Install:** `vericrate add <slug> --target <target>` downloads every bundle file into an isolated staging directory, rejects traversal paths, recomputes `compute_bundle_sha256(staging_dir)` locally, and aborts without writing a single byte to the workspace if the digest differs from `catalog.json` by even 1 bit.

---

## 7. Local Reproducibility Check

Verify any pack directory's canonical `bundle_sha256` locally with zero external dependencies:

```bash
uvx vericrate check pack ./packs/zero-error-financial-reconciler --json
```
