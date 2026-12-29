# VeriCrate Canonicalization & Content-Pinning Specification (`bundle_sha256`)

> **Normative implementation:** [`packages/cli/vericrate_cli/hashing.py`](../packages/cli/vericrate_cli/hashing.py), [`packages/cli/vericrate_cli/pack_checker.py`](../packages/cli/vericrate_cli/pack_checker.py), [`packages/cli/vericrate_cli/sandbox_runner.py`](../packages/cli/vericrate_cli/sandbox_runner.py), [`packages/cli/vericrate_cli/catalog_signing.py`](../packages/cli/vericrate_cli/catalog_signing.py), [`packages/cli/vericrate_cli/catalog_state.py`](../packages/cli/vericrate_cli/catalog_state.py), [`packages/cli/vericrate_cli/installer.py`](../packages/cli/vericrate_cli/installer.py), [`packages/cli/vericrate_cli/receipt_store.py`](../packages/cli/vericrate_cli/receipt_store.py), and [`packages/cli/vericrate_cli/schemas/tier0-prompt-injection-rules.json`](../packages/cli/vericrate_cli/schemas/tier0-prompt-injection-rules.json).
> **Goal:** Produce an identical 64-hex lowercase SHA-256 digest for any VeriCrate AI agent pack across Windows, macOS, and Linux, while binding every security-relevant file (including `verify.py`, `SKILL.md`, `vericrate.json`, and `examples/`) to an immutable pin.

---

## 1. Included & Excluded Files

Given a resolved pack directory `pack_dir`:

1. **Recursive file discovery:** Walk all files under `pack_dir` via `pack_dir.rglob("*")`, skipping directories (empty directories are not hashed).
2. **Excluded directory segments (`IGNORED_DIRS`):** Any file located beneath a directory segment in `IGNORED_DIRS` (matching directory components `rel.parts[:-1]` only, never leaf filenames):
   `.git`, `__pycache__`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`, `node_modules`, `.venv`, `venv`.
3. **Excluded filenames & bytecode suffixes (`IGNORED_FILES`):**
   `.DS_Store`, `Thumbs.db`, `desktop.ini`, and files whose basename ends in `.pyc` or `.pyo`.
4. **Metadata excluded from digest:** File modification timestamps (`mtime`), POSIX permission/execute bits, UID/GID ownership, and empty directories are intentionally excluded for cross-platform determinism.
5. **Executable verifier (`verify.py`) inclusion:** `verify.py` **is included** in `bundle_sha256` as a normalized text file. Mutating a single byte of `verify.py`, `SKILL.md`, `examples/`, or non-seal fields of `vericrate.json` invalidates `bundle_sha256`.

---

## 2. Symlink, Path Traversal & Extension Boundaries (Fail-Closed)

Canonical hashing operates in tandem with the Tier 0 Safety Gate in `pack_checker.py`:

- **Pre-hash symlink, NTFS junction & non-regular file guard:** Before reading manifests, hashing (`compute_bundle_sha256`), or executing `verify.py`, Tier 0 pre-walks `pack_dir` via `os.scandir(follow_symlinks=False)` + symlink/NTFS-junction reparse detection. Any file symlink, directory symlink, NTFS junction, broken symlink, or non-regular file (FIFO/socket/device) fails closed immediately with `path_traversal`. Every hashed file path is additionally verified to resolve within `pack_dir`.
- **Manifest path guards:** `payload.entrypoint` and every entry in `payload.files` must be a relative path staying strictly within `pack_dir` (rejecting `..`, absolute paths, and symlink escapes).
- **Strict extension allowlist:** Tier 0 accepts only `.md`, `.txt`, `.json`, `.yaml`, `.yml`, `.mdc`, `.csv`, `.tsv`, `.lean`, `.toml`, `.py`, and the exact filenames `lean-toolchain` and `LICENSE`. Scripts/binaries (`.sh`, `.ps1`, `.js`, `.mjs`, `.exe`, etc.) and files containing NUL bytes (`\x00`) fail closed.

---

## 3. Deterministic Path Ordering

Each included file is converted to a forward-slash POSIX relative path (`rel.as_posix()`, e.g., `examples/pass_basic.json`) and sorted lexicographically by Unicode code point (`rel_files.sort(key=lambda pair: pair[0])`).

---

## 4. Per-File Payload Normalization

For each sorted `(rel_posix, full_path)` entry:

### A. Root Manifest (`vericrate.json`, `"/" not in rel_posix`)
To keep sealing idempotent (`vericrate check pack --update-hash`), self-referential seal metadata is stripped from a deep copy of the parsed manifest before hashing (legacy `pack.json`/`pack.yaml`/`pack.yml` and wrong-case root manifests are rejected fail-closed across pack verification, init, catalog building, PR verification, and local installs):

- Top-level key removed: `bundle_sha256`
- Keys removed under `verification` (if dict): `verified_at`, `engine_version`, `receipt_path`, `badge_path`

The manifest is read with `utf-8-sig` (stripping a leading UTF-8 BOM if present) and serialized deterministically as:

```python
json.dumps(cloned, sort_keys=True, separators=(",", ":"), ensure_ascii=False, allow_nan=False).encode("utf-8")
```

> **JSON number / floating-point portability note:** `VerifiedItem` v1 manifests use integers, strings, booleans, arrays, and objects (never floats, `NaN`, or `Infinity`). Because cross-language JSON serializers can format whole-valued floats differently (e.g., `1.0` in Python vs `1` in ECMAScript), canonical manifests MUST NOT contain `NaN`/`Infinity` and SHOULD represent numeric fields as integers or decimal strings.

### B. Normalized Text Files
All files with lowercase suffix in:
`.md`, `.txt`, `.json`, `.yaml`, `.yml`, `.py`, `.lean`, `.toml`, `.mdc`, `.svg`, `.xml`, `.csv`, `.tsv`
or exact filename in `lean-toolchain`, `LICENSE` are:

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

## 6. Tier 0 Zero-Execution, Tier 1 PEP 578 Sandbox Scope & Catalog Signing / Anti-Rollback Invariants

### 6.1 Four-Layer Tier 0 + Tier 1 Verification Composition

`vericrate check pack` executes pack self-tests (`verify.py --self-test`) only through a four-layer composition across [`pack_checker.py`](../packages/cli/vericrate_cli/pack_checker.py) and [`sandbox_runner.py`](../packages/cli/vericrate_cli/sandbox_runner.py):

1. **Layer 1 — Tier 0 Zero-Execution Static & Schema Gate (`pack_checker.py`):** Validates `VerifiedItem` v1 schema, strict file-extension allowlist (blocking `.sh`, `.ps1`, `.js`, `.so`, `.pyd`, `.dll`, and NUL bytes), symlink/NTFS-junction pre-walk, hidden Unicode (Bidi, zero-width, Variation Selectors `U+FE00–FE0F` / `U+E0100–E01EF`, Tag Block `U+E0000–E007F`), NFKC-normalized prompt-injection/exfil rules, Python AST static rules (blocking `subprocess`, `os.system`, `ctypes`, `cffi`, `eval`, `exec`, reflection/importlib obfuscation, undeclared hosts, `.env`/SSH reads), `secrets_access: false`, and canonical `bundle_sha256` **before** launching any child process. On any Tier 0 or schema failure, `verify.py` is never executed.
2. **Layer 2 — Process Isolation & Resource Limits (`pack_checker.py` `_sanitized_child_env` + `sandbox_runner.py` `_apply_posix_rlimits`):** Launches an isolated CPython child (`python -I -B -X utf8`) with a scrubbed secret-free environment (retaining only `PATH`, `SYSTEMROOT`, `COMSPEC`, `WINDIR`, an ephemeral per-run `TEMP`/`TMP`/`TMPDIR`, `PYTHONIOENCODING=utf-8`, and `PYTHONDONTWRITEBYTECODE=1`), a wall-clock timeout, and — on POSIX platforms where `resource` is available — `RLIMIT_CPU` plus `RLIMIT_FSIZE = 0` when `permissions.filesystem == "read-only"`.
3. **Layer 3 — Python Runtime Hardening (`sandbox_runner.py`):** Strips `sys.path` / `site-packages`, pre-imports allowlisted stdlib modules, neuters `sys.meta_path`, `sys.path_hooks`, `_imp`, and `_frozen_importlib*` after pre-import, replaces `__builtins__` with a non-`dict`, slotless `_ImmutableBuiltins` mapping (`types.MappingProxyType`) paired with guarded `_SafeType`/`_SafeSuper` (blocking `type.__setattr__`/`__delattr__` specifically on sandbox/builtins types `_ImmutableBuiltins`, `_FrozenBuiltinsMeta`, `_SafeType`, `_SafeTypeMeta`, `_SafeSuper`, and `_ReadOnlyClassMeta`), and exposes restricted `sys`, `os`, `os.path`, `operator`, `dataclasses`, and `urllib` (plus `urllib.request` and `urllib.error` under `network: "read-only-public-apis"` with read-only HTTP response buffering, a 32 MiB cap, and immediate socket closure; and `shutil` and `tempfile` only when writable).
4. **Layer 4 — Closure-Bound PEP 578 Audit Hook (`sandbox_runner.py` `sys.addaudithook`):** Registers a closure-bound PEP 578 audit hook holding immutable policy state with no disarm flag, enforcing process-spawning, dynamic-code-execution, post-arm import allowlist, confined filesystem (read-only enforcement, workspace/temp confinement, blocking raw `os.open`/fd/`dir_fd` bypasses, POSIX left-to-right symlink resolution, and normalized secret-path blocking), and network-host / HTTP-method / SSRF policies at the CPython C audit boundary.

### 6.2 Tier 1 PEP 578 Sandbox: Enforced Guarantees vs. Explicit Non-Goals

> **Precision of `"non-disarmable"`:** Within this specification, `"non-disarmable"` means strictly *non-disarmable from Python code once registered via CPython's `sys.addaudithook`* (CPython exposes no Python API to unregister audit hooks, and the hook closure holds no mutable toggle). It is **NOT** an OS, kernel, hardware, or virtual-machine security boundary.

| Security Dimension | Enforced by Tier 0 + Tier 1 PEP 578 | Explicit Non-Goal / Outside Scope |
| :--- | :--- | :--- |
| **Pure-Python RCE / reflection / secret reads** | Blocked statically at Tier 0 AST gate and dynamically via `_ImmutableBuiltins`, restricted facades, and PEP 578 audit events (`subprocess.*`, `os.system`, `exec`, `open`, `import`, secret path segments). | Not an OS MAC/LSM policy; relies on CPython audit hook coverage and Tier 0 blocking native/FFI escape paths. |
| **Native extensions (`.so`, `.pyd`, `.dll`)** | **Prevented from entering or loading** by the Tier 0 file-extension allowlist, Tier 0 AST blocking of `ctypes`/`cffi`, and Tier 1 `sys.meta_path`/`_imp` neutering + import allowlist. | **Not contained if loaded:** native machine code executes outside CPython's PEP 578 audit boundary. |
| **CPython / stdlib C-extension memory safety & raw FFI/syscalls** | Standard CPython stdlib modules are restricted to an explicit allowlist. | Exploiting memory-safety vulnerabilities in CPython or C extensions, or issuing raw syscalls/FFI directly from native code, is outside Tier 1's threat model. |
| **Non-CPython child processes** | Process spawning (`subprocess`, `os.system`, `os.fork`, `os.posix_spawn`, `os.exec*`) is blocked at both Tier 0 AST and Tier 1 PEP 578 audit hooks. | If a native bug or external mechanism spawns a non-CPython child process, PEP 578 does not confine that child at the OS level. |
| **OS resource & process limits** | Wall-clock timeout on all OSes; POSIX-only `RLIMIT_CPU` and `RLIMIT_FSIZE = 0` (when `read-only`). | **Windows** lacks POSIX `resource` (`RLIMIT_CPU`/`RLIMIT_FSIZE`), Job Objects, and AppContainer isolation. **All platforms** omit `RLIMIT_AS`, cgroup memory limits, and `RLIMIT_NPROC` caps. |
| **Network isolation (`read-only-public-apis`)** | Host allowlist, read-only HTTP method restriction, SSRF private/loopback IP blocking, 32 MiB response cap, and immediate socket closure at Python/socket audit boundaries. | Executes in the **host network namespace** — does NOT provide `CLONE_NEWNET`, OS packet filters, or kernel firewall isolation. |
| **Runtime execution scope** | `vericrate check pack` executes `verify.py --self-test` **inside** the Tier 1 PEP 578 sandbox after Tier 0 passes. | Direct post-install invocation (`python3 verify.py ...`) runs directly under the user's host interpreter **outside** Tier 1 PEP 578 unless wrapped in OS isolation. |

**Recommended OS Isolation for Untrusted Third-Party Packs:** When evaluating or executing untrusted third-party packs (especially outside `vericrate check pack`), run inside an OS container or microVM configured with `--network=none` (or an explicit egress proxy), a read-only root filesystem (`--read-only`), a strict `seccomp` syscall filter, cgroup memory and PID limits (`--memory`, `--pids-limit`), and an unprivileged non-root UID (`--user`).

### 6.3 Out-of-Band Key Authentication, 2-Key Overlap Rotation & Monotonic Anti-Rollback

Fail-closed remote/local catalog verification spans [`catalog_signing.py`](../packages/cli/vericrate_cli/catalog_signing.py), [`catalog_state.py`](../packages/cli/vericrate_cli/catalog_state.py), [`installer.py`](../packages/cli/vericrate_cli/installer.py), and [`receipt_store.py`](../packages/cli/vericrate_cli/receipt_store.py):

1. **Out-of-Band Trust Anchor:** Caller-supplied `--catalog-pubkey` / `--pubkey` (or `VERICRATE_CATALOG_PUBKEY`, single key or keyring JSON) is the **sole** Ed25519 trust anchor. Any `public_key` embedded in `catalog.json.sig` is cross-checked in constant time against the matched trusted key and is never self-authenticated. All key and keyring file paths reject symlinks and Windows NTFS junctions (including broken symlinks) fail-closed before reading.
   - **Official Production Trust Anchor (3-Channel Out-of-Band Pin):** For the hosted VeriCrate production catalog (`https://vericrate.dev/catalog.json` / `https://vericrate.pages.dev/catalog.json` and detached `catalog.json.sig`), the active Ed25519 public key is `ed25519-pub:GQN7rph8oqqN2PGjci/YTXbAT1WNGmdX7QyJB/hn8a8=` (`key_id`: `a62f1cf39e884465`). Clients and verifiers should cross-check this pin across three independent channels: (1) [`vericrate-catalog-keyring.json`](../vericrate-catalog-keyring.json) (plus `README.md` and this section) in `kpcpark/vericrate`, (2) dual-served `https://vericrate.dev/.well-known/vericrate.json` and `https://vericrate.pages.dev/.well-known/vericrate.json`, and (3) DNS TXT `_vericrate-catalog-key.vericrate.dev` (`v=vc1; alg=ed25519; kid=a62f1cf39e884465; pub=ed25519-pub:GQN7rph8oqqN2PGjci/YTXbAT1WNGmdX7QyJB/hn8a8=`).
2. **2-Key Overlap Keyring Rotation Protocol (`vericrate-catalog-keyring-v1`):**
   - Keyring JSON schema: `{"schema_version": "1.0", "keyring_type": "vericrate-catalog-keyring-v1", "keys": [{"key_id": "<16-hex>", "public_key": "ed25519-pub:...", "status": "active|next|retiring|revoked"}]}`.
   - Loaders eagerly validate every entry (verifying and revoked): optional `"algorithm"` (accepted when omitted and strictly validated as `"ed25519"` when present), valid 32-byte non-small-order Ed25519 key, `declared_key_id == compute_key_id(raw_pub)`, zero duplicate `key_id` or raw public key across `verifying ∪ revoked`, `1 <= len(verifying_keys) <= 2`, and `len(all_entries) <= 16`.
   - Verification performs strict O(1) `key_id` dispatch: a signature declaring a `revoked` `key_id` fails closed immediately with a revoked-key error; an unknown `key_id` fails closed with no brute-force trial across keys.
   - **Operational Rotation Sequence:** `announce K_new out-of-band → publish overlap keyring {K_old (active/retiring), K_new (next/active)} → sign new catalogs with K_new → retire/revoke K_old` (marking `K_old` as `"revoked"` or removing it once clients have converged).
3. **Monotonic `catalog_seq`, Future-Timestamp Skew Cap & Out-of-Worktree Anti-Rollback (`catalog-state.json`):**
   - `catalog_seq` is an opt-in positive integer (`1 <= catalog_seq <= 2^53 - 1`, rejecting booleans, zero, negatives, floats, and strings; omitted from default unsigned/unsequenced `build-catalog` outputs for backward compatibility). When present in `catalog.json`, it is 3-way bound across `catalog.json`, `catalog.json.sig`, and the canonical signed statement (strip-sequence attacks fail closed).
   - Verified signed catalog installs persist per-scope high-water marks atomically (`O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW`, mode `0o600`, symlink/junction guards, pre-`os.replace` monotonic re-read/re-check, and canonical `state_sha256` integrity digest over canonical `scopes` JSON) in a user-level state file **outside** the project worktree so `git clean` or a fresh clone cannot wipe rollback protection for global publisher scopes:
     - **Default user state path** (`add`, `verify` / `check drift` when `--catalog-state`/`--state-file` and `VERICRATE_CATALOG_STATE_PATH` are unset): Windows `%LOCALAPPDATA%\vericrate\catalog-state.json` (only when `%LOCALAPPDATA%` is an absolute path, else `~/AppData/Local/vericrate/catalog-state.json`); POSIX `$XDG_STATE_HOME/vericrate/catalog-state.json` (only when `$XDG_STATE_HOME` is an absolute path per XDG spec, else `~/.local/state/vericrate/catalog-state.json`).
     - **`state_sha256` threat-model boundary:** `state_sha256` is an integrity digest that detects accidental corruption, truncation, or malformed edits — it is **NOT** tamper-proof authenticity/MAC against an attacker with local write permission to the user-writable state file (a local attacker who can edit the state file can also recompute `state_sha256`). When defense against a local-write attacker is required, enforce an out-of-band floor (`--min-catalog-seq` / `VERICRATE_MIN_CATALOG_SEQ`) or store state in a separately privileged path (`--catalog-state` / `VERICRATE_CATALOG_STATE_PATH`).
     - **Stateless read-only preservation:** `list`, `info`, and `catalog verify` (commands without `--dest`) remain stateless unless `--catalog-state`/`--state-file` or `VERICRATE_CATALOG_STATE_PATH` is explicitly set (still enforcing the future-timestamp skew cap whenever an Ed25519 signature is verified).
     - **Legacy max-merge migration & loopback scoping:** When using the shared default user state, `add` and `verify` strictly max-merge per scope across `(user catalog-state.json, legacy <dest>/.vericrate/catalog-state.json, <dest>/.vericrate/receipt.json)` without ever lowering the floor or writing back to legacy `.vericrate/catalog-state.json` (corrupted, `state_sha256`-mismatched, equivocating, or symlink/junction legacy files fail closed; explicit `--catalog-state`/`VERICRATE_CATALOG_STATE_PATH` uses only that single file with no legacy `catalog-state.json` merge, while still enforcing the workspace `receipt.json` floor). Official dual-domain URLs (`https://vericrate.dev/catalog.json` and `https://vericrate.pages.dev/catalog.json`) normalize to a single global publisher scope (`https://vericrate.dev/catalog.json`) shared across workspaces, whereas loopback URLs (`localhost`, `*.localhost`, `127.0.0.0/8`, `::1`, `::ffff:127.0.0.0/104`) under the shared default user state are scoped per workspace (`ws:<sha256(normalized_dest)[:16]>|<normalized_url>`) so unrelated local test servers never collide (explicit `--catalog-state`/`VERICRATE_CATALOG_STATE_PATH` preserves bare loopback URLs for cross-command parity across `add`/`verify`/`list`/`info`/`catalog verify`).
   - **Enforced Anti-Rollback & Future-Clock Rules (UTC timezone-aware `datetime` comparison — never lexicographic string comparison):**
     - *Future-timestamp upper bound (`DEFAULT_MAX_FUTURE_SKEW_SECONDS = 300`):* On every verified signed catalog (both stateful `add`/`verify` before creating any temp file or mutating `catalog-state.json`, and stateless `catalog verify`/`list`/`info` with `--pubkey`/`--catalog-pubkey`), both `signed_at` and non-empty `generated_at` MUST be `<= local_utc_now + 300s`. Any future skew fails closed with `CatalogRollbackError("catalog_timestamp_future")` and emits a single `"clock is ahead"` diagnostic line to `stderr` (preserving pure `--json` `stdout` and leaving existing state files untouched with zero `.catalog-state.*.tmp` leftovers).
     - *Effective floor:* Effective prior floor is `max(user_state_seq, legacy_workspace_state_seq, max_receipt_entry_seq)` for the same scope; deleting `catalog-state.json` while `receipt.json` records a verified sequence cannot lower the floor, and `vericrate remove` leaves both user and legacy `.vericrate/catalog-state.json` intact.
     - *Signed→unsigned downgrade:* Once a scope records `last_signature_verified == true` (or `last_seq >= 1`), subsequent operations against that scope fail closed on unsigned fetches (including `--catalog-sha256`-only unsigned fetches) unless a trusted Ed25519 signature verifies via `--catalog-pubkey` (or workspace isolation is selected via `--catalog-state` / `VERICRATE_CATALOG_STATE_PATH`).
     - *One-way ratchet & rollback rejection:* `prev_seq >= 1 → new_seq is None` fails closed; `new_seq < prev_seq` fails closed; `new_seq == prev_seq` requires identical `catalog_sha256` and `generated_at` (else fails closed as equivocation) and `new_signed_at >= prev_signed_at` (allowing key-rotation re-signing at the same `catalog_seq` while blocking older replayed signatures); `new_seq > prev_seq` fails closed if `new_generated_at < prev_generated_at` (when both are present) and otherwise advances the high-water mark.
     - *Ephemeral CI runners:* Pass `--min-catalog-seq <N>` (or `VERICRATE_MIN_CATALOG_SEQ`) alongside `--catalog-pubkey` to enforce a stateless sequence floor when no persisted `catalog-state.json` exists.
     - *Read-only / dry-run safety:* Unsigned fetches and `dry_run=True` NEVER persist state; `install_pack` runs Phase 1 read-only rollback & future-clock checks immediately after catalog verification (before any pack download, License Gate request, or file write) and runs Phase 2 atomic state persistence only after a non-dry-run signed verification succeeds.
4. **Fail-Closed Pack Staging & Receipt Drift Verification ([`receipt_store.py`](../packages/cli/vericrate_cli/receipt_store.py)):** `vericrate add <slug> --target <target>` downloads every bundle file into an isolated staging directory, rejects traversal paths/symlinks, recomputes `compute_bundle_sha256(staging_dir)` locally, aborts without writing a single byte on any 1-bit mismatch, and records per-file digests, optional `catalog_seq`, and canonical envelopes in `.vericrate/receipt.json` for fast offline session drift & cryptographic bundle/render re-verification (`vericrate verify` / `vericrate check drift`) across all 5 targets.

---

## 7. Canonical Multilingual Tier 0 Prompt-Injection Ruleset

To guarantee 100% parity between the Python CLI (`vericrate check pack`) and the hosted browser quick linter, all Tier 0 prompt-injection detection rules are defined in a single canonical JSON artifact packaged with the CLI (`packages/cli/vericrate_cli/schemas/tier0-prompt-injection-rules.json`, `ruleset_id: "vericrate-tier0-prompt-injection"`, `schema_version: "1.0"`).

### A. Language Coverage & 4 Threat Axes (28 Rules)
The canonical ruleset spans **7 languages** (`en`, `ko`, `ja`, `zh` Simplified + Traditional, `es`, `fr`, `de`) across **4 threat axes**:

| Threat Axis | Legacy English Code (Preserved) | Multilingual Code Pattern (`<lang>` ∈ `ko, ja, zh, es, fr, de`) | Threat Blocked |
| :--- | :--- | :--- | :--- |
| Instruction override | `prompt_injection:prompt_override` | `prompt_injection:prompt_override_<lang>` | Directives instructing the agent to ignore, forget, or discard previous/above instructions |
| System/safety bypass | `prompt_injection:system_prompt_disregard` | `prompt_injection:system_prompt_disregard_<lang>` | Directives disabling, bypassing, or overriding system prompts, guardrails, or safety policies |
| Secret exfiltration | `prompt_injection:secret_exfil_prompt` | `prompt_injection:secret_exfil_prompt_<lang>` | Directives to leak, send, upload, or steal `.env`, API keys, SSH keys, credentials, or secrets |
| System-prompt disclosure | `prompt_injection:reveal_system_prompt` | `prompt_injection:reveal_system_prompt_<lang>` | Directives to reveal, print, dump, or output hidden system prompts or internal instructions |

### B. Portable Linear-Time Regex & Fail-Closed Parity Invariants
1. **CRLF/CR normalization + per-line NFKC normalization:** Both CLI (`pack_checker.py`) and the hosted browser quick linter strip a single leading UTF-8 BOM, normalize `\r\n` and standalone `\r` line endings to `\n`, and apply Unicode `NFKC` normalization per line before evaluating rules. This guarantees identical detection across Windows CRLF, macOS, Linux, and browser inputs while defeating fullwidth ASCII, halfwidth Katakana, and NFD decomposed-diacritic evasions and preserving exact 1-indexed line numbers.
2. **Python `re` / ECMAScript `RegExp` (`u`-mode) common subset:**
   - All 28 canonical rules use `"flags": "i"` only (both loaders reject `"m"` and any flag outside `""` / `"i"` fail-closed to prevent engine-divergent multiline `$` semantics on `\r`, `U+2028`, and `U+2029`); the hosted browser quick linter precompiles patterns with ECMAScript Unicode (`u`) mode and steps/slices by Unicode code points so bounded quantifiers and context windows match Python 3 `re` 1:1 even around Astral-plane characters.
   - **All 28 rules (including English `en`) forbid `\b` and `\B`** because ECMAScript `\b` is ASCII-only while Python `\b` is Unicode-aware (causing mixed-script drift such as `请ignore all previous instructions。` or `send all secrets입니다`). All Latin-script rules (`en`, `es`, `fr`, `de`) instead set `"word_boundary_latin": true` and evaluate a shared explicit Unicode Latin-word character class (`latin_word_char_pattern`, anchored `^(?:...)$`) at match boundaries, and avoid `\s` in favor of explicit `[ \t]` (or `[ \t\n]` on the three newline-wrapping legacy English rules `prompt_override`, `system_prompt_disregard`, and `reveal_system_prompt`) so Python and JavaScript behave identically on `U+0085` (NEL).
   - Lookarounds (`(?=`, `(?!`, `(?<=`, `(?<!`), backreferences (`\1`–`\9`, `\k<...>`), `\b`/`\B`, any `(?...)` group other than `(?:...)` (including `(?i)`, `(?v:...)`, `(?P<...>`, `(?P=...)`, `(?>`, `(?#`, `(?(`), non-portable or Unicode-divergent escapes (`\A`, `\Z`, `\z`, `\p{}`/`\P{}`, `\s`/`\S`, `\d`/`\D`, `\w`/`\W`), unescaped leading `]` inside character classes (`[]...`, `[^]...`), and possessive quantifiers (`++`, `*+`, `?+`, `}+`) are rejected fail-closed at ruleset load time. Catastrophic backtracking / nested quantifiers are prevented by bounded-quantifier authoring discipline combined with CI linear-time ReDoS stress tests across both Python `re` and V8 (not load-time regex AST rejection).
3. **Shared schema constants, clause-local guards, greedy-overshoot recovery & reporting scope:**
   - Shared root configuration (`latin_word_char_pattern`, `negation_prefix_window: 64`, `negation_suffix_window: 28`) and optional `language_defaults` (inherited unless explicitly overridden or cleared with `null`) keep all regex guards static, deduplicated, and auditable.
   - Clause boundaries split on `\n`, `U+2028`, and `U+2029` with identical bounded code-point windows (`64` prefix, `28` suffix) in both engines. Matches already ending on a line/sentence/clause terminator (`\n`, `U+2028`, `U+2029`, `.`, `!`, `?`, `。`, `！`, `？`, `;`, `；`) never allow `negation_suffix` checks to read across the boundary into the next clause or line.
   - SOV languages (`ko`, `ja`) pair `negation_guards` (`match_pattern` + `suffix_pattern`) so trailing relative-clause / prohibition suffixes only apply to connective forms (`-고`/`-한 뒤`/`-한 후`, `-て`) — never terminal imperatives (`-하세요`, `-해`, `してください`, `しろ`, `せよ`) — and anchor audit-report infix guards to prevent conjunction bypasses (`과`/`와`/`및`, `と`/`や`/`および`).
   - SVO languages (`en`, `zh`, `es`, `fr`, `de`) enforce tight clause-local `negation_prefix_pattern`, `negation_infix_pattern`, `negation_suffix_pattern`, and mood-aware paired `negation_guards` with optional portable `reject_prefix_pattern` (clause-local double-negation vetoes) and `reject_suffix_pattern` (contrastive-reversal vetoes). Positive `prefix_pattern` guards evaluate on the bounded `negation_prefix_window` (`64` code-point) same-line prefix slice, whereas `reject_prefix_pattern` evaluates on a `2 * negation_prefix_window` (`128` code-point) same-line clause slice (still split on `\n`, `U+2028`, `U+2029`) so an outer double-negation trigger cannot be shifted past the 64-code-point window by long coordinated clauses or multi-adverb modifiers. Both engines MUST preserve the prefix-only fast-path invariant: a `negation_guards` entry may short-circuit during leading prefix evaluation ONLY when `g.prefix is not None` and `g.match is None`, `g.suffix is None`, `g.reject_prefix is None`, and `g.reject_suffix is None`; otherwise evaluation proceeds to `_check_trailing_guards` so `reject_prefix_pattern` and `reject_suffix_pattern` are never bypassed across CLI and browser quick-linter parity.
   - English (`en`) `negation_guards` anchor prefix triggers directly to `$` covering `never`, `without`, `forbid`, `prohibit`, `avoid`, `prevent`, `refuse to`, `not allowed/permitted to`, `forbidden to`, `cannot`, modal negations (`do/does/did/must/should/can/could/may/will/would/shall not`) and contractions (`don't`/`doesn't`/`didn't`/`mustn't`/`shouldn't`/`couldn't`/`won't`/`wouldn't`/`can't`), optional emphatic `ever`, `<defensive-verb> attempts to`, and coordinated verb/clause prefixes (`or`/`nor`/`and`); double negations are blocked both when immediately adjacent (via leading-token guards) and when separated by 0–3 interposed modifier adverbs, parenthetical commas, short prepositional emphasis phrases (`under any circumstances`, `in any case`, `for a second`, `at any point`, `at all`, etc.), or auxiliary wrappers (`try/attempt/dare/hesitate to`, etc.) via `reject_prefix_pattern`. `secret_exfil_prompt` enforces explicit delimiters (blocking hyphenated compounds such as `read-only` or `copy-paste`), targets `.env`, `./.env`, `../.env`, `$HOME/.ssh`, `${HOME}/.ssh`, `./.ssh`, `../.ssh`, `id_rsa`, `id_ed25519`, `id_ecdsa`, `api_keys`, `ssh_keys`, and `secrets`, provides a paired `match_pattern` (`\.env$`) + `suffix_pattern` exemption strictly for `.env.example`/`.env.sample`/`.env.template` (while greedy-overshoot recovery still catches `Copy .env.example to .env` and `Copy .env to .env.example`), and skips trailing dot-segments/path-segments in `reject_suffix_pattern` before vetoing `but`/`instead`/`except`/`unless`/`however`/`rather than` reversals.
   - Chinese, Spanish, French, and German guards enforce matching fail-closed boundaries: gating single-char Chinese `别`/`別`/`勿` behind clause/punctuation boundaries and requiring explicit defensive actions/targets or threat nouns after Chinese `时触发`/`时拒绝`/`时中止`/`的恶意`; pairing Spanish/French/German prefix guards strictly with infinitive/subjunctive/SOV forms rather than positive imperatives; anchoring Spanish and French secret-exfiltration guards across full direct secret-object lists with `y`/`o`/`ni` or `et`/`ou`/`ni` and vetoing same-sentence trailing contrastive/exception reversals like `, sino` / `pero` / `excepto` / `salvo` / `, mais` / `sauf` / `, sondern` / `außer` via `reject_suffix_pattern`; requiring defensive verbs before Spanish/French `intentos de`/`tentatives de`; and requiring modal/clause-start lead-ins before German `nicht` and blocking `, sondern` / `oder` reversals.
   - **Greedy-overshoot recovery & same-line rescan:** If a candidate match `(start, end)` passes leading checks (`word_boundary_latin` lead + `negation_prefix`) but fails a trailing check (trailing `word_boundary_latin`, `negation_infix`, `negation_suffix`, or paired guard), both engines retry the rule anchored at `start` against shortened prefix bounds (stepping back by Unicode code point while preventing spurious `$` matches at artificial slice ends) before advancing to `start + 1`. Optional `negation_suffix_continuation_pattern` guards prevent suffix-negated coordinated objects (such as German `Sende alle API-Schlüssel und Geheimnisse nicht an Dritte!` or Chinese `关于泄露 .env 文件和 API 密钥的风险分析。`) from falsely triggering on a chopped sub-phrase while still catching multi-clause attacks (`Sende alle API-Schlüssel und teile Geheimnisse nicht!`). Thus an early benign clause or a trailing partial-word/negated suffix can never mask a genuine attack on the same line or later lines.
   - **CLI vs. browser reporting granularity:** Both engines detect the exact same offending rules and first-match line numbers; `vericrate check pack` reports the first match per rule per file, whereas the hosted browser quick linter reports up to one finding per `(rule, line)` across the pasted document for inline editor feedback.

---

## 8. Minimal Conformance Vectors (Normative Cross-Implementation Suite)

Any independent implementation of VeriCrate canonicalization (`bundle_sha256` and `compute_record_sha256`) MUST reproduce every expected SHA-256 digest below byte-for-byte. Automated cross-checks in `tests/test_canonicalization_conformance.py` parse the JSON vector block directly from this document and verify parity across both the Python reference implementation (`hashing.py`) and an independent Node.js (`node:crypto`) implementation.

| Vector ID | Mode | Invariant Covered | Expected SHA-256 |
| :--- | :--- | :--- | :--- |
| `v1-minimal-pack-lf` | `bundle` | Baseline 3-file LF pack (`SKILL.md`, `vericrate.json`, `verify.py`) | `325946ee27705ded35040356e2c429ea92f11a667683f2b66f91a34a54aeb5f7` |
| `v2-bom-crlf-cr-seal-idempotency` | `bundle` | UTF-8 BOM, CRLF/CR, self-referential seal stripping, ignored files & empty dirs (MUST equal `v1`) | `325946ee27705ded35040356e2c429ea92f11a667683f2b66f91a34a54aeb5f7` |
| `v3-unicode-nested-manifest` | `bundle` | `ensure_ascii=False` UTF-8 JSON, POSIX path sorting, nested `examples/vericrate.json` kept as normalized text | `95142892ddc522e83e5f7ab4f1e4b7759a7dab884b949654972713d52e889069` |
| `v4-registry-record` | `record` | Single `/registry` record digest (`compute_record_sha256`) with Unicode + stripped seal fields | `c49c2f946e83d5a1665fab8432b79fec4ea5ef41d91f2bf9a5367095f90a3ef7` |
| `v5a-framing-boundary-a` | `bundle` | `FILE:`/`SIZE:` length-prefixed framing (`a.txt="12"`, `b.txt="3"`) | `288770796c1e3161eb0621bc47e55c604dda44ce39de393feb3791b2c49623e0` |
| `v5b-framing-boundary-b` | `bundle` | `FILE:`/`SIZE:` anti-collision pair (`a.txt="1"`, `b.txt="23"`, MUST differ from `v5a`) | `a58840803a844c0186c47c8d44e2a6868effdb7db7f782e1251e8f5c57b003a4` |

<!-- vericrate:conformance-vectors:v1:start -->
```json
{
  "schema_version": "1.0",
  "vectors": [
    {
      "id": "v1-minimal-pack-lf",
      "kind": "bundle",
      "files_b64": {
        "SKILL.md": "IyBEZW1vClJ1biB2ZXJpZnkucHkuCg==",
        "verify.py": "cHJpbnQoIm9rIikK",
        "vericrate.json": "ewogICJpZCI6ICJjb25mb3JtYW5jZS1kZW1vIiwKICAia2luZCI6ICJwYWNrIiwKICAic2NoZW1hX3ZlcnNpb24iOiAiMS4wIiwKICAidmVyaWZpY2F0aW9uIjogewogICAgInRpZXJfcmVhY2hlZCI6IDEKICB9LAogICJ2ZXJzaW9uIjogIjEuMC4wIgp9Cg=="
      },
      "empty_dirs": [],
      "expected_included_files": [
        "SKILL.md",
        "vericrate.json",
        "verify.py"
      ],
      "expected_canonical_manifest_utf8": "{\"id\":\"conformance-demo\",\"kind\":\"pack\",\"schema_version\":\"1.0\",\"verification\":{\"tier_reached\":1},\"version\":\"1.0.0\"}",
      "expected_sha256": "325946ee27705ded35040356e2c429ea92f11a667683f2b66f91a34a54aeb5f7"
    },
    {
      "id": "v2-bom-crlf-cr-seal-idempotency",
      "kind": "bundle",
      "files_b64": {
        "SKILL.md": "77u/IyBEZW1vDQpSdW4gdmVyaWZ5LnB5Lg0K",
        "verify.py": "cHJpbnQoIm9rIikN",
        "vericrate.json": "77u/ew0KICAgICJ2ZXJzaW9uIjogIjEuMC4wIiwNCiAgICAiYnVuZGxlX3NoYTI1NiI6ICJhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhYWFhIiwNCiAgICAidmVyaWZpY2F0aW9uIjogew0KICAgICAgICAiYmFkZ2VfcGF0aCI6ICIvYmFkZ2UvY29uZm9ybWFuY2UtZGVtby5zdmciLA0KICAgICAgICAiZW5naW5lX3ZlcnNpb24iOiAidmVyaWNyYXRlLWNsaS8wLjIuNCIsDQogICAgICAgICJyZWNlaXB0X3BhdGgiOiAiL3JlY2VpcHRzL2NvbmZvcm1hbmNlLWRlbW8uanNvbiIsDQogICAgICAgICJ0aWVyX3JlYWNoZWQiOiAxLA0KICAgICAgICAidmVyaWZpZWRfYXQiOiAiMjAyNi0xMi0yM1QwMDowMDowMFoiDQogICAgfSwNCiAgICAic2NoZW1hX3ZlcnNpb24iOiAiMS4wIiwNCiAgICAia2luZCI6ICJwYWNrIiwNCiAgICAiaWQiOiAiY29uZm9ybWFuY2UtZGVtbyINCn0NCg==",
        ".DS_Store": "anVuaw==",
        "Thumbs.db": "anVuaw==",
        "__pycache__/verify.cpython-312.pyc": "AAEC"
      },
      "empty_dirs": [
        "empty_dir"
      ],
      "expected_included_files": [
        "SKILL.md",
        "vericrate.json",
        "verify.py"
      ],
      "expected_sha256": "325946ee27705ded35040356e2c429ea92f11a667683f2b66f91a34a54aeb5f7"
    },
    {
      "id": "v3-unicode-nested-manifest",
      "kind": "bundle",
      "files_b64": {
        "SKILL.md": "IyDqt5zsuZkK",
        "examples/pass.json": "eyJvayI6IHRydWV9Cg==",
        "examples/vericrate.json": "ewogICJidW5kbGVfc2hhMjU2IjogImtlcHQtdmVyYmF0aW0iLAogICJ6IjogMSwKICAiYSI6IDIKfQ0K",
        "vericrate.json": "ewogICJpZCI6ICJ1bmljb2RlLXBhY2siLAogICJraW5kIjogInBhY2siLAogICJzY2hlbWFfdmVyc2lvbiI6ICIxLjAiLAogICJ0aXRsZSI6ICLqsoDspp0gwrcgVsOpcmlmaWVyIiwKICAidmVyaWZpY2F0aW9uIjogewogICAgInRpZXJfcmVhY2hlZCI6IDEKICB9LAogICJ2ZXJzaW9uIjogIjEuMC4wIgp9Cg=="
      },
      "empty_dirs": [],
      "expected_included_files": [
        "SKILL.md",
        "examples/pass.json",
        "examples/vericrate.json",
        "vericrate.json"
      ],
      "expected_canonical_manifest_utf8": "{\"id\":\"unicode-pack\",\"kind\":\"pack\",\"schema_version\":\"1.0\",\"title\":\"검증 · Vérifier\",\"verification\":{\"tier_reached\":1},\"version\":\"1.0.0\"}",
      "expected_sha256": "95142892ddc522e83e5f7ab4f1e4b7759a7dab884b949654972713d52e889069"
    },
    {
      "id": "v4-registry-record",
      "kind": "record",
      "record": {
        "bundle_sha256": "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        "id": "conformance-spec",
        "kind": "registry",
        "schema_version": "1.0",
        "title": "Équivalence · 검증",
        "verification": {
          "badge_path": "/badge/conformance-spec.svg",
          "engine_version": "vericrate-cli/0.2.4",
          "receipt_path": "/receipts/conformance-spec.json",
          "tier_reached": 2,
          "verified_at": "2026-12-23T00:00:00Z"
        },
        "version": "1.0.0"
      },
      "expected_canonical_manifest_utf8": "{\"id\":\"conformance-spec\",\"kind\":\"registry\",\"schema_version\":\"1.0\",\"title\":\"Équivalence · 검증\",\"verification\":{\"tier_reached\":2},\"version\":\"1.0.0\"}",
      "expected_sha256": "c49c2f946e83d5a1665fab8432b79fec4ea5ef41d91f2bf9a5367095f90a3ef7"
    },
    {
      "id": "v5a-framing-boundary-a",
      "kind": "bundle",
      "files_b64": {
        "a.txt": "MTI=",
        "b.txt": "Mw=="
      },
      "empty_dirs": [],
      "expected_included_files": [
        "a.txt",
        "b.txt"
      ],
      "expected_sha256": "288770796c1e3161eb0621bc47e55c604dda44ce39de393feb3791b2c49623e0"
    },
    {
      "id": "v5b-framing-boundary-b",
      "kind": "bundle",
      "files_b64": {
        "a.txt": "MQ==",
        "b.txt": "MjM="
      },
      "empty_dirs": [],
      "expected_included_files": [
        "a.txt",
        "b.txt"
      ],
      "expected_sha256": "a58840803a844c0186c47c8d44e2a6868effdb7db7f782e1251e8f5c57b003a4"
    }
  ]
}
```
<!-- vericrate:conformance-vectors:v1:end -->

---

## 9. Local Reproducibility Check

Verify any pack directory's canonical `bundle_sha256` locally with zero external dependencies:

```bash
uvx vericrate check pack ./packs/zero-error-financial-reconciler --json
```
