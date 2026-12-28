"""Normative cross-implementation conformance tests for docs/CANONICALIZATION.md.

Parses the JSON conformance vector block directly from `docs/CANONICALIZATION.md` and
cross-checks every vector against BOTH:
  1. The Python reference implementation (`vericrate_cli.hashing`)
  2. An independent pure-Node.js (`node:crypto`) implementation built strictly from the spec
"""

from __future__ import annotations

import base64
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "packages" / "cli"))

from vericrate_cli.hashing import (
    canonical_manifest_for_hash,
    compute_bundle_sha256,
    compute_record_sha256,
)

CANON_DOC_PATH = ROOT / "docs" / "CANONICALIZATION.md"

_NODE_INDEPENDENT_HASHER = r"""
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');

const IGNORED_DIRS = new Set([
  '.git', '__pycache__', '.pytest_cache', '.mypy_cache', '.ruff_cache',
  'node_modules', '.venv', 'venv',
]);
const IGNORED_FILES = new Set(['.DS_Store', 'Thumbs.db', 'desktop.ini']);
const TEXT_EXTS = new Set([
  '.md', '.txt', '.json', '.yaml', '.yml', '.py', '.lean', '.toml',
  '.mdc', '.svg', '.xml', '.csv', '.tsv',
]);
const TEXT_FILENAMES = new Set(['lean-toolchain', 'LICENSE']);
const MANIFEST_NAMES = new Set(['vericrate.json']);

function compareCodePoints(a, b) {
  const ca = Array.from(a);
  const cb = Array.from(b);
  const n = Math.min(ca.length, cb.length);
  for (let i = 0; i < n; i++) {
    const diff = ca[i].codePointAt(0) - cb[i].codePointAt(0);
    if (diff !== 0) return diff;
  }
  return ca.length - cb.length;
}

function canonicalJsonStringify(val) {
  if (val === null || typeof val !== 'object') {
    return JSON.stringify(val);
  }
  if (Array.isArray(val)) {
    return '[' + val.map(canonicalJsonStringify).join(',') + ']';
  }
  const keys = Object.keys(val).sort(compareCodePoints);
  return '{' + keys.map((k) => JSON.stringify(k) + ':' + canonicalJsonStringify(val[k])).join(',') + '}';
}

function canonicalManifestBytes(obj) {
  const cloned = JSON.parse(JSON.stringify(obj));
  delete cloned.bundle_sha256;
  if (cloned.verification && typeof cloned.verification === 'object' && !Array.isArray(cloned.verification)) {
    delete cloned.verification.verified_at;
    delete cloned.verification.engine_version;
    delete cloned.verification.receipt_path;
    delete cloned.verification.badge_path;
  }
  return Buffer.from(canonicalJsonStringify(cloned), 'utf8');
}

function stripLeadingUtf8Bom(buf) {
  if (buf.length >= 3 && buf[0] === 0xef && buf[1] === 0xbb && buf[2] === 0xbf) {
    return buf.subarray(3);
  }
  return buf;
}

function walkFiles(rootDir) {
  const results = [];
  function walk(curDir, relPrefix) {
    for (const entry of fs.readdirSync(curDir, { withFileTypes: true })) {
      const relPosix = relPrefix ? `${relPrefix}/${entry.name}` : entry.name;
      const full = path.join(curDir, entry.name);
      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        walk(full, relPosix);
      } else if (entry.isFile()) {
        if (IGNORED_FILES.has(entry.name) || entry.name.endsWith('.pyc') || entry.name.endsWith('.pyo')) continue;
        results.push([relPosix, full]);
      }
    }
  }
  walk(rootDir, '');
  results.sort((a, b) => compareCodePoints(a[0], b[0]));
  return results;
}

function computeBundleSha256(packDir) {
  const files = walkFiles(packDir);
  const hash = crypto.createHash('sha256');
  const included = [];
  for (const [relPosix, full] of files) {
    included.push(relPosix);
    const base = path.posix.basename(relPosix);
    const ext = path.posix.extname(base).toLowerCase();
    const raw = fs.readFileSync(full);
    let payload;
    if (!relPosix.includes('/') && MANIFEST_NAMES.has(base)) {
      const obj = JSON.parse(stripLeadingUtf8Bom(raw).toString('utf8'));
      payload = canonicalManifestBytes(obj);
    } else if (TEXT_EXTS.has(ext) || TEXT_FILENAMES.has(base)) {
      const text = stripLeadingUtf8Bom(raw).toString('utf8').replace(/\r\n/g, '\n').replace(/\r/g, '\n');
      payload = Buffer.from(text, 'utf8');
    } else {
      payload = raw;
    }
    hash.update(`FILE:${relPosix}\nSIZE:${payload.length}\n`, 'utf8');
    hash.update(payload);
    hash.update('\n', 'utf8');
  }
  return { sha256: hash.digest('hex'), included };
}

const req = JSON.parse(fs.readFileSync(0, 'utf8'));
if (req.mode === 'bundle') {
  console.log(JSON.stringify(computeBundleSha256(req.path)));
} else if (req.mode === 'record') {
  const canon = canonicalManifestBytes(req.record);
  const sha256 = crypto.createHash('sha256').update(canon).digest('hex');
  console.log(JSON.stringify({ sha256, canonical_utf8: canon.toString('utf8') }));
} else {
  throw new Error('Unknown mode: ' + req.mode);
}
"""


def _extract_doc_conformance_vectors() -> dict[str, Any]:
    text = CANON_DOC_PATH.read_text(encoding="utf-8")
    match = re.search(
        r"<!--\s*vericrate:conformance-vectors:v1:start\s*-->\s*```json\s*(.*?)\s*```\s*<!--\s*vericrate:conformance-vectors:v1:end\s*-->",
        text,
        flags=re.DOTALL,
    )
    if not match:
        raise AssertionError("Could not locate normative conformance vector JSON block in docs/CANONICALIZATION.md")
    return json.loads(match.group(1))


def _materialize_bundle_vector(base: Path, vector: dict[str, Any]) -> Path:
    pack_dir = base / vector["id"]
    pack_dir.mkdir(parents=True, exist_ok=True)
    for empty_dir in vector.get("empty_dirs") or []:
        (pack_dir / empty_dir).mkdir(parents=True, exist_ok=True)
    for rel_posix, b64_content in vector["files_b64"].items():
        dst = pack_dir / rel_posix
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(base64.b64decode(b64_content))
    return pack_dir


class TestCanonicalizationConformance(unittest.TestCase):
    def test_python_reference_matches_all_docs_conformance_vectors(self) -> None:
        doc_text = CANON_DOC_PATH.read_text(encoding="utf-8")
        spec = _extract_doc_conformance_vectors()
        self.assertEqual(spec["schema_version"], "1.0")
        vectors = spec["vectors"]
        self.assertGreaterEqual(len(vectors), 6)

        digests_by_id: dict[str, str] = {}
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            for vec in vectors:
                vid = vec["id"]
                with self.subTest(vector=vid):
                    # Markdown summary table in docs/CANONICALIZATION.md must list every vector ID & expected digest
                    self.assertIn(f"`{vid}`", doc_text)
                    self.assertIn(f"`{vec['expected_sha256']}`", doc_text)

                    if vec["kind"] == "bundle":
                        pack_dir = _materialize_bundle_vector(t, vec)
                        actual_sha, included = compute_bundle_sha256(pack_dir)
                        self.assertEqual(included, vec["expected_included_files"])
                        self.assertEqual(actual_sha, vec["expected_sha256"])
                        if "expected_canonical_manifest_utf8" in vec:
                            manifest_obj = json.loads(
                                (pack_dir / "vericrate.json").read_text(encoding="utf-8-sig")
                            )
                            self.assertEqual(
                                canonical_manifest_for_hash(manifest_obj).decode("utf-8"),
                                vec["expected_canonical_manifest_utf8"],
                            )
                        digests_by_id[vid] = actual_sha
                    elif vec["kind"] == "record":
                        actual_canon = canonical_manifest_for_hash(vec["record"]).decode("utf-8")
                        actual_sha = compute_record_sha256(vec["record"])
                        self.assertEqual(actual_canon, vec["expected_canonical_manifest_utf8"])
                        self.assertEqual(actual_sha, vec["expected_sha256"])
                        digests_by_id[vid] = actual_sha
                    else:
                        self.fail(f"Unknown conformance vector kind: {vec['kind']!r}")

        # Cross-vector normative invariants
        self.assertEqual(
            digests_by_id["v1-minimal-pack-lf"],
            digests_by_id["v2-bom-crlf-cr-seal-idempotency"],
        )
        self.assertNotEqual(
            digests_by_id["v5a-framing-boundary-a"],
            digests_by_id["v5b-framing-boundary-b"],
        )

    def test_independent_nodejs_implementation_matches_python_on_all_vectors_and_live_repo(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("Node.js not available for cross-language canonicalization check")

        def run_node(req: dict[str, Any]) -> dict[str, Any]:
            proc = subprocess.run(
                [node_bin, "-e", _NODE_INDEPENDENT_HASHER],
                input=json.dumps(req, ensure_ascii=False),
                capture_output=True,
                text=True,
                encoding="utf-8",
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            return json.loads(proc.stdout)

        spec = _extract_doc_conformance_vectors()
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            for vec in spec["vectors"]:
                with self.subTest(node_vector=vec["id"]):
                    if vec["kind"] == "bundle":
                        pack_dir = _materialize_bundle_vector(t, vec)
                        node_res = run_node({"mode": "bundle", "path": str(pack_dir)})
                        self.assertEqual(node_res["included"], vec["expected_included_files"])
                        self.assertEqual(node_res["sha256"], vec["expected_sha256"])
                    else:
                        node_res = run_node({"mode": "record", "record": vec["record"]})
                        self.assertEqual(node_res["canonical_utf8"], vec["expected_canonical_manifest_utf8"])
                        self.assertEqual(node_res["sha256"], vec["expected_sha256"])

        # Cross-check ALL live /library packs & ALL live /registry records across Python and Node.js
        pack_dirs = sorted(p for p in (ROOT / "packs").iterdir() if p.is_dir() and not p.name.startswith("."))
        self.assertGreaterEqual(len(pack_dirs), 12)
        for pack_dir in pack_dirs:
            with self.subTest(live_pack=pack_dir.name):
                py_pack_sha, py_pack_inc = compute_bundle_sha256(pack_dir)
                node_pack = run_node({"mode": "bundle", "path": str(pack_dir)})
                self.assertEqual(node_pack["included"], py_pack_inc)
                self.assertEqual(node_pack["sha256"], py_pack_sha)

        reg_files = sorted((ROOT / "registry").glob("*.json"))
        self.assertGreaterEqual(len(reg_files), 29)
        for reg_file in reg_files:
            with self.subTest(live_registry=reg_file.name):
                reg_doc = json.loads(reg_file.read_text(encoding="utf-8-sig"))
                py_reg_sha = compute_record_sha256(reg_doc)
                node_reg = run_node({"mode": "record", "record": reg_doc})
                self.assertEqual(node_reg["sha256"], py_reg_sha)
                self.assertEqual(py_reg_sha, reg_doc["bundle_sha256"])

        # Verify numeric-string key ordering & astral-plane codepoint parity between Python and Node.js
        edge_record = {"b": 1, "10": 2, "2": 3, "a": 4, "\uff01": 5, "\U0001f600": 6}
        py_edge = canonical_manifest_for_hash(edge_record).decode("utf-8")
        node_edge = run_node({"mode": "record", "record": edge_record})
        self.assertEqual(node_edge["canonical_utf8"], py_edge)
        self.assertEqual(node_edge["sha256"], compute_record_sha256(edge_record))

        # Verify directory-segment-only IGNORED_DIRS parity (leaf file named `venv` included, `.pyc` excluded)
        from vericrate_cli.installer import _collect_pack_assets

        with tempfile.TemporaryDirectory() as tmp_edge:
            ep = Path(tmp_edge) / "edge-pack"
            (ep / "venv_dir").mkdir(parents=True)
            (ep / "venv").write_text("leaf file named venv\n", encoding="utf-8")
            (ep / ".pyc").write_bytes(b"\x00\x01")
            (ep / "__pycache__").mkdir()
            (ep / "__pycache__" / "ignored.py").write_text("x = 1\n", encoding="utf-8")
            py_sha, py_inc = compute_bundle_sha256(ep)
            node_edge_pack = run_node({"mode": "bundle", "path": str(ep)})
            inst_inc = [rel for rel, _ in _collect_pack_assets(ep)]
            self.assertEqual(py_inc, ["venv"])
            self.assertEqual(node_edge_pack["included"], py_inc)
            self.assertEqual(inst_inc, py_inc)
            self.assertEqual(node_edge_pack["sha256"], py_sha)

    def test_docs_canonicalization_constants_match_hashing_py(self) -> None:
        from vericrate_cli.hashing import (
            IGNORED_DIRS,
            IGNORED_FILES,
            MANIFEST_NAMES,
            TEXT_EXTENSIONS,
            TEXT_FILENAMES,
        )

        doc_text = CANON_DOC_PATH.read_text(encoding="utf-8")
        for token in sorted(IGNORED_DIRS | IGNORED_FILES | TEXT_EXTENSIONS | TEXT_FILENAMES | MANIFEST_NAMES):
            self.assertIn(f"`{token}`", doc_text, f"docs/CANONICALIZATION.md missing normative constant `{token}`")

    def test_extensionless_license_crlf_lf_parity_python_and_node(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("Node.js not available for cross-language canonicalization check")

        with tempfile.TemporaryDirectory() as tmp:
            p_lf = Path(tmp) / "lic-lf"
            p_crlf = Path(tmp) / "lic-crlf"
            for d, lic_bytes in (
                (p_lf, b"MIT License\nPermission is hereby granted.\n"),
                (p_crlf, b"\xef\xbb\xbfMIT License\r\nPermission is hereby granted.\r\n"),
            ):
                d.mkdir()
                (d / "vericrate.json").write_text('{"id":"lic-demo","kind":"pack"}\n', encoding="utf-8")
                (d / "LICENSE").write_bytes(lic_bytes)

            py_lf, inc_lf = compute_bundle_sha256(p_lf)
            py_crlf, inc_crlf = compute_bundle_sha256(p_crlf)
            self.assertEqual(inc_lf, ["LICENSE", "vericrate.json"])
            self.assertEqual(inc_crlf, inc_lf)
            self.assertEqual(py_lf, py_crlf)

            for d in (p_lf, p_crlf):
                proc = subprocess.run(
                    [node_bin, "-e", _NODE_INDEPENDENT_HASHER],
                    input=json.dumps({"mode": "bundle", "path": str(d)}),
                    capture_output=True,
                    text=True,
                    encoding="utf-8",
                    check=False,
                )
                self.assertEqual(proc.returncode, 0, proc.stderr)
                node_res = json.loads(proc.stdout)
                self.assertEqual(node_res["included"], inc_lf)
                self.assertEqual(node_res["sha256"], py_lf)

    def test_docs_canonicalization_tier1_nongoals_and_key_rotation_spec(self) -> None:
        doc_text = CANON_DOC_PATH.read_text(encoding="utf-8")
        for expected in (
            "Four-Layer Tier 0 + Tier 1 Verification Composition",
            "_sanitized_child_env",
            "RLIMIT_CPU",
            "RLIMIT_FSIZE",
            "_ImmutableBuiltins",
            "sys.addaudithook",
            "Explicit Non-Goal",
            "NOT",
            "OS, kernel",
            ".so",
            ".pyd",
            ".dll",
            "RLIMIT_AS",
            "RLIMIT_NPROC",
            "CLONE_NEWNET",
            "python3 verify.py",
            "--network=none",
            "seccomp",
            "vericrate-catalog-keyring-v1",
            "catalog_seq",
            ".vericrate/catalog-state.json",
            "--min-catalog-seq",
        ):
            self.assertIn(expected, doc_text, f"docs/CANONICALIZATION.md missing required spec token: {expected!r}")


if __name__ == "__main__":
    unittest.main()
