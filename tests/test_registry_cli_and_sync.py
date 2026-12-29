"""Unit & E2E tests for `/registry` init, `registry seal` CLI, and `build-catalog --sync-fallbacks`."""

from __future__ import annotations

import contextlib
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
CLI_DIR = ROOT / "packages" / "cli"
SCRIPTS_DIR = ROOT / "scripts"
TESTS_DIR = ROOT / "tests"
for _p in (str(CLI_DIR), str(SCRIPTS_DIR), str(TESTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import vc_audit  # noqa: E402
from vericrate_cli import __version__ as CLI_VERSION  # noqa: E402
from vericrate_cli.catalog_builder import build_catalog  # noqa: E402
from vericrate_cli.catalog_signing import generate_catalog_keypair_files  # noqa: E402
from vericrate_cli.cli import main as cli_main  # noqa: E402
from vericrate_cli.init_cmd import _normalize_git_remote_url, init_manifest  # noqa: E402
from vericrate_cli.installer import get_item_info, install_pack, list_catalog_items  # noqa: E402
from vericrate_cli.lean_checker import check_lean_repo  # noqa: E402
from vericrate_cli.pr_verifier import verify_pr_submissions  # noqa: E402
from vericrate_cli.registry_record import (  # noqa: E402
    ERR_GATED_DISALLOWED,
    ERR_INVALID_COMMIT_SHA,
    ERR_INVALID_RECORD,
    ERR_RECORD_ALREADY_EXISTS,
    ERR_RECORD_SHA256_MISMATCH,
    ERR_SLUG_FILENAME_MISMATCH,
    ERR_SYMLINK_REJECTED,
    ZERO_COMMIT_SHA,
    RegistryRecordError,
    build_install_snippets,
    validate_registry_record_integrity,
)

from test_init_installer_catalog import _create_clean_pack_with_examples  # noqa: E402

SCHEMA_PATH = ROOT / "schemas" / "verified-item.schema.json"
SAMPLE_SHA = "1234567890abcdef1234567890abcdef12345678"


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", "-C", str(cwd), *args],
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=True,
    )
    return proc.stdout.strip()


def _create_lean_repo(
    repo_dir: Path,
    *,
    license_text: str = "Apache License\nVersion 2.0, January 2004\n",
    remote_url: str | None = None,
    with_git: bool = True,
    with_statement: bool = False,
    with_toolchain: bool = False,
) -> str | None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    (repo_dir / "LICENSE").write_text(license_text, encoding="utf-8")
    (repo_dir / "README.md").write_text(
        f"# {repo_dir.name}\n\nIndependent Lean 4 formalization of elementary arithmetic identities.\n",
        encoding="utf-8",
    )
    if with_statement:
        (repo_dir / "CoreStatement.lean").write_text(
            "def addZeroStmt : Prop := ∀ n : Nat, n + 0 = n\n",
            encoding="utf-8",
        )
        (repo_dir / "CoreProof.lean").write_text(
            "import CoreStatement\ntheorem addZeroThm : addZeroStmt := fun n => Nat.add_zero n\n",
            encoding="utf-8",
        )
    else:
        (repo_dir / "Main.lean").write_text(
            "theorem zero_add_thm (n : Nat) : 0 + n = n := Nat.zero_add n\n",
            encoding="utf-8",
        )
    if with_toolchain:
        (repo_dir / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n", encoding="utf-8")

    if not with_git:
        return None

    _git(repo_dir, "init")
    _git(repo_dir, "config", "user.name", "External Researcher")
    _git(repo_dir, "config", "user.email", "researcher@users.noreply.github.com")
    _git(repo_dir, "add", ".")
    _git(repo_dir, "commit", "-m", "Initial Lean 4 proof")
    if remote_url is not None:
        _git(repo_dir, "remote", "add", "origin", remote_url)
    return _git(repo_dir, "rev-parse", "HEAD")


def _seed_sync_repo(repo: Path, *, include_gated: bool = False) -> tuple[Path, Path]:
    shutil.copytree(ROOT / "schemas", repo / "schemas")
    (repo / "packages" / "cli" / "vericrate_cli").mkdir(parents=True)
    (repo / "packages" / "cli" / "vericrate_cli" / "__init__.py").write_text(
        f'__version__ = "{CLI_VERSION}"\n', encoding="utf-8"
    )
    mcp_fb = repo / "packages" / "mcp" / "catalog.fallback.json"
    plugin_fb = repo / "plugins" / "vericrate" / "scripts" / "catalog.fallback.json"
    mcp_fb.parent.mkdir(parents=True, exist_ok=True)
    plugin_fb.parent.mkdir(parents=True, exist_ok=True)
    sentinel = b'{"sentinel":"untouched"}\n'
    mcp_fb.write_bytes(sentinel)
    plugin_fb.write_bytes(sentinel)
    _create_clean_pack_with_examples(repo / "packs", slug="public-seed-pack", gated=False)
    if include_gated:
        _create_clean_pack_with_examples(repo / "packs", slug="paid-gated-pack", gated=True)
    return mcp_fb, plugin_fb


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


class TestRegistryInitSealAndSyncFallbacks(unittest.TestCase):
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

    def test_git_remote_normalization_strips_credentials_query_fragment_and_converts_ssh(self) -> None:
        secret = "SYNTHETIC_CRED_SECRET_987654"
        cases = [
            ("git@github.com:external-org/lean-proof.git", "https://github.com/external-org/lean-proof"),
            ("git@gitlab.com:group/sub/proof-repo.git/", "https://gitlab.com/group/sub/proof-repo"),
            ("user@github.com:external-org/lean-proof.git?ref=main#top", "https://github.com/external-org/lean-proof"),
            ("ssh://git@github.com/external-org/lean-proof.git", "https://github.com/external-org/lean-proof"),
            ("ssh://git@github.com:22/external-org/lean-proof.git", "https://github.com/external-org/lean-proof"),
            (f"git+ssh://bot:{secret}@codeberg.org:22/math/spec.git?x=1#y", "https://codeberg.org/math/spec"),
            (f"https://bot:{secret}@GitHub.COM:443/External-Org/Spec.git/?tab=readme#sec", "https://github.com/External-Org/Spec"),
            (f"https://{secret}@git.example.org:8443/org/spec.git?token=q#frag", "https://git.example.org:8443/org/spec"),
        ]
        for raw, expected in cases:
            with self.subTest(raw=raw):
                got = _normalize_git_remote_url(raw)
                self.assertEqual(got, expected)
                self.assertNotIn(secret, got)

        bad_cases = [
            "",
            "   ",
            f"http://user:{secret}@github.com/org/repo.git",
            f"git://user:{secret}@github.com/org/repo.git",
            "file:///tmp/local-bare.git",
            "C:\\Users\\alice\\local-bare.git",
            "/tmp/local-bare.git",
            f"https://user:{secret}@localhost/org/repo.git",
            f"https://user:{secret}@127.0.0.1/org/repo.git",
            f"https://user:{secret}@github.com:99999/org/repo.git",
            f"ssh://user:{secret}@git.example.org:2222/org/repo.git",
            f"ssh://git:{secret}@ssh.github.com:443/org/repo.git",
            f"git+ssh://git:{secret}@github.com:443/org/repo.git",
            "ssh://git@ssh.github.com/org/repo.git",
            "ssh://git@altssh.gitlab.com/org/repo.git",
            "git@ssh.github.com:org/repo.git",
            "git@altssh.gitlab.com:org/repo.git",
            f"user:{secret}@github.com:external-org/lean-proof.git?ref=main#top",
            f"evil.example:{secret}@github.com:org/repo.git",
            f"https://user:{secret}@github.com/org/repo\nnewline",
        ]
        for bad in bad_cases:
            with self.subTest(bad=bad):
                with self.assertRaises(ValueError) as ctx:
                    _normalize_git_remote_url(bad)
                self.assertNotIn(secret, str(ctx.exception))
                self.assertIsNone(ctx.exception.__cause__)

    def test_init_local_registry_ssh_creds_nongit_fail_closed_parent_bleed_and_pack_override(self) -> None:
        secret = "DO_NOT_LEAK_TOKEN_44321"
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)

            # 1. Local git Lean repo with credential-bearing HTTPS remote + query/fragment -> <slug>.json, zero secret leak
            repo_cred = t / "External-Cred-Proof"
            sha_cred = _create_lean_repo(
                repo_cred,
                remote_url=f"https://ci-bot:{secret}@github.com/external-lab/External-Cred-Proof.git?ref=main#readme",
                with_git=True,
                with_statement=True,
                with_toolchain=True,
            )
            assert sha_cred is not None

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(["init", str(repo_cred), "--kind", "registry", "--json"])
            self.assertEqual(rc, 0, buf.getvalue())
            out_text = buf.getvalue()
            self.assertNotIn(secret, out_text)
            payload = json.loads(out_text)
            self.assertEqual(payload["kind"], "registry")
            out_path = Path(payload["output"])
            self.assertEqual(out_path.name, "external-cred-proof.json")
            self.assertTrue(out_path.is_file())
            disk_bytes = out_path.read_bytes()
            self.assertNotIn(secret.encode("utf-8"), disk_bytes)
            self.assertNotIn(b"\r", disk_bytes)
            self.assertFalse(disk_bytes.startswith(b"\xef\xbb\xbf"))

            rec = json.loads(disk_bytes.decode("utf-8"))
            self.assertEqual(rec["id"], "external-cred-proof")
            self.assertEqual(rec["kind"], "registry")
            self.assertEqual(rec["track"], "formal-spec")
            self.assertEqual(rec["license"], "Apache-2.0")
            self.assertEqual(rec["targets"], ["lean4", "mcp"])
            self.assertIs(rec["permissions"]["secrets_access"], False)
            self.assertIs(rec["payload"]["gated"], False)
            self.assertEqual(rec["repository"]["url"], "https://github.com/external-lab/External-Cred-Proof")
            self.assertEqual(rec["repository"]["commit_sha"], sha_cred)
            self.assertEqual(rec["repository"]["statement_path"], "CoreStatement.lean")
            self.assertEqual(rec["verification"]["toolchain"], "leanprover/lean4:v4.36.0")
            self.assertEqual(
                rec["public_spec"]["install_command"],
                build_install_snippets(rec)["lean4"],
            )
            self.assertEqual(
                validate_registry_record_integrity(rec, record_path=out_path, schema_path=SCHEMA_PATH),
                [],
            )

            # No-clobber without --force, overwrite succeeds with --force
            with self.assertRaises(RegistryRecordError) as ctx_dup:
                init_manifest(str(repo_cred), kind="registry", force=False)
            self.assertEqual(ctx_dup.exception.findings[0]["code"], ERR_RECORD_ALREADY_EXISTS)
            forced = init_manifest(str(repo_cred), kind="registry", force=True)
            self.assertTrue(forced["ok"])

            # 2. SSH remote + --slug override (repo name != slug) + explicit --output <slug>.json
            repo_ssh = t / "upstream-lean-repo"
            sha_ssh = _create_lean_repo(
                repo_ssh,
                remote_url="git@github.com:other-org/upstream-lean-repo.git",
                with_git=True,
                with_statement=False,
            )
            custom_out = t / "out-reg" / "custom-alias-spec.json"
            res_ssh = init_manifest(
                str(repo_ssh),
                kind="registry",
                slug="custom-alias-spec",
                output_path=custom_out,
            )
            self.assertTrue(res_ssh["ok"])
            self.assertEqual(res_ssh["manifest"]["id"], "custom-alias-spec")
            self.assertEqual(res_ssh["manifest"]["repository"]["url"], "https://github.com/other-org/upstream-lean-repo")
            self.assertEqual(res_ssh["manifest"]["repository"]["commit_sha"], sha_ssh)
            self.assertNotIn("statement_path", res_ssh["manifest"]["repository"])
            self.assertEqual(
                validate_registry_record_integrity(res_ssh["manifest"], record_path=custom_out, schema_path=SCHEMA_PATH),
                [],
            )

            # Filename mismatch fails closed without creating disk file
            bad_name_out = t / "out-reg" / "mismatched-name.json"
            with self.assertRaises(RegistryRecordError) as ctx_mm:
                init_manifest(str(repo_ssh), kind="registry", slug="custom-alias-spec", output_path=bad_name_out)
            self.assertEqual(ctx_mm.exception.findings[0]["code"], ERR_SLUG_FILENAME_MISMATCH)
            self.assertFalse(bad_name_out.exists())

            # 3. Non-git directory MUST fail closed (no fake kpcpark URL, no 0000... SHA) — even inside a parent git repo!
            non_git_inside = repo_ssh / "nested-nongit-lean"
            _create_lean_repo(non_git_inside, with_git=False)
            with self.assertRaises(ValueError) as ctx_ng:
                init_manifest(str(non_git_inside), kind="auto")
            msg_ng = str(ctx_ng.exception)
            self.assertIn("--repo-url", msg_ng)
            self.assertIn("--commit-sha", msg_ng)
            self.assertNotIn("kpcpark", msg_ng)
            self.assertFalse((non_git_inside / "nested-nongit-lean.json").exists())

            # Passing explicit --repo-url & --commit-sha succeeds cleanly on the non-git dir
            res_ng = init_manifest(
                str(non_git_inside),
                kind="registry",
                repo_url="git@codeberg.org:indep/nested-proof.git",
                commit_sha=SAMPLE_SHA,
            )
            self.assertTrue(res_ng["ok"])
            self.assertEqual(Path(res_ng["output"]).name, "nested-nongit-lean.json")
            self.assertEqual(res_ng["manifest"]["repository"]["url"], "https://codeberg.org/indep/nested-proof")
            self.assertEqual(res_ng["manifest"]["repository"]["commit_sha"], SAMPLE_SHA)
            self.assertEqual(
                validate_registry_record_integrity(
                    res_ng["manifest"], record_path=Path(res_ng["output"]), schema_path=SCHEMA_PATH
                ),
                [],
            )

            # All-zero SHA explicitly rejected
            with self.assertRaises(ValueError):
                init_manifest(
                    str(non_git_inside),
                    kind="registry",
                    repo_url="https://github.com/org/repo",
                    commit_sha="0" * 40,
                    force=True,
                )

            # 4. --kind pack overrides Lean auto-detection and emits vericrate.json
            res_pack = init_manifest(str(non_git_inside), kind="pack")
            self.assertTrue(res_pack["ok"])
            self.assertEqual(res_pack["kind"], "pack")
            self.assertEqual(Path(res_pack["output"]).name, "vericrate.json")
            self.assertEqual(res_pack["manifest"]["kind"], "pack")

    def test_init_github_url_kind_modes_credential_rejection_and_missing_sha(self) -> None:
        secret = "SYNTHETIC_GH_SECRET_112233"

        class _FakeResp:
            def __init__(self, obj: dict) -> None:
                self._raw = json.dumps(obj).encode("utf-8")

            def read(self, n: int = -1) -> bytes:
                return self._raw if n < 0 else self._raw[:n]

            def __enter__(self) -> _FakeResp:
                return self

            def __exit__(self, *args: object) -> None:
                return None

        def _make_urlopen(language: str = "Lean", sha: str | None = SAMPLE_SHA):
            def _fake_open(req, timeout: int = 15):  # noqa: ARG001
                if "/commits/" in req.full_url:
                    body = {"sha": sha} if sha is not None else {}
                    return _FakeResp(body)
                return _FakeResp(
                    {
                        "default_branch": "main",
                        "language": language,
                        "license": {"spdx_id": "Apache-2.0"},
                        "description": "External Lean 4 formalization for GitHub init verification.",
                    }
                )

            return _fake_open

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # Credential-bearing GitHub target URL rejected without echoing secret
            with self.assertRaises(ValueError) as ctx_u:
                init_manifest(f"https://bot:{secret}@github.com/ext-org/ext-lean", kind="registry")
            self.assertNotIn(secret, str(ctx_u.exception))

            # Auto-detects Lean -> kind=='registry', default filename <slug>.json
            prev_cwd = Path.cwd()
            os.chdir(t)
            try:
                with mock.patch("urllib.request.urlopen", side_effect=_make_urlopen(language="Lean")):
                    res_auto = init_manifest("https://github.com/ext-org/ext-lean.git#readme", kind="auto")
                self.assertEqual(res_auto["kind"], "registry")
                out_auto = Path(res_auto["output"])
                self.assertEqual(out_auto.name, "ext-lean.json")
                self.assertEqual(
                    validate_registry_record_integrity(
                        res_auto["manifest"], record_path=out_auto, schema_path=SCHEMA_PATH
                    ),
                    [],
                )

                # Explicit --kind registry works even when GitHub language != Lean
                out_forced = t / "custom-gh-spec.json"
                with mock.patch("urllib.request.urlopen", side_effect=_make_urlopen(language="Python")):
                    res_reg = init_manifest(
                        "https://github.com/ext-org/mixed-repo",
                        kind="registry",
                        slug="custom-gh-spec",
                        output_path=out_forced,
                    )
                self.assertEqual(res_reg["kind"], "registry")
                self.assertEqual(res_reg["manifest"]["id"], "custom-gh-spec")
                self.assertEqual(res_reg["manifest"]["targets"], ["lean4", "mcp"])

                # Explicit --kind pack works even when GitHub language == Lean -> <slug>.vericrate.json
                with mock.patch("urllib.request.urlopen", side_effect=_make_urlopen(language="Lean")):
                    res_pk = init_manifest("https://github.com/ext-org/lean-pack-repo", kind="pack")
                self.assertEqual(res_pk["kind"], "pack")
                self.assertEqual(Path(res_pk["output"]).name, "lean-pack-repo.vericrate.json")

                # Missing or all-zero commit SHA from API fails closed for registry
                for bad_sha in (None, "0" * 40):
                    with mock.patch("urllib.request.urlopen", side_effect=_make_urlopen(language="Lean", sha=bad_sha)):
                        with self.assertRaises(ValueError):
                            init_manifest("https://github.com/ext-org/broken-sha-repo", kind="registry")
            finally:
                os.chdir(prev_cwd)

    def test_cli_registry_seal_in_place_dry_run_check_and_structured_findings(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            repo_dir = t / "seal-cli-repo"
            _create_lean_repo(repo_dir, remote_url="https://github.com/ext-org/seal-cli-repo.git")
            reg_path = t / "seal-cli-spec.json"
            init_manifest(str(repo_dir), kind="registry", slug="seal-cli-spec", output_path=reg_path)

            # Edit summary without re-sealing -> --check MUST fail closed with ERR_RECORD_SHA256_MISMATCH
            rec = json.loads(reg_path.read_text(encoding="utf-8"))
            rec["summary"] = "Updated formalization summary requiring canonical bundle_sha256 re-sealing."
            reg_path.write_bytes(b"\xef\xbb\xbf" + (json.dumps(rec, indent=2) + "\r\n").encode("utf-8"))
            edited_bytes = reg_path.read_bytes()

            buf_chk = io.StringIO()
            with contextlib.redirect_stdout(buf_chk):
                rc_chk = cli_main(["registry", "seal", str(reg_path), "--check", "--json"])
            self.assertEqual(rc_chk, 1)
            chk_doc = json.loads(buf_chk.getvalue())
            self.assertFalse(chk_doc["ok"])
            self.assertEqual(chk_doc["findings"][0]["code"], ERR_RECORD_SHA256_MISMATCH)
            self.assertEqual(reg_path.read_bytes(), edited_bytes)

            # --dry-run succeeds without touching disk
            buf_dry = io.StringIO()
            with contextlib.redirect_stdout(buf_dry):
                rc_dry = cli_main(["registry", "seal", str(reg_path), "--dry-run", "--json"])
            self.assertEqual(rc_dry, 0, buf_dry.getvalue())
            dry_doc = json.loads(buf_dry.getvalue())
            self.assertTrue(dry_doc["ok"] and dry_doc["changed"] and dry_doc["needs_write"])
            self.assertFalse(dry_doc["written"])
            self.assertEqual(reg_path.read_bytes(), edited_bytes)

            # Live seal updates bundle_sha256, strips BOM/CRLF, and --check now passes
            buf_seal = io.StringIO()
            with contextlib.redirect_stdout(buf_seal):
                rc_seal = cli_main(["registry", "seal", str(reg_path), "--json"])
            self.assertEqual(rc_seal, 0, buf_seal.getvalue())
            seal_doc = json.loads(buf_seal.getvalue())
            self.assertTrue(seal_doc["ok"] and seal_doc["changed"] and seal_doc["written"])
            raw_after = reg_path.read_bytes()
            self.assertFalse(raw_after.startswith(b"\xef\xbb\xbf"))
            self.assertNotIn(b"\r", raw_after)

            buf_chk2 = io.StringIO()
            with contextlib.redirect_stdout(buf_chk2):
                rc_chk2 = cli_main(["registry", "seal", str(reg_path), "--check", "--json"])
            self.assertEqual(rc_chk2, 0, buf_chk2.getvalue())

            # Second seal is idempotent
            buf_idem = io.StringIO()
            with contextlib.redirect_stdout(buf_idem):
                rc_idem = cli_main(["registry", "seal", str(reg_path), "--json"])
            self.assertEqual(rc_idem, 0)
            idem_doc = json.loads(buf_idem.getvalue())
            self.assertFalse(idem_doc["changed"])
            self.assertFalse(idem_doc["written"])

            # Invalid gated record fails closed with structured RegistryRecordError.findings (0 bytes changed)
            gated_rec = json.loads(reg_path.read_text(encoding="utf-8"))
            gated_rec["payload"]["gated"] = True
            reg_path.write_text(json.dumps(gated_rec, indent=2) + "\n", encoding="utf-8")
            gated_bytes = reg_path.read_bytes()
            buf_bad = io.StringIO()
            with contextlib.redirect_stdout(buf_bad):
                rc_bad = cli_main(["registry", "seal", str(reg_path), "--json"])
            self.assertEqual(rc_bad, 1)
            bad_doc = json.loads(buf_bad.getvalue())
            self.assertFalse(bad_doc["ok"])
            self.assertIn(ERR_GATED_DISALLOWED, {f["code"] for f in bad_doc["findings"]})
            self.assertEqual(reg_path.read_bytes(), gated_bytes)

            # Missing file fails cleanly with structured ERR_INVALID_RECORD
            buf_miss = io.StringIO()
            with contextlib.redirect_stdout(buf_miss):
                rc_miss = cli_main(["registry", "seal", str(t / "missing-spec.json"), "--json"])
            self.assertEqual(rc_miss, 1)
            miss_doc = json.loads(buf_miss.getvalue())
            self.assertEqual(miss_doc["findings"][0]["code"], ERR_INVALID_RECORD)

            # Symlink rejected with ERR_SYMLINK_REJECTED
            with mock.patch("vericrate_cli.registry_record._is_link_or_junction", side_effect=lambda p: Path(p) == reg_path):
                buf_sym = io.StringIO()
                with contextlib.redirect_stdout(buf_sym):
                    rc_sym = cli_main(["registry", "seal", str(reg_path), "--json"])
                self.assertEqual(rc_sym, 1)
                self.assertEqual(json.loads(buf_sym.getvalue())["findings"][0]["code"], ERR_SYMLINK_REJECTED)

    def test_build_catalog_sync_fallbacks_atomic_parity_and_zero_byte_fail_closed_guards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            repo = t / "public-repo"
            mcp_fb, plugin_fb = _seed_sync_repo(repo, include_gated=False)
            sentinel = mcp_fb.read_bytes()
            extra_dir = t / "extra-packs"
            _create_clean_pack_with_examples(extra_dir, slug="extra-only-pack", gated=False)
            priv_key = generate_catalog_keypair_files()["private_key"]

            # 1. All disallowed flags / env / gated / symlink conditions MUST fail closed with 0 bytes written
            disallowed_calls = [
                ("extra_packs_dirs", {"extra_packs_dirs": [extra_dir]}),
                ("non_default_base_url", {"base_url": "https://vericrate.pages.dev"}),
                ("non_default_gate_url", {"gate_url": "https://vericrate-gate.kpcpark.workers.dev"}),
                ("signing_key", {"signing_key": priv_key}),
                ("catalog_seq", {"catalog_seq": 1}),
            ]
            for label, kwargs in disallowed_calls:
                with self.subTest(disallowed=label):
                    out_bad = t / f"out-{label}"
                    with self.assertRaises(ValueError):
                        build_catalog(repo, out_dir=out_bad, sync_fallbacks=True, **kwargs)
                    self.assertEqual(mcp_fb.read_bytes(), sentinel)
                    self.assertEqual(plugin_fb.read_bytes(), sentinel)
                    self.assertFalse(out_bad.exists())

            # Env signing key via CLI also fails closed with 0 bytes written
            with mock.patch.dict(os.environ, {"VERICRATE_CATALOG_SIGNING_KEY": priv_key}):
                buf_env = io.StringIO()
                with contextlib.redirect_stdout(buf_env):
                    rc_env = cli_main(
                        ["build-catalog", "--root", str(repo), "--out", str(t / "out-env"), "--sync-fallbacks", "--json"]
                    )
                self.assertEqual(rc_env, 1)
                self.assertEqual(mcp_fb.read_bytes(), sentinel)
                self.assertEqual(plugin_fb.read_bytes(), sentinel)

            # 2. Gated pack inside repo/packs/ fails closed with 0 bytes written
            repo_gated = t / "gated-repo"
            g_mcp, g_plugin = _seed_sync_repo(repo_gated, include_gated=True)
            with self.assertRaises(ValueError) as ctx_g:
                build_catalog(repo_gated, out_dir=t / "out-gated", sync_fallbacks=True)
            self.assertIn("gated", str(ctx_g.exception).lower())
            self.assertEqual(g_mcp.read_bytes(), sentinel)
            self.assertEqual(g_plugin.read_bytes(), sentinel)
            self.assertFalse((t / "out-gated").exists())

            # 3. Symlink / junction on fallback parent dir or leaf file fails closed with 0 bytes written
            outside_dir = t / "outside-fb"
            outside_dir.mkdir()
            (outside_dir / "catalog.fallback.json").write_bytes(b'{"victim":true}\n')
            repo_link = t / "link-repo"
            l_mcp, l_plugin = _seed_sync_repo(repo_link, include_gated=False)
            shutil.rmtree(l_plugin.parent)
            _make_dir_link(l_plugin.parent, outside_dir)
            try:
                with self.assertRaises(ValueError):
                    build_catalog(repo_link, out_dir=t / "out-link", sync_fallbacks=True)
                self.assertEqual(l_mcp.read_bytes(), sentinel)
                self.assertEqual((outside_dir / "catalog.fallback.json").read_bytes(), b'{"victim":true}\n')
            finally:
                _remove_dir_link(l_plugin.parent)

            # Missing plugin fallback directory fails closed (0 bytes written to MCP fallback)
            repo_missing_dir = t / "missing-plugin-dir"
            m_mcp, m_plugin = _seed_sync_repo(repo_missing_dir, include_gated=False)
            shutil.rmtree(m_plugin.parent)
            with self.assertRaises(ValueError):
                build_catalog(repo_missing_dir, out_dir=t / "out-missing", sync_fallbacks=True)
            self.assertEqual(m_mcp.read_bytes(), sentinel)

            # 4. Rollback test: if os.replace fails on 2nd fallback target, 1st target is restored to sentinel bytes
            real_replace = os.replace
            call_count = {"n": 0}

            def _fail_second_replace(src, dst):
                if Path(dst) in (mcp_fb, plugin_fb):
                    call_count["n"] += 1
                    if call_count["n"] == 2:
                        raise OSError("simulated disk error on second fallback")
                return real_replace(src, dst)

            with mock.patch("vericrate_cli.catalog_builder.os.replace", side_effect=_fail_second_replace):
                with self.assertRaises(OSError):
                    build_catalog(repo, out_dir=t / "out-rollback", sync_fallbacks=True)
            self.assertEqual(mcp_fb.read_bytes(), sentinel)
            self.assertEqual(plugin_fb.read_bytes(), sentinel)
            self.assertEqual(list(mcp_fb.parent.glob("*.tmp")), [])
            self.assertEqual(list(plugin_fb.parent.glob("*.tmp")), [])

            # 5. Clean public build-catalog --sync-fallbacks succeeds and syncs identical UTF-8 LF no-BOM bytes
            out_ok = t / "out-ok"
            buf_ok = io.StringIO()
            with contextlib.redirect_stdout(buf_ok):
                rc_ok = cli_main(
                    ["build-catalog", "--root", str(repo), "--out", str(out_ok), "--sync-fallbacks", "--json"]
                )
            self.assertEqual(rc_ok, 0, buf_ok.getvalue())
            ok_doc = json.loads(buf_ok.getvalue())
            self.assertTrue(ok_doc["ok"])
            self.assertEqual(len(ok_doc["synced_fallbacks"]), 2)
            cat_bytes = (out_ok / "catalog.json").read_bytes()
            mcp_bytes = mcp_fb.read_bytes()
            plugin_bytes = plugin_fb.read_bytes()
            self.assertEqual(mcp_bytes, cat_bytes)
            self.assertEqual(plugin_bytes, cat_bytes)
            self.assertNotIn(b"\r", mcp_bytes)
            self.assertFalse(mcp_bytes.startswith(b"\xef\xbb\xbf"))
            self.assertEqual(vc_audit.check_mcp_fallback_parity(repo)["status"], "PASS")

    def test_e2e_external_registry_incident_regression_fail_to_fix_and_real_git_clone(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            repo = t / "vericrate-sandbox"
            mcp_fb, plugin_fb = _seed_sync_repo(repo, include_gated=False)

            # Create an external Apache-2.0 Lean 4 git repo whose repo name != registry slug
            ext_repo = t / "external-apache-lean-repo"
            commit_sha = _create_lean_repo(
                ext_repo,
                license_text="Apache License\nVersion 2.0, January 2004\n",
                remote_url="git@github.com:external-math-org/external-apache-lean-repo.git",
                with_git=True,
                with_statement=False,
            )
            assert commit_sha is not None

            # Also create a bare clone to execute the generated `git clone ... <slug> && cd <slug> && git checkout <sha>` command for real
            bare_repo = t / "external-apache-lean-repo.git"
            _git(t, "clone", "--bare", str(ext_repo), str(bare_repo))

            slug = "dummy-external-minimal"
            reg_file = repo / "registry" / f"{slug}.json"

            # 1. init -> edit -> verify unsealed edit fails closed -> seal -> passes
            res_init = init_manifest(str(ext_repo), kind="registry", slug=slug, output_path=reg_file)
            self.assertTrue(res_init["ok"])

            rec = json.loads(reg_file.read_text(encoding="utf-8"))
            rec["summary"] = "Minimal Apache-2.0 external Lean 4 formalization with zero optional metadata."
            rec["public_spec"]["problem"] = rec["summary"]
            # Ensure optional fields absent
            rec["author"].pop("orcid", None)
            rec["repository"].pop("tag", None)
            rec["repository"].pop("statement_path", None)
            rec.pop("external_refs", None)
            reg_file.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")

            # Before sealing: PR verifier, build-catalog --sync-fallbacks, and registry seal --check ALL FAIL
            self.assertFalse(verify_pr_submissions(repo, [f"registry/{slug}.json"])["ok"])
            self.assertFalse(build_catalog(repo, out_dir=t / "out-fail", sync_fallbacks=True)["ok"])
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli_main(["registry", "seal", str(reg_file), "--check", "--json"]), 1)

            # Re-seal via CLI -> everything passes
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(cli_main(["registry", "seal", str(reg_file), "--json"]), 0)

            out_dir = t / "out-pass"
            b_res = build_catalog(repo, out_dir=out_dir, sync_fallbacks=True)
            self.assertTrue(b_res["ok"], b_res)
            self.assertEqual(mcp_fb.read_bytes(), plugin_fb.read_bytes())
            self.assertTrue(verify_pr_submissions(repo, [f"registry/{slug}.json"])["ok"])
            self.assertEqual(vc_audit.check_mcp_fallback_parity(repo)["status"], "PASS")

            # Verify CLI list / info / add --target mcp and exact lean4 snippet (repo name != slug)
            listed = list_catalog_items(kind="registry", source_root=repo)
            self.assertEqual([i["id"] for i in listed["items"]], [slug])
            info = get_item_info(slug, source_root=repo)
            expected_snippet = (
                f"git clone https://github.com/external-math-org/external-apache-lean-repo.git {slug} "
                f"&& cd {slug} && git checkout {commit_sha} && uvx vericrate check lean ."
            )
            self.assertEqual(info["install_snippets"]["lean4"], expected_snippet)
            self.assertEqual(info["install_command"], expected_snippet)

            mcp_dest = t / "mcp-user-dest"
            mcp_dest.mkdir()
            add_res = install_pack(slug, "mcp", dest_dir=mcp_dest, source_root=repo)
            self.assertTrue(add_res["ok"])

            # Execute actual clone + checkout into <slug> directory against local bare repo and run check_lean_repo
            clone_work = t / "clone-work"
            clone_work.mkdir()
            _git(clone_work, "clone", str(bare_repo), slug)
            cloned_dir = clone_work / slug
            _git(cloned_dir, "checkout", commit_sha)
            self.assertEqual(_git(cloned_dir, "rev-parse", "HEAD"), commit_sha)
            lean_report = check_lean_repo(cloned_dir)
            self.assertTrue(lean_report["ok"], lean_report)

    def test_cli_text_output_mutually_exclusive_flags_multi_remote_and_leaf_symlink_guard(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # 1. Local git repo with local-only remote path fails without --repo-url, succeeds with --repo-url + auto HEAD SHA
            local_remote_repo = t / "local-bare-remote-repo"
            sha_local = _create_lean_repo(
                local_remote_repo,
                remote_url=str(t / "bare-local.git"),
                with_git=True,
            )
            assert sha_local is not None
            with self.assertRaises(ValueError):
                init_manifest(str(local_remote_repo), kind="registry")

            reg_out = t / "local-remote-spec.json"
            buf_init = io.StringIO()
            with contextlib.redirect_stdout(buf_init):
                rc_init = cli_main(
                    [
                        "init",
                        str(local_remote_repo),
                        "--kind",
                        "registry",
                        "--slug",
                        "local-remote-spec",
                        "--repo-url",
                        "https://github.com/ext-org/local-bare-remote-repo",
                        "--output",
                        str(reg_out),
                    ]
                )
            self.assertEqual(rc_init, 0, buf_init.getvalue())
            self.assertIn("Kind:          registry", buf_init.getvalue())
            self.assertEqual(json.loads(reg_out.read_text(encoding="utf-8"))["repository"]["commit_sha"], sha_local)

            # 2. Multi-remote repo without 'origin' fails closed unless --repo-url provided
            multi_repo = t / "multi-remote-repo"
            _create_lean_repo(multi_repo, remote_url=None, with_git=True)
            _git(multi_repo, "remote", "add", "upstream", "https://github.com/org/a.git")
            _git(multi_repo, "remote", "add", "fork", "https://github.com/org/b.git")
            with self.assertRaises(ValueError):
                init_manifest(str(multi_repo), kind="registry")

            # 3. registry seal human output (dry-run, check fail, seal pass) and mutually exclusive flags
            rec = json.loads(reg_out.read_text(encoding="utf-8"))
            rec["summary"] = "Adjusted summary to verify human-readable registry seal CLI output."
            reg_out.write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")

            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as cm:
                cli_main(["registry", "seal", str(reg_out), "--dry-run", "--check"])
            self.assertEqual(cm.exception.code, 2)

            buf_chk = io.StringIO()
            with contextlib.redirect_stdout(buf_chk):
                self.assertEqual(cli_main(["registry", "seal", str(reg_out), "--check"]), 1)
            self.assertIn("[VeriCrate registry seal] FAIL", buf_chk.getvalue())
            self.assertIn(ERR_RECORD_SHA256_MISMATCH, buf_chk.getvalue())

            buf_dry = io.StringIO()
            with contextlib.redirect_stdout(buf_dry):
                self.assertEqual(cli_main(["registry", "seal", str(reg_out), "--dry-run"]), 0)
            self.assertIn("(dry-run)", buf_dry.getvalue())

            buf_seal = io.StringIO()
            with contextlib.redirect_stdout(buf_seal):
                self.assertEqual(cli_main(["registry", "seal", str(reg_out)]), 0)
            self.assertIn("[VeriCrate registry seal] PASS", buf_seal.getvalue())

            # 4. build-catalog --sync-fallbacks human output + leaf file symlink mock guard
            repo = t / "human-sync-repo"
            mcp_fb, plugin_fb = _seed_sync_repo(repo, include_gated=False)
            sentinel = mcp_fb.read_bytes()
            with mock.patch("vericrate_cli.catalog_builder._is_link_or_junction", side_effect=lambda p: Path(p) == mcp_fb):
                with self.assertRaises(ValueError):
                    build_catalog(repo, out_dir=t / "out-leaf-link", sync_fallbacks=True)
            self.assertEqual(mcp_fb.read_bytes(), sentinel)
            self.assertEqual(plugin_fb.read_bytes(), sentinel)

            buf_sync = io.StringIO()
            with contextlib.redirect_stdout(buf_sync):
                rc_sync = cli_main(["build-catalog", "--root", str(repo), "--out", str(t / "out-human"), "--sync-fallbacks"])
            self.assertEqual(rc_sync, 0, buf_sync.getvalue())
            self.assertIn("Synced FB:", buf_sync.getvalue())
            self.assertEqual(mcp_fb.read_bytes(), plugin_fb.read_bytes())

    def test_init_malformed_credential_zero_leak_skill_precedence_long_paths_and_first_create_rollback(self) -> None:
        secret = "ULTRA_SECRET_TOKEN_778899"
        malformed_cred_urls = [
            f"https://{secret}?x@github.com/org/repo.git",
            f"https://{secret}#x@github.com/org/repo.git",
            f"https://{secret}/foo@github.com/org/repo.git",
            f"https://{secret}:443/foo@github.com/org/repo.git",
            f"https://user:{secret}:443/foo@github.com/org/repo.git",
            f"ssh://{secret}/foo@github.com/org/repo.git",
            f"git@github.com:org/{secret}@repo",
            "ssh://user:2222/org/repo",
        ]
        for bad_url in malformed_cred_urls:
            with self.subTest(malformed=bad_url):
                with self.assertRaises(ValueError) as ctx:
                    _normalize_git_remote_url(bad_url)
                self.assertNotIn(secret.lower(), str(ctx.exception).lower())
                self.assertNotIn("2222", str(ctx.exception))

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)

            # 1. Local git repo with malformed credential-bearing origin fails closed with ZERO secret leak on CLI JSON & stderr
            repo_bad_origin = t / "bad-origin-lean"
            _create_lean_repo(
                repo_bad_origin,
                remote_url=f"https://user:{secret}:443/foo@github.com/org/repo.git",
                with_git=True,
            )
            buf_json = io.StringIO()
            with contextlib.redirect_stdout(buf_json):
                rc_j = cli_main(["init", str(repo_bad_origin), "--kind", "registry", "--json"])
            self.assertEqual(rc_j, 1)
            self.assertNotIn(secret.lower(), buf_json.getvalue().lower())

            buf_err = io.StringIO()
            with contextlib.redirect_stderr(buf_err):
                rc_e = cli_main(["init", str(repo_bad_origin), "--kind", "registry"])
            self.assertEqual(rc_e, 1)
            self.assertNotIn(secret.lower(), buf_err.getvalue().lower())

            # 2. --kind auto on real /library pack containing examples/*Statement.lean MUST resolve to pack (SKILL.md wins)
            pack_out = t / "nested-out" / "sub" / "vericrate.json"
            res_pack = init_manifest(
                str(ROOT / "packs" / "lean4-statement-spec-isolator"),
                output_path=pack_out,
                kind="auto",
            )
            self.assertTrue(res_pack["ok"])
            self.assertEqual(res_pack["kind"], "pack")
            self.assertEqual(res_pack["manifest"]["kind"], "pack")
            self.assertEqual(res_pack["schema_errors"], [])
            raw_pack = pack_out.read_bytes()
            self.assertNotIn(b"\r", raw_pack)

            # 3. Very long repo URL (>190 chars) and >200-char statement/entrypoint paths stay schema-valid
            from vericrate_cli.init_cmd import _build_registry_manifest

            long_repo = t / "long-path-lean"
            _create_lean_repo(long_repo, with_git=False)
            (long_repo / "README.md").unlink()
            long_url = "https://gitlab.example.org/" + "/".join(["group-" + ("x" * 35) for _ in range(4)]) + "/very-long-spec-repo"
            self.assertGreater(len(f"git clone {long_url}.git"), 200)
            long_out = t / "long-path-spec.json"
            res_long = init_manifest(
                str(long_repo),
                kind="registry",
                slug="long-path-spec",
                repo_url=long_url,
                commit_sha=SAMPLE_SHA,
                output_path=long_out,
            )
            self.assertTrue(res_long["ok"])
            self.assertLessEqual(len(res_long["manifest"]["payload"]["entrypoint"]), 200)
            self.assertLessEqual(len(res_long["manifest"]["public_spec"]["install_command"]), 200)
            self.assertEqual(
                res_long["manifest"]["public_spec"]["install_command"],
                "uvx vericrate add long-path-spec --target mcp",
            )
            self.assertEqual(
                validate_registry_record_integrity(
                    res_long["manifest"], record_path=long_out, schema_path=SCHEMA_PATH
                ),
                [],
            )
            # Also verify _build_registry_manifest clamps >200-char statement_path and entrypoint cleanly
            overlong_rel = "/".join(["nested_dir"] * 22) + "/DeepStatement.lean"
            self.assertGreater(len(overlong_rel), 200)
            built_long = _build_registry_manifest(
                slug="long-path-spec",
                title="Long Path Spec",
                summary="Formalization test verifying 200-char schema caps for entrypoint and statement_path.",
                license_spdx="Apache-2.0",
                repo_url=long_url,
                commit_sha=SAMPLE_SHA,
                author={"name": "External Author", "handle": "ext-author"},
                entrypoint=overlong_rel,
                statement_path=overlong_rel,
                now_iso="2026-12-27T00:00:00Z",
            )
            self.assertEqual(built_long["payload"]["entrypoint"], "README.md")
            self.assertNotIn("statement_path", built_long["repository"])
            self.assertLessEqual(len(built_long["public_spec"]["install_command"]), 200)
            self.assertEqual(
                validate_registry_record_integrity(
                    built_long, expected_slug="long-path-spec", schema_path=SCHEMA_PATH, check_hash=False
                ),
                [],
            )

            # 4. Rollback when target 1 did NOT exist prior to sync and target 2 replace fails -> target 1 unlinked cleanly
            repo_rb = t / "first-create-rb"
            rb_mcp, rb_plugin = _seed_sync_repo(repo_rb, include_gated=False)
            plugin_sentinel = rb_plugin.read_bytes()
            rb_mcp.unlink()
            self.assertFalse(rb_mcp.exists())

            real_replace = os.replace
            replace_n = {"n": 0}

            def _fail_second(src, dst):
                if Path(dst) in (rb_mcp, rb_plugin):
                    replace_n["n"] += 1
                    if replace_n["n"] == 2:
                        raise OSError("simulated failure on second target")
                return real_replace(src, dst)

            with mock.patch("vericrate_cli.catalog_builder.os.replace", side_effect=_fail_second):
                with self.assertRaises(OSError):
                    build_catalog(repo_rb, out_dir=t / "out-rb-new", sync_fallbacks=True)
            self.assertFalse(rb_mcp.exists())
            self.assertEqual(rb_plugin.read_bytes(), plugin_sentinel)
            self.assertEqual(list(rb_mcp.parent.glob("*.tmp")), [])
            self.assertEqual(list(rb_plugin.parent.glob("*.tmp")), [])

    def test_round1_audit_remediations_init_seal_and_sync_hardening(self) -> None:
        from vericrate_cli.cli import _print_result
        from vericrate_cli.hashing import compute_bundle_sha256
        from vericrate_cli.init_cmd import _build_registry_manifest
        from vericrate_cli.registry_cmd import seal_registry_command

        secret = "REMEDIATION_SECRET_889900"

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)

            # 1. Zero-SHA rejection in `registry seal` CLI + structured OSError/ValueError handling + human Error fallback
            repo_z = t / "zero-sha-repo"
            _create_lean_repo(repo_z, remote_url="https://github.com/ext-org/zero-sha-repo.git")
            z_path = t / "zero-sha-spec.json"
            init_manifest(str(repo_z), kind="registry", slug="zero-sha-spec", output_path=z_path)
            z_rec = json.loads(z_path.read_text(encoding="utf-8"))
            z_rec["repository"]["commit_sha"] = ZERO_COMMIT_SHA
            z_path.write_text(json.dumps(z_rec, indent=2) + "\n", encoding="utf-8")
            z_before = z_path.read_bytes()

            buf_z = io.StringIO()
            with contextlib.redirect_stdout(buf_z):
                rc_z = cli_main(["registry", "seal", str(z_path), "--json"])
            self.assertEqual(rc_z, 1)
            z_doc = json.loads(buf_z.getvalue())
            self.assertIn(ERR_INVALID_COMMIT_SHA, {f["code"] for f in z_doc["findings"]})
            self.assertEqual(z_path.read_bytes(), z_before)

            with mock.patch("vericrate_cli.registry_cmd.seal_registry_record_file", side_effect=PermissionError("disk readonly")):
                perm_res = seal_registry_command(z_path)
                self.assertFalse(perm_res["ok"])
                self.assertIn("disk readonly", perm_res["error"])
                self.assertEqual(perm_res["findings"][0]["code"], ERR_INVALID_RECORD)

            buf_err_fb = io.StringIO()
            with contextlib.redirect_stdout(buf_err_fb):
                _print_result({"ok": False, "path": str(z_path), "error": "fallback msg", "findings": []}, False, "registry seal")
            self.assertIn("Error:", buf_err_fb.getvalue())
            self.assertIn("fallback msg", buf_err_fb.getvalue())

            # 2. Non-HTTP(S) credential-bearing target passed to init_manifest MUST NOT echo secret
            for bad_target in (
                f"ssh://bot:{secret}@github.com/ext/repo.git",
                f"git+ssh://bot:{secret}@github.com/ext/repo.git",
                f"ftp://bot:{secret}@example.com/repo",
                f"git@github.com:ext/{secret}.git",
            ):
                with self.subTest(bad_target=bad_target):
                    with self.assertRaises(ValueError) as ctx_t:
                        init_manifest(bad_target, kind="registry")
                    self.assertNotIn(secret, str(ctx_t.exception))
                    self.assertIn("redacted", str(ctx_t.exception).lower())

            # 3. Missing LICENSE fails closed for --kind registry; --license <SPDX> succeeds; --kind pack keeps MIT default
            nolic_repo = t / "no-license-lean"
            _create_lean_repo(nolic_repo, remote_url="https://github.com/ext-org/no-license-lean.git")
            (nolic_repo / "LICENSE").unlink()
            with self.assertRaises(ValueError) as ctx_lic:
                init_manifest(str(nolic_repo), kind="registry", output_path=t / "no-license-lean.json")
            self.assertIn("--license", str(ctx_lic.exception))
            self.assertFalse((t / "no-license-lean.json").exists())

            buf_lic = io.StringIO()
            with contextlib.redirect_stdout(buf_lic):
                rc_lic = cli_main(
                    [
                        "init",
                        str(nolic_repo),
                        "--kind",
                        "registry",
                        "--license",
                        "BSD-3-Clause",
                        "--output",
                        str(t / "no-license-lean.json"),
                        "--json",
                    ]
                )
            self.assertEqual(rc_lic, 0, buf_lic.getvalue())
            self.assertEqual(json.loads(buf_lic.getvalue())["manifest"]["license"], "BSD-3-Clause")

            nolic_pack_res = init_manifest(str(nolic_repo), kind="pack", output_path=t / "nolic-pack.json")
            self.assertTrue(nolic_pack_res["ok"])
            self.assertEqual(nolic_pack_res["manifest"]["license"], "MIT")

            # GitHub API null/NOASSERTION license fails closed for registry, succeeds with --license, and pre-network validation
            class _Resp:
                def __init__(self, raw: bytes) -> None:
                    self._raw = raw

                def read(self, n: int = -1) -> bytes:
                    return self._raw if n < 0 else self._raw[:n]

                def __enter__(self) -> _Resp:
                    return self

                def __exit__(self, *args: object) -> None:
                    return None

            with mock.patch("urllib.request.urlopen", side_effect=AssertionError("must not hit network")):
                with self.assertRaises(ValueError):
                    init_manifest("https://github.com/ext//repo", kind="registry")
                with self.assertRaises(ValueError):
                    init_manifest("https://github.com/ext/repo", kind="registry", commit_sha=ZERO_COMMIT_SHA)
                with self.assertRaises(ValueError):
                    init_manifest("https://github.com/ext/repo", kind="registry", license_spdx="NOASSERTION")

            def _gh_noassertion(req, timeout: int = 15):  # noqa: ARG001
                if "/commits/" in req.full_url:
                    return _Resp(json.dumps({"sha": SAMPLE_SHA}).encode("utf-8"))
                return _Resp(
                    json.dumps(
                        {
                            "default_branch": "main",
                            "language": "Lean",
                            "license": {"spdx_id": "NOASSERTION"},
                            "description": "Lean repo with NOASSERTION license from GitHub API.",
                        }
                    ).encode("utf-8")
                )

            with mock.patch("urllib.request.urlopen", side_effect=_gh_noassertion):
                with self.assertRaises(ValueError) as ctx_gh_lic:
                    init_manifest("https://github.com/ext/noassert-lean", kind="registry", output_path=t / "noassert-lean.json")
                self.assertIn("--license", str(ctx_gh_lic.exception))
                ok_gh_lic = init_manifest(
                    "https://github.com/ext/noassert-lean",
                    kind="registry",
                    license_spdx="Apache-2.0",
                    output_path=t / "noassert-lean.json",
                )
                self.assertEqual(ok_gh_lic["manifest"]["license"], "Apache-2.0")

            # Oversize & non-object GitHub API payloads fail closed
            with mock.patch("urllib.request.urlopen", return_value=_Resp(b"[]")):
                with self.assertRaises(ValueError):
                    init_manifest("https://github.com/ext/non-dict", kind="pack", output_path=t / "nd.json")
            with mock.patch("urllib.request.urlopen", return_value=_Resp(b" " * (2 * 1024 * 1024 + 5))):
                with self.assertRaises(ValueError):
                    init_manifest("https://github.com/ext/too-big", kind="pack", output_path=t / "tb.json")

            # 4. 3-tier build_install_snippets alignment & short-slug '-spec' padding
            med_url = "https://gitlab.example.org/" + ("g" * 55) + "/medium-length-lean-repo"
            med_slug = "medium-slug-spec"
            med_snip = build_install_snippets(
                {"id": med_slug, "kind": "registry", "payload": {"gated": False}, "repository": {"url": med_url, "commit_sha": SAMPLE_SHA}}
            )
            self.assertGreater(len(med_snip["lean4"]), 200)
            self.assertLessEqual(len(f"git clone {med_url}.git {med_slug}"), 200)
            med_rec = _build_registry_manifest(
                slug=med_slug,
                title="Medium URL Spec",
                summary="Verifying medium-length URL falls back cleanly to git clone <url>.git <slug>.",
                license_spdx="MIT",
                repo_url=med_url,
                commit_sha=SAMPLE_SHA,
                author={"name": "External Author", "handle": "ext-author"},
                entrypoint="README.md",
                now_iso="2026-12-27T00:00:00Z",
            )
            self.assertEqual(med_rec["public_spec"]["install_command"], f"git clone {med_url}.git {med_slug}")

            short_dir = t / "pi"
            _create_lean_repo(short_dir, remote_url="https://github.com/ext-org/pi.git")
            short_res = init_manifest(str(short_dir), kind="registry")
            self.assertEqual(short_res["manifest"]["id"], "pi-spec")
            self.assertEqual(Path(short_res["output"]).name, "pi-spec.json")

            # 5. Pack hardening: --output outside dir matches in-dir bundle_sha256, symlink/dangling-symlink rejected,
            #    pre-write schema check writes 0 bytes, paired --repo-url/--commit-sha validation, ambient GIT_DIR stripped
            pack_dir = t / "clean-pack-dir"
            pack_dir.mkdir()
            (pack_dir / "SKILL.md").write_text("# Clean Pack\n\nDeterministic verification instructions for pack.\n", encoding="utf-8")
            (pack_dir / "LICENSE").write_text("MIT License\nPermission is hereby granted", encoding="utf-8")

            ext_pack_out = t / "external-out" / "vericrate.json"
            pack_ext_res = init_manifest(str(pack_dir), kind="pack", output_path=ext_pack_out)
            self.assertTrue(pack_ext_res["ok"])
            self.assertFalse((pack_dir / "vericrate.json").exists())
            # Moving the generated manifest into pack_dir MUST yield the exact same bundle_sha256!
            shutil.copy2(ext_pack_out, pack_dir / "vericrate.json")
            self.assertEqual(compute_bundle_sha256(pack_dir)[0], pack_ext_res["manifest"]["bundle_sha256"])

            # Pre-write schema failure writes 0 bytes
            bad_schema_out = t / "schema-fail" / "vericrate.json"
            with mock.patch("vericrate_cli.init_cmd.validate_verified_item", return_value=["$.title: too short"]):
                with self.assertRaises(ValueError):
                    init_manifest(str(pack_dir), kind="pack", output_path=bad_schema_out)
            self.assertFalse(bad_schema_out.exists())

            # Pack symlink / dangling symlink / directory output rejected even with force=True
            dir_as_out = t / "dir-output"
            dir_as_out.mkdir()
            with self.assertRaises(ValueError):
                init_manifest(str(pack_dir), kind="pack", output_path=dir_as_out, force=True)

            dangling_out = t / "dangling-pack.json"
            try:
                os.symlink(t / "nonexistent-target.json", dangling_out)
            except OSError:
                # Fallback mocked link test on environments without Windows symlink privilege
                with mock.patch("vericrate_cli.registry_record._is_link_or_junction", side_effect=lambda p: Path(p) == dangling_out):
                    with self.assertRaises(ValueError):
                        init_manifest(str(pack_dir), kind="pack", output_path=dangling_out, force=True)
            else:
                try:
                    with self.assertRaises(ValueError):
                        init_manifest(str(pack_dir), kind="pack", output_path=dangling_out, force=True)
                    self.assertFalse((t / "nonexistent-target.json").exists())
                finally:
                    dangling_out.unlink(missing_ok=True)

            # Local pack --repo-url / --commit-sha must be provided together
            with self.assertRaises(ValueError):
                init_manifest(str(pack_dir), kind="pack", repo_url="https://github.com/ext/p", force=True)
            with self.assertRaises(ValueError):
                init_manifest(str(pack_dir), kind="pack", commit_sha=SAMPLE_SHA, force=True)
            paired_pack = init_manifest(
                str(pack_dir),
                kind="pack",
                repo_url="git@github.com:ext/paired-pack.git",
                commit_sha=SAMPLE_SHA,
                force=True,
            )
            self.assertEqual(
                paired_pack["manifest"]["repository"],
                {"url": "https://github.com/ext/paired-pack", "commit_sha": SAMPLE_SHA},
            )

            # Ambient GIT_DIR / GIT_WORK_TREE env vars do not bleed into non-git dir
            nongit_env_dir = t / "nongit-env-lean"
            _create_lean_repo(nongit_env_dir, with_git=False)
            with mock.patch.dict(os.environ, {"GIT_DIR": str(repo_z / ".git"), "GIT_WORK_TREE": str(repo_z)}):
                with self.assertRaises(ValueError):
                    init_manifest(str(nongit_env_dir), kind="registry")

            # 6. build-catalog --sync-fallbacks hardening:
            #    out_root == repo_root, empty catalog, non-free pricing, raw symlink traversal, rollback split-brain, capture_prev
            repo_h = t / "hardened-sync-repo"
            h_mcp, h_plugin = _seed_sync_repo(repo_h, include_gated=False)
            h_sentinel = h_mcp.read_bytes()

            # out_root == repo_root fails closed before touching repo/packs
            with self.assertRaises(ValueError):
                build_catalog(repo_h, out_dir=repo_h)
            self.assertTrue((repo_h / "packs" / "public-seed-pack" / "vericrate.json").is_file())

            # Empty catalog fails closed under --sync-fallbacks (0 bytes written)
            repo_empty = t / "empty-sync-repo"
            e_mcp, e_plugin = _seed_sync_repo(repo_empty, include_gated=False)
            shutil.rmtree(repo_empty / "packs")
            with self.assertRaises(ValueError) as ctx_empty:
                build_catalog(repo_empty, out_dir=t / "out-empty", sync_fallbacks=True)
            self.assertIn("0 items", str(ctx_empty.exception))
            self.assertEqual(e_mcp.read_bytes(), h_sentinel)
            self.assertEqual(e_plugin.read_bytes(), h_sentinel)

            # Non-free pricing (even with payload.gated == False) fails closed with 0 bytes written
            for label, pricing_override in (
                ("external-paid", {"mode": "external-paid", "price_usd": 0}),
                ("nonzero-price", {"mode": "free", "price_usd": 19}),
                ("checkout-url", {"mode": "free", "price_usd": 0, "checkout_url": "https://polar.sh/vericrate/test"}),
            ):
                with self.subTest(pricing_case=label):
                    repo_p = t / f"pricing-repo-{label}"
                    p_mcp, p_plugin = _seed_sync_repo(repo_p, include_gated=False)
                    pk_dir = repo_p / "packs" / "public-seed-pack"
                    mpath = pk_dir / "vericrate.json"
                    m = json.loads(mpath.read_text(encoding="utf-8"))
                    m["pricing"] = pricing_override
                    mpath.write_text(json.dumps(m, indent=2) + "\n", encoding="utf-8")
                    m["bundle_sha256"] = compute_bundle_sha256(pk_dir)[0]
                    mpath.write_text(json.dumps(m, indent=2) + "\n", encoding="utf-8")
                    with self.assertRaises(ValueError):
                        build_catalog(repo_p, out_dir=t / f"out-pricing-{label}", sync_fallbacks=True)
                    self.assertEqual(p_mcp.read_bytes(), h_sentinel)
                    self.assertEqual(p_plugin.read_bytes(), h_sentinel)

            # Raw symlink_dir/../real_repo traversal rejected before abspath/resolve
            decoy_dir = t / "decoy-target"
            decoy_dir.mkdir()
            link_dir = t / "symlink-dir"
            _make_dir_link(link_dir, decoy_dir)
            try:
                traversal_root = link_dir / ".." / repo_h.name
                with self.assertRaises(ValueError):
                    build_catalog(traversal_root, out_dir=t / "out-trav", sync_fallbacks=True)
                self.assertEqual(h_mcp.read_bytes(), h_sentinel)
                self.assertEqual(h_plugin.read_bytes(), h_sentinel)
            finally:
                _remove_dir_link(link_dir)

            # Rollback failure raises composite RuntimeError reporting split-brain divergence (never swallowed!)
            real_replace = os.replace
            rb_calls = {"n": 0}

            def _fail_second_and_rollback(src, dst):
                if Path(dst) in (h_mcp, h_plugin):
                    rb_calls["n"] += 1
                    if rb_calls["n"] == 2:
                        raise OSError("simulated failure on target 2")
                    if rb_calls["n"] == 3:
                        raise OSError("simulated rollback failure on target 1")
                return real_replace(src, dst)

            with mock.patch("vericrate_cli.catalog_builder.os.replace", side_effect=_fail_second_and_rollback):
                with self.assertRaises(RuntimeError) as ctx_sb:
                    build_catalog(repo_h, out_dir=t / "out-splitbrain", sync_fallbacks=True)
                self.assertIn("Split-brain", str(ctx_sb.exception))
            self.assertEqual(list(h_mcp.parent.glob("*.tmp")), [])
            self.assertEqual(list(h_plugin.parent.glob("*.tmp")), [])

            # Restore sentinel and verify targets[1] prev_bytes is NOT read before replacement
            h_mcp.write_bytes(h_sentinel)
            h_plugin.write_bytes(h_sentinel)
            read_targets_before_replace: list[Path] = []
            import vericrate_cli.catalog_builder as cb_mod

            orig_read_nf = cb_mod._read_regular_file_nofollow
            replaced_any = {"done": False}

            def _spy_read_nf(path: Path, **kw: object) -> bytes:
                if not replaced_any["done"]:
                    read_targets_before_replace.append(Path(path))
                return orig_read_nf(path, **kw)

            def _spy_replace(src, dst):
                if Path(dst) in (h_mcp, h_plugin):
                    replaced_any["done"] = True
                return real_replace(src, dst)

            with (
                mock.patch.object(cb_mod, "_read_regular_file_nofollow", side_effect=_spy_read_nf),
                mock.patch.object(cb_mod.os, "replace", side_effect=_spy_replace),
            ):
                ok_cb = build_catalog(repo_h, out_dir=t / "out-capture-prev", sync_fallbacks=True)
            self.assertTrue(ok_cb["ok"])
            self.assertIn(h_mcp, read_targets_before_replace)
            self.assertNotIn(h_plugin, read_targets_before_replace)

    def test_symlink_guarded_local_reads_lake_pruning_post_write_rollback_and_cloud_reparse_safe(self) -> None:
        import vericrate_cli.catalog_builder as cb_mod
        import vericrate_cli.registry_record as rr_mod

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)

            # 1. Symlinked LICENSE / SKILL.md / README.md / .lean are NOT read, and .lake/ is pruned in os.walk
            repo = t / "guarded-lean-repo"
            _create_lean_repo(repo, remote_url="https://github.com/ext-org/guarded-lean-repo.git")
            lake_dir = repo / ".lake" / "packages" / "dep"
            lake_dir.mkdir(parents=True)
            (lake_dir / "DepStatement.lean").write_text("def depStmt : Prop := True\n", encoding="utf-8")

            # Mark LICENSE as linked -> _detect_license MUST ignore it and registry init MUST fail closed
            lic_path = repo / "LICENSE"
            with mock.patch(
                "vericrate_cli.init_cmd._is_path_component_linked",
                side_effect=lambda p: Path(p) == lic_path,
            ):
                with self.assertRaises(ValueError) as ctx_l:
                    init_manifest(str(repo), kind="registry", output_path=t / "guarded-lean-repo.json")
                self.assertIn("--license", str(ctx_l.exception))

            # Clean init ignores .lake/DepStatement.lean
            ok_init = init_manifest(str(repo), kind="registry", output_path=t / "guarded-lean-repo.json")
            self.assertEqual(ok_init["detected"]["statement_files"], [])
            self.assertEqual(ok_init["detected"]["lean_file_count"], 1)

            # 2. Post-write byte-identity failure on targets[0] rolls back targets[0] BEFORE touching targets[1]
            sync_repo = t / "postwrite-rb-repo"
            s_mcp, s_plugin = _seed_sync_repo(sync_repo, include_gated=False)
            sentinel = s_mcp.read_bytes()
            orig_read_nf = cb_mod._read_regular_file_nofollow
            seen_first_replace = {"done": False}
            orig_replace = os.replace

            def _track_replace(src, dst):
                res = orig_replace(src, dst)
                if Path(dst) == s_mcp:
                    seen_first_replace["done"] = True
                return res

            def _tampered_after_first_replace(path: Path, **kw: object) -> bytes:
                if seen_first_replace["done"] and Path(path) == s_mcp:
                    return b'{"tampered":true}\n'
                return orig_read_nf(path, **kw)

            with (
                mock.patch.object(cb_mod.os, "replace", side_effect=_track_replace),
                mock.patch.object(cb_mod, "_read_regular_file_nofollow", side_effect=_tampered_after_first_replace),
            ):
                with self.assertRaises(RuntimeError) as ctx_pw:
                    build_catalog(sync_repo, out_dir=t / "out-pw", sync_fallbacks=True)
                self.assertIn("post-write", str(ctx_pw.exception).lower())
            self.assertEqual(s_mcp.read_bytes(), sentinel)
            self.assertEqual(s_plugin.read_bytes(), sentinel)
            self.assertEqual(list(s_mcp.parent.glob("*.tmp")), [])
            self.assertEqual(list(s_plugin.parent.glob("*.tmp")), [])

            # 3. Windows OneDrive cloud-file reparse tag (non-symlink/junction) MUST NOT false-positive on _is_sync_path_linked
            cloud_stat = mock.Mock(
                st_mode=0o100644,
                st_file_attributes=getattr(os.stat_result, "st_file_attributes", 0) or 0x400,
                st_reparse_tag=0x9000301A,  # IO_REPARSE_TAG_CLOUD
            )
            with mock.patch.object(rr_mod.os, "lstat", return_value=cloud_stat):
                self.assertFalse(cb_mod._is_sync_path_linked(s_mcp))

    def test_pack_json_output_hash_junction_target_url_confusion_and_gh_nonstring_fields(self) -> None:
        from vericrate_cli.hashing import compute_bundle_sha256

        secret = "CONFUSION_SECRET_334455"
        for bad_url in (
            f"https://user:{secret}@evil.com\\@github.com/org/repo.git",
            "https://github.com\\@evil.com/org/repo.git",
            f"https://user:{secret}\\foo@github.com/org/repo.git",
            f"https://user@{secret}@github.com/org/repo.git",
        ):
            with self.subTest(bad_url=bad_url):
                with self.assertRaises(ValueError) as ctx_u:
                    _normalize_git_remote_url(bad_url)
                self.assertNotIn(secret, str(ctx_u.exception))
                self.assertIsNone(ctx_u.exception.__cause__)

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)

            # 1. --kind pack with canonical vericrate.json (binary + CRLF + BOM + lean-toolchain + LICENSE) matches compute_bundle_sha256,
            #    while legacy pack.json / pack.yaml output names are rejected fail-closed
            p_packjson = t / "pack-json-hash-dir"
            p_packjson.mkdir()
            (p_packjson / "SKILL.md").write_bytes(
                b"\xef\xbb\xbf# Pack JSON Hash\r\n\r\nDeterministic verification pack with CRLF and binary assets.\r\n"
            )
            (p_packjson / "lean-toolchain").write_bytes(b"leanprover/lean4:v4.36.0\r\n")
            (p_packjson / "fixture.bin").write_bytes(b"\x00\x01\r\n\xff\xfe")
            (p_packjson / "LICENSE").write_bytes(b"MIT License\r\nPermission is hereby granted\r\n")

            for legacy_out in ("pack.json", "pack.yaml", "pack.yml"):
                with self.assertRaises(ValueError) as ctx_leg:
                    init_manifest(str(p_packjson), kind="pack", output_path=p_packjson / legacy_out)
                self.assertIn("Legacy pack manifest", str(ctx_leg.exception))
                self.assertFalse((p_packjson / legacy_out).exists())

            res_pj = init_manifest(str(p_packjson), kind="pack", output_path=p_packjson / "vericrate.json")
            self.assertTrue(res_pj["ok"])
            self.assertTrue((p_packjson / "vericrate.json").is_file())
            self.assertFalse((p_packjson / "pack.json").exists())
            self.assertEqual(res_pj["manifest"]["bundle_sha256"], compute_bundle_sha256(p_packjson)[0])

            # 2. Symlink / junction target directory rejected fail-closed for BOTH pack and registry default output
            real_target = t / "real-init-target"
            real_target.mkdir()
            (real_target / "SKILL.md").write_text(
                "# Real Init Target\n\nValid pack behind directory junction.\n", encoding="utf-8"
            )
            (real_target / "LICENSE").write_text("MIT License\nPermission is hereby granted", encoding="utf-8")
            (real_target / "Main.lean").write_text("theorem ok_thm : True := trivial\n", encoding="utf-8")
            link_target = t / "link-init-target"
            _make_dir_link(link_target, real_target)
            try:
                with self.assertRaises(RegistryRecordError) as ctx_lp:
                    init_manifest(str(link_target), kind="pack")
                self.assertEqual(ctx_lp.exception.findings[0]["code"], ERR_SYMLINK_REJECTED)

                with self.assertRaises(RegistryRecordError) as ctx_lr:
                    init_manifest(
                        str(link_target),
                        kind="registry",
                        repo_url="https://github.com/ext-org/real-init-target",
                        commit_sha=SAMPLE_SHA,
                    )
                self.assertEqual(ctx_lr.exception.findings[0]["code"], ERR_SYMLINK_REJECTED)
                self.assertFalse((real_target / "vericrate.json").exists())
                self.assertFalse((real_target / "real-init-target.json").exists())

                # GitHub URL with linked --output rejected BEFORE hitting network
                with mock.patch("urllib.request.urlopen", side_effect=AssertionError("must not hit network")):
                    with self.assertRaises(RegistryRecordError) as ctx_gh_link:
                        init_manifest(
                            "https://github.com/ext-org/real-init-target",
                            kind="registry",
                            output_path=link_target / "real-init-target.json",
                        )
                    self.assertEqual(ctx_gh_link.exception.findings[0]["code"], ERR_SYMLINK_REJECTED)
                    with self.assertRaises(ValueError):
                        init_manifest("https://github.com\\@evil.com/ext/repo", kind="pack")
            finally:
                _remove_dir_link(link_target)

            # 3. Local --kind pack ignores short/non-string formalization.yaml title instead of failing schema
            p_yaml = t / "short-yaml-title-pack"
            p_yaml.mkdir()
            (p_yaml / "SKILL.md").write_text(
                "# Valid Skill Heading\n\nDeterministic verification instructions for pack.\n", encoding="utf-8"
            )
            (p_yaml / "formalization.yaml").write_text("title: Hi\n", encoding="utf-8")
            res_yaml = init_manifest(str(p_yaml), kind="pack")
            self.assertTrue(res_yaml["ok"])
            self.assertEqual(res_yaml["manifest"]["title"], "Valid Skill Heading")

            # 4. Malformed non-string GitHub API fields handled cleanly without AttributeError
            class _Resp:
                def __init__(self, payload: dict) -> None:
                    self._raw = json.dumps(payload).encode("utf-8")

                def read(self, n: int = -1) -> bytes:
                    return self._raw if n < 0 else self._raw[:n]

                def __enter__(self) -> _Resp:
                    return self

                def __exit__(self, *args: object) -> None:
                    return None

            with mock.patch(
                "urllib.request.urlopen",
                return_value=_Resp(
                    {
                        "default_branch": ["main"],
                        "language": 42,
                        "description": ["not-a-string"],
                        "license": {"spdx_id": "MIT"},
                    }
                ),
            ):
                res_gh = init_manifest(
                    "https://github.com/ext-org/nonstring-fields",
                    kind="pack",
                    commit_sha=SAMPLE_SHA,
                    output_path=t / "nonstring-fields.vericrate.json",
                )
                self.assertTrue(res_gh["ok"])
                self.assertEqual(res_gh["kind"], "pack")

    def test_init_github_auto_multilang_warning_tier1_kernel_check_and_uvx_install_command(self) -> None:
        class _Resp:
            def __init__(self, payload: dict) -> None:
                self._raw = json.dumps(payload).encode("utf-8")

            def read(self, n: int = -1) -> bytes:
                return self._raw if n < 0 else self._raw[:n]

            def __enter__(self) -> _Resp:
                return self

            def __exit__(self, *args: object) -> None:
                return None

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)

            # 1. Remote GitHub URL --kind auto with multi-language Lean repo (primary Python + Lean topic)
            #    emits sanitized warning (no raw control chars / untrusted topics) and canonical uvx install_command
            gh_payload = {
                "default_branch": "main",
                "language": "Python\x1b[31m",
                "topics": ["lean4", "formal-verification", "untrusted-raw-\x07topic"],
                "description": "Multi-language Lean 4 and Python formalization benchmark suite.",
                "license": {"spdx_id": "MIT"},
            }
            out_gh = t / "multi-lang-pack.vericrate.json"
            buf = io.StringIO()
            with (
                mock.patch("urllib.request.urlopen", return_value=_Resp(gh_payload)),
                contextlib.redirect_stdout(buf),
            ):
                rc = cli_main(
                    [
                        "init",
                        "https://github.com/ext-org/multi-lang-lean",
                        "--kind",
                        "auto",
                        "--commit-sha",
                        SAMPLE_SHA,
                        "--output",
                        str(out_gh),
                    ]
                )
            self.assertEqual(rc, 0, buf.getvalue())
            cli_out = buf.getvalue()
            self.assertIn("Warning:", cli_out)
            self.assertIn("--kind registry", cli_out)
            self.assertIn("lean4", cli_out)
            self.assertNotIn("untrusted-raw", cli_out)
            self.assertNotIn("\x1b", cli_out)
            gh_doc = json.loads(out_gh.read_text(encoding="utf-8"))
            self.assertEqual(
                gh_doc["public_spec"]["install_command"],
                "uvx vericrate add multi-lang-lean --target claude",
            )

            # 2. Local --kind pack emits canonical uvx install_command
            local_pack = t / "uvx-local-pack"
            local_pack.mkdir()
            (local_pack / "SKILL.md").write_text(
                "# UVX Local Pack\n\nDeterministic verification instructions for local pack.\n",
                encoding="utf-8",
            )
            res_local_pack = init_manifest(str(local_pack), kind="pack")
            self.assertTrue(res_local_pack["ok"])
            self.assertEqual(
                res_local_pack["manifest"]["public_spec"]["install_command"],
                "uvx vericrate add uvx-local-pack --target claude",
            )

            # 3. Newly initialized Tier-1 (local) and Tier-0 (remote) /registry records set kernel_check="not_applicable"
            lean_repo = t / "tier1-kernel-check-repo"
            _create_lean_repo(lean_repo, remote_url="https://github.com/ext-org/tier1-kernel-check.git")
            reg_out = t / "tier1-kernel-check.json"
            res_reg = init_manifest(
                str(lean_repo),
                kind="registry",
                slug="tier1-kernel-check",
                output_path=reg_out,
            )
            self.assertTrue(res_reg["ok"], res_reg)
            self.assertEqual(res_reg["manifest"]["verification"]["tier_reached"], 1)
            self.assertEqual(res_reg["manifest"]["verification"]["checks"]["kernel_check"], "not_applicable")
            self.assertEqual(
                validate_registry_record_integrity(
                    res_reg["manifest"], record_path=reg_out, schema_path=SCHEMA_PATH
                ),
                [],
            )

            # Remote --kind registry also starts with kernel_check="not_applicable"
            reg_gh_out = t / "remote-tier0-spec.json"
            with mock.patch("urllib.request.urlopen", return_value=_Resp({**gh_payload, "language": "Lean"})):
                res_reg_gh = init_manifest(
                    "https://github.com/ext-org/remote-tier0-spec",
                    kind="registry",
                    commit_sha=SAMPLE_SHA,
                    output_path=reg_gh_out,
                )
            self.assertTrue(res_reg_gh["ok"])
            self.assertEqual(res_reg_gh["manifest"]["verification"]["checks"]["kernel_check"], "not_applicable")


if __name__ == "__main__":
    unittest.main()
