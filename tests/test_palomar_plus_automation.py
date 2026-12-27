"""Fail-to-pass & adversarial regression tests for Palomar-Plus submission, remote PR verify, and Issue intake."""

from __future__ import annotations

import base64
import contextlib
import copy
import hashlib
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CLI_DIR = ROOT / "packages" / "cli"
TESTS_DIR = ROOT / "tests"
for _p in (str(CLI_DIR), str(TESTS_DIR)):
    if _p not in sys.path:
        sys.path.insert(0, _p)

from vericrate_cli.cli import main as cli_main  # noqa: E402
from vericrate_cli.hashing import compute_record_sha256  # noqa: E402
from vericrate_cli.init_cmd import init_manifest  # noqa: E402
from vericrate_cli.issue_intake import (  # noqa: E402
    APPROVED_INTAKE_LABEL,
    parse_registry_issue_body,
    run_registry_issue_intake,
    verify_intake_authorization,
)
from vericrate_cli.lean_kernel_checker import compute_toolchain_binding  # noqa: E402
from vericrate_cli.pr_remote_verify import (  # noqa: E402
    _P256_G,
    _P256_N,
    _p256_mul,
    parse_fulcio_cert_der,
    safe_shallow_checkout,
    verify_dsse_ecdsa_p256,
    verify_remote_oidc_attestation,
    verify_remote_registry_record,
)
from vericrate_cli.pr_verifier import render_pr_summary_markdown, verify_pr_submissions  # noqa: E402
from vericrate_cli.registry_ingest import (  # noqa: E402
    load_and_validate_tier2_receipt,
    parse_formalization_metadata,
    recompute_tier2_receipt_digests,
)
from vericrate_cli.registry_record import (  # noqa: E402
    RegistryRecordError,
    seal_registry_record,
    validate_registry_record_integrity,
)

from test_registry_cli_and_sync import _seed_sync_repo  # noqa: E402

SCHEMA_PATH = ROOT / "schemas" / "verified-item.schema.json"
SAMPLE_SHA = "a1b2c3d4e5f60718293a4b5c6d7e8f9012345678"
SAMPLE_TC_SHA = "1" * 64


# ---------------------------------------------------------------------------
# Minimal pure-Python ASN.1 DER + NIST P-256 ECDSA Sigstore bundle fixture builder
# ---------------------------------------------------------------------------
def _der_len(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def _der_tlv(tag: int, body: bytes) -> bytes:
    return bytes([tag]) + _der_len(len(body)) + body


def _der_int(val: int) -> bytes:
    if val == 0:
        return _der_tlv(0x02, b"\x00")
    b = val.to_bytes((val.bit_length() + 7) // 8, "big")
    if b[0] & 0x80:
        b = b"\x00" + b
    return _der_tlv(0x02, b)


def _der_oid(oid_str: str) -> bytes:
    parts = [int(x) for x in oid_str.split(".")]
    out = bytearray([parts[0] * 40 + parts[1]])
    for v in parts[2:]:
        if v == 0:
            out.append(0)
            continue
        chunks = []
        while v:
            chunks.append(v & 0x7F)
            v >>= 7
        chunks.reverse()
        for i, c in enumerate(chunks):
            out.append(c | (0x80 if i < len(chunks) - 1 else 0))
    return _der_tlv(0x06, bytes(out))


def _ecdsa_p256_sign_der(priv_d: int, msg: bytes) -> bytes:
    z = int.from_bytes(hashlib.sha256(msg).digest(), "big")
    k = (int.from_bytes(hashlib.sha256(b"vc-test-k" + msg).digest(), "big") % (_P256_N - 1)) + 1
    pt = _p256_mul(k, _P256_G)
    assert pt is not None
    r = pt[0] % _P256_N
    s = (pow(k, -1, _P256_N) * (z + r * priv_d)) % _P256_N
    return _der_tlv(0x30, _der_int(r) + _der_int(s))


def _build_synthetic_fulcio_bundle(
    *,
    owner_repo: str = "ext-org/palomar-demo",
    commit_sha: str = SAMPLE_SHA,
    signer_workflow: str = "ext-org/palomar-demo/.github/workflows/tier2-oidc.yml",
    subject_sha256: str = "f" * 64,
    runner_env: str = "github-hosted",
    issuer: str = "https://token.actions.githubusercontent.com",
    cert_commit_sha: str | None = None,
    slsa_commit_sha: str | None = None,
    cert_workflow: str | None = None,
    slsa_workflow_path: str | None = None,
    tamper_sig: bool = False,
) -> dict:
    priv_d = 0x4242424242424242424242424242424242424242424242424242424242424242
    pub = _p256_mul(priv_d, _P256_G)
    assert pub is not None
    pub_bytes = b"\x04" + pub[0].to_bytes(32, "big") + pub[1].to_bytes(32, "big")
    spki = _der_tlv(
        0x30,
        _der_tlv(0x30, _der_oid("1.2.840.10045.2.1") + _der_oid("1.2.840.10045.3.1.7"))
        + _der_tlv(0x03, b"\x00" + pub_bytes),
    )

    c_wf = cert_workflow or signer_workflow
    c_sha = cert_commit_sha or commit_sha
    ext_items = [
        ("1.3.6.1.4.1.57264.1.8", issuer),
        ("1.3.6.1.4.1.57264.1.9", f"https://github.com/{c_wf}@refs/heads/main"),
        ("1.3.6.1.4.1.57264.1.11", runner_env),
        ("1.3.6.1.4.1.57264.1.12", f"https://github.com/{owner_repo}"),
        ("1.3.6.1.4.1.57264.1.13", c_sha),
    ]
    ext_der = b"".join(
        _der_tlv(0x30, _der_oid(oid) + _der_tlv(0x04, _der_tlv(0x0C, val.encode("utf-8"))))
        for oid, val in ext_items
    )
    tbs = (
        _der_tlv(0xA0, _der_int(2))  # v3
        + _der_int(12345)  # serial
        + _der_tlv(0x30, _der_oid("1.2.840.10045.4.3.2"))  # sigAlg
        + _der_tlv(0x30, b"")  # issuer
        + _der_tlv(0x30, b"")  # validity
        + _der_tlv(0x30, b"")  # subject
        + spki
        + _der_tlv(0xA3, _der_tlv(0x30, ext_der))
    )
    cert_der = _der_tlv(
        0x30,
        _der_tlv(0x30, tbs)
        + _der_tlv(0x30, _der_oid("1.2.840.10045.4.3.2"))
        + _der_tlv(0x03, b"\x00\x01"),
    )

    wf_tail = slsa_workflow_path or (".github/workflows/" + signer_workflow.split("/.github/workflows/", 1)[1])
    s_sha = slsa_commit_sha or commit_sha
    stmt = {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": "tier2-lean-kernel-receipt.json", "digest": {"sha256": subject_sha256}}],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": "https://actions.github.io/buildtypes/workflow/v1",
                "externalParameters": {
                    "workflow": {
                        "ref": "refs/heads/main",
                        "repository": f"https://github.com/{owner_repo}",
                        "path": wf_tail,
                    }
                },
                "resolvedDependencies": [
                    {
                        "uri": f"git+https://github.com/{owner_repo}@refs/heads/main",
                        "digest": {"gitCommit": s_sha},
                    }
                ],
            }
        },
    }
    payload_type = "application/vnd.in-toto+json"
    payload_bytes = json.dumps(stmt, sort_keys=True, separators=(",", ":")).encode("utf-8")
    pae = (
        f"DSSEv1 {len(payload_type)} ".encode("ascii")
        + payload_type.encode("ascii")
        + f" {len(payload_bytes)} ".encode("ascii")
        + payload_bytes
    )
    sig_der = bytearray(_ecdsa_p256_sign_der(priv_d, pae))
    if tamper_sig:
        sig_der[-1] ^= 0x01
    return {
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": {
            "certificate": {"rawBytes": base64.b64encode(cert_der).decode("ascii")},
            "tlogEntries": [{"logIndex": "1"}],
        },
        "dsseEnvelope": {
            "payloadType": payload_type,
            "payload": base64.b64encode(payload_bytes).decode("ascii"),
            "signatures": [{"sig": base64.b64encode(bytes(sig_der)).decode("ascii")}],
        },
    }


def _create_palomar_v04_lean_repo(
    repo_dir: Path,
    *,
    include_bad_sorry: bool = False,
    include_challenge_sorry: bool = True,
    include_oidc_workflow: bool = False,
    license_text: str = "MIT License\nPermission is hereby granted, free of charge\n",
) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    (repo_dir / "LICENSE").write_text(license_text, encoding="utf-8")
    (repo_dir / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n", encoding="utf-8")
    (repo_dir / "README.md").write_text(
        "# Palomar Demo Formalization\n\nComplete Lean 4 proof of arithmetic identities.\n",
        encoding="utf-8",
    )
    if include_oidc_workflow:
        wf_dir = repo_dir / ".github" / "workflows"
        wf_dir.mkdir(parents=True, exist_ok=True)
        (wf_dir / "tier2-oidc.yml").write_text(
            "name: Tier 2 OIDC\non: [push]\njobs:\n  verify:\n    runs-on: ubuntu-latest\n    steps:\n"
            "      - uses: kpcpark/vericrate@d0c94866e27817675b3c3cdb78fdfa442b1d244a\n"
            "        with:\n          mode: lean-kernel\n          target: .\n"
            "      - uses: actions/attest-build-provenance@1c608d11d69870c2092266b3f9a6f3abbf17002c\n",
            encoding="utf-8",
        )
    (repo_dir / "DemoStatement.lean").write_text(
        "def addZeroStmt : Prop := ∀ n : Nat, n + 0 = n\n",
        encoding="utf-8",
    )
    proof_body = "  sorry\n" if include_bad_sorry else "  intro n\n  exact Nat.add_zero n\n"
    (repo_dir / "DemoProof.lean").write_text(
        f"import DemoStatement\ntheorem addZeroThm : addZeroStmt := by\n{proof_body}",
        encoding="utf-8",
    )
    if include_challenge_sorry:
        (repo_dir / "DemoChallenge.lean").write_text(
            "theorem challenge_stub (n : Nat) : n + 0 = n := by\n  sorry\n",
            encoding="utf-8",
        )
        (repo_dir / "DemoSolution.lean").write_text(
            "theorem challenge_stub (n : Nat) : n + 0 = n := Nat.add_zero n\n",
            encoding="utf-8",
        )
    (repo_dir / "formalization.yaml").write_text(
        "\n".join(
            [
                'version: "v0.4"',
                "project:",
                '  name: "Palomar Demo Arithmetic Formalization"',
                '  description: "Machine-checked Lean 4 formalization demonstrating Palomar v0.4 absorption and OIDC anchors."',
                '  license: "MIT"',
                "  authors:",
                '    - name: "Ada Researcher"',
                '      github: "ext-org"',
                '      orcid: "0000-0002-1825-0097"',
                "classification:",
                "  arxiv:",
                '    - "math.CO"',
                '    - "cs.LO"',
                "sources:",
                '  - title: "Arithmetic Identities Preprint"',
                '    relationship: "formalizes"',
                '    arxiv: "2601.12345"',
                '    doi: "10.5281/zenodo.9988776"',
                "status:",
                "  sorry_count: 0",
                "  axioms:",
                '    - "propext"',
                "  main_results:",
                '    - declaration: "addZeroThm"',
                '      file: "DemoProof.lean"',
                "automation:",
                "  methods:",
                '    - method: "manual"',
                "review:",
                '  status: "self-assessed"',
                "alignment:",
                '  statement_file: "DemoStatement.lean"',
                "  statements:",
                '    - source: "Theorem 1"',
                '      status: "proved"',
                '      lean: "addZeroThm"',
                '      module: "DemoProof.lean"',
                "",
            ]
        ),
        encoding="utf-8",
    )


def _write_tier2_receipt(
    path: Path,
    *,
    repo_dir: Path,
    commit_sha: str = SAMPLE_SHA,
    owner_repo: str = "ext-org/palomar-demo",
    signer_workflow: str = "ext-org/palomar-demo/.github/workflows/tier2-oidc.yml",
    toolchain: str = "leanprover/lean4:v4.36.0",
    toolchain_sha256: str | None = None,
    lean_files: int = 4,
    lean_lines: int = 7,
) -> tuple[dict, str]:
    if toolchain_sha256 is None:
        binding, _ = compute_toolchain_binding(repo_dir, toolchain)
        toolchain_sha256 = binding["toolchain_sha256"]
    receipt: dict = {
        "schema_version": "1.0",
        "receipt_type": "lean-kernel-tier2",
        "ok": True,
        "tier_reached": 2,
        "repo_dir": str(repo_dir),
        "commit_sha": commit_sha,
        "toolchain": toolchain,
        "toolchain_sha256": toolchain_sha256,
        "verified_at": "2026-12-27T00:00:00Z",
        "engine_version": "vericrate-cli/0.3.3",
        "checks": {
            "static_preflight": "pass",
            "lake_build": "pass",
            "kernel_check": "pass",
            "axiom_audit": "pass",
            "comparator_check": "pass",
            "oidc_attested": False,
        },
        "axioms_by_theorem": {"addZeroThm": ["propext"]},
        "disallowed_axioms": [],
        "metrics": {
            "lean_files": lean_files,
            "lean_lines": lean_lines,
            "sorry_count": 0,
            "custom_axiom_count": 0,
            "native_decide_count": 0,
            "theorems_audited": 1,
            "lean4checker_mode": "lake-env-leanchecker-export",
            "comparator_mode": "external-lean-comparator",
            "transitive_fresh_replay": True,
        },
        "attestation": {
            "oidc_available": True,
            "oidc_attested": False,
            "predicate_type": "https://vericrate.dev/attestations/lean-kernel-v1",
            "subject_commit_sha": commit_sha,
            "toolchain_sha256": toolchain_sha256,
            "github_repository": owner_repo,
            "github_workflow_ref": f"{signer_workflow}@refs/heads/main",
            "compatible_action": "actions/attest-build-provenance@v2",
        },
        "findings": [],
    }
    d1, d2 = recompute_tier2_receipt_digests(receipt)
    receipt["attestation"]["receipt_digest_sha256"] = d1
    receipt["attestation"]["bound_receipt_digest_sha256"] = d2
    raw = (json.dumps(receipt, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    path.write_bytes(raw)
    return receipt, hashlib.sha256(raw).hexdigest()


class TestPalomarPlusAutomation(unittest.TestCase):
    def test_a_remote_rejects_forged_sorry_zero_metrics_license_and_enforces_safe_git_flags(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # 1. Verify safe_shallow_checkout enforces zero-hook/no-submodule/shallow flags & exact HEAD check
            captured: list[tuple[list[str], dict[str, str]]] = []

            def _mock_git(argv: list[str], cwd, env: dict[str, str], timeout_sec: int) -> subprocess.CompletedProcess[str]:
                captured.append((list(argv), dict(env)))
                if "rev-parse" in argv:
                    return subprocess.CompletedProcess(argv, 0, stdout=SAMPLE_SHA + "\n", stderr="")
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            dest = t / "checkout"
            safe_shallow_checkout("https://github.com/ext-org/palomar-demo", SAMPLE_SHA, dest, runner=_mock_git)
            self.assertEqual(len(captured), 7)
            for argv, env in captured:
                self.assertIn("core.hooksPath=/dev/null", argv)
                self.assertIn("core.fsmonitor=false", argv)
                self.assertIn("submodule.recurse=false", argv)
                self.assertIn("protocol.allow=never", argv)
                self.assertIn("protocol.https.allow=always", argv)
                self.assertIn("core.symlinks=false", argv)
                self.assertEqual(env.get("GIT_TERMINAL_PROMPT"), "0")
                self.assertEqual(env.get("GIT_CONFIG_NOSYSTEM"), "1")
                self.assertNotIn("GIT_DIR", env)
            self.assertIn("--template=", captured[0][0])
            fetch_argv = captured[2][0]
            self.assertIn("--depth", fetch_argv)
            self.assertIn("--no-tags", fetch_argv)
            self.assertIn("--no-recurse-submodules", fetch_argv)
            self.assertEqual(fetch_argv[-1], SAMPLE_SHA)
            # rev-parse FETCH_HEAD and ls-tree FETCH_HEAD run BEFORE checkout!
            self.assertIn("FETCH_HEAD", captured[3][0])
            self.assertIn("ls-tree", captured[4][0])
            self.assertIn("checkout", captured[5][0])
            self.assertIn("HEAD", captured[6][0])

            # Wrong HEAD returned -> fails closed
            def _bad_head_git(argv: list[str], cwd, env: dict[str, str], timeout_sec: int) -> subprocess.CompletedProcess[str]:
                if "rev-parse" in argv:
                    return subprocess.CompletedProcess(argv, 0, stdout=("b" * 40) + "\n", stderr="")
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            with self.assertRaises(RuntimeError):
                safe_shallow_checkout("https://github.com/ext-org/palomar-demo", SAMPLE_SHA, t / "bad-head", runner=_bad_head_git)

            # 2. Fail -> Pass on forged sorry_count: 0 (with *Challenge.lean sorry boundary preserved!)
            bad_repo = t / "forged-sorry-repo"
            _create_palomar_v04_lean_repo(bad_repo, include_bad_sorry=True, include_challenge_sorry=True)
            clean_repo = t / "clean-repo"
            _create_palomar_v04_lean_repo(clean_repo, include_bad_sorry=False, include_challenge_sorry=True)

            # Scaffold valid record from clean_repo, then verify against bad_repo (simulating forged sorry_count: 0)
            reg_out = t / "palomar-demo.json"
            init_res = init_manifest(
                str(clean_repo),
                kind="registry",
                slug="palomar-demo",
                repo_url="https://github.com/ext-org/palomar-demo",
                commit_sha=SAMPLE_SHA,
                output_path=reg_out,
            )
            record = init_res["manifest"]
            self.assertEqual(record["verification"]["metrics"]["sorry_count"], 0)

            res_forged = verify_remote_registry_record(record, file_label="registry/palomar-demo.json", checkout_dir=bad_repo)
            self.assertFalse(res_forged["ok"])
            self.assertEqual(res_forged["checks"]["remote_lean"], "fail")
            codes_forged = {f["code"] for f in res_forged["findings"]}
            self.assertIn("remote_sorry_detected", codes_forged)
            self.assertIn("remote_sorry_mismatch", codes_forged)
            self.assertIn("remote_lean_check_failed", codes_forged)

            # Forged bool sorry_count: False, wrong lean_files, wrong lean_lines, wrong toolchain, wrong license -> all fail closed
            for label, mutator, expected_code in (
                ("bool_sorry", lambda r: r["verification"]["metrics"].__setitem__("sorry_count", False), "remote_sorry_mismatch"),
                ("lean_files", lambda r: r["verification"]["metrics"].__setitem__("lean_files", 99), "remote_lean_files_mismatch"),
                ("lean_lines", lambda r: r["verification"]["metrics"].__setitem__("lean_lines", 9999), "remote_lean_lines_mismatch"),
                ("toolchain", lambda r: r["verification"].__setitem__("toolchain", "leanprover/lean4:v4.99.0"), "remote_toolchain_mismatch"),
                ("license", lambda r: r.__setitem__("license", "Apache-2.0"), "remote_license_mismatch"),
                ("stmt_path", lambda r: r["repository"].__setitem__("statement_path", "MissingStatement.lean"), "remote_statement_path_missing"),
            ):
                with self.subTest(case=label):
                    bad_rec = copy.deepcopy(record)
                    mutator(bad_rec)
                    r_bad = verify_remote_registry_record(bad_rec, checkout_dir=clean_repo)
                    self.assertFalse(r_bad["ok"], r_bad)
                    self.assertIn(expected_code, {f["code"] for f in r_bad["findings"]})

            # Missing LICENSE file in checked-out repo fails closed
            nolic_repo = t / "nolic-repo"
            shutil.copytree(clean_repo, nolic_repo)
            (nolic_repo / "LICENSE").unlink()
            r_nolic = verify_remote_registry_record(record, checkout_dir=nolic_repo)
            self.assertFalse(r_nolic["ok"])
            self.assertIn("remote_license_missing", {f["code"] for f in r_nolic["findings"]})

            # Clean repo (with *Challenge.lean sorry allowed!) PASSES remote lean verification
            res_ok = verify_remote_registry_record(record, file_label="registry/palomar-demo.json", checkout_dir=clean_repo)
            self.assertTrue(res_ok["ok"], res_ok)
            self.assertEqual(res_ok["checks"]["remote_lean"], "pass")
            self.assertEqual(res_ok["checks"]["remote_oidc"], "not_applicable")

    def test_b_remote_oidc_rejects_invalid_and_passes_real_p256_sigstore_and_gh_verify(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            clean_repo = t / "clean-repo"
            _create_palomar_v04_lean_repo(clean_repo, include_bad_sorry=False, include_challenge_sorry=True)
            receipt_file = t / "tier2-lean-kernel-receipt.json"
            _, receipt_file_sha = _write_tier2_receipt(receipt_file, repo_dir=clean_repo, lean_files=4, lean_lines=8)

            att_url = "https://github.com/ext-org/palomar-demo/attestations/777888"
            signer_wf = "ext-org/palomar-demo/.github/workflows/tier2-oidc.yml"
            reg_out = t / "palomar-demo.json"
            init_res = init_manifest(
                str(clean_repo),
                kind="registry",
                slug="palomar-demo",
                repo_url="https://github.com/ext-org/palomar-demo",
                commit_sha=SAMPLE_SHA,
                output_path=reg_out,
                receipt_path=receipt_file,
                attestation_url=att_url,
            )
            record = init_res["manifest"]
            self.assertTrue(record["verification"]["checks"]["oidc_attested"])
            self.assertEqual(record["verification"]["signer_workflow"], signer_wf)
            self.assertNotEqual(record["verification"]["bound_receipt_digest_sha256"], receipt_file_sha)
            self.assertNotEqual(record["verification"]["bound_receipt_digest_sha256"], record["bundle_sha256"])

            good_bundle = _build_synthetic_fulcio_bundle(
                owner_repo="ext-org/palomar-demo",
                commit_sha=SAMPLE_SHA,
                signer_workflow=signer_wf,
                subject_sha256=receipt_file_sha,
            )
            # Sanity-check our pure-Python DER + P-256 ECDSA verifier directly on the synthetic bundle
            cert_claims = parse_fulcio_cert_der(base64.b64decode(good_bundle["verificationMaterial"]["certificate"]["rawBytes"]))
            self.assertEqual(cert_claims["runner_environment"], "github-hosted")
            self.assertTrue(verify_dsse_ecdsa_p256(good_bundle["dsseEnvelope"], cert_claims["pubkey_xy"]))

            def _make_fetcher(bundle_obj: dict, *, api_override: dict | None = None, api_raise: Exception | None = None):
                def _fetch(url: str, headers: dict[str, str], timeout_sec: int) -> bytes:
                    if url.endswith("/download"):
                        return json.dumps(bundle_obj).encode("utf-8")
                    if "/attestations/sha256:" in url:
                        if api_raise is not None:
                            raise api_raise
                        resp = api_override if api_override is not None else {"attestations": [{"bundle": bundle_obj}]}
                        return json.dumps(resp).encode("utf-8")
                    raise AssertionError(f"Unexpected URL {url}")

                return _fetch

            # 1. Missing 4-tuple rejected fail-closed
            no_tuple = copy.deepcopy(record)
            for k in ("toolchain_sha256", "bound_receipt_digest_sha256", "signer_workflow", "attestation_url"):
                no_tuple["verification"].pop(k, None)
            ok_nt, st_nt, _, f_nt = verify_remote_oidc_attestation(no_tuple)
            self.assertFalse(ok_nt)
            self.assertEqual(st_nt, "fail")
            self.assertIn("oidc_4tuple_incomplete", {f["code"] for f in f_nt})

            # 2. All-zero toolchain_sha256 & self-referential bound_receipt_digest rejected fail-closed
            bad_self = copy.deepcopy(record)
            bad_self["verification"]["bound_receipt_digest_sha256"] = bad_self["bundle_sha256"]
            ok_sr, _, _, f_sr = verify_remote_oidc_attestation(bad_self)
            self.assertFalse(ok_sr)
            self.assertIn("oidc_anchor_format_invalid", {f["code"] for f in f_sr})

            # 3. Adversarial Sigstore bundle attacks (every single one MUST fail closed!)
            attack_cases = [
                ("self_hosted_runner", _build_synthetic_fulcio_bundle(subject_sha256=receipt_file_sha, runner_env="self-hosted"), "oidc_self_hosted_rejected"),
                ("wrong_cert_commit", _build_synthetic_fulcio_bundle(subject_sha256=receipt_file_sha, cert_commit_sha="b" * 40), "oidc_cert_commit_mismatch"),
                ("wrong_slsa_commit", _build_synthetic_fulcio_bundle(subject_sha256=receipt_file_sha, slsa_commit_sha="c" * 40), "oidc_slsa_commit_mismatch"),
                ("wrong_cert_workflow", _build_synthetic_fulcio_bundle(subject_sha256=receipt_file_sha, cert_workflow="ext-org/palomar-demo/.github/workflows/evil.yml"), "oidc_cert_workflow_mismatch"),
                ("wrong_slsa_workflow", _build_synthetic_fulcio_bundle(subject_sha256=receipt_file_sha, slsa_workflow_path=".github/workflows/evil.yml"), "oidc_slsa_workflow_mismatch"),
                ("wrong_issuer", _build_synthetic_fulcio_bundle(subject_sha256=receipt_file_sha, issuer="https://evil.example"), "oidc_issuer_mismatch"),
                ("tampered_dsse_sig", _build_synthetic_fulcio_bundle(subject_sha256=receipt_file_sha, tamper_sig=True), "oidc_dsse_signature_invalid"),
                ("subject_eq_bundle_sha", _build_synthetic_fulcio_bundle(subject_sha256=record["bundle_sha256"]), "oidc_subject_self_ref"),
            ]
            for label, bad_bundle, expected_code in attack_cases:
                with self.subTest(oidc_attack=label):
                    ok_a, st_a, _, f_a = verify_remote_oidc_attestation(
                        record, http_fetch=_make_fetcher(bad_bundle)
                    )
                    self.assertFalse(ok_a, f"{label} should have failed")
                    self.assertEqual(st_a, "fail")
                    self.assertIn(expected_code, {f["code"] for f in f_a}, f_a)

            # 4. GitHub Attestations API errors / empty / mismatched bundle fail closed
            ok_api_err, _, _, f_api_err = verify_remote_oidc_attestation(
                record, http_fetch=_make_fetcher(good_bundle, api_raise=OSError("HTTP 503"))
            )
            self.assertFalse(ok_api_err)
            self.assertIn("oidc_api_query_failed", {f["code"] for f in f_api_err})

            ok_api_empty, _, _, f_api_empty = verify_remote_oidc_attestation(
                record, http_fetch=_make_fetcher(good_bundle, api_override={"attestations": []})
            )
            self.assertFalse(ok_api_empty)
            self.assertIn("oidc_api_not_found", {f["code"] for f in f_api_empty})

            # 5. Valid bundle + matching GitHub API PASSES (SLSA subject = receipt_file_sha != bound_receipt_digest_sha256)
            ok_pass, st_pass, meta_pass, f_pass = verify_remote_oidc_attestation(
                record, http_fetch=_make_fetcher(good_bundle)
            )
            self.assertTrue(ok_pass, f_pass)
            self.assertEqual(st_pass, "pass")
            self.assertEqual(meta_pass["slsa_subject_sha256"], receipt_file_sha)
            self.assertEqual(meta_pass["bound_receipt_digest_sha256"], record["verification"]["bound_receipt_digest_sha256"])
            self.assertEqual(meta_pass["runner_environment"], "github-hosted")
            self.assertFalse(meta_pass["gh_cli_verified"])

            # 6. With receipt_path: enforces `gh attestation verify --deny-self-hosted-runners` & links receipt_file_sha256
            gh_calls: list[list[str]] = []

            def _make_gh_runner(
                runner_env: str = "github-hosted",
                rc: int = 0,
                issuer: str | None = "https://token.actions.githubusercontent.com",
                predicate_type: str = "https://slsa.dev/provenance/v1",
            ):
                def _run(argv: list[str], cwd, env: dict[str, str], timeout_sec: int) -> subprocess.CompletedProcess[str]:
                    gh_calls.append(list(argv))
                    cert_obj: dict = {
                        "runnerEnvironment": runner_env,
                        "sourceRepositoryDigest": SAMPLE_SHA,
                        "sourceRepositoryURI": "https://github.com/ext-org/palomar-demo",
                        "buildSignerURI": f"https://github.com/{signer_wf}@refs/heads/main",
                    }
                    if issuer is not None:
                        cert_obj["issuer"] = issuer
                    out = json.dumps(
                        [
                            {
                                "verificationResult": {
                                    "signature": {"certificate": cert_obj},
                                    "statement": {
                                        "predicateType": predicate_type,
                                        "subject": [{"digest": {"sha256": receipt_file_sha}}],
                                    },
                                }
                            }
                        ]
                    )
                    return subprocess.CompletedProcess(argv, rc, stdout=out if rc == 0 else "", stderr="verify failed" if rc else "")

                return _run

            ok_gh_self, _, _, f_gh_self = verify_remote_oidc_attestation(
                record, receipt_path=receipt_file, http_fetch=_make_fetcher(good_bundle), gh_runner=_make_gh_runner(runner_env="self-hosted")
            )
            self.assertFalse(ok_gh_self)
            self.assertIn("oidc_gh_claim_mismatch", {f["code"] for f in f_gh_self})

            for label_gh, kw_gh in (
                ("missing_issuer", {"issuer": None}),
                ("wrong_issuer", {"issuer": "https://evil.issuer.example"}),
                ("wrong_predicate", {"predicate_type": "https://slsa.dev/provenance/v0.2"}),
            ):
                with self.subTest(gh_neg=label_gh):
                    ok_neg, _, _, f_neg = verify_remote_oidc_attestation(
                        record, receipt_path=receipt_file, http_fetch=_make_fetcher(good_bundle), gh_runner=_make_gh_runner(**kw_gh)
                    )
                    self.assertFalse(ok_neg)
                    self.assertIn("oidc_gh_claim_mismatch", {f["code"] for f in f_neg})

            ok_gh_rc, _, _, f_gh_rc = verify_remote_oidc_attestation(
                record, receipt_path=receipt_file, http_fetch=_make_fetcher(good_bundle), gh_runner=_make_gh_runner(rc=1)
            )
            self.assertFalse(ok_gh_rc)
            self.assertIn("oidc_gh_verify_failed", {f["code"] for f in f_gh_rc})

            gh_calls.clear()
            ok_gh_ok, st_gh_ok, meta_gh_ok, f_gh_ok = verify_remote_oidc_attestation(
                record, receipt_path=receipt_file, http_fetch=_make_fetcher(good_bundle), gh_runner=_make_gh_runner()
            )
            self.assertTrue(ok_gh_ok, f_gh_ok)
            self.assertEqual(st_gh_ok, "pass")
            self.assertTrue(meta_gh_ok["gh_cli_verified"])
            self.assertEqual(meta_gh_ok["binding_mode"], "receipt_bound")
            self.assertEqual(len(gh_calls), 1)
            self.assertIn("--deny-self-hosted-runners", gh_calls[0])
            self.assertIn("--cert-oidc-issuer", gh_calls[0])
            self.assertIn("https://token.actions.githubusercontent.com", gh_calls[0])
            self.assertIn("--signer-workflow", gh_calls[0])
            self.assertIn(signer_wf, gh_calls[0])

    def test_c_init_absorbs_v04_yaml_and_tier2_receipt_and_passes_pr_verifier(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            lean_repo = t / "palomar-v04-repo"
            _create_palomar_v04_lean_repo(lean_repo, include_bad_sorry=False, include_challenge_sorry=True, include_oidc_workflow=True)
            receipt_file = t / "tier2-receipt.json"
            receipt_doc, receipt_file_sha = _write_tier2_receipt(receipt_file, repo_dir=lean_repo, lean_files=4, lean_lines=8)

            # Fail-closed checks first:
            # 0. Stale receipt with wrong lean_lines (7 != 8) rejected fail-closed
            stale_receipt = t / "stale-receipt.json"
            _write_tier2_receipt(stale_receipt, repo_dir=lean_repo, lean_files=4, lean_lines=7)
            with self.assertRaises(ValueError):
                init_manifest(
                    str(lean_repo), kind="registry", slug="stale-spec",
                    repo_url="https://github.com/ext-org/palomar-demo", commit_sha=SAMPLE_SHA,
                    output_path=t / "stale-spec.json", receipt_path=stale_receipt,
                )
            self.assertFalse((t / "stale-spec.json").exists())

            # 1. Tampered receipt bound_receipt_digest_sha256 rejected
            tampered_receipt = t / "tampered-receipt.json"
            bad_doc = copy.deepcopy(receipt_doc)
            bad_doc["attestation"]["bound_receipt_digest_sha256"] = "9" * 64
            tampered_receipt.write_text(json.dumps(bad_doc, indent=2) + "\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                init_manifest(
                    str(lean_repo), kind="registry", slug="tampered-spec",
                    repo_url="https://github.com/ext-org/palomar-demo", commit_sha=SAMPLE_SHA,
                    output_path=t / "tampered-spec.json", receipt_path=tampered_receipt,
                )
            self.assertFalse((t / "tampered-spec.json").exists())

            # 2. --receipt on --kind pack rejected (/library pack OIDC/receipt prohibition)
            with self.assertRaises(ValueError):
                init_manifest(str(lean_repo), kind="pack", output_path=t / "bad-pack.json", receipt_path=receipt_file)
            self.assertFalse((t / "bad-pack.json").exists())

            # 3. Repo with sorry outside *Challenge.lean rejected fail-closed
            sorry_repo = t / "sorry-repo"
            _create_palomar_v04_lean_repo(sorry_repo, include_bad_sorry=True, include_challenge_sorry=True)
            with self.assertRaises(ValueError):
                init_manifest(
                    str(sorry_repo), kind="registry", slug="sorry-spec",
                    repo_url="https://github.com/ext-org/palomar-demo", commit_sha=SAMPLE_SHA,
                    output_path=t / "sorry-spec.json",
                )
            self.assertFalse((t / "sorry-spec.json").exists())

            # 4. Partial OIDC (--signer-workflow without --attestation-url) rejected fail-closed
            with self.assertRaises(RegistryRecordError):
                init_manifest(
                    str(lean_repo), kind="registry", slug="partial-oidc",
                    repo_url="https://github.com/ext-org/palomar-demo", commit_sha=SAMPLE_SHA,
                    output_path=t / "partial-oidc.json", receipt_path=receipt_file,
                    signer_workflow="ext-org/palomar-demo/.github/workflows/tier2-oidc.yml",
                )

            # 5. Full CLI happy path: v0.4 formalization.yaml + local check lean + Tier 2 receipt + attestation_url
            sandbox = t / "vericrate-sandbox"
            shutil.copytree(ROOT / "schemas", sandbox / "schemas")
            reg_file = sandbox / "registry" / "palomar-demo.json"
            att_url = "https://github.com/ext-org/palomar-demo/attestations/909090"

            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main([
                    "init", str(lean_repo),
                    "--kind", "registry",
                    "--slug", "palomar-demo",
                    "--repo-url", "https://github.com/ext-org/palomar-demo",
                    "--commit-sha", SAMPLE_SHA,
                    "--receipt", str(receipt_file),
                    "--attestation-url", att_url,
                    "--output", str(reg_file),
                    "--json",
                ])
            self.assertEqual(rc, 0, buf.getvalue())
            out_doc = json.loads(buf.getvalue())
            self.assertTrue(out_doc["ok"])
            rec = json.loads(reg_file.read_text(encoding="utf-8"))
            self.assertEqual(rec["title"], "Palomar Demo Arithmetic Formalization")
            self.assertIn("Palomar v0.4 absorption", rec["summary"])
            self.assertEqual(rec["author"]["name"], "Ada Researcher")
            self.assertEqual(rec["author"]["orcid"], "0000-0002-1825-0097")
            self.assertEqual(rec["license"], "MIT")
            self.assertEqual(rec["repository"]["statement_path"], "DemoStatement.lean")
            self.assertEqual(rec["external_refs"]["arxiv_ids"], ["2601.12345"])
            self.assertEqual(rec["external_refs"]["zenodo_concept_doi"], "10.5281/zenodo.9988776")
            self.assertIn("combinatorics", rec["tags"])
            self.assertIn("logic", rec["tags"])
            self.assertEqual(rec["verification"]["tier_reached"], 2)
            self.assertEqual(rec["verification"]["checks"]["kernel_check"], "pass")
            self.assertTrue(rec["verification"]["checks"]["oidc_attested"])
            self.assertEqual(rec["verification"]["toolchain_sha256"], receipt_doc["toolchain_sha256"])
            self.assertEqual(rec["verification"]["attestation_url"], att_url)
            self.assertEqual(rec["verification"]["signer_workflow"], "ext-org/palomar-demo/.github/workflows/tier2-oidc.yml")
            self.assertEqual(rec["verification"]["metrics"]["sorry_count"], 0)
            self.assertEqual(rec["verification"]["metrics"]["lean_files"], 4)
            self.assertEqual(rec["verification"]["metrics"]["main_results_count"], 1)
            self.assertEqual(validate_registry_record_integrity(rec, record_path=reg_file, schema_path=SCHEMA_PATH), [])

            # Feed directly into pr_verifier (both offline AND --verify-remote with real P-256 bundle)!
            pr_offline = verify_pr_submissions(sandbox, ["registry/palomar-demo.json"], verify_remote=False)
            self.assertTrue(pr_offline["ok"], pr_offline)

            bundle = _build_synthetic_fulcio_bundle(subject_sha256=receipt_file_sha)

            def _fetch(url: str, headers: dict[str, str], timeout_sec: int) -> bytes:
                if url.endswith("/download"):
                    return json.dumps(bundle).encode("utf-8")
                return json.dumps({"attestations": [{"bundle": bundle}]}).encode("utf-8")

            pr_remote = verify_pr_submissions(
                sandbox,
                ["registry/palomar-demo.json"],
                verify_remote=True,
                remote_verifier=lambda data, **kw: verify_remote_registry_record(
                    data, checkout_dir=lean_repo, http_fetch=_fetch, file_label=kw.get("file_label", ".")
                ),
            )
            self.assertTrue(pr_remote["ok"], pr_remote)
            self.assertEqual(pr_remote["remote_checked_registry"], 1)
            self.assertEqual(pr_remote["records"][0]["checks"]["remote_lean"], "pass")
            self.assertEqual(pr_remote["records"][0]["checks"]["remote_oidc"], "pass")

    def test_d_pr_verifier_schema_changed_does_not_remote_clone_unchanged_existing_records(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "repo"
            shutil.copytree(ROOT / "schemas", repo / "schemas")
            src = ROOT / "registry" / "big-descents-real-rooted.json"
            base = json.loads(src.read_text(encoding="utf-8"))
            (repo / "registry").mkdir()
            for slug in ("existing-one", "existing-two", "existing-three", "direct-new-spec"):
                rec = copy.deepcopy(base)
                rec["id"] = slug
                rec["repository"]["url"] = f"https://github.com/ext-org/{slug}"
                rec["repository"]["commit_sha"] = hashlib.sha1(slug.encode()).hexdigest()
                rec, _ = seal_registry_record(rec)
                (repo / "registry" / f"{slug}.json").write_text(json.dumps(rec, indent=2) + "\n", encoding="utf-8")

            remote_calls: list[str] = []

            def _spy_remote(data: dict, **kwargs):
                remote_calls.append(data["id"])
                return {"ok": True, "checks": {"remote_lean": "pass", "remote_oidc": "not_applicable"}, "findings": []}

            # 1. schema_changed ONLY -> 4 offline checks, 0 remote clones!
            rep_schema_only = verify_pr_submissions(
                repo,
                ["schemas/verified-item.schema.json"],
                verify_remote=True,
                remote_verifier=_spy_remote,
            )
            self.assertTrue(rep_schema_only["ok"], rep_schema_only)
            self.assertTrue(rep_schema_only["schema_changed"])
            self.assertEqual(rep_schema_only["checked_registry"], 4)
            self.assertEqual(rep_schema_only["remote_checked_registry"], 0)
            self.assertEqual(remote_calls, [])
            for rec_entry in rep_schema_only["records"]:
                self.assertEqual(rec_entry["checks"]["remote_verify"], "skipped_unchanged")

            # 2. schema_changed + 1 directly changed registry file -> 4 offline checks, EXACTLY 1 remote clone!
            rep_mixed = verify_pr_submissions(
                repo,
                ["schemas/verified-item.schema.json", "registry/direct-new-spec.json"],
                verify_remote=True,
                remote_verifier=_spy_remote,
            )
            self.assertTrue(rep_mixed["ok"], rep_mixed)
            self.assertEqual(rep_mixed["checked_registry"], 4)
            self.assertEqual(rep_mixed["remote_checked_registry"], 1)
            self.assertEqual(remote_calls, ["direct-new-spec"])

            # 3. Default verify_remote=False stays strictly offline (0 remote clones even for directly changed record)
            remote_calls.clear()
            rep_offline = verify_pr_submissions(
                repo,
                ["registry/direct-new-spec.json"],
                remote_verifier=_spy_remote,
            )
            self.assertTrue(rep_offline["ok"])
            self.assertFalse(rep_offline["verify_remote"])
            self.assertEqual(remote_calls, [])

    def test_e_issue_intake_auth_injection_rollback_and_workflow_security_invariants(self) -> None:
        # 1. Static security verification of BOTH workflows
        sha_pin_re = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+@[0-9a-f]{40}$")
        uses_re = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)", re.MULTILINE)

        pr_wf_text = (ROOT / ".github" / "workflows" / "pr-submission-verify.yml").read_text(encoding="utf-8")
        self.assertIn("pull_request:", pr_wf_text)
        self.assertNotIn("pull_request_target", pr_wf_text)
        self.assertIn("contents: read", pr_wf_text)
        self.assertNotIn("contents: write", pr_wf_text)
        self.assertNotIn("pull-requests: write", pr_wf_text)
        self.assertIn("--verify-remote", pr_wf_text)
        self.assertIn("GH_TOKEN:", pr_wf_text)
        for ref in uses_re.findall(pr_wf_text):
            self.assertRegex(ref, sha_pin_re, f"Unpinned action in pr-submission-verify.yml: {ref}")

        intake_wf_path = ROOT / ".github" / "workflows" / "registry-issue-intake.yml"
        self.assertTrue(intake_wf_path.is_file())
        intake_wf_text = intake_wf_path.read_text(encoding="utf-8")
        self.assertNotIn("pull_request_target", intake_wf_text)
        self.assertNotIn("id-token: write", intake_wf_text)
        self.assertNotIn("attestations: write", intake_wf_text)
        self.assertNotIn("write-all", intake_wf_text)
        self.assertIn("types: [labeled]", intake_wf_text)
        self.assertIn("workflow_dispatch:", intake_wf_text)
        self.assertIn("intake-approved", intake_wf_text)
        for ref in uses_re.findall(intake_wf_text):
            self.assertRegex(ref, sha_pin_re, f"Unpinned action in registry-issue-intake.yml: {ref}")

        # Verify ZERO `${{ ... }}` interpolation inside any `run:` block in registry-issue-intake.yml
        in_run_block = False
        run_indent = 0
        for lineno, line in enumerate(intake_wf_text.splitlines(), start=1):
            stripped = line.lstrip()
            indent = len(line) - len(stripped)
            if in_run_block:
                if stripped and indent <= run_indent:
                    in_run_block = False
                else:
                    self.assertNotIn(
                        "${{",
                        line,
                        f"Unsafe shell interpolation `${{{{` inside run: block at registry-issue-intake.yml:{lineno}: {line!r}",
                    )
            if stripped.startswith("run:"):
                in_run_block = True
                run_indent = indent
                self.assertNotIn("${{", stripped, f"Inline run interpolation at line {lineno}")

        # 2. Maintainer authorization gate fail-closed tests
        for bad_kwargs in (
            {"event_name": "pull_request_target", "actor": "kpcpark", "label_name": APPROVED_INTAKE_LABEL},
            {"event_name": "issue_comment", "actor": "kpcpark", "label_name": APPROVED_INTAKE_LABEL},
            {"event_name": "issues", "actor": "kpcpark", "label_name": "registry-submission", "actor_association": "OWNER"},
            {"event_name": "issues", "actor": "stranger", "label_name": APPROVED_INTAKE_LABEL, "actor_association": "NONE"},
            {"event_name": "issues", "actor": "stranger", "label_name": APPROVED_INTAKE_LABEL, "actor_association": "FIRST_TIME_CONTRIBUTOR"},
            {"event_name": "issues", "actor": "kpcpark", "label_name": APPROVED_INTAKE_LABEL, "github_repository": "kpcpark/vericrate", "github_token": ""},
        ):
            with self.subTest(unauth=bad_kwargs):
                with self.assertRaises(PermissionError):
                    verify_intake_authorization(**bad_kwargs)

        # Collaborator API returning 'read' fails closed; 'admin' passes
        with self.assertRaises(PermissionError):
            verify_intake_authorization(
                event_name="issues",
                actor="reader-user",
                label_name=APPROVED_INTAKE_LABEL,
                github_repository="kpcpark/vericrate",
                github_token="dummy-ro-token",
                http_fetch=lambda u, h, t: json.dumps({"permission": "read", "role_name": "read"}).encode("utf-8"),
            )
        auth_ok = verify_intake_authorization(
            event_name="issues",
            actor="kpcpark",
            label_name=APPROVED_INTAKE_LABEL,
            github_repository="kpcpark/vericrate",
            github_token="dummy-ro-token",
            http_fetch=lambda u, h, t: json.dumps({"permission": "admin", "role_name": "admin"}).encode("utf-8"),
        )
        self.assertTrue(auth_ok["authorized"])

        # 3. Issue body shell-injection / traversal / zero-SHA rejection
        for bad_body in (
            f"### Public GitHub Repository URL\nhttps://github.com/org/repo;rm -rf /\n### Pinned Commit SHA (40-hex)\n{SAMPLE_SHA}\n",
            f"### Public GitHub Repository URL\nhttps://github.com/org/repo$(whoami)\n### Pinned Commit SHA (40-hex)\n{SAMPLE_SHA}\n",
            "### Public GitHub Repository URL\nhttps://github.com/org/repo\n### Pinned Commit SHA (40-hex)\n" + ("0" * 40) + "\n",
            f"### Public GitHub Repository URL\nhttps://github.com/org/repo\u202e\n### Pinned Commit SHA (40-hex)\n{SAMPLE_SHA}\n",
        ):
            with self.assertRaises(ValueError):
                parse_registry_issue_body(bad_body)

        # 4. End-to-end approved Issue -> static check lean -> registry/<slug>.json + build-catalog --sync-fallbacks (temp --out, 0 orphans) + rollback on sorry
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            sandbox = t / "vericrate-repo"
            mcp_fb, plugin_fb = _seed_sync_repo(sandbox, include_gated=False)
            sentinel_fb = mcp_fb.read_bytes()

            good_issue_body = (
                "### Public GitHub Repository URL\n\n"
                "https://github.com/ext-org/palomar-demo\n\n"
                "### Pinned Commit SHA (40-hex)\n\n"
                f"{SAMPLE_SHA}\n\n"
                "### Open-Source License (SPDX)\n\n"
                "MIT\n\n"
                "### Proof-Free Statement File Path (Optional)\n\n"
                "_No response_\n\n"
                "### External Archival & Registry Links (Optional)\n\n"
                "- Zenodo DOI: 10.5281/zenodo.9988776\n"
                "- arXiv ID: 2601.12345\n"
                "- Palomar ID: PALOMAR-2026-12-27-000101\n"
            )

            # Fail & rollback on sorry-containing repo (0 registry file, untouched fallbacks)
            bad_lean = t / "bad-intake-lean"
            _create_palomar_v04_lean_repo(bad_lean, include_bad_sorry=True)
            with self.assertRaises(ValueError):
                run_registry_issue_intake(
                    sandbox,
                    event_name="issues",
                    actor="kpcpark",
                    label_name=APPROVED_INTAKE_LABEL,
                    actor_association="OWNER",
                    issue_number=42,
                    issue_body=good_issue_body,
                    checkout_dir=bad_lean,
                    sync_fallbacks=True,
                )
            self.assertFalse((sandbox / "registry" / "palomar-demo.json").exists())
            self.assertEqual(mcp_fb.read_bytes(), sentinel_fb)
            self.assertEqual(plugin_fb.read_bytes(), sentinel_fb)

            # Pass on clean repo: creates sealed record, syncs both fallbacks identically, leaves ZERO orphan catalog dirs in sandbox!
            good_lean = t / "good-intake-lean"
            _create_palomar_v04_lean_repo(good_lean, include_bad_sorry=False)
            entries_before = {p.name for p in sandbox.iterdir()}

            intake_res = run_registry_issue_intake(
                sandbox,
                event_name="issues",
                actor="kpcpark",
                label_name=APPROVED_INTAKE_LABEL,
                actor_association="OWNER",
                issue_number=42,
                issue_body=good_issue_body,
                checkout_dir=good_lean,
                sync_fallbacks=True,
            )
            self.assertTrue(intake_res["ok"])
            self.assertEqual(intake_res["slug"], "palomar-demo")
            self.assertEqual(intake_res["branch_name"], "intake/registry-palomar-demo")
            self.assertIn("Closes #42", intake_res["pr_body"])
            self.assertTrue((sandbox / "registry" / "palomar-demo.json").is_file())
            self.assertEqual(mcp_fb.read_bytes(), plugin_fb.read_bytes())
            self.assertNotEqual(mcp_fb.read_bytes(), sentinel_fb)
            # Only 'registry' directory was added in sandbox (no orphan dist/ or tmp/ build output!)
            self.assertEqual({p.name for p in sandbox.iterdir()} - entries_before, {"registry"})

    def test_f_local_tier2_without_oidc_github_url_receipt_redirect_safety_and_cli_paths(self) -> None:
        import urllib.error
        import urllib.request
        from unittest import mock
        from vericrate_cli.issue_intake import main as intake_main
        from vericrate_cli.pr_remote_verify import _SafeGitHubRedirect
        from vericrate_cli.pr_verifier import main as pr_main

        # 1. _SafeGitHubRedirect blocks evil redirect and strips Authorization when leaving api.github.com
        handler = _SafeGitHubRedirect()
        req = urllib.request.Request(
            "https://api.github.com/repos/ext-org/palomar-demo/attestations/sha256:" + ("a" * 64),
            headers={"Authorization": "Bearer SYNTHETIC_TEST_TOKEN_DO_NOT_FORWARD"},
        )
        with self.assertRaises(urllib.error.URLError):
            handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example/steal")
        with self.assertRaises(urllib.error.URLError):
            handler.redirect_request(req, None, 302, "Found", {}, "http://github.com/downgrade")
        blob_req = handler.redirect_request(
            req, None, 302, "Found", {}, "https://objects.githubusercontent.com/bundle.json"
        )
        self.assertIsNotNone(blob_req)
        assert blob_req is not None
        self.assertFalse(blob_req.has_header("Authorization"))

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            lean_repo = t / "local-tier2-repo"
            _create_palomar_v04_lean_repo(lean_repo, include_bad_sorry=False, include_challenge_sorry=True)
            receipt_file = t / "tier2-local-receipt.json"
            local_receipt_doc, _ = _write_tier2_receipt(receipt_file, repo_dir=lean_repo, lean_files=4, lean_lines=8)

            # 2. Local Tier 2 without --attestation-url keeps toolchain_sha256 + bound_receipt_digest_sha256, oidc_attested=False
            local_out = t / "local-tier2-spec.json"
            res_local = init_manifest(
                str(lean_repo),
                kind="registry",
                slug="local-tier2-spec",
                repo_url="https://github.com/ext-org/palomar-demo",
                commit_sha=SAMPLE_SHA,
                output_path=local_out,
                receipt_path=receipt_file,
            )
            self.assertTrue(res_local["ok"])
            lver = res_local["manifest"]["verification"]
            self.assertEqual(lver["tier_reached"], 2)
            self.assertEqual(lver["checks"]["kernel_check"], "pass")
            self.assertFalse(lver["checks"]["oidc_attested"])
            self.assertEqual(lver["toolchain_sha256"], local_receipt_doc["toolchain_sha256"])
            self.assertIn("bound_receipt_digest_sha256", lver)
            self.assertNotIn("signer_workflow", lver)
            self.assertNotIn("attestation_url", lver)
            self.assertEqual(
                validate_registry_record_integrity(res_local["manifest"], record_path=local_out, schema_path=SCHEMA_PATH),
                [],
            )

            # 3. GitHub URL init + --receipt absorbs Tier 2 receipt cleanly (and rejects on --kind pack)
            class _Resp:
                def __init__(self, obj: dict) -> None:
                    self._raw = json.dumps(obj).encode("utf-8")

                def read(self, n: int = -1) -> bytes:
                    return self._raw if n < 0 else self._raw[:n]

                def __enter__(self) -> _Resp:
                    return self

                def __exit__(self, *args: object) -> None:
                    return None

            def _gh_open(req_obj, timeout: int = 15):
                if "/commits/" in req_obj.full_url:
                    return _Resp({"sha": SAMPLE_SHA})
                return _Resp({
                    "default_branch": "main",
                    "language": "Lean",
                    "license": {"spdx_id": "MIT"},
                    "description": "GitHub URL Lean 4 repo with Tier 2 receipt.",
                })

            gh_out = t / "gh-tier2-spec.json"
            with mock.patch("urllib.request.urlopen", side_effect=_gh_open):
                res_gh = init_manifest(
                    "https://github.com/ext-org/palomar-demo",
                    kind="registry",
                    slug="gh-tier2-spec",
                    output_path=gh_out,
                    receipt_path=receipt_file,
                )
                self.assertEqual(res_gh["manifest"]["verification"]["tier_reached"], 2)
                self.assertEqual(res_gh["manifest"]["verification"]["toolchain_sha256"], local_receipt_doc["toolchain_sha256"])
                with self.assertRaises(ValueError):
                    init_manifest(
                        "https://github.com/ext-org/palomar-demo",
                        kind="pack",
                        output_path=t / "gh-bad-pack.json",
                        receipt_path=receipt_file,
                    )

            # 4. issue_intake CLI reads env safely and fails closed on unapproved event
            res_json_path = t / "intake-out.json"
            with mock.patch.dict(
                os.environ,
                {"EVENT_NAME": "pull_request_target", "EVENT_SENDER": "stranger", "LABEL_NAME": APPROVED_INTAKE_LABEL},
                clear=False,
            ):
                buf_bad = io.StringIO()
                with contextlib.redirect_stdout(buf_bad):
                    rc_bad = intake_main(["--repo-root", str(t), "--json"])
                self.assertEqual(rc_bad, 1)
                self.assertFalse(json.loads(buf_bad.getvalue())["ok"])
                self.assertFalse(res_json_path.exists())

            # 5. pr_verifier CLI `--verify-remote` on schema-only change executes 0 remote clones
            sandbox = t / "pr-cli-sandbox"
            shutil.copytree(ROOT / "schemas", sandbox / "schemas")
            (sandbox / "registry").mkdir()
            shutil.copy2(local_out, sandbox / "registry" / "local-tier2-spec.json")
            buf_pr = io.StringIO()
            with contextlib.redirect_stdout(buf_pr):
                rc_pr = pr_main([
                    "--repo-root", str(sandbox),
                    "--changed-file", "schemas/verified-item.schema.json",
                    "--verify-remote",
                    "--json",
                ])
            self.assertEqual(rc_pr, 0, buf_pr.getvalue())
            pr_doc = json.loads(buf_pr.getvalue())
            self.assertTrue(pr_doc["ok"])
            self.assertTrue(pr_doc["verify_remote"])
            self.assertEqual(pr_doc["checked_registry"], 1)
            self.assertEqual(pr_doc["remote_checked_registry"], 0)

    def test_g_adversarial_hardening_fences_toolchain_binding_der_v02_and_fail_closed(self) -> None:
        import urllib.error
        import urllib.request
        from vericrate_cli.pr_remote_verify import _SafeGitHubRedirect

        # 1. Fence-aware Markdown heading parser ignores `###` inside code fences and rejects duplicate/alias headings
        fenced_issue = (
            "### Public GitHub Repository URL\nhttps://github.com/good-org/good-repo\n\n"
            f"### Pinned Commit SHA (40-hex)\n{SAMPLE_SHA}\n\n"
            "### Open-Source License (SPDX)\nMIT\n\n"
            "### Proof-Free Statement File Path (Optional)\nDemoStatement.lean\n\n"
            "### Pre-Flight Output (`vericrate check lean <repo-dir> --json`)\n"
            "```json\n"
            '{"note": "\n### Public GitHub Repository URL\nhttps://github.com/evil-org/pwned\n'
            '### Pinned Commit SHA (40-hex)\n' + ("2" * 40) + '"}\n'
            "```\n"
        )
        parsed_ok = parse_registry_issue_body(fenced_issue)
        self.assertEqual(parsed_ok["repo_url"], "https://github.com/good-org/good-repo")
        self.assertEqual(parsed_ok["commit_sha"], SAMPLE_SHA)
        self.assertEqual(parsed_ok["statement_path"], "DemoStatement.lean")

        # Duplicate heading outside fence, alias heading shadowing, traversal statement_path, partial OIDC -> all rejected fail-closed
        for bad_issue in (
            f"### Public GitHub Repository URL\nhttps://github.com/a/b\n### Public GitHub Repository URL\nhttps://github.com/c/d\n### Pinned Commit SHA (40-hex)\n{SAMPLE_SHA}\n",
            f"### Public GitHub Repository URL\nhttps://github.com/a/b\n### Repo URL\nhttps://github.com/c/d\n### Pinned Commit SHA (40-hex)\n{SAMPLE_SHA}\n",
            f"### Public GitHub Repository URL\nhttps://github.com/a/b\n### Pinned Commit SHA (40-hex)\n{SAMPLE_SHA}\n### Proof-Free Statement File Path (Optional)\n../../etc/passwd\n",
            f"### Public GitHub Repository URL\nhttps://github.com/a/b\n### Pinned Commit SHA (40-hex)\n{SAMPLE_SHA}\n### Open-Source License (SPDX)\nProprietary-All-Rights-Reserved\n",
            f"### Public GitHub Repository URL\nhttps://github.com/a/b\n### Pinned Commit SHA (40-hex)\n{SAMPLE_SHA}\n### Attestation URL\nhttps://github.com/a/b/attestations/123\n",
        ):
            with self.subTest(bad_issue=bad_issue[:60]):
                with self.assertRaises(ValueError):
                    parse_registry_issue_body(bad_issue)

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # 2. Issue intake forwards statement_path, rejects OIDC anchors without --receipt, and safe_shallow_checkout leaves zero leaked gitconfig
            checkout_parent = t / "checkout-parent"
            checkout_parent.mkdir()
            safe_shallow_checkout(
                "https://github.com/ext-org/palomar-demo",
                SAMPLE_SHA,
                checkout_parent / "repo",
                runner=lambda argv, cwd, env, to: subprocess.CompletedProcess(
                    argv, 0, stdout=(SAMPLE_SHA + "\n" if "rev-parse" in argv else ""), stderr=""
                ),
            )
            self.assertEqual({p.name for p in checkout_parent.iterdir()}, {"repo"})

            # Custom statement file without formalization.yaml forwarded by issue intake
            custom_repo = t / "custom-stmt-repo"
            custom_repo.mkdir()
            (custom_repo / "COPYING").write_text("GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n", encoding="utf-8")
            (custom_repo / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n", encoding="utf-8")
            (custom_repo / "CustomSpec.lean").write_text("def myProp : Prop := True\n", encoding="utf-8")
            (custom_repo / "MainProof.lean").write_text("import CustomSpec\ntheorem myThm : myProp := trivial\n", encoding="utf-8")

            sandbox = t / "intake-sandbox"
            _seed_sync_repo(sandbox, include_gated=False)
            issue_custom = (
                "### Public GitHub Repository URL\nhttps://github.com/ext-org/custom-stmt\n"
                f"### Pinned Commit SHA (40-hex)\n{SAMPLE_SHA}\n"
                "### Open-Source License (SPDX)\nGPL-3.0-or-later\n"
                "### Proof-Free Statement File Path (Optional)\nCustomSpec.lean\n"
            )
            # OIDC attestation_url without --receipt fails closed
            with self.assertRaises(ValueError):
                run_registry_issue_intake(
                    sandbox,
                    event_name="issues",
                    actor="kpcpark",
                    label_name=APPROVED_INTAKE_LABEL,
                    actor_association="OWNER",
                    issue_body=issue_custom,
                    attestation_url="https://github.com/ext-org/custom-stmt/attestations/123",
                    signer_workflow="ext-org/custom-stmt/.github/workflows/ci.yml",
                    checkout_dir=custom_repo,
                )

            res_custom = run_registry_issue_intake(
                sandbox,
                event_name="issues",
                actor="kpcpark",
                label_name=APPROVED_INTAKE_LABEL,
                actor_association="OWNER",
                issue_body=issue_custom,
                checkout_dir=custom_repo,
            )
            self.assertTrue(res_custom["ok"])
            self.assertEqual(res_custom["manifest"]["repository"]["statement_path"], "CustomSpec.lean")
            self.assertEqual(res_custom["manifest"]["license"], "GPL-3.0-or-later")

            # 3. Short 3-char v0.4 project.name ("PFR") + journal DOI (no false arXiv extraction) + GPL-3.0-or-later compatibility
            pfr_repo = t / "pfr-repo"
            pfr_repo.mkdir()
            (pfr_repo / "LICENSE").write_text("GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n", encoding="utf-8")
            (pfr_repo / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n", encoding="utf-8")
            (pfr_repo / "Main.lean").write_text("theorem t : True := trivial\n", encoding="utf-8")
            (pfr_repo / "formalization.yaml").write_text(
                'version: "v0.4"\nproject:\n  name: "PFR"\n  description: "Short-title formalization with journal DOI."\n  license: "GPL-3.0-or-later"\n  authors:\n    - name: "Ada Author"\n      github: "https://github.com/ada-gh"\nsources:\n  - title: "Journal Paper"\n    relationship: "formalizes"\n    doi: "10.1016/j.aim.2024.10955"\n  - title: "ArXiv DOI"\n    relationship: "background"\n    doi: "10.48550/arXiv.2602.54321"\nstatus:\n  sorry_count: 0\n  main_results:\n    - declaration: "t"\n      file: "Main.lean"\nautomation:\n  methods:\n    - method: "manual"\nreview:\n  status: "self-assessed"\nalignment:\n  statements:\n    - source: "Thm 1"\n      status: "proved"\n      lean: "t"\n      module: "Main.lean"\n',
                encoding="utf-8",
            )
            fmeta = parse_formalization_metadata(pfr_repo)
            self.assertEqual(fmeta["arxiv_ids"], ["2602.54321"])
            pfr_out = t / "pfr-spec.json"
            pfr_res = init_manifest(
                str(pfr_repo),
                kind="registry",
                slug="pfr-spec",
                repo_url="https://github.com/ext-org/pfr",
                commit_sha=SAMPLE_SHA,
                output_path=pfr_out,
            )
            self.assertTrue(pfr_res["ok"])
            self.assertGreaterEqual(len(pfr_res["manifest"]["title"]), 4)
            self.assertEqual(pfr_res["manifest"]["author"]["handle"], "ada-gh")
            self.assertEqual(pfr_res["manifest"]["external_refs"]["arxiv_ids"], ["2602.54321"])
            self.assertEqual(validate_registry_record_integrity(pfr_res["manifest"], record_path=pfr_out, schema_path=SCHEMA_PATH), [])

            # 4. Forged toolchain_sha256 rejected by BOTH init_manifest AND verify_remote_registry_record!
            bad_tc_receipt = t / "bad-tc-receipt.json"
            _write_tier2_receipt(
                bad_tc_receipt, repo_dir=pfr_repo, lean_files=1, lean_lines=1, toolchain_sha256="f" * 64
            )
            with self.assertRaises(ValueError):
                init_manifest(
                    str(pfr_repo), kind="registry", slug="pfr-badtc",
                    repo_url="https://github.com/ext-org/pfr", commit_sha=SAMPLE_SHA,
                    output_path=t / "pfr-badtc.json", receipt_path=bad_tc_receipt,
                )
            forged_tc_rec = copy.deepcopy(pfr_res["manifest"])
            forged_tc_rec["verification"]["tier_reached"] = 2
            forged_tc_rec["verification"]["checks"]["kernel_check"] = "pass"
            forged_tc_rec["verification"]["toolchain_sha256"] = "f" * 64
            rem_tc = verify_remote_registry_record(forged_tc_rec, checkout_dir=pfr_repo)
            self.assertFalse(rem_tc["ok"])
            self.assertIn("remote_toolchain_sha256_mismatch", {f["code"] for f in rem_tc["findings"]})

            # 5. Tampered receipt metrics (custom_axiom_count/native_decide_count), comparator_check='error', subject_commit_sha mismatch rejected
            for field_case, mutate in (
                ("custom_axiom_count", lambda d: d["metrics"].__setitem__("custom_axiom_count", 1)),
                ("native_decide_count", lambda d: d["metrics"].__setitem__("native_decide_count", 1)),
                ("comparator_error", lambda d: d["checks"].__setitem__("comparator_check", "error")),
                ("subject_commit_mismatch", lambda d: d["attestation"].__setitem__("subject_commit_sha", "9" * 40)),
            ):
                with self.subTest(receipt_case=field_case):
                    rp = t / f"bad-{field_case}.json"
                    rdoc, _ = _write_tier2_receipt(rp, repo_dir=pfr_repo, lean_files=1, lean_lines=1)
                    mutate(rdoc)
                    d1, d2 = recompute_tier2_receipt_digests(rdoc)
                    rdoc["attestation"]["receipt_digest_sha256"] = d1
                    rdoc["attestation"]["bound_receipt_digest_sha256"] = d2
                    rp.write_text(json.dumps(rdoc), encoding="utf-8")
                    with self.assertRaises(ValueError):
                        load_and_validate_tier2_receipt(rp, expected_commit_sha=SAMPLE_SHA)

            # 6. OIDC hardening: zero commit_sha blocked pre-network, empty rfc3161Timestamps rejected, v0.2 x509CertificateChain & multi-subject accepted, port/userinfo redirect blocked, pr_verifier fails closed on ok=False w/ empty findings
            net_hits: list[str] = []
            zero_sha_rec = copy.deepcopy(pfr_res["manifest"])
            zero_sha_rec["repository"]["commit_sha"] = "0" * 40
            zero_sha_rec["verification"].update({
                "tier_reached": 2,
                "toolchain_sha256": "1" * 64,
                "bound_receipt_digest_sha256": "2" * 64,
                "signer_workflow": "ext-org/pfr/.github/workflows/ci.yml",
                "attestation_url": "https://github.com/ext-org/pfr/attestations/42",
            })
            zero_sha_rec["verification"]["checks"].update({"kernel_check": "pass", "oidc_attested": True})
            ok_zs, _, _, f_zs = verify_remote_oidc_attestation(
                zero_sha_rec, http_fetch=lambda u, h, to: (net_hits.append(u), b"{}")[1]
            )
            self.assertFalse(ok_zs)
            self.assertEqual(net_hits, [])
            self.assertIn("oidc_invalid_commit_sha", {f["code"] for f in f_zs})

            valid_oidc_rec = copy.deepcopy(zero_sha_rec)
            valid_oidc_rec["repository"]["commit_sha"] = SAMPLE_SHA
            empty_ts_bundle = _build_synthetic_fulcio_bundle(
                owner_repo="ext-org/pfr", signer_workflow="ext-org/pfr/.github/workflows/ci.yml"
            )
            empty_ts_bundle["verificationMaterial"].pop("tlogEntries")
            empty_ts_bundle["verificationMaterial"]["timestampVerificationData"] = {"rfc3161Timestamps": []}
            ok_ets, _, _, f_ets = verify_remote_oidc_attestation(
                valid_oidc_rec, http_fetch=lambda u, h, to: json.dumps(empty_ts_bundle).encode("utf-8")
            )
            self.assertFalse(ok_ets)
            self.assertIn("oidc_bundle_missing_material", {f["code"] for f in f_ets})

            # v0.2 x509CertificateChain format passes cleanly
            v02_bundle = _build_synthetic_fulcio_bundle(
                owner_repo="ext-org/pfr", signer_workflow="ext-org/pfr/.github/workflows/ci.yml"
            )
            cert_obj = v02_bundle["verificationMaterial"].pop("certificate")
            v02_bundle["verificationMaterial"]["x509CertificateChain"] = {"certificates": [cert_obj]}
            ok_v02, st_v02, _, f_v02 = verify_remote_oidc_attestation(
                valid_oidc_rec,
                http_fetch=lambda u, h, to: json.dumps(v02_bundle if u.endswith("/download") else {"attestations": [{"bundle": v02_bundle}]}).encode("utf-8"),
            )
            self.assertTrue(ok_v02, f_v02)
            self.assertEqual(st_v02, "pass")

            # Redirect with non-443 port or userinfo blocked
            redir = _SafeGitHubRedirect()
            req_r = urllib.request.Request("https://api.github.com/repos/ext-org/pfr/attestations/sha256:" + ("a" * 64))
            for evil_redir in ("https://github.com:8443/x", "https://user@github.com/x"):
                with self.assertRaises(urllib.error.URLError):
                    redir.redirect_request(req_r, None, 302, "Found", {}, evil_redir)

            # DER hardening: duplicate Fulcio OID and truncated OID rejected fail-closed
            from vericrate_cli.pr_remote_verify import _der_oid as _parse_der_oid

            with self.assertRaises(ValueError):
                _parse_der_oid(b"\x2a\x86")  # trailing continuation bit
            with self.assertRaises(ValueError):
                _parse_der_oid(b"\x2a\x80\x01")  # non-minimal leading 0x80
            dup_priv = 0x1111111111111111111111111111111111111111111111111111111111111111
            dup_pub = _p256_mul(dup_priv, _P256_G)
            assert dup_pub is not None
            dup_spki = _der_tlv(
                0x30,
                _der_tlv(0x30, _der_oid("1.2.840.10045.2.1") + _der_oid("1.2.840.10045.3.1.7"))
                + _der_tlv(0x03, b"\x00\x04" + dup_pub[0].to_bytes(32, "big") + dup_pub[1].to_bytes(32, "big")),
            )
            dup_exts = b"".join(
                _der_tlv(0x30, _der_oid("1.3.6.1.4.1.57264.1.11") + _der_tlv(0x04, _der_tlv(0x0C, v)))
                for v in (b"self-hosted", b"github-hosted")
            )
            dup_tbs = (
                _der_tlv(0xA0, _der_int(2)) + _der_int(1) + _der_tlv(0x30, _der_oid("1.2.840.10045.4.3.2"))
                + _der_tlv(0x30, b"") + _der_tlv(0x30, b"") + _der_tlv(0x30, b"")
                + dup_spki + _der_tlv(0xA3, _der_tlv(0x30, dup_exts))
            )
            dup_cert = _der_tlv(0x30, _der_tlv(0x30, dup_tbs) + _der_tlv(0x30, _der_oid("1.2.840.10045.4.3.2")) + _der_tlv(0x03, b"\x00\x01"))
            with self.assertRaises(ValueError):
                parse_fulcio_cert_der(dup_cert)

            # pr_verifier fails closed if remote_verifier returns ok=False with empty findings, and markdown reports remote mode
            pr_sb = t / "pr-fc-sandbox"
            shutil.copytree(ROOT / "schemas", pr_sb / "schemas")
            (pr_sb / "registry").mkdir()
            shutil.copy2(pfr_out, pr_sb / "registry" / "pfr-spec.json")
            rep_fc = verify_pr_submissions(
                pr_sb,
                ["registry/pfr-spec.json"],
                verify_remote=True,
                remote_verifier=lambda data, **kw: {"ok": False, "checks": {"remote_lean": "fail", "remote_oidc": "not_applicable"}, "findings": []},
            )
            self.assertFalse(rep_fc["ok"])
            self.assertIn("remote_verify_failed", {f["code"] for f in rep_fc["records"][0]["findings"]})
            self.assertIn("Remote Verification:", render_pr_summary_markdown(rep_fc))

            # Intake workflow includes concurrency guard & explicit --repo on gh pr commands
            wf_txt = (ROOT / ".github" / "workflows" / "registry-issue-intake.yml").read_text(encoding="utf-8")
            self.assertIn("concurrency:", wf_txt)
            self.assertIn('"--repo", repo_slug', wf_txt)

    def test_h_round2_oidc_signer_workflow_unattested_tier2_git_tree_der_and_fanout_cap(self) -> None:
        from unittest import mock
        from vericrate_cli.pr_remote_verify import _validate_allowed_gh_url
        from vericrate_cli.pr_verifier import MAX_REMOTE_CHECKOUTS_PER_PR

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # 1. signer_workflow file verification: missing -> fail, commented/missing-action -> fail, valid -> pass (provenance_only & receipt_bound rendered)
            repo_nowf = t / "repo-nowf"
            _create_palomar_v04_lean_repo(repo_nowf, include_oidc_workflow=False)
            receipt_file = t / "t2-receipt.json"
            _, receipt_file_sha = _write_tier2_receipt(receipt_file, repo_dir=repo_nowf, lean_files=4, lean_lines=8)
            att_url = "https://github.com/ext-org/palomar-demo/attestations/555666"
            signer_wf = "ext-org/palomar-demo/.github/workflows/tier2-oidc.yml"
            init_res = init_manifest(
                str(repo_nowf), kind="registry", slug="palomar-demo",
                repo_url="https://github.com/ext-org/palomar-demo", commit_sha=SAMPLE_SHA,
                output_path=t / "palomar-demo.json", receipt_path=receipt_file, attestation_url=att_url,
            )
            record = init_res["manifest"]
            bundle = _build_synthetic_fulcio_bundle(subject_sha256=receipt_file_sha)

            # API bundle_url fallback (no inline 'bundle', uses 'bundle_url' instead)
            def _fetch_via_bundle_url(url: str, headers: dict[str, str], timeout_sec: int) -> bytes:
                if url.endswith("/download") or url.endswith("/bundle.json"):
                    return json.dumps(bundle).encode("utf-8")
                return json.dumps({"attestations": [{"bundle_url": "https://objects.githubusercontent.com/bundle.json"}]}).encode("utf-8")

            r_nowf = verify_remote_registry_record(record, checkout_dir=repo_nowf, http_fetch=_fetch_via_bundle_url)
            self.assertFalse(r_nowf["ok"])
            self.assertIn("remote_signer_workflow_missing", {f["code"] for f in r_nowf["findings"]})
            self.assertEqual(r_nowf["checks"]["remote_oidc"], "fail")
            self.assertEqual(r_nowf["checks"]["remote_oidc_binding"], "unverified")

            # Structural signer_workflow spoof defenses: comment, name spoof, missing mode, mode: pack, fail-on-error: false, continue-on-error, if: false, attest if: always(), wrong order, split jobs, echo/||true run spoofs, local ./ on external repo
            wf_path = repo_nowf / ".github" / "workflows" / "tier2-oidc.yml"
            wf_path.parent.mkdir(parents=True, exist_ok=True)
            spoof_workflows = {
                "commented_out": (
                    "name: Fake\non: [push]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
                    "      # uses: kpcpark/vericrate@d0c94866e27817675b3c3cdb78fdfa442b1d244a\n"
                    "      - uses: actions/attest-build-provenance@1c608d11d69870c2092266b3f9a6f3abbf17002c\n"
                ),
                "name_spoof": (
                    "name: Fake\non: [push]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
                    '      - name: "uses: kpcpark/vericrate@d0c94866e27817675b3c3cdb78fdfa442b1d244a"\n'
                    "        run: echo fake\n"
                    "      - uses: actions/attest-build-provenance@1c608d11d69870c2092266b3f9a6f3abbf17002c\n"
                ),
                "missing_mode": (
                    "name: Fake\non: [push]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
                    "      - uses: kpcpark/vericrate@d0c94866e27817675b3c3cdb78fdfa442b1d244a\n"
                    "      - uses: actions/attest-build-provenance@1c608d11d69870c2092266b3f9a6f3abbf17002c\n"
                ),
                "mode_pack": (
                    "name: Fake\non: [push]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
                    "      - uses: kpcpark/vericrate@d0c94866e27817675b3c3cdb78fdfa442b1d244a\n"
                    "        with:\n          mode: pack\n"
                    "      - uses: actions/attest-build-provenance@1c608d11d69870c2092266b3f9a6f3abbf17002c\n"
                ),
                "fail_on_error_false": (
                    "name: Fake\non: [push]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
                    "      - uses: kpcpark/vericrate@d0c94866e27817675b3c3cdb78fdfa442b1d244a\n"
                    '        with:\n          mode: lean-kernel\n          fail-on-error: "false"\n'
                    "      - uses: actions/attest-build-provenance@1c608d11d69870c2092266b3f9a6f3abbf17002c\n"
                ),
                "continue_on_error": (
                    "name: Fake\non: [push]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
                    "      - uses: kpcpark/vericrate@d0c94866e27817675b3c3cdb78fdfa442b1d244a\n"
                    "        continue-on-error: true\n"
                    "        with:\n          mode: lean-kernel\n"
                    "      - uses: actions/attest-build-provenance@1c608d11d69870c2092266b3f9a6f3abbf17002c\n"
                ),
                "if_false_step": (
                    "name: Fake\non: [push]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
                    "      - if: ${{ false }}\n"
                    "        uses: kpcpark/vericrate@d0c94866e27817675b3c3cdb78fdfa442b1d244a\n"
                    "        with:\n          mode: lean-kernel\n"
                    "      - uses: actions/attest-build-provenance@1c608d11d69870c2092266b3f9a6f3abbf17002c\n"
                ),
                "attest_if_always": (
                    "name: Fake\non: [push]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
                    "      - uses: kpcpark/vericrate@d0c94866e27817675b3c3cdb78fdfa442b1d244a\n"
                    "        with:\n          mode: lean-kernel\n"
                    "      - if: always()\n"
                    "        uses: actions/attest-build-provenance@1c608d11d69870c2092266b3f9a6f3abbf17002c\n"
                ),
                "wrong_order": (
                    "name: Fake\non: [push]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
                    "      - uses: actions/attest-build-provenance@1c608d11d69870c2092266b3f9a6f3abbf17002c\n"
                    "      - uses: kpcpark/vericrate@d0c94866e27817675b3c3cdb78fdfa442b1d244a\n"
                    "        with:\n          mode: lean-kernel\n"
                ),
                "split_jobs": (
                    "name: Fake\non: [push]\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
                    "      - uses: kpcpark/vericrate@d0c94866e27817675b3c3cdb78fdfa442b1d244a\n"
                    "        with:\n          mode: lean-kernel\n"
                    "  b:\n    runs-on: ubuntu-latest\n    steps:\n"
                    "      - uses: actions/attest-build-provenance@1c608d11d69870c2092266b3f9a6f3abbf17002c\n"
                ),
                "echo_run_spoof": (
                    "name: Fake\non: [push]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
                    '      - run: echo "vericrate check lean-kernel ."\n'
                    "      - uses: actions/attest-build-provenance@1c608d11d69870c2092266b3f9a6f3abbf17002c\n"
                ),
                "or_true_run_spoof": (
                    "name: Fake\non: [push]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
                    "      - run: vericrate check lean-kernel . || true\n"
                    "      - uses: actions/attest-build-provenance@1c608d11d69870c2092266b3f9a6f3abbf17002c\n"
                ),
                "external_local_action": (
                    "name: Fake\non: [push]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
                    "      - uses: ./\n"
                    "        with:\n          mode: lean-kernel\n"
                    "      - uses: actions/attest-build-provenance@1c608d11d69870c2092266b3f9a6f3abbf17002c\n"
                ),
            }
            for spoof_label, spoof_body in spoof_workflows.items():
                with self.subTest(wf_spoof=spoof_label):
                    wf_path.write_text(spoof_body, encoding="utf-8")
                    r_fakewf = verify_remote_registry_record(record, checkout_dir=repo_nowf, http_fetch=_fetch_via_bundle_url)
                    self.assertFalse(r_fakewf["ok"], f"{spoof_label} should have failed")
                    self.assertIn("remote_signer_workflow_unverified", {f["code"] for f in r_fakewf["findings"]})

            # Valid CLI run workflow passes
            wf_path.write_text(
                "name: CLI Real\non: [push]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - run: |\n          set -euo pipefail\n          vericrate check lean-kernel . --receipt-out r.json\n"
                "      - uses: actions/attest-build-provenance@1c608d11d69870c2092266b3f9a6f3abbf17002c\n",
                encoding="utf-8",
            )
            r_cli_wf = verify_remote_registry_record(record, checkout_dir=repo_nowf, http_fetch=_fetch_via_bundle_url)
            self.assertTrue(r_cli_wf["ok"], r_cli_wf)

            # Real repo .github/workflows/tier2-oidc-showcase.yml passes for kpcpark/vericrate
            from vericrate_cli.pr_remote_verify import _verify_signer_workflow_in_checkout

            showcase_rec = {
                "verification": {
                    "checks": {"oidc_attested": True},
                    "signer_workflow": "kpcpark/vericrate/.github/workflows/tier2-oidc-showcase.yml",
                }
            }
            self.assertEqual(_verify_signer_workflow_in_checkout(showcase_rec, ROOT), [])

            # Valid Action workflow with mode: lean-kernel passes + bundle_url fallback works + reports provenance_only vs receipt_bound distinctly in Markdown
            wf_path.write_text(
                "name: Real\non: [push]\njobs:\n  b:\n    runs-on: ubuntu-latest\n    steps:\n"
                "      - uses: kpcpark/vericrate@d0c94866e27817675b3c3cdb78fdfa442b1d244a\n"
                "        with:\n          mode: lean-kernel\n          target: .\n"
                "      - uses: actions/attest-build-provenance@1c608d11d69870c2092266b3f9a6f3abbf17002c\n",
                encoding="utf-8",
            )
            r_prov = verify_remote_registry_record(record, checkout_dir=repo_nowf, http_fetch=_fetch_via_bundle_url)
            self.assertTrue(r_prov["ok"], r_prov)
            self.assertEqual(r_prov["checks"]["remote_oidc_binding"], "provenance_only")

            # Checkout failure while oidc_attested=True must NOT report remote_oidc=pass / provenance_only
            r_co_fail = verify_remote_registry_record(
                record, checkout_dir=None,
                git_runner=lambda argv, cwd, env, to: subprocess.CompletedProcess(argv, 128, stdout="", stderr="fatal: fail"),
                http_fetch=_fetch_via_bundle_url,
            )
            self.assertFalse(r_co_fail["ok"])
            self.assertEqual(r_co_fail["checks"]["remote_oidc"], "fail")
            self.assertEqual(r_co_fail["checks"]["remote_oidc_binding"], "unverified")

            def _gh_ok(argv: list[str], cwd, env: dict[str, str], timeout_sec: int) -> subprocess.CompletedProcess[str]:
                return subprocess.CompletedProcess(
                    argv, 0, stdout=json.dumps([{"verificationResult": {
                        "signature": {"certificate": {
                            "issuer": "https://token.actions.githubusercontent.com",
                            "runnerEnvironment": "github-hosted",
                            "sourceRepositoryDigest": SAMPLE_SHA,
                            "sourceRepositoryURI": "https://github.com/ext-org/palomar-demo",
                            "buildSignerURI": f"https://github.com/{signer_wf}@refs/heads/main",
                        }},
                        "statement": {"predicateType": "https://slsa.dev/provenance/v1", "subject": [{"digest": {"sha256": receipt_file_sha}}]},
                    }}]), stderr=""
                )

            r_bound = verify_remote_registry_record(record, checkout_dir=repo_nowf, receipt_path=receipt_file, http_fetch=_fetch_via_bundle_url, gh_runner=_gh_ok)
            self.assertTrue(r_bound["ok"], r_bound)
            self.assertEqual(r_bound["checks"]["remote_oidc_binding"], "receipt_bound")

            sb_md = t / "md-sandbox"
            shutil.copytree(ROOT / "schemas", sb_md / "schemas")
            (sb_md / "registry").mkdir()
            shutil.copy2(t / "palomar-demo.json", sb_md / "registry" / "palomar-demo.json")
            pr_prov = verify_pr_submissions(sb_md, ["registry/palomar-demo.json"], verify_remote=True, remote_verifier=lambda d, **kw: r_prov)
            md_prov = render_pr_summary_markdown(pr_prov)
            self.assertIn("provenance_only", md_prov)
            pr_bound = verify_pr_submissions(sb_md, ["registry/palomar-demo.json"], verify_remote=True, remote_verifier=lambda d, **kw: r_bound)
            md_bound = render_pr_summary_markdown(pr_bound)
            self.assertIn("receipt_bound", md_bound)

            # 2. Unattested self-claimed Tier 2 rejected in remote PR verify (unless receipt_path validates)
            local_t2_out = t / "local-t2.json"
            local_t2 = init_manifest(
                str(repo_nowf), kind="registry", slug="local-t2",
                repo_url="https://github.com/ext-org/palomar-demo", commit_sha=SAMPLE_SHA,
                output_path=local_t2_out, receipt_path=receipt_file,
            )["manifest"]
            r_unatt = verify_remote_registry_record(local_t2, checkout_dir=repo_nowf)
            self.assertFalse(r_unatt["ok"])
            self.assertIn("remote_unattested_tier2_rejected", {f["code"] for f in r_unatt["findings"]})
            r_with_rcpt = verify_remote_registry_record(local_t2, checkout_dir=repo_nowf, receipt_path=receipt_file)
            self.assertTrue(r_with_rcpt["ok"], r_with_rcpt)

            # Unattested Tier 2 omitting toolchain_sha256 with mismatched receipt toolchain_sha256/lean_files MUST fail closed!
            stripped_t2 = copy.deepcopy(local_t2)
            stripped_t2["verification"].pop("toolchain_sha256", None)
            stripped_t2["verification"].pop("bound_receipt_digest_sha256", None)
            bad_rcpt_path = t / "mismatched-t2-receipt.json"
            _write_tier2_receipt(bad_rcpt_path, repo_dir=repo_nowf, lean_files=99, lean_lines=999, toolchain_sha256="f" * 64)
            r_bad_rcpt = verify_remote_registry_record(stripped_t2, checkout_dir=repo_nowf, receipt_path=bad_rcpt_path)
            self.assertFalse(r_bad_rcpt["ok"])
            bad_rcpt_codes = {f["code"] for f in r_bad_rcpt["findings"]}
            self.assertIn("remote_receipt_toolchain_mismatch", bad_rcpt_codes)
            self.assertIn("remote_receipt_lean_files_mismatch", bad_rcpt_codes)

            # Uppercase toolchain_sha256 rejected fail-closed in verify_remote_lean_checkout
            from vericrate_cli.pr_remote_verify import verify_remote_lean_checkout

            up_tc_rec = copy.deepcopy(local_t2)
            up_tc_rec["verification"]["toolchain_sha256"] = up_tc_rec["verification"]["toolchain_sha256"].upper()
            ok_utc, _, f_utc = verify_remote_lean_checkout(up_tc_rec, repo_nowf)
            self.assertFalse(ok_utc)
            self.assertIn("remote_toolchain_sha256_mismatch", {f["code"] for f in f_utc})

            # 3. Offline pr_verifier rejects directly changed record with oidc_attested=True missing 4-tuple
            sb_off = t / "off-oidc-sb"
            shutil.copytree(ROOT / "schemas", sb_off / "schemas")
            (sb_off / "registry").mkdir()
            bad_off = copy.deepcopy(local_t2)
            bad_off["id"] = "bad-off-oidc"
            bad_off["verification"]["checks"]["oidc_attested"] = True
            bad_off["bundle_sha256"] = compute_record_sha256(bad_off)
            (sb_off / "registry" / "bad-off-oidc.json").write_text(json.dumps(bad_off, indent=2) + "\n", encoding="utf-8")
            rep_off = verify_pr_submissions(sb_off, ["registry/bad-off-oidc.json"], verify_remote=False)
            self.assertFalse(rep_off["ok"])
            self.assertIn("invalid_oidc_anchor", {f["code"] for f in rep_off["records"][0]["findings"]})

            # 4. safe_shallow_checkout rejects git symlink (120000), gitlink/submodule (160000), and strips non-allowlisted env vars
            seen_env: dict[str, str] = {}

            def _make_tree_git(tree_stdout: str):
                def _run(argv: list[str], cwd, env: dict[str, str], timeout_sec: int) -> subprocess.CompletedProcess[str]:
                    seen_env.clear()
                    seen_env.update(env)
                    if "rev-parse" in argv:
                        return subprocess.CompletedProcess(argv, 0, stdout=SAMPLE_SHA + "\n", stderr="")
                    if "ls-tree" in argv:
                        return subprocess.CompletedProcess(argv, 0, stdout=tree_stdout, stderr="")
                    return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")
                return _run

            with mock.patch.dict(os.environ, {"AWS_SECRET_ACCESS_KEY": "secret_xyz", "GH_TOKEN": "tok_xyz", "GIT_SSH_COMMAND": "evil"}, clear=False):
                with self.assertRaises(RuntimeError) as ctx_sym:
                    safe_shallow_checkout("https://github.com/ext-org/palomar-demo", SAMPLE_SHA, t / "sym-tree", runner=_make_tree_git("120000 blob 1234\tevil-link\0"))
                self.assertIn("120000", str(ctx_sym.exception))
                self.assertNotIn("AWS_SECRET_ACCESS_KEY", seen_env)
                self.assertNotIn("GH_TOKEN", seen_env)
                self.assertNotIn("GIT_SSH_COMMAND", seen_env)

                with self.assertRaises(RuntimeError) as ctx_sub:
                    safe_shallow_checkout("https://github.com/ext-org/palomar-demo", SAMPLE_SHA, t / "sub-tree", runner=_make_tree_git("160000 commit 5678\tsubmod\0"))
                self.assertIn("160000", str(ctx_sub.exception))

            # 5. Part 4 OIDC schema parity, URL backslash/control rejection, conflicting Fulcio v1/v2 OIDs, invalid statement_path
            upper_rec = copy.deepcopy(record)
            upper_rec["repository"]["commit_sha"] = SAMPLE_SHA.upper()
            ok_up, _, _, f_up = verify_remote_oidc_attestation(upper_rec)
            self.assertFalse(ok_up)
            self.assertIn("oidc_invalid_commit_sha", {f["code"] for f in f_up})

            long_att = copy.deepcopy(record)
            long_att["verification"]["attestation_url"] = "https://github.com/ext-org/" + ("a" * 200) + "/attestations/1234567890"
            ok_la, _, _, f_la = verify_remote_oidc_attestation(long_att)
            self.assertFalse(ok_la)
            self.assertIn("oidc_anchor_format_invalid", {f["code"] for f in f_la})

            for bad_url in ("https://github.com/a\\b", "https://github.com/a\nb", "https://github.com/a\x7fb", "https://github.com/a b"):
                with self.assertRaises(ValueError):
                    _validate_allowed_gh_url(bad_url)

            # Conflicting Fulcio v1/v2 OID pairs (.1.8 vs .1.1 and .1.13 vs .1.3) rejected
            priv_c = 0x2222222222222222222222222222222222222222222222222222222222222222
            pub_c = _p256_mul(priv_c, _P256_G)
            assert pub_c is not None
            spki_c = _der_tlv(0x30, _der_tlv(0x30, _der_oid("1.2.840.10045.2.1") + _der_oid("1.2.840.10045.3.1.7")) + _der_tlv(0x03, b"\x00\x04" + pub_c[0].to_bytes(32, "big") + pub_c[1].to_bytes(32, "big")))
            for pair in (
                [("1.3.6.1.4.1.57264.1.8", "https://token.actions.githubusercontent.com"), ("1.3.6.1.4.1.57264.1.1", "https://evil.example")],
                [("1.3.6.1.4.1.57264.1.13", SAMPLE_SHA), ("1.3.6.1.4.1.57264.1.3", "b" * 40)],
            ):
                exts = b"".join(_der_tlv(0x30, _der_oid(o) + _der_tlv(0x04, _der_tlv(0x0C, v.encode("utf-8")))) for o, v in pair)
                tbs = _der_tlv(0xA0, _der_int(2)) + _der_int(1) + _der_tlv(0x30, _der_oid("1.2.840.10045.4.3.2")) + _der_tlv(0x30, b"") * 3 + spki_c + _der_tlv(0xA3, _der_tlv(0x30, exts))
                cert = _der_tlv(0x30, _der_tlv(0x30, tbs) + _der_tlv(0x30, _der_oid("1.2.840.10045.4.3.2")) + _der_tlv(0x03, b"\x00\x01"))
                with self.assertRaises(ValueError):
                    parse_fulcio_cert_der(cert)

            # Strict DER length, trailing bytes, and ECDSA integer canonicality checks
            from vericrate_cli.sigstore_p256 import _der_read_tl

            for bad_der_len in (b"\x04\x81\x05hello", b"\x04\x82\x00\x80" + (b"x" * 128)):
                with self.assertRaises(ValueError):
                    _der_read_tl(bad_der_len, 0)
            # Non-minimal leading 0x00 on DER integer r in DSSE ECDSA signature rejected
            nonmin_sig = _der_tlv(0x30, _der_tlv(0x02, b"\x00\x01") + _der_tlv(0x02, b"\x01"))
            self.assertFalse(verify_dsse_ecdsa_p256({"payloadType": "application/vnd.in-toto+json", "payload": base64.b64encode(b"{}").decode(), "signatures": [{"sig": base64.b64encode(nonmin_sig).decode()}]}, pub_c))

            # pr_verifier CLI rejects empty --receipt-file path cleanly
            from vericrate_cli.pr_verifier import main as pr_cli_main

            with self.assertRaises(SystemExit) as ctx_rf, contextlib.redirect_stderr(io.StringIO()):
                pr_cli_main(["--repo-root", str(sb_off), "--receipt-file", "slug="])
            self.assertEqual(ctx_rf.exception.code, 2)

            for bad_stmt in ("../escape.lean", "scripts/meta.lean", ".lake/dep.lean", "C:/abs.lean"):
                bad_srec = copy.deepcopy(record)
                bad_srec["repository"]["statement_path"] = bad_stmt
                r_bs = verify_remote_registry_record(bad_srec, checkout_dir=repo_nowf, http_fetch=_fetch_via_bundle_url)
                self.assertFalse(r_bs["ok"])
                self.assertIn("remote_statement_path_invalid", {f["code"] for f in r_bs["findings"]})

            # Ancestor symlink component in nested statement_path rejected in BOTH init_manifest AND verify_remote_lean_checkout
            nested_dir = repo_nowf / "SubDir"
            nested_dir.mkdir(exist_ok=True)
            (nested_dir / "NestedStatement.lean").write_text("def n : Prop := True\n", encoding="utf-8")
            with mock.patch("vericrate_cli.init_cmd._is_path_component_linked", side_effect=lambda p: Path(p) == nested_dir):
                with self.assertRaises(ValueError):
                    init_manifest(
                        str(repo_nowf), kind="registry", slug="anc-link-spec",
                        repo_url="https://github.com/ext-org/palomar-demo", commit_sha=SAMPLE_SHA,
                        statement_path="SubDir/NestedStatement.lean", output_path=t / "anc-link.json",
                    )
            anc_rec = copy.deepcopy(record)
            anc_rec["repository"]["statement_path"] = "SubDir/NestedStatement.lean"
            with mock.patch("vericrate_cli.pr_remote_verify._is_path_component_linked", side_effect=lambda p: Path(p) == nested_dir):
                r_anc = verify_remote_registry_record(anc_rec, checkout_dir=repo_nowf, http_fetch=_fetch_via_bundle_url)
                self.assertFalse(r_anc["ok"])
                self.assertIn("remote_statement_path_missing", {f["code"] for f in r_anc["findings"]})
            shutil.rmtree(nested_dir)

            # checkout_dir=None branch runs signer_workflow check BEFORE temp dir cleanup
            def _populate_git(argv: list[str], cwd, env: dict[str, str], timeout_sec: int) -> subprocess.CompletedProcess[str]:
                if "init" in argv:
                    dest_p = Path(argv[-1])
                    shutil.copytree(repo_nowf, dest_p, dirs_exist_ok=True)
                if "rev-parse" in argv:
                    return subprocess.CompletedProcess(argv, 0, stdout=SAMPLE_SHA + "\n", stderr="")
                return subprocess.CompletedProcess(argv, 0, stdout="", stderr="")

            r_tmp = verify_remote_registry_record(record, checkout_dir=None, git_runner=_populate_git, http_fetch=_fetch_via_bundle_url)
            self.assertTrue(r_tmp["ok"], r_tmp)
            self.assertEqual(r_tmp["checks"]["remote_oidc_binding"], "provenance_only")

            # 6. PR remote checkout fan-out cap (> MAX_REMOTE_CHECKOUTS_PER_PR fails closed with 0 remote clones)
            sb_cap = t / "cap-sb"
            shutil.copytree(ROOT / "schemas", sb_cap / "schemas")
            (sb_cap / "registry").mkdir()
            src_base = json.loads((ROOT / "registry" / "big-descents-real-rooted.json").read_text(encoding="utf-8"))
            changed_many: list[str] = []
            for idx in range(MAX_REMOTE_CHECKOUTS_PER_PR + 1):
                sl = f"fanout-spec-{idx:02d}"
                r = copy.deepcopy(src_base)
                r["id"] = sl
                r["repository"]["url"] = f"https://github.com/ext-org/{sl}"
                r["repository"]["commit_sha"] = hashlib.sha1(sl.encode()).hexdigest()
                r, _ = seal_registry_record(r)
                (sb_cap / "registry" / f"{sl}.json").write_text(json.dumps(r, indent=2) + "\n", encoding="utf-8")
                changed_many.append(f"registry/{sl}.json")
            cap_hits: list[str] = []
            rep_cap = verify_pr_submissions(
                sb_cap, changed_many, verify_remote=True,
                remote_verifier=lambda d, **kw: (cap_hits.append(d["id"]), {"ok": True, "checks": {}, "findings": []})[1],
            )
            self.assertFalse(rep_cap["ok"])
            self.assertEqual(cap_hits, [])
            self.assertTrue(any("MAX_REMOTE_CHECKOUTS_PER_PR" in e for e in rep_cap["global_errors"]))

    def test_i_round2_ingest_statement_precedence_thin_wrapper_18_licenses_zenodo_and_receipt(self) -> None:
        from unittest import mock
        from vericrate_cli.registry_ingest import OSI_SPDX_LICENSES, detect_osi_license, licenses_compatible

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            # 1. Explicit statement_path takes precedence over formalization.yaml alignment.statement_file
            repo_prec = t / "prec-repo"
            _create_palomar_v04_lean_repo(repo_prec)
            (repo_prec / "OverrideStatement.lean").write_text("def overrideStmt : Prop := True\n", encoding="utf-8")
            res_prec = init_manifest(
                str(repo_prec), kind="registry", slug="prec-spec",
                repo_url="https://github.com/ext-org/prec-repo", commit_sha=SAMPLE_SHA,
                output_path=t / "prec-spec.json", statement_path="OverrideStatement.lean",
            )
            self.assertEqual(res_prec["manifest"]["repository"]["statement_path"], "OverrideStatement.lean")
            self.assertEqual(res_prec["manifest"]["payload"]["entrypoint"], "OverrideStatement.lean")

            # 2. thin-wrapper formalization.yaml referencing a missing alignment.statement_file must NOT populate broken statement_path
            repo_tw = t / "thin-wrap-repo"
            repo_tw.mkdir()
            (repo_tw / "LICENSE").write_text("MIT License\nPermission is hereby granted, free of charge\n", encoding="utf-8")
            (repo_tw / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n", encoding="utf-8")
            (repo_tw / "Main.lean").write_text("theorem okThm : True := trivial\n", encoding="utf-8")
            (repo_tw / "formalization.yaml").write_text(
                'version: "v0.4"\nrepository:\n  role: "thin-wrapper"\n  substantive_formalization:\n    id: "PALOMAR-2026-01-01-0001"\n'
                '  zenodo_version_doi: "10.5281/zenodo.2222222"\n  palomar_url: "https://user@evil.example/bad"\n'
                'project:\n  name: "Thin Wrapper Demo"\n  description: "Thin wrapper formalization with remote statement file."\n  license: "MIT"\n'
                '  authors:\n    - name: "Ada Author"\n      url: "https://"\nsources:\n  - title: "Paper"\n    relationship: "formalizes"\n    doi: "10.5281/zenodo.2222222"\n'
                'status:\n  sorry_count: 0\n  main_results:\n    - declaration: "okThm"\n      file: "RemoteOnly.lean"\n'
                'automation:\n  methods:\n    - method: "manual"\nreview:\n  status: "self-assessed"\n'
                'alignment:\n  statement_file: "RemoteOnlyStatement.lean"\n  statements:\n    - source: "Thm 1"\n      status: "proved"\n      lean: "okThm"\n',
                encoding="utf-8",
            )
            res_tw = init_manifest(
                str(repo_tw), kind="registry", slug="thin-wrap-spec",
                repo_url="https://github.com/ext-org/thin-wrap", commit_sha=SAMPLE_SHA,
                output_path=t / "thin-wrap-spec.json",
            )
            self.assertNotIn("statement_path", res_tw["manifest"]["repository"])
            # Lone zenodo_version_doi is NEVER mislabeled as zenodo_concept_doi!
            self.assertEqual(res_tw["manifest"]["external_refs"].get("zenodo_version_doi"), "10.5281/zenodo.2222222")
            self.assertNotIn("zenodo_concept_doi", res_tw["manifest"]["external_refs"])
            # Invalid palomar_url & author.url rejected by urlparse
            self.assertNotIn("palomar_url", res_tw["manifest"]["external_refs"])
            self.assertNotEqual(res_tw["manifest"]["author"].get("url"), "https://")

            # Explicit repository.zenodo_concept_doi takes precedence over sources[] Zenodo DOI
            repo_zp = t / "zprec-repo"
            _create_palomar_v04_lean_repo(repo_zp)
            fy = (repo_zp / "formalization.yaml").read_text(encoding="utf-8")
            (repo_zp / "formalization.yaml").write_text(
                fy + 'repository:\n  zenodo_concept_doi: "10.5281/zenodo.1111111"\n', encoding="utf-8"
            )
            res_zp = init_manifest(
                str(repo_zp), kind="registry", slug="zprec-spec",
                repo_url="https://github.com/ext-org/zprec", commit_sha=SAMPLE_SHA,
                output_path=t / "zprec-spec.json",
            )
            self.assertEqual(res_zp["manifest"]["external_refs"]["zenodo_concept_doi"], "10.5281/zenodo.1111111")

            # 3. Pre-network validation for kind='pack' + --receipt, invalid statement_path formats, and GitHub URL statement_path support
            with mock.patch("urllib.request.urlopen", side_effect=AssertionError("must not hit network")):
                with self.assertRaises(ValueError):
                    init_manifest("https://github.com/ext-org/x", kind="pack", receipt_path=t / "r.json")
                for bad_sp in ("C:foo.lean", ".lake/Foo.lean", "build/Foo.lean", "scripts/Meta.lean", "../Escape.lean"):
                    with self.assertRaises(ValueError):
                        init_manifest(str(repo_prec), kind="registry", statement_path=bad_sp)
                for bad_lic in ("Proprietary", "TBD", "TODO", "CC-BY-4.0"):
                    with self.assertRaises(ValueError):
                        init_manifest("https://github.com/ext-org/x", kind="registry", license_spdx=bad_lic)

            class _Resp:
                def __init__(self, obj: dict) -> None:
                    self._raw = json.dumps(obj).encode("utf-8")
                def read(self, n: int = -1) -> bytes:
                    return self._raw if n < 0 else self._raw[:n]
                def __enter__(self) -> _Resp:
                    return self
                def __exit__(self, *args: object) -> None:
                    return None

            with mock.patch("urllib.request.urlopen", side_effect=lambda req, timeout=15: _Resp({"sha": SAMPLE_SHA} if "/commits/" in req.full_url else {"default_branch": "main", "language": "Lean", "license": {"spdx_id": "CC-BY-4.0"}, "description": "Non-OSI repo for test."})):
                with self.assertRaises(ValueError):
                    init_manifest("https://github.com/ext-org/cc-repo", kind="registry", output_path=t / "cc.json")

            with mock.patch("urllib.request.urlopen", side_effect=lambda req, timeout=15: _Resp({"sha": SAMPLE_SHA} if "/commits/" in req.full_url else {"default_branch": "main", "language": "Lean", "license": {"spdx_id": "MIT"}, "description": "Valid GitHub URL repo with explicit statement_path."})):
                gh_sp_res = init_manifest(
                    "https://github.com/ext-org/gh-sp", kind="registry", slug="gh-sp-spec",
                    statement_path="Core/SpecStatement.lean", output_path=t / "gh-sp-spec.json",
                )
                self.assertEqual(gh_sp_res["manifest"]["repository"]["statement_path"], "Core/SpecStatement.lean")

            # 4. 0BSD vs ISC distinction & all 18 OSI licenses in OSI_SPDX_LICENSES + local conflict & no-LICENSE fail-closed
            license_samples = {
                "0BSD": "Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted.\nTHE SOFTWARE IS PROVIDED AS IS.\n",
                "ISC": "Permission to use, copy, modify, and/or distribute this software for any purpose with or without fee is hereby granted, provided that the above copyright notice and this permission notice appear in all copies.\n",
                "BSD-3-Clause-Clear": "Redistribution and use in source and binary forms, with or without modification.\nNO EXPRESS OR IMPLIED LICENSES TO ANY PARTY'S PATENT RIGHTS ARE GRANTED BY THIS LICENSE.\n",
                "MIT": "MIT License\nPermission is hereby granted, free of charge\n",
                "Apache-2.0": "Apache License\nVersion 2.0, January 2004\n",
                "BSD-3-Clause": "Redistribution and use in source and binary forms.\nNeither the name of the copyright holder may be used.\n",
                "BSD-2-Clause": "Redistributions of source code must retain the above notice.\nRedistributions in binary form must reproduce the above notice.\n",
                "GPL-3.0-only": "GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n",
                "LGPL-3.0-only": "GNU LESSER GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n",
                "GPL-2.0-only": "GNU GENERAL PUBLIC LICENSE\nVersion 2, June 1991\n",
                "MPL-2.0": "Mozilla Public License Version 2.0\n",
                "BSL-1.0": "Boost Software License - Version 1.0 - August 17th, 2003\n",
                "Zlib": "This software is provided 'as-is', without any express or implied warranty.\nAltered source versions must be plainly marked as such.\n",
                "Unlicense": "This is free and unencumbered software released into the public domain.\n",
                "EUPL-1.2": "European Union Public Licence\nV. 1.2\n",
            }
            covered: set[str] = set()
            for expected_spdx, body in license_samples.items():
                ldir = t / f"lic-{expected_spdx}"
                ldir.mkdir()
                (ldir / "LICENSE").write_text(body, encoding="utf-8")
                det = detect_osi_license(ldir)
                self.assertEqual(det, expected_spdx, f"Misdetected {expected_spdx} as {det}")
                covered.add(det)
            for compat_det, compat_decl in (("GPL-3.0-only", "GPL-3.0-or-later"), ("LGPL-3.0-only", "LGPL-3.0-or-later"), ("GPL-2.0-only", "GPL-2.0-or-later")):
                self.assertTrue(licenses_compatible(compat_det, compat_decl))
                covered.add(compat_decl)
            self.assertEqual(covered, set(OSI_SPDX_LICENSES))

            # Line-wrapped real-world ISC (no title), BSD-3-Clause-Clear with BSD 3-Clause header, and US-spelled EUPL-1.2
            for wrap_label, wrap_expected, wrap_body in (
                (
                    "wrapped_isc",
                    "ISC",
                    "Copyright (c) 2026 Ada\n\nPermission to use, copy, modify, and/or distribute this software for any\npurpose with or without fee is hereby granted, provided that the above\ncopyright notice and this permission notice appear in all copies.\n",
                ),
                (
                    "wrapped_bsd3clear",
                    "BSD-3-Clause-Clear",
                    "BSD 3-Clause License\n\nRedistribution and use in source and binary forms.\nNO EXPRESS OR IMPLIED LICENSES TO ANY PARTY'S\nPATENT RIGHTS ARE GRANTED BY THIS LICENSE.\n",
                ),
                (
                    "us_eupl12",
                    "EUPL-1.2",
                    "European Union Public License\nVersion 1.2\n",
                ),
            ):
                wdir = t / f"wrap-{wrap_label}"
                wdir.mkdir()
                (wdir / "LICENSE").write_text(wrap_body, encoding="utf-8")
                self.assertEqual(detect_osi_license(wdir), wrap_expected, wrap_label)

            # _valid_https_url rejects malformed IPv6 / bad port / backslash / localhost without raising
            from vericrate_cli.registry_ingest import _valid_https_url

            for bad_u in ("https://[::1", "https://example.com:99999/foo", "https://example.com\\evil", "https://localhost/x", "https://intranet/x"):
                self.assertIsNone(_valid_https_url(bad_u), bad_u)

            # scripts/*Statement.lean must NOT be auto-picked into repository.statement_path
            repo_sc = t / "scripts-stmt-repo"
            repo_sc.mkdir()
            (repo_sc / "LICENSE").write_text("MIT License\nPermission is hereby granted, free of charge\n", encoding="utf-8")
            (repo_sc / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n", encoding="utf-8")
            (repo_sc / "lakefile.lean").write_text("import Lake\nopen Lake DSL\npackage demo\nlean_lib Main\n", encoding="utf-8")
            (repo_sc / "Main.lean").write_text("theorem ok : True := trivial\n", encoding="utf-8")
            (repo_sc / "scripts").mkdir()
            (repo_sc / "scripts" / "CheckStatement.lean").write_text("def s : Prop := True\n", encoding="utf-8")
            res_sc = init_manifest(
                str(repo_sc), kind="registry", slug="scripts-stmt",
                repo_url="https://github.com/ext-org/scripts-stmt", commit_sha=SAMPLE_SHA,
                output_path=t / "scripts-stmt.json", allow_meta_scripts=True,
            )
            self.assertNotIn("statement_path", res_sc["manifest"]["repository"])

            # Conflicting explicit --license against detected MIT LICENSE fails closed
            with self.assertRaises(ValueError):
                init_manifest(
                    str(repo_prec), kind="registry", slug="conflict-lic",
                    repo_url="https://github.com/ext-org/prec-repo", commit_sha=SAMPLE_SHA,
                    license_spdx="Apache-2.0", output_path=t / "conflict-lic.json",
                )
            # Missing LICENSE file MUST fail closed even when formalization.yaml has project.license: MIT
            repo_nolic = t / "nolic-yaml-repo"
            shutil.copytree(repo_prec, repo_nolic)
            (repo_nolic / "LICENSE").unlink()
            with self.assertRaises(ValueError):
                init_manifest(
                    str(repo_nolic), kind="registry", slug="nolic-yaml",
                    repo_url="https://github.com/ext-org/nolic", commit_sha=SAMPLE_SHA,
                    output_path=t / "nolic-yaml.json",
                )

            # 5. Tier 2 receipt hardening: structural_fallback mentions --require-comparator, bool metrics rejected, non-OIDC github_repository mismatch rejected, malformed github_workflow_ref rejected
            rp_sf = t / "sf-receipt.json"
            rdoc_sf, _ = _write_tier2_receipt(rp_sf, repo_dir=repo_prec, lean_files=4, lean_lines=8)
            rdoc_sf["checks"]["comparator_check"] = "structural_fallback"
            d1, d2 = recompute_tier2_receipt_digests(rdoc_sf)
            rdoc_sf["attestation"]["receipt_digest_sha256"], rdoc_sf["attestation"]["bound_receipt_digest_sha256"] = d1, d2
            rp_sf.write_text(json.dumps(rdoc_sf), encoding="utf-8")
            with self.assertRaises(ValueError) as ctx_sf:
                load_and_validate_tier2_receipt(rp_sf, expected_commit_sha=SAMPLE_SHA)
            self.assertIn("--require-comparator", str(ctx_sf.exception))

            rp_bool = t / "bool-receipt.json"
            rdoc_b, _ = _write_tier2_receipt(rp_bool, repo_dir=repo_prec, lean_files=4, lean_lines=8)
            rdoc_b["metrics"]["lean_files"] = True
            rp_bool.write_text(json.dumps(rdoc_b), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_and_validate_tier2_receipt(rp_bool, expected_commit_sha=SAMPLE_SHA)

            rp_good = t / "good-r.json"
            _write_tier2_receipt(rp_good, repo_dir=repo_prec, lean_files=4, lean_lines=8, owner_repo="ext-org/palomar-demo")
            with self.assertRaises(ValueError):
                load_and_validate_tier2_receipt(rp_good, expected_commit_sha=SAMPLE_SHA, repo_url="https://github.com/other-org/other-repo")

            for bad_wfref in ("malformed-ref-no-workflows", "ext-org/palomar-demo/.github/workflows/tier2-oidc.yml@"):
                rp_badwf = t / f"badwf-{abs(hash(bad_wfref))}.json"
                rdoc_w, _ = _write_tier2_receipt(rp_badwf, repo_dir=repo_prec, lean_files=4, lean_lines=8)
                rdoc_w["attestation"]["github_workflow_ref"] = bad_wfref
                rp_badwf.write_text(json.dumps(rdoc_w), encoding="utf-8")
                with self.assertRaises(RegistryRecordError):
                    load_and_validate_tier2_receipt(
                        rp_badwf, expected_commit_sha=SAMPLE_SHA, repo_url="https://github.com/ext-org/palomar-demo",
                        attestation_url="https://github.com/ext-org/palomar-demo/attestations/123",
                        signer_workflow="ext-org/palomar-demo/.github/workflows/tier2-oidc.yml",
                    )

            # Empty theorem name in axioms_by_theorem rejected fail-closed
            rp_empty_thm = t / "empty-thm.json"
            rdoc_et, _ = _write_tier2_receipt(rp_empty_thm, repo_dir=repo_prec, lean_files=4, lean_lines=8)
            rdoc_et["axioms_by_theorem"] = {"   ": ["propext"]}
            d1, d2 = recompute_tier2_receipt_digests(rdoc_et)
            rdoc_et["attestation"]["receipt_digest_sha256"], rdoc_et["attestation"]["bound_receipt_digest_sha256"] = d1, d2
            rp_empty_thm.write_text(json.dumps(rdoc_et), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_and_validate_tier2_receipt(rp_empty_thm, expected_commit_sha=SAMPLE_SHA)

    def test_j_round2_issue_intake_overrides_event_path_auth_multiline_arxiv_and_workflows(self) -> None:
        from unittest import mock
        from vericrate_cli.issue_intake import main as intake_main

        # 1. workflow_dispatch fails closed without github_token or actor_association
        with self.assertRaises(PermissionError):
            verify_intake_authorization(event_name="workflow_dispatch", actor="kpcpark", github_repository="kpcpark/vericrate")

        # 2. Multiline rejection on single-line fields, Part 4 OIDC checks, and arXiv line-scoping (journal DOI NOT extracted)
        for bad_ml in (
            f"### Public GitHub Repository URL\nhttps://github.com/org/repo\nextra\n### Pinned Commit SHA (40-hex)\n{SAMPLE_SHA}\n",
            f"### Public GitHub Repository URL\nhttps://github.com/org/repo\n### Pinned Commit SHA (40-hex)\n{SAMPLE_SHA}\nextra\n",
            f"### Public GitHub Repository URL\nhttps://github.com/org/repo\n### Pinned Commit SHA (40-hex)\n{SAMPLE_SHA}\n### Open-Source License (SPDX)\nMIT\nextra\n",
            f"### Public GitHub Repository URL\nhttps://github.com/org/repo\n### Pinned Commit SHA (40-hex)\n{SAMPLE_SHA}\n### Attestation URL\nhttps://github.com/bad--owner/repo/attestations/12\n### Signer Workflow\nbad--owner/repo/.github/workflows/ci.yml\n",
        ):
            with self.assertRaises(ValueError):
                parse_registry_issue_body(bad_ml)

        journal_issue = (
            "### Public GitHub Repository URL\nhttps://github.com/ext-org/journal-demo\n"
            f"### Pinned Commit SHA (40-hex)\n{SAMPLE_SHA}\n"
            "### External Archival & Registry Links (Optional)\n"
            "- Journal DOI: 10.1016/j.aim.2024.10955\n"
            "- arXiv preprint: 2601.55555\n"
            "- Zenodo: 10.5281/zenodo.7766554\n"
        )
        parsed_j = parse_registry_issue_body(journal_issue)
        self.assertEqual(parsed_j["external_refs"]["arxiv_ids"], ["2601.55555"])
        self.assertEqual(parsed_j["external_refs"]["zenodo_concept_doi"], "10.5281/zenodo.7766554")

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            sandbox = t / "dispatch-sb"
            _seed_sync_repo(sandbox, include_gated=False)
            lean_repo = t / "dispatch-lean"
            lean_repo.mkdir()
            (lean_repo / "LICENSE").write_text("MIT License\nPermission is hereby granted, free of charge\n", encoding="utf-8")
            (lean_repo / "lean-toolchain").write_text("leanprover/lean4:v4.36.0\n", encoding="utf-8")
            (lean_repo / "CustomSpec.lean").write_text("def p : Prop := True\n", encoding="utf-8")
            (lean_repo / "Main.lean").write_text("import CustomSpec\ntheorem t : p := trivial\n", encoding="utf-8")

            # 3. workflow_dispatch + issue_number + BOTH repo_url & commit_sha overrides STILL parses issue body, supersedes malformed raw fields, and preserves statement_path/external_refs/Closes #99
            broken_url_issue_body = (
                "### Public GitHub Repository URL\nnot-a-valid-url\n"
                "### Pinned Commit SHA (40-hex)\nnot-a-sha\n"
                "### Open-Source License (SPDX)\nMIT\n"
                "### Proof-Free Statement File Path (Optional)\nCustomSpec.lean\n"
                "### External Archival & Registry Links (Optional)\n- arXiv: 2603.11111\n- Palomar: PALOMAR-2026-12-27-000202\n"
            )
            fetched_urls: list[str] = []

            def _mock_gh_api(url: str, headers: dict[str, str], timeout_sec: int) -> bytes:
                fetched_urls.append(url)
                if "/permission" in url:
                    return json.dumps({"permission": "admin", "role_name": "admin"}).encode("utf-8")
                if "/issues/99" in url:
                    return json.dumps({"body": broken_url_issue_body}).encode("utf-8")
                raise AssertionError(f"Unexpected URL {url}")

            res_wd = run_registry_issue_intake(
                sandbox,
                event_name="workflow_dispatch",
                actor="kpcpark",
                github_repository="kpcpark/vericrate",
                github_token="dummy-ro-token",
                issue_number=99,
                repo_url="https://github.com/ext-org/dispatch-spec",
                commit_sha=SAMPLE_SHA,
                checkout_dir=lean_repo,
                http_fetch=_mock_gh_api,
                sync_fallbacks=True,
            )
            self.assertTrue(res_wd["ok"])
            self.assertTrue(any("/issues/99" in u for u in fetched_urls))
            self.assertIn("Closes #99", res_wd["pr_body"])
            self.assertIn("GITHUB_TOKEN", res_wd["pr_body"])
            self.assertEqual(res_wd["manifest"]["repository"]["statement_path"], "CustomSpec.lean")
            self.assertEqual(res_wd["manifest"]["external_refs"]["arxiv_ids"], ["2603.11111"])
            self.assertEqual(res_wd["manifest"]["external_refs"]["palomar_id"], "PALOMAR-2026-12-27-000202")

            # Opposite override direction: valid repo_url/commit_sha in issue body + maintainer license/slug override superseding bad raw license
            bad_lic_issue = (
                "### Public GitHub Repository URL\nhttps://github.com/ext-org/dispatch-spec-2\n"
                f"### Pinned Commit SHA (40-hex)\n{SAMPLE_SHA}\n"
                "### Open-Source License (SPDX)\nProprietary-Typo\n"
            )
            res_wd2 = run_registry_issue_intake(
                sandbox,
                event_name="workflow_dispatch",
                actor="kpcpark",
                actor_association="OWNER",
                issue_number=100,
                issue_body=bad_lic_issue,
                slug="dispatch-spec-override",
                license_spdx="MIT",
                checkout_dir=lean_repo,
                sync_fallbacks=True,
            )
            self.assertTrue(res_wd2["ok"])
            self.assertEqual(res_wd2["slug"], "dispatch-spec-override")
            self.assertEqual(res_wd2["manifest"]["license"], "MIT")
            self.assertIn("Closes #100", res_wd2["pr_body"])

            # Empty explicit override (license_spdx="") MUST fail closed (cannot silently skip bad raw issue license)
            with self.assertRaises(ValueError):
                run_registry_issue_intake(
                    sandbox, event_name="workflow_dispatch", actor="kpcpark", actor_association="OWNER",
                    issue_body=bad_lic_issue, license_spdx="", checkout_dir=lean_repo, sync_fallbacks=False,
                )

            # _fetch_issue_body rejects Pull Request numbers (JSON with "pull_request" key)
            from vericrate_cli.issue_intake import _fetch_issue_body

            with self.assertRaises(ValueError):
                _fetch_issue_body(
                    "kpcpark/vericrate", 55, "tok",
                    lambda u, h, to: json.dumps({"body": "PR body", "pull_request": {"url": "https://api.github.com/..."}}).encode(),
                )

            # workflow_dispatch + issue_number with empty body "" + explicit repo_url & commit_sha overrides succeeds & keeps Closes #101
            res_empty_body = run_registry_issue_intake(
                sandbox,
                event_name="workflow_dispatch",
                actor="kpcpark",
                actor_association="OWNER",
                github_repository="kpcpark/vericrate",
                github_token="dummy-ro-token",
                issue_number=101,
                repo_url="https://github.com/ext-org/empty-body-spec",
                commit_sha=SAMPLE_SHA,
                checkout_dir=lean_repo,
                http_fetch=lambda u, h, to: json.dumps({"body": ""}).encode(),
                sync_fallbacks=False,
            )
            self.assertTrue(res_empty_body["ok"])
            self.assertIn("Closes #101", res_empty_body["pr_body"])

            # 4. main() rejects invalid ISSUE_NUMBER ('#42', '0') and reads issue.body from GITHUB_EVENT_PATH
            for bad_num in ("#42", "0", "abc"):
                with mock.patch.dict(os.environ, {"EVENT_NAME": "workflow_dispatch", "EVENT_SENDER": "kpcpark", "INPUT_ISSUE_NUMBER": bad_num}, clear=False):
                    buf_e = io.StringIO()
                    with contextlib.redirect_stdout(buf_e):
                        rc_e = intake_main(["--repo-root", str(t), "--json"])
                    self.assertEqual(rc_e, 1)
                    self.assertIn("ISSUE_NUMBER", json.loads(buf_e.getvalue())["error"])

            ev_file = t / "github-event.json"
            ev_file.write_text(json.dumps({"issue": {"body": journal_issue}}), encoding="utf-8")
            seen_call: dict = {}

            def _capture_intake(*args, **kwargs):
                seen_call.update(kwargs)
                return {"ok": True, "slug": "journal-demo", "record_path": "r.json", "branch_name": "intake/registry-journal-demo"}

            with mock.patch.dict(
                os.environ,
                {
                    "EVENT_NAME": "issues",
                    "EVENT_SENDER": "kpcpark",
                    "LABEL_NAME": APPROVED_INTAKE_LABEL,
                    "ISSUE_NUMBER": "77",
                    "ISSUE_BODY": "",
                    "INPUT_REPO_URL": "   ",
                    "GITHUB_EVENT_PATH": str(ev_file),
                },
                clear=False,
            ), mock.patch("vericrate_cli.issue_intake.run_registry_issue_intake", side_effect=_capture_intake):
                buf_ok = io.StringIO()
                with contextlib.redirect_stdout(buf_ok):
                    rc_ok = intake_main([
                        "--repo-root", str(t),
                        "--statement-path", "CustomSpec.lean",
                        "--attestation-url", "https://github.com/ext-org/journal-demo/attestations/12",
                        "--signer-workflow", "ext-org/journal-demo/.github/workflows/ci.yml",
                        "--json",
                    ])
                self.assertEqual(rc_ok, 0, buf_ok.getvalue())
                self.assertEqual(seen_call["issue_number"], 77)
                self.assertEqual(seen_call["issue_body"], journal_issue)
                self.assertIsNone(seen_call["repo_url"])
                self.assertEqual(seen_call["statement_path"], "CustomSpec.lean")
                self.assertEqual(seen_call["attestation_url"], "https://github.com/ext-org/journal-demo/attestations/12")
                self.assertEqual(seen_call["signer_workflow"], "ext-org/journal-demo/.github/workflows/ci.yml")

            # 5. Workflow Round 2 hardening checks
            intake_wf = (ROOT / ".github" / "workflows" / "registry-issue-intake.yml").read_text(encoding="utf-8")
            self.assertIn("timeout-minutes: 15", intake_wf)
            self.assertIn("inputs.issue_number", intake_wf)
            self.assertNotIn("ISSUE_BODY:", intake_wf)
            self.assertNotIn("static check lean + OIDC", intake_wf)

            pr_wf = (ROOT / ".github" / "workflows" / "pr-submission-verify.yml").read_text(encoding="utf-8")
            self.assertIn("timeout-minutes: 15", pr_wf)
            self.assertIn("concurrency:", pr_wf)


if __name__ == "__main__":
    unittest.main()
