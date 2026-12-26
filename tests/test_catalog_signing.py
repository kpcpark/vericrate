"""Tests for offline Ed25519 catalog.json signing and CLI --catalog-sha256 / --catalog-pubkey pinning."""

from __future__ import annotations

import base64
import contextlib
import hashlib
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

TESTS_DIR = Path(__file__).resolve().parent
ROOT = TESTS_DIR.parent
sys.path.insert(0, str(TESTS_DIR))
sys.path.insert(0, str(ROOT / "packages" / "cli"))

from vericrate_cli.catalog_builder import build_catalog
from vericrate_cli.catalog_signing import (
    CATALOG_KEYRING_TYPE,
    _L,
    _P,
    _PKCS8_V2_EXPLICIT_PREFIX,
    _PKCS8_V2_EXPLICIT_PUB_TAG,
    _PKCS8_V2_RFC8410_PREFIX,
    _PKCS8_V2_RFC8410_PUB_TAG,
    compute_key_id,
    ed25519_generate_keypair,
    ed25519_public_key_from_seed,
    ed25519_sign,
    ed25519_verify,
    encode_public_key,
    generate_catalog_keypair_files,
    load_ed25519_keyring,
    load_ed25519_private_seed,
    load_ed25519_public_key,
    load_signature_doc,
    sign_catalog_bytes,
    sign_catalog_file,
    verify_catalog_bytes,
    verify_catalog_file,
    verify_catalog_sha256_pin,
    verify_catalog_signature,
)
from vericrate_cli.catalog_state import (
    CatalogRollbackError,
    CatalogStateError,
    OFFICIAL_CANONICAL_SCOPE,
    _guard_state_path,
    check_catalog_rollback,
    compute_state_sha256,
    load_catalog_state,
    normalize_catalog_scope,
    parse_utc_timestamp,
    record_catalog_state,
    resolve_catalog_state_path,
)
from vericrate_cli.cli import build_parser, main as cli_main
from vericrate_cli.installer import get_item_info, install_pack, list_catalog_items, load_catalog, remove_pack

from test_init_installer_catalog import _create_clean_pack_with_examples, _start_gate_server, _start_static_server


class TestCatalogSigningAndPinning(unittest.TestCase):
    def test_rfc8032_official_ed25519_test_vectors(self) -> None:
        vectors = [
            # RFC 8032 Section 7.1 TEST 1 (empty)
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                b"",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            # RFC 8032 Section 7.1 TEST 2 (1 byte)
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                bytes.fromhex("72"),
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            # RFC 8032 Section 7.1 TEST 3 (2 bytes)
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                bytes.fromhex("af82"),
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
                "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
            # RFC 8032 Section 7.1 TEST SHA(abc)
            (
                "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
                "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
                bytes.fromhex(
                    "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                    "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"
                ),
                "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589"
                "09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704",
            ),
        ]
        for idx, (sk_hex, pk_hex, msg, sig_hex) in enumerate(vectors, 1):
            with self.subTest(vector=idx):
                sk = bytes.fromhex(sk_hex)
                pk = bytes.fromhex(pk_hex)
                expected_sig = bytes.fromhex(sig_hex)
                self.assertEqual(ed25519_public_key_from_seed(sk), pk)
                actual_sig = ed25519_sign(sk, msg)
                self.assertEqual(actual_sig, expected_sig)
                self.assertTrue(ed25519_verify(pk, msg, actual_sig))
                self.assertFalse(ed25519_verify(pk, msg + b"\x00", actual_sig))

    def test_ed25519_cross_interoperability_with_nodejs_crypto(self) -> None:
        node_bin = shutil.which("node")
        if not node_bin:
            self.skipTest("Node.js not available for Ed25519 cross-interop check")

        seed, pub = ed25519_generate_keypair()
        msg = b"vericrate-catalog-sig/v1\n{\"test\":\"cross-interop\"}"
        py_sig = ed25519_sign(seed, msg)

        js_script = (
            "const crypto = require('node:crypto');\n"
            "const inp = JSON.parse(process.argv[1]);\n"
            "const pubRaw = Buffer.from(inp.pub_hex, 'hex');\n"
            "const seedRaw = Buffer.from(inp.seed_hex, 'hex');\n"
            "const msg = Buffer.from(inp.msg_b64, 'base64');\n"
            "const pySig = Buffer.from(inp.py_sig_hex, 'hex');\n"
            "const spkiPrefix = Buffer.from('302a300506032b6570032100', 'hex');\n"
            "const pkcs8Prefix = Buffer.from('302e020100300506032b657004220420', 'hex');\n"
            "const pubKey = crypto.createPublicKey({ key: Buffer.concat([spkiPrefix, pubRaw]), format: 'der', type: 'spki' });\n"
            "const privKey = crypto.createPrivateKey({ key: Buffer.concat([pkcs8Prefix, seedRaw]), format: 'der', type: 'pkcs8' });\n"
            "const pyVerifiedByNode = crypto.verify(null, msg, pubKey, pySig);\n"
            "const nodeSig = crypto.sign(null, msg, privKey);\n"
            "const kp = crypto.generateKeyPairSync('ed25519');\n"
            "const kpPubDer = kp.publicKey.export({ format: 'der', type: 'spki' });\n"
            "const kpSig = crypto.sign(null, msg, kp.privateKey);\n"
            "console.log(JSON.stringify({\n"
            "  pyVerifiedByNode,\n"
            "  nodeSigHex: nodeSig.toString('hex'),\n"
            "  kpPubDerB64: kpPubDer.toString('base64'),\n"
            "  kpSigHex: kpSig.toString('hex'),\n"
            "}));\n"
        )
        payload = json.dumps(
            {
                "pub_hex": pub.hex(),
                "seed_hex": seed.hex(),
                "msg_b64": base64.b64encode(msg).decode("ascii"),
                "py_sig_hex": py_sig.hex(),
            }
        )
        proc = subprocess.run([node_bin, "-e", js_script, payload], capture_output=True, text=True, check=False)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        res = json.loads(proc.stdout)
        self.assertTrue(res["pyVerifiedByNode"])
        self.assertEqual(res["nodeSigHex"], py_sig.hex())

        # Verify a fresh keypair & signature created by Node.js using our pure-Python verifier + SPKI decoder
        node_pub_raw = load_ed25519_public_key(res["kpPubDerB64"])
        self.assertTrue(ed25519_verify(node_pub_raw, msg, bytes.fromhex(res["kpSigHex"])))

    def test_ed25519_rejects_malleable_s_and_small_order_keys_and_r(self) -> None:
        seed, pub = ed25519_generate_keypair()
        msg = b"strict-check"
        sig = ed25519_sign(seed, msg)
        self.assertTrue(ed25519_verify(pub, msg, sig))

        # 1. Malleable S >= L (S + L) must fail closed
        s_int = int.from_bytes(sig[32:], "little")
        malleable_s = (s_int + _L).to_bytes(32, "little")
        self.assertFalse(ed25519_verify(pub, msg, sig[:32] + malleable_s))

        # 2. Small-order / identity public key (order 1, 2, 4, 8) must fail closed
        identity_pt = (1).to_bytes(32, "little")
        order2_pt = ((1 << 255) - 20).to_bytes(32, "little")  # y = -1 mod p
        for bad_pk in (identity_pt, order2_pt, b"\x00" * 32, b"\xff" * 32):
            self.assertFalse(ed25519_verify(bad_pk, msg, sig))
            with self.assertRaises(ValueError):
                load_ed25519_public_key(bad_pk.hex())

        # 3. Small-order R in signature must fail closed
        self.assertFalse(ed25519_verify(pub, msg, identity_pt + sig[32:]))

        # 4. All 8 Edwards25519 torsion points, non-canonical y >= P, and x=0 with sign=1 must fail closed
        all_8_torsion_hex = [
            "0100000000000000000000000000000000000000000000000000000000000000",  # order 1
            "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",  # order 2
            "0000000000000000000000000000000000000000000000000000000000000000",  # order 4
            "0000000000000000000000000000000000000000000000000000000000000080",  # order 4
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",  # order 8
            "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",  # order 8
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",  # order 8
            "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",  # order 8
        ]
        non_canonical_encodings = [
            _P.to_bytes(32, "little"),
            (_P + 1).to_bytes(32, "little"),
            (1 | (1 << 255)).to_bytes(32, "little"),  # y=1 (x=0) with sign bit 1
            ((_P - 1) | (1 << 255)).to_bytes(32, "little"),  # y=-1 (x=0) with sign bit 1
        ]
        for bad_pt in [bytes.fromhex(h) for h in all_8_torsion_hex] + non_canonical_encodings:
            self.assertFalse(ed25519_verify(bad_pt, msg, sig), bad_pt.hex())
            self.assertFalse(ed25519_verify(pub, msg, bad_pt + sig[32:]), bad_pt.hex())
            with self.assertRaises(ValueError):
                load_ed25519_public_key(bad_pt.hex())

    def test_pkcs8_v2_strict_parsing_and_sig_url_without_pubkey_fails_closed(self) -> None:
        seed, pub = ed25519_generate_keypair()
        _, other_pub = ed25519_generate_keypair()
        hdr = "-----" + "BEGIN PRIVATE" + " KEY-----"
        ftr = "-----" + "END PRIVATE" + " KEY-----"

        for prefix, tag in (
            (_PKCS8_V2_RFC8410_PREFIX, _PKCS8_V2_RFC8410_PUB_TAG),
            (_PKCS8_V2_EXPLICIT_PREFIX, _PKCS8_V2_EXPLICIT_PUB_TAG),
        ):
            valid_der = prefix + seed + tag + pub
            armored = f"{hdr}\n{base64.b64encode(valid_der).decode('ascii')}\n{ftr}\n"
            self.assertEqual(load_ed25519_private_seed(armored), seed)
            self.assertEqual(load_ed25519_private_seed(base64.b64encode(valid_der).decode("ascii")), seed)

            # Trailing junk rejected
            junk_armored = f"{hdr}\n{base64.b64encode(valid_der + b'\x00').decode('ascii')}\n{ftr}\n"
            with self.assertRaises(ValueError):
                load_ed25519_private_seed(junk_armored)

            # Mismatched embedded public key rejected
            mismatch_der = prefix + seed + tag + other_pub
            mismatch_armored = f"{hdr}\n{base64.b64encode(mismatch_der).decode('ascii')}\n{ftr}\n"
            with self.assertRaises(ValueError):
                load_ed25519_private_seed(mismatch_armored)

        # --catalog-sig-url without --catalog-pubkey MUST fail closed (never silently skip verification)
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError) as ctx_add:
                install_pack(
                    "zero-error-financial-reconciler",
                    "claude",
                    dest_dir=Path(tmp),
                    catalog_sig_url="https://example.invalid/catalog.json.sig",
                )
            self.assertIn("--catalog-pubkey", str(ctx_add.exception))
            with self.assertRaises(ValueError):
                list_catalog_items(catalog_sig_url="https://example.invalid/catalog.json.sig")
            with self.assertRaises(ValueError):
                get_item_info(
                    "zero-error-financial-reconciler",
                    catalog_sig_url="https://example.invalid/catalog.json.sig",
                )

    def test_offline_catalog_signing_verification_and_tamper_attacks(self) -> None:
        seed, pub = ed25519_generate_keypair()
        attacker_seed, _ = ed25519_generate_keypair()
        pub_str = encode_public_key(pub)
        catalog_bytes = (
            json.dumps(
                {
                    "schema_version": "1.0",
                    "generated_at": "2026-12-23T00:00:00Z",
                    "counts": {"total": 1},
                    "items": [{"id": "demo-pack", "kind": "pack"}],
                },
                indent=2,
            )
            + "\n"
        ).encode("utf-8")

        sig_doc = sign_catalog_bytes(catalog_bytes, seed)
        verified = verify_catalog_signature(catalog_bytes, sig_doc, trusted_pubkey=pub_str)
        self.assertTrue(verified["ok"])
        self.assertEqual(verified["key_id"], compute_key_id(pub))
        self.assertEqual(verified["catalog_sha256"], hashlib.sha256(catalog_bytes).hexdigest())

        # Attack 1: 1-byte modification in catalog.json
        tampered = catalog_bytes.replace(b"demo-pack", b"evil-pack")
        with self.assertRaises(ValueError):
            verify_catalog_signature(tampered, sig_doc, trusted_pubkey=pub_str)

        # Attack 2: Attacker signs tampered catalog with attacker's own key and embeds attacker's public_key
        forged_sig = sign_catalog_bytes(tampered, attacker_seed)
        with self.assertRaises(ValueError):
            verify_catalog_signature(tampered, forged_sig, trusted_pubkey=pub_str)

        # Attack 3: Tamper signed_at or item_count inside sig_doc without re-signing
        bad_signed_at = dict(sig_doc, signed_at="2099-01-01T00:00:00Z")
        with self.assertRaises(ValueError):
            verify_catalog_signature(catalog_bytes, bad_signed_at, trusted_pubkey=pub_str)

        # Attack 4: Invalid --catalog-sha256 pin format or 1-char pin mismatch
        actual_sha = hashlib.sha256(catalog_bytes).hexdigest()
        self.assertEqual(verify_catalog_sha256_pin(catalog_bytes, f"sha256:{actual_sha.upper()}"), actual_sha)
        wrong_sha = ("0" if actual_sha[0] != "0" else "1") + actual_sha[1:]
        with self.assertRaises(ValueError):
            verify_catalog_sha256_pin(catalog_bytes, wrong_sha)
        with self.assertRaises(ValueError):
            verify_catalog_sha256_pin(catalog_bytes, "not-a-sha256")

    def test_cli_catalog_keygen_sign_verify_and_build_catalog_sign_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            priv_path = t / "offline-signing.ed25519.json"
            pub_path = t / "offline-public.ed25519.json"

            # 1. CLI keygen
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(
                    [
                        "catalog",
                        "keygen",
                        "--out-private",
                        str(priv_path),
                        "--out-public",
                        str(pub_path),
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0, buf.getvalue())
            kg = json.loads(buf.getvalue())
            self.assertTrue(kg["ok"])
            self.assertNotIn("private_key", kg)  # Never echo private key to stdout when written to file
            self.assertTrue(priv_path.is_file())
            self.assertTrue(pub_path.is_file())
            self.assertEqual(
                ed25519_public_key_from_seed(load_ed25519_private_seed(priv_path)),
                load_ed25519_public_key(pub_path),
            )

            # 2. build-catalog --sign-key emits catalog.json.sig and .well-known metadata
            fake_repo = t / "repo"
            _create_clean_pack_with_examples(fake_repo / "packs", slug="signed-demo-pack", gated=False)
            out_dir = fake_repo / "public"
            build_res = build_catalog(
                fake_repo,
                out_dir=out_dir,
                schema_path=ROOT / "schemas" / "verified-item.schema.json",
                signing_key=priv_path,
            )
            self.assertTrue(build_res["ok"], build_res)
            self.assertTrue(build_res["signed"])
            self.assertTrue((out_dir / "catalog.json.sig").is_file())
            wk = json.loads((out_dir / ".well-known" / "vericrate.json").read_text(encoding="utf-8"))
            self.assertIn("catalog_signature", wk["endpoints"])
            self.assertEqual(wk["catalog_signing"]["key_id"], kg["key_id"])

            # 3. CLI catalog verify passes with both --pubkey and --catalog-sha256
            cat_path = out_dir / "catalog.json"
            buf_v = io.StringIO()
            with contextlib.redirect_stdout(buf_v):
                rc_v = cli_main(
                    [
                        "catalog",
                        "verify",
                        str(cat_path),
                        "--pubkey",
                        str(pub_path),
                        "--catalog-sha256",
                        build_res["catalog_sha256"],
                        "--json",
                    ]
                )
            self.assertEqual(rc_v, 0, buf_v.getvalue())
            ver = json.loads(buf_v.getvalue())
            self.assertTrue(ver["ok"])
            self.assertTrue(ver["sha256_pinned"])
            self.assertTrue(ver["signature_verified"])

            # 4. catalog verify without any trust anchor fails closed
            with self.assertRaises(ValueError):
                verify_catalog_file(cat_path)

            # 5. Unsigned rebuild prunes stale catalog.json.sig so mismatched signature is never left behind
            build_unsigned = build_catalog(
                fake_repo,
                out_dir=out_dir,
                schema_path=ROOT / "schemas" / "verified-item.schema.json",
            )
            self.assertTrue(build_unsigned["ok"])
            self.assertFalse((out_dir / "catalog.json.sig").exists())

            # 6. CLI catalog sign signs an existing catalog.json offline
            buf_s = io.StringIO()
            with contextlib.redirect_stdout(buf_s):
                rc_s = cli_main(["catalog", "sign", str(cat_path), "--key", str(priv_path), "--json"])
            self.assertEqual(rc_s, 0, buf_s.getvalue())
            self.assertTrue((out_dir / "catalog.json.sig").is_file())

    def test_remote_and_local_install_list_info_enforce_catalog_sha256_and_pubkey(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            priv_path = t / "signing.json"
            pub_path = t / "public.json"
            generate_catalog_keypair_files(out_private=priv_path, out_public=pub_path)

            fake_repo = t / "repo"
            _create_clean_pack_with_examples(fake_repo / "packs", slug="pinned-remote-pack", gated=False)
            out_dir = fake_repo / "public"
            build_res = build_catalog(
                fake_repo,
                out_dir=out_dir,
                schema_path=ROOT / "schemas" / "verified-item.schema.json",
                signing_key=priv_path,
            )
            self.assertTrue(build_res["ok"])
            cat_sha = build_res["catalog_sha256"]
            pub_str = build_res["public_key"]

            srv, base_url = _start_static_server(out_dir)
            try:
                cat_url = f"{base_url}/catalog.json"

                # 1. Remote list & info succeed with exact --catalog-sha256 + --catalog-pubkey
                listed = list_catalog_items(
                    catalog_url=cat_url,
                    catalog_sha256=cat_sha,
                    catalog_pubkey=pub_str,
                )
                self.assertEqual(listed["total"], 1)
                self.assertTrue(listed["catalog_verification"]["sha256_pinned"])
                self.assertTrue(listed["catalog_verification"]["signature_verified"])

                info = get_item_info(
                    "pinned-remote-pack",
                    catalog_url=cat_url,
                    catalog_sha256=cat_sha,
                    catalog_pubkey=str(pub_path),
                )
                self.assertEqual(info["catalog_sha256"], cat_sha)

                # 2. Remote install succeeds with CLI --catalog-sha256 & --catalog-pubkey
                dest_ok = t / "dest-ok"
                dest_ok.mkdir()
                buf = io.StringIO()
                with contextlib.redirect_stdout(buf):
                    rc = cli_main(
                        [
                            "add",
                            "pinned-remote-pack",
                            "--target",
                            "claude",
                            "--dest",
                            str(dest_ok),
                            "--catalog-url",
                            cat_url,
                            "--catalog-sha256",
                            cat_sha,
                            "--catalog-pubkey",
                            pub_str,
                            "--json",
                        ]
                    )
                self.assertEqual(rc, 0, buf.getvalue())
                add_res = json.loads(buf.getvalue())
                self.assertTrue(add_res["ok"])
                self.assertEqual(add_res["catalog_sha256"], cat_sha)
                self.assertTrue(add_res["catalog_verification"]["signature_verified"])

                # 3. Wrong --catalog-sha256 pin -> fail-closed with ZERO files written
                dest_bad_pin = t / "dest-bad-pin"
                dest_bad_pin.mkdir()
                wrong_sha = ("0" if cat_sha[0] != "0" else "1") + cat_sha[1:]
                with self.assertRaises(ValueError) as ctx_pin:
                    install_pack(
                        "pinned-remote-pack",
                        "claude",
                        dest_dir=dest_bad_pin,
                        catalog_url=cat_url,
                        catalog_sha256=wrong_sha,
                    )
                self.assertIn("Catalog SHA-256 pin mismatch", str(ctx_pin.exception))
                self.assertEqual(list(dest_bad_pin.iterdir()), [])

                # 4. Wrong --catalog-pubkey -> fail-closed with ZERO files written
                _, other_pub = ed25519_generate_keypair()
                dest_bad_pub = t / "dest-bad-pub"
                dest_bad_pub.mkdir()
                with self.assertRaises(ValueError):
                    install_pack(
                        "pinned-remote-pack",
                        "claude",
                        dest_dir=dest_bad_pub,
                        catalog_url=cat_url,
                        catalog_pubkey=encode_public_key(other_pub),
                    )
                self.assertEqual(list(dest_bad_pub.iterdir()), [])

                # 5. Missing catalog.json.sig when --catalog-pubkey is passed -> fail-closed
                sig_backup = (out_dir / "catalog.json.sig").read_bytes()
                (out_dir / "catalog.json.sig").unlink()
                try:
                    dest_no_sig = t / "dest-no-sig"
                    dest_no_sig.mkdir()
                    with self.assertRaises(FileNotFoundError):
                        install_pack(
                            "pinned-remote-pack",
                            "claude",
                            dest_dir=dest_no_sig,
                            catalog_url=cat_url,
                            catalog_pubkey=pub_str,
                        )
                    self.assertEqual(list(dest_no_sig.iterdir()), [])
                finally:
                    (out_dir / "catalog.json.sig").write_bytes(sig_backup)

                # 6. Passing --catalog-sha256 without --source inside monorepo MUST NOT silently
                #    bypass catalog verification via raw packs/<slug>/
                dest_env = t / "dest-env-pin"
                dest_env.mkdir()
                with mock.patch.dict(os.environ, {"VERICRATE_CATALOG_URL": cat_url}):
                    with self.assertRaises(ValueError):
                        install_pack(
                            "zero-error-financial-reconciler",
                            "claude",
                            dest_dir=dest_env,
                            catalog_sha256="f" * 64,
                        )
                self.assertEqual(list(dest_env.iterdir()), [])

                # 7. Local --source with signed catalog.json + local packs/ works & fails closed on wrong pin
                dest_local = t / "dest-local-pin"
                dest_local.mkdir()
                local_res = install_pack(
                    "pinned-remote-pack",
                    "claude",
                    dest_dir=dest_local,
                    source_root=out_dir,
                    catalog_sha256=cat_sha,
                    catalog_pubkey=pub_str,
                )
                self.assertTrue(local_res["ok"])
                self.assertTrue(local_res["catalog_verification"]["signature_verified"])
            finally:
                srv.shutdown()
                srv.server_close()

    def test_key_symlink_guards_sig_without_pubkey_missing_key_path_and_gate_url_security(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            priv = t / "priv.json"
            pub = t / "pub.json"
            generate_catalog_keypair_files(out_private=priv, out_public=pub)

            # 1. Symlink checks on keygen, sign_catalog_file, verify_catalog_file, and direct catalog source_root
            with mock.patch("vericrate_cli.catalog_signing._is_link_or_junction", side_effect=lambda p: p == priv):
                with self.assertRaises(ValueError):
                    generate_catalog_keypair_files(out_private=priv)

            fake_repo = t / "repo"
            gated_dir = _create_clean_pack_with_examples(fake_repo / "packs", slug="gated-sec-pack", gated=True)
            # Also add a /registry item to test --source + --catalog-pubkey consistency
            reg_src = ROOT / "registry" / "arrow-impossibility-lean4.json"
            if reg_src.is_file():
                (fake_repo / "registry").mkdir(parents=True, exist_ok=True)
                shutil.copy2(reg_src, fake_repo / "registry" / reg_src.name)

            # Build to default dist/public/ to verify dist/public/catalog.json lookup too
            b = build_catalog(
                fake_repo,
                schema_path=ROOT / "schemas" / "verified-item.schema.json",
                signing_key=priv,
            )
            self.assertTrue(b["ok"], b)
            dist_public = fake_repo / "dist" / "public"
            cat_path = dist_public / "catalog.json"
            sig_path = dist_public / "catalog.json.sig"
            self.assertTrue(cat_path.is_file())

            # load_catalog(source_root=fake_repo) discovers dist/public/catalog.json
            doc_dist, src_dist = load_catalog(source_root=fake_repo, catalog_pubkey=str(pub))
            self.assertEqual(src_dist, "local")
            self.assertGreaterEqual(len(doc_dist["items"]), 1)

            # --source + --catalog-pubkey on /registry slug raises ValueError consistently with remote
            if reg_src.is_file():
                with self.assertRaises(ValueError) as ctx_reg:
                    install_pack(
                        "arrow-impossibility-lean4",
                        "claude",
                        dest_dir=t / "dest-reg",
                        source_root=dist_public,
                        catalog_pubkey=str(pub),
                    )
                self.assertIn("/registry formal-spec record", str(ctx_reg.exception))

            # sign_catalog_file and verify_catalog_file reject symlinked catalog_path and sig_path
            with mock.patch("vericrate_cli.catalog_signing._is_link_or_junction", side_effect=lambda p: p == cat_path):
                with self.assertRaises(ValueError):
                    sign_catalog_file(cat_path, priv)
                with self.assertRaises(ValueError):
                    verify_catalog_file(cat_path, pubkey=pub)
            with mock.patch("vericrate_cli.catalog_signing._is_link_or_junction", side_effect=lambda p: p == sig_path):
                with self.assertRaises(ValueError):
                    sign_catalog_file(cat_path, priv, out_sig_path=sig_path)

            # Direct catalog symlink passed as source_root is caught BEFORE .resolve()
            with mock.patch("vericrate_cli.installer._is_link_or_junction", side_effect=lambda p: p == cat_path):
                with self.assertRaises(ValueError):
                    load_catalog(source_root=cat_path)

            # 2. verify_catalog_file fails closed when sig_path is provided without pubkey
            with self.assertRaises(ValueError) as ctx_sig:
                verify_catalog_file(cat_path, sig_path=sig_path, expected_sha256=b["catalog_sha256"])
            self.assertIn("--sig requires --pubkey", str(ctx_sig.exception))

            # 3. Nonexistent key file path strings raise clear FileNotFoundError
            with self.assertRaises(FileNotFoundError):
                load_ed25519_public_key("nonexistent/dir/pubkey.json")
            with self.assertRaises(FileNotFoundError):
                load_ed25519_private_seed("nonexistent/dir/privkey.json")

            # 4. Empty/directory catalog URL path fails closed when deriving .sig URL
            from vericrate_cli.installer import _load_signature_doc

            for bad_origin in ("https://example.com", "https://example.com/"):
                with self.assertRaises(ValueError):
                    _load_signature_doc(origin=bad_origin, catalog_sig_url=None, local_catalog_path=None, timeout=5)

            # 5. Plaintext non-loopback http:// gate URL rejected AND untrusted non-default catalog gate_url rejected
            from vericrate_cli.hashing import compute_bundle_sha256

            expected_sha, included = compute_bundle_sha256(gated_dir)
            bundle_files = {rel: (gated_dir / rel).read_text(encoding="utf-8") for rel in included}
            valid_bundle = {
                "ok": True,
                "pack_id": "gated-sec-pack",
                "version": "1.0.0",
                "bundle_sha256": expected_sha,
                "files": bundle_files,
            }
            gate_srv, gate_url = _start_gate_server(
                bundles={"gated-sec-pack@1.0.0": valid_bundle},
                valid_tokens={"vc1.tok": "gated-sec-pack"},
            )
            # Rebuild catalog pointing gate_url at our local loopback gate_srv (non-default gate_url!)
            b_custom_gate = build_catalog(
                fake_repo,
                out_dir=dist_public,
                gate_url=gate_url,
                schema_path=ROOT / "schemas" / "verified-item.schema.json",
                signing_key=priv,
            )
            self.assertTrue(b_custom_gate["ok"])
            static_srv, static_url = _start_static_server(dist_public)
            try:
                cat_url = f"{static_url}/catalog.json"

                # 5a. Plaintext remote http:// gate URL -> rejected BEFORE network request
                with self.assertRaises(ValueError) as ctx_http:
                    install_pack(
                        "gated-sec-pack",
                        "claude",
                        dest_dir=t / "d-http",
                        catalog_url=cat_url,
                        gate_url="http://evil-gate.example",
                        license_token="vc1.tok",
                    )
                self.assertIn("insecure plaintext http://", str(ctx_http.exception))

                # 5b. Untrusted non-default catalog gate_url WITHOUT --catalog-pubkey or --gate-url -> rejected
                with self.assertRaises(ValueError) as ctx_untrusted:
                    install_pack(
                        "gated-sec-pack",
                        "claude",
                        dest_dir=t / "d-untrusted",
                        catalog_url=cat_url,
                        license_token="vc1.tok",
                    )
                self.assertIn("untrusted non-default gate_url", str(ctx_untrusted.exception))

                # 5c. Non-default catalog gate_url WITH --catalog-pubkey -> ALLOWED!
                d_signed = t / "d-signed-gate"
                d_signed.mkdir()
                res_signed_gate = install_pack(
                    "gated-sec-pack",
                    "claude",
                    dest_dir=d_signed,
                    catalog_url=cat_url,
                    catalog_pubkey=str(pub),
                    license_token="vc1.tok",
                )
                self.assertTrue(res_signed_gate["ok"])

                # 5d. Non-ASCII key_id/generated_at in signature raises ValueError (never TypeError)
                seed_na, pub_na = ed25519_generate_keypair()
                raw_na = b'{"generated_at":"2026-12-23T00:00:00Z","items":[]}'
                sig_na = sign_catalog_bytes(raw_na, seed_na)
                for bad_field in ("key_id", "generated_at"):
                    bad_sig = dict(sig_na)
                    bad_sig[bad_field] = "유니코드-tamper"
                    with self.assertRaises(ValueError):
                        verify_catalog_signature(raw_na, bad_sig, trusted_pubkey=pub_na)

                # 5e. Parent directory symlink on out_sig_path rejected before .resolve()
                sym_parent = t / "sym-parent"
                sym_parent.mkdir()
                with mock.patch("vericrate_cli.catalog_signing._is_link_or_junction", side_effect=lambda p: p == sym_parent):
                    with self.assertRaises(ValueError):
                        sign_catalog_file(cat_path, priv, out_sig_path=sym_parent / "out.sig")

                # 5f. gate_url with embedded credentials/query/fragment rejected, and authenticated
                #     HTTPS->HTTP or cross-origin redirects are rejected by _AuthSafeRedirectHandler
                from urllib.request import Request
                from vericrate_cli.installer import _AuthSafeRedirectHandler, _validate_gate_url

                for bad_gate in (
                    "https://user:pass@vericrate-gate.kpcpark.workers.dev",
                    "https://user@gate.example.com",
                    "https://:pass@gate.example.com",
                    "https://@gate.example.com",
                    "https://:@gate.example.com",
                    "https://:443",
                    "https://vericrate-gate.kpcpark.workers.dev?",
                    "https://vericrate-gate.kpcpark.workers.dev#",
                    "https://vericrate-gate.kpcpark.workers.dev?x=1",
                    "https://vericrate-gate.kpcpark.workers.dev#frag",
                    "https://vericrate-gate.kpcpark.workers.dev/a\rb",
                ):
                    with self.assertRaises(ValueError):
                        _validate_gate_url(bad_gate)

                handler = _AuthSafeRedirectHandler()
                auth_req = Request(
                    "https://vericrate-gate.kpcpark.workers.dev/api/v1/packs/x/bundle",
                    headers={"Authorization": "Bearer vc1.tok"},
                )
                with self.assertRaises(ValueError):
                    handler.redirect_request(
                        auth_req, None, 302, "Found", {}, "http://vericrate-gate.kpcpark.workers.dev/api/v1/packs/x/bundle"
                    )
                with self.assertRaises(ValueError):
                    handler.redirect_request(
                        auth_req, None, 302, "Found", {}, "https://evil-collector.example/steal"
                    )
                for cred_redirect in (
                    "https://user:pass@vericrate-gate.kpcpark.workers.dev/api/v1/packs/x/bundle",
                    "https://user@vericrate-gate.kpcpark.workers.dev/api/v1/packs/x/bundle",
                    "https://:pass@vericrate-gate.kpcpark.workers.dev/api/v1/packs/x/bundle",
                    "https://@vericrate-gate.kpcpark.workers.dev/api/v1/packs/x/bundle",
                    "https://:443/api/v1/packs/x/bundle",
                    "https://vericrate-gate.kpcpark.workers.dev/api/v1\r\n/bundle",
                ):
                    with self.assertRaises(ValueError):
                        handler.redirect_request(
                            auth_req, None, 302, "Found", {}, cred_redirect
                        )
            finally:
                static_srv.shutdown()
                static_srv.server_close()
                gate_srv.shutdown()
                gate_srv.server_close()

    def test_two_key_overlap_keyring_rotation_revocation_and_fail_closed_validation(self) -> None:
        seed_old, pub_old = ed25519_generate_keypair()
        seed_new, pub_new = ed25519_generate_keypair()
        seed_third, pub_third = ed25519_generate_keypair()
        kid_old = compute_key_id(pub_old)
        kid_new = compute_key_id(pub_new)
        kid_third = compute_key_id(pub_third)
        pub_old_str = encode_public_key(pub_old)
        pub_new_str = encode_public_key(pub_new)
        pub_third_str = encode_public_key(pub_third)

        cat_bytes = (
            json.dumps(
                {
                    "schema_version": "1.0",
                    "generated_at": "2026-12-26T00:00:00Z",
                    "catalog_seq": 1,
                    "counts": {"total": 1},
                    "items": [{"id": "rot-pack", "kind": "pack"}],
                }
            )
            + "\n"
        ).encode("utf-8")
        sig_old = sign_catalog_bytes(cat_bytes, seed_old, signed_at="2026-12-26T00:00:01Z")
        sig_new = sign_catalog_bytes(cat_bytes, seed_new, signed_at="2026-12-26T00:00:02Z")
        sig_third = sign_catalog_bytes(cat_bytes, seed_third, signed_at="2026-12-26T00:00:03Z")

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            overlap_doc = {
                "schema_version": "1.0",
                "keyring_type": CATALOG_KEYRING_TYPE,
                "keys": [
                    {"key_id": kid_old, "public_key": pub_old_str, "status": "retiring"},
                    {"key_id": kid_new, "public_key": pub_new_str, "status": "next"},
                ],
            }
            overlap_file = t / "keyring-overlap.json"
            overlap_file.write_text(json.dumps(overlap_doc, indent=2), encoding="utf-8")

            # 1. Both K_old and K_new verify via overlap keyring file, JSON string, comma-separated, and sequence
            for trusted in (
                overlap_file,
                json.dumps(overlap_doc),
                f"{pub_old_str},{pub_new_str}",
                [pub_old_str, pub_new_str],
            ):
                v_old = verify_catalog_signature(cat_bytes, sig_old, trusted_pubkey=trusted)
                v_new = verify_catalog_signature(cat_bytes, sig_new, trusted_pubkey=trusted)
                self.assertEqual(v_old["key_id"], kid_old)
                self.assertEqual(v_new["key_id"], kid_new)
                # Unknown 3rd key fails closed O(1) without brute-force trial
                with self.assertRaises(ValueError):
                    verify_catalog_signature(cat_bytes, sig_third, trusted_pubkey=trusted)

            # 2. Retire/revoke K_old -> K_old rejected immediately with explicit "revoked key_id", K_new passes
            retired_doc = {
                "schema_version": "1.0",
                "keyring_type": CATALOG_KEYRING_TYPE,
                "keys": [
                    {"key_id": kid_old, "public_key": pub_old_str, "status": "revoked"},
                    {"key_id": kid_new, "public_key": pub_new_str, "status": "active"},
                ],
            }
            with self.assertRaises(ValueError) as ctx_rev:
                verify_catalog_signature(cat_bytes, sig_old, trusted_pubkey=json.dumps(retired_doc))
            self.assertIn("revoked key_id", str(ctx_rev.exception))
            self.assertEqual(
                verify_catalog_signature(cat_bytes, sig_new, trusted_pubkey=json.dumps(retired_doc))["key_id"],
                kid_new,
            )

            # 3. Fail-closed keyring validation edge cases
            # 3a. >2 non-revoked verifying keys rejected
            too_many_active = {
                "schema_version": "1.0",
                "keyring_type": CATALOG_KEYRING_TYPE,
                "keys": [
                    {"key_id": kid_old, "public_key": pub_old_str, "status": "active"},
                    {"key_id": kid_new, "public_key": pub_new_str, "status": "next"},
                    {"key_id": kid_third, "public_key": pub_third_str, "status": "retiring"},
                ],
            }
            with self.assertRaises(ValueError):
                load_ed25519_keyring(json.dumps(too_many_active))
            with self.assertRaises(ValueError):
                load_ed25519_keyring([pub_old_str, pub_new_str, pub_third_str])

            # 3b. 0 non-revoked keys (all revoked) rejected
            all_revoked = {
                "schema_version": "1.0",
                "keyring_type": CATALOG_KEYRING_TYPE,
                "keys": [{"key_id": kid_old, "public_key": pub_old_str, "status": "revoked"}],
            }
            with self.assertRaises(ValueError):
                load_ed25519_keyring(json.dumps(all_revoked))

            # 3c. >16 total entries rejected (even if only 1 is active and 16 are revoked)
            keys_17 = [{"key_id": kid_new, "public_key": pub_new_str, "status": "active"}]
            for _ in range(16):
                _, pk = ed25519_generate_keypair()
                keys_17.append({"key_id": compute_key_id(pk), "public_key": encode_public_key(pk), "status": "revoked"})
            with self.assertRaises(ValueError):
                load_ed25519_keyring(
                    json.dumps({"schema_version": "1.0", "keyring_type": CATALOG_KEYRING_TYPE, "keys": keys_17})
                )

            # 3d. Duplicate key_id / pubkey across verifying U revoked rejected
            dup_across = {
                "schema_version": "1.0",
                "keyring_type": CATALOG_KEYRING_TYPE,
                "keys": [
                    {"key_id": kid_old, "public_key": pub_old_str, "status": "active"},
                    {"key_id": kid_old, "public_key": pub_old_str, "status": "revoked"},
                ],
            }
            with self.assertRaises(ValueError):
                load_ed25519_keyring(json.dumps(dup_across))

            # 3e. Eager validation on revoked entries: wrong key_id & small-order key rejected
            bad_revoked_kid = {
                "schema_version": "1.0",
                "keyring_type": CATALOG_KEYRING_TYPE,
                "keys": [
                    {"key_id": kid_new, "public_key": pub_new_str, "status": "active"},
                    {"key_id": "0" * 16, "public_key": pub_old_str, "status": "revoked"},
                ],
            }
            with self.assertRaises(ValueError):
                load_ed25519_keyring(json.dumps(bad_revoked_kid))

            identity_b64 = "ed25519-pub:" + base64.b64encode((1).to_bytes(32, "little")).decode("ascii")
            bad_revoked_small_order = {
                "schema_version": "1.0",
                "keyring_type": CATALOG_KEYRING_TYPE,
                "keys": [
                    {"key_id": kid_new, "public_key": pub_new_str, "status": "active"},
                    {"key_id": compute_key_id((1).to_bytes(32, "little")), "public_key": identity_b64, "status": "revoked"},
                ],
            }
            with self.assertRaises(ValueError):
                load_ed25519_keyring(json.dumps(bad_revoked_small_order))

            # 3f. Unknown/non-string status, non-ed25519 algorithm (incl. single-key JSON), ambiguous public_key+keys, empty comma segments
            for bad_payload in (
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "keyring_type": CATALOG_KEYRING_TYPE,
                        "keys": [{"key_id": kid_new, "public_key": pub_new_str, "status": "deprecated"}],
                    }
                ),
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "keyring_type": CATALOG_KEYRING_TYPE,
                        "keys": [{"key_id": kid_new, "public_key": pub_new_str, "status": 1}],
                    }
                ),
                json.dumps({"algorithm": "rsa", "public_key": pub_new_str}),
                json.dumps({"algorithm": "rsa", "key_id": kid_new, "public_key": pub_new_str}),
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "keyring_type": CATALOG_KEYRING_TYPE,
                        "public_key": pub_new_str,
                        "keys": [{"key_id": kid_new, "public_key": pub_new_str, "status": "active"}],
                    }
                ),
                f"{pub_old_str},,{pub_new_str}",
                f",{pub_old_str}",
                f"{pub_old_str},",
            ):
                with self.assertRaises(ValueError, msg=f"Must reject {bad_payload!r}"):
                    load_ed25519_keyring(bad_payload)
            with self.assertRaises(ValueError):
                load_ed25519_public_key(json.dumps({"algorithm": "rsa", "public_key": pub_new_str}))

            # 3g. Broken symlink on public key, private seed, and keyring path fails closed BEFORE _looks_like_path
            broken_link = t / "broken-key.json"
            with mock.patch("vericrate_cli.catalog_signing._is_link_or_junction", side_effect=lambda p: p == broken_link):
                with self.assertRaises(ValueError):
                    load_ed25519_public_key(str(broken_link))
                with self.assertRaises(ValueError):
                    load_ed25519_private_seed(str(broken_link))
                with self.assertRaises(ValueError):
                    load_ed25519_keyring(str(broken_link))

            # 3h. Repeatable CLI `--pubkey` on `catalog verify`
            cat_file = t / "catalog.json"
            cat_file.write_bytes(cat_bytes)
            (t / "catalog.json.sig").write_text(json.dumps(sig_new), encoding="utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                rc = cli_main(
                    [
                        "catalog",
                        "verify",
                        str(cat_file),
                        "--pubkey",
                        pub_old_str,
                        "--pubkey",
                        pub_new_str,
                        "--json",
                    ]
                )
            self.assertEqual(rc, 0, buf.getvalue())
            self.assertEqual(json.loads(buf.getvalue())["key_id"], kid_new)

    def test_catalog_seq_three_way_binding_and_local_anti_rollback_state(self) -> None:
        # 1. Scope normalization & UTC timestamp parsing invariants
        self.assertEqual(
            normalize_catalog_scope("HTTPS://VERICRATE.DEV:443/catalog.json?v=1#top"),
            OFFICIAL_CANONICAL_SCOPE,
        )
        self.assertEqual(
            normalize_catalog_scope("https://vericrate.pages.dev/catalog.json"),
            OFFICIAL_CANONICAL_SCOPE,
        )
        self.assertEqual(
            normalize_catalog_scope("http://127.0.0.1:8080/catalog.json?x=1"),
            "http://127.0.0.1:8080/catalog.json",
        )
        self.assertEqual(
            normalize_catalog_scope("http://127.0.0.1:80/catalog.json"),
            "http://127.0.0.1/catalog.json",
        )
        # Timezone-aware UTC comparison (not lexicographic!)
        self.assertEqual(
            parse_utc_timestamp("2026-12-26T00:00:00Z"),
            parse_utc_timestamp("2026-12-26T09:00:00+09:00"),
        )
        with self.assertRaises(ValueError):
            parse_utc_timestamp("2026-12-26T00:00:00")  # naive rejected

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            self.assertEqual(normalize_catalog_scope(t / "out"), normalize_catalog_scope(t / "out" / "catalog.json"))

            priv_old, pub_old = t / "old.priv.json", t / "old.pub.json"
            priv_new, pub_new = t / "new.priv.json", t / "new.pub.json"
            k_old = generate_catalog_keypair_files(out_private=priv_old, out_public=pub_old)
            k_new = generate_catalog_keypair_files(out_private=priv_new, out_public=pub_new)
            seed_old = load_ed25519_private_seed(priv_old)
            seed_new = load_ed25519_private_seed(priv_new)
            keyring_path = t / "keyring.json"
            keyring_path.write_text(
                json.dumps(
                    {
                        "schema_version": "1.0",
                        "keyring_type": CATALOG_KEYRING_TYPE,
                        "keys": [
                            {"key_id": k_old["key_id"], "public_key": k_old["public_key"], "status": "retiring"},
                            {"key_id": k_new["key_id"], "public_key": k_new["public_key"], "status": "active"},
                        ],
                    }
                ),
                encoding="utf-8",
            )

            fake_repo = t / "repo"
            _create_clean_pack_with_examples(fake_repo / "packs", slug="rollback-pack", gated=False)
            out_dir = fake_repo / "public"

            # Default build_catalog omits catalog_seq (100% fallback parity)
            b_default = build_catalog(fake_repo, out_dir=out_dir, schema_path=ROOT / "schemas" / "verified-item.schema.json")
            self.assertTrue(b_default["ok"])
            self.assertNotIn("catalog_seq", json.loads((out_dir / "catalog.json").read_text(encoding="utf-8")))

            # Helper to craft deterministic sequenced catalogs & signatures on disk
            def _write_catalog_snapshot(
                seq: int | None,
                *,
                gen_at: str,
                signed_at: str,
                seed: bytes,
                version: str = "1.0.0",
                sig_seq_override: Any = "SAME",
            ) -> tuple[bytes, dict[str, Any]]:
                doc = json.loads((out_dir / "catalog.json").read_text(encoding="utf-8"))
                doc["generated_at"] = gen_at
                if seq is None:
                    doc.pop("catalog_seq", None)
                else:
                    doc["catalog_seq"] = seq
                raw = (json.dumps(doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
                (out_dir / "catalog.json").write_bytes(raw)
                sig_doc = sign_catalog_bytes(raw, seed, signed_at=signed_at)
                if sig_seq_override == "OMIT":
                    sig_doc.pop("catalog_seq", None)
                elif sig_seq_override != "SAME":
                    sig_doc["catalog_seq"] = sig_seq_override
                (out_dir / "catalog.json.sig").write_text(json.dumps(sig_doc, indent=2) + "\n", encoding="utf-8")
                return raw, sig_doc

            # 2. 3-way catalog_seq binding & malformed catalog_seq fail-closed even unsigned
            raw_s1, sig_s1 = _write_catalog_snapshot(1, gen_at="2026-12-26T01:00:00Z", signed_at="2026-12-26T01:00:05Z", seed=seed_old)
            sig_omitted = dict(sig_s1)
            sig_omitted.pop("catalog_seq", None)
            with self.assertRaises(ValueError):
                verify_catalog_signature(raw_s1, sig_omitted, trusted_pubkey=keyring_path)
            sig_mismatch = dict(sig_s1, catalog_seq=2)
            with self.assertRaises(ValueError):
                verify_catalog_signature(raw_s1, sig_mismatch, trusted_pubkey=keyring_path)

            srv, base_url = _start_static_server(out_dir)
            try:
                cat_url = f"{base_url}/catalog.json"

                # Malformed catalog_seq fails closed even on unsigned fetch
                for bad_seq in (0, -1, True, "5", None, 1 << 53):
                    bad_doc = json.loads(raw_s1.decode("utf-8"))
                    bad_doc["catalog_seq"] = bad_seq
                    (out_dir / "catalog.json").write_text(json.dumps(bad_doc), encoding="utf-8")
                    with self.assertRaises(ValueError):
                        list_catalog_items(catalog_url=cat_url)

                # Restore seq=1 snapshot
                (out_dir / "catalog.json").write_bytes(raw_s1)
                (out_dir / "catalog.json.sig").write_text(json.dumps(sig_s1), encoding="utf-8")

                # 3. Unsigned fetch when no prior signed state exists NEVER persists catalog-state.json
                ws_unsigned = t / "ws-unsigned"
                ws_unsigned.mkdir()
                install_pack("rollback-pack", "claude", dest_dir=ws_unsigned, catalog_url=cat_url)
                self.assertFalse((ws_unsigned / ".vericrate" / "catalog-state.json").exists())

                # 4. dry_run=True NEVER persists catalog-state.json, yet enforces rollback checks
                ws = t / "ws-main"
                ws.mkdir()
                dry = install_pack(
                    "rollback-pack", "claude", dest_dir=ws, catalog_url=cat_url, catalog_pubkey=str(keyring_path), dry_run=True
                )
                self.assertTrue(dry["ok"])
                self.assertFalse((ws / ".vericrate" / "catalog-state.json").exists())

                # 5. Signed install seq=1 (MCP target!) persists catalog-state.json AND receipt.json
                res_mcp = install_pack(
                    "rollback-pack", "mcp", dest_dir=ws, catalog_url=cat_url, catalog_pubkey=str(keyring_path)
                )
                self.assertTrue(res_mcp["ok"])
                state_path = ws / ".vericrate" / "catalog-state.json"
                self.assertTrue(state_path.is_file())
                scopes, existed = load_catalog_state(state_path, base_dir=ws)
                self.assertTrue(existed)
                scope_key = normalize_catalog_scope(cat_url)
                self.assertEqual(scopes[scope_key]["last_seq"], 1)
                self.assertEqual(scopes[scope_key]["last_key_id"], k_old["key_id"])

                # 6. Signed install seq=2 advances high-water mark (claude target)
                raw_s2, sig_s2 = _write_catalog_snapshot(2, gen_at="2026-12-26T02:00:00Z", signed_at="2026-12-26T02:00:05Z", seed=seed_old)
                res_s2 = install_pack(
                    "rollback-pack", "claude", dest_dir=ws, catalog_url=cat_url, catalog_pubkey=str(keyring_path)
                )
                self.assertTrue(res_s2["ok"])
                scopes2, _ = load_catalog_state(state_path, base_dir=ws)
                self.assertEqual(scopes2[scope_key]["last_seq"], 2)

                # 7. Same seq=2 re-signed by K_new with NEWER signed_at ALLOWED and updates (last_key_id, last_signed_at)
                sig_s2_rot = sign_catalog_bytes(raw_s2, seed_new, signed_at="2026-12-26T02:05:00Z")
                (out_dir / "catalog.json.sig").write_text(json.dumps(sig_s2_rot), encoding="utf-8")
                res_s2_rot = install_pack(
                    "rollback-pack", "claude", dest_dir=ws, catalog_url=cat_url, catalog_pubkey=str(keyring_path)
                )
                self.assertTrue(res_s2_rot["ok"])
                scopes_rot, _ = load_catalog_state(state_path, base_dir=ws)
                self.assertEqual(scopes_rot[scope_key]["last_key_id"], k_new["key_id"])
                self.assertEqual(scopes_rot[scope_key]["last_signed_at"], "2026-12-26T02:05:00Z")

                # 8. Same seq=2 with OLDER signed_at -> FAIL CLOSED (catalog_rollback_detected)
                (out_dir / "catalog.json.sig").write_text(json.dumps(sig_s2), encoding="utf-8")
                with self.assertRaises(CatalogRollbackError) as ctx_old_ts:
                    install_pack(
                        "rollback-pack", "claude", dest_dir=ws, catalog_url=cat_url, catalog_pubkey=str(keyring_path)
                    )
                self.assertEqual(ctx_old_ts.exception.code, "catalog_rollback_detected")

                # 9. Same seq=2 with different catalog_sha256 (equivocation) -> FAIL CLOSED
                _write_catalog_snapshot(2, gen_at="2026-12-26T02:00:00Z", signed_at="2026-12-26T02:10:00Z", seed=seed_new)
                # Mutate 1 whitespace byte in catalog.json & re-sign at same seq=2
                doc_eq = json.loads(raw_s2.decode("utf-8"))
                doc_eq["items"][0]["summary"] = doc_eq["items"][0]["summary"] + " (equivocated)"
                raw_eq = (json.dumps(doc_eq, indent=2) + "\n").encode("utf-8")
                (out_dir / "catalog.json").write_bytes(raw_eq)
                (out_dir / "catalog.json.sig").write_text(
                    json.dumps(sign_catalog_bytes(raw_eq, seed_new, signed_at="2026-12-26T02:10:00Z")), encoding="utf-8"
                )
                with self.assertRaises(CatalogRollbackError) as ctx_eq:
                    install_pack(
                        "rollback-pack", "claude", dest_dir=ws, catalog_url=cat_url, catalog_pubkey=str(keyring_path)
                    )
                self.assertEqual(ctx_eq.exception.code, "catalog_equivocation_detected")

                # 10. Rollback seq=2 -> seq=1 fails closed (even during dry_run=True!)
                (out_dir / "catalog.json").write_bytes(raw_s1)
                (out_dir / "catalog.json.sig").write_text(json.dumps(sig_s1), encoding="utf-8")
                for dry_flag in (True, False):
                    with self.assertRaises(CatalogRollbackError) as ctx_rb:
                        install_pack(
                            "rollback-pack",
                            "cursor",
                            dest_dir=ws,
                            catalog_url=cat_url,
                            catalog_pubkey=str(keyring_path),
                            dry_run=dry_flag,
                        )
                    self.assertEqual(ctx_rb.exception.code, "catalog_rollback_detected")
                self.assertFalse((ws / ".cursor").exists())

                # 11. Strip-sequence downgrade (seq=2 -> seq=None) fails closed
                _write_catalog_snapshot(None, gen_at="2026-12-26T03:00:00Z", signed_at="2026-12-26T03:00:05Z", seed=seed_new)
                with self.assertRaises(CatalogRollbackError) as ctx_strip:
                    install_pack(
                        "rollback-pack", "cursor", dest_dir=ws, catalog_url=cat_url, catalog_pubkey=str(keyring_path)
                    )
                self.assertEqual(ctx_strip.exception.code, "catalog_rollback_detected")

                # 12. Signed -> unsigned downgrade fails closed on BOTH completely unsigned AND --catalog-sha256-only!
                (out_dir / "catalog.json").write_bytes(raw_s2)
                (out_dir / "catalog.json.sig").write_text(json.dumps(sig_s2_rot), encoding="utf-8")
                sha_s2 = hashlib.sha256(raw_s2).hexdigest()
                with self.assertRaises(CatalogRollbackError) as ctx_u1:
                    install_pack("rollback-pack", "cursor", dest_dir=ws, catalog_url=cat_url)
                self.assertEqual(ctx_u1.exception.code, "catalog_downgrade_unsigned")
                with self.assertRaises(CatalogRollbackError) as ctx_u2:
                    install_pack("rollback-pack", "cursor", dest_dir=ws, catalog_url=cat_url, catalog_sha256=sha_s2)
                self.assertEqual(ctx_u2.exception.code, "catalog_downgrade_unsigned")

                # 13. Backward generated_at despite higher seq=3 (using +09:00 UTC conversion) fails closed
                _write_catalog_snapshot(3, gen_at="2026-12-26T10:30:00+09:00", signed_at="2026-12-26T03:00:00Z", seed=seed_new)
                # 10:30+09:00 == 01:30Z < 02:00Z!
                with self.assertRaises(CatalogRollbackError) as ctx_gen_back:
                    install_pack(
                        "rollback-pack", "cursor", dest_dir=ws, catalog_url=cat_url, catalog_pubkey=str(keyring_path)
                    )
                self.assertEqual(ctx_gen_back.exception.code, "catalog_rollback_detected")

                # 14. Workspace receipt floor: deleting catalog-state.json while receipt.json has seq=2 STILL blocks rollback to seq=1 & unsigned downgrade
                state_path.unlink()
                (out_dir / "catalog.json").write_bytes(raw_s1)
                (out_dir / "catalog.json.sig").write_text(json.dumps(sig_s1), encoding="utf-8")
                with self.assertRaises(CatalogRollbackError) as ctx_rcpt_rb:
                    install_pack(
                        "rollback-pack", "cursor", dest_dir=ws, catalog_url=cat_url, catalog_pubkey=str(keyring_path)
                    )
                self.assertEqual(ctx_rcpt_rb.exception.code, "catalog_rollback_detected")
                with self.assertRaises(CatalogRollbackError) as ctx_rcpt_uns:
                    install_pack("rollback-pack", "cursor", dest_dir=ws, catalog_url=cat_url)
                self.assertEqual(ctx_rcpt_uns.exception.code, "catalog_downgrade_unsigned")

                # Re-install seq=2 restores catalog-state.json; then `vericrate remove` leaves catalog-state.json intact!
                (out_dir / "catalog.json").write_bytes(raw_s2)
                (out_dir / "catalog.json.sig").write_text(json.dumps(sig_s2_rot), encoding="utf-8")
                install_pack("rollback-pack", "claude", dest_dir=ws, catalog_url=cat_url, catalog_pubkey=str(keyring_path))
                self.assertTrue(state_path.is_file())
                remove_pack("rollback-pack", "claude", dest_dir=ws)
                remove_pack("rollback-pack", "mcp", dest_dir=ws)
                self.assertFalse((ws / ".vericrate" / "receipt.json").exists())
                self.assertTrue(state_path.is_file(), "vericrate remove MUST leave .vericrate/catalog-state.json intact")

                # 15. Ephemeral CI --min-catalog-seq & --state-file across CLI list/info/catalog verify
                buf_list_fail = io.StringIO()
                with contextlib.redirect_stdout(buf_list_fail):
                    rc_lf = cli_main(
                        [
                            "list",
                            "--catalog-url",
                            cat_url,
                            "--catalog-pubkey",
                            str(keyring_path),
                            "--min-catalog-seq",
                            "5",
                            "--json",
                        ]
                    )
                self.assertEqual(rc_lf, 1)
                self.assertIn("min-catalog-seq", buf_list_fail.getvalue())

                buf_info_ok = io.StringIO()
                with contextlib.redirect_stdout(buf_info_ok):
                    rc_io = cli_main(
                        [
                            "info",
                            "rollback-pack",
                            "--catalog-url",
                            cat_url,
                            "--catalog-pubkey",
                            str(keyring_path),
                            "--min-catalog-seq",
                            "2",
                            "--state-file",
                            str(state_path),
                            "--json",
                        ]
                    )
                self.assertEqual(rc_io, 0, buf_info_ok.getvalue())

                # 16. Concurrent writer advancing catalog-state.json to seq=9 mid-write aborts seq=3 atomically!
                conc_state = t / "conc-state.json"
                record_catalog_state(
                    conc_state,
                    scope=scope_key,
                    catalog_sha256=sha_s2,
                    catalog_seq=2,
                    generated_at="2026-12-26T02:00:00Z",
                    signed_at="2026-12-26T02:05:00Z",
                    key_id=k_new["key_id"],
                    signature_verified=True,
                )
                from vericrate_cli import catalog_state as cs_mod

                orig_write_tmp = cs_mod._write_state_temp
                raced_once = False

                def racing_write_tmp(sp: Path, doc: dict[str, Any]) -> Path:
                    nonlocal raced_once
                    tmp_p = orig_write_tmp(sp, doc)
                    if not raced_once:
                        raced_once = True
                        # Simulate concurrent writer advancing disk state to seq=9 before our os.replace!
                        newer_scopes = {
                            scope_key: {
                                "last_seq": 9,
                                "last_catalog_sha256": "a" * 64,
                                "last_generated_at": "2026-12-26T09:00:00Z",
                                "last_signed_at": "2026-12-26T09:00:05Z",
                                "last_key_id": k_new["key_id"],
                                "last_signature_verified": True,
                                "updated_at": "2026-12-26T09:00:06Z",
                            }
                        }
                        sp.write_text(
                            json.dumps(
                                {
                                    "schema_version": "1.0",
                                    "state_type": "vericrate-catalog-state",
                                    "engine_version": "vericrate-cli/0.3.3",
                                    "updated_at": "2026-12-26T09:00:06Z",
                                    "scopes": newer_scopes,
                                    "state_sha256": compute_state_sha256(newer_scopes),
                                }
                            ),
                            encoding="utf-8",
                        )
                    return tmp_p

                with mock.patch.object(cs_mod, "_write_state_temp", side_effect=racing_write_tmp):
                    with self.assertRaises(CatalogRollbackError) as ctx_race:
                        record_catalog_state(
                            conc_state,
                            scope=scope_key,
                            catalog_sha256="b" * 64,
                            catalog_seq=3,
                            generated_at="2026-12-26T03:00:00Z",
                            signed_at="2026-12-26T03:00:05Z",
                            key_id=k_new["key_id"],
                            signature_verified=True,
                        )
                self.assertEqual(ctx_race.exception.code, "catalog_rollback_detected")
                final_scopes, _ = load_catalog_state(conc_state)
                self.assertEqual(final_scopes[scope_key]["last_seq"], 9)
            finally:
                srv.shutdown()
                srv.server_close()

    def test_anti_rollback_and_keyring_hardening_edge_cases(self) -> None:
        # 1. URL dot-segment, parent-segment, and double-slash paths normalize to canonical official scope
        for variant in (
            "https://vericrate.dev/./catalog.json",
            "https://vericrate.dev/a/../catalog.json",
            "https://vericrate.dev//catalog.json",
            "https://vericrate.pages.dev/./a/../catalog.json?v=2#frag",
        ):
            self.assertEqual(normalize_catalog_scope(variant), OFFICIAL_CANONICAL_SCOPE, variant)

        # 2. Single-key JSON with revoked/invalid status rejected by load_ed25519_public_key
        seed, pub = ed25519_generate_keypair()
        kid = compute_key_id(pub)
        pub_str = encode_public_key(pub)
        for bad_status in ("revoked", "unknown", 123):
            with self.assertRaises(ValueError):
                load_ed25519_public_key(
                    json.dumps({"algorithm": "ed25519", "key_id": kid, "public_key": pub_str, "status": bad_status})
                )

        # 3. Duplicate JSON keys rejected in keyring, catalog.json.sig, and catalog-state.json
        dup_kr = (
            '{"schema_version":"1.0","keyring_type":"vericrate-catalog-keyring-v1","keys":['
            f'{{"key_id":"{kid}","public_key":"{pub_str}","status":"revoked","status":"active"}}'
            "]}"
        )
        with self.assertRaises(ValueError) as ctx_dup_kr:
            load_ed25519_keyring(dup_kr)
        self.assertIn("duplicate json", str(ctx_dup_kr.exception).lower())

        # 4. Empty catalog_pubkey ("" or []) fails closed immediately BEFORE any network fetch
        fetch_called = False

        def _should_not_fetch(*_a: object, **_kw: object) -> tuple[bytes, str]:
            nonlocal fetch_called
            fetch_called = True
            return b"{}", "test"

        for empty_pub in ("", []):
            with self.assertRaises(ValueError) as ctx_empty:
                verify_catalog_bytes(
                    b'{"items": []}',
                    {"items": []},
                    origin="https://vericrate.dev/catalog.json",
                    catalog_pubkey=empty_pub,
                    fetch_bytes=_should_not_fetch,
                )
            self.assertIn("empty ed25519", str(ctx_empty.exception).lower())
        self.assertFalse(fetch_called)

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)

            # 5. Real filesystem path containing a comma is loaded as a path BEFORE comma-splitting
            comma_dir = t / "keys,v1"
            comma_dir.mkdir()
            comma_pub = comma_dir / "pub.json"
            comma_pub.write_text(json.dumps({"algorithm": "ed25519", "key_id": kid, "public_key": pub_str}), encoding="utf-8")
            kr_comma = load_ed25519_keyring(str(comma_pub))
            self.assertEqual(list(kr_comma.verifying_keys.keys()), [kid])

            # 6. Duplicate JSON key in catalog-state.json fails closed
            dup_state = t / "dup-state.json"
            dup_state.write_text(
                '{"schema_version":"1.0","state_type":"vericrate-catalog-state","scopes":{},"scopes":{},"state_sha256":"'
                + compute_state_sha256({})
                + '"}',
                encoding="utf-8",
            )
            with self.assertRaises(ValueError) as ctx_ds:
                load_catalog_state(dup_state)
            self.assertIn("duplicate json", str(ctx_ds.exception).lower())

            # 7. _guard_state_path rejects symlinked ancestor above an existing subdirectory (both base_dir=None & outside base_dir)
            ws_dummy = t / "ws-dummy"
            ws_dummy.mkdir()
            sym_anc = t / "sym-ancestor"
            sub_dir = sym_anc / "existing-sub"
            sub_dir.mkdir(parents=True)
            state_in_sym = sub_dir / "state.json"
            with mock.patch("vericrate_cli.catalog_state._is_link_or_junction", side_effect=lambda p: p == sym_anc):
                with self.assertRaises(ValueError):
                    _guard_state_path(state_in_sym, base_dir=ws_dummy)
                with self.assertRaises(ValueError):
                    _guard_state_path(state_in_sym, base_dir=None)

            # 8. Local source_root unsigned downgrade blocked for dist/public/catalog.json AND after deleting catalog.json
            priv_f, pub_f = t / "priv.json", t / "pub.json"
            generate_catalog_keypair_files(out_private=priv_f, out_public=pub_f)
            repo = t / "repo"
            (repo / "registry").mkdir(parents=True)
            _create_clean_pack_with_examples(repo / "packs", slug="local-guard-pack", gated=False)
            b_dist = build_catalog(
                repo,
                out_dir=repo / "dist" / "public",
                schema_path=ROOT / "schemas" / "verified-item.schema.json",
                signing_key=priv_f,
                catalog_seq=3,
            )
            self.assertTrue(b_dist["ok"])
            ws_dist = t / "ws-dist"
            ws_dist.mkdir()
            self.assertTrue(
                install_pack("local-guard-pack", "claude", dest_dir=ws_dist, source_root=repo, catalog_pubkey=str(pub_f))["ok"]
            )
            with self.assertRaises(CatalogRollbackError) as ctx_dist_u:
                install_pack("local-guard-pack", "claude", dest_dir=ws_dist, source_root=repo)
            self.assertEqual(ctx_dist_u.exception.code, "catalog_downgrade_unsigned")

            # Deleting catalog.json from out_dir still blocks unsigned local downgrade
            out_local = t / "out-local"
            shutil.copytree(repo / "packs" / "local-guard-pack", out_local / "packs" / "local-guard-pack")
            b_loc = build_catalog(
                repo,
                out_dir=out_local,
                schema_path=ROOT / "schemas" / "verified-item.schema.json",
                signing_key=priv_f,
                catalog_seq=4,
            )
            self.assertTrue(b_loc["ok"])
            ws_del = t / "ws-del"
            ws_del.mkdir()
            self.assertTrue(
                install_pack("local-guard-pack", "claude", dest_dir=ws_del, source_root=out_local, catalog_pubkey=str(pub_f))["ok"]
            )
            (out_local / "catalog.json").unlink()
            with self.assertRaises(CatalogRollbackError) as ctx_del_u:
                install_pack("local-guard-pack", "claude", dest_dir=ws_del, source_root=out_local)
            self.assertEqual(ctx_del_u.exception.code, "catalog_downgrade_unsigned")

            # 9. CLI empty `--catalog-pubkey ""` fails closed (exit code 1) instead of silently fetching unsigned
            ws_cli = t / "ws-cli"
            ws_cli.mkdir()
            buf_err = io.StringIO()
            with contextlib.redirect_stdout(buf_err), contextlib.redirect_stderr(buf_err):
                rc_empty = cli_main(
                    [
                        "add",
                        "local-guard-pack",
                        "--target",
                        "claude",
                        "--dest",
                        str(ws_cli),
                        "--source",
                        str(repo),
                        "--catalog-pubkey",
                        "",
                    ]
                )
            self.assertEqual(rc_empty, 1, buf_err.getvalue())
            self.assertFalse((ws_cli / ".claude").exists())

    def test_round1_audit_local_first_downgrade_url_scope_and_ancestor_symlinks(self) -> None:
        # 1. URL trailing-dot & percent-encoded scope normalization + control/backslash/empty-host rejection
        for variant in (
            "https://vericrate.dev./catalog.json",
            "https://vericrate.dev.../catalog.json",
            "https://vericrate.pages.dev./catalog.json",
            "https://vericrate.dev/%63atalog.json",
            "https://vericrate.pages.dev/%63%61talog.json",
            "https://vericrate.dev/%2e/a/%2e%2e/%63atalog.json",
            "https://vericrate.dev/%2fcatalog.json",
        ):
            self.assertEqual(normalize_catalog_scope(variant), OFFICIAL_CANONICAL_SCOPE, variant)

        for bad_url in (
            "https://./catalog.json",
            "https://.../catalog.json",
            "https://vericrate.dev/%00catalog.json",
            "https://vericrate.dev/%0acatalog.json",
            "https://vericrate.dev/%1fcatalog.json",
            "https://vericrate.dev/%7fcatalog.json",
            "https://vericrate.dev/%5ccatalog.json",
            "https://vericrate.dev/%ffcatalog.json",
        ):
            with self.assertRaises(ValueError, msg=f"Must reject {bad_url!r}"):
                normalize_catalog_scope(bad_url)

        # 2. CLI --catalog-state help parity across dest vs read-only commands & --scope on catalog verify
        parser = build_parser()
        sub_actions = [a for a in parser._actions if hasattr(a, "choices") and isinstance(a.choices, dict)]
        top_sub = sub_actions[0].choices
        add_help = top_sub["add"].format_help()
        verify_help = top_sub["verify"].format_help()
        list_help = top_sub["list"].format_help()
        info_help = top_sub["info"].format_help()
        cat_sub = [a for a in top_sub["catalog"]._actions if hasattr(a, "choices") and isinstance(a.choices, dict)][0].choices
        cat_verify_help = cat_sub["verify"].format_help()

        self.assertIn("<dest>/.vericrate/catalog-state.json", add_help)
        self.assertIn("<dest>/.vericrate/catalog-state.json", verify_help)
        self.assertNotIn("<dest>/.vericrate/catalog-state.json", list_help)
        self.assertIn("VERICRATE_CATALOG_STATE_PATH", list_help)
        self.assertNotIn("<dest>/.vericrate/catalog-state.json", info_help)
        self.assertIn("VERICRATE_CATALOG_STATE_PATH", info_help)
        self.assertIn("VERICRATE_CATALOG_STATE_PATH", cat_verify_help)
        self.assertIn("--scope", cat_verify_help)

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp)
            priv_f, pub_f = t / "priv.json", t / "pub.json"
            kinfo = generate_catalog_keypair_files(out_private=priv_f, out_public=pub_f)
            kid = kinfo["key_id"]

            # 3. Local-first install_pack(source_root=None) & _load_catalog_with_meta(source_root=None)
            #    MUST block signed -> unsigned downgrade to monorepo packs when OFFICIAL_CANONICAL_SCOPE is signed
            ws_official = t / "ws-official"
            ws_official.mkdir()
            official_state = ws_official / ".vericrate" / "catalog-state.json"
            record_catalog_state(
                official_state,
                scope=OFFICIAL_CANONICAL_SCOPE,
                catalog_sha256="a" * 64,
                catalog_seq=5,
                generated_at="2026-12-26T05:00:00Z",
                signed_at="2026-12-26T05:00:05Z",
                key_id=kid,
                signature_verified=True,
                base_dir=ws_official,
            )
            with self.assertRaises(CatalogRollbackError) as ctx_lf:
                install_pack("zero-error-financial-reconciler", "claude", dest_dir=ws_official)
            self.assertEqual(ctx_lf.exception.code, "catalog_downgrade_unsigned")
            self.assertFalse((ws_official / ".claude").exists())

            with self.assertRaises(CatalogRollbackError) as ctx_list_lf:
                list_catalog_items(catalog_state_path=official_state)
            self.assertEqual(ctx_list_lf.exception.code, "catalog_downgrade_unsigned")

            with self.assertRaises(CatalogRollbackError) as ctx_info_lf:
                get_item_info("zero-error-financial-reconciler", catalog_state_path=official_state)
            self.assertEqual(ctx_info_lf.exception.code, "catalog_downgrade_unsigned")

            # Also verify local repo scope in catalog-state blocks unsigned source_root=None install
            ws_repo_local = t / "ws-repo-local"
            ws_repo_local.mkdir()
            record_catalog_state(
                ws_repo_local / ".vericrate" / "catalog-state.json",
                scope=normalize_catalog_scope(ROOT / "dist" / "public" / "catalog.json"),
                catalog_sha256="b" * 64,
                catalog_seq=2,
                generated_at="2026-12-26T02:00:00Z",
                signed_at="2026-12-26T02:00:05Z",
                key_id=kid,
                signature_verified=True,
                base_dir=ws_repo_local,
            )
            with self.assertRaises(CatalogRollbackError) as ctx_rl:
                install_pack("zero-error-financial-reconciler", "claude", dest_dir=ws_repo_local)
            self.assertEqual(ctx_rl.exception.code, "catalog_downgrade_unsigned")

            # 4. Unsigned root catalog.json MUST NOT shadow previously signed dist/public/catalog.json,
            #    and deleting all catalog.json files MUST NOT bypass downgrade guard via _scan_local_manifests
            repo = t / "repo-shadow"
            (repo / "registry").mkdir(parents=True)
            _create_clean_pack_with_examples(repo / "packs", slug="shadow-pack", gated=False)
            b_dist = build_catalog(
                repo,
                out_dir=repo / "dist" / "public",
                schema_path=ROOT / "schemas" / "verified-item.schema.json",
                signing_key=priv_f,
                catalog_seq=5,
            )
            self.assertTrue(b_dist["ok"])
            ws_shadow = t / "ws-shadow"
            ws_shadow.mkdir()
            self.assertTrue(
                install_pack("shadow-pack", "claude", dest_dir=ws_shadow, source_root=repo, catalog_pubkey=str(pub_f))["ok"]
            )
            shadow_state = ws_shadow / ".vericrate" / "catalog-state.json"

            # Attacker drops an unsigned root catalog.json
            root_cat_bytes = (repo / "dist" / "public" / "catalog.json").read_bytes()
            (repo / "catalog.json").write_bytes(root_cat_bytes)
            root_cat_sha = hashlib.sha256(root_cat_bytes).hexdigest()
            with self.assertRaises(CatalogRollbackError) as ctx_sh_inst:
                install_pack("shadow-pack", "claude", dest_dir=ws_shadow, source_root=repo)
            self.assertEqual(ctx_sh_inst.exception.code, "catalog_downgrade_unsigned")
            with self.assertRaises(CatalogRollbackError) as ctx_sh_sha:
                install_pack("shadow-pack", "claude", dest_dir=ws_shadow, source_root=repo, catalog_sha256=root_cat_sha)
            self.assertEqual(ctx_sh_sha.exception.code, "catalog_downgrade_unsigned")
            with self.assertRaises(CatalogRollbackError) as ctx_sh_list:
                list_catalog_items(source_root=repo, catalog_state_path=shadow_state)
            self.assertEqual(ctx_sh_list.exception.code, "catalog_downgrade_unsigned")

            # Delete both root and dist catalog.json -> _scan_local_manifests fallback STILL fails closed
            (repo / "catalog.json").unlink()
            (repo / "dist" / "public" / "catalog.json").unlink()
            with self.assertRaises(CatalogRollbackError) as ctx_scan_list:
                list_catalog_items(source_root=repo, catalog_state_path=shadow_state)
            self.assertEqual(ctx_scan_list.exception.code, "catalog_downgrade_unsigned")

            # 5. CLI `catalog verify --scope` enforces anti-rollback against remote canonical scope
            scoped_dir = t / "scoped-cat"
            b_sc4 = build_catalog(
                repo,
                out_dir=scoped_dir,
                schema_path=ROOT / "schemas" / "verified-item.schema.json",
                signing_key=priv_f,
                catalog_seq=4,
            )
            self.assertTrue(b_sc4["ok"])
            buf_sc_fail = io.StringIO()
            with contextlib.redirect_stdout(buf_sc_fail):
                rc_sc_fail = cli_main(
                    [
                        "catalog",
                        "verify",
                        str(scoped_dir / "catalog.json"),
                        "--pubkey",
                        str(pub_f),
                        "--catalog-state",
                        str(official_state),
                        "--scope",
                        "https://vericrate.dev/catalog.json",
                        "--json",
                    ]
                )
            self.assertEqual(rc_sc_fail, 1)
            self.assertIn("rollback", buf_sc_fail.getvalue().lower())

            # Empty --scope rejected fail-closed
            buf_sc_empty = io.StringIO()
            with contextlib.redirect_stdout(buf_sc_empty):
                rc_sc_empty = cli_main(
                    [
                        "catalog",
                        "verify",
                        str(scoped_dir / "catalog.json"),
                        "--pubkey",
                        str(pub_f),
                        "--scope",
                        "   ",
                        "--json",
                    ]
                )
            self.assertEqual(rc_sc_empty, 1)

            b_sc6 = build_catalog(
                repo,
                out_dir=scoped_dir,
                schema_path=ROOT / "schemas" / "verified-item.schema.json",
                signing_key=priv_f,
                catalog_seq=6,
            )
            self.assertTrue(b_sc6["ok"])
            buf_sc_ok = io.StringIO()
            with contextlib.redirect_stdout(buf_sc_ok):
                rc_sc_ok = cli_main(
                    [
                        "catalog",
                        "verify",
                        str(scoped_dir / "catalog.json"),
                        "--pubkey",
                        str(pub_f),
                        "--catalog-state",
                        str(official_state),
                        "--scope",
                        "https://vericrate.pages.dev./%63atalog.json",
                        "--json",
                    ]
                )
            self.assertEqual(rc_sc_ok, 0, buf_sc_ok.getvalue())
            self.assertEqual(json.loads(buf_sc_ok.getvalue())["catalog_seq"], 6)

            # 6. Ancestor symlink guards across all key/keyring/signature/catalog file loaders in catalog_signing.py
            sym_anc = t / "sym-grandparent"
            nested = sym_anc / "nested"
            nested.mkdir(parents=True)
            shutil.copy2(pub_f, nested / "pub.json")
            shutil.copy2(priv_f, nested / "priv.json")
            shutil.copy2(scoped_dir / "catalog.json", nested / "catalog.json")
            shutil.copy2(scoped_dir / "catalog.json.sig", nested / "catalog.json.sig")
            with mock.patch("vericrate_cli.catalog_signing._is_link_or_junction", side_effect=lambda p: p == sym_anc):
                for call_label, fn in (
                    ("pub_path", lambda: load_ed25519_public_key(nested / "pub.json")),
                    ("pub_str", lambda: load_ed25519_public_key(str(nested / "pub.json"))),
                    ("priv_path", lambda: load_ed25519_private_seed(nested / "priv.json")),
                    ("priv_str", lambda: load_ed25519_private_seed(str(nested / "priv.json"))),
                    ("kr_path", lambda: load_ed25519_keyring(nested / "pub.json")),
                    ("kr_str", lambda: load_ed25519_keyring(str(nested / "pub.json"))),
                    ("sign_cat_anc", lambda: sign_catalog_file(nested / "catalog.json", priv_f)),
                    ("verify_cat_anc", lambda: verify_catalog_file(nested / "catalog.json", pubkey=pub_f)),
                    ("keygen_anc", lambda: generate_catalog_keypair_files(out_private=nested / "out.priv.json")),
                    (
                        "sig_doc_anc",
                        lambda: load_signature_doc(
                            origin="local",
                            catalog_sig_url=str(nested / "catalog.json.sig"),
                            local_catalog_path=None,
                            timeout=5,
                        ),
                    ),
                ):
                    with self.assertRaises(ValueError, msg=f"{call_label} must reject symlinked ancestor"):
                        fn()

            # 7. Legacy unsequenced state (last_seq=None -> new_seq=None):
            #    reject empty generated_at when prior generated_at is non-empty, and skip redundant disk rewrite on identical re-verify
            unseq_state = t / "unseq-state.json"
            unseq_scope = "https://example.test/catalog.json"
            unseq_sha = "c" * 64
            record_catalog_state(
                unseq_state,
                scope=unseq_scope,
                catalog_sha256=unseq_sha,
                catalog_seq=None,
                generated_at="2026-12-26T02:00:00Z",
                signed_at="2026-12-26T02:00:05Z",
                key_id=kid,
                signature_verified=True,
            )
            with self.assertRaises(CatalogRollbackError) as ctx_empty_gen:
                check_catalog_rollback(
                    scope=unseq_scope,
                    catalog_sha256=unseq_sha,
                    catalog_seq=None,
                    generated_at="",
                    signed_at="2026-12-26T02:05:00Z",
                    key_id=kid,
                    signature_verified=True,
                    state_path=unseq_state,
                )
            self.assertEqual(ctx_empty_gen.exception.code, "catalog_rollback_detected")

            same_decision = check_catalog_rollback(
                scope=unseq_scope,
                catalog_sha256=unseq_sha,
                catalog_seq=None,
                generated_at="2026-12-26T02:00:00Z",
                signed_at="2026-12-26T02:00:05Z",
                key_id=kid,
                signature_verified=True,
                state_path=unseq_state,
            )
            self.assertFalse(same_decision["needs_update"])

            from vericrate_cli import catalog_state as cs_mod

            with mock.patch.object(cs_mod, "_write_state_temp", side_effect=AssertionError("redundant rewrite!")) as spy_wr:
                record_catalog_state(
                    unseq_state,
                    scope=unseq_scope,
                    catalog_sha256=unseq_sha,
                    catalog_seq=None,
                    generated_at="2026-12-26T02:00:00Z",
                    signed_at="2026-12-26T02:00:05Z",
                    key_id=kid,
                    signature_verified=True,
                )
            self.assertEqual(spy_wr.call_count, 0)

            # Mutated unsequenced catalog with non-decreasing timestamps DOES update state
            new_unseq_sha = "d" * 64
            record_catalog_state(
                unseq_state,
                scope=unseq_scope,
                catalog_sha256=new_unseq_sha,
                catalog_seq=None,
                generated_at="2026-12-26T03:00:00Z",
                signed_at="2026-12-26T03:00:05Z",
                key_id=kid,
                signature_verified=True,
            )
            updated_scopes, _ = load_catalog_state(unseq_state)
            self.assertEqual(updated_scopes[unseq_scope]["last_catalog_sha256"], new_unseq_sha)

    def test_round2_hardening_source_isolation_real_junctions_and_url_control_chars(self) -> None:
        # 1. Raw ASCII control chars (\n, \r, \t, \x00) in URLs fail closed BEFORE urlparse strips them
        for bad_raw in (
            "https://vericrate.dev/cat\nalog.json",
            "https://vericrate.dev/cat\ralog.json",
            "https://vericrate.dev/cat\talog.json",
            "https://vericrate.dev/cat\x00alog.json",
            "https://vericrate.dev/catalog.json\x7f",
        ):
            with self.assertRaises(ValueError, msg=f"Must reject raw control char in {bad_raw!r}"):
                normalize_catalog_scope(bad_raw)

        with tempfile.TemporaryDirectory() as tmp:
            t = Path(tmp).resolve()
            priv_f, pub_f = t / "priv.json", t / "pub.json"
            kinfo = generate_catalog_keypair_files(out_private=priv_f, out_public=pub_f)
            kid = kinfo["key_id"]
            _, raw_pub = ed25519_generate_keypair()
            raw_b64 = base64.b64encode(raw_pub).decode("ascii")

            # 2. Explicit --source <empty_dir> MUST NOT fall back to Path(__file__) monorepo packs
            empty_src = t / "empty-src"
            empty_src.mkdir()
            ws_empty = t / "ws-empty"
            ws_empty.mkdir()
            record_catalog_state(
                ws_empty / ".vericrate" / "catalog-state.json",
                scope=OFFICIAL_CANONICAL_SCOPE,
                catalog_sha256="a" * 64,
                catalog_seq=5,
                generated_at="2026-12-26T05:00:00Z",
                signed_at="2026-12-26T05:00:05Z",
                key_id=kid,
                signature_verified=True,
                base_dir=ws_empty,
            )
            with self.assertRaises(FileNotFoundError):
                install_pack("zero-error-financial-reconciler", "claude", dest_dir=ws_empty, source_root=empty_src)
            self.assertFalse((ws_empty / ".claude").exists())

            # 3. Subdirectory --source <repo>/packs MUST NOT bypass signed <repo>/dist/public/catalog.json scope
            repo = t / "repo-sub"
            (repo / "registry").mkdir(parents=True)
            _create_clean_pack_with_examples(repo / "packs", slug="subdir-guard-pack", gated=False)
            b_sub = build_catalog(
                repo,
                out_dir=repo / "dist" / "public",
                schema_path=ROOT / "schemas" / "verified-item.schema.json",
                signing_key=priv_f,
                catalog_seq=3,
            )
            self.assertTrue(b_sub["ok"])
            ws_sub = t / "ws-sub"
            ws_sub.mkdir()
            self.assertTrue(
                install_pack("subdir-guard-pack", "claude", dest_dir=ws_sub, source_root=repo, catalog_pubkey=str(pub_f))["ok"]
            )
            with self.assertRaises(CatalogRollbackError) as ctx_sub:
                install_pack("subdir-guard-pack", "claude", dest_dir=ws_sub, source_root=repo / "packs")
            self.assertEqual(ctx_sub.exception.code, "catalog_downgrade_unsigned")

            # 4. verify_catalog_file validates invalid --scope fail-closed even without state_path / min_catalog_seq
            cat_file = repo / "dist" / "public" / "catalog.json"
            with self.assertRaises(ValueError):
                verify_catalog_file(cat_file, pubkey=pub_f, scope="https://vericrate.dev/%00/catalog.json")

            # 5. Real OS directory junction (Windows mklink /J) or POSIX symlink (os.symlink) end-to-end checks
            def _make_dir_link(link_path: Path, target_dir: Path) -> None:
                if os.name == "nt":
                    subprocess.run(
                        ["cmd", "/c", "mklink", "/J", str(link_path), str(target_dir)],
                        check=True,
                        capture_output=True,
                    )
                else:
                    os.symlink(target_dir, link_path, target_is_directory=True)

            def _remove_dir_link(link_path: Path) -> None:
                if not link_path.exists() and not link_path.is_symlink():
                    return
                if os.name == "nt":
                    os.rmdir(link_path)
                else:
                    link_path.unlink()

            real_target = t / "real-target"
            (real_target / "ws").mkdir(parents=True)
            shutil.copy2(pub_f, real_target / "ws" / "pub.json")
            ext_dist = t / "ext-dist"
            (ext_dist / "public").mkdir(parents=True)
            (ext_dist / "public" / "catalog.json").write_text(
                json.dumps({"schema_version": "1.0", "items": []}), encoding="utf-8"
            )
            src_junc = t / "src-with-link"
            src_junc.mkdir()

            dir_link = t / "dir-link"
            dist_link = src_junc / "dist"
            _make_dir_link(dir_link, real_target)
            _make_dir_link(dist_link, ext_dist)
            old_cwd = os.getcwd()
            try:
                # 5a. Cross-platform relative symlink/junction traversal MUST be rejected on both POSIX and Windows
                os.chdir(t)
                with self.assertRaises(ValueError):
                    load_ed25519_public_key(Path("dir-link/ws/pub.json"))
                with self.assertRaises(ValueError):
                    load_ed25519_public_key("dir-link/ws/pub.json")

                # When OS getcwd retains logical junction components (Windows NTFS junctions),
                # relative file paths inside a child of that junction MUST also be rejected.
                os.chdir(dir_link / "ws")
                if dir_link.name in Path.cwd().parts:
                    with self.assertRaises(ValueError):
                        load_ed25519_public_key(Path("pub.json"))
                    with self.assertRaises(ValueError):
                        load_ed25519_public_key("pub.json")

                # 5b. Inline raw base64 key string MUST still succeed when CWD is inside a symlink/junction
                os.chdir(dir_link)
                self.assertEqual(load_ed25519_public_key(raw_b64), raw_pub)

                # 5c. _guard_state_path rejects base_dir whose ancestor is a real symlink/junction
                os.chdir(old_cwd)
                ws_under_link = dir_link / "ws"
                st_under_link = resolve_catalog_state_path(dest_dir=ws_under_link)
                assert st_under_link is not None
                with self.assertRaises(CatalogStateError) as ctx_base_link:
                    _guard_state_path(st_under_link, base_dir=ws_under_link)
                self.assertEqual(ctx_base_link.exception.code, "symlink_detected")

                # 5d. Intermediate symlink/junction (`source_root/dist`) rejected before reading catalog.json
                with self.assertRaises(ValueError):
                    list_catalog_items(source_root=src_junc)
            finally:
                os.chdir(old_cwd)
                _remove_dir_link(dist_link)
                _remove_dir_link(dir_link)


if __name__ == "__main__":
    unittest.main()
