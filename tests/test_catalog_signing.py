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
    load_ed25519_private_seed,
    load_ed25519_public_key,
    sign_catalog_bytes,
    sign_catalog_file,
    verify_catalog_file,
    verify_catalog_sha256_pin,
    verify_catalog_signature,
)
from vericrate_cli.cli import main as cli_main
from vericrate_cli.installer import get_item_info, install_pack, list_catalog_items, load_catalog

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


if __name__ == "__main__":
    unittest.main()
