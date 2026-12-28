"""Unit tests for VerifiedItem v1 JSON Schema validator and minimal YAML parser."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "cli"))

from vericrate_cli.schema_validator import validate_verified_item
from vericrate_cli.yaml_lite import parse_yaml_lite


def sample_valid_pack_manifest() -> dict:
    return {
        "schema_version": "1.0",
        "id": "demo-safety-pack",
        "kind": "pack",
        "track": "technical-verification",
        "title": "Demo Safety Pack",
        "summary": "A deterministic test pack demonstrating VeriCrate Tier 0 and Tier 1 checks.",
        "languages": ["en", "de"],
        "version": "1.0.0",
        "author": {
            "name": "Yoon-Jong Lee",
            "handle": "kpcpark",
            "orcid": "0009-0003-8085-8815",
            "url": "https://github.com/kpcpark",
        },
        "license": "MIT",
        "bundle_sha256": "a" * 64,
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
            "verified_at": "2026-12-22T00:00:00Z",
            "engine_version": "vericrate-cli/0.1.0",
            "checks": {
                "safety_gate": "pass",
                "schema_valid": "pass",
                "verifier_tests": "pass",
            },
            "metrics": {"test_passed": 2, "test_failed": 0},
        },
        "public_spec": {
            "problem": "Prevents unverified outputs by enforcing deterministic validation.",
            "failure_modes_prevented": ["Silent schema drift in agent deliverables"],
            "install_command": "vericrate add demo-safety-pack --target claude",
        },
        "payload": {
            "gated": False,
            "entrypoint": "SKILL.md",
            "files": ["SKILL.md", "verify.py"],
        },
        "tags": ["verification", "safety-gate"],
    }


class TestSchemaAndYaml(unittest.TestCase):
    def test_valid_manifest_passes_schema(self) -> None:
        errors = validate_verified_item(sample_valid_pack_manifest())
        self.assertEqual(errors, [])

    def test_bcp47_language_tags_validation(self) -> None:
        valid_tags = [
            "en",
            "de",
            "pt-BR",
            "zh-Hans",
            "zh-Hant",
            "zh-Hans-CN",
            "es-419",
            "sr-Cyrl",
            "fil",
            "yue",
        ]
        manifest = sample_valid_pack_manifest()
        manifest["languages"] = valid_tags
        self.assertEqual(validate_verified_item(manifest), [])

        invalid_tags = ["EN", "english", "en_US", "en-us", "zh-hans", "123", "en-", "e"]
        for bad_tag in invalid_tags:
            bad = sample_valid_pack_manifest()
            bad["languages"] = [bad_tag]
            errs = validate_verified_item(bad)
            self.assertTrue(
                any("$.languages[0]" in e for e in errs),
                f"Expected schema rejection for invalid BCP-47 tag {bad_tag!r}, got {errs}",
            )

    def test_rejects_additional_property_and_bad_formats(self) -> None:
        bad = sample_valid_pack_manifest()
        bad["unexpected_field"] = True
        bad["id"] = "Bad_Slug!"
        bad["version"] = "v1.0.0"
        bad["author"]["orcid"] = "https://orcid.org/0009-0003-8085-8815"
        bad["languages"] = ["en", "en"]
        errors = validate_verified_item(bad)
        joined = "\n".join(errors)
        self.assertIn("unexpected additional property 'unexpected_field'", joined)
        self.assertIn("$.id", joined)
        self.assertIn("$.version", joined)
        self.assertIn("$.author.orcid", joined)
        self.assertIn("uniqueItems", joined)

    def test_yaml_lite_parses_nested_structures(self) -> None:
        sample = """
        # Palomar formalization manifest
        id: demo-theorem
        title: "Demo Theorem: Exact Bound"
        relationship: exact
        metrics:
          lines: 420
          ratio: 1.5
          clean: true
        tags:
          - lean4
          - algebra
        notes: |
          Line one
          Line two
        """
        parsed = parse_yaml_lite(sample)
        self.assertEqual(parsed["id"], "demo-theorem")
        self.assertEqual(parsed["title"], "Demo Theorem: Exact Bound")
        self.assertEqual(parsed["relationship"], "exact")
        self.assertEqual(parsed["metrics"]["lines"], 420)
        self.assertEqual(parsed["metrics"]["ratio"], 1.5)
        self.assertIs(parsed["metrics"]["clean"], True)
        self.assertEqual(parsed["tags"], ["lean4", "algebra"])
        self.assertEqual(parsed["notes"], "Line one\nLine two")

    def test_bundled_cli_schema_matches_root_schema(self) -> None:
        root_schema = (ROOT / "schemas" / "verified-item.schema.json").read_bytes()
        bundled_schema = (
            ROOT / "packages" / "cli" / "vericrate_cli" / "schemas" / "verified-item.schema.json"
        ).read_bytes()
        self.assertEqual(bundled_schema, root_schema)

    def test_oidc_anchor_schema_validation_and_integrity_invariants(self) -> None:
        import copy
        from vericrate_cli.hashing import compute_record_sha256
        from vericrate_cli.registry_record import (
            ERR_INVALID_OIDC_ANCHOR,
            seal_registry_record,
            validate_registry_record_integrity,
        )

        def _base_registry_record(*, oidc_attested: bool = True) -> dict:
            rec = {
                "schema_version": "1.0",
                "id": "demo-oidc-spec",
                "kind": "registry",
                "track": "formal-spec",
                "title": "Demo OIDC Anchored Formal Spec",
                "summary": "A test Lean 4 formalization record verifying optional OIDC anchor invariants.",
                "languages": ["en"],
                "version": "1.0.0",
                "author": {"name": "Yoon-Jong Lee", "handle": "kpcpark"},
                "license": "MIT",
                "repository": {
                    "url": "https://github.com/KPCPark/Demo-Lean-Spec",
                    "commit_sha": "a" * 40,
                },
                "bundle_sha256": "1" * 64,
                "pricing": {"mode": "free", "price_usd": 0},
                "permissions": {
                    "network": "none",
                    "shell": "none",
                    "filesystem": "read-only",
                    "secrets_access": False,
                },
                "targets": ["lean4", "mcp"],
                "verification": {
                    "tier_reached": 2,
                    "verified_at": "2026-12-27T00:00:00Z",
                    "engine_version": "vericrate-cli/0.3.3",
                    "toolchain": "leanprover/lean4:v4.36.0",
                    "toolchain_sha256": "b" * 64,
                    "bound_receipt_digest_sha256": "c" * 64,
                    "signer_workflow": "kpcpark/demo-lean-spec/.github/workflows/tier2-oidc.yml",
                    "attestation_url": "https://github.com/kpcpark/demo-lean-spec/attestations/987654321",
                    "checks": {
                        "safety_gate": "pass",
                        "schema_valid": "pass",
                        "kernel_check": "pass",
                        "oidc_attested": oidc_attested,
                    },
                },
                "public_spec": {
                    "problem": "Ensures third-party trustless re-verification of Tier 2 Lean 4 OIDC receipts.",
                    "failure_modes_prevented": ["Tampered OIDC provenance metadata"],
                    "install_command": "uvx vericrate check lean-kernel .",
                },
                "payload": {"gated": False, "entrypoint": "lakefile.toml"},
                "tags": ["lean4", "oidc"],
            }
            return rec

        # 1. Valid complete 4-tuple OIDC anchor (case-insensitive owner/repo match) seals & validates cleanly
        rec_ok = _base_registry_record(oidc_attested=True)
        sealed, sha1 = seal_registry_record(rec_ok)
        self.assertEqual(validate_verified_item(sealed), [])
        self.assertEqual(validate_registry_record_integrity(sealed, check_schema=True, check_hash=True), [])

        # Tampering with any OIDC anchor changes canonical bundle_sha256 (hashing.py includes verification anchors)
        tampered = copy.deepcopy(sealed)
        tampered["verification"]["attestation_url"] = "https://github.com/kpcpark/demo-lean-spec/attestations/987654322"
        self.assertNotEqual(compute_record_sha256(tampered), sha1)

        # 2. Local Tier 2 pinning: oidc_attested=False allows toolchain_sha256 + bound_receipt_digest_sha256 without URL/workflow
        rec_local = _base_registry_record(oidc_attested=False)
        del rec_local["verification"]["signer_workflow"]
        del rec_local["verification"]["attestation_url"]
        sealed_local, _ = seal_registry_record(rec_local)
        self.assertEqual(validate_registry_record_integrity(sealed_local, check_schema=True, check_hash=True), [])

        # 3. Fail-closed rejections
        def _assert_oidc_err(mutator) -> None:
            bad = copy.deepcopy(sealed)
            mutator(bad)
            bad["bundle_sha256"] = compute_record_sha256(bad)
            errs = validate_registry_record_integrity(bad, check_schema=True, check_hash=True)
            self.assertIn(ERR_INVALID_OIDC_ANCHOR, {e["code"] for e in errs}, f"Expected invalid_oidc_anchor, got {errs}")

        _assert_oidc_err(lambda r: r["verification"].__setitem__("toolchain_sha256", "0" * 64))
        _assert_oidc_err(lambda r: r["verification"].__setitem__("bound_receipt_digest_sha256", "0" * 64))
        # bound_receipt_digest_sha256 == bundle_sha256 must fail closed
        bad_self = copy.deepcopy(sealed)
        bad_self["verification"]["bound_receipt_digest_sha256"] = bad_self["bundle_sha256"]
        self.assertIn(
            ERR_INVALID_OIDC_ANCHOR,
            {e["code"] for e in validate_registry_record_integrity(bad_self, check_schema=True, check_hash=False)},
        )
        # oidc_attested=False disallows attestation_url / signer_workflow
        _assert_oidc_err(lambda r: r["verification"]["checks"].__setitem__("oidc_attested", False))
        # Incomplete 4-tuple rejected when attestation_url or signer_workflow is present
        _assert_oidc_err(lambda r: r["verification"].pop("signer_workflow"))
        _assert_oidc_err(lambda r: r["verification"].pop("attestation_url"))
        _assert_oidc_err(lambda r: r["verification"].pop("toolchain_sha256"))
        _assert_oidc_err(lambda r: r["verification"].pop("bound_receipt_digest_sha256"))
        # Cross-repo mismatch rejected
        _assert_oidc_err(lambda r: r["verification"].__setitem__("attestation_url", "https://github.com/other/repo/attestations/99"))
        _assert_oidc_err(lambda r: r["verification"].__setitem__("signer_workflow", "other/repo/.github/workflows/ci.yml"))
        _assert_oidc_err(lambda r: r["repository"].__setitem__("url", "https://gitlab.com/kpcpark/demo-lean-spec"))
        # Traversal ".." and invalid GitHub owner (trailing '-' or '--') rejected
        _assert_oidc_err(lambda r: r["verification"].__setitem__("signer_workflow", "kpcpark/demo..spec/.github/workflows/ci.yml"))
        _assert_oidc_err(lambda r: r["verification"].__setitem__("attestation_url", "https://github.com/kpcpark-/demo-lean-spec/attestations/12"))
        _assert_oidc_err(lambda r: r["verification"].__setitem__("signer_workflow", "kpc--park/demo-lean-spec/.github/workflows/ci.yml"))
        # Leading zero attestation ID rejected by schema & integrity
        _assert_oidc_err(lambda r: r["verification"].__setitem__("attestation_url", "https://github.com/kpcpark/demo-lean-spec/attestations/0123"))

    def test_catalog_builder_receipt_projects_oidc_anchors_and_omits_on_legacy_records(self) -> None:
        import json
        import tempfile
        from vericrate_cli.catalog_builder import build_catalog
        from vericrate_cli.registry_record import OIDC_ANCHOR_FIELDS, write_registry_record_file

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "repo"
            (root / "registry").mkdir(parents=True)
            out_dir = Path(tmp) / "out"

            def _make_reg(slug: str, with_oidc: bool) -> dict:
                ver: dict = {
                    "tier_reached": 2,
                    "verified_at": "2026-12-27T00:00:00Z",
                    "engine_version": "vericrate-cli/0.3.3",
                    "toolchain": "leanprover/lean4:v4.36.0",
                    "checks": {
                        "safety_gate": "pass",
                        "schema_valid": "pass",
                        "kernel_check": "pass",
                        "oidc_attested": with_oidc,
                    },
                }
                if with_oidc:
                    ver.update(
                        {
                            "toolchain_sha256": "d" * 64,
                            "bound_receipt_digest_sha256": "e" * 64,
                            "signer_workflow": f"kpcpark/{slug}/.github/workflows/tier2.yml",
                            "attestation_url": f"https://github.com/kpcpark/{slug}/attestations/424242",
                        }
                    )
                return {
                    "schema_version": "1.0",
                    "id": slug,
                    "kind": "registry",
                    "track": "formal-spec",
                    "title": f"Spec {slug}",
                    "summary": "Deterministic test record for verifying receipt OIDC anchor projection.",
                    "languages": ["en"],
                    "version": "1.0.0",
                    "author": {"name": "Yoon-Jong Lee", "handle": "kpcpark"},
                    "license": "MIT",
                    "repository": {
                        "url": f"https://github.com/kpcpark/{slug}",
                        "commit_sha": "f" * 40,
                    },
                    "bundle_sha256": "1" * 64,
                    "pricing": {"mode": "free", "price_usd": 0},
                    "permissions": {
                        "network": "none",
                        "shell": "none",
                        "filesystem": "read-only",
                        "secrets_access": False,
                    },
                    "targets": ["lean4", "mcp"],
                    "verification": ver,
                    "public_spec": {
                        "problem": "Tests conditional OIDC anchor projection in generated static receipts.",
                        "failure_modes_prevented": ["Breaking backward compatibility for legacy receipts"],
                        "install_command": "uvx vericrate check lean-kernel .",
                    },
                    "payload": {"gated": False, "entrypoint": "lakefile.toml"},
                    "tags": ["lean4"],
                }

            write_registry_record_file(root / "registry" / "legacy-spec.json", _make_reg("legacy-spec", False))
            write_registry_record_file(root / "registry" / "oidc-spec.json", _make_reg("oidc-spec", True))

            res = build_catalog(root, out_dir=out_dir)
            self.assertTrue(res["ok"], res)

            legacy_receipt = json.loads((out_dir / "receipts" / "legacy-spec.json").read_text(encoding="utf-8"))
            for key in OIDC_ANCHOR_FIELDS:
                self.assertNotIn(key, legacy_receipt, f"Legacy receipt must omit undeclared OIDC anchor {key!r}")
                self.assertNotIn(key, legacy_receipt["verification"])

            oidc_receipt = json.loads((out_dir / "receipts" / "oidc-spec.json").read_text(encoding="utf-8"))
            self.assertEqual(oidc_receipt["toolchain_sha256"], "d" * 64)
            self.assertEqual(oidc_receipt["bound_receipt_digest_sha256"], "e" * 64)
            self.assertEqual(oidc_receipt["signer_workflow"], "kpcpark/oidc-spec/.github/workflows/tier2.yml")
            self.assertEqual(oidc_receipt["attestation_url"], "https://github.com/kpcpark/oidc-spec/attestations/424242")
            for key in OIDC_ANCHOR_FIELDS:
                self.assertEqual(oidc_receipt["verification"][key], oidc_receipt[key])

    def test_oidc_anchor_trailing_newline_and_repo_url_edge_cases(self) -> None:
        import copy
        from vericrate_cli.hashing import compute_record_sha256
        from vericrate_cli.registry_record import (
            ERR_INVALID_OIDC_ANCHOR,
            RegistryRecordError,
            seal_registry_record,
            validate_registry_record_integrity,
        )

        base = {
            "schema_version": "1.0",
            "id": "demo-oidc-edge",
            "kind": "registry",
            "track": "formal-spec",
            "title": "Demo OIDC Edge Spec",
            "summary": "Tests trailing-newline schema rejection and GitHub URL normalization edge cases.",
            "languages": ["en"],
            "version": "1.0.0",
            "author": {"name": "Yoon-Jong Lee", "handle": "kpcpark"},
            "license": "MIT",
            "repository": {
                "url": "https://github.com/KPCPark/Demo-Edge.git",
                "commit_sha": "a" * 40,
            },
            "bundle_sha256": "1" * 64,
            "pricing": {"mode": "free", "price_usd": 0},
            "permissions": {
                "network": "none",
                "shell": "none",
                "filesystem": "read-only",
                "secrets_access": False,
            },
            "targets": ["lean4", "mcp"],
            "verification": {
                "tier_reached": 2,
                "verified_at": "2026-12-27T00:00:00Z",
                "engine_version": "vericrate-cli/0.3.3",
                "toolchain": "leanprover/lean4:v4.36.0",
                "toolchain_sha256": "b" * 64,
                "bound_receipt_digest_sha256": "c" * 64,
                "signer_workflow": "kpcpark/demo-edge/.github/workflows/tier2.yml",
                "attestation_url": "https://github.com/kpcpark/demo-edge/attestations/12345",
                "checks": {
                    "safety_gate": "pass",
                    "schema_valid": "pass",
                    "kernel_check": "pass",
                    "oidc_attested": True,
                },
            },
            "public_spec": {
                "problem": "Tests schema trailing-newline defense and GitHub URL edge cases.",
                "failure_modes_prevented": ["Trailing newline regex bypass"],
                "install_command": "uvx vericrate check lean-kernel .",
            },
            "payload": {"gated": False, "entrypoint": "lakefile.toml"},
            "tags": ["lean4"],
        }

        # 1. `.git` suffix and `:443` port on repository.url normalize cleanly and match OIDC anchors
        sealed_git, _ = seal_registry_record(base)
        self.assertEqual(validate_registry_record_integrity(sealed_git, check_schema=True, check_hash=True), [])

        rec_443 = copy.deepcopy(base)
        rec_443["repository"]["url"] = "https://github.com:443/KPCPark/Demo-Edge/"
        sealed_443, _ = seal_registry_record(rec_443)
        self.assertEqual(validate_registry_record_integrity(sealed_443, check_schema=True, check_hash=True), [])

        # 2. Trailing newline `\n` rejected by standalone JSON Schema validator on all 4 OIDC anchor fields
        for field in ("toolchain_sha256", "bound_receipt_digest_sha256", "signer_workflow", "attestation_url"):
            bad_nl = copy.deepcopy(sealed_git)
            bad_nl["verification"][field] = bad_nl["verification"][field] + "\n"
            schema_errs = validate_verified_item(bad_nl)
            self.assertTrue(
                any(field in err for err in schema_errs),
                f"validate_verified_item must reject trailing newline on {field!r}, got {schema_errs}",
            )

        # 3. Non-443 port, 3-segment GitHub URL, and `.git` inside signer_workflow rejected
        for bad_mut in (
            lambda r: r["repository"].__setitem__("url", "https://github.com:8443/kpcpark/demo-edge"),
            lambda r: r["repository"].__setitem__("url", "https://github.com/kpcpark/demo-edge/tree"),
            lambda r: r["verification"].__setitem__("signer_workflow", "kpcpark/demo-edge.git/.github/workflows/tier2.yml"),
        ):
            bad = copy.deepcopy(sealed_git)
            bad_mut(bad)
            bad["bundle_sha256"] = compute_record_sha256(bad)
            errs = validate_registry_record_integrity(bad, check_schema=True, check_hash=True)
            self.assertIn(ERR_INVALID_OIDC_ANCHOR, {e["code"] for e in errs}, errs)

        # 4. seal_registry_record refuses to seal records with invalid OIDC anchors
        bad_seal = copy.deepcopy(base)
        bad_seal["verification"]["checks"]["oidc_attested"] = False
        with self.assertRaises(RegistryRecordError) as ctx:
            seal_registry_record(bad_seal)
        self.assertIn(ERR_INVALID_OIDC_ANCHOR, {f["code"] for f in ctx.exception.findings})

        # 5. Tier 1 / bool tier_reached / non-pass kernel_check rejected when attestation_url, signer_workflow, or bound_receipt_digest_sha256 present
        for bad_tier_mut in (
            lambda r: r["verification"].__setitem__("tier_reached", 1),
            lambda r: r["verification"].__setitem__("tier_reached", True),
            lambda r: r["verification"]["checks"].__setitem__("kernel_check", "fail"),
            lambda r: r["verification"]["checks"].__setitem__("kernel_check", "not_applicable"),
            lambda r: r["verification"]["checks"].pop("kernel_check", None),
        ):
            bad_t = copy.deepcopy(sealed_git)
            bad_tier_mut(bad_t)
            bad_t["bundle_sha256"] = compute_record_sha256(bad_t)
            errs_t = validate_registry_record_integrity(bad_t, check_schema=True, check_hash=True)
            self.assertIn(ERR_INVALID_OIDC_ANCHOR, {e["code"] for e in errs_t}, errs_t)

        # 6. Local bound_receipt_digest_sha256 (without OIDC URL/workflow) ALSO requires Tier 2 + kernel_check=='pass' + toolchain_sha256
        local_bound = copy.deepcopy(sealed_git)
        local_bound["verification"].pop("signer_workflow")
        local_bound["verification"].pop("attestation_url")
        local_bound["verification"]["checks"]["oidc_attested"] = False
        for bad_bound_mut in (
            lambda r: r["verification"].__setitem__("tier_reached", 1),
            lambda r: r["verification"]["checks"].__setitem__("kernel_check", "not_applicable"),
            lambda r: r["verification"].pop("toolchain_sha256"),
        ):
            bad_b = copy.deepcopy(local_bound)
            bad_bound_mut(bad_b)
            bad_b["bundle_sha256"] = compute_record_sha256(bad_b)
            errs_b = validate_registry_record_integrity(bad_b, check_schema=True, check_hash=True)
            self.assertIn(ERR_INVALID_OIDC_ANCHOR, {e["code"] for e in errs_b}, errs_b)

    def test_schema_pattern_normalization_non_trailing_anchors_and_char_classes(self) -> None:
        from vericrate_cli.schema_validator import _normalize_schema_pattern, validate_against_schema

        self.assertEqual(_normalize_schema_pattern(r"\$"), r"\$")
        self.assertEqual(_normalize_schema_pattern(r"\\$"), r"\\\Z")
        self.assertEqual(_normalize_schema_pattern(r"[$]"), r"[$]")
        self.assertEqual(_normalize_schema_pattern(r"[]$]$"), r"[]$]\Z")
        self.assertEqual(_normalize_schema_pattern(r"[^]$]$"), r"[^]$]\Z")
        self.assertEqual(_normalize_schema_pattern(r"[^^]$"), r"[^^]\Z")
        self.assertEqual(_normalize_schema_pattern(r"[\]]$"), r"[\]]\Z")
        self.assertEqual(_normalize_schema_pattern(r"^a$|^b$"), r"^a\Z|^b\Z")
        self.assertEqual(_normalize_schema_pattern(r"^(?:a$|b$)"), r"^(?:a\Z|b\Z)")

        for pat in (r"^a$|^b$", r"^(?:a$|b$)"):
            sch = {"type": "string", "pattern": pat}
            self.assertEqual(validate_against_schema("a", sch), [])
            self.assertEqual(validate_against_schema("b", sch), [])
            self.assertNotEqual(validate_against_schema("a\n", sch), [])
            self.assertNotEqual(validate_against_schema("b\n", sch), [])

        self.assertEqual(validate_against_schema("$", {"type": "string", "pattern": r"^[$]$"}), [])
        self.assertNotEqual(validate_against_schema("$\n", {"type": "string", "pattern": r"^[$]$"}), [])
        self.assertEqual(validate_against_schema("\\", {"type": "string", "pattern": r"^\\$"}), [])
        self.assertNotEqual(validate_against_schema("\\\n", {"type": "string", "pattern": r"^\\$"}), [])

    def test_forged_oidc_anchors_rejected_on_library_packs(self) -> None:
        import json
        import shutil
        import tempfile
        from unittest import mock
        from vericrate_cli.catalog_builder import build_catalog
        from vericrate_cli.hashing import compute_bundle_sha256
        from vericrate_cli.pack_checker import check_pack

        src_pack = ROOT / "packs" / "zero-error-financial-reconciler"
        with tempfile.TemporaryDirectory() as tmp:
            root_tmp = Path(tmp) / "repo"
            pack_dir = root_tmp / "packs" / "zero-error-financial-reconciler"
            shutil.copytree(src_pack, pack_dir)
            mpath = pack_dir / "vericrate.json"
            manifest = json.loads(mpath.read_text(encoding="utf-8"))
            manifest["verification"]["toolchain_sha256"] = "b" * 64
            manifest["verification"]["bound_receipt_digest_sha256"] = "c" * 64
            manifest["verification"]["signer_workflow"] = "kpcpark/vericrate/.github/workflows/tier2.yml"
            manifest["verification"]["attestation_url"] = "https://github.com/kpcpark/vericrate/attestations/999"
            mpath.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
            sha, _ = compute_bundle_sha256(pack_dir)
            manifest["bundle_sha256"] = sha
            mpath.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")

            # 1. check_pack rejects forged OIDC anchors at Tier 0 (fail-closed, verify.py never runs)
            rep = check_pack(pack_dir, update_hash=False, run_tests=True)
            self.assertFalse(rep["ok"])
            self.assertEqual(rep["checks"]["safety_gate"], "fail")
            self.assertEqual(rep["checks"]["verifier_tests"], "fail")
            self.assertIn("pack_oidc_anchor_disallowed", {f["code"] for f in rep["findings"]})

            # 2. build_catalog fails closed on forged pack OIDC anchors even if check_pack is bypassed
            out_dir = Path(tmp) / "out"
            with mock.patch("vericrate_cli.catalog_builder.check_pack", return_value={"ok": True, "checks": {}, "findings": []}):
                cat_res = build_catalog(root_tmp, out_dir=out_dir)
            self.assertFalse(cat_res["ok"])
            self.assertTrue(any("OIDC attestation anchor" in str(e) for e in cat_res.get("errors", [])), cat_res)
            self.assertFalse((out_dir / "receipts" / "zero-error-financial-reconciler.json").exists())

            # 3. Spoofing kind='registry' inside a pack's vericrate.json MUST STILL fail closed at Tier 0 in check_pack
            manifest["kind"] = "registry"
            manifest["repository"] = {"url": "https://github.com/kpcpark/vericrate", "commit_sha": "a" * 40}
            mpath.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
            sha_spoof, _ = compute_bundle_sha256(pack_dir)
            manifest["bundle_sha256"] = sha_spoof
            mpath.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
            rep_spoof = check_pack(pack_dir, update_hash=False, run_tests=True)
            self.assertFalse(rep_spoof["ok"])
            self.assertEqual(rep_spoof["checks"]["safety_gate"], "fail")
            self.assertEqual(rep_spoof["checks"]["verifier_tests"], "fail")
            spoof_codes = {f["code"] for f in rep_spoof["findings"]}
            self.assertIn("invalid_pack_kind", spoof_codes)
            self.assertIn("pack_oidc_anchor_disallowed", spoof_codes)

    def test_draft2020_12_allof_if_then_else_and_bool_int_equality(self) -> None:
        from vericrate_cli.schema_validator import validate_against_schema

        # 1. JSON type-aware equality: 0 != False and 1 != True in const and enum
        self.assertEqual(validate_against_schema(False, {"const": False}), [])
        self.assertNotEqual(validate_against_schema(0, {"const": False}), [])
        self.assertNotEqual(validate_against_schema(False, {"const": 0}), [])
        self.assertNotEqual(validate_against_schema(1, {"const": True}), [])
        self.assertNotEqual(validate_against_schema(True, {"const": 1}), [])
        self.assertEqual(validate_against_schema(0, {"enum": [0, 1]}), [])
        self.assertNotEqual(validate_against_schema(False, {"enum": [0, 1]}), [])
        self.assertNotEqual(validate_against_schema(True, {"enum": [0, 1]}), [])
        self.assertNotEqual(validate_against_schema(0, {"enum": [False]}), [])

        # 2. Boolean schemas (True / False)
        self.assertEqual(validate_against_schema({"any": 1}, True), [])
        self.assertNotEqual(validate_against_schema({"any": 1}, False), [])

        # 3. allOf evaluates ALL subschemas without short-circuiting
        allof_schema = {
            "type": "object",
            "allOf": [
                {"required": ["a"]},
                {"required": ["b"]},
            ],
        }
        allof_errs = validate_against_schema({}, allof_schema)
        self.assertEqual(len(allof_errs), 2)
        self.assertTrue(any("'a'" in e for e in allof_errs))
        self.assertTrue(any("'b'" in e for e in allof_errs))

        # 4. if / then / else semantics (if errors discarded; then/else ignored when if absent)
        cond_schema = {
            "type": "object",
            "if": {"required": ["mode"], "properties": {"mode": {"const": "strict"}}},
            "then": {"required": ["proof"]},
            "else": {"required": ["note"]},
        }
        self.assertEqual(validate_against_schema({"mode": "strict", "proof": "ok"}, cond_schema), [])
        then_errs = validate_against_schema({"mode": "strict"}, cond_schema)
        self.assertEqual(len(then_errs), 1)
        self.assertIn("'proof'", then_errs[0])
        self.assertEqual(validate_against_schema({"mode": "loose", "note": "hi"}, cond_schema), [])
        else_errs = validate_against_schema({"mode": "loose"}, cond_schema)
        self.assertEqual(len(else_errs), 1)
        self.assertIn("'note'", else_errs[0])
        # Missing 'if' ignores 'then' and 'else'
        self.assertEqual(validate_against_schema({}, {"then": False, "else": False}), [])

        # 5. Draft 2020-12 uniqueItems uses JSON type-aware equality (1 == 1.0 duplicate; 0 != False, 1 != True distinct)
        uniq_schema = {"type": "array", "uniqueItems": True}
        self.assertEqual(validate_against_schema([0, False, 1, True], uniq_schema), [])
        self.assertEqual(validate_against_schema([{"a": 0}, {"a": False}], uniq_schema), [])
        self.assertNotEqual(validate_against_schema([1, 1.0], uniq_schema), [])
        self.assertNotEqual(validate_against_schema([{"a": 1}, {"a": 1.0}], uniq_schema), [])
        self.assertNotEqual(validate_against_schema([[1, 2], [1.0, 2.0]], uniq_schema), [])
        self.assertNotEqual(validate_against_schema([False, False], uniq_schema), [])

    def test_verified_item_registry_cross_branch_constraints(self) -> None:
        import copy
        import json

        def _valid_registry_item() -> dict:
            return {
                "schema_version": "1.0",
                "id": "demo-cross-branch-spec",
                "kind": "registry",
                "track": "formal-spec",
                "title": "Demo Cross-Branch Formal Spec",
                "summary": "Validates Draft 2020-12 cross-branch schema rules for kind=registry items.",
                "languages": ["en"],
                "version": "1.0.0",
                "author": {"name": "Yoon-Jong Lee", "handle": "kpcpark"},
                "license": "MIT",
                "repository": {
                    "url": "https://github.com/kpcpark/demo-cross-branch-spec",
                    "commit_sha": "a" * 40,
                },
                "bundle_sha256": "1" * 64,
                "pricing": {"mode": "free", "price_usd": 0},
                "permissions": {
                    "network": "none",
                    "shell": "none",
                    "filesystem": "read-only",
                    "secrets_access": False,
                },
                "targets": ["lean4", "mcp"],
                "verification": {
                    "tier_reached": 1,
                    "verified_at": "2026-12-27T00:00:00Z",
                    "engine_version": "vericrate-cli/0.3.4",
                    "checks": {"safety_gate": "pass", "schema_valid": "pass"},
                },
                "public_spec": {
                    "problem": "Ensures registry records enforce formal-spec, https repository, non-gated payload, and secrets_access=false at schema level.",
                    "failure_modes_prevented": ["Schema-level drift on kind=registry invariants"],
                    "install_command": "git clone https://github.com/kpcpark/demo-cross-branch-spec.git",
                },
                "payload": {"gated": False, "entrypoint": "lakefile.toml"},
                "tags": ["lean4", "formal-spec"],
            }

        base = _valid_registry_item()
        self.assertEqual(validate_verified_item(base), [])

        # Real-incident regressions: previously standalone validate_verified_item ACCEPTED all of these!
        invalid_registry_cases = [
            ("missing_repository", lambda r: r.pop("repository"), "repository"),
            ("http_repository_url", lambda r: r["repository"].__setitem__("url", "http://github.com/kpcpark/demo"), "$.repository.url"),
            ("newline_repository_url", lambda r: r["repository"].__setitem__("url", "https://github.com/kpcpark/demo\n"), "$.repository.url"),
            ("whitespace_repository_url", lambda r: r["repository"].__setitem__("url", "https://github.com/kpcpark/demo extra"), "$.repository.url"),
            ("wrong_track_sop", lambda r: r.__setitem__("track", "enterprise-sop"), "$.track"),
            ("wrong_track_tech", lambda r: r.__setitem__("track", "technical-verification"), "$.track"),
            ("gated_true", lambda r: r["payload"].__setitem__("gated", True), "$.payload.gated"),
            ("gated_int_zero", lambda r: r["payload"].__setitem__("gated", 0), "$.payload.gated"),
            ("secrets_access_true", lambda r: r["permissions"].__setitem__("secrets_access", True), "$.permissions.secrets_access"),
            ("secrets_access_int_zero", lambda r: r["permissions"].__setitem__("secrets_access", 0), "$.permissions.secrets_access"),
        ]
        for label, mutate, expected_fragment in invalid_registry_cases:
            with self.subTest(case=label):
                bad = copy.deepcopy(base)
                mutate(bad)
                errs = validate_verified_item(bad)
                self.assertTrue(
                    any(expected_fragment in e for e in errs),
                    f"{label}: expected error mentioning {expected_fragment!r}, got {errs}",
                )

        # Missing `kind` MUST NOT vacuously fire the registry `then` branch
        empty_errs = validate_verified_item({})
        self.assertFalse(
            any("missing required property 'repository'" in e for e in empty_errs),
            f"Empty object vacuously triggered kind==registry then-branch: {empty_errs}",
        )

        # Pack items remain unaffected (no repository required, enterprise-sop & gated=True allowed by schema)
        pack = sample_valid_pack_manifest()
        pack["track"] = "enterprise-sop"
        pack["payload"]["gated"] = True
        self.assertEqual(validate_verified_item(pack), [])

        # All live /registry records pass updated VerifiedItem v1 schema cleanly
        reg_files = sorted((ROOT / "registry").glob("*.json"))
        self.assertGreaterEqual(len(reg_files), 29)
        for rf in reg_files:
            rec = json.loads(rf.read_text(encoding="utf-8-sig"))
            self.assertEqual(validate_verified_item(rec), [], f"{rf.name} failed updated schema")


if __name__ == "__main__":
    unittest.main()
