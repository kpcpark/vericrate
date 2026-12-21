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
        root_schema = (ROOT / "schemas" / "verified-item.schema.json").read_text(encoding="utf-8")
        bundled_schema = (
            ROOT / "packages" / "cli" / "vericrate_cli" / "schemas" / "verified-item.schema.json"
        ).read_text(encoding="utf-8")
        self.assertEqual(bundled_schema, root_schema)


if __name__ == "__main__":
    unittest.main()
