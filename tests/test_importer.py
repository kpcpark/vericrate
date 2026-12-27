"""Unit tests for public MIT /registry importer & clean-room firewall."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "cli"))

from import_public_catalog import map_public_row_to_verified_item
from vericrate_cli.schema_validator import validate_verified_item


class TestPublicRegistryImporter(unittest.TestCase):
    def test_firewall_drops_non_palomar_recognition_and_validates_schema(self) -> None:
        sample_row = {
            "paper_number": 7,
            "slug": "big-descents-real-rooted",
            "title": "Real-Rootedness of Big Descents in Pattern-Avoiding Permutations",
            "author": "Yoon-Jong Lee",
            "author_orcid": "https://orcid.org/0009-0003-8085-8815",
            "topic": "Enumerative & analytic combinatorics",
            "release_tag": "v1.2.0",
            "publication_date": "2026-12-06",
            "github_url": "https://github.com/kpcpark/big-descents-real-rooted",
            "zenodo_concept_doi": "10.5281/zenodo.24854627",
            "zenodo_version_doi": "10.5281/zenodo.24854628",
            "primary_source": {"arxiv_id": "2612.00001", "additional_arxiv_ids": []},
            "verification": {
                "lean_toolchain": "leanprover/lean4:v4.36.0",
                "sorry_count": 0,
                "native_decide_count": 0,
                "custom_axioms": 0,
                "standard_axioms_only": True,
                "lean_files": 4,
                "lean_lines": 1820,
                "statement_file": "BigDescents/Statement.lean",
                "statement_lines": 48,
                "review_guide": True,
                "leanchecker_ci": True,
            },
            "license": "MIT",
            "external_recognition": [
                {
                    "kind": "arxiv_endorsement_agreed",
                    "status": "in_progress",
                    "note": "private endorsement note must never leak",
                },
                {
                    "kind": "palomar_registry_indexed",
                    "status": "published_live",
                    "palomar_id": "PALOMAR-2026-12-15-000054",
                    "url": "https://palomar-registry.org/entry.html?id=PALOMAR-2026-12-15-000054",
                },
            ],
        }
        record = map_public_row_to_verified_item(sample_row, "a" * 40)
        self.assertEqual(validate_verified_item(record), [])
        self.assertEqual(record["version"], "1.2.0")
        self.assertEqual(record["author"]["orcid"], "0009-0003-8085-8815")
        self.assertEqual(record["external_refs"]["palomar_id"], "PALOMAR-2026-12-15-000054")
        self.assertEqual(record["verification"]["tier_reached"], 2)
        self.assertTrue(record["verification"]["metrics"]["leanchecker_ci"])
        self.assertIs(record["verification"]["checks"]["oidc_attested"], False)
        serialized = json.dumps(record)
        self.assertNotIn("private endorsement note", serialized)
        self.assertNotIn("arxiv_endorsement_agreed", serialized)

    def test_importer_never_infers_oidc_attested_from_leanchecker_ci(self) -> None:
        sample_row = {
            "paper_number": 9,
            "slug": "leanchecker-only-formalization",
            "title": "LeanChecker CI Only Formalization Without OIDC Attestation",
            "author": "Yoon-Jong Lee",
            "topic": "Formal mathematics",
            "release_tag": "v1.0.0",
            "publication_date": "2026-12-06",
            "github_url": "https://github.com/kpcpark/leanchecker-only-formalization",
            "verification": {
                "lean_toolchain": "leanprover/lean4:v4.36.0",
                "sorry_count": 0,
                "native_decide_count": 0,
                "custom_axioms": 0,
                "standard_axioms_only": True,
                "lean_files": 2,
                "lean_lines": 400,
                "leanchecker_ci": True,
            },
            "license": "MIT",
        }
        record = map_public_row_to_verified_item(sample_row, "b" * 40)
        self.assertEqual(validate_verified_item(record), [])
        self.assertEqual(record["verification"]["tier_reached"], 2)
        self.assertTrue(record["verification"]["metrics"]["leanchecker_ci"])
        self.assertIs(record["verification"]["checks"]["oidc_attested"], False)

    def test_refuses_non_mit_repo(self) -> None:
        with self.assertRaises(ValueError):
            map_public_row_to_verified_item({"slug": "x", "license": "Proprietary"}, "a" * 40)


if __name__ == "__main__":
    unittest.main()
