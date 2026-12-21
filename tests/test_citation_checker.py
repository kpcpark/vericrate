"""Unit tests for live arXiv/CrossRef/DataCite citation auditor (`vericrate check citations`)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "cli"))

from vericrate_cli.citation_checker import (
    _assert_allowed_url,
    check_citations,
    extract_citations,
)

MOCK_ARXIV_XML = """<?xml version="1.0" encoding="UTF-8"?>
<feed xmlns="http://www.w3.org/2005/Atom">
  <entry>
    <id>http://arxiv.org/abs/2611.23622v1</id>
    <title>Unbounded Fan-In Lower Bounds for Finite-Dimensional Division Algebras</title>
    <summary>We prove exact lower bounds for finite-dimensional division algebras using algebraic complexity.</summary>
    <author><name>Yoon-Jong Lee</name></author>
  </entry>
</feed>
"""

MOCK_DATACITE_JSON = json.dumps(
    {
        "data": {
            "attributes": {
                "titles": [{"title": "Formalized Division Algebra Lower Bounds in Lean 4"}],
                "creators": [{"name": "Lee, Yoon-Jong"}],
                "descriptions": [{"description": "Lean 4 formalization of algebraic complexity bounds."}],
            }
        }
    }
)


class TestCitationChecker(unittest.TestCase):
    def test_extracts_arxiv_and_doi_identifiers(self) -> None:
        sample = (
            "See Lee (arXiv:2611.23622) on division algebras and Zenodo archive "
            "10.5281/zenodo.24657386, plus https://arxiv.org/abs/2301.00001v2.\n"
        )
        extracted = extract_citations(sample)
        kinds_ids = {(e["kind"], e["identifier"]) for e in extracted}
        self.assertIn(("arxiv", "2611.23622"), kinds_ids)
        self.assertIn(("arxiv", "2301.00001v2"), kinds_ids)
        self.assertIn(("doi", "10.5281/zenodo.24657386"), kinds_ids)

    def test_url_allowlist_blocks_disallowed_hosts_and_http(self) -> None:
        _assert_allowed_url("https://export.arxiv.org/api/query?id_list=2611.23622")
        _assert_allowed_url("https://api.crossref.org/works/10.1000%2Fxyz")
        _assert_allowed_url("https://api.datacite.org/dois/10.5281%2Fzenodo.1")
        with self.assertRaises(ValueError):
            _assert_allowed_url("https://evil.example.com/api")
        with self.assertRaises(ValueError):
            _assert_allowed_url("http://export.arxiv.org/api/query?id_list=1")

    def test_mocked_live_verification_and_scope_overlap(self) -> None:
        def mock_fetch(url: str) -> tuple[int, str]:
            _assert_allowed_url(url)
            if "export.arxiv.org" in url and "2611.23622" in url:
                return 200, MOCK_ARXIV_XML
            if "api.datacite.org" in url and "24657386" in url:
                return 200, MOCK_DATACITE_JSON
            return 404, "{}"

        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "brief.md"
            doc.write_text(
                "Lee proves division algebra bounds (arXiv:2611.23622) archived at 10.5281/zenodo.24657386.\n",
                encoding="utf-8",
            )
            res = check_citations(
                doc,
                scope_terms=["division", "algebraic"],
                fetcher=mock_fetch,
            )
            self.assertTrue(res["ok"], res)
            self.assertEqual(res["verified_count"], 2)
            self.assertEqual(res["failed_count"], 0)
            arxiv_rec = next(c for c in res["citations"] if c["kind"] == "arxiv")
            self.assertTrue(arxiv_rec["context_author_match"])
            self.assertEqual(arxiv_rec["scope_overlap_ratio"], 1.0)

    def test_detects_fabricated_citation(self) -> None:
        def mock_fetch(url: str) -> tuple[int, str]:
            return 404, "{}"

        with tempfile.TemporaryDirectory() as tmp:
            doc = Path(tmp) / "bad.md"
            doc.write_text("Fabricated reference DOI 10.9999/fake.paper.2099\n", encoding="utf-8")
            res = check_citations(doc, fetcher=mock_fetch)
            self.assertFalse(res["ok"])
            self.assertEqual(res["failed_count"], 1)


if __name__ == "__main__":
    unittest.main()
