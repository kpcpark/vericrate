"""Unit & local mock-HTTP tests for Tier 3 model-neutral BYOK semantic auditor."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "packages" / "cli"))

from vericrate_cli.cli import main as cli_main
from vericrate_cli.semantic_checker import (
    RUBRIC_AXES,
    RUBRIC_VERSION,
    check_semantic,
    get_open_rubric,
)


def _start_llm_mock_server(
    handler_fn,
) -> tuple[ThreadingHTTPServer, str, list[dict[str, Any]]]:
    recorded: list[dict[str, Any]] = []

    class LLMHandler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:  # noqa: A002
            pass

        def do_POST(self) -> None:  # noqa: N802
            length = int(self.headers.get("Content-Length", "0"))
            raw_body = self.rfile.read(length).decode("utf-8", errors="replace")
            parsed_body = json.loads(raw_body) if raw_body else {}
            recorded.append(
                {
                    "path": self.path,
                    "headers": {k.lower(): v for k, v in self.headers.items()},
                    "body": parsed_body,
                }
            )
            status, resp_obj = handler_fn(self.path, self.headers, parsed_body)
            if isinstance(resp_obj, (dict, list)):
                out = json.dumps(resp_obj).encode("utf-8")
            else:
                out = str(resp_obj).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(out)))
            self.end_headers()
            self.wfile.write(out)

    server = ThreadingHTTPServer(("127.0.0.1", 0), LLMHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    host, port = server.server_address
    return server, f"http://{host}:{port}", recorded


def _sample_lean_dir(base: Path) -> Path:
    repo = base / "lean-sem-repo"
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "DemoStatement.lean").write_text(
        "import Mathlib.Data.Nat.Basic\n"
        "def DemoStmt : Prop := ∀ n : Nat, n + 0 = n\n",
        encoding="utf-8",
    )
    (repo / "formalization.yaml").write_text(
        "id: demo-add-zero\ntitle: Additive Identity on Nat\nrelationship: exact\n",
        encoding="utf-8",
    )
    (repo / "README.md").write_text(
        "# Additive Identity\nProves ∀ n : Nat, n + 0 = n in Lean 4.\n",
        encoding="utf-8",
    )
    return repo


class TestSemanticChecker(unittest.TestCase):
    def test_open_rubric_and_dry_run_without_network_or_keys(self) -> None:
        rubric = get_open_rubric()
        self.assertEqual(rubric["rubric_version"], RUBRIC_VERSION)
        axis_ids = tuple(a["id"] for a in rubric["axes"])
        self.assertEqual(axis_ids, RUBRIC_AXES)

        with tempfile.TemporaryDirectory() as tmp:
            lean_dir = _sample_lean_dir(Path(tmp))
            res_lean = check_semantic(lean_dir, provider="openai", dry_run=True, env={})
            self.assertTrue(res_lean["ok"], res_lean)
            self.assertTrue(res_lean["dry_run"])
            self.assertEqual(res_lean["verdict"], "dry_run")
            self.assertEqual(res_lean["tier_reached"], 0)
            self.assertEqual(res_lean["rubric_version"], RUBRIC_VERSION)
            self.assertEqual(len(res_lean["prompt_sha256"]), 64)
            self.assertEqual(len(res_lean["input_sha256"]), 64)
            self.assertIn("DemoStatement.lean", res_lean["analyzed_files"])
            self.assertIn("formalization.yaml", res_lean["analyzed_files"])

            # Deterministic hashes on repeat dry-run
            res_lean2 = check_semantic(lean_dir, provider="openai", dry_run=True, env={})
            self.assertEqual(res_lean["prompt_sha256"], res_lean2["prompt_sha256"])
            self.assertEqual(res_lean["input_sha256"], res_lean2["input_sha256"])

            # Pack dry-run also collects SKILL.md + verify.py
            pack_res = check_semantic(
                ROOT / "packs" / "zero-error-financial-reconciler",
                provider="anthropic",
                dry_run=True,
                env={},
            )
            self.assertTrue(pack_res["ok"], pack_res)
            self.assertEqual(pack_res["target_kind"], "pack")
            self.assertIn("SKILL.md", pack_res["analyzed_files"])
            self.assertIn("verify.py", pack_res["analyzed_files"])

    def test_three_byok_providers_via_local_mock_http_server(self) -> None:
        audit_pass = {
            "verdict": "pass",
            "score": 92,
            "summary": "Statement aligns cleanly with README and formalization.yaml.",
            "findings": [
                {
                    "axis": "untested_edge_cases",
                    "severity": "info",
                    "file": "DemoStatement.lean",
                    "line": 2,
                    "message": "Consider also documenting n=0 boundary explicitly in README.",
                    "evidence": "def DemoStmt : Prop := ∀ n : Nat, n + 0 = n",
                }
            ],
        }

        def responder(path: str, headers, body):
            if path.endswith("/v1/chat/completions"):
                return 200, {
                    "id": "chatcmpl-test",
                    "choices": [{"message": {"role": "assistant", "content": json.dumps(audit_pass)}}],
                }
            if path.endswith("/v1/messages"):
                return 200, {
                    "id": "msg-test",
                    "content": [{"type": "text", "text": json.dumps(audit_pass)}],
                }
            if ":generateContent" in path:
                return 200, {
                    "candidates": [
                        {"content": {"parts": [{"text": json.dumps(audit_pass)}]}}
                    ]
                }
            return 404, {"error": f"unhandled path {path}"}

        srv, base_url, recorded = _start_llm_mock_server(responder)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                lean_dir = _sample_lean_dir(Path(tmp))

                # 1. OpenAI provider
                res_oai = check_semantic(
                    lean_dir,
                    provider="openai",
                    model="gpt-4.1-mini",
                    base_url=f"{base_url}/v1",
                    env={"OPENAI_API_KEY": "sk-test-openai"},
                )
                self.assertTrue(res_oai["ok"], res_oai)
                self.assertEqual(res_oai["verdict"], "pass")
                self.assertEqual(res_oai["score"], 92)
                self.assertEqual(res_oai["tier_reached"], 3)
                self.assertEqual(res_oai["provider"], "openai")
                self.assertEqual(res_oai["model"], "gpt-4.1-mini")
                self.assertEqual(len(res_oai["prompt_sha256"]), 64)
                self.assertEqual(len(res_oai["input_sha256"]), 64)

                # 2. Anthropic provider
                res_ant = check_semantic(
                    lean_dir,
                    provider="anthropic",
                    model="claude-sonnet-4-20250514",
                    base_url=base_url,
                    env={"ANTHROPIC_API_KEY": "sk-ant-test"},
                )
                self.assertTrue(res_ant["ok"], res_ant)
                self.assertEqual(res_ant["tier_reached"], 3)
                self.assertEqual(res_ant["provider"], "anthropic")

                # 3. Gemini provider
                res_gem = check_semantic(
                    lean_dir,
                    provider="gemini",
                    model="gemini-2.5-flash",
                    base_url=base_url,
                    env={"GEMINI_API_KEY": "gem-test-key"},
                )
                self.assertTrue(res_gem["ok"], res_gem)
                self.assertEqual(res_gem["tier_reached"], 3)
                self.assertEqual(res_gem["provider"], "gemini")

                # Verify auth headers were transmitted properly and keys never appear in receipts
                self.assertEqual(recorded[0]["headers"]["authorization"], "Bearer sk-test-openai")
                self.assertEqual(recorded[1]["headers"]["x-api-key"], "sk-ant-test")
                self.assertEqual(recorded[2]["headers"]["x-goog-api-key"], "gem-test-key")
                for receipt, secret in (
                    (res_oai, "sk-test-openai"),
                    (res_ant, "sk-ant-test"),
                    (res_gem, "gem-test-key"),
                ):
                    self.assertNotIn(secret, json.dumps(receipt))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_corrupted_json_and_contradictory_pass_fail_closed(self) -> None:
        mode = {"case": "broken_json"}

        def responder(path: str, headers, body):
            if mode["case"] == "broken_json":
                return 200, {
                    "choices": [{"message": {"content": '{"verdict": "pass", "score": 90, truncated...'}}]
                }
            if mode["case"] == "missing_keys":
                return 200, {
                    "choices": [{"message": {"content": '{"verdict": "pass"}'}}]
                }
            if mode["case"] == "contradictory_pass":
                return 200, {
                    "choices": [
                        {
                            "message": {
                                "content": json.dumps(
                                    {
                                        "verdict": "pass",
                                        "score": 88,
                                        "summary": "Claimed pass despite vacuous hypothesis error",
                                        "findings": [
                                            {
                                                "axis": "vacuous_hypothesis",
                                                "severity": "error",
                                                "file": "DemoStatement.lean",
                                                "line": 2,
                                                "message": "Hypothesis implies False.",
                                                "evidence": "h : False",
                                            }
                                        ],
                                    }
                                )
                            }
                        }
                    ]
                }
            return 500, {"error": "server_error"}

        srv, base_url, _ = _start_llm_mock_server(responder)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                lean_dir = _sample_lean_dir(Path(tmp))

                # 1. Broken/truncated JSON -> Fail-Closed
                mode["case"] = "broken_json"
                r1 = check_semantic(
                    lean_dir,
                    provider="openai",
                    base_url=base_url,
                    env={"OPENAI_API_KEY": "test-key"},
                )
                self.assertFalse(r1["ok"])
                self.assertEqual(r1["verdict"], "fail")
                self.assertEqual(r1["tier_reached"], 0)
                self.assertEqual(r1["findings"][0]["code"], "semantic_parse_error")

                # 2. Incomplete JSON missing required score/findings -> Fail-Closed
                mode["case"] = "missing_keys"
                r2 = check_semantic(
                    lean_dir,
                    provider="openai",
                    base_url=base_url,
                    env={"OPENAI_API_KEY": "test-key"},
                )
                self.assertFalse(r2["ok"])
                self.assertEqual(r2["findings"][0]["code"], "semantic_parse_error")

                # 3. Contradictory model output (verdict=pass WITH error finding) -> Fail-Closed override
                mode["case"] = "contradictory_pass"
                r3 = check_semantic(
                    lean_dir,
                    provider="openai",
                    base_url=base_url,
                    env={"OPENAI_API_KEY": "test-key"},
                )
                self.assertFalse(r3["ok"])
                self.assertEqual(r3["verdict"], "fail")
                self.assertEqual(r3["tier_reached"], 0)

                # 4. Missing API key -> Fail-Closed
                r4 = check_semantic(lean_dir, provider="openai", base_url=base_url, env={})
                self.assertFalse(r4["ok"])
                self.assertEqual(r4["findings"][0]["code"], "semantic_missing_api_key")
        finally:
            srv.shutdown()
            srv.server_close()

    def test_cli_print_rubric_and_dry_run_flags(self) -> None:
        import io
        from contextlib import redirect_stdout

        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = cli_main(["check", "semantic", "--print-rubric"])
        self.assertEqual(rc, 0)
        parsed = json.loads(buf.getvalue())
        self.assertTrue(parsed["ok"])
        self.assertEqual(parsed["rubric_version"], RUBRIC_VERSION)

        with tempfile.TemporaryDirectory() as tmp:
            receipt_out = Path(tmp) / "sem.json"
            buf2 = io.StringIO()
            with redirect_stdout(buf2):
                rc2 = cli_main(
                    [
                        "check",
                        "semantic",
                        str(ROOT / "packs" / "zero-error-financial-reconciler"),
                        "--provider",
                        "gemini",
                        "--dry-run",
                        "--receipt-out",
                        str(receipt_out),
                        "--json",
                    ]
                )
            self.assertEqual(rc2, 0)
            parsed2 = json.loads(buf2.getvalue())
            self.assertTrue(parsed2["ok"])
            self.assertEqual(parsed2["provider"], "gemini")
            self.assertEqual(len(parsed2["prompt_sha256"]), 64)
            self.assertEqual(len(parsed2["input_sha256"]), 64)
            self.assertTrue(receipt_out.is_file())


if __name__ == "__main__":
    unittest.main()
