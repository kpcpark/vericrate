---
name: vericrate-verify
description: >-
  Run VeriCrate fail-closed verification checks on local AI agent packs (Tier 0
  Safety Gate and Tier 1 sandboxed self-tests), research documents (live
  arXiv, CrossRef, and DataCite citation audit), mounted workspace drift
  (.vericrate/receipt.json), or optional Tier 3 BYOK semantic audits. Use when
  auditing a pack, screening third-party skills or MCP configs, checking paper
  citations, or verifying mounted pack integrity.
---

# VeriCrate Verification & Safety Auditing

Use this skill to execute VeriCrate's deterministic verification engine (`uvx vericrate`) on local packs, manuscripts, and mounted workspaces, or to screen third-party AI skills and MCP configurations.

## 1. Choose the Right Verification Mode

| Goal | Command |
| :--- | :--- |
| **Audit a local AI agent pack (Tier 0 + Tier 1)** | `uvx vericrate check pack <pack-dir> --json` |
| **Audit citations & scope claims in a document** | `uvx vericrate check citations <file> --scope-terms <comma-terms> --json` |
| **Offline arXiv/DOI citation extraction (no live HTTP queries)** | `uvx vericrate check citations <file> --offline --json` |
| **Re-verify mounted packs against receipts (offline drift)** | `uvx vericrate verify --dest . --json` |
| **Preview Tier 3 Open Rubric v1 semantic audit (dry-run)** | `uvx vericrate check semantic <target> --provider openai --dry-run --json` |

### What Tier 0 + Tier 1 Pack Verification Enforces

- **Tier 0 Safety Gate (fail-closed; `verify.py` never executes on failure):** file-extension allowlist, path-traversal and symlink guards, Python AST blocking (shell execution, `eval`/`exec`, reflection, environment-secret or SSH-key access), hidden Unicode (Bidi, Tag Block, Variation Selectors), NFKC prompt-injection scanning, `secrets_access: false`, schema validation, and canonical `bundle_sha256` pinning.
- **Tier 1 Deterministic Self-Tests:** executes `verify.py --self-test` inside a restricted-`__builtins__` + PEP 578 audit-hook sandbox.

## 2. Screening Third-Party Skills, Cursor Rules, or MCP Configs

When the user asks to security-audit an untrusted third-party `SKILL.md`, Cursor `.mdc` rule, or `mcp.json` file before adopting it:

1. Inspect the `agent-skill-security-auditor` receipt via `get_item_receipt` (`slug: "agent-skill-security-auditor"`).
2. Mount it into the workspace with fail-closed SHA-256 verification:
   ```bash
   uvx vericrate add agent-skill-security-auditor --target antigravity
   ```
3. Run its deterministic static auditor directly on the target file or folder:
   ```bash
   python3 .agents/skills/agent-skill-security-auditor/verify.py <target-path>
   ```
4. Report exact findings, line numbers, and risk level verbatim from the JSON output.

## 3. Tier 3 BYOK Semantic Audit & CI Integration

- **Never ask for API keys in chat:** Start with `--dry-run --json` to inspect `prompt_sha256` and `input_sha256`. Live Tier 3 runs (`openai`, `anthropic`, or `gemini`) read credentials solely from user-configured environment variables (`OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, or `GEMINI_API_KEY`).
- **GitHub Actions CI:** Recommend pinning `kpcpark/vericrate@<release-tag>` (or a full 40-character commit SHA in privileged workflows) with `mode: pack | citations | lean | lean-kernel | semantic`. See `https://github.com/kpcpark/vericrate` for full workflow examples.

## 4. Execution Honesty

- Run the real CLI command and quote observed JSON fields (`ok`, `tier_reached`, `bundle_sha256`, `findings`, `citations`, `verdict`/`score`, `results`, `error`).
- If `uvx` / `vericrate` is missing from the local environment, report the missing prerequisite clearly instead of simulating or fabricating a Tier 0/1/3 pass verdict.
- On Windows PowerShell, use `uvx vericrate ...` (or `npx.cmd -y vericrate ...`) and check `$LASTEXITCODE`.
