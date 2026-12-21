# VeriCrate — Clean-Room Async Launch Kit (`docs/LAUNCH_KIT.md`)

> **Status:** Drafts ready for maintainer review — **DO NOT auto-post without explicit approval.**
> **Policy:** 100% factual, zero-hype, 100% asynchronous communication (no live calls/meetings offered), clean-room isolated, and strictly independent (no implied affiliation with or endorsement by any university, Lean FRO, Mathlib, Palomar Registry, Anthropic, Cursor, OpenAI, or any external organization).

---

## 0. Verified Live Facts Snapshot (`v0.1.1`)

Every figure below is verified directly against `packages/web/public/catalog.json` (`vericrate-cli/0.1.1`) and live endpoints before publishing:

| Surface | Verified Value |
| :--- | :--- |
| **Live Web & Catalog** | https://vericrate.pages.dev (`$0/month` static Cloudflare Pages) |
| **GitHub Repository & Action** | https://github.com/kpcpark/vericrate (`MIT`, release `v0.1.1`, `kpcpark/vericrate@v0.1.1`) |
| **PyPI Package** | `vericrate==0.1.1` (OIDC Trusted Publishing; zero-clone `uvx vericrate add <slug> --target claude`) |
| **npm Packages** | `vericrate@0.1.1` and `@vericrate/mcp@0.1.1` (npm OIDC + SLSA Provenance; zero stored npm tokens) |
| **Official MCP Registry** | `io.github.kpcpark/vericrate` (`v0.1.1`, GitHub OIDC) |
| **Catalog Total** | **41 verified items** on unified `VerifiedItem` v1 JSON Schema |
| **Wing 1 (`/registry`)** | **29 public MIT Lean 4 formalizations** (`leanprover/lean4:v4.36.0`, **376,035** Lean lines across **331** files, `0 sorry`, standard axioms only, **29/29** Zenodo DOIs, **21** Tier 2 / **8** Tier 1, **21** proof-free `*Statement.lean` files, **7** indexed in Palomar Registry) |
| **Wing 2 (`/library`)** | **12 free bilingual (`en`, `ko`) audit-ready AI agent packs** (**6** Track A Enterprise SOPs + **6** Track B Technical & Verification packs; all pass Tier 0 Safety Gate + Tier 1 deterministic stdlib `verify.py --self-test` + `secrets_access: false`) |
| **Agent Targets Supported** | 5 native layouts: Claude Code (`.claude/skills/`), Cursor (`.cursor/rules/*.mdc`), Codex (`.codex/skills/` + managed `AGENTS.md` block), Antigravity (`.agents/skills/`), MCP (`.vericrate/mcp-config.json`) |
| **Machine Endpoints** | `/catalog.json`, `/llms.txt`, `/sitemap.xml`, `/.well-known/vericrate.json`, `/receipts/<slug>.json`, `/badge/<slug>.svg`, `/packs/<slug>/` |
| **Maintainer Bio (Factual)** | Yoon-Jong Lee (`@kpcpark`) — Independent researcher; author of open-source Lean 4 verified repositories; open-source formal-economics contributor. |

---

## 1. Show HN (Hacker News)

### Title (76 chars — under 80-char HN limit)

```text
Show HN: VeriCrate – SHA-256 pinned registry for Lean 4 specs and AI agent packs
```

### URL

```text
https://vericrate.pages.dev
```

### Top Comment (Post immediately after submission)

```text
Hi HN — I built VeriCrate (MIT, v0.1.1) to solve two supply-chain and verification problems I kept running into while publishing open-source Lean 4 repositories and using coding-agent skill files (`SKILL.md`, `.cursor/rules/*.mdc`, `AGENTS.md`):

1. Third-party AI agent skill/instruction files are usually copied from mutable repos or gists with no static security screening, no declared permission boundary, and no content hash pinning.
2. Public Lean 4 formalizations often lack a lightweight static pre-flight check (checking proof-free `*Statement.lean` isolation, `sorry`, custom `axiom`, `native_decide`, `unsafe`, `implemented_by`, `@[extern]`, and `formalization.yaml`) or a commit-SHA-pinned verification receipt.

VeriCrate puts both on one unified JSON schema (`VerifiedItem` v1), one fail-closed Python stdlib verification engine, one static site (`$0/mo` on Cloudflare Pages), and one read-only MCP discovery server:

- 3-in-1 60-second pre-flight CLI & composite GitHub Action (`kpcpark/vericrate@v0.1.1`):
  - `vericrate check pack <dir>`: Tier 0 static safety gate (Python AST scan blocking `subprocess`/`os.system`/`eval`/`exec`/`ctypes`/`.env` access, hidden Unicode/bidi and prompt-injection scanner on `.md`/`.json`, explicit `permissions` card requiring `secrets_access: false`, and canonical `bundle_sha256`) + Tier 1 isolated `verify.py --self-test`.
  - `vericrate check lean <repo>`: Fast static Lean 4 / Palomar pre-flight without rebuilding Mathlib.
  - `vericrate check citations <file>`: Live `arXiv` / `CrossRef` / `DataCite` citation & scope check (pure Python stdlib HTTP restricted to those three hosts).
- 5-target fail-closed remote installer (zero clone required):
  `uvx vericrate add zero-error-financial-reconciler --target claude`
  (also supports `cursor`, `codex`, `antigravity`, and `mcp`). It downloads the pack files from `/packs/<slug>/`, recomputes the canonical `bundle_sha256` locally, and refuses to write a single byte if any file mismatches the catalog pin.
- Live browser Tier 0 linter on the homepage (try the "Threat Sample" button to see hidden bidi/prompt-injection detection locally in the browser).
- Read-only MCP discovery server (`npx -y @vericrate/mcp`, listed on the Official MCP Registry as `io.github.kpcpark/vericrate`).

What is currently indexed (41 items total, all free & open):
- `/registry`: 29 public MIT Lean 4 (v4.36.0) repositories (376,035 lines across 331 files, 0 sorry, standard axioms only, Zenodo DOIs, 21 with proof-free `*Statement.lean`, 7 indexed on Palomar).
- `/library`: 12 bilingual (EN/KO) first-party packs — 6 operational SOP packs (e.g., exact-Decimal financial table reconciler, contract clause risk auditor, vendor security evidence mapper) and 6 technical verification packs (e.g., third-party skill security auditor, Lean 4 Statement.lean isolator, Palomar pre-flight).

Release hygiene: PyPI (`vericrate`), npm (`vericrate`, `@vericrate/mcp`), and the Official MCP Registry are all published via zero-secret GitHub Actions OIDC (with npm SLSA provenance).

Known limitations / open engineering questions I would appreciate feedback on:
- Static AST and regex screening in Tier 0 catches obvious supply-chain traps (bidi spoofing, pipe-to-shell, RCE imports), but semantic prompt-injection evasion in natural language remains an open problem. What additional static heuristics or sandbox primitives would you want before trusting a community skill pack?
- For `/registry`, the fast pre-flight intentionally avoids a full `lake build`; Tier 2 currently relies on pinned CI/external attestations. Would a lightweight Lean environment/axiom dump verifier (`#print axioms`) in CI be useful as a standard next step?

Repo (MIT): https://github.com/kpcpark/vericrate
Web & live linter: https://vericrate.pages.dev
Machine index: https://vericrate.pages.dev/llms.txt and /catalog.json

Happy to answer technical questions here or asynchronously via GitHub Issues/PRs.
```

---

## 2. Reddit — `r/ClaudeAI`

### Title

```text
VeriCrate (MIT): Fail-closed SHA-256 package manager & static Tier-0 security scanner for Claude Code SKILL.md packs (plus read-only MCP server)
```

### Body

```markdown
I built an open-source, zero-dependency tool called **VeriCrate** (`v0.1.1`, MIT) to screen, SHA-256 pin, and install verified `SKILL.md` agent packs into Claude Code (as well as Cursor, Codex, Antigravity, and MCP).

**Why I built it:**
Most shared `SKILL.md` files and prompt packs are copied from unpinned GitHub repos with no static screening for hidden Unicode/bidi spoofing, prompt-override blocks, pipe-to-shell commands, or undeclared network/secret access, and no deterministic verifier script to check whether the agent's output actually satisfied the workflow rules.

**What it does today (100% free & open):**

1. **One-line remote install with Fail-Closed SHA-256 verification:**
   ```bash
   uvx vericrate add zero-error-financial-reconciler --target claude
   ```
   This fetches the pack from `https://vericrate.pages.dev`, recomputes the canonical `bundle_sha256` across all files (`SKILL.md`, `verify.py`, `examples/`), and refuses to write anything to `.claude/skills/<slug>/` if a single byte disagrees with the catalog pin.

2. **Tier 0 Static Safety Gate + Tier 1 Deterministic Verifier (`vericrate check pack <dir>`):**
   - Python AST scan over bundled `verify.py` scripts blocking `subprocess`, `os.system`, `eval`, `exec`, `ctypes`, socket calls, and `.env`/key reads.
   - Hidden Unicode / bidirectional control character (`U+202A..202E`, `U+2066..2069`, zero-width chars) and prompt-injection / exfil pattern scanner over `.md`/`.json`.
   - Mandatory least-privilege `permissions` manifest (`network`, `shell`, `filesystem`, `secrets_access: false`).
   - Runs `verify.py --self-test` against passing and failing fixtures in `examples/`.
   - You can also paste any `SKILL.md` or `vericrate.json` into the live client-side linter on the homepage (no server upload) — there is a "Threat Sample" button if you want to see what it catches.

3. **12 bilingual (EN/KO) seed packs in `/library`:**
   - **Track A (Operational SOPs):** `zero-error-financial-reconciler` (exact Python `Decimal` checks), `citation-verified-research-brief` (live arXiv/CrossRef/DataCite verification), `contract-clause-risk-auditor`, `compliance-change-diff-reviewer`, `b2b-vendor-security-triage`, `async-technical-comms-hygiene`.
   - **Track B (Technical & Verification):** `agent-skill-security-auditor` (audits third-party `SKILL.md`, `.mdc`, and MCP JSON configs), `external-oss-pr-guardian`, `lean4-statement-spec-isolator`, `palomar-submission-preflight`, `zero-float-algorithm-benchmark`, `incentive-mechanism-sanity-checker`.

4. **Read-only MCP Discovery Server (`@vericrate/mcp`, Official MCP Registry `io.github.kpcpark/vericrate`):**
   ```json
   {
     "mcpServers": {
       "vericrate": {
         "command": "npx",
         "args": ["-y", "@vericrate/mcp", "--catalog-url", "https://vericrate.pages.dev/catalog.json"]
       }
     }
   }
   ```
   Exposes `search_vericrate`, `get_item_receipt`, and `get_install_instructions`.

**Links:**
- Live catalog & browser Tier 0 linter: https://vericrate.pages.dev/library
- GitHub (MIT, CLI + GitHub Action + MCP server): https://github.com/kpcpark/vericrate
- Request or submit a pack via structured GitHub Issue: https://vericrate.pages.dev/wanted

*(Independent open-source project; not affiliated with or endorsed by Anthropic or any external organization. All feedback and pack requests welcome asynchronously in the comments or via GitHub Issues.)*
```

---

## 3. Reddit — `r/leanprover`

### Title

```text
VeriCrate (MIT): Fast static Lean 4 / Palomar pre-flight CLI & GitHub Action + commit-SHA pinned registry of 29 MIT Lean 4 formalizations
```

### Body

```markdown
I put together a small open-source static pre-flight tool and commit-SHA-pinned catalog called **VeriCrate** (`v0.1.1`, MIT) for Lean 4 repositories.

**1. Fast Static Lean 4 / Palomar Pre-Flight (no Mathlib rebuild required)**
Run locally (`pip install vericrate` or `uvx vericrate`) or drop in as a zero-dependency composite GitHub Action:

```yaml
- uses: kpcpark/vericrate@v0.1.1
  with:
    mode: lean
    target: .
```

Or locally:
```bash
uvx vericrate check lean ./my-lean4-repo --json
```

What `vericrate check lean` checks statically:
- Scans exported `.lean` sources for `sorry`, custom `axiom`, `native_decide`, `unsafe`, `implemented_by`, `@[extern`, `@[csimp`, `partial`, `IO.`, and `run_cmd`.
- Checks proof-free `*Statement.lean` isolation (no tactic `by` proofs, no `sorry`, Mathlib-only imports).
- Validates `formalization.yaml` required fields and closed `relationship` values, checks `Challenge.lean` / `Solution.lean` separation, and verifies 64-hex `Statement.lean` SHA-256 hashes inside `REVIEW_GUIDE.md` when present.
- Also includes `vericrate check citations <file>` for live `arXiv` / `CrossRef` / `DataCite` citation existence and scope-term checks (pure Python stdlib).

**2. Commit-SHA Pinned `/registry` Catalog (29 public MIT Lean 4 v4.36.0 repos)**
To test the schema and badge pipeline end-to-end, I indexed 29 of my own public MIT Lean 4 (`v4.36.0`) formalizations — **376,035 Lean lines across 331 files**, all `0 sorry` and standard axioms only, each with a Zenodo archival DOI, 21 with proof-free `*Statement.lean` files, and 7 cross-linked to their public Palomar Registry entries.

Each `/registry/<slug>` page exposes:
- Exact 40-hex `commit_sha`, release tag, toolchain, Lean line/file count, and machine-readable `/receipts/<slug>.json`.
- Copy-paste static SVG verification badge (`/badge/<slug>.svg`) pinned to the short commit SHA.

**3. Two Lean-Focused Agent Skill Packs (MIT)**
If you use coding agents alongside Lean 4, `/library` also includes two deterministic-verifier packs (`vericrate add <slug> --target claude|cursor|codex|antigravity`):
- `lean4-statement-spec-isolator`
- `palomar-submission-preflight`

**Links:**
- Registry: https://vericrate.pages.dev/registry
- Submit an MIT/Apache-2.0 Lean 4 repo: https://vericrate.pages.dev/submit
- Source & Action (MIT): https://github.com/kpcpark/vericrate

*(Independent researcher project; no affiliation with or endorsement by the Lean FRO, Mathlib, Palomar Registry, or any university. Feedback on false positives/negatives in the static Lean scanner or schema fields is very welcome asynchronously via comments or GitHub Issues.)*
```

---

## 4. X (Twitter) — Thread & Single-Post Variants

### Variant A: 4-Post Engineering Thread

**Post 1 (attach link `https://vericrate.pages.dev` to render the `1200x630` OG card):**
```text
Shipped VeriCrate v0.1.1 (MIT): a SHA-256 content-pinned registry & package manager for Lean 4 formal specifications (/registry) and audit-ready AI agent packs (/library).

Zero-clone install across Claude Code, Cursor, Codex, Antigravity & MCP:
https://vericrate.pages.dev
```

**Post 2 (Tier 0 Safety Gate & Fail-Closed CLI):**
```text
Third-party SKILL.md files and agent rules usually have zero static security screening or hash pinning.

VeriCrate's `vericrate check pack` runs a pure-stdlib Tier 0 gate:
- Python AST RCE blocker (no subprocess/eval/exec/.env reads)
- Hidden Unicode/bidi & prompt-injection scan
- Least-privilege permission card (`secrets_access: false`)
- Deterministic `verify.py --self-test` + immutable SHA-256 pin

`uvx vericrate add zero-error-financial-reconciler --target claude` verifies the exact SHA-256 before writing a single byte.
```

**Post 3 (Wing 1 `/registry` + 3-in-1 GitHub Action):**
```text
The same engine powers `/registry` and a zero-dep 3-in-1 GitHub Action (`kpcpark/vericrate@v0.1.1`):
- `mode: pack` — Tier 0+1 agent pack audit
- `mode: lean` — Fast static Lean 4 / Palomar pre-flight (no Mathlib rebuild)
- `mode: citations` — Live arXiv / CrossRef / DataCite audit

41 items indexed today: 29 MIT Lean 4 repos (376,035 lines, 0 sorry, Zenodo DOIs) + 12 free EN/KO agent packs.
```

**Post 4 (Zero-secret OIDC + MCP + Open Submissions):**
```text
Built on a $0/mo static stack (Cloudflare Pages + Workers) with zero-secret OIDC releases across PyPI (`vericrate`), npm (`vericrate`, `@vericrate/mcp` w/ SLSA provenance), and the Official MCP Registry (`io.github.kpcpark/vericrate`).

Source (MIT), live browser linter, and structured submission templates:
https://github.com/kpcpark/vericrate
```

### Variant B: Single Concise Post

```text
Released VeriCrate v0.1.1 (MIT): a fail-closed SHA-256 registry, 3-in-1 CLI/GitHub Action, and read-only MCP server for Lean 4 formal specs (29 MIT repos, 376K lines, 0 sorry) and Tier-0-screened AI agent packs (12 free EN/KO packs for Claude, Cursor, Codex, Antigravity & MCP).

Try `uvx vericrate add <slug> --target claude` or the browser Tier 0 linter:
https://vericrate.pages.dev
https://github.com/kpcpark/vericrate
```

---

## 5. Dev.to Technical Article Draft

```markdown
---
title: "VeriCrate v0.1.1: Fail-Closed SHA-256 Verification for AI Agent Packs and Lean 4 Formal Specs"
published: false
description: "How VeriCrate combines a zero-dependency static Tier 0 safety gate, deterministic verifiers, 5-target agent mounting, and commit-pinned Lean 4 receipts on a $0/month static stack."
tags: opensource, security, mcp, ai
canonical_url: https://vericrate.pages.dev/
---

Coding agents increasingly rely on reusable instruction packs — Claude Code `SKILL.md` folders, Cursor `.cursor/rules/*.mdc` files, Codex `AGENTS.md` blocks, and MCP server configs. Yet most agent packs are distributed as unpinned text files with:

- no static screening for hidden bidirectional Unicode characters or prompt-override patterns,
- no declared permission manifest (`network`, `shell`, `filesystem`, `secrets_access`),
- no deterministic self-test script verifying the agent's output, and
- no cryptographic hash check at install time.

On the formal verification side, public Lean 4 repositories face a parallel discoverability and pre-flight gap: contributors often want a fast static check for `sorry`, custom axioms, meta-overrides (`native_decide`, `unsafe`, `implemented_by`, `@[extern]`), proof-free `*Statement.lean` isolation, and citation validity without waiting for a full Mathlib rebuild.

I built **[VeriCrate](https://vericrate.pages.dev)** (`v0.1.1`, MIT) to handle both with one unified `VerifiedItem` v1 JSON Schema, one zero-dependency Python stdlib verification engine, one static catalog (`$0/month` on Cloudflare Pages), and one read-only MCP discovery server (`@vericrate/mcp`).

## 1. Fail-Closed Remote Mounting Across 5 Agent Runtimes

Any free pack in `/library` can be installed without cloning the monorepo:

```bash
# Claude Code -> .claude/skills/<slug>/SKILL.md + verify.py + examples/
uvx vericrate add zero-error-financial-reconciler --target claude

# Also supports: cursor | codex | antigravity | mcp
uvx vericrate add agent-skill-security-auditor --target cursor
```

During installation, the CLI:

1. Fetches `https://vericrate.pages.dev/catalog.json` and reads the item's pinned 64-hex `bundle_sha256`.
2. Downloads every canonical file listed for the pack into a temporary staging directory.
3. Recomputes the canonical normalized `bundle_sha256` locally.
4. Refuses to write a single file to the target workspace if any byte mismatches the catalog pin or attempts path traversal.

## 2. The Tier 0 Safety Gate & Deterministic Verifiers

Every pack in `/library` must pass `vericrate check pack <dir>` before indexing (and VeriCrate enforces **Zero Pay-to-Win**: verification pass criteria never relax for any tier):

- **Static AST scan on bundled Python verifiers (`verify.py`):** Blocks banned imports and calls (`subprocess`, `os.system`, `os.popen`, `eval`, `exec`, `compile`, `socket`, `ctypes`) and credential-file access (`.env`, SSH keys).
- **Instruction hygiene scan:** Scans `.md`, `.txt`, `.json`, and `.yaml` files for hidden Unicode/bidi control characters (`U+202A..202E`, `U+2066..2069`, `U+200B..200F`), pipe-to-shell commands (`curl ... | sh`), and prompt-injection patterns.
- **Explicit Permission Card:** Every pack declares `network`, `shell`, `filesystem`, and `secrets_access: false`.
- **Tier 1 Self-Test:** Runs `verify.py --self-test` against passing and failing fixtures under `examples/`.

You can test the Tier 0 instruction and manifest scanner directly in the browser on [vericrate.pages.dev](https://vericrate.pages.dev) (click **Threat Sample** to inspect sample findings locally).

## 3. Drop-In 3-in-1 Composite GitHub Action

Repositories can run all three diagnostic modes in CI with zero external dependencies (`kpcpark/vericrate@v0.1.1`):

```yaml
name: VeriCrate Pre-Flight Gate
on: [push, pull_request]
permissions:
  contents: read
jobs:
  vericrate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: kpcpark/vericrate@v0.1.1
        with:
          mode: pack # pack | citations | lean
          target: ./packs/zero-error-financial-reconciler
```

- `mode: pack` — Tier 0 Safety Gate + Tier 1 self-test + `bundle_sha256` output.
- `mode: citations` — Live `arXiv`, `CrossRef`, and `DataCite` verification (HTTP restricted strictly to those three hosts) plus optional `--scope-terms` overlap checks.
- `mode: lean` — Fast static Lean 4 / Palomar pre-flight checking `*Statement.lean`, `sorry`, custom axioms, meta-overrides, `formalization.yaml`, and `REVIEW_GUIDE.md` SHA-256 pins.

## 4. Machine-Readable Discovery & Read-Only MCP

Everything published in VeriCrate is statically generated by `vericrate build-catalog`:

- `/catalog.json` — Unified catalog of 41 verified items (29 MIT Lean 4 specs spanning 376,035 lines with `0 sorry` + 12 free bilingual EN/KO AI agent packs).
- `/llms.txt` and `/.well-known/vericrate.json` — Agent-friendly discovery metadata.
- `/receipts/<slug>.json` and `/badge/<slug>.svg` — Immutable verification receipts and embeddable SVG badges.
- `@vericrate/mcp` (published on npm with OIDC SLSA provenance and registered on the Official MCP Registry as `io.github.kpcpark/vericrate`):

```json
{
  "mcpServers": {
    "vericrate": {
      "command": "npx",
      "args": [
        "-y",
        "@vericrate/mcp",
        "--catalog-url",
        "https://vericrate.pages.dev/catalog.json"
      ]
    }
  }
}
```

## 5. Submitting a Pack or Lean 4 Repository

Public submissions are free and automated through CI. Run `vericrate init <dir>` and `vericrate check pack` (or `vericrate check lean`), then open a PR or use the structured GitHub Issue forms at [vericrate.pages.dev/submit](https://vericrate.pages.dev/submit) or [vericrate.pages.dev/wanted](https://vericrate.pages.dev/wanted).

---

*Maintained by Yoon-Jong Lee (`@kpcpark`) — Independent researcher; author of open-source Lean 4 verified repositories; open-source formal-economics contributor. VeriCrate is an independent clean-room open-source project and implies no affiliation with or endorsement by any university or external registry.*
```

---

## 6. Pre-Posting Checklist & Async Engagement Protocol

Before manually publishing any draft above:

1. **Verify OG Card Rendering:** Confirm `https://vericrate.pages.dev/og-card.png` returns HTTP `200` (`Content-Type: image/png`, `1200x630`) and `index.html` includes `og:image` and `twitter:image`.
2. **Verify Issue Forms:** Confirm `https://github.com/kpcpark/vericrate/issues/new/choose` displays all three structured forms (`pack-submission.yml`, `registry-spec-submission.yml`, `wanted-pack-request.yml`).
3. **Verify Remote Install Smoke Test:** Run `uvx vericrate add zero-error-financial-reconciler --target claude` in an empty temporary folder outside the repo.
4. **Async Engagement Discipline:**
   - Answer technical questions concisely with direct links to code, receipts, or tests.
   - Keep all communication 100% asynchronous (GitHub Issues, PRs, public thread replies; no live calls/meetings).
   - Never claim affiliation with or endorsement from external universities, Lean FRO, Mathlib, Palomar Registry, or AI vendors.
   - Route pack requests to `/wanted` (`wanted-pack-request.yml`) and submissions to `/submit` (`pack-submission.yml` / `registry-spec-submission.yml`).
