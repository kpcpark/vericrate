# VeriCrate — Clean-Room Async Launch Kit (`docs/LAUNCH_KIT.md`)

> **Status:** Drafts ready for maintainer review — **DO NOT auto-post without explicit approval.**
> **Policy:** 100% factual, zero-hype, 100% asynchronous communication (no live calls/meetings offered), clean-room isolated, and strictly independent (no implied affiliation with or endorsement by any university, Lean FRO, Mathlib, Palomar Registry, Anthropic, Cursor, OpenAI, or any external organization).

---

## 0. Verified Live Facts Snapshot (`v0.2.3`)

Every figure below is verified directly against `packages/web/public/catalog.json` (`vericrate-cli/0.2.3`), automated test runs, and live published endpoints before posting:

| Surface | Verified Value |
| :--- | :--- |
| **Live Web & Catalog** | https://vericrate.pages.dev (`100% free & open`, `$0/month` static Cloudflare Pages, `vericrate-cli/0.2.3`) |
| **GitHub Repository & Action** | https://github.com/kpcpark/vericrate (`MIT`, release `v0.2.3`, `kpcpark/vericrate@v0.2.3` — 5 modes: `pack`, `citations`, `lean`, `lean-kernel`, `semantic`) |
| **PyPI Package** | `vericrate==0.2.3` (OIDC Trusted Publishing; verified live via `uvx vericrate`) |
| **npm Packages** | `vericrate@0.2.3` and `@vericrate/mcp@0.2.3` (npm OIDC + SLSA Provenance; zero stored npm tokens) |
| **Official MCP Registry** | `io.github.kpcpark/vericrate` (`v0.2.3`, GitHub OIDC) |
| **Catalog Total** | **41 verified open items** on unified `VerifiedItem` v1 JSON Schema (`100% free & MIT`) |
| **Wing 1 (`/registry`)** | **29 public MIT Lean 4 formalizations** (`leanprover/lean4:v4.36.0`, **376,035** Lean lines across **331** files, `0 sorry`, standard axioms only, **29/29** Zenodo DOIs, **21** Tier 2 / **8** Tier 1, **21** proof-free `*Statement.lean` files, **7** indexed in Palomar Registry) |
| **Wing 2 (`/library`)** | **12 free production AI agent packs** (English seed catalog; community packs in any language welcome via PR — **6** Track A Enterprise SOPs + **6** Track B Technical & Verification packs): **11,605** total pack lines (**1,005** lines of `SKILL.md` + **10,600** lines of deterministic Python stdlib `verify.py` parsers, **89** fixture files, **81/81** self-test cases passing) |
| **Real-World File Parsers** | Direct verification of Markdown GFM P&L tables & CSV ledgers (`Decimal ROUND_HALF_UP`, 11 ISO 4217 currencies + executive prose sync), raw `.md`/`.txt` commercial contracts, real Lean 4 repos (`*Statement.lean`, `REVIEW_GUIDE.md`, `formalization.yaml`), live arXiv/CrossRef/DataCite briefs, third-party `SKILL.md`/`.mdc`/MCP JSON configs, unified git diffs, vendor security questionnaires, and exact rational benchmarks |
| **Live Browser Quick Linter** | 100% client-side Tier 0 pre-flight on https://vericrate.pages.dev for `SKILL.md`, `vericrate.json`, and Lean 4 (`.lean`), including local file loading via browser `FileReader` (512 KB cap, UTF-8/NUL validation, extension-based mode detection, 0 bytes uploaded) |
| **3-Tier Hybrid Verification** | **Tier 0+1** hardened Fail-Closed Safety Gate + deterministic `verify.py`, **Tier 2** `check lean-kernel` (`lake build`, `lean4checker`, `#print axioms` standard-only, Comparator, GitHub OIDC `actions/attest-build-provenance@v2` receipt), **Tier 3** `check semantic` model-neutral BYOK Open Rubric v1 (`openai` / `anthropic` / `gemini`, deterministic `prompt_sha256` & `input_sha256`, offline `--dry-run`) |
| **Multilingual Tier 0 Scope** | Extension allowlist, path-traversal guards, Python AST blocking, Trojan Source Bidi / Unicode Tag Block (`U+E0000–E007F`) / Variation Selector (`U+FE00–FE0F`, `U+E0100–E01EF`) controls, NFKC normalization, `secrets_access: false`, and canonical SHA-256 pinning (`docs/CANONICALIZATION.md`) apply uniformly to every pack regardless of language; static `SKILL.md` prompt-injection regexes currently cover English baseline patterns |
| **Security & Automated Tests** | **90/90 tests passing** (**76** Python tests incl. **10 adversarial security suites** covering 50+ attack vectors: `.sh`/`.ps1`/`.js`/binaries, `../escape.py` path traversal, `U+202E` Bidi / `U+E0000` Tag Block / Variation Selectors / NFKC fullwidth bypasses, `getattr`/`__builtins__`/`importlib` AST bypasses, `.env`/SSH/undeclared URLs, 1-byte `bundle_sha256` tamper, `secrets_access: true`, read-only write attempts, zero-execution proof on Tier 0 failure, UTF-8 BOM & malformed-input resilience across all 12 `verify.py` scripts, Lean kernel BOM/`section`/fail-closed axiom checks, malformed `check semantic` JSON + **6** MCP server tests + **5** Worker tests + **3** Web linter/markdown/local-file security tests) |
| **PR Auto-Verification** | Read-only `.github/workflows/pr-submission-verify.yml` (`pull_request`, `contents: read`, never `pull_request_target`) auto-auditing submitted packs & registry records for Tier 0, duplicate IDs, and duplicate SHA-256 |
| **Agent Targets Supported** | 5 native layouts: Claude Code (`.claude/skills/<slug>/`), Cursor (`.cursor/rules/<slug>.mdc` + co-located `.cursor/rules/<slug>/verify.py` & `examples/`), Codex (`.codex/skills/<slug>/` + managed `AGENTS.md` block), Antigravity (`.agents/skills/<slug>/`), MCP (`.vericrate/mcp-config.json`) |
| **Machine Endpoints** | `/catalog.json`, `/llms.txt`, `/sitemap.xml`, `/.well-known/vericrate.json`, `/receipts/<slug>.json`, `/badge/<slug>.svg`, `/packs/<slug>/` |
| **Maintainer Bio (Factual)** | Yoon-Jong Lee (`@kpcpark`) — Independent researcher; author of open-source Lean 4 verified repositories; open-source formal-economics contributor. |

---

## 1. Show HN (Hacker News)

### Title (72 chars — under 80-char HN limit)

```text
Show HN: VeriCrate – SHA-256 pinned registry for Lean 4 & AI agent packs
```

### URL

```text
https://vericrate.pages.dev
```

### Top Comment (Native HN plain-text format — post immediately after submission)

```text
Hi HN — I built VeriCrate (MIT, v0.2.3, 100% free & open) to address two supply-chain and verification gaps I kept running into across Lean 4 formalizations and coding-agent skill files (SKILL.md, .cursor/rules/*.mdc, AGENTS.md):

1. Third-party AI agent skill packs are usually copied from mutable repos with no extension allowlist, no static AST/bidi/tag-block/NFKC prompt-injection gate, no declared permission boundary, no cryptographic hash pin, and no deterministic verifier that checks real files (Markdown tables, raw contracts, diffs, MCP configs).
2. Public Lean 4 repos rarely ship both a fast static pre-flight (no Mathlib rebuild) and a reproducible kernel/OIDC + transparent semantic scope audit workflow.

VeriCrate puts both wings on one unified JSON Schema (VerifiedItem v1), one zero-dependency Python stdlib 3-tier verification engine, one $0/mo static site (Cloudflare Pages), and one read-only MCP discovery server:

- Transparent 3-tier hybrid verification (CLI via uvx & composite GitHub Action kpcpark/vericrate@v0.2.3):
  * Tier 0+1 (vericrate check pack / check lean / check citations): Fail-Closed extension allowlist (blocks .sh/.ps1/.js/binaries & NUL/invalid-UTF-8 files), path-traversal guard, Python AST blocker (RCE, getattr/__builtins__/importlib reflection, read-only write attempts, .env/SSH reads), hidden Unicode scanner (Bidi, Unicode Tag Block U+E0000-E007F, Variation Selectors U+FE00-FE0F & U+E0100-E01EF), NFKC-normalized prompt-injection/exfil rules, canonical bundle_sha256 (specified in docs/CANONICALIZATION.md), isolated verify.py --self-test (guaranteed never to execute if Tier 0 fails), live arXiv/CrossRef/DataCite citation checks, and fast static Lean 4 / Palomar pre-flight.
  * Tier 2 (vericrate check lean-kernel): Real lake build + lean4checker + fail-closed #print axioms (strictly propext, Classical.choice, Quot.sound) + Challenge/Solution comparator + GitHub OIDC receipt compatible with actions/attest-build-provenance@v2.
  * Tier 3 (vericrate check semantic): Model-neutral BYOK semantic scope auditor on published Open Rubric v1 (vacuous_hypothesis, definition_gaming, claim_scope_inflation, untested_edge_cases) supporting OpenAI (and OpenAI-compatible --base-url), Anthropic, and Gemini with deterministic prompt_sha256/input_sha256 and offline --dry-run.

- 5-target Fail-Closed remote installer (zero repo clone required):

  uvx vericrate add zero-error-financial-reconciler --target claude

  Also mounts native layouts for cursor (.cursor/rules/<slug>.mdc + co-located verify.py & examples/), codex (.codex/skills/ + idempotent AGENTS.md block), antigravity, and mcp. Recomputes canonical bundle_sha256 locally and refuses to write a single byte if even 1 byte mismatches the catalog pin.

- What is live right now (41 free MIT items):
  * /registry: 29 public MIT Lean 4 (v4.36.0) repositories (376,035 lines across 331 files, 0 sorry, standard axioms only, 29/29 Zenodo DOIs, 21 with proof-free *Statement.lean, 7 indexed on Palomar).
  * /library: 12 production packs (English seed catalog; community packs in any language welcome via PR) totaling 11,605 lines (10,600 lines of Python stdlib verify.py parsers + 1,005 lines of SKILL.md, 89 fixtures, 81/81 self-tests). They parse real Markdown P&L tables/CSVs (Decimal ROUND_HALF_UP), raw commercial contracts, Lean 4 repos, third-party SKILL.md/MCP JSON configs, git diffs, and citation briefs directly.

- Security & release hygiene:
  * 90 automated tests passing (76 Python including a 10-category adversarial security suite of 50+ attack vectors + 6 MCP + 5 Worker + 3 Web linter/markdown/local-file security tests), plus a read-only PR auto-verification workflow (pull_request, contents: read, never pull_request_target).
  * Zero-secret OIDC releases across PyPI (vericrate==0.2.3), npm (vericrate@0.2.3 & @vericrate/mcp@0.2.3 with SLSA provenance), and Official MCP Registry (io.github.kpcpark/vericrate).
  * Live client-side browser linter on the homepage supporting paste or local file loading (FileReader, 512 KB cap, UTF-8/NUL checks, astral-plane codePointAt Unicode & NFKC checks) for SKILL.md, vericrate.json, and Lean 4 (.lean) with 0 bytes uploaded.

Open engineering questions I would love feedback on:
- Tier 0 static AST + extension allowlist + bidi/injection screening blocks concrete supply-chain traps, and Tier 3 Open Rubric v1 audits prose-vs-code scope with your own model key. What additional static invariants or sandbox isolation primitives would you want before trusting community-submitted agent packs?
- For Tier 2 check lean-kernel, what additional metadata or comparator checks would make OIDC-attested Lean 4 receipts most useful for formal-math reviewers?

Repo (MIT): https://github.com/kpcpark/vericrate
Web & live linter: https://vericrate.pages.dev
Machine index: https://vericrate.pages.dev/llms.txt and https://vericrate.pages.dev/catalog.json

Happy to answer technical questions here or asynchronously via GitHub Issues/PRs.
```

---

## 2. Reddit — `r/ClaudeAI`

### Title

```text
VeriCrate v0.2.3 (MIT, 100% Free): Fail-closed SHA-256 package manager, hardened Tier-0 security scanner & real-file verifiers for Claude Code SKILL.md packs (+ MCP server)
```

### Body

````markdown
I built a 100% free, open-source, zero-dependency tool called **VeriCrate** (`v0.2.3`, MIT) to statically screen, SHA-256 pin, and install verified `SKILL.md` agent packs into Claude Code (plus Cursor, Codex, Antigravity, and MCP).

**Why I built it:**
Most shared `SKILL.md` files and agent rules are copied from unpinned repos with no static screening for hidden Unicode/bidi/tag-block spoofing, NFKC prompt overrides, undeclared URLs, or dynamic Python bypasses—and no deterministic verifier that checks the actual files the agent produces (Markdown financial tables, raw contracts, git diffs, MCP configs).

**What's live in `v0.2.3` (100% free & MIT):**

1. **One-line remote install with Fail-Closed SHA-256 verification (zero repo clone):**
   ```bash
   uvx vericrate add zero-error-financial-reconciler --target claude
   ```
   Downloads the pack from `https://vericrate.pages.dev`, recomputes the canonical `bundle_sha256` across all files (`SKILL.md`, `verify.py`, `examples/` — spec in `docs/CANONICALIZATION.md`), and refuses to write a single byte if even 1 byte mismatches the catalog pin or attempts `../` path traversal. (Also supports `--target cursor`, `codex`, `antigravity`, and `mcp`.)

2. **Hardened Tier 0 Static Safety Gate + 10-Class Adversarial Security Suite (`vericrate check pack <dir>`):**
   - **Extension allowlist:** Blocks `.sh`, `.ps1`, `.js`, `.mjs`, executables, and disguised NUL/invalid-UTF-8 binaries.
   - **Hardened Python AST blocker:** Blocks `subprocess`, `os.system`, `eval`/`exec`, `getattr`/`__builtins__`/`importlib`/`operator.attrgetter` obfuscation, `.env`/SSH key reads, and file writes under `filesystem: read-only`.
   - **Hidden Unicode & NFKC injection scan:** Catches `U+202E` Bidi Trojan Source, Unicode Tag Block (`U+E0000–E007F`), and Variation Selectors (`U+FE00–FE0F`, `U+E0100–E01EF`) in both `SKILL.md` and `verify.py`, plus NFKC-normalized pipe-to-shell exfil and prompt overrides.
   - **Zero-execution guarantee:** Verified by adversarial tests (76 Python tests incl. 10 attack classes + 3 web security tests) that `verify.py` never executes if any Tier 0 Safety or Schema check fails.
   - You can also paste or load any local `SKILL.md`, `vericrate.json`, or `.lean` file (via browser `FileReader`, 512 KB cap, UTF-8/NUL validation) directly on the homepage with 0 bytes uploaded.

3. **12 production packs (`10,600` lines of stdlib `verify.py` + `1,005` lines of `SKILL.md`, `89` fixtures, `81/81` self-tests; English seed catalog, community packs in any language welcome via PR):**
   - **Track A (Operational SOPs):**
     - `zero-error-financial-reconciler` (`1,912`L `verify.py` — parses real Markdown GFM P&L tables, CSV ledgers & JSON with exact `Decimal ROUND_HALF_UP`, 11 ISO 4217 currencies & executive prose alignment)
     - `contract-clause-risk-auditor` (`796`L — parses raw `.md`/`.txt` commercial contracts for missing mandatory clauses & toxic patterns)
     - `citation-verified-research-brief` (`926`L — live arXiv/CrossRef/DataCite verification)
     - `compliance-change-diff-reviewer` (`683`L), `b2b-vendor-security-triage` (`772`L), `async-technical-comms-hygiene` (`417`L)
   - **Track B (Technical & Verification):**
     - `agent-skill-security-auditor` (`1,107`L — audits third-party `SKILL.md`, `.mdc`, and MCP `mcpServers` JSON configs)
     - `external-oss-pr-guardian` (`868`L), `lean4-statement-spec-isolator` (`850`L), `palomar-submission-preflight` (`636`L), `zero-float-algorithm-benchmark` (`642`L), `incentive-mechanism-sanity-checker` (`991`L)

4. **Model-Neutral BYOK Tier 3 Semantic Scope Audit (`vericrate check semantic`):**
   - Published Open Rubric v1 (`vacuous_hypothesis`, `definition_gaming`, `claim_scope_inflation`, `untested_edge_cases`) across OpenAI (and OpenAI-compatible `--base-url`), Anthropic, and Gemini, with `--dry-run` offline hashing (`prompt_sha256`, `input_sha256`) and Fail-Closed JSON validation.

5. **Read-only MCP Discovery Server (`@vericrate/mcp@0.2.3`, Official MCP Registry `io.github.kpcpark/vericrate`):**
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
- GitHub (MIT, CLI + GitHub Action + read-only PR auto-verifier + MCP server): https://github.com/kpcpark/vericrate
- Request or submit a pack via PR or GitHub Issue: https://vericrate.pages.dev/wanted

*(Independent open-source project; not affiliated with or endorsed by Anthropic or any external organization. All feedback and pack requests welcome asynchronously in the comments or via GitHub Issues/PRs.)*
````

---

## 3. Reddit — `r/leanprover`

### Title

```text
VeriCrate v0.2.3 (MIT): 3-tier Lean 4 verification CLI & GitHub Action (static pre-flight, kernel/axiom/OIDC receipts, BYOK Open Rubric v1) + 29 commit-pinned MIT Lean 4 repos
```

### Body

````markdown
I released **VeriCrate `v0.2.3`** (MIT, 100% free & zero-dependency Python stdlib) — a 3-tier verification CLI, composite GitHub Action, and commit-SHA-pinned catalog for public Lean 4 repositories.

**1. Transparent 3-Tier Lean 4 Verification (`uvx vericrate` or `kpcpark/vericrate@v0.2.3` Action)**

- **Tier 1 — Fast Static Lean 4 / Palomar Pre-Flight (no Mathlib rebuild):**
  ```bash
  uvx vericrate check lean ./my-lean4-repo --json
  ```
  Scans exported `.lean` sources (stripping nested block comments and strings) for `sorry`, custom `axiom`, `native_decide`, `unsafe`, `@[implemented_by]`, `@[extern]`, `@[csimp]`, `partial`, `IO.`, and `run_cmd`; validates proof-free `*Statement.lean` isolation, `formalization.yaml` fields, `Challenge.lean`/`Solution.lean` separation, and `REVIEW_GUIDE.md` 64-hex SHA-256 pins. You can also paste or load local `.lean` files directly in the live browser linter at `https://vericrate.pages.dev` (100% browser-local via `FileReader`, 0 bytes uploaded).

- **Tier 2 — Real Kernel Build, Axiom Audit, Comparator & GitHub OIDC Receipt:**
  ```yaml
  - uses: kpcpark/vericrate@v0.2.3
    with:
      mode: lean-kernel
      target: .
      receipt-out: tier2-receipt.json
  - uses: actions/attest-build-provenance@v2
    with:
      subject-path: tier2-receipt.json
  ```
  Runs `lake build`, `lean4checker`, and `#print axioms` (Fail-Closed: strictly allowing only `propext`, `Classical.choice`, and `Quot.sound`), runs Challenge/Solution Comparator checks when present, and emits an OIDC-compatible Tier 2 JSON receipt bound to the exact 40-hex commit SHA.

- **Tier 3 — Model-Neutral BYOK Semantic Scope Audit (`Open Rubric v1`):**
  ```bash
  uvx vericrate check semantic ./my-lean4-repo --provider anthropic --dry-run --json
  ```
  Audits `formalization.yaml`, `README.md`, and `*Statement.lean` for vacuous hypotheses, definition gaming, claim-scope inflation, and untested edge cases using your own OpenAI (or OpenAI-compatible `--base-url`), Anthropic, or Gemini key—anchored with deterministic `prompt_sha256` and `input_sha256` (Fail-Closed JSON validation).
  Also includes `uvx vericrate check citations <file>` for live `arXiv` / `CrossRef` / `DataCite` citation existence and scope-term overlap checks.

**2. Commit-SHA Pinned `/registry` Catalog (29 public MIT Lean 4 `v4.36.0` repos)**
To exercise the schema and receipt pipeline end-to-end, `/registry` indexes 29 of my own public MIT Lean 4 (`v4.36.0`) formalizations — **376,035 Lean lines across 331 files**, all `0 sorry` and standard axioms only, **29/29** with Zenodo DOIs, **21** with proof-free `*Statement.lean` files, and **7** cross-linked to their public Palomar Registry entries. Every `/registry/<slug>` page exposes its 40-hex `commit_sha`, `/receipts/<slug>.json`, BibTeX snippet, and copy-paste SVG README badge (`/badge/<slug>.svg`).

**3. Two Lean-Focused Agent Skill Packs (MIT, real-repo parsers)**
For coding agents working alongside Lean 4, `/library` ships two deterministic-verifier packs (`uvx vericrate add <slug> --target claude|cursor|codex|antigravity`):
- `lean4-statement-spec-isolator` (`850`L `verify.py`, audits real `*Statement.lean` files & `REVIEW_GUIDE.md` SHA-256 pins)
- `palomar-submission-preflight` (`636`L `verify.py`, audits `formalization.yaml`, `Challenge.lean`/`Solution.lean`, and trust boundaries)

**Links:**
- Registry & live Lean 4 browser linter: https://vericrate.pages.dev/registry
- Submit an MIT/Apache-2.0 Lean 4 repo (automated read-only PR verifier): https://vericrate.pages.dev/submit
- Source & Action (MIT): https://github.com/kpcpark/vericrate

*(Independent researcher project; no affiliation with or endorsement by the Lean FRO, Mathlib, Palomar Registry, or any university. Feedback on false positives/negatives in the static Lean scanner, Tier 2 kernel verifier, or Open Rubric v1 is welcome asynchronously via comments or GitHub Issues/PRs.)*
````

---

## 4. X (Twitter) — 280-Char Verified Thread & Single-Post Variants

*(Every post below is verified ≤ 280 characters counting URLs as 23 chars via `t.co`.)*

### Variant A: 5-Post Engineering Thread

**Post 1 (renders the `1200x630` `v0.2.3` OG card from `https://vericrate.pages.dev`):**
```text
Shipped VeriCrate v0.2.3 (MIT, 100% free): SHA-256 pinned registry & 3-tier verification engine for Lean 4 formal specs (/registry) and audit-ready AI agent packs (/library).

Zero-clone install for Claude Code, Cursor, Codex, Antigravity & MCP:
https://vericrate.pages.dev
```

**Post 2 (Hardened Tier 0 Safety Gate + Adversarial Suite):**
```text
Shared SKILL.md packs rarely have static security gates or hash pins.

VeriCrate v0.2.3 Tier 0 (90 tests, 10 adversarial suites):
- Extension allowlist (no .sh/.ps1/.js/binaries)
- Python AST blocker (no RCE/getattr/__builtins__/importlib/.env)
- Bidi/Tag/VS Unicode & NFKC block
```

**Post 3 (Real-World Verifier Packs & Fail-Closed Remote Install):**
```text
All 12 free /library packs ship stdlib verifiers (10,600L, 81 self-tests) parsing Markdown P&L tables, contracts, Lean 4 repos & MCP configs. Any language welcome via PR.

Try zero-clone:
uvx vericrate add zero-error-financial-reconciler --target claude
```

**Post 4 (Transparent 3-Tier Hybrid Verification — Tier 1, 2 & 3):**
```text
One CLI & GitHub Action (kpcpark/vericrate@v0.2.3):
- T0+T1: pack gate, live arXiv/DOI citations, static Lean 4
- T2: check lean-kernel (lake build, #print axioms, GitHub OIDC)
- T3: check semantic (BYOK Open Rubric v1: OpenAI/Anthropic/Gemini)

41 free MIT items live.
```

**Post 5 (Zero-Secret OIDC + Official MCP Registry + Open Repo):**
```text
$0/mo static stack (Cloudflare Pages) with zero-secret OIDC releases on PyPI (vericrate==0.2.3), npm (@vericrate/mcp@0.2.3 w/ SLSA provenance), Official MCP Registry (io.github.kpcpark/vericrate) & read-only PR auto-verifier.

MIT repo:
https://github.com/kpcpark/vericrate
```

### Variant B: Single Concise Post

```text
VeriCrate v0.2.3 (MIT, 100% free): 3-tier verification CLI/Action (Tier 0 adversarial gate, Tier 2 Lean kernel/OIDC, Tier 3 BYOK semantic audit) + 29 Lean 4 specs (376K lines) + 12 real-file AI packs (10.6K verifier lines).

https://vericrate.pages.dev
https://github.com/kpcpark/vericrate
```

---

## 5. Dev.to Technical Article Draft

````markdown
---
title: "VeriCrate v0.2.3: Hardened Tier-0 Security, Real-File Verifiers, Lean Kernel OIDC & BYOK Semantic Audits"
published: false
description: "How VeriCrate v0.2.3 combines a 100% free $0/month static stack, adversarial Fail-Closed SHA-256 pack verification, 10,600 lines of stdlib real-file parsers, Lean 4 kernel OIDC receipts, and model-neutral BYOK semantic audits."
tags: opensource, security, mcp, ai
---

Coding agents increasingly rely on reusable instruction packs — Claude Code `SKILL.md` folders, Cursor `.cursor/rules/*.mdc` rules, Codex `AGENTS.md` blocks, and MCP server configs. Yet most shared agent packs are distributed as unpinned text files with:

- no extension allowlist or static AST blocker against obfuscated Python RCE,
- no scanner for Trojan Source bidirectional Unicode (`U+202E`), Unicode Tag Block (`U+E0000–E007F`), Variation Selectors, or NFKC-obfuscated prompt overrides,
- no declared permission boundary (`network`, `shell`, `filesystem`, `secrets_access`),
- no deterministic verifier checking the real Markdown tables, contracts, diffs, or repos the agent produces, and
- no cryptographic hash check at install time.

On the formal verification side, public Lean 4 repositories benefit from a transparent multi-tier pipeline: fast static pre-flight without rebuilding Mathlib, reproducible kernel + `#print axioms` + GitHub OIDC attestation receipts, and an open semantic scope rubric that isn't locked to one closed LLM vendor.

**[VeriCrate](https://vericrate.pages.dev)** (`v0.2.3`, MIT, 100% free & open) unites both wings on one `VerifiedItem` v1 JSON Schema, one zero-dependency Python stdlib engine, one `$0/month` static catalog on Cloudflare Pages, and one read-only MCP discovery server (`@vericrate/mcp@0.2.3`).

## 1. Fail-Closed Remote Mounting Across 5 Agent Runtimes

Every `/library` pack is 100% free and installs anywhere without cloning the monorepo:

```bash
# Claude Code -> .claude/skills/<slug>/SKILL.md + verify.py + examples/
uvx vericrate add zero-error-financial-reconciler --target claude

# Cursor -> .cursor/rules/<slug>.mdc + co-located .cursor/rules/<slug>/verify.py + examples/
uvx vericrate add contract-clause-risk-auditor --target cursor

# Also supports: codex | antigravity | mcp
```

During installation, the CLI fetches `catalog.json`, downloads every canonical bundle file into an isolated staging directory, checks every relative path against `../` traversal, recomputes the canonical `bundle_sha256` locally, and refuses to write a single byte if even 1 byte mismatches the catalog pin.

## 2. Hardened Tier 0 Safety Gate (Verified by 10 Adversarial Attack Suites)

Before indexing or executing a single line of a pack's `verify.py`, `vericrate check pack <dir>` enforces a Fail-Closed Tier 0 Safety & Schema Gate backed by **90 automated tests** (including **10 dedicated adversarial security test classes** covering 50+ bypass scenarios, plus 3 dedicated web linter/markdown/local-file security tests):

- **Strict file-type allowlist & binary guard:** Rejects `.sh`, `.ps1`, `.js`, `.mjs`, `.exe`, `.bin`, and disguised binary/NUL or invalid-UTF-8 payloads inside text extensions.
- **Path-traversal guard:** Rejects `../` or absolute paths in `payload.entrypoint`, `payload.files`, symlinks, and remote/gated bundles (normative spec in `docs/CANONICALIZATION.md`).
- **Hardened Python AST scanner:** Blocks banned imports (`subprocess`, `socket`, `ctypes`, `importlib`, `builtins`, etc.), dynamic reflection (`getattr` obfuscation, `__builtins__`, `__subclasses__`, `operator.attrgetter`, `sys.modules`, `globals`), `.env`/SSH credential access, undeclared URLs, and filesystem writes (`open(..., "w")`, `Path.write_text`, `Path.open("w")`, `mkdir`, `touch`, `rename`, `os.remove`, `shutil.copy`) under `filesystem: "read-only"`.
- **Instruction & code Unicode hygiene:** Scans both text files and Python scripts for hidden Unicode/bidi control characters (`U+202E`, `U+2066..2069`, zero-width chars), Unicode Tag Block (`U+E0000–E007F`), Variation Selectors (`U+FE00–FE0F`, `U+E0100–E01EF`), plus NFKC-normalized pipe-to-shell exfil and prompt-override patterns. (Structural invariants — extension allowlist, path-traversal guards, Python AST blocking, Unicode/bidi/tag controls, `secrets_access: false`, and SHA-256 pinning — are language-agnostic; static `SKILL.md` prompt-injection regexes currently cover English baseline patterns.)
- **Zero-execution proof:** Verified across 6 distinct Tier 0 failure triggers (Bidi, `.sh` file, `secrets_access: true`, hash mismatch, schema violation, AST violation) that `verify.py` is **never** executed when Tier 0 fails.

You can test the client-side browser linter (paste or load local `SKILL.md`, `vericrate.json`, and Lean 4 `.lean` files via browser `FileReader`, 512 KB cap, 0 bytes uploaded) locally at [vericrate.pages.dev](https://vericrate.pages.dev).

## 3. Production Real-File Verifiers (`10,600` Lines of Stdlib Python)

All 12 packs in `/library` (English seed catalog; community packs in any language welcome via PR) ship real-world file parsers totaling **11,605 lines** (`1,005`L `SKILL.md` + `10,600`L `verify.py`, **89** fixtures, **81/81** passing self-tests):

- `zero-error-financial-reconciler` (`1,912`L): Directly parses Markdown GFM P&L tables, CSV ledgers, and JSON with exact `decimal.Decimal` (`ROUND_HALF_UP`), accounting parentheses, 11 global ISO 4217 currencies, currency homogeneity, and executive prose agreement.
- `contract-clause-risk-auditor` (`796`L): Directly parses raw `.md`/`.txt` commercial contracts for missing mandatory baseline clauses and toxic patterns (unlimited liability, unilateral termination/modification, overbroad IP assignment, auto-renewal traps).
- `agent-skill-security-auditor` (`1,107`L): Audits third-party `SKILL.md`, `.mdc`, and MCP `mcpServers` JSON configurations.
- `lean4-statement-spec-isolator` (`850`L) & `palomar-submission-preflight` (`636`L): Audit real Lean 4 repositories, proof-free `*Statement.lean` files, `REVIEW_GUIDE.md` SHA-256 pins, and `formalization.yaml`.

## 4. Transparent 3-Tier Hybrid Verification & GitHub Action (`kpcpark/vericrate@v0.2.3`)

One composite GitHub Action runs all five verification modes with zero external dependencies:

```yaml
name: VeriCrate 3-Tier Verification
on: [push, pull_request]
permissions:
  contents: read
  id-token: write
  attestations: write
jobs:
  verify:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: kpcpark/vericrate@v0.2.3
        with:
          mode: lean-kernel # pack | citations | lean | lean-kernel | semantic
          target: .
          receipt-out: tier2-receipt.json
      - uses: actions/attest-build-provenance@v2
        with:
          subject-path: tier2-receipt.json
```

- **Tier 1 (`pack` / `citations` / `lean`):** Fast static pre-flight, deterministic `verify.py --self-test`, and live `arXiv`/`CrossRef`/`DataCite` citation auditing.
- **Tier 2 (`lean-kernel`):** Reproducible `lake build`, `lean4checker`, `#print axioms` (strictly `propext`, `Classical.choice`, `Quot.sound`), Challenge/Solution Comparator, and GitHub OIDC receipt pinned to the 40-hex commit SHA.
- **Tier 3 (`semantic`):** Model-neutral BYOK semantic scope audit against published **Open Rubric v1** (`vericrate-open-rubric/1.0`: `vacuous_hypothesis`, `definition_gaming`, `claim_scope_inflation`, `untested_edge_cases`) across OpenAI (and OpenAI-compatible `--base-url`), Anthropic, and Gemini—with deterministic `prompt_sha256` & `input_sha256`, offline `--dry-run`, and Fail-Closed JSON validation.

## 5. Read-Only MCP Discovery & Safe PR Auto-Verification

Everything in VeriCrate is statically generated by `vericrate build-catalog`:

- **41 verified items:** 29 MIT Lean 4 specs (`376,035` lines across `331` files, `0 sorry`, 29/29 Zenodo DOIs, 7 Palomar-indexed) + 12 free AI agent packs (English seed catalog; community packs in any language welcome via PR).
- **Official MCP Registry (`io.github.kpcpark/vericrate` `v0.2.3`):** `npx -y @vericrate/mcp@0.2.3 --catalog-url https://vericrate.pages.dev/catalog.json` exposes `search_vericrate`, `get_item_receipt`, and `get_install_instructions`.
- **Safe PR auto-verification:** Public PRs adding packs or registry entries are automatically audited by a read-only `pull_request` workflow (`contents: read`, never `pull_request_target`) checking Tier 0/1, schema compliance, and duplicate ID/SHA-256 collisions.

Public submissions and pack requests are open asynchronously via PR or structured GitHub Issue forms at [vericrate.pages.dev/submit](https://vericrate.pages.dev/submit) and [vericrate.pages.dev/wanted](https://vericrate.pages.dev/wanted).

---

*Maintained by Yoon-Jong Lee (`@kpcpark`) — Independent researcher; author of open-source Lean 4 verified repositories; open-source formal-economics contributor. VeriCrate is an independent clean-room open-source project and implies no affiliation with or endorsement by any university or external registry.*
````

---

## 6. Pre-Posting Checklist & Async Engagement Protocol

Before manually publishing any draft above:

1. **Verify OG Card Rendering:** Confirmed live `https://vericrate.pages.dev/og-card.png` returns HTTP `200` (`Content-Type: image/png`, `1200x630`, `v0.2.3` badge).
2. **Verify Issue Forms & PR Auto-Verifier:** Confirm `https://github.com/kpcpark/vericrate/issues/new/choose` displays all three structured forms (`pack-submission.yml`, `registry-spec-submission.yml`, `wanted-pack-request.yml`).
3. **Verify Remote Install & MCP Smoke Tests:** Verified live in an empty `%TEMP%` folder outside the repo: `uvx vericrate add zero-error-financial-reconciler --target claude` (plus `remove`), `npx vericrate info zero-error-financial-reconciler`, and `npx -y @vericrate/mcp --catalog-url https://vericrate.pages.dev/catalog.json`.
4. **Async Engagement Discipline:**
   - Answer technical questions concisely with direct links to code, receipts, or tests.
   - Keep all communication 100% asynchronous (GitHub Issues, PRs, public thread replies; no live calls/meetings).
   - Never claim affiliation with or endorsement from external universities, Lean FRO, Mathlib, Palomar Registry, Anthropic, Cursor, OpenAI, or any external organization.
   - Route pack requests to `/wanted` (`wanted-pack-request.yml`) and submissions to `/submit` (`pack-submission.yml` / `registry-spec-submission.yml`).
