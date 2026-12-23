# VeriCrate Phase 0 Technical Blueprint (`docs/PHASE0_BLUEPRINT.md`)

> **Historical Architecture Archive:** This blueprint documents the original Phase 0 design. The public `kpcpark/vericrate` repository now focuses on the minimal MIT open-core (`packages/cli`, `packages/mcp`, `schemas/`, `action.yml`, 29 `/registry` specs, and 12 free `/library` packs), while the Cloudflare Pages web app (`https://vericrate.pages.dev`) and License Gate Worker (`https://vericrate-gate.kpcpark.workers.dev`) are deployed separately.
>
> **Goal:** Ship a live, `$0/month`, zero-friction **Phase 0** release of **VeriCrate** (`vericrate`) — combining a verified formal-spec registry (`/registry`), an audit-ready AI agent manual/skill pack library (`/library`), a 3-in-1 60-second pre-flight diagnostic CLI, a 5-target agent installer, and a read-only MCP discovery server — with minimal manual user actions.

---

## 1. Strategic Architecture & Non-Negotiable Constraints

1. **Dual-Wing / Single-Core Design (`VerifiedItem` v1):**
   - Both `/registry` (formal specifications, Lean 4 repositories, citation-audited papers) and `/library` (AI agent operational manuals & technical verification packs) share one unified data schema ([`schemas/verified-item.schema.json`](../schemas/verified-item.schema.json)), one SHA-256 content-pinning verification engine, one creator profile namespace (`/<handle>`), one `/llms.txt`, and one MCP catalog.
2. **Zero-Cost Commercial Launch Stack (`$0/month`):**
   - **Web Hosting:** Cloudflare Pages (commercial use permitted on free tier, unlimited static bandwidth, free `vericrate.pages.dev` preview/live domain; custom domain optional later).
   - **Static Data & Badges:** Pre-built JSON catalog (`catalog.json`), per-item verification receipts, static SVG badges (`/badge/<slug>.svg`), and `/llms.txt` generated deterministically by `vericrate build-catalog`.
   - **No Custody / No PG Overhead in Phase 0:** Phase 0 launches 100% free (zero payment custody, zero tax/PG friction) to build immediate utility, backlinks, SEO, and MCP adoption before flipping on Phase 1 monetization.
3. **5 Security & Trust Invariants (Baked into Phase 0):**
   - **Tier 0 Safety Gate:** Static AST/regex RCE & secret-access blocker on bundled verifier scripts + hidden Unicode/bidi/prompt-injection scan on `SKILL.md` + mandatory `permissions` card + immutable `bundle_sha256`.
   - **Public Spec / Gated Payload:** Public problem spec, failure modes, permissions, receipt, and sample interface are always public; paid payloads stay token-gated in Phase 1+.
   - **Pinned Snapshots:** Every badge & receipt binds exact `commit_sha` / `bundle_sha256`, `verified_at`, and `engine_version`.
   - **Zero Pay-to-Win:** Verification tiers never relax for paid accounts.
   - **Clean-Room Isolation:** Zero copying from private/internal research workspaces; zero implied endorsement from universities or external OSS projects.

---

## 2. Phase 0 Exact Execution Milestones (4 Vertical Slices)

### Milestone 1 — `packages/cli`: 3-in-1 Diagnostics, 5-Target Installer & Catalog Builder

Implement as a clean, zero-dependency (pure Python 3 stdlib via `uv` or Node.js ESM with zero heavy deps — choose **Python 3 stdlib** for rock-solid AST static scanning + zero-dep live HTTP verification, with a thin Node/npx wrapper if desired for `npx vericrate` ergonomics):

1. **`vericrate check pack <dir>` (Tier 0 Safety Gate + Tier 1 Verifier):**
   - Validates `pack.json` / `pack.yaml` against `schemas/verified-item.schema.json`.
   - Scans all `.md`/`.txt`/`.json`/`.yaml` instructions for hidden Unicode bidi/zero-width characters (`U+202A..202E`, `U+2066..2069`, `U+200B..200F`), shell-exfil instructions (`curl ... | sh`, `.env` exfiltration), and undeclared external URLs.
   - Parses all bundled `.py` verifier scripts with Python `ast` and blocks banned imports/calls (`subprocess`, `os.system`, `os.popen`, `eval`, `exec`, `compile`, `socket`, `ctypes`, reading `.env`/`~/.ssh`) unless explicitly allowed in `permissions`.
   - Runs the pack's bundled deterministic self-test (`verify.py` or `tests/`) in isolated mode and computes deterministic `bundle_sha256` across sorted normalized file contents.
   - Outputs machine-readable JSON receipt + human-readable terminal summary.
2. **`vericrate check citations <file>` (Live arXiv/DOI Citation & Scope Auditor):**
   - Pure stdlib HTTP client restricted strictly to `export.arxiv.org`, `api.crossref.org`, and `api.datacite.org`.
   - Extracts `arXiv:<id>` and `10.<prefix>/<suffix>` DOIs from Markdown, LaTeX, or Lean files; verifies live existence, author match, title match, and optional scope-term overlap.
3. **`vericrate check lean <repo-dir>` (Lean 4 / Palomar Pre-Flight Checker):**
   - Pure-static fast pre-flight (no full Mathlib rebuild required for basic triage):
     - Detects proof-free `*Statement.lean` isolation (no `by` proof tactics, no `sorry`, Mathlib-only imports).
     - Scans exported `.lean` sources for `sorry`, `axiom `, `native_decide`, `unsafe`, `implemented_by`, `@[extern`, `@[csimp`, `partial `, `IO.`, `run_cmd`.
     - Validates `formalization.yaml` required fields & closed `relationship` values, checks `Challenge.lean` vs `Solution.lean` hygiene, and verifies `REVIEW_GUIDE.md` 64-hex `Statement.lean` SHA-256 match if present.
4. **`vericrate init <dir-or-github-url>` (Zero-Friction Onboarding):**
   - Auto-detects `SKILL.md`, `Statement.lean`, `formalization.yaml`, `README.md`, and `LICENSE` to generate a ready-to-edit `vericrate.json` manifest in seconds.
5. **`vericrate add <slug> --target claude|cursor|codex|antigravity|mcp` (Write Once, Mount Everywhere):**
   - Converts a canonical VeriCrate pack into the exact native layout for:
     - `claude`: `.claude/skills/<slug>/SKILL.md` + verifier assets
     - `cursor`: `.cursor/rules/<slug>.mdc` (with frontmatter)
     - `codex`: `AGENTS.md` modular snippet / `.codex/skills/<slug>/SKILL.md`
     - `antigravity`: `.agents/skills/<slug>/SKILL.md`
     - `mcp`: JSON snippet for MCP server config
6. **`vericrate build-catalog`:**
   - Validates every entry in `registry/` and `packs/`, runs Tier 0+1 checks on all local packs, writes `packages/web/public/catalog.json`, `packages/web/public/llms.txt`, `packages/web/public/sitemap.xml`, and clean static SVG badges (`packages/web/public/badge/<slug>.svg`).

---

### Milestone 2 — `/registry` Seed Catalog (Public Open-Source MIT Formalizations)

- Build a clean importer script (`packages/cli/import_public_catalog.py`) that ingests **strictly public MIT repository metadata** (GitHub URL, release tag, commit SHA, Zenodo Concept/Version DOI, `Statement.lean` path/line count, Lean toolchain `v4.36.0`, public Palomar ID where published) for the 29 open-source MIT formalizations under `github.com/kpcpark/*`.
- **Hard Firewall:** Import only public open-source fields (no internal research notes, no private workspace paths, no non-public files). Each entry gets a verified receipt page `/registry/<slug>` and a live copy-paste GitHub README SVG badge.

---

### Milestone 3 — `/library` 12 Audit-Ready First-Party Seed Packs (Track A 6 + Track B 6)

Every pack lives under `packs/<slug>/` with `vericrate.json`, `SKILL.md`, `verify.py` (pure Python stdlib deterministic checker), and `examples/` (passing + failing test fixtures), passing `vericrate check pack` with **0 errors**:

#### Track A — Audit-Ready Enterprise Operational SOPs (6 Seed Packs, `languages: ["en"]`; schema open to standard BCP-47 tags)
1. `citation-verified-research-brief` — Research & executive brief workflow with mandatory live arXiv/DOI citation verification before delivery.
2. `contract-clause-risk-auditor` — Commercial contract & policy checklist auditor enforcing structured JSON risk output and clause-omission checks.
3. `zero-error-financial-reconciler` — Financial/KPI table & narrative reconciler backed by exact `Decimal`/`Fraction` arithmetic consistency checks.
4. `compliance-change-diff-reviewer` — SOP & regulatory revision impact analyzer requiring explicit before/after obligation diffs and sign-off matrices.
5. `b2b-vendor-security-triage` — Security questionnaire & vendor evidence mapper blocking unsupported claims without source document anchors.
6. `async-technical-comms-hygiene` — Asynchronous technical/client email & PR reply hygiene checker (verifies zero unapproved promises, privacy hygiene, and structured 1:1 answers).

#### Track B — Technical & Verification Packs (6 Seed Packs, `languages: ["en"]`; schema open to standard BCP-47 tags)
7. `lean4-statement-spec-isolator` — Proof-free `Statement.lean` design, review-guide SHA-256 pinning, and axiom/meta-override hygiene workflow.
8. `palomar-submission-preflight` — Palomar Registry `formalization.yaml`, `Challenge`/`Solution` separation, and provenance pre-flight pack.
9. `external-oss-pr-guardian` — External OSS PR discipline pack (live citation verification, Claim-Scope Fidelity, Local-vs-CI labeling, stacked-PR diff hygiene).
10. `agent-skill-security-auditor` — Static supply-chain & prompt-injection auditor for third-party `SKILL.md`, Cursor rules, and MCP configs.
11. `zero-float-algorithm-benchmark` — Reproducible algorithm crossover & exact-arithmetic verification pack for auditing theory-to-code claims.
12. `incentive-mechanism-sanity-checker` — Finite contract, delegation, and multi-agent mechanism IC/IR/audit-budget exact rational stress-testing pack.

---

### Milestone 4 — `packages/web` (Cloudflare Pages) + `packages/mcp` + CI

1. **`packages/web` (Fast, Modern Static Web App — Vanilla Vite/TypeScript or Astro static build via `npm.cmd`):**
   - Clean, high-contrast developer-infrastructure aesthetic (distinctive typography, crisp cards, instant client-side search & multi-facet filters: Wing, Track, Language, Target Agent, Tier).
   - **Pages & Routes:**
     - `/` — Value prop + interactive **3-in-1 60s Diagnostic Command Generator** (copy-paste CLI / GitHub Action snippet + client-side `SKILL.md` / `vericrate.json` quick linter right in the browser!) + featured verified items.
     - `/registry` & `/registry/<slug>` — Formal spec catalog, commit-pinned Verification Receipt, Zenodo/GitHub/Palomar links, copy-paste SVG badge Markdown.
     - `/library` & `/library/<slug>` — Audit-Ready AI Pack catalog, **Permission Card**, failure modes prevented, **5-Target 1-Click Install tabs** (Claude / Cursor / Codex / Antigravity / MCP), `Public Spec` preview, SHA-256 digest.
     - `/wanted` — Demand-driven **Wanted Verified Packs** board (pre-seeded with high-demand Track A/B requests + 1-click GitHub Issue submission template).
     - `/submit` — Zero-friction submission guide (run `vericrate init` + `vericrate check` → open PR/Issue).
   - **Machine-Readable Endpoints:** `/llms.txt`, `/catalog.json`, `/badge/<slug>.svg`, `/sitemap.xml`, `/.well-known/vericrate.json`.
2. **`packages/mcp` (Read-Only MCP Discovery Server):**
   - Minimal stdio/HTTP MCP server exposing `search_vericrate`, `get_item_receipt`, and `get_install_instructions` directly over `catalog.json` (strictly respecting Public Spec / Gated Payload).
3. **CI & Deployment Config:**
   - `.github/workflows/ci.yml`: Runs `pytest` / CLI tests, validates all `registry/` and `packs/` entries against `verified-item.schema.json`, runs `vericrate check pack` on all 12 seed packs, and builds `packages/web`.
   - `wrangler.toml` / Cloudflare Pages build config (`dist/` output, `$0/month`).

---

## 3. Phase 1+ Expansion Roadmap (Post-Phase 0 Launch)

Only after Phase 0 is live and verified:
1. **Creator Accounts & Web Uploads:** Supabase Free Auth (GitHub/Google/Email) + creator profiles (`/<handle>`).
2. **Non-Custodial Monetization:** External checkout / Merchant-of-Record (MoR) webhook integration for paid packs (`Gated Payload` license key verification) + Creator Pro (analytics, lead links, private-repo CI).
3. **Layer 2 Semantic Audit:** BYOK GitHub Action (`$0` platform compute) + optional metered prepaid-credit fast-track semantic audit (`Claim-Scope Fidelity`).
4. **Registry Distribution:** One-time submissions to Official MCP Registry, Glama, Smithery, and npm/PyPI (`vericrate`).

---

## 4. Minimal Manual User Actions Checklist (Entire Phase 0)

Everything in Milestones 1–4 is automated by the agent. The user only performs these **3 unavoidable external clicks**:

| # | Timing | User Action | Why Manual |
| :---: | :--- | :--- | :--- |
| 1 | Start | Open the local `vericrate/` repository clone in Antigravity and start a fresh conversation | Switches active workspace to load `vericrate/AGENTS.md` cleanly |
| 2 | Before Push | Create empty GitHub repo `kpcpark/vericrate` (1 click) | GitHub account authorization |
| 3 | Live Deploy | Connect `kpcpark/vericrate` in Cloudflare Pages dashboard (1 OAuth click) | Cloudflare free-tier OAuth; subsequent `git push` deploys automatically |
