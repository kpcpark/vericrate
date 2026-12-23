# VeriCrate Roadmap (`ROADMAP.md`)

> **Release:** `v0.2.4` (MIT, 100% Free & Open) | **Live:** https://vericrate.pages.dev | **Repo:** https://github.com/kpcpark/vericrate

Public milestones across distribution (**Phase 1A**), optional non-custodial monetization (**Phase 1B**), and community ecosystem growth (**Phase 1C**) — keeping `$0/month` static hosting, **Fail-Closed Tier 0 security**, and **Zero Pay-to-Win**.

---

## 1. Current `v0.2.4` Status

| Surface | Verified Release State |
| :--- | :--- |
| **Catalog** | **41 free MIT items** on unified `VerifiedItem` v1 JSON Schema |
| **`/registry`** | **29 public MIT Lean 4 specs** (`v4.36.0`, **376,035** lines / **331** files, `0 sorry`, standard axioms only, **29/29** Zenodo DOIs, **21** Tier 2 / **8** Tier 1, **7** Palomar) |
| **`/library`** | **12 AI agent packs** (6 Track A SOP + 6 Track B Technical; English seed + BCP-47 schema; **81/81** `verify.py` self-tests) |
| **CLI & Action** | **5 check modes** (`pack`, `citations`, `lean`, `lean-kernel`, `semantic`) + 5-target installer (`claude`, `cursor`, `codex`, `antigravity`, `mcp`) via `uvx`/`npx` & `kpcpark/vericrate@v0.2.4` |
| **Channels** | Cloudflare Pages (separate hosting repo), GitHub Releases (flat `SHA256SUMS.txt`), PyPI (`vericrate==0.2.4`), npm (`vericrate@0.2.4`, `@vericrate/mcp@0.2.4` verified `.tgz` + SLSA), Official MCP Registry (`io.github.kpcpark/vericrate`) — published via commit-SHA-pinned 4-channel OIDC (`release.yml` & `publish-mcp-registry.yml`) |

---

## 2. Phase Milestones (Completed vs Remaining)

### Phase 1A — Distribution & Free Inbound Magnets
- **Completed:** Zero-secret OIDC 4-channel release (`release.yml`), 5-mode composite GitHub Action (`action.yml` with `receipt-file-sha256` & `receipt-digest-sha256` outputs) published on GitHub Action Marketplace (`v0.2.4`), Glama MCP directory listing & maintainer verification (`kpcpark`), read-only PR auto-verifier (`pr-submission-verify.yml`), 3-tier verification + `docs/CANONICALIZATION.md`, client-side browser quick linter (`FileReader`, 512 KB cap, 0 bytes uploaded), 29/29 `/registry` repo README badge rollout (`scripts/rollout_registry_badges.py`, live-verified `29/29` exact Markdown + SVG `200`), and live `v0.2.4` pre-posting verification (`vericrate.pages.dev`, `og-card.png`, GitHub Issue chooser, `uvx`/`npx`/`@vericrate/mcp` smoke tests). Legacy `smithery.yaml` manifest is retained in-repo (Smithery discontinued self-serve MCP Proxy/submissions on `2026-10-31` after joining Arcade).
- **Remaining:** Maintainer-approved async launch posts (`docs/LAUNCH_KIT.md`).

### Phase 1B — Non-Custodial MoR Payment & License Gate (`$0/month`)
- **Completed:** Slimmed `kpcpark/vericrate` to a minimal MIT open-core monorepo (CLI, read-only `@vericrate/mcp` with bundled `catalog.fallback.json`, `schemas/`, `action.yml`, 29 `/registry` + 12 `/library` seed items, 6-file/7-field release parity guard & CI/release fallback sync); added version-pinned fail-closed SHA-256 installs (`vericrate add --license-token`), full-asset bundling, and repeatable `build-catalog --extra-packs-dir`; separated the hosted Cloudflare Pages web app (`https://vericrate.pages.dev`) and hardened non-custodial License Gate Worker (`https://vericrate-gate.kpcpark.workers.dev`) into a dedicated hosting repository.
- **Remaining:** Live Polar.sh webhook setup + production secrets, optional R2 bucket (`vericrate-gated-bundles`) if bundle sizes exceed KV limits, and an optional commercial pack pilot only after validated demand (41 core items stay free MIT; Zero Pay-to-Win).

### Phase 1C — Community Ecosystem & Deeper Verification
- **Completed:** BCP-47 multilingual catalog filtering; canonical 7-language (`en`, `ko`, `ja`, `zh`, `es`, `fr`, `de`) × 4-threat-axis (28-rule) Tier 0 prompt-injection ruleset (`tier0-prompt-injection-rules.json`) shared across CLI & browser quick linter; live Tier 2 `check lean-kernel` + Lake `srcDir` resolution + hardened Lean 4 lexer/syntax/axiom verification + GitHub OIDC attestation showcase (`examples/lean-tier2-showcase/`, `.github/workflows/tier2-oidc-showcase.yml`); read-only PR auto-verifier; model-neutral Tier 3 Open Rubric v1.
- **Remaining:** Additional community languages beyond the 7-language Tier 0 ruleset as packs arrive, external `/library` & `/registry` PR onboarding, adopting `kpcpark/vericrate@v0.2.4` Tier 2 OIDC workflows across external `/registry` Lean 4 repos, and `/wanted` fulfillment / optional creator profiles as volume grows.

---

## 3. Next Priorities

1. **Ship approved async launch:** Publish `docs/LAUNCH_KIT.md` drafts after maintainer review (all §6 technical & UI pre-posting gates passed on `2026-12-23`) and triage community feedback/PRs.
2. **Expand community multilingual packs & Tier 0 coverage:** Onboard community `/library` packs across the 7 canonical Tier 0 languages (`en`, `ko`, `ja`, `zh`, `es`, `fr`, `de`) and extend the canonical JSON ruleset as additional languages arrive.
3. **Adopt Tier 2 OIDC across `/registry` repos:** Roll out `kpcpark/vericrate@v0.2.4` (`mode: lean-kernel`) + `actions/attest-build-provenance@v2` beyond `examples/lean-tier2-showcase/` to external public MIT Lean 4 repositories.
4. **Run Phase 1B sandbox smoke test:** Verify Polar.sh webhook → License Gate (`https://vericrate-gate.kpcpark.workers.dev`) → `vc1.*` token → `vericrate add --license-token` end to end.

---

## 4. Recent Changelog (Rolling 5 Releases)

- **`v0.2.4`:** Added canonical 7-language (`en`/`ko`/`ja`/`zh`/`es`/`fr`/`de`) × 4-axis (28-rule) Tier 0 prompt-injection ruleset; shipped live Tier 2 Lean 4 kernel + GitHub OIDC showcase (`examples/lean-tier2-showcase/`, `tier2-oidc-showcase.yml`), Lake `srcDir` resolution, `receipt-file-sha256`/`receipt-digest-sha256` Action outputs, and hardened Lean 4 lexer/syntax/axiom checks; slimmed repo to minimal MIT open-core with bundled `@vericrate/mcp` fallback catalog (`catalog.fallback.json`), `--extra-packs-dir`, version-pinned installer, and 6-file/7-field CI/release guard; hardened OIDC release supply chain across `release.yml` & `publish-mcp-registry.yml` (40-char commit-SHA-pinned Actions, hash-pinned Python build, Node 24 native npm publishing verified `.tgz` artifacts with isolated OIDC/token steps, dual-SHA-256 pinned `mcp-publisher v1.8.41`, flat `SHA256SUMS.txt` checksum gates, and archive-wide schema/fallback/hygiene verification).
- **`v0.2.3`:** Hardened Tier 0 Unicode Tag Block (`U+E0000–E007F`), Variation Selectors, and NFKC checks (CLI & browser); tightened `check lean-kernel` BOM/`section`/axiom checks; published `docs/CANONICALIZATION.md`.
- **`v0.2.2`:** Added browser `FileReader` local file linter (512 KB cap, 0 bytes uploaded) and UTF-8 BOM / malformed-input hardening across all 12 `verify.py` parsers.
- **`v0.2.1`:** Standardized English seed catalog with BCP-47 schema support, aligned pack parity & security scope docs, synced 4-channel OIDC metadata.
- **`v0.2.0`:** Added 10-category adversarial security suite (`tests/test_adversarial_security.py`), real-file parsers for all 12 packs, read-only PR auto-verifier, CLI `list`/`info`/`remove`, WCAG polish.
