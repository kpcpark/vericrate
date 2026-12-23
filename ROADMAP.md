# VeriCrate Roadmap (`ROADMAP.md`)

> **Release:** `v0.2.3` (MIT, 100% Free & Open) | **Live:** https://vericrate.pages.dev | **Repo:** https://github.com/kpcpark/vericrate

Public milestones across distribution (**Phase 1A**), optional non-custodial monetization (**Phase 1B**), and community ecosystem growth (**Phase 1C**) — keeping `$0/month` static hosting, **Fail-Closed Tier 0 security**, and **Zero Pay-to-Win**.

---

## 1. Current `v0.2.3` Status

| Surface | Verified Live State |
| :--- | :--- |
| **Catalog** | **41 free MIT items** on unified `VerifiedItem` v1 JSON Schema |
| **`/registry`** | **29 public MIT Lean 4 specs** (`v4.36.0`, **376,035** lines / **331** files, `0 sorry`, standard axioms only, **29/29** Zenodo DOIs, **21** Tier 2 / **8** Tier 1, **7** Palomar) |
| **`/library`** | **12 AI agent packs** (6 Track A SOP + 6 Track B Technical; English seed + BCP-47 schema; **81/81** `verify.py` self-tests) |
| **CLI & Action** | **5 check modes** (`pack`, `citations`, `lean`, `lean-kernel`, `semantic`) + 5-target installer (`claude`, `cursor`, `codex`, `antigravity`, `mcp`) via `uvx`/`npx` & `kpcpark/vericrate@v0.2.3` |
| **Channels** | Cloudflare Pages, GitHub Releases, PyPI (`vericrate==0.2.3`), npm (`vericrate@0.2.3`, `@vericrate/mcp@0.2.3` SLSA), Official MCP Registry (`io.github.kpcpark/vericrate`) |

---

## 2. Phase Milestones (Completed vs Remaining)

### Phase 1A — Distribution & Free Inbound Magnets
- **Completed:** Zero-secret OIDC 4-channel release (`release.yml`), 5-mode composite GitHub Action (`action.yml`), read-only PR auto-verifier (`pr-submission-verify.yml`), 3-tier verification + `docs/CANONICALIZATION.md`, client-side browser quick linter (`FileReader`, 512 KB cap, 0 bytes uploaded), `glama.json` / `smithery.yaml`, 29-repo badge rollout script.
- **Remaining:** One-time external directory actions (GitHub Action Marketplace toggle, Glama claim, Smithery submission), remaining 29-repo README badges (`docs/PHASE1A_DISTRIBUTION.md`), maintainer-approved async launch posts (`docs/LAUNCH_KIT.md`).

### Phase 1B — Non-Custodial MoR Payment & License Gate (`$0/month`)
- **Completed:** Public open-core CLI support for version-pinned fail-closed SHA-256 gated installs (`vericrate add --license-token`), full-asset bundling, and repeatable `build-catalog --extra-packs-dir`; hosted Cloudflare Pages web app (`https://vericrate.pages.dev`) and hardened non-custodial License Gate Worker (`https://vericrate-gate.kpcpark.workers.dev`) deployed from a separate hosting repository.
- **Remaining:** Live Polar.sh webhook setup + production secrets, optional R2 bucket (`vericrate-gated-bundles`) if bundle sizes exceed KV limits, and an optional commercial pack pilot only after validated demand (41 core items stay free MIT; Zero Pay-to-Win).

### Phase 1C — Community Ecosystem & Deeper Verification
- **Completed:** BCP-47 multilingual catalog filtering, canonical 7-language (`en`, `ko`, `ja`, `zh`, `es`, `fr`, `de`) × 4-threat-axis Tier 0 prompt-injection ruleset shared across CLI & browser quick linter, read-only PR auto-verifier, Tier 2 Lean kernel OIDC receipt format, model-neutral Tier 3 Open Rubric v1.
- **Remaining:** Additional community languages beyond the 7-language Tier 0 ruleset as packs arrive, external `/library` & `/registry` PR onboarding, live Tier 2 `check lean-kernel` + `actions/attest-build-provenance@v2` showcase, and `/wanted` fulfillment / optional creator profiles as volume grows.

---

## 3. Top 5 Next Priorities

1. **Finish Phase 1A listings:** Enable GitHub Action Marketplace, claim Glama, submit Smithery, and complete 29-repo README badges.
2. **Ship approved async launch:** Publish `docs/LAUNCH_KIT.md` drafts after maintainer review and triage community feedback/PRs.
3. **Expand community multilingual packs & Tier 0 coverage:** Onboard community `/library` packs across the 7 canonical Tier 0 languages (`en`, `ko`, `ja`, `zh`, `es`, `fr`, `de`) and extend the canonical JSON ruleset as additional languages arrive.
4. **Publish Tier 2 OIDC showcase:** Run `check lean-kernel` + `actions/attest-build-provenance@v2` on a public MIT Lean 4 repository.
5. **Run Phase 1B sandbox smoke test:** Verify Polar.sh webhook → License Gate (`https://vericrate-gate.kpcpark.workers.dev`) → `vc1.*` token → `vericrate add --license-token` end to end.

---

## 4. Recent Changelog (Rolling 5 Releases)

- **`v0.2.3`:** Hardened Tier 0 Unicode Tag Block (`U+E0000–E007F`), Variation Selectors, and NFKC checks (CLI & browser); tightened `check lean-kernel` BOM/`section`/axiom checks; published `docs/CANONICALIZATION.md`.
- **`v0.2.2`:** Added browser `FileReader` local file linter (512 KB cap, 0 bytes uploaded) and UTF-8 BOM / malformed-input hardening across all 12 `verify.py` parsers.
- **`v0.2.1`:** Standardized English seed catalog with BCP-47 schema support, aligned pack parity & security scope docs, synced 4-channel OIDC metadata.
- **`v0.2.0`:** Added 10-category adversarial security suite (`tests/test_adversarial_security.py`), real-file parsers for all 12 packs, read-only PR auto-verifier, CLI `list`/`info`/`remove`, WCAG polish.
- **`v0.1.1`:** Automated zero-secret OIDC 4-channel releases (GitHub, PyPI, npm SLSA, Official MCP Registry) and finalized Phase 1A/1B Worker scaffolding.
