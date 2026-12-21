# VeriCrate

**The verified registry and package manager for formal specifications and audit-ready AI agent packs.**

VeriCrate combines two complementary wings on a single SHA-256 content-pinned verification core:

- **`/registry` — Formal & Citation Verification Registry:** Fast mechanical verification for Lean 4 formalizations, proof-free specifications (`Statement.lean`), citation-audited manuscripts, and GitHub OIDC-signed verification receipts.
- **`/library` — Audit-Ready AI Manual & Skill Pack Library:** Mountable AI agent workflows across **Enterprise Operational SOPs (Track A)** and **Technical & Verification Packs (Track B)**, screened by a mandatory **Tier 0 Safety Gate** and installable across **Claude Code, Cursor, Codex, Antigravity, and MCP** with one command.

## 3-in-1 Pre-Flight Diagnostics (`vericrate check`)

Every public repository or AI skill pack can run deterministic 60-second mechanical checks before listing:

1. **Lean / Formalization Pre-Flight (`vericrate check lean`):** Checks proof-free specification isolation, `formalization.yaml` schema hygiene, `sorry`/custom-axiom/meta-override guards, and SHA-256 review-guide consistency.
2. **Live Citation & Scope Auditor (`vericrate check citations`):** Verifies `arXiv` IDs and DOIs live against official APIs (`export.arxiv.org`, `api.crossref.org`, `api.datacite.org`) for existence, author accuracy, title fidelity, and scope alignment.
3. **AI Pack Tier 0 Safety & Schema Linter (`vericrate check pack`):** Scans `SKILL.md` for hidden Unicode/bidi/prompt-injection vectors, statically blocks dangerous RCE/exfil primitives in bundled scripts, validates `pack.yaml`, and seals the bundle SHA-256 digest.

## Verification Ladder

| Tier | Name | Scope |
| :---: | :--- | :--- |
| **Tier 0** | `Safety & Schema Gate` | Mandatory static security scan, explicit permission manifest, schema validation, SHA-256 content pin |
| **Tier 1** | `Mechanical & Citation Check` | Deterministic test vectors, live arXiv/DOI citation audit, or Lean 4 spec/axiom check |
| **Tier 2** | `Kernel / OIDC Attested` | Reproducible CI / GitHub OIDC-signed kernel or verifier attestation bound to exact commit SHA |
| **Tier 3** | `Semantic Scope Audited` | Independent prose-to-code Claim-Scope fidelity audit (BYOK or metered fast-track in Phase 1+) |

## Repository Structure

```text
vericrate/
├── AGENTS.md                       # Standalone workspace rules & safety invariants
├── docs/PHASE0_BLUEPRINT.md        # Phase 0 technical blueprint & 12-pack roster
├── schemas/verified-item.schema.json # VerifiedItem v1 JSON Schema (Draft 2020-12)
├── packages/
│   ├── cli/                        # 3-in-1 checker, catalog builder & 5-target installer
│   ├── web/                        # Dual-wing static site (Cloudflare Pages, $0/mo)
│   └── mcp/                        # Read-only MCP discovery server
├── registry/                       # Verified formal-spec & citation entries
├── packs/                          # First-party audit-ready AI agent packs (Track A + B)
└── tests/                          # Unit & integration test suites
```

## Status

Currently in **Phase 0 bootstrap** (see [`docs/PHASE0_BLUEPRINT.md`](docs/PHASE0_BLUEPRINT.md)).

## License

[MIT](LICENSE)
