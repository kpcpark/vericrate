import type { WantedPack } from "./types";

export const WANTED_PACKS: WantedPack[] = [
  {
    slug: "kr-pipa-privacy-policy-auditor",
    title: "Korea PIPA & GDPR Privacy Policy Diff Auditor",
    track: "enterprise-sop",
    languages: ["ko", "en"],
    problem:
      "Check Korean PIPA and GDPR privacy notices against mandatory retention, cross-border transfer, and DPO disclosure fields before shipping web/app releases.",
    requiredChecks: [
      "Mandatory disclosure checklist coverage",
      "Cross-border transfer processor table validation",
      "Before/after policy notice diff anchoring",
    ],
    demandLevel: "High",
  },
  {
    slug: "iso27001-annex-a-evidence-mapper",
    title: "ISO/IEC 27001:2022 Annex A Control Evidence Mapper",
    track: "enterprise-sop",
    languages: ["en", "ko"],
    problem:
      "Map internal engineering SOPs and ticket logs directly to ISO 27001:2022 Annex A controls while flagging expired or unowned evidence.",
    requiredChecks: [
      "93-control coverage index",
      "Evidence freshness date validation",
      "Owner & auditor sign-off verification",
    ],
    demandLevel: "High",
  },
  {
    slug: "sec-footnote-table-reconciler",
    title: "Earnings Release & Financial Footnote Cross-Reconciler",
    track: "enterprise-sop",
    languages: ["en"],
    problem:
      "Cross-check headline GAAP/non-GAAP reconciliations and footnote tables using exact Decimal arithmetic before investor release.",
    requiredChecks: [
      "Exact Decimal sum & reconciliation bridge",
      "Footnote cross-reference integrity",
      "Unit consistency (thousands vs millions)",
    ],
    demandLevel: "High",
  },
  {
    slug: "rfp-proposal-requirement-tracer",
    title: "Enterprise RFP Requirement Traceability Matrix Verifier",
    track: "enterprise-sop",
    languages: ["en", "ko"],
    problem:
      "Guarantee 1:1 coverage of every mandatory RFP requirement without fabricating unsupported product SLA commitments.",
    requiredChecks: [
      "100% mandatory RFP requirement ID mapping",
      "Unsupported SLA / certification phrase blocker",
      "Pricing table exact arithmetic check",
    ],
    demandLevel: "Medium",
  },
  {
    slug: "github-actions-sha-pin-auditor",
    title: "GitHub Actions Workflow SHA-Pin & Least-Privilege Auditor",
    track: "technical-verification",
    languages: ["en", "ko"],
    problem:
      "Audit `.github/workflows/*.yml` to block unpinned mutable action tags (`@v4`), overly broad `permissions: write-all`, and `pull_request_target` script injection.",
    requiredChecks: [
      "40-hex commit SHA enforcement on third-party uses:",
      "Explicit least-privilege top-level permissions check",
      "Untrusted PR title/body interpolation blocker",
    ],
    demandLevel: "High",
  },
  {
    slug: "rocq-coq-axiom-preflight",
    title: "Rocq / Coq Axiom & Admitted Pre-Flight Isolator",
    track: "technical-verification",
    languages: ["en"],
    problem:
      "Fast static pre-flight for Rocq/Coq repositories detecting `Admitted.`, `Axiom`, `Parameter`, and unchecked extraction overrides.",
    requiredChecks: [
      "Zero Admitted / admit scanner outside comments",
      "Custom Axiom & Parameter declaration audit",
      "Spec-file SHA-256 pinning for review guides",
    ],
    demandLevel: "High",
  },
  {
    slug: "smtlib-unsat-certificate-checker",
    title: "SMT-LIB2 Unsat Proof & Benchmark Provenance Pack",
    track: "technical-verification",
    languages: ["en"],
    problem:
      "Verify SMT-LIB2 benchmark inputs, solver versions, timeout budgets, and proof-certificate presence for reproducible formal-methods claims.",
    requiredChecks: [
      "Logic & solver version pinning",
      "Exact wall-clock vs timeout categorization",
      "Certificate hash binding per instance",
    ],
    demandLevel: "Medium",
  },
  {
    slug: "api-breaking-change-contract-gate",
    title: "OpenAPI / JSON Schema Breaking-Change Gate",
    track: "technical-verification",
    languages: ["en", "ko"],
    problem:
      "Deterministically detect backward-incompatible schema removals, tightened patterns, and required-field additions before publishing SDK releases.",
    requiredChecks: [
      "Removed field & narrowed enum detection",
      "SemVer major-bump enforcement on breaking diffs",
      "Machine-readable JSON diff receipt",
    ],
    demandLevel: "High",
  },
];

export function buildWantedIssueUrl(pack?: WantedPack): string {
  const base = "https://github.com/kpcpark/vericrate/issues/new";
  const params = new URLSearchParams();
  if (pack) {
    params.set("title", `[Wanted Pack] ${pack.slug}`);
    params.set("labels", "wanted-pack");
    params.set(
      "body",
      [
        `## Pack Request / Claim: \`${pack.slug}\``,
        `- **Track:** \`${pack.track}\``,
        `- **Languages:** ${pack.languages.join(", ")}`,
        "",
        `### Problem`,
        pack.problem,
        "",
        `### Deterministic Checks Needed`,
        ...pack.requiredChecks.map((c) => `- [ ] ${c}`),
        "",
        `### Action`,
        `Comment whether you are upvoting demand or claiming this pack to build and submit via PR.`,
      ].join("\n")
    );
  } else {
    params.set("title", "[Wanted Pack] <your-pack-slug>");
    params.set("labels", "wanted-pack");
    params.set(
      "body",
      [
        "## Propose a New Verified Pack",
        "- **Wing / Track:** `enterprise-sop` or `technical-verification`",
        "- **Languages:** e.g. `en`, `ko`",
        "- **Target Agents:** `claude`, `cursor`, `codex`, `antigravity`, `mcp`",
        "",
        "### Failure Modes This Pack Must Prevent",
        "1. ",
        "2. ",
        "",
        "### Deterministic Verification Check (`verify.py`)",
        "Describe the exact machine-checkable invariant.",
      ].join("\n")
    );
  }
  return `${base}?${params.toString()}`;
}
