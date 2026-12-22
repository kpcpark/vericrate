import "./styles.css";
import type { CatalogDoc, CatalogItem } from "./types";
import {
  CLEAN_LEAN_SAMPLE,
  CLEAN_MANIFEST_SAMPLE,
  CLEAN_SKILL_SAMPLE,
  MALICIOUS_SKILL_SAMPLE,
  MAX_LINTER_FILE_BYTES,
  THREAT_LEAN_SAMPLE,
  decodeLocalLinterBytes,
  formatByteSize,
  lintBrowserInput,
} from "./linter";
import { renderSafeMarkdown } from "./markdown";
import {
  WANTED_PACKS,
  buildPackSubmissionIssueUrl,
  buildRegistrySubmissionIssueUrl,
  buildWantedIssueUrl,
} from "./wantedData";

interface AppState {
  catalog: CatalogDoc | null;
  error: string | null;
  route: string;
  theme: "light" | "dark";
  // Workbench state
  diagMode: "pack" | "citations" | "lean" | "lean-kernel" | "semantic";
  diagFormat: "uvx" | "npx" | "action";
  diagTarget: string;
  linterMode: "skill" | "manifest" | "lean";
  linterText: string;
  leanProofFree: boolean;
  linterFileNotice: { kind: "info" | "error"; text: string } | null;
  // Filter states
  regQuery: string;
  regTier: string;
  regSort: "tier" | "lines" | "az";
  regPalomarOnly: boolean;
  regStatementOnly: boolean;
  libQuery: string;
  libTrack: string;
  libLang: string;
  libTarget: string;
  wantedTrack: string;
  installTab: string;
  installRunner: "uvx" | "npx";
}

function getInitialTheme(): "light" | "dark" {
  const saved = localStorage.getItem("vericrate-theme");
  if (saved === "light" || saved === "dark") return saved;
  if (typeof window !== "undefined" && window.matchMedia?.("(prefers-color-scheme: dark)").matches) {
    return "dark";
  }
  return "light";
}

const state: AppState = {
  catalog: null,
  error: null,
  route: window.location.pathname || "/",
  theme: getInitialTheme(),
  diagMode: "pack",
  diagFormat: "uvx",
  diagTarget: "./my-pack",
  linterMode: "skill",
  linterText: CLEAN_SKILL_SAMPLE,
  leanProofFree: false,
  linterFileNotice: null,
  regQuery: "",
  regTier: "all",
  regSort: "tier",
  regPalomarOnly: false,
  regStatementOnly: false,
  libQuery: "",
  libTrack: "all",
  libLang: "all",
  libTarget: "all",
  wantedTrack: "all",
  installTab: "claude",
  installRunner: "uvx",
};

const textCache = new Map<string, string>();
const selectedFailFixtureByPack = new Map<string, string>();
let linterFileLoadSeq = 0;

function esc(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function syncFiltersFromUrl(pathname: string, search: string): void {
  const path = pathname.replace(/\/+$/, "") || "/";
  const params = new URLSearchParams(search);
  if (path === "/library") {
    state.libQuery = params.get("q") || "";
    const track = params.get("track");
    state.libTrack =
      track === "enterprise-sop" || track === "technical-verification" ? track : "all";
    state.libLang = params.get("lang") || "all";
    state.libTarget = params.get("target") || "all";
  } else if (path === "/registry") {
    state.regQuery = params.get("q") || "";
    const tier = params.get("tier");
    state.regTier = tier === "1" || tier === "2" ? tier : "all";
    const sort = params.get("sort");
    state.regSort = sort === "lines" || sort === "az" ? sort : "tier";
    state.regPalomarOnly = params.get("palomar") === "1";
    state.regStatementOnly = params.get("statement") === "1";
  }
}

function pushFilterQueryToUrl(wing: "library" | "registry"): void {
  const params = new URLSearchParams();
  if (wing === "library") {
    if (state.libQuery.trim()) params.set("q", state.libQuery.trim());
    if (state.libTrack !== "all") params.set("track", state.libTrack);
    if (state.libLang !== "all") params.set("lang", state.libLang);
    if (state.libTarget !== "all") params.set("target", state.libTarget);
  } else {
    if (state.regQuery.trim()) params.set("q", state.regQuery.trim());
    if (state.regTier !== "all") params.set("tier", state.regTier);
    if (state.regSort !== "tier") params.set("sort", state.regSort);
    if (state.regPalomarOnly) params.set("palomar", "1");
    if (state.regStatementOnly) params.set("statement", "1");
  }
  const qs = params.toString();
  const basePath = wing === "library" ? "/library" : "/registry";
  const nextUrl = qs ? `${basePath}?${qs}` : basePath;
  const currentUrl = `${window.location.pathname}${window.location.search}`;
  if (nextUrl !== currentUrl) {
    window.history.replaceState({}, "", nextUrl);
  }
}

function hasActiveLibFilters(): boolean {
  return Boolean(
    state.libQuery.trim() ||
      state.libTrack !== "all" ||
      state.libLang !== "all" ||
      state.libTarget !== "all"
  );
}

function hasActiveRegFilters(): boolean {
  return Boolean(
    state.regQuery.trim() ||
      state.regTier !== "all" ||
      state.regSort !== "tier" ||
      state.regPalomarOnly ||
      state.regStatementOnly
  );
}

function buildPinnedStatementUrl(item: CatalogItem): string | null {
  const repo = item.repository;
  if (!repo?.url || !repo.commit_sha || !repo.statement_path) return null;
  const base = repo.url.replace(/\/+$/, "");
  const relPath = repo.statement_path.replace(/^\/+/, "");
  return `${base}/blob/${repo.commit_sha}/${relPath}`;
}

function buildRegistryCloneCommand(item: CatalogItem): string {
  const repo = item.repository;
  if (repo?.url && repo.commit_sha) {
    const repoUrl = repo.url.replace(/\/+$/, "");
    return `git clone ${repoUrl}.git && cd ${item.id} && git checkout ${repo.commit_sha} && uvx vericrate check lean .`;
  }
  const fallback = item.install_snippets?.lean4 || item.public_spec.install_command;
  return fallback.replace(/\bvericrate check lean\b/g, "uvx vericrate check lean");
}

function buildBibtex(item: CatalogItem, baseUrl: string): string {
  const key = `vericrate_${item.id.replace(/[^a-zA-Z0-9]+/g, "_")}`;
  const yearMatch = (item.verification.verified_at || "").match(/^(\d{4})/);
  const year = yearMatch ? yearMatch[1] : "2026";
  const author = item.author?.name || "Unknown";
  const title = item.title.replace(/[{}]/g, "");
  const doi = item.external_refs?.zenodo_version_doi || item.external_refs?.zenodo_concept_doi;
  const shortSha = item.repository?.commit_sha ? item.repository.commit_sha.slice(0, 12) : "";
  const url = `${baseUrl}/registry/${item.id}`;
  const lines = [
    `@misc{${key},`,
    `  author       = {${author}},`,
    `  title        = {{${title}}},`,
    `  year         = {${year}},`,
    `  version      = {${item.version}},`,
  ];
  if (doi) {
    lines.push(`  doi          = {${doi}},`);
  }
  lines.push(`  url          = {${url}},`);
  if (shortSha) {
    lines.push(
      `  note         = {Lean 4 formalization pinned to commit ${shortSha} (0 sorry, standard axioms only)}`
    );
  } else {
    lines.push(`  note         = {VeriCrate verified formal specification}`);
  }
  lines.push(`}`);
  return lines.join("\n");
}

function tierPill(item: CatalogItem): string {
  const tier = item.verification.tier_reached;
  if (item.kind === "pack") {
    if (tier >= 3) return `<span class="pill pill-indigo">T0+T1 · BYOK Audited</span>`;
    if (tier >= 1) return `<span class="pill pill-emerald">T0+T1 Verified</span>`;
    return `<span class="pill pill-amber">Tier 0 Safety</span>`;
  }
  if (tier >= 3) return `<span class="pill pill-indigo">Tier 3 · BYOK Audited</span>`;
  if (tier === 2) return `<span class="pill pill-emerald">Tier 2 · Lean Kernel</span>`;
  if (tier === 1) return `<span class="pill pill-sky">Tier 1 · Static Check</span>`;
  return `<span class="pill pill-amber">Tier 0 Safety</span>`;
}

function categoryLabel(track: CatalogItem["track"]): string {
  if (track === "enterprise-sop") return "Enterprise SOP";
  if (track === "technical-verification") return "Technical Verification";
  return "Lean 4 Formal Spec";
}

const FORMAT_ORDER = ["Lean 4", "CSV", "MD", "MDC", "YAML", "TXT", "JSON"];
const EXT_TO_FORMAT: Record<string, string> = {
  ".lean": "Lean 4",
  ".csv": "CSV",
  ".md": "MD",
  ".mdc": "MDC",
  ".yaml": "YAML",
  ".yml": "YAML",
  ".txt": "TXT",
  ".json": "JSON",
};

function getPackExampleFiles(item: CatalogItem): string[] {
  const fromPreview = item.public_preview?.example_files;
  if (fromPreview && fromPreview.length) return fromPreview;
  return (item.public_files || []).filter((f) => f.startsWith("examples/"));
}

function extractPackFormats(item: CatalogItem): string[] {
  const found = new Set<string>();
  for (const rel of getPackExampleFiles(item)) {
    const dot = rel.lastIndexOf(".");
    if (dot !== -1) {
      const label = EXT_TO_FORMAT[rel.slice(dot).toLowerCase()];
      if (label) found.add(label);
    }
  }
  return FORMAT_ORDER.filter((f) => found.has(f));
}

function splitFixtures(files: string[]): { pass: string[]; fail: string[] } {
  const pass: string[] = [];
  const fail: string[] = [];
  for (const rel of files) {
    const lower = rel.toLowerCase();
    if (lower.startsWith("examples/fail_") || lower.includes("/fail_")) {
      fail.push(rel);
    } else if (lower.startsWith("examples/pass_") || lower.includes("/pass_")) {
      pass.push(rel);
    }
  }
  return { pass, fail };
}

function pickPrimaryFailFixture(failFiles: string[]): string | null {
  if (!failFiles.length) return null;
  const score = (rel: string): number => {
    const lower = rel.toLowerCase();
    if (lower.endsWith(".md")) return 0;
    if (lower.endsWith(".lean")) return 1;
    if (lower.endsWith(".csv")) return 2;
    if (lower.endsWith(".mdc")) return 3;
    if (lower.endsWith(".txt")) return 4;
    if (lower.endsWith(".yaml") || lower.endsWith(".yml")) return 5;
    return 6;
  };
  return [...failFiles].sort((a, b) => score(a) - score(b) || a.localeCompare(b))[0];
}

function navigate(rawPath: string): void {
  const url = new URL(rawPath, window.location.origin);
  const nextFull = `${url.pathname}${url.search}`;
  const currentFull = `${window.location.pathname}${window.location.search}`;
  if (nextFull === currentFull) return;
  window.history.pushState({}, "", nextFull);
  state.route = url.pathname || "/";
  syncFiltersFromUrl(state.route, url.search);
  window.scrollTo({ top: 0, behavior: "instant" as ScrollBehavior });
  render();
}

function applyTheme(persist = false): void {
  document.documentElement.setAttribute("data-theme", state.theme);
  if (persist) {
    localStorage.setItem("vericrate-theme", state.theme);
  }
}

function defaultDiagTarget(mode: AppState["diagMode"]): string {
  if (mode === "citations") return "./paper.md";
  if (mode === "lean" || mode === "lean-kernel") return "./my-lean-repo";
  return "./my-pack";
}

function generateDiagnosticSnippet(): string {
  const target = state.diagTarget.trim() || ".";
  if (state.diagFormat === "uvx" || state.diagFormat === "npx") {
    const runner = state.diagFormat;
    if (state.diagMode === "pack") {
      return `# Tier 0 Safety Gate + Tier 1 Verifier + SHA-256 Digest (${runner})\n${runner} vericrate check pack ${target} --json`;
    }
    if (state.diagMode === "citations") {
      return `# Live arXiv / CrossRef / DataCite Citation & Scope Audit (${runner})\n${runner} vericrate check citations ${target} --scope-terms formal,verification --json`;
    }
    if (state.diagMode === "lean-kernel") {
      return `# Tier 2 Lean 4 Kernel Build, #print axioms, Comparator & OIDC Receipt (${runner})\n${runner} vericrate check lean-kernel ${target} --receipt-out tier2-receipt.json --json`;
    }
    if (state.diagMode === "semantic") {
      return `# Tier 3 Model-Neutral BYOK Semantic Audit — Open Rubric v1 (openai | anthropic | gemini)\n# Run --dry-run offline to inspect rubric + prompt_sha256/input_sha256, or set OPENAI_API_KEY / ANTHROPIC_API_KEY / GEMINI_API_KEY\n${runner} vericrate check semantic ${target} --provider openai --dry-run --json`;
    }
    return `# Fast Static Lean 4 / Palomar Pre-Flight — No Mathlib Rebuild (${runner})\n${runner} vericrate check lean ${target} --json`;
  }

  if (state.diagMode === "lean-kernel") {
    return `name: VeriCrate Tier 2 Kernel & OIDC Gate
on: [push, pull_request]
permissions:
  contents: read
  id-token: write
  attestations: write
jobs:
  vericrate-kernel:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: kpcpark/vericrate@v0.2.3
        with:
          mode: lean-kernel
          target: ${target}
          receipt-out: tier2-receipt.json
      - uses: actions/attest-build-provenance@v2
        with:
          subject-path: tier2-receipt.json`;
  }

  if (state.diagMode === "semantic") {
    return `name: VeriCrate Tier 3 BYOK Semantic Audit
on: [push, pull_request]
permissions:
  contents: read
jobs:
  vericrate-semantic:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: kpcpark/vericrate@v0.2.3
        with:
          mode: semantic
          target: ${target}
          provider: openai # openai | anthropic | gemini
          min-score: "75"
          receipt-out: tier3-receipt.json
        env:
          OPENAI_API_KEY: \${{ secrets.OPENAI_API_KEY }}`;
  }

  const extraWith =
    state.diagMode === "citations"
      ? `\n          scope-terms: formal,verification`
      : "";

  return `name: VeriCrate Pre-Flight Gate
on: [push, pull_request]
permissions:
  contents: read
jobs:
  vericrate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: kpcpark/vericrate@v0.2.3
        with:
          mode: ${state.diagMode}
          target: ${target}${extraWith}`;
}

function linterPassHint(mode: AppState["linterMode"], proofFree: boolean): string {
  if (mode === "lean") {
    return proofFree
      ? "Checked hidden Unicode (bidi/tag/variation selectors), sorry, custom axioms, native_decide, unsafe, @[implemented_by]/@[extern]/@[csimp], partial def, IO., run_cmd, and proof-free *Statement.lean isolation."
      : "Checked hidden Unicode (bidi/tag/variation selectors), sorry, custom axioms, native_decide, unsafe, @[implemented_by]/@[extern]/@[csimp], partial def, IO., and run_cmd.";
  }
  return "Checked hidden Unicode (bidi/tag/variation selectors), NFKC-normalized prompt overrides & shell exfil, and external host notices.";
}

function renderFindingBoxInner(
  res: ReturnType<typeof lintBrowserInput>,
  mode: AppState["linterMode"],
  proofFree: boolean
): string {
  if (!res.findings.length) {
    return `<div style="font-weight:700;">${esc(res.summary)}</div><div style="margin-top:4px;font-size:12.5px;">${esc(linterPassHint(mode, proofFree))}</div>`;
  }
  return `<div style="font-weight:700;">${esc(res.summary)}</div><ul class="finding-list">${res.findings
    .map(
      (f) =>
        `<li><span class="finding-tag ${f.severity}">${f.severity === "warn" ? "WARN" : "ERR"}</span> <span class="mono">L${f.line} [${esc(f.code)}]</span> ${esc(f.message)}</li>`
    )
    .join("")}</ul>`;
}

function findingBoxClass(res: ReturnType<typeof lintBrowserInput>): string {
  if (!res.ok) return "finding-box fail";
  if (res.findings.length > 0) return "finding-box warn";
  return "finding-box pass";
}

function renderHeader(counts?: CatalogDoc["counts"]): string {
  const r = state.route;
  const active = (prefix: string) =>
    prefix === "/" ? r === "/" : r === prefix || r.startsWith(prefix + "/");

  return `
  <header class="site-header">
    <div class="container header-inner">
      <a href="/" data-nav="/" class="brand">
        <span class="brand-mark" aria-hidden="true">
          <svg width="18" height="18" viewBox="0 0 24 24" fill="none">
            <path d="M12 2L21 7V17L12 22L3 17V7L12 2Z" stroke="#10b981" stroke-width="2"/>
            <path d="M8.5 12.3L11 14.8L16 9.5" stroke="#ffffff" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"/>
          </svg>
        </span>
        <span>VeriCrate</span>
      </a>
      <nav class="nav-links" aria-label="Primary">
        <a href="/" data-nav="/" class="nav-link ${active("/") ? "active" : ""}">Overview</a>
        <a href="/library" data-nav="/library" class="nav-link ${active("/library") ? "active" : ""}">
          AI Packs<span class="nav-count">${counts?.library ?? 12}</span>
        </a>
        <a href="/registry" data-nav="/registry" class="nav-link ${active("/registry") ? "active" : ""}">
          Lean 4 Specs<span class="nav-count">${counts?.registry ?? 29}</span>
        </a>
        <a href="/wanted" data-nav="/wanted" class="nav-link ${active("/wanted") ? "active" : ""}">Wanted</a>
        <a href="/submit" data-nav="/submit" class="nav-link ${active("/submit") ? "active" : ""}">Submit</a>
      </nav>
      <div class="header-actions">
        <a href="/llms.txt" class="btn btn-sm mono" target="_blank" rel="noopener">/llms.txt</a>
        <button type="button" id="theme-toggle" class="btn btn-sm" aria-label="Toggle color theme">
          ${state.theme === "dark" ? "Light" : "Dark"}
        </button>
      </div>
    </div>
  </header>`;
}

function renderItemCard(item: CatalogItem): string {
  const href = item.kind === "registry" ? `/registry/${item.id}` : `/library/${item.id}`;
  const metrics = item.verification.metrics || {};
  const pin = (item.repository?.commit_sha || item.bundle_sha256).slice(0, 10);

  if (item.kind === "pack") {
    const formats = extractPackFormats(item);
    const testCount = Number(metrics.test_passed || 0);
    const metaChips: string[] = [];
    if (formats.length) {
      metaChips.push(`<span class="perm-kv">${esc(formats.join(" · "))}</span>`);
    }
    if (testCount > 0) {
      metaChips.push(`<span class="perm-kv">${testCount} self-tests</span>`);
    }
    if (item.permissions.network === "read-only-public-apis") {
      metaChips.push(`<span class="perm-kv perm-kv-accent">net:public-apis</span>`);
    } else if (item.permissions.network !== "none") {
      metaChips.push(`<span class="perm-kv perm-kv-accent">net:${esc(item.permissions.network)}</span>`);
    }
    if (item.permissions.secrets_access) {
      metaChips.push(`<span class="perm-kv perm-kv-danger">secrets:yes</span>`);
    }

    return `
  <a href="${href}" data-nav="${href}" class="item-card item-card-pack">
    <div class="item-card-top">
      <span class="pill ${item.track === "enterprise-sop" ? "pill-indigo" : "pill-sky"}">${esc(categoryLabel(item.track))}</span>
      ${tierPill(item)}
    </div>
    <h3 class="item-title" title="${esc(item.title)}">${esc(item.title)}</h3>
    <p class="item-summary">${esc(item.summary)}</p>
    <div class="perm-strip">${metaChips.join("")}</div>
    <div class="item-footer">
      <span class="mono">${esc(item.id)}</span>
      <span class="mono">v${esc(item.version)} · ${esc(item.license)}</span>
    </div>
  </a>`;
  }

  const extraPills: string[] = [];
  if (item.external_refs?.palomar_id) {
    extraPills.push(`<span class="pill pill-emerald">Palomar</span>`);
  }
  if (item.repository?.statement_path) {
    extraPills.push(`<span class="pill pill-sky">Statement.lean</span>`);
  }

  return `
  <a href="${href}" data-nav="${href}" class="item-card">
    <div class="item-card-top">
      ${tierPill(item)}
      <div style="display:flex;gap:5px;flex-wrap:wrap;">${extraPills.join("")}</div>
    </div>
    <h3 class="item-title" title="${esc(item.title)}">${esc(item.title)}</h3>
    <p class="item-summary">${esc(item.summary)}</p>
    <div class="perm-strip">
      <span class="perm-kv">${Number(metrics.lean_lines || 0).toLocaleString()} Lean lines</span>
      <span class="perm-kv">0 sorry</span>
      ${item.verification.checks.oidc_attested ? `<span class="perm-kv perm-kv-accent">OIDC</span>` : ""}
      <span class="perm-kv">pin:${esc(pin)}</span>
    </div>
    <div class="item-footer">
      <span class="mono">${esc(item.id)}</span>
      <span class="mono">v${esc(item.version)} · ${esc(item.license)}</span>
    </div>
  </a>`;
}

function renderHome(catalog: CatalogDoc): string {
  const flagshipSlugs = [
    "zero-error-financial-reconciler",
    "contract-clause-risk-auditor",
    "citation-verified-research-brief",
    "palomar-submission-preflight",
    "lean4-statement-spec-isolator",
    "agent-skill-security-auditor",
  ];
  const allPacks = catalog.items.filter((i) => i.kind === "pack");
  const flagshipFound = flagshipSlugs
    .map((slug) => allPacks.find((p) => p.id === slug))
    .filter((p): p is CatalogItem => Boolean(p));
  const featuredPacks = flagshipFound.length >= 6 ? flagshipFound : allPacks.slice(0, 6);
  const featuredSpecs = catalog.items
    .filter((i) => i.kind === "registry" && i.verification.tier_reached >= 2)
    .slice(0, 4);

  const diagCode = generateDiagnosticSnippet();
  const lintRes = lintBrowserInput(state.linterText, state.linterMode, {
    enforceProofFree: state.leanProofFree,
  });

  return `
  <section class="hero">
    <div class="container">
      <div class="hero-eyebrow">CURATED SEED CATALOG · OPEN FOR PRS · SHA-256 PINNED</div>
      <h1>Verified AI Agent Packs &amp; Lean 4 Formal Specs</h1>
      <p class="hero-sub">
        Install SHA-256-pinned AI agent packs with deterministic Python verifiers (<strong>/library</strong>) or inspect commit-pinned MIT Lean 4 formalizations (<strong>/registry</strong>) — 100% free, open-source, and ready for Claude Code, Cursor, Codex, Antigravity, and MCP. Open to packs in any language via PR.
      </p>
      <div class="hero-cta-row">
        <a href="/library" data-nav="/library" class="btn btn-emerald">Browse Verified AI Agent Packs (${catalog.counts.library})</a>
        <a href="/registry" data-nav="/registry" class="btn btn-primary">Browse Lean 4 Formal Specs (${catalog.counts.registry})</a>
        <a href="/submit" data-nav="/submit" class="btn">Submit via PR</a>
      </div>
      <div class="stats-strip">
        <div class="stat-card">
          <div class="stat-value">${catalog.counts.library}</div>
          <div class="stat-label">Verified AI Agent Packs (T0+T1)</div>
        </div>
        <div class="stat-card">
          <div class="stat-value">${catalog.counts.registry}</div>
          <div class="stat-label">MIT Lean 4 Formal Specs (0 sorry)</div>
        </div>
        <div class="stat-card">
          <div class="stat-value">5 Runtimes</div>
          <div class="stat-label">Claude · Cursor · Codex · Antigravity · MCP</div>
        </div>
        <div class="stat-card">
          <div class="stat-value">100% Free</div>
          <div class="stat-label">MIT · Zero Pay-to-Win · Open for PRs</div>
        </div>
      </div>
    </div>
  </section>

  <section class="section">
    <div class="container">
      <div class="section-header">
        <div>
          <h2>Verified AI Agent Packs</h2>
          <p>Deterministic Python stdlib verifiers, least-privilege permission cards, and 1-command install across 5 agent runtimes.</p>
        </div>
        <a href="/library" data-nav="/library" class="btn btn-sm">View all ${catalog.counts.library} packs →</a>
      </div>
      <div class="card-grid">${featuredPacks.map(renderItemCard).join("")}</div>
    </div>
  </section>

  <section class="section" style="padding-top:10px;">
    <div class="container">
      <div class="section-header">
        <div>
          <h2>Verified Lean 4 Formal Specs</h2>
          <p>Commit-SHA pinned public MIT Lean 4 formalizations with zero sorry, standard axioms only, Zenodo DOIs, and proof-free specs.</p>
        </div>
        <a href="/registry" data-nav="/registry" class="btn btn-sm">View all ${catalog.counts.registry} specs →</a>
      </div>
      <div class="card-grid">${featuredSpecs.map(renderItemCard).join("")}</div>
    </div>
  </section>

  <section class="section" style="padding-top:10px;">
    <div class="container">
      <div class="section-header">
        <div>
          <h2>Pre-Flight Workbench</h2>
          <p>Generate zero-install CLI (<code class="mono">uvx</code> / <code class="mono">npx</code>) or GitHub Action checks, or lint <code class="mono">SKILL.md</code>, <code class="mono">vericrate.json</code>, and Lean 4 code directly in your browser.</p>
        </div>
      </div>

      <div class="detail-grid">
        <div class="panel">
          <div style="font-weight:700;margin-bottom:10px;">1. Diagnostic Command &amp; CI Generator</div>
          <div class="tabs">
            <button type="button" class="tab-btn ${state.diagMode === "pack" ? "active" : ""}" data-diag-mode="pack">AI Pack (T0+T1)</button>
            <button type="button" class="tab-btn ${state.diagMode === "citations" ? "active" : ""}" data-diag-mode="citations">Citations (arXiv/DOI)</button>
            <button type="button" class="tab-btn ${state.diagMode === "lean" ? "active" : ""}" data-diag-mode="lean">Lean Static (T1)</button>
            <button type="button" class="tab-btn ${state.diagMode === "lean-kernel" ? "active" : ""}" data-diag-mode="lean-kernel">Lean Kernel + OIDC (T2)</button>
            <button type="button" class="tab-btn ${state.diagMode === "semantic" ? "active" : ""}" data-diag-mode="semantic">Semantic BYOK (T3)</button>
          </div>
          <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;">
            <input type="text" id="diag-target" class="input search-input mono" value="${esc(state.diagTarget)}" aria-label="Target file or folder path" placeholder="Target file or folder path" />
            <button type="button" class="btn btn-sm ${state.diagFormat === "uvx" ? "btn-primary" : ""}" data-diag-fmt="uvx">CLI (uvx)</button>
            <button type="button" class="btn btn-sm ${state.diagFormat === "npx" ? "btn-primary" : ""}" data-diag-fmt="npx">CLI (npx)</button>
            <button type="button" class="btn btn-sm ${state.diagFormat === "action" ? "btn-primary" : ""}" data-diag-fmt="action">GitHub Action</button>
          </div>
          <div class="code-block">
            <button type="button" id="diag-copy-btn" class="copy-float" data-copy="${esc(diagCode)}" data-copy-label="Copy">Copy</button>
            <pre id="diag-code-pre">${esc(diagCode)}</pre>
          </div>
        </div>

        <div class="panel">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
            <span style="font-weight:700;">2. Live Browser Quick Linter</span>
            <div style="display:flex;gap:6px;flex-wrap:wrap;">
              <input type="file" id="linter-file-input" class="sr-only" tabindex="-1" aria-hidden="true" accept=".md,.txt,.mdc,.json,.lean" />
              <button type="button" class="btn btn-sm" id="load-local-file" title="Load a local UTF-8 file (max 512 KB, 100% browser-local)">Load File</button>
              <button type="button" class="btn btn-sm" id="load-clean-sample">Clean Sample</button>
              <button type="button" class="btn btn-sm" id="load-bad-sample">Threat Sample</button>
            </div>
          </div>
          <div class="tabs">
            <button type="button" class="tab-btn ${state.linterMode === "skill" ? "active" : ""}" data-linter-mode="skill">SKILL.md</button>
            <button type="button" class="tab-btn ${state.linterMode === "manifest" ? "active" : ""}" data-linter-mode="manifest">vericrate.json</button>
            <button type="button" class="tab-btn ${state.linterMode === "lean" ? "active" : ""}" data-linter-mode="lean">Lean 4 (.lean)</button>
          </div>
          ${
            state.linterFileNotice
              ? `<div id="linter-file-notice" class="linter-file-notice ${state.linterFileNotice.kind}" role="${state.linterFileNotice.kind === "error" ? "alert" : "status"}">${esc(state.linterFileNotice.text)}</div>`
              : ""
          }
          ${
            state.linterMode === "lean"
              ? `<label class="linter-option">
                  <input type="checkbox" id="linter-proof-free" ${state.leanProofFree ? "checked" : ""} />
                  <span>Enforce proof-free <code class="mono">*Statement.lean</code> (disallow <code class="mono">:= by</code>)</span>
                </label>`
              : ""
          }
          <textarea id="linter-textarea" class="textarea" aria-label="Live quick linter input">${esc(state.linterText)}</textarea>
          <div id="linter-finding-box" class="${findingBoxClass(lintRes)}">
            ${renderFindingBoxInner(lintRes, state.linterMode, state.leanProofFree)}
          </div>
        </div>
      </div>
    </div>
  </section>

  <section class="section" style="padding-top:10px;">
    <div class="container">
      <div class="section-header">
        <div>
          <h2>Verification Model</h2>
          <p>AI agent packs and Lean 4 formal specifications use purpose-built verification gates — not a single linear ladder — plus an optional BYOK semantic audit.</p>
        </div>
      </div>
      <div class="model-grid">
        <div class="panel">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
            <span class="pill pill-emerald">AI Agent Packs · /library</span>
            <span class="mono" style="font-size:11.5px;color:var(--ink-subtle);">Tier 0 + Tier 1 (Complete)</span>
          </div>
          <h3 style="margin:0 0 8px;font-size:16px;">Safety Gate + Deterministic Verifier</h3>
          <p style="margin:0;font-size:13.5px;color:var(--ink-muted);">
            <strong>Tier 0 Safety Gate:</strong> static Python AST RCE &amp; obfuscation blocker, file-extension allowlist, hidden Unicode/bidi &amp; prompt-injection scan, least-privilege permission card (<code class="mono">secrets_access: false</code>), and immutable SHA-256 bundle pin.<br />
            <strong>Tier 1 Deterministic Verifier:</strong> isolated <code class="mono">verify.py --self-test</code> against bundled pass/fail fixtures (plus live arXiv/DOI checks where declared).
          </p>
        </div>
        <div class="panel">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
            <span class="pill pill-sky">Lean 4 Formal Specs · /registry</span>
            <span class="mono" style="font-size:11.5px;color:var(--ink-subtle);">Tier 1 + Tier 2 Kernel/OIDC</span>
          </div>
          <h3 style="margin:0 0 8px;font-size:16px;">Static Pre-Flight + Kernel &amp; OIDC Receipt</h3>
          <p style="margin:0;font-size:13.5px;color:var(--ink-muted);">
            <strong>Tier 1 Static Guard:</strong> comment-aware scan confirming <code class="mono">0 sorry</code>, zero custom axioms/meta-overrides, and proof-free <code class="mono">*Statement.lean</code> isolation.<br />
            <strong>Tier 2 Kernel &amp; OIDC:</strong> reproducible <code class="mono">lake build</code>, <code class="mono">lean4checker</code> / <code class="mono">#print axioms</code> (standard axioms only), Challenge/Solution comparator, and GitHub OIDC provenance (<code class="mono">mode: lean-kernel</code>).
          </p>
        </div>
        <div class="panel">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
            <span class="pill pill-indigo">Optional · Both Catalogs</span>
            <span class="mono" style="font-size:11.5px;color:var(--ink-subtle);">Tier 3 BYOK Open Rubric</span>
          </div>
          <h3 style="margin:0 0 8px;font-size:16px;">Model-Neutral BYOK Semantic Audit</h3>
          <p style="margin:0;font-size:13.5px;color:var(--ink-muted);">
            Optional deep review (<code class="mono">vericrate check semantic</code>) under published Open Rubric v1 checking vacuous hypotheses, definition gaming, claim-scope inflation, and edge cases using your own OpenAI, Anthropic, or Gemini key with pinned <code class="mono">prompt_sha256</code> &amp; <code class="mono">input_sha256</code>.
          </p>
        </div>
      </div>
    </div>
  </section>`;
}

function matchesSearchTokens(hay: string, query: string): boolean {
  const tokens = query.split(/\s+/).filter(Boolean);
  return tokens.every((tok) => hay.includes(tok));
}

function formatLanguageLabel(code: string): string {
  try {
    const dn = new Intl.DisplayNames(["en"], { type: "language" });
    const name = dn.of(code);
    if (name && name.toLowerCase() !== code.toLowerCase()) {
      return `${name} (${code})`;
    }
  } catch {
    // Fallback to uppercase BCP-47 tag if Intl.DisplayNames is unavailable
  }
  return code.toUpperCase();
}

function renderLibraryResults(catalog: CatalogDoc): string {
  const allPacks = catalog.items.filter((i) => i.kind === "pack");
  const q = state.libQuery.trim().toLowerCase();

  const filtered = allPacks.filter((item) => {
    if (state.libTrack !== "all" && item.track !== state.libTrack) return false;
    if (state.libLang !== "all" && !item.languages.includes(state.libLang)) return false;
    if (state.libTarget !== "all" && !item.targets.includes(state.libTarget)) return false;
    if (q) {
      const hay = `${item.id} ${item.title} ${item.summary} ${item.tags.join(" ")} ${item.public_spec.problem} ${item.public_spec.failure_modes_prevented.join(" ")}`.toLowerCase();
      if (!matchesSearchTokens(hay, q)) return false;
    }
    return true;
  });

  return `
      <div class="results-meta">
        <span>Showing <strong>${filtered.length}</strong> of ${allPacks.length} verified AI agent packs</span>
      </div>

      ${
        filtered.length
          ? `<div class="card-grid">${filtered.map(renderItemCard).join("")}</div>`
          : `<div class="panel">No packs match your current filter. <button type="button" class="btn btn-sm" data-reset-lib="1" style="margin-left:8px;">Reset filters</button> <a href="/wanted" data-nav="/wanted" style="color:var(--accent-ink);font-weight:600;margin-left:10px;text-decoration:underline;">Request a pack on /wanted →</a></div>`
      }`;
}

function renderLibrary(catalog: CatalogDoc): string {
  const allPacks = catalog.items.filter((i) => i.kind === "pack");

  // Only render Language / Target filters when items actually vary (avoid dead filters)
  const langSignatures = new Set(allPacks.map((p) => [...p.languages].sort().join(",")));
  const targetSignatures = new Set(allPacks.map((p) => [...p.targets].sort().join(",")));
  const showLangFilter = langSignatures.size >= 2;
  const showTargetFilter = targetSignatures.size >= 2;

  const uniqueLangs = [...new Set(allPacks.flatMap((p) => p.languages))].sort();
  const uniqueTargets = [...new Set(allPacks.flatMap((p) => p.targets))].sort();
  const targetNames: Record<string, string> = {
    claude: "Claude Code",
    cursor: "Cursor",
    codex: "Codex",
    antigravity: "Antigravity",
    mcp: "MCP",
  };

  return `
  <section class="section">
    <div class="container">
      <div class="section-header">
        <div>
          <span class="pill pill-emerald">Verified AI Agent Packs · /library</span>
          <h1 style="margin:8px 0 4px;font-size:30px;letter-spacing:-0.02em;">Verified AI Agent Packs</h1>
          <p>100% free, MIT-licensed skill packs verified by Tier 0 static security + Tier 1 deterministic Python verifiers, mountable across Claude Code, Cursor, Codex, Antigravity, and MCP. Seed packs ship in English; community packs in any language are welcome via PR.</p>
        </div>
        <a href="/wanted" data-nav="/wanted" class="btn btn-sm">Request a Pack →</a>
      </div>

      <div class="filter-bar">
        <input id="lib-search" class="input search-input" type="search" value="${esc(state.libQuery)}" aria-label="Search AI agent packs" placeholder="Search packs (e.g. financial, contract, citations, lean, security)..." />
        <select id="lib-track" class="select" aria-label="Category">
          <option value="all" ${state.libTrack === "all" ? "selected" : ""}>All Categories (${allPacks.length})</option>
          <option value="enterprise-sop" ${state.libTrack === "enterprise-sop" ? "selected" : ""}>Enterprise SOP (${catalog.counts.enterprise_sop})</option>
          <option value="technical-verification" ${state.libTrack === "technical-verification" ? "selected" : ""}>Technical Verification (${catalog.counts.technical_verification})</option>
        </select>
        ${
          showLangFilter
            ? `<select id="lib-lang" class="select" aria-label="Language">
                <option value="all" ${state.libLang === "all" ? "selected" : ""}>All Languages</option>
                ${uniqueLangs
                  .map(
                    (lang) =>
                      `<option value="${esc(lang)}" ${state.libLang === lang ? "selected" : ""}>${esc(formatLanguageLabel(lang))}</option>`
                  )
                  .join("")}
              </select>`
            : ""
        }
        ${
          showTargetFilter
            ? `<select id="lib-target" class="select" aria-label="Target Agent">
                <option value="all" ${state.libTarget === "all" ? "selected" : ""}>All Targets</option>
                ${uniqueTargets
                  .map(
                    (t) =>
                      `<option value="${esc(t)}" ${state.libTarget === t ? "selected" : ""}>${esc(targetNames[t] || t)}</option>`
                  )
                  .join("")}
              </select>`
            : ""
        }
        <button type="button" id="lib-reset" class="btn btn-sm" ${hasActiveLibFilters() ? "" : "hidden"}>Reset filters</button>
      </div>

      <div id="lib-results">${renderLibraryResults(catalog)}</div>
    </div>
  </section>`;
}

function renderRegistryResults(catalog: CatalogDoc): string {
  const allSpecs = catalog.items.filter((i) => i.kind === "registry");
  const q = state.regQuery.trim().toLowerCase();

  const filtered = allSpecs.filter((item) => {
    if (state.regTier !== "all" && String(item.verification.tier_reached) !== state.regTier) return false;
    if (state.regPalomarOnly && !item.external_refs?.palomar_id) return false;
    if (state.regStatementOnly && !item.repository?.statement_path) return false;
    if (q) {
      const topic = String(item.verification.metrics?.topic || "");
      const palomarId = item.external_refs?.palomar_id || "";
      const arxiv = (item.external_refs?.arxiv_ids || []).join(" ");
      const hay = `${item.id} ${item.title} ${item.summary} ${topic} ${palomarId} ${arxiv} ${item.tags.join(" ")}`.toLowerCase();
      if (!matchesSearchTokens(hay, q)) return false;
    }
    return true;
  });

  const sorted = [...filtered].sort((a, b) => {
    const linesA = Number(a.verification.metrics?.lean_lines || 0);
    const linesB = Number(b.verification.metrics?.lean_lines || 0);
    if (state.regSort === "lines") {
      return linesB - linesA || a.id.localeCompare(b.id);
    }
    if (state.regSort === "az") {
      return a.id.localeCompare(b.id);
    }
    const tierDiff = b.verification.tier_reached - a.verification.tier_reached;
    if (tierDiff !== 0) return tierDiff;
    const palDiff = Number(Boolean(b.external_refs?.palomar_id)) - Number(Boolean(a.external_refs?.palomar_id));
    if (palDiff !== 0) return palDiff;
    return linesB - linesA || a.id.localeCompare(b.id);
  });

  return `
      <div class="results-meta">
        <span>Showing <strong>${sorted.length}</strong> of ${allSpecs.length} formal specifications</span>
      </div>

      ${
        sorted.length
          ? `<div class="card-grid">${sorted.map(renderItemCard).join("")}</div>`
          : `<div class="panel">No formal specifications match your current filter. <button type="button" class="btn btn-sm" data-reset-reg="1" style="margin-left:8px;">Reset filters</button> <a href="/submit" data-nav="/submit" style="color:var(--accent-ink);font-weight:600;margin-left:10px;text-decoration:underline;">Submit a Lean 4 repository →</a></div>`
      }`;
}

function renderRegistry(catalog: CatalogDoc): string {
  const allSpecs = catalog.items.filter((i) => i.kind === "registry");

  return `
  <section class="section">
    <div class="container">
      <div class="section-header">
        <div>
          <span class="pill pill-sky">Verified Lean 4 Formal Specs · /registry</span>
          <h1 style="margin:8px 0 4px;font-size:30px;letter-spacing:-0.02em;">Verified Lean 4 Formal Specs</h1>
          <p>Commit-SHA pinned public MIT Lean 4 repositories with zero sorry, standard axioms only, and Zenodo archival DOIs.</p>
        </div>
        <a href="/submit" data-nav="/submit" class="btn btn-sm">Index Your MIT Repo →</a>
      </div>

      <details class="tier-banner">
        <summary class="tier-banner-summary">
          <span><strong>Reproduce locally:</strong> Tier 2 Kernel &amp; OIDC (<code class="mono">lake build</code> + <code class="mono">#print axioms</code>) &amp; Tier 3 BYOK Semantic Audit</span>
          <span class="pill mono" style="font-size:11px;">CLI commands</span>
        </summary>
        <div class="tier-guide-grid" style="margin-top:12px;margin-bottom:0;">
          <div class="tier-guide-card-inner">
            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:6px;">
              <span class="pill pill-emerald">Tier 2 · Kernel &amp; OIDC</span>
              <span class="mono" style="font-size:11.5px;color:var(--ink-subtle);">mode: lean-kernel</span>
            </div>
            <p style="margin:0 0 8px;font-size:13px;color:var(--ink-muted);">
              Replays <code class="mono">lake build</code>, <code class="mono">lean4checker</code> / <code class="mono">#print axioms</code> (standard axioms only), and comparator, emitting a GitHub OIDC provenance receipt.
            </p>
            <div class="code-block">
              <button type="button" class="copy-float" data-copy="uvx vericrate check lean-kernel . --receipt-out tier2-receipt.json" data-copy-label="Copy">Copy</button>
              <pre>uvx vericrate check lean-kernel . --receipt-out tier2-receipt.json</pre>
            </div>
          </div>
          <div class="tier-guide-card-inner">
            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:6px;">
              <span class="pill pill-indigo">Tier 3 · Model-Neutral BYOK</span>
              <span class="mono" style="font-size:11.5px;color:var(--ink-subtle);">vericrate-open-rubric/1.0</span>
            </div>
            <p style="margin:0 0 8px;font-size:13px;color:var(--ink-muted);">
              Audits <code class="mono">formalization.yaml</code>, <code class="mono">README.md</code>, and <code class="mono">*Statement.lean</code> against Open Rubric v1 using your own OpenAI, Anthropic, or Gemini key.
            </p>
            <div class="code-block">
              <button type="button" class="copy-float" data-copy="uvx vericrate check semantic . --provider openai --dry-run" data-copy-label="Copy">Copy</button>
              <pre>uvx vericrate check semantic . --provider openai --dry-run</pre>
            </div>
          </div>
        </div>
      </details>

      <div class="filter-bar">
        <input id="reg-search" class="input search-input" type="search" value="${esc(state.regQuery)}" aria-label="Search Lean 4 specifications" placeholder="Search theorems, topics, Palomar IDs, arXiv IDs, or tags..." />
        <select id="reg-tier" class="select" aria-label="Verification Tier">
          <option value="all" ${state.regTier === "all" ? "selected" : ""}>All Tiers (${allSpecs.length})</option>
          <option value="2" ${state.regTier === "2" ? "selected" : ""}>Tier 2 Kernel / Indexed</option>
          <option value="1" ${state.regTier === "1" ? "selected" : ""}>Tier 1 Static Check</option>
        </select>
        <select id="reg-sort" class="select" aria-label="Sort specifications">
          <option value="tier" ${state.regSort === "tier" ? "selected" : ""}>Sort: Tier &amp; Palomar</option>
          <option value="lines" ${state.regSort === "lines" ? "selected" : ""}>Sort: Largest (Lean Lines)</option>
          <option value="az" ${state.regSort === "az" ? "selected" : ""}>Sort: A–Z</option>
        </select>
        <label class="btn btn-sm" style="gap:6px;">
          <input type="checkbox" id="reg-palomar" ${state.regPalomarOnly ? "checked" : ""} /> Palomar Indexed
        </label>
        <label class="btn btn-sm" style="gap:6px;">
          <input type="checkbox" id="reg-statement" ${state.regStatementOnly ? "checked" : ""} /> Proof-Free Statement.lean
        </label>
        <button type="button" id="reg-reset" class="btn btn-sm" ${hasActiveRegFilters() ? "" : "hidden"}>Reset filters</button>
      </div>

      <div id="reg-results">${renderRegistryResults(catalog)}</div>
    </div>
  </section>`;
}

function renderCrossWingPanel(catalog: CatalogDoc, item: CatalogItem): string {
  if (item.kind === "registry") {
    const relatedSlugs = [
      "lean4-statement-spec-isolator",
      "palomar-submission-preflight",
      "citation-verified-research-brief",
    ];
    const packs = relatedSlugs
      .map((slug) => catalog.items.find((i) => i.kind === "pack" && i.id === slug))
      .filter((p): p is CatalogItem => Boolean(p));
    if (!packs.length) return "";
    return `
          <div class="panel">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
              <h2 style="margin:0;font-size:17px;">Related AI Agent Packs (/library)</h2>
              <span class="pill pill-emerald">Companion Tools</span>
            </div>
            <p style="margin:0 0 12px;font-size:13.5px;color:var(--ink-muted);">
              Reuse the exact pre-flight workflows behind this registry entry in Claude Code, Cursor, Codex, or Antigravity via <code class="mono">uvx vericrate add</code>:
            </p>
            <div class="cross-list">
              ${packs
                .map(
                  (p) => `
              <a href="/library/${esc(p.id)}" data-nav="/library/${esc(p.id)}" class="cross-link">
                <div>
                  <div style="font-weight:700;font-size:14px;">${esc(p.title)}</div>
                  <div class="mono" style="font-size:12px;color:var(--ink-subtle);margin-top:2px;">uvx vericrate add ${esc(p.id)} --target claude</div>
                </div>
                <span class="pill pill-sky">View Pack →</span>
              </a>`
                )
                .join("")}
            </div>
          </div>`;
  }

  const packToRegistryMap: Record<string, string[]> = {
    "lean4-statement-spec-isolator": [
      "audited-multitask-contracts",
      "big-descents-real-rooted",
      "putinar-degree-bounds",
    ],
    "palomar-submission-preflight": [
      "audited-multitask-contracts",
      "collusion-resistant-authorization",
      "fault-tolerant-oversight",
    ],
    "citation-verified-research-brief": [
      "audited-multitask-contracts",
      "refresh-cot-transformers",
      "selective-eval-certification",
    ],
    "external-oss-pr-guardian": [
      "fault-tolerant-oversight",
      "low-depth-tfnp",
      "multislope-ski-rental",
    ],
    "incentive-mechanism-sanity-checker": [
      "audited-multitask-contracts",
      "audited-delegated-play",
      "collusion-resistant-authorization",
    ],
    "zero-float-algorithm-benchmark": [
      "multislope-ski-rental",
      "power-down-scheduling",
      "low-depth-tfnp",
    ],
  };

  const targetSlugs = packToRegistryMap[item.id];
  if (!targetSlugs) return "";
  const specs = targetSlugs
    .map((slug) => catalog.items.find((i) => i.kind === "registry" && i.id === slug))
    .filter((s): s is CatalogItem => Boolean(s));
  if (!specs.length) return "";

  return `
          <div class="panel">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
              <h2 style="margin:0;font-size:17px;">Live Audited Examples in /registry</h2>
              <span class="pill pill-sky">Lean 4 Specs</span>
            </div>
            <p style="margin:0 0 12px;font-size:13.5px;color:var(--ink-muted);">
              Inspect commit-SHA pinned MIT Lean 4 formalizations verified under these exact standards:
            </p>
            <div class="cross-list">
              ${specs
                .map((s) => {
                  const lines = Number(s.verification.metrics?.lean_lines || 0).toLocaleString();
                  const palomar = s.external_refs?.palomar_id ? ` · ${s.external_refs.palomar_id}` : "";
                  return `
              <a href="/registry/${esc(s.id)}" data-nav="/registry/${esc(s.id)}" class="cross-link">
                <div>
                  <div style="font-weight:700;font-size:14px;">${esc(s.title)}</div>
                  <div class="mono" style="font-size:12px;color:var(--ink-subtle);margin-top:2px;">${lines} Lean lines · 0 sorry${esc(palomar)}</div>
                </div>
                <span class="pill pill-emerald">Tier ${s.verification.tier_reached} →</span>
              </a>`;
                })
                .join("")}
            </div>
          </div>`;
}

function renderFixturesPanel(item: CatalogItem): string {
  const examples = getPackExampleFiles(item);
  if (!examples.length) return "";
  const { pass, fail } = splitFixtures(examples);
  const selectedFail =
    selectedFailFixtureByPack.get(item.id) || pickPrimaryFailFixture(fail) || fail[0] || "";
  const selectedFailUrl = selectedFail ? `/packs/${item.id}/${selectedFail}` : "";
  const cachedFail = selectedFailUrl ? textCache.get(selectedFailUrl) : undefined;
  const shortName = (rel: string) => rel.replace(/^examples\//, "");

  return `
          <div class="panel">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
              <h2 style="margin:0;font-size:17px;">Bundled Pass / Fail Fixtures (${examples.length} files)</h2>
              ${item.public_preview?.has_verifier ? `<a href="/packs/${esc(item.id)}/verify.py" target="_blank" rel="noopener" class="btn btn-sm mono">Inspect verify.py ↗</a>` : ""}
            </div>
            <p style="margin:0 0 12px;font-size:13.5px;color:var(--ink-muted);">
              Every fixture below is bundled inside the SHA-256-pinned pack and executed by <code class="mono">python verify.py --self-test</code>.
            </p>
            <div class="fixture-groups">
              ${
                pass.length
                  ? `<div>
                      <div class="fixture-group-label">Pass fixtures (${pass.length})</div>
                      <div class="fixture-chips">
                        ${pass
                          .map(
                            (rel) =>
                              `<a href="/packs/${esc(item.id)}/${esc(rel)}" target="_blank" rel="noopener" class="fixture-chip fixture-pass mono">✓ ${esc(shortName(rel))} ↗</a>`
                          )
                          .join("")}
                      </div>
                    </div>`
                  : ""
              }
              ${
                fail.length
                  ? `<div>
                      <div class="fixture-group-label">Fail fixtures (${fail.length})</div>
                      <div class="fixture-chips">
                        ${fail
                          .map(
                            (rel) =>
                              `<a href="/packs/${esc(item.id)}/${esc(rel)}" target="_blank" rel="noopener" class="fixture-chip fixture-fail mono">✕ ${esc(shortName(rel))} ↗</a>`
                          )
                          .join("")}
                      </div>
                    </div>`
                  : ""
              }
            </div>

            ${
              selectedFail
                ? `
            <details class="catches-details" id="catches-details" data-pack-id="${esc(item.id)}" data-fixture-url="${esc(selectedFailUrl)}">
              <summary class="catches-summary">
                <span><strong>What <code class="mono">verify.py</code> catches</strong> — preview failing fixture (<code class="mono">${esc(shortName(selectedFail))}</code>)</span>
                <span class="pill pill-danger" style="font-size:11px;">Fails verification</span>
              </summary>
              <div class="catches-body">
                ${
                  fail.length > 1
                    ? `<div class="catches-switcher">
                        <span style="font-size:12px;color:var(--ink-subtle);">Inspect failing fixture:</span>
                        ${fail
                          .slice(0, 5)
                          .map(
                            (rel) =>
                              `<button type="button" class="btn btn-sm mono ${rel === selectedFail ? "btn-primary" : ""}" data-fail-select="${esc(rel)}" data-pack-id="${esc(item.id)}">${esc(shortName(rel))}</button>`
                          )
                          .join("")}
                      </div>`
                    : ""
                }
                <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:8px;font-size:12.5px;color:var(--ink-subtle);">
                  <span>Reproduce: <code id="fail-fixture-cmd" class="mono">python verify.py ${esc(selectedFail)}</code> (exits non-zero with structured JSON findings)</span>
                  <a id="fail-fixture-raw-link" href="${esc(selectedFailUrl)}" target="_blank" rel="noopener" class="mono" style="color:var(--accent-ink);text-decoration:underline;">Open raw file ↗</a>
                </div>
                <div class="code-block" style="padding-right:16px;">
                  <pre id="fail-fixture-preview">${cachedFail !== undefined ? esc(cachedFail) : "Loading failing fixture preview…"}</pre>
                </div>
              </div>
            </details>`
                : ""
            }
          </div>`;
}

function renderItemDetail(catalog: CatalogDoc, item: CatalogItem): string {
  const isPack = item.kind === "pack";
  const backPath = isPack ? "/library" : "/registry";
  const backLabel = isPack ? "← Back to /library" : "← Back to /registry";
  const baseUrl = window.location.origin || catalog.base_url;
  const badgeSvgPath = `/badge/${item.id}.svg`;
  const receiptPath = `/receipts/${item.id}.json`;
  const badgeMarkdown = `[![VeriCrate](${baseUrl}${badgeSvgPath})](${baseUrl}${backPath}/${item.id})`;
  const pinnedStatementUrl = buildPinnedStatementUrl(item);
  const arxivIds = item.external_refs?.arxiv_ids || [];

  const targets = ["claude", "cursor", "codex", "antigravity", "mcp"];
  const activeTab = targets.includes(state.installTab) ? state.installTab : "claude";
  const runner = state.installRunner;
  const mountInfo: Record<string, { path: string; cmd: string }> = {
    claude: {
      path: `.claude/skills/${item.id}/SKILL.md`,
      cmd: `${runner} vericrate add ${item.id} --target claude`,
    },
    cursor: {
      path: `.cursor/rules/${item.id}.mdc (+ .cursor/rules/${item.id}/verify.py)`,
      cmd: `${runner} vericrate add ${item.id} --target cursor`,
    },
    codex: {
      path: `.codex/skills/${item.id}/SKILL.md + AGENTS.md managed block`,
      cmd: `${runner} vericrate add ${item.id} --target codex`,
    },
    antigravity: {
      path: `.agents/skills/${item.id}/SKILL.md`,
      cmd: `${runner} vericrate add ${item.id} --target antigravity`,
    },
    mcp: {
      path: `.mcp.json (Claude Code) or .cursor/mcp.json (Cursor)`,
      cmd: JSON.stringify(
        {
          mcpServers: {
            vericrate: {
              command: "npx",
              args: ["-y", "@vericrate/mcp", "--catalog-url", "https://vericrate.pages.dev/catalog.json"],
            },
          },
        },
        null,
        2
      ),
    },
  };

  const metrics = item.verification.metrics || {};
  const cloneVerifyCmd = buildRegistryCloneCommand(item);
  const tier2KernelCmd = `uvx vericrate check lean-kernel . --receipt-out tier2-receipt.json`;
  const tier3SemanticCmd = `uvx vericrate check semantic . --provider openai --dry-run`;
  const bibtexSnippet = isPack ? "" : buildBibtex(item, baseUrl);

  const skillPath =
    item.public_preview?.skill_path || (isPack ? `/packs/${item.id}/SKILL.md` : null);
  const inlineSkill = item.public_preview?.skill_markdown;
  const cachedSkill = skillPath ? textCache.get(skillPath) : undefined;
  const initialSkillMd = inlineSkill || cachedSkill;

  return `
  <section class="section">
    <div class="container">
      <div style="margin-bottom:16px;">
        <a href="${backPath}" data-nav="${backPath}" class="btn btn-sm">${backLabel}</a>
      </div>

      <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:10px;">
        ${tierPill(item)}
        <span class="pill">${esc(categoryLabel(item.track))}</span>
        <span class="pill mono">v${esc(item.version)}</span>
        <span class="pill mono">${esc(item.license)}</span>
        <img src="${badgeSvgPath}" alt="VeriCrate Badge" height="20" style="vertical-align:middle;" />
      </div>

      <h1 style="margin:0 0 10px;font-size:clamp(24px,3.2vw,34px);line-height:1.2;letter-spacing:-0.02em;">${esc(item.title)}</h1>
      <p style="margin:0 0 24px;font-size:16px;color:var(--ink-muted);max-width:860px;">${esc(item.summary)}</p>

      <div class="detail-grid">
        <div style="display:grid;gap:18px;">
          ${
            isPack
              ? `
          <div class="panel">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:12px;">
              <h2 style="margin:0;font-size:17px;">1-Command Install (5 Agent Runtimes)</h2>
              <div style="display:flex;align-items:center;gap:6px;">
                <span style="font-size:12px;color:var(--ink-subtle);">Runner:</span>
                <button type="button" class="btn btn-sm mono ${runner === "uvx" ? "btn-primary" : ""}" data-install-runner="uvx">uvx</button>
                <button type="button" class="btn btn-sm mono ${runner === "npx" ? "btn-primary" : ""}" data-install-runner="npx">npx</button>
              </div>
            </div>
            <div class="tabs">
              ${targets
                .map(
                  (t) =>
                    `<button type="button" class="tab-btn ${activeTab === t ? "active" : ""}" data-install-tab="${t}">${
                      t === "claude"
                        ? "Claude Code"
                        : t === "mcp"
                          ? "MCP"
                          : t[0].toUpperCase() + t.slice(1)
                    }</button>`
                )
                .join("")}
            </div>
            <div style="font-size:12.5px;color:var(--ink-subtle);margin-bottom:8px;">
              ${
                activeTab === "mcp"
                  ? `Paste into <code class="mono">.mcp.json</code> (Claude Code) or <code class="mono">.cursor/mcp.json</code> (Cursor), or generate <code class="mono">.vericrate/mcp-config.json</code> via <code class="mono">${runner} vericrate add ${esc(item.id)} --target mcp</code>.`
                  : `Mount layout: <code class="mono">${esc(mountInfo[activeTab].path)}</code> · Remove anytime with <code class="mono">${runner} vericrate remove ${esc(item.id)} --target ${activeTab}</code>.`
              }
            </div>
            <div class="code-block">
              <button type="button" class="copy-float" data-copy="${esc(mountInfo[activeTab].cmd)}" data-copy-label="Copy">Copy</button>
              <pre>${esc(mountInfo[activeTab].cmd)}</pre>
            </div>
          </div>`
              : `
          <div class="panel">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
              <h2 style="margin:0;font-size:17px;">Clone Pinned Commit &amp; Verify Locally</h2>
              ${
                pinnedStatementUrl
                  ? `<a href="${esc(pinnedStatementUrl)}" target="_blank" rel="noopener" class="btn btn-sm btn-emerald">Inspect Pinned Statement.lean ↗</a>`
                  : ""
              }
            </div>
            <div class="code-block">
              <button type="button" class="copy-float" data-copy="${esc(cloneVerifyCmd)}" data-copy-label="Copy">Copy</button>
              <pre>${esc(cloneVerifyCmd)}</pre>
            </div>
            <div style="margin-top:10px;display:grid;gap:8px;">
              <div style="font-size:12.5px;color:var(--ink-subtle);">Tier 2 Kernel Replay (<code class="mono">lake build</code> + <code class="mono">#print axioms</code> + OIDC receipt):</div>
              <div class="code-block">
                <button type="button" class="copy-float" data-copy="${esc(tier2KernelCmd)}" data-copy-label="Copy">Copy</button>
                <pre>${esc(tier2KernelCmd)}</pre>
              </div>
              <div style="font-size:12.5px;color:var(--ink-subtle);">Tier 3 BYOK Semantic Scope Audit (Open Rubric v1 · OpenAI / Anthropic / Gemini):</div>
              <div class="code-block">
                <button type="button" class="copy-float" data-copy="${esc(tier3SemanticCmd)}" data-copy-label="Copy">Copy</button>
                <pre>${esc(tier3SemanticCmd)}</pre>
              </div>
            </div>
          </div>`
          }

          <div class="panel">
            <h2 style="margin:0 0 10px;font-size:17px;">Public Specification &amp; Failure Modes Prevented</h2>
            <p style="margin:0 0 14px;font-size:14.5px;color:var(--ink-muted);">${esc(item.public_spec.problem)}</p>
            <ul class="check-list">
              ${item.public_spec.failure_modes_prevented
                .map(
                  (fm) =>
                    `<li><span style="color:var(--accent-ink);font-weight:700;">✓</span><span>${esc(fm)}</span></li>`
                )
                .join("")}
            </ul>
            ${
              item.public_spec.sample_interface
                ? `<div style="margin-top:14px;"><div style="font-size:12.5px;font-weight:600;color:var(--ink-subtle);margin-bottom:6px;">Interface / Pin Summary</div><div class="code-block" style="padding-right:16px;"><pre>${esc(item.public_spec.sample_interface)}</pre></div></div>`
                : ""
            }
          </div>

          ${isPack ? renderFixturesPanel(item) : ""}

          ${
            isPack && skillPath
              ? `
          <div class="panel">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:12px;gap:8px;flex-wrap:wrap;">
              <h2 style="margin:0;font-size:17px;">SKILL.md Manual (Free &amp; Open)</h2>
              <div style="display:flex;gap:8px;">
                <a href="${esc(skillPath)}" target="_blank" rel="noopener" class="btn btn-sm mono">Raw SKILL.md ↗</a>
                ${item.public_preview?.has_verifier ? `<a href="/packs/${esc(item.id)}/verify.py" target="_blank" rel="noopener" class="btn btn-sm mono">verify.py ↗</a>` : ""}
              </div>
            </div>
            <div id="skill-preview-body" class="markdown-rendered" data-skill-path="${esc(skillPath)}">
              ${
                initialSkillMd !== undefined
                  ? renderSafeMarkdown(initialSkillMd)
                  : `<p class="md-p" style="color:var(--ink-subtle);">Loading <code class="mono">SKILL.md</code>…</p>`
              }
            </div>
          </div>`
              : ""
          }

          ${renderCrossWingPanel(catalog, item)}
        </div>

        <div style="display:grid;gap:18px;">
          ${
            isPack
              ? `
          <div class="panel">
            <h2 style="margin:0 0 10px;font-size:16px;">Permission Manifest (Tier 0)</h2>
            <table class="meta-table">
              <tr><th>Network</th><td>${esc(item.permissions.network)}</td></tr>
              <tr><th>Shell</th><td>${esc(item.permissions.shell)}</td></tr>
              <tr><th>Filesystem</th><td>${esc(item.permissions.filesystem)}</td></tr>
              <tr><th>Secrets Access</th><td>${item.permissions.secrets_access ? "true (BLOCKED)" : "false (isolated)"}</td></tr>
              <tr><th>Languages</th><td>${esc((item.languages || ["en"]).map(formatLanguageLabel).join(", "))}</td></tr>
              <tr><th>Access</th><td>100% free &amp; open</td></tr>
            </table>
          </div>`
              : `
          <div class="panel">
            <h2 style="margin:0 0 10px;font-size:16px;">Formal Audit Summary (Lean 4)</h2>
            <table class="meta-table">
              <tr><th>Sorry Count</th><td>${Number(metrics.sorry_count ?? 0)} (zero sorry)</td></tr>
              <tr><th>Custom Axioms</th><td>${Number(metrics.custom_axioms ?? 0)} (${metrics.standard_axioms_only ? "standard axioms only" : "checked"})</td></tr>
              <tr><th>Meta Overrides</th><td>native_decide: ${Number(metrics.native_decide_count ?? 0)}</td></tr>
              ${metrics.lean_lines ? `<tr><th>Lean Scope</th><td>${Number(metrics.lean_lines).toLocaleString()} lines · ${Number(metrics.lean_files || 0)} files</td></tr>` : ""}
              ${
                item.repository?.statement_path
                  ? `<tr><th>Statement Spec</th><td>${
                      pinnedStatementUrl
                        ? `<a href="${esc(pinnedStatementUrl)}" target="_blank" rel="noopener" style="color:var(--accent-ink);text-decoration:underline;">${esc(item.repository.statement_path)}</a>`
                        : esc(item.repository.statement_path)
                    }${metrics.statement_lines ? ` (${Number(metrics.statement_lines).toLocaleString()} lines)` : ""}</td></tr>`
                  : ""
              }
              <tr><th>CI &amp; Guide</th><td>LeanChecker CI: ${metrics.leanchecker_ci ? "yes" : "n/a"} · REVIEW_GUIDE: ${metrics.review_guide ? "yes" : "n/a"}</td></tr>
              ${metrics.topic ? `<tr><th>Research Topic</th><td style="font-family:var(--font-sans);">${esc(metrics.topic)}</td></tr>` : ""}
            </table>
          </div>`
          }

          <div class="panel">
            <h2 style="margin:0 0 10px;font-size:16px;">Pinned Verification Receipt</h2>
            <table class="meta-table">
              <tr><th>Bundle SHA-256</th><td>${esc(item.bundle_sha256)}</td></tr>
              ${item.repository?.commit_sha ? `<tr><th>Commit SHA</th><td>${esc(item.repository.commit_sha)}</td></tr>` : ""}
              ${item.repository?.tag ? `<tr><th>Release Tag</th><td>${esc(item.repository.tag)}</td></tr>` : ""}
              ${item.verification.toolchain ? `<tr><th>Toolchain</th><td>${esc(item.verification.toolchain)}</td></tr>` : ""}
              <tr><th>Verified At</th><td>${esc(item.verification.verified_at)}</td></tr>
              <tr><th>Engine</th><td>${esc(item.verification.engine_version)}</td></tr>
              ${isPack ? `<tr><th>Safety Gate</th><td>${esc(item.verification.checks.safety_gate)}</td></tr>` : ""}
              <tr><th>Schema Valid</th><td>${esc(item.verification.checks.schema_valid)}</td></tr>
              ${
                item.verification.checks.verifier_tests &&
                item.verification.checks.verifier_tests !== "not_applicable"
                  ? `<tr><th>Verifier Tests</th><td>${esc(item.verification.checks.verifier_tests)}${metrics.test_passed ? ` (${Number(metrics.test_passed)} self-tests)` : ""}</td></tr>`
                  : ""
              }
              ${item.verification.checks.kernel_check ? `<tr><th>Kernel Check</th><td>${esc(item.verification.checks.kernel_check)}</td></tr>` : ""}
              ${
                !isPack
                  ? `<tr><th>OIDC Attested</th><td>${item.verification.checks.oidc_attested ? "yes (GitHub OIDC)" : "no (static / local receipt)"}</td></tr>`
                  : ""
              }
              ${item.external_refs?.palomar_id ? `<tr><th>Palomar ID</th><td>${esc(item.external_refs.palomar_id)}</td></tr>` : ""}
            </table>
            <div style="margin-top:12px;display:flex;gap:8px;flex-wrap:wrap;">
              <a href="${receiptPath}" target="_blank" rel="noopener" class="btn btn-sm mono">JSON Receipt ↗</a>
              ${pinnedStatementUrl ? `<a href="${esc(pinnedStatementUrl)}" target="_blank" rel="noopener" class="btn btn-sm">Statement.lean ↗</a>` : ""}
              ${item.repository?.url ? `<a href="${esc(item.repository.url)}" target="_blank" rel="noopener" class="btn btn-sm">GitHub Repo ↗</a>` : ""}
              ${item.external_refs?.zenodo_version_doi ? `<a href="https://doi.org/${esc(item.external_refs.zenodo_version_doi)}" target="_blank" rel="noopener" class="btn btn-sm">Zenodo DOI ↗</a>` : ""}
              ${item.external_refs?.palomar_url ? `<a href="${esc(item.external_refs.palomar_url)}" target="_blank" rel="noopener" class="btn btn-sm">Palomar Entry ↗</a>` : ""}
              ${arxivIds
                .map(
                  (aid) =>
                    `<a href="https://arxiv.org/abs/${esc(aid)}" target="_blank" rel="noopener" class="btn btn-sm">arXiv:${esc(aid)} ↗</a>`
                )
                .join("")}
            </div>
          </div>

          <div class="panel">
            <h2 style="margin:0 0 10px;font-size:16px;">README Verification Badge</h2>
            <div style="margin-bottom:10px;">
              <img src="${badgeSvgPath}" alt="VeriCrate Badge" height="20" />
            </div>
            <div class="code-block">
              <button type="button" class="copy-float" data-copy="${esc(badgeMarkdown)}" data-copy-label="Copy">Copy</button>
              <pre>${esc(badgeMarkdown)}</pre>
            </div>
          </div>

          ${
            !isPack
              ? `
          <div class="panel">
            <h2 style="margin:0 0 10px;font-size:16px;">Cite This Formalization (BibTeX)</h2>
            <div class="code-block">
              <button type="button" class="copy-float" data-copy="${esc(bibtexSnippet)}" data-copy-label="Copy">Copy</button>
              <pre>${esc(bibtexSnippet)}</pre>
            </div>
          </div>`
              : ""
          }
        </div>
      </div>
    </div>
  </section>`;
}

function renderWanted(): string {
  const filtered = WANTED_PACKS.filter(
    (p) => state.wantedTrack === "all" || p.track === state.wantedTrack
  );
  return `
  <section class="section">
    <div class="container">
      <div class="section-header">
        <div>
          <span class="pill pill-indigo">Community Roadmap · /wanted</span>
          <h1 style="margin:8px 0 4px;font-size:30px;letter-spacing:-0.02em;">Wanted Verified Packs</h1>
          <p>High-demand Enterprise SOP &amp; Technical Verification workflows requested by teams worldwide. Claim one to build in any language via PR or propose a new pack via GitHub Issue.</p>
        </div>
        <a href="${esc(buildWantedIssueUrl())}" target="_blank" rel="noopener" class="btn btn-emerald">+ Propose New Pack (GitHub Issue)</a>
      </div>

      <div class="filter-bar">
        <button type="button" class="btn btn-sm ${state.wantedTrack === "all" ? "btn-primary" : ""}" data-wanted-track="all">All (${WANTED_PACKS.length})</button>
        <button type="button" class="btn btn-sm ${state.wantedTrack === "enterprise-sop" ? "btn-primary" : ""}" data-wanted-track="enterprise-sop">Enterprise SOP</button>
        <button type="button" class="btn btn-sm ${state.wantedTrack === "technical-verification" ? "btn-primary" : ""}" data-wanted-track="technical-verification">Technical Verification</button>
      </div>

      <div class="card-grid">
        ${filtered
          .map(
            (w) => `
          <div class="item-card">
            <div class="item-card-top">
              <span class="pill ${w.track === "enterprise-sop" ? "pill-indigo" : "pill-sky"}">${esc(categoryLabel(w.track))}</span>
              <span class="pill ${w.demandLevel === "High" ? "pill-emerald" : ""}">${esc(w.demandLevel)} Demand</span>
            </div>
            <h3 class="item-title" title="${esc(w.title)}">${esc(w.title)}</h3>
            <p class="item-summary">${esc(w.problem)}</p>
            <ul class="check-list" style="font-size:13px;">
              ${w.requiredChecks.map((c) => `<li><span style="color:var(--sky-ink);">•</span><span>${esc(c)}</span></li>`).join("")}
            </ul>
            <div class="item-footer">
              <span class="mono">${esc(w.slug)}</span>
              <a href="${esc(buildWantedIssueUrl(w))}" target="_blank" rel="noopener" class="btn btn-sm">Upvote / Claim ↗</a>
            </div>
          </div>`
          )
          .join("")}
      </div>
    </div>
  </section>`;
}

function renderSubmit(catalog: CatalogDoc): string {
  const step1 = `uvx vericrate init ./my-pack`;
  const step2 = `# Tier 0+1: AI Agent Packs (Safety Gate + Deterministic Self-Tests)\nuvx vericrate check pack ./my-pack --update-hash\n\n# Tier 1 / Tier 2: Lean 4 Formalizations (Static + Kernel/OIDC Receipt)\nuvx vericrate check lean ./my-lean-repo\nuvx vericrate check lean-kernel ./my-lean-repo --receipt-out tier2-receipt.json\n\n# Tier 3: Model-Neutral BYOK Semantic Scope Audit (Open Rubric v1)\nuvx vericrate check semantic ./my-pack --provider openai --dry-run\n\n# Live Citations & Scope Audit\nuvx vericrate check citations ./paper.md`;
  const mcpSnippet = JSON.stringify(
    {
      mcpServers: {
        vericrate: {
          command: "npx",
          args: ["-y", "@vericrate/mcp", "--catalog-url", "https://vericrate.pages.dev/catalog.json"],
        },
      },
    },
    null,
    2
  );

  return `
  <section class="section">
    <div class="container">
      <div class="section-header">
        <div>
          <span class="pill pill-emerald">Open for Pull Requests · /submit</span>
          <h1 style="margin:8px 0 4px;font-size:30px;letter-spacing:-0.02em;">Submit a Verified Pack or Lean 4 Spec</h1>
          <p>Public submissions are 100% free, git-native, open to packs in any language (BCP-47 tagged), and screened automatically by the VeriCrate CI gate.</p>
        </div>
      </div>

      <div class="detail-grid">
        <div style="display:grid;gap:16px;">
          <div class="panel">
            <h2 style="margin:0 0 8px;font-size:17px;">Step 1 — Initialize Manifest (<span class="mono">vericrate.json</span>)</h2>
            <p style="margin:0 0 12px;font-size:14px;color:var(--ink-muted);">Auto-detects <code class="mono">SKILL.md</code>, <code class="mono">*Statement.lean</code>, <code class="mono">formalization.yaml</code>, and <code class="mono">LICENSE</code>. Works immediately via <code class="mono">uvx</code> or <code class="mono">npx</code> (or after <code class="mono">pip install vericrate</code> / <code class="mono">npm i -g vericrate</code>).</p>
            <div class="code-block">
              <button type="button" class="copy-float" data-copy="${esc(step1)}" data-copy-label="Copy">Copy</button>
              <pre>${esc(step1)}</pre>
            </div>
          </div>

          <div class="panel">
            <h2 style="margin:0 0 8px;font-size:17px;">Step 2 — Pass Deterministic Pre-Flight &amp; Seal SHA-256</h2>
            <p style="margin:0 0 12px;font-size:14px;color:var(--ink-muted);">All packs must declare <code class="mono">permissions.secrets_access: false</code>, pass static AST + Unicode checks, and pass <code class="mono">verify.py --self-test</code>.</p>
            <div class="code-block">
              <button type="button" class="copy-float" data-copy="${esc(step2)}" data-copy-label="Copy">Copy</button>
              <pre>${esc(step2)}</pre>
            </div>
          </div>

          <div class="panel">
            <h2 style="margin:0 0 8px;font-size:17px;">Step 3 — Open a Pull Request or Structured Submission Issue</h2>
            <p style="margin:0 0 14px;font-size:14px;color:var(--ink-muted);">Add your pack under <code class="mono">packs/&lt;slug&gt;/</code> (or formal spec JSON under <code class="mono">registry/&lt;slug&gt;.json</code>) and open a PR, or use our structured GitHub Issue forms. GitHub Actions runs automated verification and publishes your badge and receipt.</p>
            <div style="display:flex;gap:10px;flex-wrap:wrap;">
              <a href="${esc(buildPackSubmissionIssueUrl())}" target="_blank" rel="noopener" class="btn btn-emerald">Submit AI Pack (/library) ↗</a>
              <a href="${esc(buildRegistrySubmissionIssueUrl())}" target="_blank" rel="noopener" class="btn btn-primary">Submit Lean 4 Spec (/registry) ↗</a>
              <a href="${esc(buildWantedIssueUrl())}" target="_blank" rel="noopener" class="btn">Request Wanted Pack ↗</a>
              <a href="https://github.com/kpcpark/vericrate" target="_blank" rel="noopener" class="btn">Open GitHub PR ↗</a>
            </div>
          </div>
        </div>

        <div style="display:grid;gap:16px;">
          <div class="panel">
            <h2 style="margin:0 0 10px;font-size:16px;">Machine-Readable Endpoints</h2>
            <table class="meta-table">
              <tr><th>Unified Catalog</th><td><a href="/catalog.json" target="_blank" rel="noopener" style="color:var(--accent-ink);text-decoration:underline;">/catalog.json</a></td></tr>
              <tr><th>LLM Index</th><td><a href="/llms.txt" target="_blank" rel="noopener" style="color:var(--accent-ink);text-decoration:underline;">/llms.txt</a></td></tr>
              <tr><th>Discovery</th><td><a href="/.well-known/vericrate.json" target="_blank" rel="noopener" style="color:var(--accent-ink);text-decoration:underline;">/.well-known/vericrate.json</a></td></tr>
              <tr><th>Sitemap</th><td><a href="/sitemap.xml" target="_blank" rel="noopener" style="color:var(--accent-ink);text-decoration:underline;">/sitemap.xml</a></td></tr>
              <tr><th>Total Indexed</th><td>${catalog.counts.total} items</td></tr>
            </table>
          </div>

          <div class="panel">
            <h2 style="margin:0 0 10px;font-size:16px;">Connect via Read-Only MCP</h2>
            <p style="margin:0 0 10px;font-size:13px;color:var(--ink-muted);">Add to <code class="mono">.mcp.json</code> (Claude Code) or <code class="mono">.cursor/mcp.json</code> (Cursor):</p>
            <div class="code-block">
              <button type="button" class="copy-float" data-copy="${esc(mcpSnippet)}" data-copy-label="Copy">Copy</button>
              <pre>${esc(mcpSnippet)}</pre>
            </div>
          </div>
        </div>
      </div>
    </div>
  </section>`;
}

function renderFooter(catalog?: CatalogDoc | null): string {
  return `
  <footer class="site-footer">
    <div class="container footer-grid">
      <div style="max-width:640px;">
        <div style="font-weight:700;color:var(--ink);margin-bottom:4px;">VeriCrate · Clean-Room Open Verification Infrastructure</div>
        <div>
          Maintained by Yoon-Jong Lee (<a href="https://github.com/kpcpark" target="_blank" rel="noopener" style="text-decoration:underline;">@kpcpark</a>) —
          Independent researcher; author of open-source Lean 4 verified repositories; open-source formal-economics contributor.
          No implied affiliation with or endorsement by any university or external registry.
        </div>
        ${catalog ? `<div class="mono" style="margin-top:6px;font-size:11.5px;">Catalog engine ${esc(catalog.engine_version)} · Generated ${esc(catalog.generated_at)}</div>` : ""}
      </div>
      <div class="footer-links">
        <a href="/catalog.json" target="_blank" rel="noopener">/catalog.json</a>
        <a href="/llms.txt" target="_blank" rel="noopener">/llms.txt</a>
        <a href="/.well-known/vericrate.json" target="_blank" rel="noopener">/.well-known/vericrate.json</a>
        <a href="/sitemap.xml" target="_blank" rel="noopener">/sitemap.xml</a>
        <a href="https://github.com/kpcpark/vericrate" target="_blank" rel="noopener">GitHub</a>
        <a href="https://pypi.org/project/vericrate/" target="_blank" rel="noopener">PyPI</a>
        <a href="https://www.npmjs.com/package/@vericrate/mcp" target="_blank" rel="noopener">npm</a>
        <a href="https://github.com/marketplace/actions/vericrate-3-in-1-pre-flight-gate" target="_blank" rel="noopener">GitHub Action</a>
        <a href="https://glama.ai/mcp/servers/kpcpark/vericrate" target="_blank" rel="noopener">Glama MCP</a>
      </div>
    </div>
  </footer>`;
}

function renderRouteBody(catalog: CatalogDoc): string {
  const path = state.route.replace(/\/+$/, "") || "/";
  if (path === "/") return renderHome(catalog);
  if (path === "/library") return renderLibrary(catalog);
  if (path === "/registry") return renderRegistry(catalog);
  if (path === "/wanted") return renderWanted();
  if (path === "/submit") return renderSubmit(catalog);

  const libMatch = path.match(/^\/library\/([a-z0-9-]+)$/);
  if (libMatch) {
    const item = catalog.items.find((i) => i.kind === "pack" && i.id === libMatch[1]);
    if (item) return renderItemDetail(catalog, item);
  }
  const regMatch = path.match(/^\/registry\/([a-z0-9-]+)$/);
  if (regMatch) {
    const item = catalog.items.find((i) => i.kind === "registry" && i.id === regMatch[1]);
    if (item) return renderItemDetail(catalog, item);
  }

  return `
  <section class="section">
    <div class="container">
      <div class="panel">
        <h1 style="margin:0 0 8px;">404 — Item or Route Not Found</h1>
        <p style="margin:0 0 16px;color:var(--ink-muted);">No verified item matches <code class="mono">${esc(path)}</code>.</p>
        <a href="/" data-nav="/" class="btn btn-primary">Return to Overview</a>
      </div>
    </div>
  </section>`;
}

function wireNavLinks(root: ParentNode): void {
  root.querySelectorAll<HTMLAnchorElement>("a[data-nav]").forEach((el) => {
    el.addEventListener("click", (e) => {
      if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey) return;
      e.preventDefault();
      navigate(el.getAttribute("data-nav") || "/");
    });
  });
}

function defaultLinterSample(mode: AppState["linterMode"], threat: boolean): string {
  if (mode === "lean") {
    return threat ? THREAT_LEAN_SAMPLE : CLEAN_LEAN_SAMPLE;
  }
  if (mode === "manifest") {
    if (!threat) return CLEAN_MANIFEST_SAMPLE;
    const bad = JSON.parse(CLEAN_MANIFEST_SAMPLE);
    bad.permissions.secrets_access = true;
    bad.bundle_sha256 = "not-a-valid-sha";
    return JSON.stringify(bad, null, 2);
  }
  return threat ? MALICIOUS_SKILL_SAMPLE : CLEAN_SKILL_SAMPLE;
}

function resetLibFilters(): void {
  state.libQuery = "";
  state.libTrack = "all";
  state.libLang = "all";
  state.libTarget = "all";
  pushFilterQueryToUrl("library");
  render();
}

function resetRegFilters(): void {
  state.regQuery = "";
  state.regTier = "all";
  state.regSort = "tier";
  state.regPalomarOnly = false;
  state.regStatementOnly = false;
  pushFilterQueryToUrl("registry");
  render();
}

function updateLibraryResultsPartial(): void {
  pushFilterQueryToUrl("library");
  const resetBtn = document.getElementById("lib-reset");
  if (resetBtn) {
    resetBtn.hidden = !hasActiveLibFilters();
  }
  const container = document.getElementById("lib-results");
  if (!container || !state.catalog) return;
  container.innerHTML = renderLibraryResults(state.catalog);
  wireNavLinks(container);
  container.querySelectorAll<HTMLButtonElement>("[data-reset-lib]").forEach((btn) => {
    btn.addEventListener("click", resetLibFilters);
  });
}

function updateRegistryResultsPartial(): void {
  pushFilterQueryToUrl("registry");
  const resetBtn = document.getElementById("reg-reset");
  if (resetBtn) {
    resetBtn.hidden = !hasActiveRegFilters();
  }
  const container = document.getElementById("reg-results");
  if (!container || !state.catalog) return;
  container.innerHTML = renderRegistryResults(state.catalog);
  wireNavLinks(container);
  container.querySelectorAll<HTMLButtonElement>("[data-reset-reg]").forEach((btn) => {
    btn.addEventListener("click", resetRegFilters);
  });
}

async function fetchTextCached(url: string): Promise<string> {
  const existing = textCache.get(url);
  if (existing !== undefined) return existing;
  const resp = await fetch(url);
  if (!resp.ok) throw new Error(`HTTP ${resp.status} loading ${url}`);
  const text = await resp.text();
  textCache.set(url, text);
  return text;
}

function hydrateSkillPreview(): void {
  const el = document.getElementById("skill-preview-body");
  if (!el) return;
  const skillPath = el.getAttribute("data-skill-path");
  if (!skillPath || textCache.has(skillPath)) return;
  const expectedRoute = state.route;
  fetchTextCached(skillPath)
    .then((md) => {
      if (state.route !== expectedRoute) return;
      const target = document.getElementById("skill-preview-body");
      if (target && target.getAttribute("data-skill-path") === skillPath) {
        target.innerHTML = renderSafeMarkdown(md);
      }
    })
    .catch((err) => {
      if (state.route !== expectedRoute) return;
      const target = document.getElementById("skill-preview-body");
      if (target) {
        target.innerHTML = `<p class="md-p" style="color:var(--danger-ink);">Could not load <code class="mono">${esc(skillPath)}</code> (${esc(err instanceof Error ? err.message : String(err))}).</p>`;
      }
    });
}

function loadFailFixtureIntoPreview(fixtureUrl: string): void {
  const pre = document.getElementById("fail-fixture-preview");
  if (!pre || !fixtureUrl) return;
  const cached = textCache.get(fixtureUrl);
  if (cached !== undefined) {
    pre.textContent = cached;
    return;
  }
  pre.textContent = "Loading failing fixture preview…";
  const expectedRoute = state.route;
  fetchTextCached(fixtureUrl)
    .then((txt) => {
      if (state.route !== expectedRoute) return;
      const target = document.getElementById("fail-fixture-preview");
      const details = document.getElementById("catches-details");
      if (target && details?.getAttribute("data-fixture-url") === fixtureUrl) {
        target.textContent = txt;
      }
    })
    .catch((err) => {
      if (state.route !== expectedRoute) return;
      const target = document.getElementById("fail-fixture-preview");
      if (target) {
        target.textContent = `Could not load ${fixtureUrl}: ${err instanceof Error ? err.message : String(err)}`;
      }
    });
}

function refreshLinterOutput(): void {
  const res = lintBrowserInput(state.linterText, state.linterMode, {
    enforceProofFree: state.leanProofFree,
  });
  const box = document.getElementById("linter-finding-box");
  if (box) {
    box.className = findingBoxClass(res);
    box.innerHTML = renderFindingBoxInner(res, state.linterMode, state.leanProofFree);
  }
}

function wireEvents(): void {
  // SPA navigation links
  wireNavLinks(document);

  // Theme toggle (explicitly persisted)
  document.getElementById("theme-toggle")?.addEventListener("click", () => {
    state.theme = state.theme === "dark" ? "light" : "dark";
    applyTheme(true);
    render();
  });

  // Copy buttons (fixed rapid-click label stickiness via data-copy-label + cleared timer)
  document.querySelectorAll<HTMLButtonElement>("button[data-copy]").forEach((btn) => {
    if (!btn.dataset.copyLabel) {
      btn.dataset.copyLabel = (btn.textContent || "Copy").trim() || "Copy";
    }
    btn.addEventListener("click", async () => {
      const text = btn.getAttribute("data-copy") || "";
      const originalLabel = btn.dataset.copyLabel || "Copy";
      const prevTimer = Number(btn.dataset.copyTimer || "0");
      if (prevTimer) window.clearTimeout(prevTimer);

      try {
        await navigator.clipboard.writeText(text);
        btn.textContent = "Copied!";
      } catch {
        btn.textContent = "Select & Copy";
      }
      const nextTimer = window.setTimeout(() => {
        btn.textContent = originalLabel;
        delete btn.dataset.copyTimer;
      }, 1400);
      btn.dataset.copyTimer = String(nextTimer);
    });
  });

  // Home Workbench events
  document.querySelectorAll<HTMLButtonElement>("[data-diag-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const mode = btn.getAttribute("data-diag-mode") as AppState["diagMode"];
      state.diagMode = mode;
      state.diagTarget = defaultDiagTarget(mode);
      render();
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-diag-fmt]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.diagFormat = btn.getAttribute("data-diag-fmt") as AppState["diagFormat"];
      render();
    });
  });

  document.getElementById("diag-target")?.addEventListener("input", (e) => {
    state.diagTarget = (e.target as HTMLInputElement).value;
    const pre = document.getElementById("diag-code-pre");
    const copyBtn = document.getElementById("diag-copy-btn");
    const snippet = generateDiagnosticSnippet();
    if (pre) pre.textContent = snippet;
    if (copyBtn) copyBtn.setAttribute("data-copy", snippet);
  });

  document.querySelectorAll<HTMLButtonElement>("[data-linter-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.linterMode = btn.getAttribute("data-linter-mode") as AppState["linterMode"];
      state.linterText = defaultLinterSample(state.linterMode, false);
      state.linterFileNotice = null;
      render();
    });
  });

  document.getElementById("linter-proof-free")?.addEventListener("change", (e) => {
    state.leanProofFree = (e.target as HTMLInputElement).checked;
    refreshLinterOutput();
  });

  const fileInput = document.getElementById("linter-file-input") as HTMLInputElement | null;
  document.getElementById("load-local-file")?.addEventListener("click", () => {
    fileInput?.click();
  });

  fileInput?.addEventListener("change", () => {
    const file = fileInput.files?.[0];
    fileInput.value = "";
    if (!file) return;

    if (file.size > MAX_LINTER_FILE_BYTES) {
      state.linterFileNotice = {
        kind: "error",
        text: `File "${file.name}" exceeds the 512 KB browser limit (${formatByteSize(file.size)} > 512.0 KB). Use the CLI for large files.`,
      };
      render();
      return;
    }

    const seq = ++linterFileLoadSeq;
    const reader = new FileReader();
    reader.onload = () => {
      if (seq !== linterFileLoadSeq) return;
      const buf = reader.result;
      if (!(buf instanceof ArrayBuffer)) {
        state.linterFileNotice = {
          kind: "error",
          text: `Could not read "${file.name}" locally in browser.`,
        };
        if (state.route === "/") render();
        return;
      }
      const decoded = decodeLocalLinterBytes(new Uint8Array(buf), file.name);
      if (!decoded.ok) {
        state.linterFileNotice = {
          kind: "error",
          text: decoded.error,
        };
        if (state.route === "/") render();
        return;
      }
      if (decoded.detectedMode) {
        state.linterMode = decoded.detectedMode;
      }
      state.linterText = decoded.text;
      const modeLabel =
        state.linterMode === "lean"
          ? "Lean 4 (.lean)"
          : state.linterMode === "manifest"
            ? "vericrate.json"
            : "SKILL.md";
      state.linterFileNotice = {
        kind: "info",
        text: `Loaded "${file.name}" (${formatByteSize(decoded.byteLength)}) locally via FileReader · Mode: ${modeLabel} · 0 bytes uploaded.`,
      };
      if (state.route === "/") render();
    };
    reader.onerror = () => {
      if (seq !== linterFileLoadSeq) return;
      state.linterFileNotice = {
        kind: "error",
        text: `Failed to read local file "${file.name}" in browser.`,
      };
      if (state.route === "/") render();
    };
    reader.readAsArrayBuffer(file);
  });

  document.getElementById("load-clean-sample")?.addEventListener("click", () => {
    state.linterText = defaultLinterSample(state.linterMode, false);
    state.linterFileNotice = null;
    render();
  });

  document.getElementById("load-bad-sample")?.addEventListener("click", () => {
    state.linterText = defaultLinterSample(state.linterMode, true);
    state.linterFileNotice = null;
    render();
  });

  const linterTextarea = document.getElementById("linter-textarea") as HTMLTextAreaElement | null;
  if (linterTextarea && linterTextarea.value !== state.linterText) {
    linterTextarea.value = state.linterText;
  }
  linterTextarea?.addEventListener("input", (e) => {
    state.linterText = (e.target as HTMLTextAreaElement).value;
    state.linterFileNotice = null;
    document.getElementById("linter-file-notice")?.remove();
    refreshLinterOutput();
  });

  // Library filters (partial results update preserves input focus and IME composition)
  document.getElementById("lib-search")?.addEventListener("input", (e) => {
    state.libQuery = (e.target as HTMLInputElement).value;
    updateLibraryResultsPartial();
  });
  document.getElementById("lib-track")?.addEventListener("change", (e) => {
    state.libTrack = (e.target as HTMLSelectElement).value;
    updateLibraryResultsPartial();
  });
  document.getElementById("lib-lang")?.addEventListener("change", (e) => {
    state.libLang = (e.target as HTMLSelectElement).value;
    updateLibraryResultsPartial();
  });
  document.getElementById("lib-target")?.addEventListener("change", (e) => {
    state.libTarget = (e.target as HTMLSelectElement).value;
    updateLibraryResultsPartial();
  });
  document.getElementById("lib-reset")?.addEventListener("click", resetLibFilters);
  document.querySelectorAll<HTMLButtonElement>("[data-reset-lib]").forEach((btn) => {
    btn.addEventListener("click", resetLibFilters);
  });

  // Registry filters (partial results update preserves IME composition)
  document.getElementById("reg-search")?.addEventListener("input", (e) => {
    state.regQuery = (e.target as HTMLInputElement).value;
    updateRegistryResultsPartial();
  });
  document.getElementById("reg-tier")?.addEventListener("change", (e) => {
    state.regTier = (e.target as HTMLSelectElement).value;
    updateRegistryResultsPartial();
  });
  document.getElementById("reg-sort")?.addEventListener("change", (e) => {
    state.regSort = (e.target as HTMLSelectElement).value as AppState["regSort"];
    updateRegistryResultsPartial();
  });
  document.getElementById("reg-palomar")?.addEventListener("change", (e) => {
    state.regPalomarOnly = (e.target as HTMLInputElement).checked;
    updateRegistryResultsPartial();
  });
  document.getElementById("reg-statement")?.addEventListener("change", (e) => {
    state.regStatementOnly = (e.target as HTMLInputElement).checked;
    updateRegistryResultsPartial();
  });
  document.getElementById("reg-reset")?.addEventListener("click", resetRegFilters);
  document.querySelectorAll<HTMLButtonElement>("[data-reset-reg]").forEach((btn) => {
    btn.addEventListener("click", resetRegFilters);
  });

  // Install tabs & runner toggle on detail page
  document.querySelectorAll<HTMLButtonElement>("[data-install-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.installTab = btn.getAttribute("data-install-tab") || "claude";
      render();
    });
  });

  document.querySelectorAll<HTMLButtonElement>("[data-install-runner]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.installRunner = (btn.getAttribute("data-install-runner") as "uvx" | "npx") || "uvx";
      render();
    });
  });

  // Lazy-load failing fixture preview when "What verify.py catches" is opened or switched
  const catchesDetails = document.getElementById("catches-details") as HTMLDetailsElement | null;
  if (catchesDetails) {
    catchesDetails.addEventListener("toggle", () => {
      if (catchesDetails.open) {
        const url = catchesDetails.getAttribute("data-fixture-url") || "";
        loadFailFixtureIntoPreview(url);
      }
    });
  }

  document.querySelectorAll<HTMLButtonElement>("[data-fail-select]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const rel = btn.getAttribute("data-fail-select") || "";
      const packId = btn.getAttribute("data-pack-id") || "";
      if (!rel || !packId) return;
      selectedFailFixtureByPack.set(packId, rel);
      const nextUrl = `/packs/${packId}/${rel}`;
      const details = document.getElementById("catches-details") as HTMLDetailsElement | null;
      if (details) {
        details.setAttribute("data-fixture-url", nextUrl);
        details.open = true;
      }
      const rawLink = document.getElementById("fail-fixture-raw-link") as HTMLAnchorElement | null;
      if (rawLink) rawLink.href = nextUrl;
      // Update active switcher button state + summary filename without losing details.open
      document.querySelectorAll<HTMLButtonElement>("[data-fail-select]").forEach((b) => {
        b.classList.toggle("btn-primary", b.getAttribute("data-fail-select") === rel);
      });
      const summaryCode = details?.querySelector(".catches-summary code:last-of-type");
      if (summaryCode) summaryCode.textContent = rel.replace(/^examples\//, "");
      const reproduceCode = document.getElementById("fail-fixture-cmd");
      if (reproduceCode) {
        reproduceCode.textContent = `python verify.py ${rel}`;
      }
      loadFailFixtureIntoPreview(nextUrl);
    });
  });

  // Wanted track tabs
  document.querySelectorAll<HTMLButtonElement>("[data-wanted-track]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.wantedTrack = btn.getAttribute("data-wanted-track") || "all";
      render();
    });
  });

  // Lazy-fetch SKILL.md on pack detail pages
  hydrateSkillPreview();
}

function updateDocumentMeta(catalog: CatalogDoc): void {
  const path = state.route.replace(/\/+$/, "") || "/";
  const baseUrl = catalog.base_url || "https://vericrate.pages.dev";
  let title = "VeriCrate — Verified AI Agent Packs & Lean 4 Formal Specs";
  let desc =
    "SHA-256 content-pinned registry for 12 verified AI agent packs (/library) and 29 MIT Lean 4 formal specifications (/registry) mountable across Claude Code, Cursor, Codex, Antigravity, and MCP.";

  if (path === "/library") {
    title = `Verified AI Agent Packs (${catalog.counts.library}) — VeriCrate /library`;
    desc =
      "Tier-0-screened AI agent packs with deterministic Python verifiers, least-privilege permission cards, and 1-command install across 5 agent runtimes.";
  } else if (path === "/registry") {
    title = `Verified Lean 4 Formal Specs (${catalog.counts.registry}) — VeriCrate /registry`;
    desc =
      "Commit-SHA pinned public MIT Lean 4 formalizations with zero sorry, standard axioms only, Zenodo DOIs, and verifiable SVG README badges.";
  } else if (path === "/wanted") {
    title = "Wanted Verified Packs — VeriCrate /wanted";
    desc =
      "Community roadmap of requested Enterprise SOP and Technical Verification AI agent packs.";
  } else if (path === "/submit") {
    title = "Submit a Pack or Lean 4 Spec — VeriCrate /submit";
    desc =
      "Run uvx vericrate init and uvx vericrate check locally and submit verified AI agent packs or MIT Lean 4 repositories via PR or structured GitHub Issue.";
  } else {
    const libMatch = path.match(/^\/library\/([a-z0-9-]+)$/);
    const regMatch = path.match(/^\/registry\/([a-z0-9-]+)$/);
    const matched = libMatch
      ? catalog.items.find((i) => i.kind === "pack" && i.id === libMatch[1])
      : regMatch
        ? catalog.items.find((i) => i.kind === "registry" && i.id === regMatch[1])
        : undefined;
    if (matched) {
      title = `${matched.title} — VeriCrate`;
      desc = matched.summary;
    }
  }

  document.title = title;
  const canonicalUrl = `${baseUrl}${path === "/" ? "/" : path}`;
  document.querySelector('link[rel="canonical"]')?.setAttribute("href", canonicalUrl);
  document.querySelector('meta[name="description"]')?.setAttribute("content", desc);
  document.querySelector('meta[property="og:title"]')?.setAttribute("content", title);
  document.querySelector('meta[property="og:description"]')?.setAttribute("content", desc);
  document.querySelector('meta[property="og:url"]')?.setAttribute("content", canonicalUrl);
  document.querySelector('meta[name="twitter:title"]')?.setAttribute("content", title);
  document.querySelector('meta[name="twitter:description"]')?.setAttribute("content", desc);
}

function render(): void {
  const root = document.getElementById("app");
  if (!root) return;
  applyTheme(false);

  if (state.error) {
    root.innerHTML = `${renderHeader()}<main class="section"><div class="container"><div class="panel"><h2>Failed to load VeriCrate catalog</h2><p class="mono">${esc(state.error)}</p></div></div></main>${renderFooter(null)}`;
    wireEvents();
    return;
  }

  if (!state.catalog) {
    root.innerHTML = `${renderHeader()}<main class="section"><div class="container"><div class="panel">Loading VeriCrate verified catalog…</div></div></main>${renderFooter(null)}`;
    return;
  }

  updateDocumentMeta(state.catalog);
  root.innerHTML = `${renderHeader(state.catalog.counts)}<main>${renderRouteBody(state.catalog)}</main>${renderFooter(state.catalog)}`;
  wireEvents();
}

window.addEventListener("popstate", () => {
  state.route = window.location.pathname || "/";
  syncFiltersFromUrl(state.route, window.location.search);
  render();
});

async function boot(): Promise<void> {
  syncFiltersFromUrl(state.route, window.location.search);
  applyTheme(false);
  render();
  try {
    const resp = await fetch("/catalog.json");
    if (!resp.ok) throw new Error(`HTTP ${resp.status} loading /catalog.json`);
    state.catalog = (await resp.json()) as CatalogDoc;
  } catch (err) {
    state.error = err instanceof Error ? err.message : String(err);
  }
  render();
}

boot();
