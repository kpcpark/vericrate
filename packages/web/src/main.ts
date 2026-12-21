import "./styles.css";
import type { CatalogDoc, CatalogItem } from "./types";
import {
  CLEAN_LEAN_SAMPLE,
  CLEAN_MANIFEST_SAMPLE,
  CLEAN_SKILL_SAMPLE,
  MALICIOUS_SKILL_SAMPLE,
  THREAT_LEAN_SAMPLE,
  lintBrowserInput,
} from "./linter";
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
  diagFormat: "cli" | "action";
  diagTarget: string;
  linterMode: "skill" | "manifest" | "lean";
  linterText: string;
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
}

const state: AppState = {
  catalog: null,
  error: null,
  route: window.location.pathname || "/",
  theme: (localStorage.getItem("vericrate-theme") as "light" | "dark") || "light",
  diagMode: "pack",
  diagFormat: "cli",
  diagTarget: "./packs/zero-error-financial-reconciler",
  linterMode: "skill",
  linterText: CLEAN_SKILL_SAMPLE,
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
};

function esc(value: unknown): string {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function toUvxCommand(cmd: string): string {
  const trimmed = cmd.trim();
  if (trimmed.startsWith("vericrate ")) {
    return `uvx ${trimmed}`;
  }
  return trimmed;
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
    lines.push(`  note         = {Lean 4 formalization pinned to commit ${shortSha} (0 sorry, standard axioms only)}`);
  } else {
    lines.push(`  note         = {VeriCrate verified formal specification}`);
  }
  lines.push(`}`);
  return lines.join("\n");
}

function tierPill(tier: number): string {
  if (tier >= 3) return `<span class="pill pill-indigo">Tier 3 Audited</span>`;
  if (tier === 2) return `<span class="pill pill-emerald">Tier 2 Kernel</span>`;
  if (tier === 1) return `<span class="pill pill-sky">Tier 1 Verified</span>`;
  return `<span class="pill pill-amber">Tier 0 Safety</span>`;
}

function trackLabel(track: CatalogItem["track"]): string {
  if (track === "enterprise-sop") return "Track A · Enterprise SOP";
  if (track === "technical-verification") return "Track B · Technical Verification";
  return "Formal Spec · Lean 4";
}

function navigate(path: string): void {
  if (path === state.route) return;
  window.history.pushState({}, "", path);
  state.route = path;
  window.scrollTo({ top: 0, behavior: "instant" as ScrollBehavior });
  render();
}

function applyTheme(): void {
  document.documentElement.setAttribute("data-theme", state.theme);
  localStorage.setItem("vericrate-theme", state.theme);
}

function generateDiagnosticSnippet(): string {
  const target = state.diagTarget.trim() || ".";
  if (state.diagFormat === "cli") {
    if (state.diagMode === "pack") {
      return `# Tier 0 Safety Gate + Tier 1 Verifier + SHA-256 Digest (zero install via uvx)\nuvx vericrate check pack ${target} --json`;
    }
    if (state.diagMode === "citations") {
      return `# Live arXiv / CrossRef / DataCite Citation & Scope Audit (zero install via uvx)\nuvx vericrate check citations ${target} --scope-terms formal,verification --json`;
    }
    if (state.diagMode === "lean-kernel") {
      return `# Tier 2 Lean 4 Kernel Build, #print axioms, Comparator & OIDC Receipt (zero install via uvx)\nuvx vericrate check lean-kernel ${target} --receipt-out tier2-receipt.json --json`;
    }
    if (state.diagMode === "semantic") {
      return `# Tier 3 Model-Neutral BYOK Semantic Audit — Open Rubric v1 (openai | anthropic | gemini)\n# Use --dry-run offline to inspect rubric + prompt_sha256/input_sha256, or set OPENAI_API_KEY / ANTHROPIC_API_KEY / GEMINI_API_KEY\nuvx vericrate check semantic ${target} --provider openai --dry-run --json`;
    }
    return `# Fast Static Lean 4 / Palomar Pre-Flight — No Mathlib Rebuild (zero install via uvx)\nuvx vericrate check lean ${target} --json`;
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
      - uses: kpcpark/vericrate@v0.2.0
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
      - uses: kpcpark/vericrate@v0.2.0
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
      - uses: kpcpark/vericrate@v0.2.0
        with:
          mode: ${state.diagMode}
          target: ${target}${extraWith}`;
}

function linterPassHint(mode: AppState["linterMode"]): string {
  if (mode === "lean") {
    return "Checked hidden Unicode/bidi, sorry, custom axioms, native_decide, unsafe, @[implemented_by]/@[extern]/@[csimp], partial def, IO., run_cmd, and proof-free Statement.lean isolation.";
  }
  return "Checked hidden Unicode/bidi, prompt overrides, pipe-to-shell exfil, and external host declarations.";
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
          Library<span class="nav-count">${counts?.library ?? 12}</span>
        </a>
        <a href="/registry" data-nav="/registry" class="nav-link ${active("/registry") ? "active" : ""}">
          Registry<span class="nav-count">${counts?.registry ?? 29}</span>
        </a>
        <a href="/wanted" data-nav="/wanted" class="nav-link ${active("/wanted") ? "active" : ""}">Wanted</a>
        <a href="/submit" data-nav="/submit" class="nav-link ${active("/submit") ? "active" : ""}">Submit</a>
      </nav>
      <div class="header-actions">
        <a href="/llms.txt" class="btn btn-sm mono" target="_blank" rel="noopener">/llms.txt</a>
        <button type="button" id="theme-toggle" class="btn btn-sm" aria-label="Toggle theme">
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

  const extraPills: string[] = [];
  if (item.kind === "pack") {
    extraPills.push(
      item.track === "enterprise-sop"
        ? `<span class="pill pill-indigo">Track A · SOP</span>`
        : `<span class="pill pill-sky">Track B · Tech</span>`
    );
    extraPills.push(`<span class="pill mono">${esc(item.languages.join(" · ").toUpperCase())}</span>`);
    extraPills.push(`<span class="pill pill-emerald">Free</span>`);
  } else {
    if (item.external_refs?.palomar_id) {
      extraPills.push(`<span class="pill pill-emerald">Palomar Indexed</span>`);
    }
    if (item.repository?.statement_path) {
      extraPills.push(`<span class="pill pill-sky">Proof-Free Spec</span>`);
    }
  }

  const bottomMeta =
    item.kind === "pack"
      ? `
      <div class="perm-strip">
        <span class="perm-kv">net:${esc(item.permissions.network)}</span>
        <span class="perm-kv">shell:${esc(item.permissions.shell)}</span>
        <span class="perm-kv">fs:${esc(item.permissions.filesystem)}</span>
        <span class="perm-kv">secrets:${item.permissions.secrets_access ? "yes" : "no"}</span>
      </div>`
      : `
      <div class="perm-strip">
        <span class="perm-kv">${Number(metrics.lean_lines || 0).toLocaleString()} Lean lines</span>
        <span class="perm-kv">0 sorry</span>
        <span class="perm-kv">std axioms</span>
        <span class="perm-kv">pin:${esc(pin)}</span>
      </div>`;

  return `
  <a href="${href}" data-nav="${href}" class="item-card">
    <div class="item-card-top">
      ${tierPill(item.verification.tier_reached)}
      <div style="display:flex;gap:5px;flex-wrap:wrap;">${extraPills.join("")}</div>
    </div>
    <h3 class="item-title">${esc(item.title)}</h3>
    <p class="item-summary">${esc(item.summary)}</p>
    ${bottomMeta}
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
  const lintRes = lintBrowserInput(state.linterText, state.linterMode);

  return `
  <section class="hero">
    <div class="container">
      <div class="hero-eyebrow">100% FREE &amp; OPEN · SHA-256 PINNED · ZERO PAY-TO-WIN</div>
      <h1>The verified registry for formal specs &amp; audit-ready AI agent packs.</h1>
      <p class="hero-sub">
        One open, fail-closed verification engine powering <strong>/registry</strong> (MIT Lean 4 formalizations, kernel/OIDC receipts &amp; citation checks)
        and <strong>/library</strong> (100% free Tier-0-screened AI operational SOPs &amp; verification skills mountable across Claude Code, Cursor, Codex, Antigravity, and MCP).
      </p>
      <div class="hero-cta-row">
        <a href="/library" data-nav="/library" class="btn btn-emerald">Explore /library (${catalog.counts.library} Free Packs)</a>
        <a href="/registry" data-nav="/registry" class="btn btn-primary">Explore /registry (${catalog.counts.registry} Specs)</a>
        <a href="/submit" data-nav="/submit" class="btn">Submit a Repo or Pack</a>
      </div>
      <div class="stats-strip">
        <div class="stat-card">
          <div class="stat-value">${catalog.counts.total}</div>
          <div class="stat-label">Verified Open Items (Schema v1.0)</div>
        </div>
        <div class="stat-card">
          <div class="stat-value">${catalog.counts.library}</div>
          <div class="stat-label">Free Audit-Ready Packs (EN / KO)</div>
        </div>
        <div class="stat-card">
          <div class="stat-value">${catalog.counts.registry}</div>
          <div class="stat-label">MIT Lean 4 Specs (0 sorry)</div>
        </div>
        <div class="stat-card">
          <div class="stat-value">T0–T3</div>
          <div class="stat-label">Safety · Mechanical · Kernel · BYOK</div>
        </div>
      </div>
    </div>
  </section>

  <section class="section">
    <div class="container">
      <div class="section-header">
        <div>
          <h2>Pre-Flight &amp; Multi-Tier Verification Workbench (Tier 0–3)</h2>
          <p>Generate zero-install <code class="mono">uvx</code> CLI or GitHub Action gates for packs, live citations, Lean 4 static/kernel+OIDC (Tier 2), and model-neutral BYOK semantic audits (Tier 3).</p>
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
            <input type="text" id="diag-target" class="input search-input mono" value="${esc(state.diagTarget)}" placeholder="Target file or folder path" />
            <button type="button" class="btn btn-sm ${state.diagFormat === "cli" ? "btn-primary" : ""}" data-diag-fmt="cli">CLI (uvx)</button>
            <button type="button" class="btn btn-sm ${state.diagFormat === "action" ? "btn-primary" : ""}" data-diag-fmt="action">GitHub Action</button>
          </div>
          <div class="code-block">
            <button type="button" class="copy-float" data-copy="${esc(diagCode)}">Copy</button>
            <pre>${esc(diagCode)}</pre>
          </div>
        </div>

        <div class="panel">
          <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
            <span style="font-weight:700;">2. Live Browser Quick Linter (Both Wings)</span>
            <div style="display:flex;gap:6px;">
              <button type="button" class="btn btn-sm" id="load-clean-sample">Clean Sample</button>
              <button type="button" class="btn btn-sm" id="load-bad-sample">Threat Sample</button>
            </div>
          </div>
          <div class="tabs">
            <button type="button" class="tab-btn ${state.linterMode === "skill" ? "active" : ""}" data-linter-mode="skill">SKILL.md</button>
            <button type="button" class="tab-btn ${state.linterMode === "manifest" ? "active" : ""}" data-linter-mode="manifest">vericrate.json</button>
            <button type="button" class="tab-btn ${state.linterMode === "lean" ? "active" : ""}" data-linter-mode="lean">Lean 4 (.lean)</button>
          </div>
          <textarea id="linter-textarea" class="textarea" aria-label="Live quick linter input">${esc(state.linterText)}</textarea>
          <div class="finding-box ${lintRes.ok ? "pass" : "fail"}">
            <div style="font-weight:700;">${esc(lintRes.summary)}</div>
            ${
              lintRes.findings.length
                ? `<ul style="margin:8px 0 0;padding-left:18px;">${lintRes.findings
                    .map(
                      (f) =>
                        `<li><span class="mono">L${f.line} [${esc(f.code)}]</span> ${esc(f.message)}</li>`
                    )
                    .join("")}</ul>`
                : `<div style="margin-top:4px;font-size:12.5px;">${esc(linterPassHint(state.linterMode))}</div>`
            }
          </div>
        </div>
      </div>
    </div>
  </section>

  <section class="section" style="padding-top:10px;">
    <div class="container">
      <div class="section-header">
        <div>
          <h2>Wing 2: Featured Audit-Ready AI Agent Packs (/library)</h2>
          <p>Deterministic Python stdlib verifiers, bilingual EN/KO workflows, least-privilege permission cards, 5-target install.</p>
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
          <h2>Wing 1: Tier 2 Kernel-Verified Formal Specs (/registry)</h2>
          <p>Commit-SHA pinned public MIT Lean 4 formalizations with Zenodo DOIs, proof-free specs, and Palomar Registry links.</p>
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
          <h2>Verification Ladder &amp; Non-Negotiable Trust Invariants</h2>
          <p>100% Free &amp; Open · Zero Pay-to-Win: every public pack and formal specification is held to the exact same fail-closed safety, mechanical, kernel, and open-rubric bar.</p>
        </div>
      </div>
      <div class="ladder-grid">
        <div class="panel">
          <span class="pill pill-amber">Tier 0</span>
          <h3 style="margin:10px 0 6px;font-size:15px;">Safety &amp; Schema Gate</h3>
          <p style="margin:0;font-size:13px;color:var(--ink-muted);">Static AST RCE &amp; obfuscation blocker, extension allowlist, hidden Unicode/bidi scan, least-privilege permissions, immutable SHA-256 pin.</p>
        </div>
        <div class="panel">
          <span class="pill pill-sky">Tier 1</span>
          <h3 style="margin:10px 0 6px;font-size:15px;">Mechanical &amp; Citation Check</h3>
          <p style="margin:0;font-size:13px;color:var(--ink-muted);">Isolated deterministic stdlib verifier self-tests, live arXiv/CrossRef/DataCite citation checks, or Lean 4 static axiom guard.</p>
        </div>
        <div class="panel">
          <span class="pill pill-emerald">Tier 2</span>
          <h3 style="margin:10px 0 6px;font-size:15px;">Lean Kernel &amp; OIDC Receipt</h3>
          <p style="margin:0;font-size:13px;color:var(--ink-muted);">Real <code class="mono">lake build</code>, <code class="mono">lean4checker</code> / <code class="mono">#print axioms</code> (standard axioms only), Challenge/Solution Comparator, and GitHub OIDC attestation (<code class="mono">mode: lean-kernel</code>).</p>
        </div>
        <div class="panel">
          <span class="pill pill-indigo">Tier 3</span>
          <h3 style="margin:10px 0 6px;font-size:15px;">BYOK Semantic Scope Audit</h3>
          <p style="margin:0;font-size:13px;color:var(--ink-muted);">Model-neutral BYOK audit (<code class="mono">vericrate check semantic</code>) under Open Rubric v1 across OpenAI, Anthropic, or Gemini with deterministic <code class="mono">prompt_sha256</code> &amp; <code class="mono">input_sha256</code>.</p>
        </div>
      </div>
    </div>
  </section>`;
}

const KO_SEARCH_SYNONYMS: Record<string, string[]> = {
  "재무": ["financial", "손익", "원장", "회계"],
  "회계": ["financial", "ledger", "손익", "원장"],
  "손익": ["financial", "p&l", "revenue"],
  "계약": ["contract", "clause", "incentive"],
  "법무": ["contract", "clause", "compliance"],
  "인용": ["citation", "arxiv", "doi"],
  "논문": ["citation", "research", "arxiv"],
  "보안": ["security", "auditor", "vendor"],
  "규정": ["compliance", "sop", "policy"],
  "컴플라이언스": ["compliance", "sop", "diff"],
  "벤더": ["vendor", "security", "questionnaire"],
  "비동기": ["async", "comms", "communication"],
  "오픈소스": ["oss", "pr", "guardian"],
  "벤치마크": ["benchmark", "zero-float", "algorithm"],
  "메커니즘": ["incentive", "mechanism", "contract"],
  "린": ["lean", "lean4", "statement"],
  "린4": ["lean", "lean4", "statement"],
  "팔로마": ["palomar", "preflight"],
  "형식": ["formal", "lean", "statement"],
  "검증": ["verification", "auditor", "preflight"],
};

function matchesSearchTokens(hay: string, query: string): boolean {
  const tokens = query.split(/\s+/).filter(Boolean);
  return tokens.every((tok) => {
    if (hay.includes(tok)) return true;
    const alts = KO_SEARCH_SYNONYMS[tok];
    return Boolean(alts && alts.some((alt) => hay.includes(alt)));
  });
}

function renderLibraryResults(catalog: CatalogDoc): string {
  const allPacks = catalog.items.filter((i) => i.kind === "pack");
  const q = state.libQuery.trim().toLowerCase();

  const filtered = allPacks.filter((item) => {
    if (state.libTrack !== "all" && item.track !== state.libTrack) return false;
    if (state.libLang !== "all" && !item.languages.includes(state.libLang)) return false;
    if (state.libTarget !== "all" && !item.targets.includes(state.libTarget)) return false;
    if (q) {
      const hay = `${item.id} ${item.title} ${item.summary} ${item.tags.join(" ")} ${item.public_spec.problem} ${item.public_preview?.skill_markdown || ""}`.toLowerCase();
      if (!matchesSearchTokens(hay, q)) return false;
    }
    return true;
  });

  return `
      <div style="margin-bottom:14px;font-size:13px;color:var(--ink-subtle);">
        Showing <strong>${filtered.length}</strong> of ${allPacks.length} verified packs
      </div>

      ${
        filtered.length
          ? `<div class="card-grid">${filtered.map(renderItemCard).join("")}</div>`
          : `<div class="panel">No packs match your current filter. <a href="/wanted" data-nav="/wanted" style="color:var(--accent);font-weight:600;">Request it on /wanted →</a></div>`
      }`;
}

function renderLibrary(catalog: CatalogDoc): string {
  const allPacks = catalog.items.filter((i) => i.kind === "pack");

  return `
  <section class="section">
    <div class="container">
      <div class="section-header">
        <div>
          <span class="pill pill-emerald">Wing 2 · /library · 100% Free &amp; Open</span>
          <h1 style="margin:8px 0 4px;font-size:30px;letter-spacing:-0.02em;">Audit-Ready AI Manual &amp; Skill Packs</h1>
          <p>100% free &amp; MIT-licensed packs screened by Tier 0 static security + Tier 1 deterministic stdlib verifiers, ready to mount across 5 agent runtimes.</p>
        </div>
        <a href="/wanted" data-nav="/wanted" class="btn btn-sm">Request a Pack →</a>
      </div>

      <div class="filter-bar">
        <input id="lib-search" class="input search-input" type="search" value="${esc(state.libQuery)}" placeholder="Search packs in English or 한국어 (e.g. financial, 계약, palomar, 보안)..." />
        <select id="lib-track" class="select" aria-label="Track">
          <option value="all" ${state.libTrack === "all" ? "selected" : ""}>All Tracks (${allPacks.length})</option>
          <option value="enterprise-sop" ${state.libTrack === "enterprise-sop" ? "selected" : ""}>Track A: Enterprise SOP (${catalog.counts.enterprise_sop})</option>
          <option value="technical-verification" ${state.libTrack === "technical-verification" ? "selected" : ""}>Track B: Technical Verification (${catalog.counts.technical_verification})</option>
        </select>
        <select id="lib-lang" class="select" aria-label="Language">
          <option value="all" ${state.libLang === "all" ? "selected" : ""}>All Languages</option>
          <option value="en" ${state.libLang === "en" ? "selected" : ""}>English (en)</option>
          <option value="ko" ${state.libLang === "ko" ? "selected" : ""}>한국어 (ko)</option>
        </select>
        <select id="lib-target" class="select" aria-label="Target Agent">
          <option value="all" ${state.libTarget === "all" ? "selected" : ""}>All Targets</option>
          <option value="claude" ${state.libTarget === "claude" ? "selected" : ""}>Claude Code</option>
          <option value="cursor" ${state.libTarget === "cursor" ? "selected" : ""}>Cursor</option>
          <option value="codex" ${state.libTarget === "codex" ? "selected" : ""}>Codex</option>
          <option value="antigravity" ${state.libTarget === "antigravity" ? "selected" : ""}>Antigravity</option>
          <option value="mcp" ${state.libTarget === "mcp" ? "selected" : ""}>MCP</option>
        </select>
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
    // Default "tier": Tier desc -> Palomar indexed first -> Lean lines desc -> A-Z
    const tierDiff = b.verification.tier_reached - a.verification.tier_reached;
    if (tierDiff !== 0) return tierDiff;
    const palDiff = Number(Boolean(b.external_refs?.palomar_id)) - Number(Boolean(a.external_refs?.palomar_id));
    if (palDiff !== 0) return palDiff;
    return linesB - linesA || a.id.localeCompare(b.id);
  });

  return `
      <div style="margin-bottom:14px;font-size:13px;color:var(--ink-subtle);">
        Showing <strong>${sorted.length}</strong> of ${allSpecs.length} formal specifications
      </div>

      ${
        sorted.length
          ? `<div class="card-grid">${sorted.map(renderItemCard).join("")}</div>`
          : `<div class="panel">No formal specifications match your current filter. <a href="/submit" data-nav="/submit" style="color:var(--accent);font-weight:600;">Submit a Lean 4 repository →</a></div>`
      }`;
}

function renderRegistry(catalog: CatalogDoc): string {
  const allSpecs = catalog.items.filter((i) => i.kind === "registry");

  return `
  <section class="section">
    <div class="container">
      <div class="section-header">
        <div>
          <span class="pill pill-sky">Wing 1 · /registry · 100% Free &amp; Open</span>
          <h1 style="margin:8px 0 4px;font-size:30px;letter-spacing:-0.02em;">Verified Formal Specification Registry</h1>
          <p>Commit-SHA pinned public MIT Lean 4 repositories with zero sorry, standard axioms only, and Zenodo archival DOIs.</p>
        </div>
        <a href="/submit" data-nav="/submit" class="btn btn-sm">Index Your MIT Repo →</a>
      </div>

      <div class="tier-guide-grid">
        <div class="panel tier-guide-card">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:6px;">
            <span class="pill pill-emerald">Tier 2 · Kernel &amp; OIDC</span>
            <span class="mono" style="font-size:11.5px;color:var(--ink-subtle);">mode: lean-kernel</span>
          </div>
          <p style="margin:0 0 10px;font-size:13px;color:var(--ink-muted);">
            Replays <code class="mono">lake build</code>, <code class="mono">lean4checker</code> / <code class="mono">#print axioms</code> (strictly <code class="mono">propext</code>, <code class="mono">Classical.choice</code>, <code class="mono">Quot.sound</code>), and Challenge/Solution Comparator, emitting a GitHub OIDC attestation receipt (<code class="mono">actions/attest-build-provenance@v2</code>).
          </p>
          <div class="code-block">
            <button type="button" class="copy-float" data-copy="uvx vericrate check lean-kernel . --receipt-out tier2-receipt.json">Copy</button>
            <pre>uvx vericrate check lean-kernel . --receipt-out tier2-receipt.json</pre>
          </div>
        </div>
        <div class="panel tier-guide-card">
          <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:6px;">
            <span class="pill pill-indigo">Tier 3 · Model-Neutral BYOK</span>
            <span class="mono" style="font-size:11.5px;color:var(--ink-subtle);">vericrate-open-rubric/1.0</span>
          </div>
          <p style="margin:0 0 10px;font-size:13px;color:var(--ink-muted);">
            Audits <code class="mono">formalization.yaml</code>, <code class="mono">README.md</code>, and <code class="mono">*Statement.lean</code> against Open Rubric v1 (vacuous hypotheses, definition gaming, claim-scope inflation, edge cases) using your own OpenAI, Anthropic, or Gemini key.
          </p>
          <div class="code-block">
            <button type="button" class="copy-float" data-copy="uvx vericrate check semantic . --provider openai --dry-run">Copy</button>
            <pre>uvx vericrate check semantic . --provider openai --dry-run</pre>
          </div>
        </div>
      </div>

      <div class="filter-bar">
        <input id="reg-search" class="input search-input" type="search" value="${esc(state.regQuery)}" placeholder="Search theorems, topics, Palomar IDs, arXiv IDs, or tags..." />
        <select id="reg-tier" class="select" aria-label="Verification Tier">
          <option value="all" ${state.regTier === "all" ? "selected" : ""}>All Tiers (${allSpecs.length})</option>
          <option value="2" ${state.regTier === "2" ? "selected" : ""}>Tier 2 Kernel / Indexed</option>
          <option value="1" ${state.regTier === "1" ? "selected" : ""}>Tier 1 Mechanical Check</option>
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
              <h2 style="margin:0;font-size:17px;">Pair with Verified AI Agent Packs (/library)</h2>
              <span class="pill pill-emerald">Dual-Wing Bridge</span>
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

  // Wing 2 -> Wing 1 links for verification / formal-methods / research packs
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
              <span class="pill pill-sky">Dual-Wing Bridge</span>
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
  const mountInfo: Record<string, { path: string; cmd: string }> = {
    claude: {
      path: `.claude/skills/${item.id}/SKILL.md`,
      cmd: toUvxCommand(`vericrate add ${item.id} --target claude`),
    },
    cursor: {
      path: `.cursor/rules/${item.id}.mdc (+ .cursor/rules/${item.id}/verify.py)`,
      cmd: toUvxCommand(`vericrate add ${item.id} --target cursor`),
    },
    codex: {
      path: `.codex/skills/${item.id}/SKILL.md + AGENTS.md managed block`,
      cmd: toUvxCommand(`vericrate add ${item.id} --target codex`),
    },
    antigravity: {
      path: `.agents/skills/${item.id}/SKILL.md`,
      cmd: toUvxCommand(`vericrate add ${item.id} --target antigravity`),
    },
    mcp: {
      path: `.vericrate/mcp-config.json`,
      cmd: JSON.stringify(
        {
          mcpServers: {
            vericrate: {
              command: "npx",
              args: ["-y", "@vericrate/mcp", "--catalog-url", "https://vericrate.pages.dev/catalog.json"],
              env: { VERICRATE_DEFAULT_ITEM: item.id },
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

  return `
  <section class="section">
    <div class="container">
      <div style="margin-bottom:16px;">
        <a href="${backPath}" data-nav="${backPath}" class="btn btn-sm">${backLabel}</a>
      </div>

      <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:10px;">
        ${tierPill(item.verification.tier_reached)}
        <span class="pill">${esc(trackLabel(item.track))}</span>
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
              <h2 style="margin:0;font-size:17px;">5-Target 1-Click Install (100% Free · Zero-Clone Remote)</h2>
              <span class="pill mono">Fail-Closed SHA-256</span>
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
              Mount layout: <code class="mono">${esc(mountInfo[activeTab].path)}</code>
              ${activeTab !== "mcp" ? ` · Or drop <code class="mono">uvx</code> after <code class="mono">pip install vericrate</code> / <code class="mono">npm i -g vericrate</code>` : ""}
            </div>
            <div class="code-block">
              <button type="button" class="copy-float" data-copy="${esc(mountInfo[activeTab].cmd)}">Copy</button>
              <pre>${esc(mountInfo[activeTab].cmd)}</pre>
            </div>
          </div>`
              : `
          <div class="panel">
            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
              <h2 style="margin:0;font-size:17px;">Clone Pinned Commit &amp; Verify Locally (Tier 1 → Tier 2 → Tier 3)</h2>
              ${
                pinnedStatementUrl
                  ? `<a href="${esc(pinnedStatementUrl)}" target="_blank" rel="noopener" class="btn btn-sm btn-emerald">Inspect Pinned Statement.lean ↗</a>`
                  : ""
              }
            </div>
            <div class="code-block">
              <button type="button" class="copy-float" data-copy="${esc(cloneVerifyCmd)}">Copy</button>
              <pre>${esc(cloneVerifyCmd)}</pre>
            </div>
            <div style="margin-top:10px;display:grid;gap:8px;">
              <div style="font-size:12.5px;color:var(--ink-subtle);">Tier 2 Kernel Replay (<code class="mono">lake build</code> + <code class="mono">#print axioms</code> + OIDC receipt):</div>
              <div class="code-block">
                <button type="button" class="copy-float" data-copy="${esc(tier2KernelCmd)}">Copy</button>
                <pre>${esc(tier2KernelCmd)}</pre>
              </div>
              <div style="font-size:12.5px;color:var(--ink-subtle);">Tier 3 BYOK Semantic Scope Audit (Open Rubric v1 · OpenAI / Anthropic / Gemini):</div>
              <div class="code-block">
                <button type="button" class="copy-float" data-copy="${esc(tier3SemanticCmd)}">Copy</button>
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
                    `<li><span style="color:var(--accent);font-weight:700;">✓</span><span>${esc(fm)}</span></li>`
                )
                .join("")}
            </ul>
            ${
              item.public_spec.sample_interface
                ? `<div style="margin-top:14px;"><div style="font-size:12.5px;font-weight:600;color:var(--ink-subtle);margin-bottom:6px;">Interface / Pin Summary</div><div class="code-block"><pre>${esc(item.public_spec.sample_interface)}</pre></div></div>`
                : ""
            }
          </div>

          ${
            item.public_preview?.skill_markdown
              ? `
          <div class="panel">
            <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;gap:8px;flex-wrap:wrap;">
              <h2 style="margin:0;font-size:17px;">SKILL.md Preview (100% Free &amp; Open)</h2>
              <div style="display:flex;gap:8px;">
                <a href="/packs/${item.id}/SKILL.md" target="_blank" rel="noopener" class="btn btn-sm mono">Raw SKILL.md</a>
                ${item.public_preview.has_verifier ? `<a href="/packs/${item.id}/verify.py" target="_blank" rel="noopener" class="btn btn-sm mono">verify.py</a>` : ""}
              </div>
            </div>
            <div class="markdown-preview">${esc(item.public_preview.skill_markdown)}</div>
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
                        ? `<a href="${esc(pinnedStatementUrl)}" target="_blank" rel="noopener" style="color:var(--accent);text-decoration:underline;">${esc(item.repository.statement_path)}</a>`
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
              ${item.verification.checks.verifier_tests && item.verification.checks.verifier_tests !== "not_applicable" ? `<tr><th>Verifier Tests</th><td>${esc(item.verification.checks.verifier_tests)}</td></tr>` : ""}
              ${item.verification.checks.kernel_check ? `<tr><th>Kernel Check</th><td>${esc(item.verification.checks.kernel_check)}</td></tr>` : ""}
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
              <button type="button" class="copy-float" data-copy="${esc(badgeMarkdown)}">Copy</button>
              <pre>${esc(badgeMarkdown)}</pre>
            </div>
          </div>

          ${
            !isPack
              ? `
          <div class="panel">
            <h2 style="margin:0 0 10px;font-size:16px;">Cite This Formalization (BibTeX)</h2>
            <div class="code-block">
              <button type="button" class="copy-float" data-copy="${esc(bibtexSnippet)}">Copy</button>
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
          <span class="pill pill-indigo">Demand-Driven Roadmap · /wanted</span>
          <h1 style="margin:8px 0 4px;font-size:30px;letter-spacing:-0.02em;">Wanted Verified Packs</h1>
          <p>High-demand Track A (Enterprise SOP) &amp; Track B (Technical Verification) workflows requested by teams. Claim one or propose a new pack via GitHub Issue.</p>
        </div>
        <a href="${esc(buildWantedIssueUrl())}" target="_blank" rel="noopener" class="btn btn-emerald">+ Propose New Pack (GitHub Issue)</a>
      </div>

      <div class="filter-bar">
        <button type="button" class="btn btn-sm ${state.wantedTrack === "all" ? "btn-primary" : ""}" data-wanted-track="all">All (${WANTED_PACKS.length})</button>
        <button type="button" class="btn btn-sm ${state.wantedTrack === "enterprise-sop" ? "btn-primary" : ""}" data-wanted-track="enterprise-sop">Track A: Enterprise SOP</button>
        <button type="button" class="btn btn-sm ${state.wantedTrack === "technical-verification" ? "btn-primary" : ""}" data-wanted-track="technical-verification">Track B: Technical Verification</button>
      </div>

      <div class="card-grid">
        ${filtered
          .map(
            (w) => `
          <div class="item-card">
            <div class="item-card-top">
              <span class="pill ${w.track === "enterprise-sop" ? "pill-indigo" : "pill-sky"}">${
                w.track === "enterprise-sop" ? "Track A · SOP" : "Track B · Tech"
              }</span>
              <span class="pill ${w.demandLevel === "High" ? "pill-emerald" : ""}">${esc(w.demandLevel)} Demand</span>
            </div>
            <h3 class="item-title">${esc(w.title)}</h3>
            <p class="item-summary">${esc(w.problem)}</p>
            <ul class="check-list" style="font-size:13px;">
              ${w.requiredChecks.map((c) => `<li><span style="color:var(--sky);">•</span><span>${esc(c)}</span></li>`).join("")}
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
  const step1 = `uvx vericrate init ./my-pack-or-repo`;
  const step2 = `# Tier 0+1: AI Agent Packs (Safety Gate + Deterministic Self-Tests)\nuvx vericrate check pack ./my-pack --update-hash\n\n# Tier 1 / Tier 2: Lean 4 Formalizations (Static + Kernel/OIDC Receipt)\nuvx vericrate check lean ./my-lean-repo\nuvx vericrate check lean-kernel ./my-lean-repo --receipt-out tier2-receipt.json\n\n# Tier 3: Model-Neutral BYOK Semantic Scope Audit (Open Rubric v1)\nuvx vericrate check semantic ./my-pack-or-repo --provider openai --dry-run\n\n# Live Citations & Scope Audit\nuvx vericrate check citations ./paper.md`;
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
          <span class="pill pill-emerald">Zero-Friction Onboarding · /submit</span>
          <h1 style="margin:8px 0 4px;font-size:30px;letter-spacing:-0.02em;">Submit a Verified Pack or Formal Spec</h1>
          <p>Public submissions are 100% free, git-native, and screened automatically by the VeriCrate CI gate.</p>
        </div>
      </div>

      <div class="detail-grid">
        <div style="display:grid;gap:16px;">
          <div class="panel">
            <h2 style="margin:0 0 8px;font-size:17px;">Step 1 — Initialize Manifest (<span class="mono">vericrate.json</span>)</h2>
            <p style="margin:0 0 12px;font-size:14px;color:var(--ink-muted);">Auto-detects <code class="mono">SKILL.md</code>, <code class="mono">*Statement.lean</code>, <code class="mono">formalization.yaml</code>, and <code class="mono">LICENSE</code>. Works immediately via <code class="mono">uvx</code> (or after <code class="mono">pip install vericrate</code> / <code class="mono">npm i -g vericrate</code>).</p>
            <div class="code-block">
              <button type="button" class="copy-float" data-copy="${esc(step1)}">Copy</button>
              <pre>${esc(step1)}</pre>
            </div>
          </div>

          <div class="panel">
            <h2 style="margin:0 0 8px;font-size:17px;">Step 2 — Pass Deterministic Pre-Flight &amp; Seal SHA-256</h2>
            <p style="margin:0 0 12px;font-size:14px;color:var(--ink-muted);">All packs must declare <code class="mono">permissions.secrets_access: false</code>, pass static AST + Unicode checks, and pass <code class="mono">verify.py --self-test</code>.</p>
            <div class="code-block">
              <button type="button" class="copy-float" data-copy="${esc(step2)}">Copy</button>
              <pre>${esc(step2)}</pre>
            </div>
          </div>

          <div class="panel">
            <h2 style="margin:0 0 8px;font-size:17px;">Step 3 — Open a Pull Request or Structured Submission Issue</h2>
            <p style="margin:0 0 14px;font-size:14px;color:var(--ink-muted);">Add your pack under <code class="mono">packs/&lt;slug&gt;/</code> (or formal spec JSON under <code class="mono">registry/&lt;slug&gt;.json</code>) and open a PR, or use our structured GitHub Issue forms. GitHub Actions runs Tier 0+1 checks and publishes your badge and receipt automatically.</p>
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
              <tr><th>Unified Catalog</th><td><a href="/catalog.json" target="_blank" rel="noopener" style="color:var(--accent);">/catalog.json</a></td></tr>
              <tr><th>LLM Index</th><td><a href="/llms.txt" target="_blank" rel="noopener" style="color:var(--accent);">/llms.txt</a></td></tr>
              <tr><th>Discovery</th><td><a href="/.well-known/vericrate.json" target="_blank" rel="noopener" style="color:var(--accent);">/.well-known/vericrate.json</a></td></tr>
              <tr><th>Sitemap</th><td><a href="/sitemap.xml" target="_blank" rel="noopener" style="color:var(--accent);">/sitemap.xml</a></td></tr>
              <tr><th>Total Indexed</th><td>${catalog.counts.total} items</td></tr>
            </table>
          </div>

          <div class="panel">
            <h2 style="margin:0 0 10px;font-size:16px;">Connect via Read-Only MCP</h2>
            <div class="code-block">
              <button type="button" class="copy-float" data-copy="${esc(mcpSnippet)}">Copy</button>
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

function updateLibraryResultsPartial(): void {
  const container = document.getElementById("lib-results");
  if (!container || !state.catalog) return;
  container.innerHTML = renderLibraryResults(state.catalog);
  wireNavLinks(container);
}

function updateRegistryResultsPartial(): void {
  const container = document.getElementById("reg-results");
  if (!container || !state.catalog) return;
  container.innerHTML = renderRegistryResults(state.catalog);
  wireNavLinks(container);
}

function wireEvents(): void {
  // SPA navigation links
  wireNavLinks(document);

  // Theme toggle
  document.getElementById("theme-toggle")?.addEventListener("click", () => {
    state.theme = state.theme === "dark" ? "light" : "dark";
    applyTheme();
    render();
  });

  // Copy buttons
  document.querySelectorAll<HTMLButtonElement>("button[data-copy]").forEach((btn) => {
    btn.addEventListener("click", async () => {
      const text = btn.getAttribute("data-copy") || "";
      try {
        await navigator.clipboard.writeText(text);
        const old = btn.textContent;
        btn.textContent = "Copied!";
        setTimeout(() => {
          btn.textContent = old;
        }, 1400);
      } catch {
        btn.textContent = "Select & Copy";
      }
    });
  });

  // Home Workbench events
  document.querySelectorAll<HTMLButtonElement>("[data-diag-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      const mode = btn.getAttribute("data-diag-mode") as AppState["diagMode"];
      state.diagMode = mode;
      state.diagTarget =
        mode === "pack" || mode === "semantic"
          ? "./packs/zero-error-financial-reconciler"
          : mode === "citations"
            ? "./research-brief.md"
            : "./my-lean4-repo";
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
    const pre = document.querySelector(".detail-grid .panel:first-child pre");
    const copyBtn = document.querySelector<HTMLButtonElement>(".detail-grid .panel:first-child button[data-copy]");
    const snippet = generateDiagnosticSnippet();
    if (pre) pre.textContent = snippet;
    if (copyBtn) copyBtn.setAttribute("data-copy", snippet);
  });

  document.querySelectorAll<HTMLButtonElement>("[data-linter-mode]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.linterMode = btn.getAttribute("data-linter-mode") as AppState["linterMode"];
      state.linterText = defaultLinterSample(state.linterMode, false);
      render();
    });
  });

  document.getElementById("load-clean-sample")?.addEventListener("click", () => {
    state.linterText = defaultLinterSample(state.linterMode, false);
    render();
  });

  document.getElementById("load-bad-sample")?.addEventListener("click", () => {
    state.linterText = defaultLinterSample(state.linterMode, true);
    render();
  });

  document.getElementById("linter-textarea")?.addEventListener("input", (e) => {
    state.linterText = (e.target as HTMLTextAreaElement).value;
    const res = lintBrowserInput(state.linterText, state.linterMode);
    const box = document.querySelector(".finding-box");
    if (box) {
      box.className = `finding-box ${res.ok ? "pass" : "fail"}`;
      box.innerHTML = `<div style="font-weight:700;">${esc(res.summary)}</div>${
        res.findings.length
          ? `<ul style="margin:8px 0 0;padding-left:18px;">${res.findings
              .map((f) => `<li><span class="mono">L${f.line} [${esc(f.code)}]</span> ${esc(f.message)}</li>`)
              .join("")}</ul>`
          : `<div style="margin-top:4px;font-size:12.5px;">${esc(linterPassHint(state.linterMode))}</div>`
      }`;
    }
  });

  // Library filters (partial results update preserves IME composition for Korean/CJK search)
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

  // Install tabs on detail page
  document.querySelectorAll<HTMLButtonElement>("[data-install-tab]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.installTab = btn.getAttribute("data-install-tab") || "claude";
      render();
    });
  });

  // Wanted track tabs
  document.querySelectorAll<HTMLButtonElement>("[data-wanted-track]").forEach((btn) => {
    btn.addEventListener("click", () => {
      state.wantedTrack = btn.getAttribute("data-wanted-track") || "all";
      render();
    });
  });
}

function updateDocumentMeta(catalog: CatalogDoc): void {
  const path = state.route.replace(/\/+$/, "") || "/";
  const baseUrl = catalog.base_url || "https://vericrate.pages.dev";
  let title = "VeriCrate — Verified Registry for Formal Specs & Audit-Ready AI Agent Packs";
  let desc =
    "SHA-256 content-pinned registry for 29 MIT Lean 4 formal specifications (/registry) and 12 Tier-0-screened audit-ready AI agent packs (/library) mountable across Claude Code, Cursor, Codex, Antigravity, and MCP.";

  if (path === "/library") {
    title = `Audit-Ready AI Agent Packs (${catalog.counts.library}) — VeriCrate /library`;
    desc =
      "Tier-0-screened bilingual (EN/KO) AI agent packs with deterministic stdlib verifiers, least-privilege permission cards, and 5-target 1-command install.";
  } else if (path === "/registry") {
    title = `Verified Lean 4 Formal Specs (${catalog.counts.registry}) — VeriCrate /registry`;
    desc =
      "Commit-SHA pinned public MIT Lean 4 formalizations with zero sorry, standard axioms only, Zenodo DOIs, and verifiable SVG README badges.";
  } else if (path === "/wanted") {
    title = "Wanted Verified Packs — VeriCrate /wanted";
    desc =
      "Demand-driven roadmap of requested Track A (Enterprise SOP) and Track B (Technical Verification) AI agent packs.";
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
  applyTheme();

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
  render();
});

async function boot(): Promise<void> {
  applyTheme();
  render();
  try {
    const resp = await fetch("/catalog.json", { cache: "no-cache" });
    if (!resp.ok) throw new Error(`HTTP ${resp.status} loading /catalog.json`);
    state.catalog = (await resp.json()) as CatalogDoc;
  } catch (err) {
    state.error = err instanceof Error ? err.message : String(err);
  }
  render();
}

boot();
