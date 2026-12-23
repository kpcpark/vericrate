#!/usr/bin/env node
/**
 * VeriCrate Antigravity PreToolUse Safety & Hygiene Guard (Zero external dependencies).
 *
 * Implements the Antigravity camelCase PreToolUse JSON stdin/stdout contract:
 *   - Reads JSON from stdin (`toolCall`, `cwd`, `workspacePaths`, etc.).
 *   - Outputs strictly `{"decision":"allow"}` or `{"decision":"deny","reason":"..."}` on stdout.
 *   - Always exits 0 cleanly (never crashes into silent fail-open).
 *
 * Enforced rules:
 *   (a) Block shell-reading, editing, staging, or committing .env, *.pem, *.key, *.p12 and writing
 *       raw live credentials (ghp_, github_pat_, npm_, pypi-, polar_oat_, sk-proj-, AIza, live
 *       signing secret assignments). Synthetic fixtures in tests/test_adversarial_security.py and
 *       packs/<slug>/examples/fail_* are exempt from non-token-prefix checks only (real token
 *       prefixes are never allowlisted).
 *   (b) Block writing/copying/staging gated bundle artifacts (tmp/*-bundle.json, latest.json,
 *       "gated": true, or packaged R2 envelopes) into packs/, dist/public/packs/, or
 *       packages/web/public/packs/.
 *   (c) Block destructive recursive deletion of packages/, packs/, registry/, schemas/, tests/, docs/.
 *   (d) Block `git tag v*` if the 7 version fields across the 6 release.yml files do not match
 *       each other and the tag.
 *   (e) Block `git commit` if repo user.email differs from 362097895+kpcpark@users.noreply.github.com.
 *   (f) Block force-staging/committing .agents/local/.
 *   (g) Optional local clean-room blocklist (.agents/local/blocklist.json): if present, block
 *       case-insensitive matches in written contents and shell commands (exempting edits to
 *       .agents/local/blocklist.json itself and never checking normal file Path prefixes).
 *   (h) Stateless anti-bloat edit-tool guardrail for `packages/` source files:
 *       - Block new source file creation > 700 lines.
 *       - Block full-file `Overwrite` (and non-shrinking >=60% bulk rewrites) on existing >300-line
 *         source files (require targeted `edit_file` changes).
 *       - Block net growth past 1,500 lines (allowlist existing >1,500-line legacy files for
 *         shrinking refactors and small <=+50-line bugfixes up to pinned hard ceilings only).
 */

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const EXPECTED_GIT_EMAIL = "362097895+kpcpark@users.noreply.github.com";

export const ANTI_BLOAT_LIMITS = Object.freeze({
  newFileMaxLines: 700,
  overwriteGuardMinLines: 300,
  overwriteBulkRatio: 0.6,
  bulkShrinkEscapeRatio: 0.85,
  maxFileLines: 1500,
  legacyBugfixMaxNetLines: 50,
});

// Existing >1,500-line legacy source files pinned to baseline + 80-line hard bugfix ceilings.
export const LEGACY_LARGE_SOURCE_CEILINGS = Object.freeze({
  "packages/cli/vericrate_cli/installer.py": 1962,
  "packages/cli/vericrate_cli/pack_checker.py": 2353,
  "packages/cli/vericrate_cli/lean_kernel_checker.py": 2576,
  "packages/cli/vericrate_cli/sandbox_runner.py": 3426,
  "packages/cli/vericrate_cli/lean_checker.py": 3617,
});

const PACKAGE_SOURCE_EXTENSIONS = new Set([
  ".py",
  ".pyi",
  ".mjs",
  ".js",
  ".cjs",
  ".ts",
  ".tsx",
  ".jsx",
  ".mts",
  ".cts",
]);

const FILE_EDIT_TOOLS = new Set([
  "write_file",
  "edit_file",
  "write_to_file",
  "replace_file_content",
  "multi_replace_file_content",
]);

const PROTECTED_DIRS = new Set([
  "packages",
  "packs",
  "registry",
  "schemas",
  "tests",
  "docs",
]);

const ALLOWED_ENV_TEMPLATES = new Set([
  ".env.example",
  ".env.sample",
  ".env.template",
]);

// Real credential token prefixes — NEVER allowlisted, even in synthetic fixture files.
const RAW_CREDENTIAL_PATTERNS = [
  { label: "GitHub classic token (ghp_)", re: /\bghp_[A-Za-z0-9]{12,}\b/ },
  { label: "GitHub fine-grained token (github_pat_)", re: /\bgithub_pat_[A-Za-z0-9_]{12,}\b/ },
  { label: "npm access token (npm_)", re: /\bnpm_[A-Za-z0-9]{12,}\b/ },
  { label: "PyPI API token (pypi-)", re: /\bpypi-[A-Za-z0-9_-]{16,}\b/ },
  { label: "Polar API token (polar_oat_)", re: /\bpolar_oat_[A-Za-z0-9_-]{12,}\b/ },
  { label: "OpenAI project key (sk-proj-)", re: /\bsk-proj-[A-Za-z0-9_-]{16,}\b/ },
  { label: "Google API key (AIza)", re: /\bAIza[0-9A-Za-z_-]{20,}\b/ },
  {
    label: "PEM private key block",
    re: /-----BEGIN\s+(?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/,
  },
];

// Live signing / webhook / API secret assignments (synthetic fixtures & placeholders handled below).
const LIVE_SECRET_ASSIGNMENT_RE =
  /\b(LICENSE_SIGNING_SECRET|POLAR_WEBHOOK_SECRET|PADDLE_WEBHOOK_SECRET|LEMONSQUEEZY_WEBHOOK_SECRET|ADMIN_API_KEY|VERICRATE_LICENSE_TOKEN|GITHUB_TOKEN|NPM_TOKEN|PYPI_API_TOKEN|OPENAI_API_KEY|ANTHROPIC_API_KEY|GEMINI_API_KEY)\s*(:=|=|:)\s*(?:(["'])([^"'\r\n]{12,})\3|([^"'\s,;}{)\]`(]{12,}))/g;

const LIVE_SIGNING_VALUE_RE =
  /^(?:polar_whs_[A-Za-z0-9_-]{12,}|whsec_[A-Za-z0-9+/=_-]{12,}|vc1\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,}|[0-9a-fA-F]{32,})$/;

const PLACEHOLDER_VALUE_RE =
  /^(?:\$|\{|<\s*[A-Z0-9_.-]+\s*>|process\.env|os\.environ|env\.|secrets\.|vars\.|your[_-]|replace[_-]|change[_-]?me|placeholder|example|dummy|sample[_-]|mock[_-]|fake[_-]|test[_-]|0{12,}|x{12,})/i;

const CODE_IDENTIFIER_RE = /^[A-Za-z_$][A-Za-z0-9_$.]*$/;

function allow() {
  return { decision: "allow" };
}

function deny(reason) {
  return { decision: "deny", reason: String(reason) };
}

function toPosix(p) {
  return String(p || "").replace(/\\/g, "/");
}

function normalizeWinDrive(p) {
  return String(p || "").replace(/^([a-z]):/, (_, d) => `${d.toUpperCase()}:`);
}

function resolveRepoRoot(payload) {
  const candidates = [];
  if (Array.isArray(payload?.workspacePaths)) {
    for (const wp of payload.workspacePaths) {
      if (typeof wp === "string" && wp.trim()) candidates.push(wp.trim());
    }
  }
  if (typeof payload?.cwd === "string" && payload.cwd.trim()) {
    candidates.push(payload.cwd.trim());
  }
  for (const cand of candidates) {
    const abs = path.resolve(cand);
    if (fs.existsSync(abs)) {
      // If cand is a subdirectory inside a git repo (e.g. packages/cli), walk up up to 4 levels.
      let cur = abs;
      for (let i = 0; i < 4; i += 1) {
        if (
          fs.existsSync(path.join(cur, ".git")) ||
          fs.existsSync(path.join(cur, ".agents")) ||
          fs.existsSync(path.join(cur, "AGENTS.md"))
        ) {
          return cur;
        }
        const parent = path.dirname(cur);
        if (parent === cur) break;
        cur = parent;
      }
      return abs;
    }
  }
  return path.resolve(__dirname, "..", "..");
}

function toRepoRelativePosix(rawPath, repoRoot) {
  if (!rawPath || typeof rawPath !== "string") return "";
  const trimmed = rawPath.trim();
  if (!trimmed) return "";
  const absTarget = path.isAbsolute(trimmed)
    ? path.resolve(trimmed)
    : path.resolve(repoRoot, trimmed);
  const normRoot = normalizeWinDrive(path.resolve(repoRoot));
  const normTarget = normalizeWinDrive(absTarget);
  const rel = path.relative(normRoot, normTarget);
  return toPosix(rel);
}

function isSyntheticFixturePath(relPosix) {
  const norm = toPosix(relPosix).replace(/^\.\//, "");
  if (norm.toLowerCase() === "tests/test_adversarial_security.py") return true;
  return /^packs\/[^/]+\/examples\/fail_[^/]+$/i.test(norm);
}

function isSensitiveFilePath(filePath) {
  const posix = toPosix(filePath).trim().replace(/^["']|["']$/g, "");
  if (!posix) return false;
  const base = path.posix.basename(posix).toLowerCase();
  if (!base) return false;
  if (ALLOWED_ENV_TEMPLATES.has(base)) return false;
  if (base === ".env" || base.startsWith(".env.")) return true;
  if (base.endsWith(".pem") || base.endsWith(".key") || base.endsWith(".p12")) return true;
  return false;
}

function isPublicPackOrExportPath(relLower) {
  const norm = String(relLower || "").replace(/^\.\//, "");
  return (
    norm.startsWith("packs/") ||
    norm.startsWith("dist/public/packs/") ||
    norm.startsWith("packages/web/public/packs/")
  );
}

function isGatedBundleArtifactPath(relLower) {
  const norm = String(relLower || "").replace(/^\.\//, "");
  const base = path.posix.basename(norm);
  if (norm.startsWith("tmp/") && base.endsWith("-bundle.json")) return true;
  if (
    isPublicPackOrExportPath(norm) &&
    (base.endsWith("-bundle.json") || base === "latest.json")
  ) {
    return true;
  }
  return false;
}

function extractFileEditTarget(args) {
  const raw = args?.Path ?? args?.TargetFile ?? args?.path ?? args?.file_path ?? "";
  return typeof raw === "string" ? raw : "";
}

function extractWrittenTextSegments(args) {
  const segments = [];
  if (!args || typeof args !== "object") return segments;

  const directKeys = ["Content", "CodeContent", "Replacement", "ReplacementContent"];
  for (const key of directKeys) {
    if (typeof args[key] === "string" && args[key].length > 0) {
      segments.push(args[key]);
    }
  }
  if (Array.isArray(args.Edits)) {
    for (const edit of args.Edits) {
      if (typeof edit?.Replacement === "string" && edit.Replacement.length > 0) {
        segments.push(edit.Replacement);
      }
    }
  }
  if (Array.isArray(args.ReplacementChunks)) {
    for (const chunk of args.ReplacementChunks) {
      if (typeof chunk?.ReplacementContent === "string" && chunk.ReplacementContent.length > 0) {
        segments.push(chunk.ReplacementContent);
      }
    }
  }
  return segments;
}

function scanRawCredentials(text) {
  for (const { label, re } of RAW_CREDENTIAL_PATTERNS) {
    if (re.test(text)) {
      return `[secrets-token] Blocked raw credential pattern (${label}). Never write or embed live API/PAT tokens.`;
    }
  }
  return null;
}

function scanLiveSecretAssignments(text, allowSynthetic) {
  if (allowSynthetic) return null;
  LIVE_SECRET_ASSIGNMENT_RE.lastIndex = 0;
  let match;
  while ((match = LIVE_SECRET_ASSIGNMENT_RE.exec(text)) !== null) {
    const keyName = match[1];
    const op = match[2];
    const quotedVal = match[4];
    const unquotedVal = match[5];
    const isQuoted = quotedVal !== undefined;
    const value = isQuoted ? quotedVal : unquotedVal;
    if (!value) continue;

    if (LIVE_SIGNING_VALUE_RE.test(value)) {
      return `[secrets-assignment] Blocked live signing/API secret assignment for ${keyName}.`;
    }
    if (PLACEHOLDER_VALUE_RE.test(value)) continue;

    // Ignore unquoted JS/TS/Python variable and property references in code
    if (!isQuoted && (op === ":" || CODE_IDENTIFIER_RE.test(value))) {
      continue;
    }

    const hasMixed = /[a-z]/.test(value) && /[A-Z0-9_-]/.test(value);
    const isLongTokenLike = value.length >= 16 && /^[A-Za-z0-9+/=._-]+$/.test(value);
    if (hasMixed || isLongTokenLike) {
      return `[secrets-assignment] Blocked potential live secret assignment for ${keyName}. Use environment variables or Wrangler secrets instead.`;
    }
  }
  return null;
}

function loadLocalBlocklist(repoRoot) {
  const blocklistPath = path.join(repoRoot, ".agents", "local", "blocklist.json");
  if (!fs.existsSync(blocklistPath)) {
    return { present: false, terms: [] };
  }
  try {
    const raw = fs.readFileSync(blocklistPath, "utf8").replace(/^\uFEFF/, "");
    const parsed = JSON.parse(raw);
    if (!parsed || !Array.isArray(parsed.caseInsensitiveTerms)) {
      return {
        present: true,
        error: "[clean-room-blocklist] Invalid .agents/local/blocklist.json schema (expected caseInsensitiveTerms array); failing closed.",
      };
    }
    const terms = parsed.caseInsensitiveTerms
      .filter((t) => typeof t === "string" && t.trim().length > 0)
      .map((t) => t.trim().toLowerCase());
    return { present: true, terms };
  } catch {
    return {
      present: true,
      error: "[clean-room-blocklist] Failed to read or parse .agents/local/blocklist.json; failing closed.",
    };
  }
}

function checkBlocklistText(text, blocklist) {
  if (!blocklist.present) return null;
  if (blocklist.error) return blocklist.error;
  const lower = String(text || "").toLowerCase();
  for (let i = 0; i < blocklist.terms.length; i += 1) {
    if (lower.includes(blocklist.terms[i])) {
      return `[clean-room-blocklist] Blocked by local clean-room blocklist policy (.agents/local/blocklist.json, entry #${i + 1}).`;
    }
  }
  return null;
}

function tokenizeSegment(segment) {
  const tokens = [];
  let cur = "";
  let inToken = false;
  let quote = null;
  for (let i = 0; i < segment.length; i += 1) {
    const ch = segment[i];
    const next = segment[i + 1];
    if (quote) {
      if (quote === '"' && ch === "\\" && next === '"') {
        // Distinguish escaped embedded quote from Windows trailing path backslash
        const afterNext = segment[i + 2];
        if (afterNext !== undefined && !/[\s;|&)]/.test(afterNext)) {
          cur += '"';
          i += 1;
          continue;
        }
      }
      if (ch === quote) {
        quote = null;
        continue;
      }
      cur += ch;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      inToken = true;
      continue;
    }
    if (/\s/.test(ch)) {
      if (inToken) {
        tokens.push(cur);
        cur = "";
        inToken = false;
      }
      continue;
    }
    cur += ch;
    inToken = true;
  }
  if (inToken) tokens.push(cur);
  return tokens;
}

function splitCommandSegments(commandLine) {
  const segments = [];
  let cur = "";
  let quote = null;
  for (let i = 0; i < commandLine.length; i += 1) {
    const ch = commandLine[i];
    const next = commandLine[i + 1];
    if (quote) {
      cur += ch;
      if (quote === '"' && ch === "\\" && next === '"') {
        const afterNext = commandLine[i + 2];
        if (afterNext !== undefined && !/[\s;|&)\r\n]/.test(afterNext)) {
          cur += next;
          i += 1;
          continue;
        }
      }
      if (ch === quote) {
        quote = null;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      cur += ch;
      continue;
    }
    if (ch === ";" || ch === "\n") {
      if (cur.trim()) segments.push(cur.trim());
      cur = "";
      continue;
    }
    if ((ch === "&" && next === "&") || (ch === "|" && next === "|")) {
      if (cur.trim()) segments.push(cur.trim());
      cur = "";
      i += 1;
      continue;
    }
    if (ch === "|") {
      if (cur.trim()) segments.push(cur.trim());
      cur = "";
      continue;
    }
    cur += ch;
  }
  if (cur.trim()) segments.push(cur.trim());
  return segments;
}

function parseGitSubcommand(tokens) {
  if (tokens.length === 0) return null;
  const first = path.posix.basename(toPosix(tokens[0])).toLowerCase();
  if (first !== "git" && first !== "git.exe") return null;

  let gitDirOverride = null;
  const inlineConfigs = [];
  let i = 1;
  while (i < tokens.length) {
    const tok = tokens[i];
    if (tok === "-C" && i + 1 < tokens.length) {
      gitDirOverride = tokens[i + 1];
      i += 2;
      continue;
    }
    if (tok === "-c" && i + 1 < tokens.length) {
      inlineConfigs.push(tokens[i + 1]);
      i += 2;
      continue;
    }
    if (tok === "--git-dir" || tok === "--work-tree" || tok === "--namespace") {
      i += 2;
      continue;
    }
    if (tok.startsWith("-")) {
      i += 1;
      continue;
    }
    return {
      subcommand: tok.toLowerCase(),
      subArgs: tokens.slice(i + 1),
      gitDirOverride,
      inlineConfigs,
    };
  }
  return null;
}

function parsePyprojectVersion(tomlText) {
  const lines = tomlText.replace(/^\uFEFF/, "").split(/\r?\n/);
  let inProject = false;
  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (!line || line.startsWith("#")) continue;
    const sectionMatch = /^\[([^\]]+)\]/.exec(line);
    if (sectionMatch) {
      inProject = sectionMatch[1].trim() === "project";
      continue;
    }
    if (inProject) {
      const verMatch = /^version\s*=\s*"([^"]+)"/.exec(line);
      if (verMatch) return verMatch[1];
    }
  }
  return null;
}

export function readReleaseVersions(repoRoot) {
  const specs = [
    {
      key: "packages/cli/pyproject.toml",
      file: "packages/cli/pyproject.toml",
      extract: (txt) => parsePyprojectVersion(txt),
    },
    {
      key: "packages/cli/vericrate_cli/__init__.py",
      file: "packages/cli/vericrate_cli/__init__.py",
      extract: (txt) => /__version__\s*=\s*"([^"]+)"/.exec(txt)?.[1] ?? null,
    },
    {
      key: "packages/cli/package.json",
      file: "packages/cli/package.json",
      extract: (txt) => JSON.parse(txt.replace(/^\uFEFF/, "")).version ?? null,
    },
    {
      key: "packages/mcp/package.json",
      file: "packages/mcp/package.json",
      extract: (txt) => JSON.parse(txt.replace(/^\uFEFF/, "")).version ?? null,
    },
    {
      key: "packages/mcp/server.mjs",
      file: "packages/mcp/server.mjs",
      extract: (txt) => /version:\s*"([^"]+)"/.exec(txt)?.[1] ?? null,
    },
    {
      key: "server.json (version)",
      file: "server.json",
      extract: (txt) => JSON.parse(txt.replace(/^\uFEFF/, "")).version ?? null,
    },
    {
      key: "server.json (packages[0].version)",
      file: "server.json",
      extract: (txt) => JSON.parse(txt.replace(/^\uFEFF/, "")).packages?.[0]?.version ?? null,
    },
  ];

  const versions = {};
  const errors = [];
  const fileCache = new Map();

  for (const spec of specs) {
    const fullPath = path.join(repoRoot, spec.file);
    try {
      let text = fileCache.get(fullPath);
      if (text === undefined) {
        text = fs.readFileSync(fullPath, "utf8");
        fileCache.set(fullPath, text);
      }
      const val = spec.extract(text);
      if (typeof val !== "string" || !val.trim()) {
        errors.push(`${spec.key}: missing version`);
      } else {
        versions[spec.key] = val.trim();
      }
    } catch (err) {
      errors.push(`${spec.key}: ${err.code || err.message}`);
    }
  }
  return { versions, errors };
}

function checkGitTagVersionParity(subArgs, gitDir) {
  const nonCreatingFlags = new Set(["-l", "--list", "-d", "--delete", "-v", "--verify"]);
  const valueFlags = new Set([
    "-m",
    "--message",
    "-F",
    "-u",
    "--file",
    "--local-user",
    "--cleanup",
    "--sort",
    "--points-at",
    "--contains",
    "--no-contains",
    "--merged",
    "--no-merged",
    "--format",
  ]);

  const combinedValueShortFlagRe = /^-[A-EG-Za-ln-tv-z]*[mFu]$/;
  let endOfOpts = false;
  let positional = [];
  for (let i = 0; i < subArgs.length; i += 1) {
    const arg = subArgs[i];
    if (!endOfOpts) {
      if (arg === "--") {
        endOfOpts = true;
        continue;
      }
      if (nonCreatingFlags.has(arg)) return null;
      if (arg.startsWith("--list") || arg.startsWith("--sort=") || arg.startsWith("--delete")) {
        return null;
      }
      if (valueFlags.has(arg) || combinedValueShortFlagRe.test(arg)) {
        i += 1;
        continue;
      }
      if (arg.startsWith("-")) continue;
    }
    positional.push(arg);
  }

  if (positional.length === 0) return null;
  const tagName = positional[0];
  if (!/^v\S+/.test(tagName)) return null;

  const expectedVer = tagName.replace(/^v/, "");
  const { versions, errors } = readReleaseVersions(gitDir);
  if (errors.length > 0) {
    return `[version-parity] Refusing git tag ${tagName}: failed reading release manifests (${errors.join("; ")}).`;
  }

  const mismatched = Object.entries(versions)
    .filter(([, v]) => v !== expectedVer)
    .map(([k, v]) => `${k}=${v}`);

  if (mismatched.length > 0) {
    return `[version-parity] Refusing git tag ${tagName}: expected all 7 fields across 6 files to equal ${expectedVer}, mismatches: ${mismatched.join(", ")}.`;
  }
  return null;
}

function getStagedFiles(gitDir) {
  try {
    const out = execFileSync("git", ["diff", "--cached", "--name-only"], {
      cwd: gitDir,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "pipe"],
    });
    return out
      .split(/\r?\n/)
      .map((s) => toPosix(s).trim())
      .filter(Boolean);
  } catch {
    return [];
  }
}

function extractGitCommitArgs(subArgs) {
  const valueFlags = new Set([
    "-m",
    "--message",
    "-F",
    "--file",
    "-C",
    "--reuse-message",
    "-c",
    "--reedit-message",
    "--fixup",
    "--squash",
    "--author",
    "--date",
    "-t",
    "--template",
    "--cleanup",
    "--trailer",
    "--pathspec-from-file",
  ]);
  const fileValueFlags = new Set(["-F", "--file", "-t", "--template", "--pathspec-from-file"]);
  // Only actual `git commit` boolean short flags may precede value-taking [mFCct]
  // so attached optional-value flags like `-S<keyid>` or `-u<mode>` never swallow pathspecs.
  const combinedValueShortFlagRe = /^-[aeinopqsvz]*([mFCct])$/;
  const attachedFileShortFlagRe = /^-[aeinopqsvz]*[Ft](.+)$/;
  const pathspecs = [];
  const fileValues = [];
  let afterDoubleDash = false;
  for (let i = 0; i < subArgs.length; i += 1) {
    const arg = subArgs[i];
    if (afterDoubleDash) {
      pathspecs.push(arg);
      continue;
    }
    if (arg === "--") {
      afterDoubleDash = true;
      continue;
    }
    const combMatch = combinedValueShortFlagRe.exec(arg);
    if (valueFlags.has(arg) || combMatch) {
      const nextVal = i + 1 < subArgs.length ? subArgs[i + 1] : null;
      if (
        nextVal !== null &&
        (fileValueFlags.has(arg) || (combMatch && (combMatch[1] === "F" || combMatch[1] === "t")))
      ) {
        fileValues.push(nextVal);
      }
      i += 1;
      continue;
    }
    if (arg.startsWith("--file=")) {
      fileValues.push(arg.slice("--file=".length));
      continue;
    }
    if (arg.startsWith("--template=")) {
      fileValues.push(arg.slice("--template=".length));
      continue;
    }
    if (arg.startsWith("--pathspec-from-file=")) {
      fileValues.push(arg.slice("--pathspec-from-file=".length));
      continue;
    }
    const attachedFileMatch = attachedFileShortFlagRe.exec(arg);
    if (attachedFileMatch) {
      fileValues.push(attachedFileMatch[1]);
      continue;
    }
    if (arg.startsWith("-")) continue;
    pathspecs.push(arg);
  }
  return { pathspecs, fileValues };
}

function checkGitCommitRules(gitCmd, repoRoot) {
  const gitDir = gitCmd.gitDirOverride
    ? path.resolve(repoRoot, gitCmd.gitDirOverride)
    : repoRoot;

  // 1. Check inline `-c user.email=...` override
  let emailToCheck = null;
  for (const cfg of gitCmd.inlineConfigs) {
    const m = /^user\.email\s*=\s*(.+)$/i.exec(cfg);
    if (m) emailToCheck = m[1].trim();
  }

  // 2. Check `--author="Name <email>"`
  for (let i = 0; i < gitCmd.subArgs.length; i += 1) {
    const arg = gitCmd.subArgs[i];
    let authorVal = null;
    if (arg === "--author" && i + 1 < gitCmd.subArgs.length) {
      authorVal = gitCmd.subArgs[i + 1];
    } else if (arg.startsWith("--author=")) {
      authorVal = arg.slice("--author=".length);
    }
    if (authorVal) {
      const em = /<([^>]+)>/.exec(authorVal);
      if (em && em[1].trim() !== EXPECTED_GIT_EMAIL) {
        return `[git-email] Refusing git commit with --author email '${em[1].trim()}' (expected '${EXPECTED_GIT_EMAIL}').`;
      }
    }
  }

  // 3. Query git config user.email if not overridden inline
  if (emailToCheck === null) {
    try {
      emailToCheck = execFileSync("git", ["config", "--get", "user.email"], {
        cwd: gitDir,
        encoding: "utf8",
        stdio: ["ignore", "pipe", "pipe"],
      }).trim();
    } catch {
      return `[git-email] Refusing git commit: unable to verify git user.email (expected '${EXPECTED_GIT_EMAIL}').`;
    }
  }

  if (emailToCheck !== EXPECTED_GIT_EMAIL) {
    return `[git-email] Refusing git commit: git user.email is '${emailToCheck}' (expected '${EXPECTED_GIT_EMAIL}').`;
  }

  // 4. Inspect file-reading options (-F/--file/-t/--template/--pathspec-from-file), explicit pathspecs, and staged index
  const { pathspecs, fileValues } = extractGitCommitArgs(gitCmd.subArgs);
  for (const fileArg of fileValues) {
    if (isSensitiveFilePath(fileArg)) {
      return `[secrets-file] Refusing git commit reading sensitive file '${fileArg}'.`;
    }
  }
  for (const arg of pathspecs) {
    const posix = toPosix(arg).replace(/^(?:\.\/)+/, "").toLowerCase();
    const relPosix = toRepoRelativePosix(arg, gitDir).replace(/^(?:\.\/)+/, "").toLowerCase();
    if (
      posix.includes(".agents/local") ||
      relPosix === ".agents/local" ||
      relPosix.startsWith(".agents/local/")
    ) {
      return "[local-only-path] Refusing git commit referencing .agents/local/.";
    }
    if (isSensitiveFilePath(arg)) {
      return `[secrets-file] Refusing git commit referencing sensitive file '${arg}'.`;
    }
    if (isGatedBundleArtifactPath(posix) || isGatedBundleArtifactPath(relPosix)) {
      return `[gated-payload] Refusing git commit referencing gated bundle artifact '${arg}'.`;
    }
  }

  const staged = getStagedFiles(gitDir);
  for (const rel of staged) {
    const low = rel.toLowerCase();
    if (low === ".agents/local" || low.startsWith(".agents/local/")) {
      return `[local-only-path] Refusing git commit: staged file '${rel}' is inside gitignored .agents/local/.`;
    }
    if (isSensitiveFilePath(rel)) {
      return `[secrets-file] Refusing git commit: staged file '${rel}' is a sensitive credential/key file.`;
    }
    if (isGatedBundleArtifactPath(low)) {
      return `[gated-payload] Refusing git commit: staged file '${rel}' is a gated bundle artifact.`;
    }
  }

  return null;
}

function checkGitAddRules(gitCmd, repoRoot) {
  const gitDir = gitCmd.gitDirOverride
    ? path.resolve(repoRoot, gitCmd.gitDirOverride)
    : repoRoot;
  const hasForce = gitCmd.subArgs.some((a) => {
    if (a === "--force") return true;
    return /^-[A-Za-z]*f[A-Za-z]*$/.test(a);
  });
  const hasCombinedAllWithForce = gitCmd.subArgs.some(
    (a) =>
      /^-[A-Za-z]*f[A-Za-z]*[Aa][A-Za-z]*$/.test(a) ||
      /^-[A-Za-z]*[Aa][A-Za-z]*f[A-Za-z]*$/.test(a)
  );
  if (hasCombinedAllWithForce) {
    return "[local-only-path] Refusing force-staging all files (-fA) which may stage gitignored .agents/local/ or secret files.";
  }

  for (const arg of gitCmd.subArgs) {
    const posix = toPosix(arg).replace(/^(?:\.\/)+/, "").replace(/\/+$/, "");
    const low = posix.toLowerCase();
    const relLow = arg.startsWith("-")
      ? ""
      : toRepoRelativePosix(arg, gitDir).replace(/^(?:\.\/)+/, "").replace(/\/+$/, "").toLowerCase();

    if (
      low === ".agents/local" ||
      low.startsWith(".agents/local/") ||
      low.includes("/.agents/local") ||
      relLow === ".agents/local" ||
      relLow.startsWith(".agents/local/")
    ) {
      return "[local-only-path] Refusing git add targeting .agents/local/ (local-only, gitignored).";
    }
    if (
      hasForce &&
      (low === ".agents" ||
        low.startsWith(".agents/*") ||
        relLow === ".agents" ||
        low === "." ||
        low === "-a" ||
        low === "--all" ||
        low === "*")
    ) {
      return `[local-only-path] Refusing force-staging (${arg}) which may stage gitignored .agents/local/ or secret files.`;
    }
    if (isSensitiveFilePath(arg)) {
      return `[secrets-file] Refusing git add targeting sensitive credential/key file '${arg}'.`;
    }
    if (isGatedBundleArtifactPath(low) || (relLow && isGatedBundleArtifactPath(relLow))) {
      return `[gated-payload] Refusing git add targeting gated bundle artifact '${arg}'.`;
    }
  }
  return null;
}

function normalizeProtectedTarget(rawTok, repoRoot) {
  const unquoted = toPosix(rawTok).trim().replace(/^["']|["']$/g, "");
  if (!unquoted) return "";
  if (/^\/+(?:\*\*?)?$/.test(unquoted)) return "/";
  // Strip trailing glob wildcards like packages/* or docs/**
  let clean = unquoted.replace(/\/+\*\*?$/, "").replace(/\/+$/, "");
  clean = clean.replace(/^\.\//, "");

  // If absolute path inside repoRoot, convert to repo-relative
  if (path.isAbsolute(rawTok) || path.isAbsolute(clean)) {
    const rel = toRepoRelativePosix(clean, repoRoot).replace(/\/+$/, "");
    clean = rel === "" ? "." : rel;
  }
  return clean.toLowerCase();
}

function checkDestructiveDeleteSegment(segment, tokens, repoRoot) {
  if (tokens.length === 0) return null;

  // Detect Python/Node inline recursive deletion of protected directories
  if (/(?:shutil\.rmtree|fs\.rmSync|fs\.rmdirSync|rmSync)\s*\(/i.test(segment)) {
    for (const dir of PROTECTED_DIRS) {
      const re = new RegExp(`["'\`](?:\\./|\\.\\\\)?${dir}(?:/|\\\\)?["'\`]`, "i");
      if (re.test(segment)) {
        return `[destructive-delete] Refusing scripted recursive deletion of protected directory '${dir}/'.`;
      }
    }
  }

  const cmd = path.posix.basename(toPosix(tokens[0])).toLowerCase();
  let isRecursiveDelete = false;
  let candidateArgs = [];

  if (cmd === "rm" || cmd === "rm.exe") {
    const hasRec = tokens.slice(1).some(
      (t) =>
        t === "--recursive" ||
        t.toLowerCase() === "-recurse" ||
        /^-[a-z]*r[a-z]*$/i.test(t)
    );
    if (hasRec) {
      isRecursiveDelete = true;
      candidateArgs = tokens.slice(1).filter((t) => !t.startsWith("-"));
    }
  } else if (
    cmd === "remove-item" ||
    cmd === "ri" ||
    cmd === "del" ||
    cmd === "erase" ||
    cmd === "rmdir" ||
    cmd === "rd"
  ) {
    const hasRec = tokens.slice(1).some((t) => {
      const low = t.toLowerCase();
      return low === "-recurse" || low === "-r" || low === "/s";
    });
    if (hasRec) {
      isRecursiveDelete = true;
      for (let i = 1; i < tokens.length; i += 1) {
        const tok = tokens[i];
        const low = tok.toLowerCase();
        if (low === "-path" || low === "-literalpath") {
          if (i + 1 < tokens.length) {
            candidateArgs.push(tokens[i + 1]);
            i += 1;
          }
          continue;
        }
        if (tok.startsWith("-")) continue;
        // Skip Windows cmd.exe short switches (/s, /q, /f, /a:h) without skipping POSIX absolute paths (/tmp/...)
        if (
          (cmd === "del" || cmd === "erase" || cmd === "rmdir" || cmd === "rd") &&
          /^\/[a-z](?:[:=].*)?$/i.test(tok)
        ) {
          continue;
        }
        // Handle comma-separated PowerShell paths: Remove-Item -Recurse packages,docs
        for (const piece of tok.split(",")) {
          if (piece.trim()) candidateArgs.push(piece.trim());
        }
      }
    }
  } else if (cmd === "git" || cmd === "git.exe") {
    const gitCmd = parseGitSubcommand(tokens);
    if (gitCmd && gitCmd.subcommand === "rm") {
      const hasRec = gitCmd.subArgs.some((t) => /^-[a-z]*r[a-z]*$/i.test(t) || t === "--recursive");
      if (hasRec) {
        isRecursiveDelete = true;
        candidateArgs = gitCmd.subArgs.filter((t) => !t.startsWith("-"));
      }
    }
  }

  if (!isRecursiveDelete) return null;

  for (const arg of candidateArgs) {
    const norm = normalizeProtectedTarget(arg, repoRoot);
    if (
      PROTECTED_DIRS.has(norm) ||
      norm === "." ||
      norm === "*" ||
      norm === "/" ||
      norm === ""
    ) {
      if (norm === "" && arg !== "." && arg !== "./" && arg !== ".\\") continue;
      return `[destructive-delete] Refusing destructive recursive deletion targeting protected path '${arg}'.`;
    }
  }
  return null;
}

function checkSensitiveFileCommand(segment, tokens) {
  // Allow read-only `git check-ignore`, and delegate `git commit` / `git tag` so `-m` message prose does not false-positive
  const gitCmd = parseGitSubcommand(tokens);
  if (
    gitCmd &&
    (gitCmd.subcommand === "check-ignore" ||
      gitCmd.subcommand === "commit" ||
      gitCmd.subcommand === "tag")
  ) {
    return null;
  }

  // Check standalone path tokens (ignoring inline code arguments for -e / -c flags)
  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i];
    const prev = i > 0 ? tokens[i - 1] : "";
    if (prev === "-e" || prev === "-c" || prev === "--eval") continue;
    if (isSensitiveFilePath(tok)) {
      return `[secrets-file] Refusing shell command referencing sensitive credential/key file '${tok}'.`;
    }
  }

  // Catch inline paths inside scripts/redirections like `open('.env')`, `cat <.env`, `readFileSync("cert.pem")`
  const inlineEnvRe =
    /(?:^|[\s"'=(<:/\\])(\.env(?:\.[A-Za-z0-9_.-]+)?)(?=$|[\s"'),;>|&])/gi;
  let m;
  while ((m = inlineEnvRe.exec(segment)) !== null) {
    if (isSensitiveFilePath(m[1])) {
      return `[secrets-file] Refusing shell command referencing sensitive file '${m[1]}'.`;
    }
  }

  const inlineCertRe =
    /(?:^|[\s"'=(<:/\\])([A-Za-z0-9_.-]+\.(?:pem|p12))(?=$|[\s"'),;>|&])/gi;
  while ((m = inlineCertRe.exec(segment)) !== null) {
    if (isSensitiveFilePath(m[1])) {
      return `[secrets-file] Refusing shell command referencing sensitive certificate file '${m[1]}'.`;
    }
  }

  // For *.key inside inline code, require quotes, path separator, or shell redirection to avoid JS/Python `obj.key` false positives
  const inlineQuotedOrPathKeyRe =
    /(?:["']([^"'\s]+\.key)["']|(?:^|[\s<])((?:[A-Za-z0-9_.-]*[/\\])[A-Za-z0-9_.-]+\.key)(?=$|[\s"'),;>|&])|<\s*([A-Za-z0-9_./\\-]+\.key)(?=$|[\s"'),;>|&]))/gi;
  while ((m = inlineQuotedOrPathKeyRe.exec(segment)) !== null) {
    const matched = m[1] || m[2] || m[3];
    if (matched && isSensitiveFilePath(matched)) {
      return `[secrets-file] Refusing shell command referencing sensitive key file '${matched}'.`;
    }
  }

  return null;
}

function checkGatedBundleCommand(segment, tokens = []) {
  // Delegate git subcommands to dedicated Rule (b)/(d)/(e)/(f) handlers so commit/tag prose does not false-positive
  const gitCmd = parseGitSubcommand(tokens);
  if (
    gitCmd &&
    (gitCmd.subcommand === "commit" ||
      gitCmd.subcommand === "tag" ||
      gitCmd.subcommand === "add" ||
      gitCmd.subcommand === "stage")
  ) {
    return null;
  }

  const posixSeg = toPosix(segment).toLowerCase();
  const normTokens = tokens.map((t) =>
    toPosix(t)
      .trim()
      .replace(/^["']|["']$/g, "")
      .replace(/^[0-9]*[<>]+/, "")
      .replace(/^\.\//, "")
      .toLowerCase()
  );

  const pkgScriptIdx = normTokens.findIndex(
    (t) => t === "package-bundle.mjs" || t.endsWith("/package-bundle.mjs")
  );
  if (pkgScriptIdx !== -1 || posixSeg.includes("package-bundle.mjs")) {
    const after = pkgScriptIdx !== -1 ? normTokens.slice(pkgScriptIdx + 1) : normTokens;
    const positionals = [];
    const outputCandidates = [];
    for (let i = 0; i < after.length; i += 1) {
      const tok = after[i];
      if (tok === "--out" || tok === "-o" || tok === "--output") {
        if (i + 1 < after.length) {
          outputCandidates.push(after[i + 1]);
          i += 1;
        }
        continue;
      }
      if (
        tok.startsWith("--out=") ||
        tok.startsWith("--output=") ||
        tok.startsWith("--out:") ||
        tok.startsWith("--output:") ||
        tok.startsWith("-o=") ||
        tok.startsWith("-o:")
      ) {
        const sepIdx = Math.min(
          tok.includes("=") ? tok.indexOf("=") : Infinity,
          tok.includes(":") ? tok.indexOf(":") : Infinity
        );
        outputCandidates.push(tok.slice(sepIdx + 1));
        continue;
      }
      if (tok.startsWith("-")) continue;
      positionals.push(tok);
    }
    // In `package-bundle.mjs <packDir> <outPath>`, positionals[0] is input packDir; positionals[1+] are outputs
    for (const p of positionals.slice(1)) {
      outputCandidates.push(p);
    }
    for (const rawOutTok of outputCandidates) {
      const outTok = rawOutTok.replace(/^(?:\.\/)+/, "").replace(/\/+$/, "");
      if (
        outTok.includes("packages/web/public") ||
        outTok.includes("dist/public") ||
        outTok === "packs" ||
        outTok.startsWith("packs/") ||
        outTok.includes("/packs/") ||
        outTok.endsWith("/packs")
      ) {
        return "[gated-payload] Refusing package-bundle.mjs output targeting public pack or static export directories.";
      }
    }
    return null;
  }

  const gatedTrueRe = /(?:^|[\s{,(\["'`\\])gated(?:\\|`)?["']?\s*:\s*true\b/i;
  const hasBundleIndicator =
    posixSeg.includes("-bundle.json") ||
    posixSeg.includes("vericrate-gated-bundles") ||
    posixSeg.includes("latest.json") ||
    gatedTrueRe.test(segment) ||
    gatedTrueRe.test(tokens.join(" "));
  if (!hasBundleIndicator) return null;

  const inlinePublicPacksRe = /(?:^|[\s"'`=(:<>\\/,\[])packs(?:[/\\]|$|[\s"'`),;>|&\]])/i;
  const touchesPublicPacks =
    posixSeg.includes("packages/web/public/packs") ||
    posixSeg.includes("dist/public/packs") ||
    inlinePublicPacksRe.test(segment) ||
    normTokens.some((t) => {
      const stripped = t
        .replace(/^-[a-z0-9_-]+[:=]/, "")
        .replace(/^(?:\.\/)+/, "")
        .replace(/\/+$/, "");
      return (
        stripped === "packs" ||
        stripped.startsWith("packs/") ||
        stripped.includes("/packs/") ||
        stripped.endsWith("/packs")
      );
    });

  if (touchesPublicPacks) {
    return "[gated-payload] Refusing shell command writing/copying gated bundle artifacts into public pack directories.";
  }

  return null;
}

function isPackageSourceFile(normRelLower) {
  const clean = String(normRelLower || "").replace(/^\.\//, "");
  if (!clean.startsWith("packages/")) return false;
  const ext = path.posix.extname(clean).toLowerCase();
  return PACKAGE_SOURCE_EXTENSIONS.has(ext);
}

function countLines(text) {
  if (typeof text !== "string" || text.length === 0) return 0;
  const norm = text.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  const trimmed = norm.endsWith("\n") ? norm.slice(0, -1) : norm;
  if (trimmed.length === 0) return 1;
  return trimmed.split("\n").length;
}

function countLF(text) {
  if (typeof text !== "string" || text.length === 0) return 0;
  const norm = text.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  let n = 0;
  for (let i = 0; i < norm.length; i += 1) {
    if (norm.charCodeAt(i) === 10) n += 1;
  }
  return n;
}

function countNonOverlappingOccurrences(haystack, needle) {
  if (!needle) return 0;
  let count = 0;
  let idx = 0;
  while ((idx = haystack.indexOf(needle, idx)) !== -1) {
    count += 1;
    idx += needle.length;
  }
  return count;
}

function checkPackageAntiBloat(toolName, args, rawTarget, relPosix, normRelLower, repoRoot) {
  if (!isPackageSourceFile(normRelLower)) return null;

  const absTarget = path.isAbsolute(rawTarget)
    ? path.resolve(rawTarget)
    : path.resolve(repoRoot, rawTarget);

  let exists = false;
  let existingContent = "";
  let existingLines = 0;
  try {
    const st = fs.lstatSync(absTarget);
    if (st.isSymbolicLink()) {
      return `[anti-bloat] Refusing edit through symlinked source file '${relPosix}' (fail-closed).`;
    }
    if (st.isFile()) {
      exists = true;
      existingContent = fs.readFileSync(absTarget, "utf8");
      existingLines = countLines(existingContent);
    }
  } catch (err) {
    if (err?.code !== "ENOENT") {
      return `[anti-bloat] Unable to inspect '${relPosix}' (${err?.code || "error"}); failing closed.`;
    }
  }

  let projectedLines = existingLines;
  let netDelta = 0;

  if (toolName === "write_file" || toolName === "write_to_file") {
    const isAppend = toolName === "write_file" && args?.Append === true;
    const content =
      typeof args?.Content === "string"
        ? args.Content
        : typeof args?.CodeContent === "string"
          ? args.CodeContent
          : "";
    const writtenLines = countLines(content);

    if (!exists) {
      if (writtenLines > ANTI_BLOAT_LIMITS.newFileMaxLines) {
        return `[anti-bloat] Refusing to create new source file '${relPosix}' with ${writtenLines} lines (limit: ${ANTI_BLOAT_LIMITS.newFileMaxLines}). Split into cohesive modules.`;
      }
      return null;
    }

    if (!isAppend) {
      if (existingLines > ANTI_BLOAT_LIMITS.overwriteGuardMinLines) {
        return `[anti-bloat] Refusing full-file Overwrite on existing ${existingLines}-line source file '${relPosix}' (>${ANTI_BLOAT_LIMITS.overwriteGuardMinLines} lines). Use edit_file for targeted changes.`;
      }
      projectedLines = writtenLines;
      netDelta = projectedLines - existingLines;
    } else {
      projectedLines = existingLines + writtenLines;
      netDelta = writtenLines;
    }
  } else {
    if (!exists) return null;

    const existingNorm = existingContent.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
    const editOps = [];
    if (toolName === "edit_file") {
      if (Array.isArray(args?.Edits)) {
        for (const e of args.Edits) {
          editOps.push({
            target: typeof e?.Target === "string" ? e.Target : "",
            replacement: typeof e?.Replacement === "string" ? e.Replacement : "",
            replaceAll: true,
          });
        }
      } else {
        editOps.push({
          target: typeof args?.Target === "string" ? args.Target : "",
          replacement: typeof args?.Replacement === "string" ? args.Replacement : "",
          replaceAll: true,
        });
      }
    } else if (toolName === "replace_file_content") {
      editOps.push({
        target: typeof args?.TargetContent === "string" ? args.TargetContent : "",
        replacement: typeof args?.ReplacementContent === "string" ? args.ReplacementContent : "",
        startLine: args?.StartLine,
        endLine: args?.EndLine,
        replaceAll: Boolean(args?.AllowMultiple || args?.ReplaceAll),
      });
    } else if (toolName === "multi_replace_file_content" && Array.isArray(args?.ReplacementChunks)) {
      for (const c of args.ReplacementChunks) {
        editOps.push({
          target: typeof c?.TargetContent === "string" ? c.TargetContent : "",
          replacement: typeof c?.ReplacementContent === "string" ? c.ReplacementContent : "",
          startLine: c?.StartLine,
          endLine: c?.EndLine,
          replaceAll: Boolean(c?.AllowMultiple || c?.ReplaceAll),
        });
      }
    }

    let replacedLines = 0;
    for (const op of editOps) {
      const repNorm = op.replacement.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
      if (op.target.length > 0) {
        const tgtNorm = op.target.replace(/\r\n/g, "\n").replace(/\r/g, "\n");
        const found = countNonOverlappingOccurrences(existingNorm, tgtNorm);
        const occ = found > 0 ? (op.replaceAll ? found : 1) : 1;
        const tLines = countLines(tgtNorm);
        const rLines = countLines(repNorm);
        const perDelta = found > 0 ? countLF(repNorm) - countLF(tgtNorm) : rLines - tLines;
        replacedLines += tLines * occ;
        netDelta += perDelta * occ;
      } else if (
        Number.isInteger(op.startLine) &&
        Number.isInteger(op.endLine) &&
        op.endLine >= op.startLine
      ) {
        const tLines = op.endLine - op.startLine + 1;
        const rLines = countLines(repNorm);
        replacedLines += tLines;
        netDelta += rLines - tLines;
      } else {
        netDelta += countLines(repNorm);
      }
    }

    replacedLines = Math.min(replacedLines, existingLines);
    projectedLines = Math.max(0, existingLines + netDelta);

    if (
      existingLines > ANTI_BLOAT_LIMITS.overwriteGuardMinLines &&
      replacedLines / existingLines >= ANTI_BLOAT_LIMITS.overwriteBulkRatio &&
      projectedLines > existingLines * ANTI_BLOAT_LIMITS.bulkShrinkEscapeRatio
    ) {
      return `[anti-bloat] Refusing >=60% bulk rewrite (${replacedLines}/${existingLines} lines) on '${relPosix}'. Use smaller targeted edit_file changes or shrink/split into modules.`;
    }
  }

  const legacyCeiling = LEGACY_LARGE_SOURCE_CEILINGS[normRelLower];
  if (legacyCeiling !== undefined) {
    if (netDelta > 0) {
      if (netDelta > ANTI_BLOAT_LIMITS.legacyBugfixMaxNetLines) {
        return `[anti-bloat] Legacy >${ANTI_BLOAT_LIMITS.maxFileLines}-line file '${relPosix}' only allows shrinking refactors or small bugfixes (<=+${ANTI_BLOAT_LIMITS.legacyBugfixMaxNetLines} lines/edit; attempted +${netDelta}). Extract new logic into a separate module.`;
      }
      if (projectedLines > legacyCeiling) {
        return `[anti-bloat] Legacy >${ANTI_BLOAT_LIMITS.maxFileLines}-line file '${relPosix}' would exceed hard ceiling of ${legacyCeiling} lines (${existingLines} -> ${projectedLines}). Refactor/shrink or extract into a new module.`;
      }
    }
    return null;
  }

  if (projectedLines > ANTI_BLOAT_LIMITS.maxFileLines && netDelta > 0) {
    return `[anti-bloat] Refusing edit growing '${relPosix}' past ${ANTI_BLOAT_LIMITS.maxFileLines} lines (${existingLines} -> ${projectedLines}, +${netDelta}). Split into cohesive modules.`;
  }
  return null;
}

function evaluateFileEdit(toolName, args, repoRoot, blocklist) {
  const rawTarget = extractFileEditTarget(args);
  const relPosix = toRepoRelativePosix(rawTarget, repoRoot);
  const normRelLower = relPosix.replace(/^\.\//, "").toLowerCase();
  const segments = extractWrittenTextSegments(args);

  // Rule (a): Block editing sensitive files (.env, *.pem, *.key, *.p12)
  if (isSensitiveFilePath(rawTarget)) {
    return deny(`[secrets-file] Refusing to write or edit sensitive file '${rawTarget}'.`);
  }

  // Rule (b): Block writing gated bundles or gated payloads into packs/, dist/public/packs/, or packages/web/public/packs/
  if (isPublicPackOrExportPath(normRelLower)) {
    const base = path.posix.basename(normRelLower);
    if (base.endsWith("-bundle.json") || base === "latest.json") {
      return deny(
        `[gated-payload] Refusing to write gated bundle artifact '${relPosix}' into public pack directory.`
      );
    }
    for (const text of segments) {
      if (/"gated"\s*:\s*true\b/.test(text)) {
        return deny(
          `[gated-payload] Refusing to write gated pack payload ("gated": true) into '${relPosix}'.`
        );
      }
      if (
        /"pack_id"\s*:/.test(text) &&
        /"packaged_at"\s*:/.test(text) &&
        /"files"\s*:\s*\{/.test(text)
      ) {
        return deny(
          `[gated-payload] Refusing to write packaged R2 bundle envelope into '${relPosix}'.`
        );
      }
    }
  }

  const allowSynthetic = isSyntheticFixturePath(relPosix);
  const isEditingBlocklistSelf = normRelLower === ".agents/local/blocklist.json";

  for (const text of segments) {
    // Rule (a): Always block raw live token prefixes (never allowlisted)
    const tokenErr = scanRawCredentials(text);
    if (tokenErr) return deny(tokenErr);

    // Rule (a): Block live signing/API secret assignments (except synthetic fixtures)
    const secretErr = scanLiveSecretAssignments(text, allowSynthetic);
    if (secretErr) return deny(secretErr);

    // Rule (g): Optional local clean-room blocklist (content only; exempt editing blocklist itself)
    if (!isEditingBlocklistSelf) {
      const blErr = checkBlocklistText(text, blocklist);
      if (blErr) return deny(blErr);
    }
  }

  // Rule (h): Stateless anti-bloat guardrail for packages/ source files
  const bloatErr = checkPackageAntiBloat(
    toolName,
    args,
    rawTarget,
    relPosix,
    normRelLower,
    repoRoot
  );
  if (bloatErr) return deny(bloatErr);

  return allow();
}

function evaluateRunCommand(args, repoRoot, blocklist) {
  const commandLine =
    typeof args?.CommandLine === "string"
      ? args.CommandLine
      : typeof args?.command === "string"
        ? args.command
        : "";
  if (!commandLine.trim()) return allow();

  // Rule (a): Raw credentials & live secret assignments in command line
  const tokenErr = scanRawCredentials(commandLine);
  if (tokenErr) return deny(tokenErr);

  const secretErr = scanLiveSecretAssignments(commandLine, false);
  if (secretErr) return deny(secretErr);

  // Rule (g): Optional local clean-room blocklist on command line
  const blErr = checkBlocklistText(commandLine, blocklist);
  if (blErr) return deny(blErr);

  const segments = splitCommandSegments(commandLine);
  for (const seg of segments) {
    const tokens = tokenizeSegment(seg);

    // Rule (a): Sensitive file read/copy/stage/commit in shell
    const sensErr = checkSensitiveFileCommand(seg, tokens);
    if (sensErr) return deny(sensErr);

    // Rule (b): Gated bundle write/copy into packs/, dist/public/packs/, or packages/web/public/packs/
    const gatedErr = checkGatedBundleCommand(seg, tokens);
    if (gatedErr) return deny(gatedErr);

    // Rule (c): Destructive recursive deletion of protected directories
    const delErr = checkDestructiveDeleteSegment(seg, tokens, repoRoot);
    if (delErr) return deny(delErr);

    // Rules (d), (e), (f): Git subcommand checks
    const gitCmd = parseGitSubcommand(tokens);
    if (gitCmd) {
      if (gitCmd.subcommand === "add" || gitCmd.subcommand === "stage") {
        const addErr = checkGitAddRules(gitCmd, repoRoot);
        if (addErr) return deny(addErr);
      } else if (gitCmd.subcommand === "commit") {
        const commitErr = checkGitCommitRules(gitCmd, repoRoot);
        if (commitErr) return deny(commitErr);
      } else if (gitCmd.subcommand === "tag") {
        const gitDir = gitCmd.gitDirOverride
          ? path.resolve(repoRoot, gitCmd.gitDirOverride)
          : repoRoot;
        const tagErr = checkGitTagVersionParity(gitCmd.subArgs, gitDir);
        if (tagErr) return deny(tagErr);
      }
    }
  }

  return allow();
}

export function evaluateToolUse(payload) {
  if (!payload || typeof payload !== "object") {
    return deny("[vericrate-guard] Invalid PreToolUse payload (fail-closed).");
  }

  const toolCall = payload.toolCall && typeof payload.toolCall === "object" ? payload.toolCall : {};
  const toolName = String(toolCall.name || "").trim();
  const args = toolCall.args && typeof toolCall.args === "object" ? toolCall.args : {};
  const repoRoot = resolveRepoRoot(payload);
  const blocklist = loadLocalBlocklist(repoRoot);

  if (FILE_EDIT_TOOLS.has(toolName)) {
    return evaluateFileEdit(toolName, args, repoRoot, blocklist);
  }
  if (toolName === "run_command") {
    return evaluateRunCommand(args, repoRoot, blocklist);
  }
  return allow();
}

function runCli() {
  try {
    const raw = fs.readFileSync(0, "utf8");
    if (!raw || !raw.trim()) {
      process.stdout.write(
        JSON.stringify(deny("[vericrate-guard] Empty stdin payload (fail-closed).")) + "\n"
      );
      process.exit(0);
    }
    const payload = JSON.parse(raw);
    const result = evaluateToolUse(payload);
    process.stdout.write(JSON.stringify(result) + "\n");
    process.exit(0);
  } catch (err) {
    process.stdout.write(
      JSON.stringify(
        deny(`[vericrate-guard] Fail-closed guard error: ${err?.message || "unknown error"}`)
      ) + "\n"
    );
    process.exit(0);
  }
}

const isDirectRun =
  Boolean(process.argv[1]) &&
  path.resolve(process.argv[1]) === path.resolve(__filename);

if (isDirectRun) {
  runCli();
}
