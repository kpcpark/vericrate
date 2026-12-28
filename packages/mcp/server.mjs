#!/usr/bin/env node
/**
 * VeriCrate Read-Only MCP Discovery Server (Zero external dependencies)
 *
 * Exposes 3 read-only discovery tools over catalog.json:
 *   1. search_vericrate
 *   2. get_item_receipt
 *   3. get_install_instructions
 *
 * Supports local catalog files, remote HTTPS catalog loading
 * (`--catalog-url https://vericrate.dev/catalog.json`), and automatic
 * local cache fallback so `npx -y @vericrate/mcp` works anywhere without cloning.
 *
 * Strictly enforces Public Spec / Gated Payload separation.
 * Supports stdio JSON-RPC 2.0 (default) and optional HTTP mode (`--http [port]`).
 */

import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const DEFAULT_FALLBACK_CATALOG_PATH = path.resolve(
  __dirname,
  "catalog.fallback.json"
);
export const DEFAULT_CATALOG_PATH = DEFAULT_FALLBACK_CATALOG_PATH;
export const DEFAULT_CATALOG_URL = "https://vericrate.dev/catalog.json";
export const LEGACY_CATALOG_URL = "https://vericrate.pages.dev/catalog.json";
export const OFFICIAL_CATALOG_URLS = new Set([
  DEFAULT_CATALOG_URL,
  LEGACY_CATALOG_URL,
]);
export const MAX_REMOTE_CATALOG_BYTES = 20 * 1024 * 1024; // 20 MiB cap
export const DEFAULT_CACHE_DIR = path.join(os.tmpdir(), "vericrate-mcp");
export const DEFAULT_CACHE_PATH = path.join(
  DEFAULT_CACHE_DIR,
  "catalog-cache.json"
);

export function defaultCachePathForUrl(catalogUrl, cacheDir = DEFAULT_CACHE_DIR) {
  const normalized = normalizeCatalogUrl(nonEmptyStr(catalogUrl) || DEFAULT_CATALOG_URL);
  const digest = crypto.createHash("sha256").update(normalized).digest("hex").slice(0, 16);
  return path.join(cacheDir, `catalog-cache-${digest}.json`);
}

export const SERVER_INFO = {
  name: "vericrate-mcp",
  version: "0.3.5",
};

const PROTOCOL_VERSION = "2024-11-05";
const SUPPORTED_PROTOCOL_VERSIONS = new Set([
  "2024-11-05",
  "2025-03-26",
  "2025-06-18",
]);

function validateCatalogDocument(doc, origin) {
  if (!doc || typeof doc !== "object" || !Array.isArray(doc.items)) {
    throw new Error(`Invalid VeriCrate catalog JSON from ${origin}: missing 'items' array.`);
  }
  return doc;
}

export function loadCatalog(catalogPath = process.env.VERICRATE_CATALOG_PATH || DEFAULT_CATALOG_PATH) {
  const resolved = path.resolve(catalogPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`VeriCrate catalog not found at ${resolved}. Run 'vericrate build-catalog' or pass --catalog-url.`);
  }
  const raw = fs.readFileSync(resolved, "utf-8").replace(/^\uFEFF/, "");
  const parsed = JSON.parse(raw);
  return validateCatalogDocument(parsed, resolved);
}

function readCachedCatalog(cachePath) {
  if (!cachePath) return null;
  const resolved = path.resolve(cachePath);
  if (!fs.existsSync(resolved)) return null;
  try {
    const raw = fs.readFileSync(resolved, "utf-8").replace(/^\uFEFF/, "");
    const parsed = JSON.parse(raw);
    return validateCatalogDocument(parsed, resolved);
  } catch {
    return null;
  }
}

function writeCachedCatalog(cachePath, catalogDoc) {
  if (!cachePath) return;
  let tmpPath = null;
  try {
    const resolved = path.resolve(cachePath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    const suffix = crypto.randomBytes(4).toString("hex");
    tmpPath = `${resolved}.${process.pid}.${Date.now()}.${suffix}.tmp`;
    fs.writeFileSync(tmpPath, JSON.stringify(catalogDoc), "utf-8");
    fs.renameSync(tmpPath, resolved);
  } catch {
    // Cache write is best-effort (e.g., read-only container filesystems).
    if (tmpPath) {
      try {
        fs.rmSync(tmpPath, { force: true });
      } catch {
        // Ignore cleanup failure
      }
    }
  }
}

async function fetchRemoteCatalog(catalogUrl, { fetchImpl = globalThis.fetch, timeoutMs = 10000 } = {}) {
  let parsedUrl;
  try {
    parsedUrl = new URL(catalogUrl);
  } catch {
    throw new Error(`Invalid catalog URL: ${catalogUrl}`);
  }
  if (parsedUrl.protocol !== "https:" && parsedUrl.protocol !== "http:") {
    throw new Error(`Unsupported catalog URL protocol '${parsedUrl.protocol}'; use https:// or http://.`);
  }
  if (typeof fetchImpl !== "function") {
    throw new Error("Fetch API is unavailable in this Node.js runtime (requires Node 18+).");
  }

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const resp = await fetchImpl(parsedUrl.toString(), {
      method: "GET",
      headers: {
        Accept: "application/json",
        "User-Agent": `${SERVER_INFO.name}/${SERVER_INFO.version}`,
      },
      signal: controller.signal,
    });
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status} fetching ${parsedUrl.toString()}`);
    }
    const clHeader = resp.headers?.get?.("content-length");
    if (clHeader !== null && clHeader !== undefined && clHeader !== "") {
      const declared = Number(clHeader);
      if (Number.isFinite(declared) && declared > MAX_REMOTE_CATALOG_BYTES) {
        throw new Error(`Remote catalog exceeds ${MAX_REMOTE_CATALOG_BYTES} byte limit`);
      }
    }
    let parsed;
    if (resp.body && typeof resp.body.getReader === "function") {
      const reader = resp.body.getReader();
      const chunks = [];
      let totalBytes = 0;
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!value) continue;
          const bytes = value instanceof Uint8Array ? value : new Uint8Array(value);
          totalBytes += bytes.byteLength;
          if (totalBytes > MAX_REMOTE_CATALOG_BYTES) {
            try {
              await reader.cancel();
            } catch {
              // Ignore stream cancel error
            }
            throw new Error(`Remote catalog exceeds ${MAX_REMOTE_CATALOG_BYTES} byte limit`);
          }
          chunks.push(bytes);
        }
      } finally {
        try {
          reader.releaseLock();
        } catch {
          // Ignore lock release error
        }
      }
      const rawText = Buffer.concat(chunks, totalBytes).toString("utf8");
      parsed = JSON.parse(rawText.replace(/^\uFEFF/, ""));
    } else if (typeof resp.text === "function") {
      const rawText = await resp.text();
      if (Buffer.byteLength(rawText, "utf8") > MAX_REMOTE_CATALOG_BYTES) {
        throw new Error(`Remote catalog exceeds ${MAX_REMOTE_CATALOG_BYTES} byte limit`);
      }
      parsed = JSON.parse(rawText.replace(/^\uFEFF/, ""));
    } else {
      parsed = await resp.json();
    }
    return validateCatalogDocument(parsed, parsedUrl.toString());
  } finally {
    clearTimeout(timer);
  }
}

function normalizeCatalogUrl(urlStr) {
  try {
    return new URL(String(urlStr)).toString();
  } catch {
    return String(urlStr || "").trim();
  }
}

/**
 * Resolve VeriCrate catalog with remote-first + writable cache + bundled snapshot fallback:
 *   1. Explicit local path (`catalogPath` or `VERICRATE_CATALOG_PATH`)
 *   2. Remote-first (`catalogUrl` / `VERICRATE_CATALOG_URL` / `DEFAULT_CATALOG_URL`)
 *      -> writable local cache (`cachePath` / `VERICRATE_CATALOG_CACHE_PATH`)
 *      -> fallback snapshot (`fallbackPath` / `VERICRATE_CATALOG_FALLBACK_PATH`, or bundled
 *         `catalog.fallback.json` whenever `targetUrl` is in `OFFICIAL_CATALOG_URLS`:
 *         `https://vericrate.dev/catalog.json` or legacy `https://vericrate.pages.dev/catalog.json`)
 *   3. Fail-closed for custom non-default URLs when remote fails, cache misses, and no explicit fallback is set.
 */
function nonEmptyStr(val) {
  return typeof val === "string" && val.trim().length > 0 ? val.trim() : null;
}

export async function resolveCatalog(options = {}) {
  const env = options.env || process.env;
  const explicitPath = nonEmptyStr(options.catalogPath) ?? nonEmptyStr(env.VERICRATE_CATALOG_PATH);
  const explicitUrl = nonEmptyStr(options.catalogUrl) ?? nonEmptyStr(env.VERICRATE_CATALOG_URL);
  const explicitCachePath =
    nonEmptyStr(options.cachePath) ?? nonEmptyStr(env.VERICRATE_CATALOG_CACHE_PATH);
  const explicitFallbackPath =
    nonEmptyStr(options.fallbackPath) ?? nonEmptyStr(env.VERICRATE_CATALOG_FALLBACK_PATH);
  const bundledFallbackPath = nonEmptyStr(options.bundledFallbackPath) ?? DEFAULT_FALLBACK_CATALOG_PATH;
  const fetchImpl = options.fetchImpl ?? globalThis.fetch;
  const timeoutMs = options.timeoutMs ?? 10000;

  if (explicitPath) {
    const catalog = loadCatalog(explicitPath);
    return { catalog, source: "local", location: path.resolve(explicitPath) };
  }

  const targetUrl = explicitUrl || DEFAULT_CATALOG_URL;
  const cachePath = explicitCachePath ?? defaultCachePathForUrl(targetUrl);

  try {
    const catalog = await fetchRemoteCatalog(targetUrl, { fetchImpl, timeoutMs });
    writeCachedCatalog(cachePath, catalog);
    return { catalog, source: "remote", location: targetUrl, cachePath: path.resolve(cachePath) };
  } catch (err) {
    const cached = readCachedCatalog(cachePath);
    if (cached) {
      return {
        catalog: cached,
        source: "cache",
        location: path.resolve(cachePath),
        warning: `Failed to fetch remote catalog (${err.message}); using cached copy at ${path.resolve(cachePath)}.`,
      };
    }

    const normalizedTarget = normalizeCatalogUrl(targetUrl);
    const isOfficialUrl = OFFICIAL_CATALOG_URLS.has(normalizedTarget);
    const fallbackCandidate = explicitFallbackPath || (isOfficialUrl ? bundledFallbackPath : null);
    if (fallbackCandidate) {
      const fallbackDoc = readCachedCatalog(fallbackCandidate);
      if (fallbackDoc) {
        return {
          catalog: fallbackDoc,
          source: explicitFallbackPath ? "fallback" : "bundled-fallback",
          location: path.resolve(fallbackCandidate),
          warning: `Failed to fetch remote catalog (${err.message}); using fallback catalog at ${path.resolve(fallbackCandidate)}.`,
        };
      }
    }

    throw new Error(
      `Failed to load remote catalog from ${targetUrl} (${err.message}) and no valid cache exists at ${path.resolve(cachePath)}${fallbackCandidate ? ` (fallback unavailable at ${path.resolve(fallbackCandidate)})` : ""}.`
    );
  }
}

export function parseCliArgs(argv = process.argv.slice(2)) {
  const opts = {
    catalogPath: null,
    catalogUrl: null,
    cachePath: null,
    fallbackPath: null,
    httpPort: null,
    showHelp: false,
    showVersion: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--help" || arg === "-h") {
      opts.showHelp = true;
    } else if (arg === "--version" || arg === "-v") {
      opts.showVersion = true;
    } else if (arg === "--catalog-url" && i + 1 < argv.length) {
      opts.catalogUrl = argv[++i];
    } else if (arg.startsWith("--catalog-url=")) {
      opts.catalogUrl = arg.slice("--catalog-url=".length);
    } else if (arg === "--catalog-path" && i + 1 < argv.length) {
      opts.catalogPath = argv[++i];
    } else if (arg.startsWith("--catalog-path=")) {
      opts.catalogPath = arg.slice("--catalog-path=".length);
    } else if (arg === "--cache-path" && i + 1 < argv.length) {
      opts.cachePath = argv[++i];
    } else if (arg.startsWith("--cache-path=")) {
      opts.cachePath = arg.slice("--cache-path=".length);
    } else if (arg === "--fallback-path" && i + 1 < argv.length) {
      opts.fallbackPath = argv[++i];
    } else if (arg.startsWith("--fallback-path=")) {
      opts.fallbackPath = arg.slice("--fallback-path=".length);
    } else if (arg === "--http") {
      const next = argv[i + 1];
      if (next && /^\d+$/.test(next)) {
        opts.httpPort = Number(argv[++i]);
      } else {
        opts.httpPort = 8787;
      }
    } else if (arg.startsWith("--http=")) {
      opts.httpPort = Number(arg.slice("--http=".length)) || 8787;
    }
  }
  return opts;
}

function sanitizePublicItem(item) {
  return {
    id: item.id,
    kind: item.kind,
    track: item.track,
    title: item.title,
    summary: item.summary,
    languages: item.languages,
    version: item.version,
    license: item.license,
    pricing: item.pricing,
    permissions: item.permissions,
    targets: item.targets,
    bundle_sha256: item.bundle_sha256,
    tier_reached: item.verification?.tier_reached ?? 0,
    verified_at: item.verification?.verified_at ?? null,
    public_spec: item.public_spec,
    gated: Boolean(item.payload?.gated),
    tags: item.tags || [],
    external_refs: item.external_refs || null,
    url: item.kind === "registry" ? `/registry/${item.id}` : `/library/${item.id}`,
  };
}

const READ_ONLY_ANNOTATIONS = {
  readOnlyHint: true,
  destructiveHint: false,
  idempotentHint: true,
  openWorldHint: false,
};

export const TOOL_DEFINITIONS = [
  {
    name: "search_vericrate",
    description:
      "Search and filter VeriCrate's verified /registry formal specifications and /library audit-ready AI agent packs. Returns public specs, permission manifests, verification tiers, and install commands.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Free-text search over title, summary, slug, problem, and tags." },
        kind: { type: "string", enum: ["registry", "pack"], description: "Filter by wing ('registry' or 'pack')." },
        track: {
          type: "string",
          enum: ["formal-spec", "enterprise-sop", "technical-verification"],
          description: "Filter by track.",
        },
        language: { type: "string", description: "BCP-47 language tag (any ISO 639-1 / BCP-47 code, e.g. 'en', 'de', 'fr', 'ja', 'es')." },
        target: {
          type: "string",
          enum: ["claude", "cursor", "codex", "antigravity", "mcp", "lean4"],
          description: "Filter by supported runtime target.",
        },
        min_tier: { type: "integer", minimum: 0, maximum: 3, description: "Minimum verification tier reached." },
        limit: { type: "integer", minimum: 1, maximum: 50, description: "Maximum number of results (default 10)." },
      },
      additionalProperties: false,
    },
  },
  {
    name: "get_item_receipt",
    description:
      "Return the immutable, SHA-256 and commit-pinned Verification Receipt, permission card, checks, metrics, and external DOIs/Palomar links for a VeriCrate item slug.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      required: ["slug"],
      properties: {
        slug: { type: "string", description: "VeriCrate item slug (e.g. 'zero-error-financial-reconciler')." },
      },
      additionalProperties: false,
    },
  },
  {
    name: "get_install_instructions",
    description:
      "Return native installation commands and mount paths for Claude Code, Cursor, Codex, Antigravity, MCP, or Lean 4. Respects Public Spec / Gated Payload separation.",
    annotations: READ_ONLY_ANNOTATIONS,
    inputSchema: {
      type: "object",
      required: ["slug"],
      properties: {
        slug: { type: "string", description: "VeriCrate item slug." },
        target: {
          type: "string",
          enum: ["claude", "cursor", "codex", "antigravity", "mcp", "lean4"],
          description: "Optional target agent format; omits to return all supported targets.",
        },
      },
      additionalProperties: false,
    },
  },
];

export function handleToolCall(name, args = {}, catalog) {
  const items = Array.isArray(catalog.items) ? catalog.items : [];

  if (name === "search_vericrate") {
    const q = String(args.query || "").trim().toLowerCase();
    const kind = args.kind || null;
    const track = args.track || null;
    const language = args.language ? String(args.language).toLowerCase() : null;
    const target = args.target || null;
    const minTier = typeof args.min_tier === "number" ? args.min_tier : 0;
    const limit = Math.min(Math.max(Number(args.limit) || 10, 1), 50);

    const filtered = items.filter((item) => {
      if (kind && item.kind !== kind) return false;
      if (track && item.track !== track) return false;
      if (language && !(item.languages || []).some((l) => l.toLowerCase() === language)) return false;
      if (target && !(item.targets || []).includes(target)) return false;
      if ((item.verification?.tier_reached ?? 0) < minTier) return false;
      if (q) {
        const hay = [
          item.id,
          item.title,
          item.summary,
          item.public_spec?.problem || "",
          ...(item.tags || []),
          item.verification?.metrics?.topic || "",
        ]
          .join(" ")
          .toLowerCase();
        const tokens = q.split(/\s+/).filter(Boolean);
        if (!tokens.every((tok) => hay.includes(tok))) return false;
      }
      return true;
    });

    return {
      total_matches: filtered.length,
      catalog_generated_at: catalog.generated_at,
      items: filtered.slice(0, limit).map(sanitizePublicItem),
    };
  }

  if (name === "get_item_receipt") {
    const slug = String(args.slug || "").trim().toLowerCase();
    const item = items.find((i) => i.id === slug);
    if (!item) {
      return { ok: false, error: `Unknown VeriCrate item slug: ${slug}` };
    }
    const baseUrl = catalog.base_url || "https://vericrate.dev";
    return {
      ok: true,
      id: item.id,
      kind: item.kind,
      track: item.track,
      version: item.version,
      title: item.title,
      bundle_sha256: item.bundle_sha256,
      repository: item.repository || null,
      permissions: item.permissions,
      verification: item.verification,
      external_refs: item.external_refs || null,
      public_spec: item.public_spec,
      badge_url: `${baseUrl}/badge/${item.id}.svg`,
      receipt_url: `${baseUrl}/receipts/${item.id}.json`,
    };
  }

  if (name === "get_install_instructions") {
    const slug = String(args.slug || "").trim().toLowerCase();
    const item = items.find((i) => i.id === slug);
    if (!item) {
      return { ok: false, error: `Unknown VeriCrate item slug: ${slug}` };
    }
    const gated = Boolean(item.payload?.gated);
    const snippets = item.install_snippets || {};
    const target = args.target || null;

    if (target && !snippets[target]) {
      return {
        ok: false,
        error: `Target '${target}' is not supported for '${slug}'. Supported: ${Object.keys(snippets).join(", ")}`,
      };
    }

    const mountPaths = {
      claude: `.claude/skills/${slug}/SKILL.md`,
      cursor: `.cursor/rules/${slug}.mdc (+ .cursor/rules/${slug}/ assets)`,
      codex: `.codex/skills/${slug}/SKILL.md (+ AGENTS.md managed block)`,
      antigravity: `.agents/skills/${slug}/SKILL.md`,
      mcp: `.vericrate/mcp-config.json`,
      lean4: `git clone + git checkout <commit_sha> + uvx vericrate check lean .`,
    };

    const selected = target ? { [target]: snippets[target] } : snippets;
    const response = {
      ok: true,
      id: item.id,
      kind: item.kind,
      version: item.version,
      bundle_sha256: item.bundle_sha256,
      gated,
      permissions: item.permissions,
      commands: selected,
      mount_paths: target
        ? { [target]: mountPaths[target] }
        : Object.fromEntries(Object.keys(selected).map((t) => [t, mountPaths[t]])),
      public_spec: item.public_spec,
    };

    if (gated) {
      response.notice =
        "This item has a gated payload. Public specification and install command are shown; pass --license-token with a valid license to mount the gated payload.";
      response.checkout_url = item.pricing?.checkout_url || null;
    } else if (item.kind === "pack") {
      response.public_files_url = `${catalog.base_url || "https://vericrate.dev"}/packs/${slug}/`;
    }

    return response;
  }

  throw new Error(`Unknown tool: ${name}`);
}

export function processJsonRpcRequest(req, catalog) {
  if (!req || typeof req !== "object" || Array.isArray(req)) {
    return {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: "Invalid Request: expected a JSON-RPC object." },
    };
  }
  const { id, method, params } = req;
  if (typeof method !== "string" || !method) {
    return {
      jsonrpc: "2.0",
      id: id ?? null,
      error: { code: -32600, message: "Invalid Request: missing string 'method'." },
    };
  }

  if (method === "notifications/initialized") {
    return null;
  }
  if (method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }
  if (method === "initialize") {
    const requestedVersion = params?.protocolVersion;
    const negotiatedVersion = SUPPORTED_PROTOCOL_VERSIONS.has(requestedVersion)
      ? requestedVersion
      : PROTOCOL_VERSION;
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: negotiatedVersion,
        capabilities: { tools: {} },
        serverInfo: SERVER_INFO,
      },
    };
  }
  if (method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: { tools: TOOL_DEFINITIONS },
    };
  }
  if (method === "tools/call") {
    try {
      const toolName = params?.name;
      const rawArgs = params?.arguments;
      const toolArgs =
        rawArgs && typeof rawArgs === "object" && !Array.isArray(rawArgs) ? rawArgs : {};
      const payload = handleToolCall(toolName, toolArgs, catalog);
      const isErr = payload && payload.ok === false;
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(payload, null, 2) }],
          isError: Boolean(isErr),
        },
      };
    } catch (err) {
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify({ ok: false, error: err.message }) }],
          isError: true,
        },
      };
    }
  }

  return {
    jsonrpc: "2.0",
    id: id ?? null,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

function startStdioServer(catalog) {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  rl.on("line", (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    let msg;
    try {
      msg = JSON.parse(trimmed);
    } catch (err) {
      const errResp = {
        jsonrpc: "2.0",
        id: null,
        error: { code: -32700, message: `Parse error: ${err.message}` },
      };
      process.stdout.write(JSON.stringify(errResp) + "\n");
      return;
    }
    const resp = processJsonRpcRequest(msg, catalog);
    if (resp !== null) {
      process.stdout.write(JSON.stringify(resp) + "\n");
    }
  });
}

function startHttpServer(catalog, port, sourceInfo = {}) {
  const srv = http.createServer((req, res) => {
    if (req.method === "GET" && req.url === "/health") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(
        JSON.stringify({
          ok: true,
          server: SERVER_INFO,
          items: catalog.items?.length ?? 0,
          catalog_source: sourceInfo.source || "unknown",
        })
      );
      return;
    }
    if (req.method === "POST" && (req.url === "/mcp" || req.url === "/")) {
      let body = "";
      req.on("data", (chunk) => {
        body += chunk;
      });
      req.on("end", () => {
        try {
          const parsed = JSON.parse(body);
          const resp = processJsonRpcRequest(parsed, catalog);
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify(resp ?? { jsonrpc: "2.0", result: {} }));
        } catch (err) {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: err.message } }));
        }
      });
      return;
    }
    res.writeHead(404, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "Not found" }));
  });
  srv.listen(port, "127.0.0.1", () => {
    process.stderr.write(`[vericrate-mcp] HTTP JSON-RPC listening on http://127.0.0.1:${port}/mcp\n`);
  });
}

function isInvokedDirectly() {
  if (!process.argv[1]) return false;
  try {
    return fs.realpathSync(process.argv[1]) === fs.realpathSync(__filename);
  } catch {
    return path.resolve(process.argv[1]) === __filename;
  }
}

async function runCli() {
  const opts = parseCliArgs(process.argv.slice(2));
  if (opts.showVersion) {
    process.stdout.write(`${SERVER_INFO.name} ${SERVER_INFO.version}\n`);
    return;
  }
  if (opts.showHelp) {
    process.stdout.write(
      `Usage: vericrate-mcp [options]\n\n` +
        `Options:\n` +
        `  --catalog-url <url>     Remote catalog.json URL (default: ${DEFAULT_CATALOG_URL})\n` +
        `  --catalog-path <path>   Explicit local catalog.json file path (offline mode)\n` +
        `  --cache-path <path>     Writable local cache file for remote catalog refresh\n` +
        `  --fallback-path <path>  Optional offline fallback catalog.json snapshot\n` +
        `  --http [port]           Run local HTTP JSON-RPC mode on 127.0.0.1 (default 8787)\n` +
        `  --version, -v           Print server version\n` +
        `  --help, -h              Show this help\n`
    );
    return;
  }

  const resolved = await resolveCatalog({
    catalogPath: opts.catalogPath,
    catalogUrl: opts.catalogUrl,
    cachePath: opts.cachePath,
    fallbackPath: opts.fallbackPath,
  });
  if (resolved.warning) {
    process.stderr.write(`[vericrate-mcp] ${resolved.warning}\n`);
  }

  if (opts.httpPort !== null) {
    startHttpServer(resolved.catalog, opts.httpPort, resolved);
  } else {
    startStdioServer(resolved.catalog);
  }
}

if (isInvokedDirectly()) {
  runCli().catch((err) => {
    process.stderr.write(`[vericrate-mcp] Fatal: ${err.message}\n`);
    process.exit(1);
  });
}
