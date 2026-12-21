#!/usr/bin/env node
/**
 * VeriCrate Read-Only MCP Discovery Server (Zero external dependencies)
 *
 * Exposes 3 read-only discovery tools over catalog.json:
 *   1. search_vericrate
 *   2. get_item_receipt
 *   3. get_install_instructions
 *
 * Strictly enforces Public Spec / Gated Payload separation.
 * Supports stdio JSON-RPC 2.0 (default) and optional HTTP mode (`--http [port]`).
 */

import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import readline from "node:readline";
import { fileURLToPath } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const DEFAULT_CATALOG_PATH = path.resolve(
  __dirname,
  "..",
  "web",
  "public",
  "catalog.json"
);

const SERVER_INFO = {
  name: "vericrate-mcp",
  version: "0.1.0",
};

const PROTOCOL_VERSION = "2024-11-05";

export function loadCatalog(catalogPath = process.env.VERICRATE_CATALOG_PATH || DEFAULT_CATALOG_PATH) {
  const resolved = path.resolve(catalogPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`VeriCrate catalog not found at ${resolved}. Run 'vericrate build-catalog' first.`);
  }
  return JSON.parse(fs.readFileSync(resolved, "utf-8"));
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

export const TOOL_DEFINITIONS = [
  {
    name: "search_vericrate",
    description:
      "Search and filter VeriCrate's verified /registry formal specifications and /library audit-ready AI agent packs. Returns public specs, permission manifests, verification tiers, and install commands.",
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
        language: { type: "string", description: "BCP-47 language tag (e.g. 'en', 'ko')." },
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
    const baseUrl = catalog.base_url || "https://vericrate.pages.dev";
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
      cursor: `.cursor/rules/${slug}.mdc`,
      codex: `.codex/skills/${slug}/SKILL.md (+ AGENTS.md managed block)`,
      antigravity: `.agents/skills/${slug}/SKILL.md`,
      mcp: `.vericrate/mcp-config.json`,
      lean4: `git clone + vericrate check lean .`,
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
      mount_paths: target ? { [target]: mountPaths[target] } : Object.fromEntries(
        Object.keys(selected).map((t) => [t, mountPaths[t]])
      ),
      public_spec: item.public_spec,
    };

    if (gated) {
      response.notice =
        "This item has a gated payload. Public specification and install command are shown; pass --license-token with a valid license to mount the gated payload.";
      response.checkout_url = item.pricing?.checkout_url || null;
    } else if (item.kind === "pack") {
      response.public_files_url = `${catalog.base_url || "https://vericrate.pages.dev"}/packs/${slug}/`;
    }

    return response;
  }

  throw new Error(`Unknown tool: ${name}`);
}

export function processJsonRpcRequest(req, catalog) {
  const { id, method, params } = req;

  if (method === "notifications/initialized") {
    return null;
  }
  if (method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }
  if (method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: PROTOCOL_VERSION,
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
      const toolArgs = params?.arguments || {};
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

function startHttpServer(catalog, port) {
  const srv = http.createServer((req, res) => {
    if (req.method === "GET" && req.url === "/health") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, server: SERVER_INFO, items: catalog.items?.length ?? 0 }));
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

const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
  const catalog = loadCatalog();
  const httpIdx = process.argv.indexOf("--http");
  if (httpIdx !== -1) {
    const port = Number(process.argv[httpIdx + 1]) || 8787;
    startHttpServer(catalog, port);
  } else {
    startStdioServer(catalog);
  }
}
