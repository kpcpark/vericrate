import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { handleToolCall, loadCatalog } from "../packages/mcp/server.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const serverPath = path.join(repoRoot, "packages", "mcp", "server.mjs");
const catalogPath = path.join(repoRoot, "packages", "web", "public", "catalog.json");

function runStdioSession(messages) {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [serverPath], {
      env: { ...process.env, VERICRATE_CATALOG_PATH: catalogPath },
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d.toString("utf-8")));
    child.stderr.on("data", (d) => (stderr += d.toString("utf-8")));
    child.on("error", reject);
    child.on("close", (code) => {
      if (code !== 0) {
        reject(new Error(`MCP server exited ${code}: ${stderr}`));
        return;
      }
      const lines = stdout
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean)
        .map((l) => JSON.parse(l));
      resolve(lines);
    });
    for (const msg of messages) {
      child.stdin.write(JSON.stringify(msg) + "\n");
    }
    child.stdin.end();
  });
}

test("MCP stdio server handles initialize, tools/list, and all 3 discovery tools", async () => {
  const responses = await runStdioSession([
    { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
    { jsonrpc: "2.0", method: "notifications/initialized" },
    { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
    {
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: {
        name: "search_vericrate",
        arguments: { kind: "pack", track: "enterprise-sop", language: "ko" },
      },
    },
    {
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: {
        name: "get_item_receipt",
        arguments: { slug: "big-descents-real-rooted" },
      },
    },
    {
      jsonrpc: "2.0",
      id: 5,
      method: "tools/call",
      params: {
        name: "get_install_instructions",
        arguments: { slug: "zero-error-financial-reconciler", target: "cursor" },
      },
    },
  ]);

  assert.equal(responses.length, 5);
  assert.equal(responses[0].result.serverInfo.name, "vericrate-mcp");

  const toolNames = responses[1].result.tools.map((t) => t.name);
  assert.deepEqual(toolNames, [
    "search_vericrate",
    "get_item_receipt",
    "get_install_instructions",
  ]);

  const searchPayload = JSON.parse(responses[2].result.content[0].text);
  assert.equal(searchPayload.total_matches, 6);

  const receiptPayload = JSON.parse(responses[3].result.content[0].text);
  assert.equal(receiptPayload.ok, true);
  assert.equal(receiptPayload.verification.tier_reached, 2);
  assert.equal(receiptPayload.external_refs.palomar_id, "PALOMAR-2026-12-15-000054");

  const installPayload = JSON.parse(responses[4].result.content[0].text);
  assert.equal(installPayload.ok, true);
  assert.equal(installPayload.commands.cursor, "vericrate add zero-error-financial-reconciler --target cursor");
  assert.equal(installPayload.mount_paths.cursor, ".cursor/rules/zero-error-financial-reconciler.mdc");
});

test("MCP server enforces Public Spec / Gated Payload boundary for paid items", () => {
  const realCatalog = loadCatalog(catalogPath);
  assert.equal(realCatalog.counts.total, 41);
  assert.equal(realCatalog.counts.registry, 29);
  assert.equal(realCatalog.counts.library, 12);

  const syntheticCatalog = {
    generated_at: "2026-12-22T00:00:00Z",
    base_url: "https://vericrate.pages.dev",
    items: [
      {
        ...realCatalog.items.find((i) => i.kind === "pack"),
        id: "paid-enterprise-pack",
        pricing: { mode: "mor-paid", price_usd: 49, checkout_url: "https://vericrate.dev/checkout/paid" },
        payload: { gated: true, entrypoint: "SKILL.md" },
      },
    ],
  };

  const res = handleToolCall(
    "get_install_instructions",
    { slug: "paid-enterprise-pack", target: "claude" },
    syntheticCatalog
  );
  assert.equal(res.gated, true);
  assert.equal(res.checkout_url, "https://vericrate.dev/checkout/paid");
  assert.equal("public_files_url" in res, false);
});
