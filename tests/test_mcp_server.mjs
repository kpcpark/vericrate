import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import {
  DEFAULT_CACHE_PATH,
  DEFAULT_CATALOG_PATH,
  DEFAULT_CATALOG_URL,
  DEFAULT_FALLBACK_CATALOG_PATH,
  LEGACY_CATALOG_URL,
  MAX_REMOTE_CATALOG_BYTES,
  OFFICIAL_CATALOG_URLS,
  SERVER_INFO,
  defaultCachePathForUrl,
  handleToolCall,
  loadCatalog,
  parseCliArgs,
  resolveCatalog,
} from "../packages/mcp/server.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");
const serverPath = path.join(repoRoot, "packages", "mcp", "server.mjs");
const catalogPath = DEFAULT_FALLBACK_CATALOG_PATH;

function getCatalogCounts(doc) {
  const registryCount = doc.counts.registry;
  const libraryCount = doc.counts.library;
  const totalCount = doc.counts.total;
  const englishEnterpriseSopCount = doc.items.filter(
    (item) =>
      item.kind === "pack" &&
      item.track === "enterprise-sop" &&
      Array.isArray(item.languages) &&
      item.languages.some((lang) => typeof lang === "string" && lang.toLowerCase() === "en")
  ).length;
  return { registryCount, libraryCount, totalCount, englishEnterpriseSopCount };
}

function getLiveRepoCounts() {
  const regDir = path.join(repoRoot, "registry");
  const packsDir = path.join(repoRoot, "packs");
  assert.equal(fs.lstatSync(regDir).isSymbolicLink(), false, "registry/ must not be a symlink");
  assert.equal(fs.lstatSync(packsDir).isSymbolicLink(), false, "packs/ must not be a symlink");

  const liveRegistryFiles = fs
    .readdirSync(regDir, { withFileTypes: true })
    .filter((entry) => {
      if (!entry.name.endsWith(".json")) return false;
      const st = fs.lstatSync(path.join(regDir, entry.name));
      assert.equal(st.isSymbolicLink(), false, `registry/${entry.name} must not be a symlink`);
      return st.isFile();
    });

  const livePackDirs = fs
    .readdirSync(packsDir, { withFileTypes: true })
    .filter((entry) => {
      if (entry.name.startsWith(".")) return false;
      const dirPath = path.join(packsDir, entry.name);
      const dirSt = fs.lstatSync(dirPath);
      assert.equal(dirSt.isSymbolicLink(), false, `packs/${entry.name} must not be a symlink`);
      if (!dirSt.isDirectory()) return false;
      const manifestPath = path.join(dirPath, "vericrate.json");
      if (!fs.existsSync(manifestPath)) return false;
      const mSt = fs.lstatSync(manifestPath);
      assert.equal(mSt.isSymbolicLink(), false, `packs/${entry.name}/vericrate.json must not be a symlink`);
      return mSt.isFile();
    });

  const liveRegistryCount = liveRegistryFiles.length;
  const liveLibraryCount = livePackDirs.length;
  const liveTotalCount = liveRegistryCount + liveLibraryCount;
  const liveEnglishEnterpriseSopCount = livePackDirs.filter((entry) => {
    const manifestPath = path.join(packsDir, entry.name, "vericrate.json");
    const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf-8").replace(/^\uFEFF/, ""));
    return (
      manifest.track === "enterprise-sop" &&
      Array.isArray(manifest.languages) &&
      manifest.languages.some((lang) => typeof lang === "string" && lang.toLowerCase() === "en")
    );
  }).length;

  return {
    liveRegistryCount,
    liveLibraryCount,
    liveTotalCount,
    liveEnglishEnterpriseSopCount,
  };
}

function runStdioSession(messages, { args = [], env = { VERICRATE_CATALOG_PATH: catalogPath } } = {}) {
  return new Promise((resolve, reject) => {
    const childEnv = { ...process.env };
    delete childEnv.VERICRATE_CATALOG_PATH;
    delete childEnv.VERICRATE_CATALOG_URL;
    delete childEnv.VERICRATE_CATALOG_CACHE_PATH;
    delete childEnv.VERICRATE_CATALOG_FALLBACK_PATH;
    Object.assign(childEnv, env);

    const child = spawn(process.execPath, [serverPath, ...args], {
      env: childEnv,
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
      resolve({ responses: lines, stderr });
    });
    for (const msg of messages) {
      child.stdin.write(JSON.stringify(msg) + "\n");
    }
    child.stdin.end();
  });
}

function startCatalogMockServer(catalogJsonText, statusCode = 200) {
  return new Promise((resolve, reject) => {
    const srv = http.createServer((req, res) => {
      if (req.url === "/catalog.json") {
        res.writeHead(statusCode, { "Content-Type": "application/json" });
        res.end(statusCode === 200 ? catalogJsonText : JSON.stringify({ error: "unavailable" }));
        return;
      }
      res.writeHead(404);
      res.end("Not Found");
    });
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      resolve({
        url: `http://127.0.0.1:${addr.port}/catalog.json`,
        close: () => new Promise((r) => srv.close(() => r())),
      });
    });
  });
}

test("MCP stdio server handles initialize, tools/list, and all 3 discovery tools", async () => {
  const activeCatalogPath = process.env.VERICRATE_CI_CATALOG_PATH || catalogPath;
  const activeDoc = loadCatalog(activeCatalogPath);
  const { englishEnterpriseSopCount } = getCatalogCounts(activeDoc);
  const { liveEnglishEnterpriseSopCount } = getLiveRepoCounts();
  const { responses } = await runStdioSession(
    [
      { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
      { jsonrpc: "2.0", method: "notifications/initialized" },
      { jsonrpc: "2.0", id: 2, method: "tools/list", params: {} },
      {
        jsonrpc: "2.0",
        id: 3,
        method: "tools/call",
        params: {
          name: "search_vericrate",
          arguments: { kind: "pack", track: "enterprise-sop", language: "en" },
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
    ],
    { env: { VERICRATE_CATALOG_PATH: activeCatalogPath } }
  );

  assert.equal(responses.length, 5);
  assert.equal(responses[0].result.serverInfo.name, "vericrate-mcp");

  const toolNames = responses[1].result.tools.map((t) => t.name);
  assert.deepEqual(toolNames, [
    "search_vericrate",
    "get_item_receipt",
    "get_install_instructions",
  ]);
  for (const tool of responses[1].result.tools) {
    assert.equal(tool.annotations.readOnlyHint, true);
    assert.equal(tool.annotations.destructiveHint, false);
  }

  const searchPayload = JSON.parse(responses[2].result.content[0].text);
  assert.ok(liveEnglishEnterpriseSopCount >= 6);
  assert.ok(englishEnterpriseSopCount >= 6);
  assert.equal(searchPayload.total_matches, englishEnterpriseSopCount);
  if (process.env.VERICRATE_CI_CATALOG_PATH) {
    assert.equal(searchPayload.total_matches, liveEnglishEnterpriseSopCount);
  }

  const receiptPayload = JSON.parse(responses[3].result.content[0].text);
  assert.equal(receiptPayload.ok, true);
  assert.equal(receiptPayload.verification.tier_reached, 2);
  assert.equal(receiptPayload.external_refs.palomar_id, "PALOMAR-2026-12-15-000054");

  const installPayload = JSON.parse(responses[4].result.content[0].text);
  assert.equal(installPayload.ok, true);
  assert.equal(installPayload.commands.cursor, "uvx vericrate add zero-error-financial-reconciler --target cursor");
  assert.equal(
    installPayload.mount_paths.cursor,
    ".cursor/rules/zero-error-financial-reconciler.mdc (+ .cursor/rules/zero-error-financial-reconciler/ assets)"
  );
});

test("MCP server enforces Public Spec / Gated Payload boundary for paid items", () => {
  const { liveRegistryCount, liveLibraryCount, liveTotalCount } = getLiveRepoCounts();
  const realCatalog = loadCatalog(catalogPath);
  assert.ok(liveRegistryCount >= 29, `Expected >= 29 /registry records, got ${liveRegistryCount}`);
  assert.ok(liveLibraryCount >= 12, `Expected >= 12 /library packs, got ${liveLibraryCount}`);
  assert.ok(realCatalog.counts.registry >= 29, `Expected >= 29 fallback /registry items, got ${realCatalog.counts.registry}`);
  assert.ok(realCatalog.counts.library >= 12, `Expected >= 12 fallback /library items, got ${realCatalog.counts.library}`);
  assert.equal(realCatalog.counts.total, realCatalog.counts.registry + realCatalog.counts.library);
  assert.equal(realCatalog.items.length, realCatalog.counts.total);
  assert.deepEqual(
    realCatalog.items.filter((i) => i.payload?.gated).map((i) => i.id),
    []
  );
  if (process.env.VERICRATE_CI_CATALOG_PATH) {
    const ciCatalog = loadCatalog(process.env.VERICRATE_CI_CATALOG_PATH);
    assert.equal(ciCatalog.counts.total, liveTotalCount);
    assert.equal(ciCatalog.counts.registry, liveRegistryCount);
    assert.equal(ciCatalog.counts.library, liveLibraryCount);
    assert.equal(ciCatalog.items.length, liveTotalCount);
  }

  const syntheticCatalog = {
    generated_at: "2026-12-22T00:00:00Z",
    base_url: "https://vericrate.dev",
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

test("MCP server supports --catalog-url remote loading and automatic cache fallback", async () => {
  const fallbackDoc = loadCatalog(catalogPath);
  const { registryCount: fbRegistryCount, totalCount: fbTotalCount } = getCatalogCounts(fallbackDoc);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vericrate-mcp-test-"));
  const cacheFile = path.join(tmpDir, "catalog-cache.json");
  const catalogJson = fs.readFileSync(catalogPath, "utf-8");

  const mock = await startCatalogMockServer(catalogJson, 200);
  try {
    // 1. Live remote fetch via resolveCatalog populates local cache
    const remoteRes = await resolveCatalog({
      catalogUrl: mock.url,
      cachePath: cacheFile,
      env: {},
    });
    assert.equal(remoteRes.source, "remote");
    assert.equal(remoteRes.catalog.counts.total, fbTotalCount);
    assert.equal(fs.existsSync(cacheFile), true);

    // 2. Stdio server invoked with --catalog-url (zero local catalog path)
    const { responses } = await runStdioSession(
      [
        { jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2025-03-26" } },
        {
          jsonrpc: "2.0",
          id: 2,
          method: "tools/call",
          params: { name: "search_vericrate", arguments: { kind: "registry", limit: 5 } },
        },
      ],
      {
        args: ["--catalog-url", mock.url, "--cache-path", cacheFile],
        env: {},
      }
    );
    assert.equal(responses[0].result.protocolVersion, "2025-03-26");
    const searchRes = JSON.parse(responses[1].result.content[0].text);
    assert.equal(searchRes.total_matches, fbRegistryCount);
  } finally {
    await mock.close();
  }

  // 3. When remote endpoint returns HTTP 503, resolveCatalog & stdio server fall back to cached catalog
  const failingMock = await startCatalogMockServer(catalogJson, 503);
  try {
    const cacheRes = await resolveCatalog({
      catalogUrl: failingMock.url,
      cachePath: cacheFile,
      env: {},
    });
    assert.equal(cacheRes.source, "cache");
    assert.equal(cacheRes.catalog.counts.total, fbTotalCount);
    assert.match(cacheRes.warning, /HTTP 503/);

    const { responses, stderr } = await runStdioSession(
      [
        {
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "get_item_receipt", arguments: { slug: "zero-error-financial-reconciler" } },
        },
      ],
      {
        args: ["--catalog-url", failingMock.url, "--cache-path", cacheFile],
        env: {},
      }
    );
    const receipt = JSON.parse(responses[0].result.content[0].text);
    assert.equal(receipt.ok, true);
    assert.equal(receipt.id, "zero-error-financial-reconciler");
    assert.match(stderr, /using cached copy/i);

    // 4. Fail-closed when remote fails and no cache exists
    const missingCache = path.join(tmpDir, "no-such-cache.json");
    await assert.rejects(
      () =>
        resolveCatalog({
          catalogUrl: failingMock.url,
          cachePath: missingCache,
          env: {},
        }),
      /no valid cache exists/
    );
  } finally {
    await failingMock.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("parseCliArgs parses --catalog-url, --catalog-path, --cache-path, and --http forms", () => {
  const parsed = parseCliArgs([
    "--catalog-url=https://vericrate.dev/catalog.json",
    "--cache-path",
    "/tmp/cache.json",
    "--http",
    "9090",
  ]);
  assert.equal(parsed.catalogUrl, "https://vericrate.dev/catalog.json");
  assert.equal(parsed.cachePath, "/tmp/cache.json");
  assert.equal(parsed.httpPort, 9090);
});

test("MCP resolveCatalog supports dual official origins (vericrate.dev & vericrate.pages.dev) with separate caches and strict custom fail-closed", async () => {
  const fbTotalCount = loadCatalog(DEFAULT_FALLBACK_CATALOG_PATH).counts.total;
  assert.equal(DEFAULT_CATALOG_URL, "https://vericrate.dev/catalog.json");
  assert.equal(LEGACY_CATALOG_URL, "https://vericrate.pages.dev/catalog.json");
  assert.equal(OFFICIAL_CATALOG_URLS.has(DEFAULT_CATALOG_URL), true);
  assert.equal(OFFICIAL_CATALOG_URLS.has(LEGACY_CATALOG_URL), true);
  assert.notEqual(defaultCachePathForUrl(DEFAULT_CATALOG_URL), defaultCachePathForUrl(LEGACY_CATALOG_URL));

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vericrate-mcp-dual-"));
  const missingCache = path.join(tmpDir, "missing.json");
  const failingFetch = async () => {
    throw new Error("simulated offline");
  };
  try {
    for (const officialUrl of [DEFAULT_CATALOG_URL, LEGACY_CATALOG_URL]) {
      const fb = await resolveCatalog({
        catalogUrl: officialUrl,
        cachePath: missingCache,
        fetchImpl: failingFetch,
        env: {},
      });
      assert.equal(fb.source, "bundled-fallback");
      assert.equal(fb.catalog.counts.total, fbTotalCount);
    }

    const rejectedVariants = [
      "http://vericrate.dev/catalog.json",
      "http://vericrate.pages.dev/catalog.json",
      "https://vericrate.dev/catalog.json?x=1",
      "https://vericrate.dev/catalog.json#frag",
      "https://vericrate.dev/other.json",
      "https://vericrate.pages.dev.evil.com/catalog.json",
      "https://user:pass@vericrate.dev/catalog.json",
    ];
    for (const badUrl of rejectedVariants) {
      await assert.rejects(
        () =>
          resolveCatalog({
            catalogUrl: badUrl,
            cachePath: missingCache,
            fetchImpl: failingFetch,
            env: {},
          }),
        /no valid cache exists/,
        `Expected fail-closed rejection for non-official variant ${badUrl}`
      );
    }

    // Oversized remote response rejected fail-closed (both Content-Length header and chunked stream without header)
    await assert.rejects(
      () =>
        resolveCatalog({
          catalogUrl: "https://custom.invalid.example/catalog.json",
          cachePath: missingCache,
          fetchImpl: async () => ({
            ok: true,
            status: 200,
            headers: new Headers({ "content-length": String(MAX_REMOTE_CATALOG_BYTES + 1) }),
            async text() {
              return "{}";
            },
          }),
          env: {},
        }),
      /byte limit/
    );

    let streamCanceled = false;
    let pulledChunks = 0;
    const chunk = new Uint8Array(4 * 1024 * 1024); // 4 MiB chunks (> 20 MiB by 6th chunk)
    await assert.rejects(
      () =>
        resolveCatalog({
          catalogUrl: "https://custom.invalid.example/catalog.json",
          cachePath: missingCache,
          fetchImpl: async () => ({
            ok: true,
            status: 200,
            headers: new Headers(),
            body: {
              getReader() {
                return {
                  async read() {
                    pulledChunks += 1;
                    return { done: false, value: chunk };
                  },
                  async cancel() {
                    streamCanceled = true;
                  },
                  releaseLock() {},
                };
              },
            },
          }),
          env: {},
        }),
      /byte limit/
    );
    assert.equal(streamCanceled, true);
    assert.equal(pulledChunks, 6);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("MCP discovery manifests (server.json, glama.json, smithery.yaml) match @vericrate/mcp package metadata", () => {
  const fbTotalCount = loadCatalog(DEFAULT_FALLBACK_CATALOG_PATH).counts.total;
  const pkg = JSON.parse(fs.readFileSync(path.join(repoRoot, "packages", "mcp", "package.json"), "utf-8"));
  const serverJson = JSON.parse(fs.readFileSync(path.join(repoRoot, "server.json"), "utf-8"));
  const glamaJson = JSON.parse(fs.readFileSync(path.join(repoRoot, "glama.json"), "utf-8"));
  const smitheryYaml = fs.readFileSync(path.join(repoRoot, "smithery.yaml"), "utf-8");

  assert.equal(pkg.name, "@vericrate/mcp");
  assert.equal(pkg.mcpName, serverJson.name);
  assert.equal(serverJson.version, pkg.version);
  assert.equal(serverJson.packages[0].registryType, "npm");
  assert.equal(serverJson.packages[0].identifier, "@vericrate/mcp");
  assert.equal(serverJson.packages[0].version, pkg.version);
  assert.equal(serverJson.packages[0].transport.type, "stdio");

  assert.ok(Array.isArray(glamaJson.maintainers) && glamaJson.maintainers.includes("kpcpark"));
  assert.match(smitheryYaml, /type:\s*stdio/);
  assert.match(smitheryYaml, /@vericrate\/mcp/);
  assert.match(smitheryYaml, /--catalog-url/);

  const dockerfile = fs.readFileSync(path.join(repoRoot, "Dockerfile"), "utf-8");
  assert.match(dockerfile, /USER node/);
  assert.match(dockerfile, /ENTRYPOINT \["node", "\/app\/packages\/mcp\/server\.mjs"\]/);
  assert.match(dockerfile, /COPY[^\n]*packages\/mcp\/catalog\.fallback\.json/);
  assert.match(dockerfile, /ENV\s+NODE_ENV=production/);
  assert.doesNotMatch(dockerfile, /VERICRATE_CATALOG_FALLBACK_PATH/);
  assert.doesNotMatch(dockerfile, /VERICRATE_CATALOG_CACHE_PATH/);

  assert.ok(typeof DEFAULT_CACHE_PATH === "string" && DEFAULT_CACHE_PATH.endsWith("catalog-cache.json"));
  assert.ok(Array.isArray(pkg.files) && pkg.files.includes("catalog.fallback.json"));
  assert.equal(DEFAULT_CATALOG_PATH, DEFAULT_FALLBACK_CATALOG_PATH);
  assert.equal(fs.existsSync(DEFAULT_CATALOG_PATH), true);
  assert.equal(fs.existsSync(DEFAULT_FALLBACK_CATALOG_PATH), true);
  const prevCatalogEnv = process.env.VERICRATE_CATALOG_PATH;
  delete process.env.VERICRATE_CATALOG_PATH;
  try {
    const defaultCatalog = loadCatalog();
    assert.equal(defaultCatalog.counts.total, fbTotalCount);
    assert.ok(defaultCatalog.counts.total >= 41);
  } finally {
    if (prevCatalogEnv !== undefined) {
      process.env.VERICRATE_CATALOG_PATH = prevCatalogEnv;
    }
  }
  assert.match(SERVER_INFO.version, /^\d+\.\d+\.\d+/);
});

test("MCP resolveCatalog enforces remote-first -> writable cache -> bundled fallback for default URL and fail-closed for custom URLs", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vericrate-mcp-fallback-"));
  const cacheFile = path.join(tmpDir, "cache.json");
  const fallbackDoc = loadCatalog(DEFAULT_FALLBACK_CATALOG_PATH);
  const fbTotalCount = fallbackDoc.counts.total;
  assert.equal(fbTotalCount, fallbackDoc.items.length);
  assert.ok(fbTotalCount >= 41);

  try {
    // 1. Default URL offline + no cache -> falls back cleanly to bundled catalog.fallback.json
    const failingFetch = async () => {
      throw new Error("simulated offline network");
    };
    const bundledRes = await resolveCatalog({
      catalogUrl: DEFAULT_CATALOG_URL,
      cachePath: cacheFile,
      fetchImpl: failingFetch,
      env: {},
    });
    assert.equal(bundledRes.source, "bundled-fallback");
    assert.equal(bundledRes.catalog.counts.total, fbTotalCount);
    assert.match(bundledRes.warning, /fallback catalog/i);

    // 2. Default URL online (auto mode without explicit URL) -> remote-first + writes cache
    const remoteCatalog = {
      ...fallbackDoc,
      generated_at: "2026-12-23T00:00:00Z",
    };
    const okFetch = async (url) => {
      assert.equal(url, DEFAULT_CATALOG_URL);
      return {
        ok: true,
        status: 200,
        async json() {
          return remoteCatalog;
        },
      };
    };
    const liveRes = await resolveCatalog({
      cachePath: cacheFile,
      fetchImpl: okFetch,
      env: {},
    });
    assert.equal(liveRes.source, "remote");
    assert.equal(liveRes.catalog.generated_at, "2026-12-23T00:00:00Z");
    assert.equal(fs.existsSync(cacheFile), true);

    // 3. Default URL offline AFTER cache populated -> prefers writable cache over bundled fallback
    const cachedRes = await resolveCatalog({
      cachePath: cacheFile,
      fetchImpl: failingFetch,
      env: {},
    });
    assert.equal(cachedRes.source, "cache");
    assert.equal(cachedRes.catalog.generated_at, "2026-12-23T00:00:00Z");

    // 4. Custom non-default URL offline + no cache + no explicit fallback -> FAIL-CLOSED
    const missingCache = path.join(tmpDir, "missing-cache.json");
    await assert.rejects(
      () =>
        resolveCatalog({
          catalogUrl: "https://custom.invalid.example/catalog.json",
          cachePath: missingCache,
          fetchImpl: failingFetch,
          env: {},
        }),
      /no valid cache exists/
    );

    // 5. Custom non-default URL offline + explicit fallbackPath -> uses explicit fallback
    const explicitFbRes = await resolveCatalog({
      catalogUrl: "https://custom.invalid.example/catalog.json",
      cachePath: missingCache,
      fallbackPath: DEFAULT_FALLBACK_CATALOG_PATH,
      fetchImpl: failingFetch,
      env: {},
    });
    assert.equal(explicitFbRes.source, "fallback");
    assert.equal(explicitFbRes.catalog.counts.total, fbTotalCount);

    // 6. parseCliArgs supports --fallback-path
    const cliOpts = parseCliArgs(["--fallback-path=/app/packages/mcp/catalog.fallback.json"]);
    assert.equal(cliOpts.fallbackPath, "/app/packages/mcp/catalog.fallback.json");

    // 7. Empty-string env vars: VERICRATE_CATALOG_FALLBACK_PATH="" disables explicit override (fail-closed on custom URL),
    //    and VERICRATE_CATALOG_CACHE_PATH="" falls back cleanly to URL-keyed default cache rather than cwd
    await assert.rejects(
      () =>
        resolveCatalog({
          catalogUrl: "https://custom.invalid.example/catalog.json",
          fetchImpl: failingFetch,
          env: {
            VERICRATE_CATALOG_FALLBACK_PATH: "",
            VERICRATE_CATALOG_CACHE_PATH: missingCache,
          },
        }),
      /no valid cache exists/
    );
    const defaultUrlCacheFile = defaultCachePathForUrl(DEFAULT_CATALOG_URL);
    const existedBefore = fs.existsSync(defaultUrlCacheFile);
    const prevBytes = existedBefore ? fs.readFileSync(defaultUrlCacheFile) : null;
    try {
      const liveWithEmptyCacheEnv = await resolveCatalog({
        fetchImpl: okFetch,
        env: { VERICRATE_CATALOG_CACHE_PATH: "" },
      });
      assert.equal(liveWithEmptyCacheEnv.source, "remote");
      assert.notEqual(liveWithEmptyCacheEnv.cachePath, process.cwd());
      assert.equal(liveWithEmptyCacheEnv.cachePath, path.resolve(defaultUrlCacheFile));
      assert.match(path.basename(liveWithEmptyCacheEnv.cachePath), /^catalog-cache-[0-9a-f]{16}\.json$/);
    } finally {
      if (existedBefore && prevBytes !== null) {
        fs.writeFileSync(defaultUrlCacheFile, prevBytes);
      } else {
        fs.rmSync(defaultUrlCacheFile, { force: true });
      }
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("MCP default cache is URL-keyed (no cross-URL cache leakage) and container ENV stays fail-closed for custom URLs", async () => {
  const fallbackDoc = loadCatalog(DEFAULT_FALLBACK_CATALOG_PATH);
  const urlA = "https://catalog-a.test.invalid/catalog.json";
  const urlANormalizedEquivalent = "https://CATALOG-A.TEST.INVALID:443/catalog.json";
  const urlB = "https://catalog-b.test.invalid/catalog.json";
  const cachePathA = defaultCachePathForUrl(urlA);
  const cachePathB = defaultCachePathForUrl(urlB);
  const cachePathDefault = defaultCachePathForUrl(DEFAULT_CATALOG_URL);

  assert.notEqual(cachePathA, cachePathB);
  assert.equal(cachePathA, defaultCachePathForUrl(urlANormalizedEquivalent));
  assert.equal(cachePathDefault, defaultCachePathForUrl(""));
  assert.equal(cachePathDefault, defaultCachePathForUrl("   "));
  assert.match(path.basename(cachePathA), /^catalog-cache-[0-9a-f]{16}\.json$/);

  const prevDefault = fs.existsSync(cachePathDefault) ? fs.readFileSync(cachePathDefault) : null;
  fs.rmSync(cachePathA, { force: true });
  fs.rmSync(cachePathB, { force: true });
  fs.rmSync(cachePathDefault, { force: true });

  const catalogA = {
    ...fallbackDoc,
    generated_at: "2026-12-23T01:02:03Z",
  };
  const failingFetch = async () => {
    throw new Error("simulated unreachable endpoint");
  };

  try {
    // 1. Populate default URL-keyed cache for URL A (no explicit --cache-path / env)
    const liveA = await resolveCatalog({
      catalogUrl: urlA,
      fetchImpl: async (url) => {
        assert.equal(url, urlA);
        return { ok: true, status: 200, async json() { return catalogA; } };
      },
      env: { NODE_ENV: "production" },
    });
    assert.equal(liveA.source, "remote");
    assert.equal(liveA.cachePath, path.resolve(cachePathA));
    assert.equal(fs.existsSync(cachePathA), true);

    // 2. Normalized-equivalent URL A hits URL A's cache when offline
    const cachedA = await resolveCatalog({
      catalogUrl: urlANormalizedEquivalent,
      fetchImpl: failingFetch,
      env: { NODE_ENV: "production" },
    });
    assert.equal(cachedA.source, "cache");
    assert.equal(cachedA.catalog.generated_at, "2026-12-23T01:02:03Z");

    // 3. Unreachable custom URL B MUST NOT read URL A's cache or bundled fallback -> FAIL-CLOSED
    await assert.rejects(
      () =>
        resolveCatalog({
          catalogUrl: urlB,
          fetchImpl: failingFetch,
          env: { NODE_ENV: "production" },
        }),
      /no valid cache exists/
    );

    // 4. Container-like ENV (NODE_ENV=production only, no baked fallback/cache env):
    //    - Default URL offline + uncached -> automatically uses bundled catalog.fallback.json
    const defaultOffline = await resolveCatalog({
      fetchImpl: failingFetch,
      env: { NODE_ENV: "production" },
    });
    assert.equal(defaultOffline.source, "bundled-fallback");
    assert.equal(defaultOffline.location, path.resolve(DEFAULT_FALLBACK_CATALOG_PATH));

    //    - Populating default URL cache still does NOT leak into unreachable custom VERICRATE_CATALOG_URL
    await resolveCatalog({
      fetchImpl: async () => ({ ok: true, status: 200, async json() { return catalogA; } }),
      env: { NODE_ENV: "production" },
    });
    assert.equal(fs.existsSync(cachePathDefault), true);
    await assert.rejects(
      () =>
        resolveCatalog({
          fetchImpl: failingFetch,
          env: {
            NODE_ENV: "production",
            VERICRATE_CATALOG_URL: urlB,
          },
        }),
      /no valid cache exists/
    );

    // 5. Real CLI stdio subprocess with container-like ENV (NODE_ENV=production, no --cache-path / fallback env):
    //    Populating URL-keyed default cache from live mock A does NOT leak into failing mock B
    const liveMockA = await startCatalogMockServer(JSON.stringify(catalogA), 200);
    const failMockB = await startCatalogMockServer("{}", 503);
    const cliCacheA = defaultCachePathForUrl(liveMockA.url);
    const cliCacheB = defaultCachePathForUrl(failMockB.url);
    try {
      const { responses } = await runStdioSession(
        [{ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "search_vericrate", arguments: { limit: 1 } } }],
        { env: { NODE_ENV: "production", VERICRATE_CATALOG_URL: liveMockA.url } }
      );
      assert.equal(responses.length, 1);
      assert.equal(fs.existsSync(cliCacheA), true);
      assert.equal(fs.existsSync(cliCacheB), false);

      await assert.rejects(
        () =>
          runStdioSession(
            [{ jsonrpc: "2.0", id: 1, method: "ping" }],
            { env: { NODE_ENV: "production", VERICRATE_CATALOG_URL: failMockB.url } }
          ),
        /no valid cache exists/
      );
    } finally {
      await liveMockA.close();
      await failMockB.close();
      fs.rmSync(cliCacheA, { force: true });
      fs.rmSync(cliCacheB, { force: true });
    }
  } finally {
    fs.rmSync(cachePathA, { force: true });
    fs.rmSync(cachePathB, { force: true });
    if (prevDefault !== null) {
      fs.writeFileSync(cachePathDefault, prevDefault);
    } else {
      fs.rmSync(cachePathDefault, { force: true });
    }
  }
});

test("MCP stdio server handles malformed, null, non-object JSON-RPC, empty queries, missing slugs, and BOM catalog", async () => {
  const fbTotalCount = loadCatalog(catalogPath).counts.total;
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vericrate-mcp-edge-"));
  const bomCatalog = path.join(tmpDir, "bom-catalog.json");
  fs.writeFileSync(bomCatalog, "\uFEFF" + fs.readFileSync(catalogPath, "utf-8"), "utf-8");

  try {
    const rawLines = [
      "{invalid json",
      "null",
      "[]",
      "123",
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "get_item_receipt", arguments: { slug: "no-such-slug" } } }),
      JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: "search_vericrate", arguments: { query: "" } } }),
      JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "search_vericrate", arguments: null } }),
    ];

    const result = await new Promise((resolve, reject) => {
      const child = spawn(process.execPath, [serverPath], {
        env: { ...process.env, VERICRATE_CATALOG_PATH: bomCatalog },
        stdio: ["pipe", "pipe", "pipe"],
      });
      let stdout = "";
      let stderr = "";
      child.stdout.on("data", (d) => (stdout += d.toString("utf-8")));
      child.stderr.on("data", (d) => (stderr += d.toString("utf-8")));
      child.on("error", reject);
      child.on("close", (code) => resolve({ code, stdout, stderr }));
      for (const line of rawLines) child.stdin.write(line + "\n");
      child.stdin.end();
    });

    assert.equal(result.code, 0, `Unexpected exit ${result.code}: ${result.stderr}`);
    assert.equal(result.stderr, "");
    const responses = result.stdout
      .trim()
      .split(/\r?\n/)
      .map((l) => JSON.parse(l));
    assert.equal(responses.length, 7);
    assert.equal(responses[0].error.code, -32700);
    assert.equal(responses[1].error.code, -32600);
    assert.equal(responses[2].error.code, -32600);
    assert.equal(responses[3].error.code, -32600);
    assert.equal(responses[4].result.isError, true);
    assert.equal(JSON.parse(responses[4].result.content[0].text).ok, false);
    assert.equal(JSON.parse(responses[5].result.content[0].text).total_matches, fbTotalCount);
    assert.equal(JSON.parse(responses[6].result.content[0].text).total_matches, fbTotalCount);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
