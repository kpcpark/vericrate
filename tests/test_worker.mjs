import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  bytesToBase64,
  bytesToHex,
  hmacSha256,
  issueLicenseToken,
  sha256Hex,
  verifyLicenseToken,
} from "../packages/worker/src/crypto.mjs";
import { derivePolarSecretKeyBytes } from "../packages/worker/src/webhooks.mjs";
import { handleRequest } from "../packages/worker/src/index.mjs";
import { buildR2BundleObject } from "../packages/worker/scripts/package-bundle.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "..");

function runCommandAsync(cmd, args, options = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { ...options, stdio: ["ignore", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d.toString("utf-8")));
    child.stderr.on("data", (d) => (stderr += d.toString("utf-8")));
    child.on("error", reject);
    child.on("close", (status) => resolve({ status, stdout, stderr }));
  });
}

async function runPythonCli(cliArgs, options = {}) {
  const candidates = [
    { cmd: "uv", base: ["run", "--no-project", "python", "-m", "vericrate_cli"] },
    { cmd: "python3", base: ["-m", "vericrate_cli"] },
    { cmd: "python", base: ["-m", "vericrate_cli"] },
  ];
  for (const c of candidates) {
    try {
      return await runCommandAsync(c.cmd, [...c.base, ...cliArgs], options);
    } catch (err) {
      if (err && err.code === "ENOENT") continue;
      throw err;
    }
  }
  throw new Error("Neither uv, python3, nor python is available on PATH");
}

function createMockKV() {
  const store = new Map();
  return {
    store,
    async get(key) {
      return store.has(key) ? store.get(key) : null;
    },
    async put(key, val) {
      store.set(key, String(val));
    },
  };
}

function createMockR2(initialObjects = {}) {
  const store = new Map(Object.entries(initialObjects));
  return {
    store,
    async get(key) {
      if (!store.has(key)) return null;
      const text = store.get(key);
      return {
        async text() {
          return text;
        },
        async json() {
          return JSON.parse(text);
        },
      };
    },
    async put(key, val) {
      store.set(key, typeof val === "string" ? val : JSON.stringify(val));
    },
  };
}

async function signPolarHeaders(rawBody, secret, { id = "msg_test_1", ts = Math.floor(Date.now() / 1000) } = {}) {
  const keyBytes = derivePolarSecretKeyBytes(secret);
  const sigBytes = await hmacSha256(keyBytes, `${id}.${ts}.${rawBody}`);
  return {
    "Content-Type": "application/json",
    "webhook-id": id,
    "webhook-timestamp": String(ts),
    "webhook-signature": `v1,${bytesToBase64(sigBytes)}`,
  };
}

async function signPaddleHeader(rawBody, secret, ts = Math.floor(Date.now() / 1000)) {
  const h1 = bytesToHex(await hmacSha256(secret, `${ts}:${rawBody}`));
  return {
    "Content-Type": "application/json",
    "Paddle-Signature": `ts=${ts};h1=${h1}`,
  };
}

async function signLemonHeader(rawBody, secret) {
  const sig = bytesToHex(await hmacSha256(secret, rawBody));
  return {
    "Content-Type": "application/json",
    "X-Signature": sig,
  };
}

function startWorkerHttpBridge(env) {
  return new Promise((resolve, reject) => {
    const srv = http.createServer(async (req, res) => {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const bodyBuf = Buffer.concat(chunks);
      const url = `http://127.0.0.1:${srv.address().port}${req.url}`;
      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (Array.isArray(v)) headers.set(k, v.join(", "));
        else if (v !== undefined) headers.set(k, v);
      }
      const webReq = new Request(url, {
        method: req.method,
        headers,
        body: req.method === "GET" || req.method === "HEAD" ? undefined : bodyBuf,
      });
      const webResp = await handleRequest(webReq, env);
      const respHeaders = {};
      webResp.headers.forEach((v, k) => {
        respHeaders[k] = v;
      });
      res.writeHead(webResp.status, respHeaders);
      const respBuf = Buffer.from(await webResp.arrayBuffer());
      res.end(respBuf);
    });
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      resolve({
        url: `http://127.0.0.1:${srv.address().port}`,
        close: () => new Promise((r) => srv.close(() => r())),
      });
    });
  });
}

function startCatalogHttpServer(catalogDoc) {
  return new Promise((resolve, reject) => {
    const srv = http.createServer((req, res) => {
      if (req.url === "/catalog.json") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(catalogDoc));
        return;
      }
      res.writeHead(404);
      res.end("Not Found");
    });
    srv.on("error", reject);
    srv.listen(0, "127.0.0.1", () => {
      resolve({
        url: `http://127.0.0.1:${srv.address().port}/catalog.json`,
        close: () => new Promise((r) => srv.close(() => r())),
      });
    });
  });
}

test("License token issuance, verification, tamper rejection, pack binding, and expiry", async () => {
  const secret = "test-signing-secret-0123456789abcdef";
  const emailHash = await sha256Hex("buyer@example.com");
  const token = await issueLicenseToken(
    {
      pack_id: "zero-error-financial-reconciler",
      order_id: "ord_123",
      provider: "polar",
      email_hash: emailHash,
      issued_at: "2026-12-22T00:00:00Z",
      exp: 2000000000,
    },
    secret
  );

  assert.ok(token.startsWith("vc1."));

  // Valid token
  const ok = await verifyLicenseToken(token, secret, {
    expectedPackId: "zero-error-financial-reconciler",
    nowSec: 1700000000,
  });
  assert.equal(ok.valid, true);
  assert.equal(ok.claims.order_id, "ord_123");
  assert.equal(ok.claims.email_hash, emailHash);

  // Wrong pack_id -> pack_mismatch
  const wrongPack = await verifyLicenseToken(token, secret, {
    expectedPackId: "other-pack-slug",
    nowSec: 1700000000,
  });
  assert.equal(wrongPack.valid, false);
  assert.equal(wrongPack.code, "pack_mismatch");

  // Expired token -> token_expired
  const expired = await verifyLicenseToken(token, secret, {
    expectedPackId: "zero-error-financial-reconciler",
    nowSec: 2000000001,
  });
  assert.equal(expired.valid, false);
  assert.equal(expired.code, "token_expired");

  // Tampered payload -> invalid_signature
  const [prefix, payloadB64, sigB64] = token.split(".");
  const tamperedPayload = payloadB64.slice(0, -1) + (payloadB64.endsWith("A") ? "B" : "A");
  const tampered = await verifyLicenseToken(`${prefix}.${tamperedPayload}.${sigB64}`, secret);
  assert.equal(tampered.valid, false);
  assert.equal(tampered.code, "invalid_signature");

  // Wrong secret -> invalid_signature
  const wrongSecret = await verifyLicenseToken(token, "completely-different-secret-987654");
  assert.equal(wrongSecret.valid, false);
  assert.equal(wrongSecret.code, "invalid_signature");
});

test("Polar.sh webhook supports both polar_whs_ and whsec_ secrets, rejects bad signatures and replay attacks", async () => {
  const signingSecret = "test-signing-secret-0123456789abcdef";
  const polarSecret = "polar_whs_super_secret_key_for_polar_test";
  const whsecSecret = "whsec_" + Buffer.from("standard-webhooks-raw-key-32bytes").toString("base64");

  const payload = JSON.stringify({
    type: "order.paid",
    data: {
      id: "ord_polar_001",
      paid: true,
      customer: { email: "Buyer@Example.com" },
      metadata: { pack_id: "zero-error-financial-reconciler" },
    },
  });

  // 1. Valid polar_whs_ webhook -> issues token + idempotent retry returns identical token
  const kv = createMockKV();
  const env = {
    LICENSE_SIGNING_SECRET: signingSecret,
    POLAR_WEBHOOK_SECRET: polarSecret,
    LICENSES: kv,
  };
  const headers1 = await signPolarHeaders(payload, polarSecret, { id: "msg_1" });
  const resp1 = await handleRequest(
    new Request("https://gate.example/webhooks/mor", { method: "POST", headers: headers1, body: payload }),
    env
  );
  assert.equal(resp1.status, 200);
  const body1 = await resp1.json();
  assert.equal(body1.ok, true);
  assert.equal(body1.idempotent, false);
  assert.ok(body1.license_token.startsWith("vc1."));

  // Verify KV stores zero plaintext email and zero raw token
  const storedOrder = kv.store.get("order:polar:ord_polar_001");
  assert.ok(storedOrder);
  assert.equal(storedOrder.includes("Buyer@Example.com"), false);
  assert.equal(storedOrder.includes(body1.license_token), false);

  // Retry exact same order -> idempotent: true + identical license_token
  const headersRetry = await signPolarHeaders(payload, polarSecret, { id: "msg_1_retry" });
  const respRetry = await handleRequest(
    new Request("https://gate.example/webhooks/mor", { method: "POST", headers: headersRetry, body: payload }),
    env
  );
  assert.equal(respRetry.status, 200);
  const bodyRetry = await respRetry.json();
  assert.equal(bodyRetry.idempotent, true);
  assert.equal(bodyRetry.license_token, body1.license_token);

  // 2. Valid whsec_ Standard Webhooks secret
  const envWhsec = {
    LICENSE_SIGNING_SECRET: signingSecret,
    POLAR_WEBHOOK_SECRET: whsecSecret,
    LICENSES: createMockKV(),
  };
  const headersWhsec = await signPolarHeaders(payload, whsecSecret, { id: "msg_whsec" });
  const respWhsec = await handleRequest(
    new Request("https://gate.example/webhooks/mor/polar", { method: "POST", headers: headersWhsec, body: payload }),
    envWhsec
  );
  assert.equal(respWhsec.status, 200);

  // 3. Tampered body -> HTTP 401
  const respTampered = await handleRequest(
    new Request("https://gate.example/webhooks/mor", {
      method: "POST",
      headers: headers1,
      body: payload.replace("ord_polar_001", "ord_polar_999"),
    }),
    env
  );
  assert.equal(respTampered.status, 401);

  // 4. Stale timestamp (> 300s old) -> HTTP 401 replay rejection
  const staleHeaders = await signPolarHeaders(payload, polarSecret, {
    id: "msg_stale",
    ts: Math.floor(Date.now() / 1000) - 600,
  });
  const respStale = await handleRequest(
    new Request("https://gate.example/webhooks/mor", { method: "POST", headers: staleHeaders, body: payload }),
    env
  );
  assert.equal(respStale.status, 401);
});

test("Paddle Billing and Lemon Squeezy fallback webhook adapters verify signatures and issue tokens", async () => {
  const signingSecret = "test-signing-secret-0123456789abcdef";
  const paddleSecret = "pdl_ntfset_test_secret_12345";
  const lemonSecret = "ls_whsec_test_secret_67890";

  // Paddle transaction.completed
  const paddleBody = JSON.stringify({
    event_type: "transaction.completed",
    data: {
      id: "txn_paddle_42",
      custom_data: { pack_id: "contract-clause-risk-auditor", customer_email: "legal@corp.example" },
    },
  });
  const paddleHeaders = await signPaddleHeader(paddleBody, paddleSecret);
  const paddleResp = await handleRequest(
    new Request("https://gate.example/webhooks/mor", { method: "POST", headers: paddleHeaders, body: paddleBody }),
    { LICENSE_SIGNING_SECRET: signingSecret, PADDLE_WEBHOOK_SECRET: paddleSecret, LICENSES: createMockKV() }
  );
  assert.equal(paddleResp.status, 200);
  const paddleJson = await paddleResp.json();
  assert.equal(paddleJson.provider, "paddle");
  assert.equal(paddleJson.pack_id, "contract-clause-risk-auditor");
  assert.ok(paddleJson.license_token.startsWith("vc1."));

  // Lemon Squeezy order_created
  const lemonBody = JSON.stringify({
    meta: { event_name: "order_created", custom_data: { pack_id: "b2b-vendor-security-triage" } },
    data: { id: "ord_ls_77", attributes: { status: "paid", user_email: "sec@corp.example" } },
  });
  const lemonHeaders = await signLemonHeader(lemonBody, lemonSecret);
  const lemonResp = await handleRequest(
    new Request("https://gate.example/webhooks/mor", { method: "POST", headers: lemonHeaders, body: lemonBody }),
    { LICENSE_SIGNING_SECRET: signingSecret, LEMONSQUEEZY_WEBHOOK_SECRET: lemonSecret, LICENSES: createMockKV() }
  );
  assert.equal(lemonResp.status, 200);
  const lemonJson = await lemonResp.json();
  assert.equal(lemonJson.provider, "lemonsqueezy");
  assert.equal(lemonJson.pack_id, "b2b-vendor-security-triage");
  assert.ok(lemonJson.license_token.startsWith("vc1."));
});

test("Worker falls back cleanly to KV bundle storage when R2 is unbound (zero-card $0/mo tier)", async () => {
  const signingSecret = "kv-fallback-signing-secret-0123456789";
  const srcPackDir = path.join(repoRoot, "packs", "zero-error-financial-reconciler");
  const bundleObj = buildR2BundleObject(srcPackDir);
  const kv = createMockKV();
  await kv.put("bundle:zero-error-financial-reconciler:latest", JSON.stringify(bundleObj));

  const token = await issueLicenseToken(
    {
      pack_id: "zero-error-financial-reconciler",
      order_id: "ord_kv_test_1",
      provider: "polar",
      email_hash: await sha256Hex("kv-buyer@example.com"),
      issued_at: "2026-12-22T00:00:00Z",
    },
    signingSecret
  );

  const resp = await handleRequest(
    new Request("https://gate.example/api/v1/packs/zero-error-financial-reconciler/bundle", {
      method: "GET",
      headers: { Authorization: `Bearer ${token}` },
    }),
    { LICENSE_SIGNING_SECRET: signingSecret, LICENSES: kv }
  );
  assert.equal(resp.status, 200);
  const data = await resp.json();
  assert.equal(data.ok, true);
  assert.equal(data.storage, "kv");
  assert.equal(data.bundle_sha256, bundleObj.bundle_sha256);
  assert.ok(data.files["SKILL.md"]);
});

test("End-to-end Polar webhook -> Worker R2 License Gate -> Python CLI `vericrate add --license-token` -> refund revocation", async () => {
  const signingSecret = "e2e-signing-secret-0123456789abcdef";
  const polarSecret = "polar_whs_e2e_secret_987654321";

  // Build an R2 bundle from a real pack (zero-error-financial-reconciler), packaged as a gated variant
  const srcPackDir = path.join(repoRoot, "packs", "zero-error-financial-reconciler");
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "vericrate-e2e-gate-"));
  const gatedPackDir = path.join(tmpDir, "pro-financial-reconciler");
  fs.cpSync(srcPackDir, gatedPackDir, { recursive: true });

  // Update manifest id/pricing/gated and re-seal exact bundle_sha256 using Python CLI
  const mPath = path.join(gatedPackDir, "vericrate.json");
  const m = JSON.parse(fs.readFileSync(mPath, "utf-8"));
  m.id = "pro-financial-reconciler";
  m.payload.gated = true;
  m.pricing = { mode: "mor-paid", price_usd: 49, checkout_url: "https://polar.sh/vericrate/pro-financial-reconciler" };
  fs.writeFileSync(mPath, JSON.stringify(m, null, 2) + "\n", "utf-8");

  const pyEnv = {
    ...process.env,
    PYTHONPATH: path.join(repoRoot, "packages", "cli"),
    PYTHONIOENCODING: "utf-8",
  };
  const checkRes = await runPythonCli(["check", "pack", gatedPackDir, "--update-hash"], {
    env: pyEnv,
  });
  assert.equal(checkRes.status, 0, checkRes.stderr || checkRes.stdout);

  const sealedManifest = JSON.parse(fs.readFileSync(mPath, "utf-8"));
  const r2Bundle = buildR2BundleObject(gatedPackDir);
  assert.equal(r2Bundle.bundle_sha256, sealedManifest.bundle_sha256);

  const kv = createMockKV();
  const r2 = createMockR2({
    "packs/pro-financial-reconciler/latest.json": JSON.stringify(r2Bundle),
  });
  const env = {
    LICENSE_SIGNING_SECRET: signingSecret,
    POLAR_WEBHOOK_SECRET: polarSecret,
    LICENSES: kv,
    PACK_BUNDLES: r2,
  };

  const gateServer = await startWorkerHttpBridge(env);
  const catalogServer = await startCatalogHttpServer({
    schema_version: "1.0",
    generated_at: "2026-12-22T00:00:00Z",
    engine_version: "vericrate-cli/0.2.0",
    base_url: "https://vericrate.pages.dev",
    gate_url: gateServer.url,
    counts: { total: 1, registry: 0, library: 1, formal_spec: 0, enterprise_sop: 1, technical_verification: 0 },
    items: [sealedManifest],
  });

  try {
    // 1. Simulate signed Polar.sh order.paid webhook
    const paidPayload = JSON.stringify({
      type: "order.paid",
      data: {
        id: "ord_e2e_1001",
        paid: true,
        customer: { email: "cfo@enterprise.example" },
        metadata: { pack_id: "pro-financial-reconciler" },
      },
    });
    const paidHeaders = await signPolarHeaders(paidPayload, polarSecret, { id: "msg_e2e_paid" });
    const whResp = await fetch(`${gateServer.url}/webhooks/mor`, {
      method: "POST",
      headers: paidHeaders,
      body: paidPayload,
    });
    assert.equal(whResp.status, 200);
    const whJson = await whResp.json();
    const token = whJson.license_token;
    assert.ok(token.startsWith("vc1."));

    // 2. Verify read-only /api/v1/license/verify endpoint
    const verifyResp = await fetch(`${gateServer.url}/api/v1/license/verify?pack=pro-financial-reconciler`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(verifyResp.status, 200);
    const verifyJson = await verifyResp.json();
    assert.equal(verifyJson.valid, true);
    assert.equal(verifyJson.revoked, false);

    // 3. Also test POST /api/v1/bundle endpoint
    const postBundleResp = await fetch(`${gateServer.url}/api/v1/bundle`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${token}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ slug: "pro-financial-reconciler" }),
    });
    assert.equal(postBundleResp.status, 200);
    const postBundleJson = await postBundleResp.json();
    assert.equal(postBundleJson.bundle_sha256, sealedManifest.bundle_sha256);

    // 4. Run ACTUAL Python CLI `vericrate add` against live local catalog + Worker License Gate
    const userProject = path.join(tmpDir, "user-project");
    fs.mkdirSync(userProject);
    const cliRun = await runPythonCli(
      [
        "add",
        "pro-financial-reconciler",
        "--target",
        "claude",
        "--dest",
        userProject,
        "--catalog-url",
        catalogServer.url,
        "--gate-url",
        gateServer.url,
        "--license-token",
        token,
        "--json",
      ],
      { env: pyEnv, cwd: userProject }
    );
    assert.equal(cliRun.status, 0, cliRun.stderr || cliRun.stdout);
    const cliOut = JSON.parse(cliRun.stdout);
    assert.equal(cliOut.ok, true);
    assert.equal(cliOut.source, "remote-gated");
    assert.equal(cliOut.bundle_sha256, sealedManifest.bundle_sha256);
    assert.equal(
      fs.existsSync(path.join(userProject, ".claude", "skills", "pro-financial-reconciler", "SKILL.md")),
      true
    );
    assert.equal(
      fs.existsSync(
        path.join(userProject, ".claude", "skills", "pro-financial-reconciler", "examples", "pass_ledger.json")
      ),
      true
    );

    // 5. Simulate signed Polar.sh order.refunded webhook -> revokes license immediately
    const refundPayload = JSON.stringify({
      type: "order.refunded",
      data: {
        id: "ord_e2e_1001",
        metadata: { pack_id: "pro-financial-reconciler" },
      },
    });
    const refundHeaders = await signPolarHeaders(refundPayload, polarSecret, { id: "msg_e2e_refund" });
    const refundResp = await fetch(`${gateServer.url}/webhooks/mor`, {
      method: "POST",
      headers: refundHeaders,
      body: refundPayload,
    });
    assert.equal(refundResp.status, 200);
    const refundJson = await refundResp.json();
    assert.equal(refundJson.revoked, true);

    // 6. Verify /api/v1/license/verify now returns HTTP 403 license_revoked
    const postRevokeVerify = await fetch(`${gateServer.url}/api/v1/license/verify`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(postRevokeVerify.status, 403);
    const postRevokeJson = await postRevokeVerify.json();
    assert.equal(postRevokeJson.code, "license_revoked");

    // 7. Python CLI `vericrate add` with revoked token MUST FAIL-CLOSED with non-zero exit
    const revokedDest = path.join(tmpDir, "revoked-project");
    fs.mkdirSync(revokedDest);
    const cliRevoked = await runPythonCli(
      [
        "add",
        "pro-financial-reconciler",
        "--target",
        "claude",
        "--dest",
        revokedDest,
        "--catalog-url",
        catalogServer.url,
        "--gate-url",
        gateServer.url,
        "--license-token",
        token,
        "--json",
      ],
      { env: pyEnv, cwd: revokedDest }
    );
    assert.notEqual(cliRevoked.status, 0);
    assert.match(cliRevoked.stdout + cliRevoked.stderr, /403|revoked/i);
    assert.equal(fs.readdirSync(revokedDest).length, 0);
  } finally {
    await gateServer.close();
    await catalogServer.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
