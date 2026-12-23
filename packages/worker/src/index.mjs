/**
 * VeriCrate Phase 1B Non-Custodial MoR Payment & License Gate Worker.
 *
 * Fixed Cost: $0/month (Cloudflare Workers Free Tier + R2 Free Tier + optional KV Free Tier).
 *
 * Routes:
 *   GET  /health                       — Liveness & binding status
 *   POST /webhooks/mor                 — MoR webhook receiver (auto-detects Polar / Paddle / Lemon Squeezy)
 *   POST /webhooks/mor/:provider       — Explicit MoR provider webhook receiver
 *   GET  /api/v1/license/verify        — Read-only license token verification
 *   GET  /api/v1/packs/:slug/bundle    — Authenticated gated bundle download from R2
 *   POST /api/v1/bundle                — Authenticated gated bundle download (JSON body `{ slug, version? }`)
 *   POST /api/v1/admin/issue-token     — Optional admin-authenticated token issuance (requires ADMIN_API_KEY)
 */

import {
  SHA256_REGEX,
  SLUG_REGEX,
  issueLicenseToken,
  sha256Hex,
  timingSafeEqual,
  verifyLicenseToken,
} from "./crypto.mjs";
import { detectProvider, normalizeMorEvent, verifyMorWebhook } from "./webhooks.mjs";

export const WORKER_VERSION = "0.2.3";

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type, X-Admin-Key",
};

function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body, null, 2) + "\n", {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...CORS_HEADERS,
      ...extraHeaders,
    },
  });
}

function extractBearerToken(request) {
  const auth = request.headers.get("Authorization") || "";
  if (!auth.toLowerCase().startsWith("bearer ")) return null;
  const token = auth.slice(7).trim();
  return token || null;
}

async function isOrderRevoked(env, orderId) {
  if (!env.LICENSES || typeof env.LICENSES.get !== "function") {
    return false;
  }
  const flag = await env.LICENSES.get(`revoked:${orderId}`);
  return Boolean(flag);
}

async function handleMorWebhook(request, env, explicitProvider) {
  const rawBody = await request.text();
  if (!rawBody) {
    return jsonResponse({ ok: false, error: "Empty webhook body" }, 400);
  }

  const provider = detectProvider(explicitProvider, request.headers, env.MOR_PROVIDER || "polar");
  const verification = await verifyMorWebhook(provider, rawBody, request.headers, env);
  if (!verification.valid) {
    const status = verification.error?.includes("not configured") ? 500 : 401;
    return jsonResponse({ ok: false, provider, error: verification.error }, status);
  }

  let parsedBody;
  try {
    parsedBody = JSON.parse(rawBody);
  } catch {
    return jsonResponse({ ok: false, error: "Webhook body is not valid JSON" }, 400);
  }

  let event;
  try {
    event = normalizeMorEvent(provider, parsedBody);
  } catch (err) {
    return jsonResponse({ ok: false, error: err.message }, 400);
  }

  if (event.action === "ignore") {
    return jsonResponse({
      ok: true,
      ignored: true,
      provider,
      event_type: event.event_type,
    });
  }

  if (!event.order_id) {
    return jsonResponse({ ok: false, error: "Webhook payload missing order identifier" }, 400);
  }

  const kv = env.LICENSES && typeof env.LICENSES.get === "function" ? env.LICENSES : null;
  const orderKey = `order:${provider}:${event.order_id}`;

  if (event.action === "revoke") {
    const revokedAt = new Date().toISOString();
    if (kv) {
      await kv.put(
        `revoked:${event.order_id}`,
        JSON.stringify({
          order_id: event.order_id,
          provider,
          pack_id: event.pack_id,
          revoked_at: revokedAt,
          event_type: event.event_type,
        })
      );
      const existingRaw = await kv.get(orderKey);
      if (existingRaw) {
        try {
          const rec = JSON.parse(existingRaw);
          rec.status = "revoked";
          rec.revoked_at = revokedAt;
          await kv.put(orderKey, JSON.stringify(rec));
        } catch {
          // Keep revocation key authoritative
        }
      }
    }
    return jsonResponse({
      ok: true,
      action: "revoke",
      provider,
      order_id: event.order_id,
      pack_id: event.pack_id,
      revoked: true,
      revoked_at: revokedAt,
    });
  }

  // action === "issue"
  if (!event.pack_id) {
    return jsonResponse(
      { ok: false, error: "Webhook payload missing valid pack_id metadata slug" },
      400
    );
  }
  if (!env.LICENSE_SIGNING_SECRET) {
    return jsonResponse({ ok: false, error: "LICENSE_SIGNING_SECRET is not configured" }, 500);
  }

  const emailNormalized = (event.customer_email || `anonymous:${event.order_id}`).trim().toLowerCase();
  const emailHash = await sha256Hex(emailNormalized);
  const issuer = env.TOKEN_ISSUER || "vericrate-gate";

  // Idempotent order lookup: re-derive identical signed token without storing token plaintext in KV
  if (kv) {
    const existingRaw = await kv.get(orderKey);
    if (existingRaw) {
      try {
        const existing = JSON.parse(existingRaw);
        const token = await issueLicenseToken(
          {
            iss: issuer,
            pack_id: existing.pack_id,
            order_id: existing.order_id,
            provider: existing.provider,
            email_hash: existing.email_hash,
            issued_at: existing.issued_at,
            exp: existing.exp ?? null,
          },
          env.LICENSE_SIGNING_SECRET
        );
        return jsonResponse({
          ok: true,
          idempotent: true,
          action: "issue",
          provider: existing.provider,
          pack_id: existing.pack_id,
          order_id: existing.order_id,
          issued_at: existing.issued_at,
          license_token: token,
        });
      } catch {
        // Fall through to fresh issuance if stored metadata was corrupted
      }
    }
  }

  const issuedAt = new Date().toISOString();
  const token = await issueLicenseToken(
    {
      iss: issuer,
      pack_id: event.pack_id,
      order_id: event.order_id,
      provider,
      email_hash: emailHash,
      issued_at: issuedAt,
      exp: null,
    },
    env.LICENSE_SIGNING_SECRET
  );
  const tokenFingerprint = (await sha256Hex(token)).slice(0, 16);

  if (kv) {
    // Store non-PII metadata only (zero plaintext email, zero raw secret token)
    await kv.put(
      orderKey,
      JSON.stringify({
        order_id: event.order_id,
        provider,
        pack_id: event.pack_id,
        email_hash: emailHash,
        issued_at: issuedAt,
        exp: null,
        status: "active",
        token_fingerprint: tokenFingerprint,
      })
    );
  }

  return jsonResponse({
    ok: true,
    idempotent: false,
    action: "issue",
    provider,
    pack_id: event.pack_id,
    order_id: event.order_id,
    issued_at: issuedAt,
    token_fingerprint: tokenFingerprint,
    license_token: token,
  });
}

async function handleLicenseVerify(request, env, url) {
  const token = extractBearerToken(request);
  const expectedPackId = url.searchParams.get("pack") || undefined;
  const res = await verifyLicenseToken(token, env.LICENSE_SIGNING_SECRET, { expectedPackId });
  if (!res.valid) {
    const status = res.code === "server_misconfigured" ? 500 : res.code === "pack_mismatch" ? 403 : 401;
    return jsonResponse({ ok: false, valid: false, code: res.code, error: res.error }, status);
  }

  if (await isOrderRevoked(env, res.claims.order_id)) {
    return jsonResponse(
      {
        ok: false,
        valid: false,
        code: "license_revoked",
        error: "License has been revoked (refund or chargeback recorded)",
      },
      403
    );
  }

  return jsonResponse({
    ok: true,
    valid: true,
    pack_id: res.claims.pack_id,
    order_id: res.claims.order_id,
    provider: res.claims.provider,
    issued_at: res.claims.issued_at,
    exp: res.claims.exp ?? null,
    revoked: false,
    token_fingerprint: res.token_fingerprint,
  });
}

async function handleBundleDelivery(request, env, slug, version) {
  if (!SLUG_REGEX.test(slug)) {
    return jsonResponse({ ok: false, error: `Invalid pack slug: ${slug}` }, 400);
  }
  if (version && !/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?$/.test(version)) {
    return jsonResponse({ ok: false, error: `Invalid pack version: ${version}` }, 400);
  }

  const token = extractBearerToken(request);
  const verified = await verifyLicenseToken(token, env.LICENSE_SIGNING_SECRET, {
    expectedPackId: slug,
  });
  if (!verified.valid) {
    const status =
      verified.code === "server_misconfigured" ? 500 : verified.code === "pack_mismatch" ? 403 : 401;
    return jsonResponse(
      { ok: false, code: verified.code, error: verified.error },
      status
    );
  }

  if (await isOrderRevoked(env, verified.claims.order_id)) {
    return jsonResponse(
      {
        ok: false,
        code: "license_revoked",
        error: "License has been revoked (refund or chargeback recorded)",
      },
      403
    );
  }

  const lookupKeys = version
    ? [
        { r2Key: `packs/${slug}/${version}.json`, kvKey: `bundle:${slug}:${version}`, fromLatest: false },
        { r2Key: `packs/${slug}/latest.json`, kvKey: `bundle:${slug}:latest`, fromLatest: true },
      ]
    : [{ r2Key: `packs/${slug}/latest.json`, kvKey: `bundle:${slug}:latest`, fromLatest: true }];

  let bundle = null;
  let storageBackend = null;
  let matchedFromLatest = false;

  for (const target of lookupKeys) {
    if (!bundle && env.PACK_BUNDLES && typeof env.PACK_BUNDLES.get === "function") {
      const obj = await env.PACK_BUNDLES.get(target.r2Key);
      if (obj) {
        try {
          bundle = typeof obj.json === "function" ? await obj.json() : JSON.parse(await obj.text());
          storageBackend = "r2";
          matchedFromLatest = target.fromLatest;
        } catch {
          return jsonResponse({ ok: false, error: "Stored R2 bundle object is corrupted" }, 500);
        }
      }
    }

    if (!bundle && env.LICENSES && typeof env.LICENSES.get === "function") {
      const rawKv = await env.LICENSES.get(target.kvKey);
      if (rawKv) {
        try {
          bundle = JSON.parse(rawKv);
          storageBackend = "kv";
          matchedFromLatest = target.fromLatest;
        } catch {
          return jsonResponse({ ok: false, error: "Stored KV bundle object is corrupted" }, 500);
        }
      }
    }

    if (bundle) break;
  }

  const primaryR2Key = version ? `packs/${slug}/${version}.json` : `packs/${slug}/latest.json`;

  if (!bundle) {
    if (!env.PACK_BUNDLES && !env.LICENSES) {
      return jsonResponse(
        { ok: false, error: "Neither PACK_BUNDLES (R2) nor LICENSES (KV) storage binding is configured" },
        500
      );
    }
    return jsonResponse(
      { ok: false, error: `Private bundle not found for '${slug}' (${primaryR2Key})` },
      404
    );
  }

  if (
    !bundle ||
    typeof bundle !== "object" ||
    typeof bundle.version !== "string" ||
    !/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?$/.test(bundle.version) ||
    !SHA256_REGEX.test(String(bundle.bundle_sha256 || "")) ||
    !bundle.files ||
    typeof bundle.files !== "object"
  ) {
    return jsonResponse(
      { ok: false, error: "Stored bundle failed integrity metadata checks" },
      500
    );
  }

  if (version && bundle.version !== version) {
    const status = matchedFromLatest ? 404 : 500;
    return jsonResponse(
      { ok: false, error: `Private bundle version '${version}' not found for '${slug}'` },
      status
    );
  }

  return jsonResponse(
    {
      ok: true,
      pack_id: slug,
      version: bundle.version,
      bundle_sha256: bundle.bundle_sha256,
      storage: storageBackend,
      license: {
        order_id: verified.claims.order_id,
        provider: verified.claims.provider,
        issued_at: verified.claims.issued_at,
      },
      files: bundle.files,
    },
    200,
    {
      "X-VeriCrate-Bundle-SHA256": bundle.bundle_sha256,
      "X-VeriCrate-Pack-Version": bundle.version,
    }
  );
}

async function handleAdminIssueToken(request, env) {
  if (!env.ADMIN_API_KEY || typeof env.ADMIN_API_KEY !== "string" || env.ADMIN_API_KEY.length < 16) {
    return jsonResponse({ ok: false, error: "Admin issuance endpoint is disabled" }, 403);
  }
  const providedKey = request.headers.get("X-Admin-Key") || "";
  if (!timingSafeEqual(providedKey, env.ADMIN_API_KEY)) {
    return jsonResponse({ ok: false, error: "Invalid admin key" }, 401);
  }
  if (!env.LICENSE_SIGNING_SECRET) {
    return jsonResponse({ ok: false, error: "LICENSE_SIGNING_SECRET is not configured" }, 500);
  }

  let body;
  try {
    body = await request.json();
  } catch {
    return jsonResponse({ ok: false, error: "Request body must be valid JSON" }, 400);
  }

  const emailHash = body.email_hash || (await sha256Hex(String(body.email || "admin@vericrate.dev").trim().toLowerCase()));
  const issuedAt = new Date().toISOString();
  try {
    const token = await issueLicenseToken(
      {
        iss: env.TOKEN_ISSUER || "vericrate-gate",
        pack_id: body.pack_id,
        order_id: body.order_id || `manual-${Date.now()}`,
        provider: "manual",
        email_hash: emailHash,
        issued_at: issuedAt,
        exp: body.exp ?? null,
      },
      env.LICENSE_SIGNING_SECRET
    );
    return jsonResponse({
      ok: true,
      pack_id: body.pack_id,
      order_id: body.order_id,
      issued_at: issuedAt,
      license_token: token,
    });
  } catch (err) {
    return jsonResponse({ ok: false, error: err.message }, 400);
  }
}

export async function handleRequest(request, env = {}) {
  const url = new URL(request.url);
  const path = url.pathname.replace(/\/+$/, "") || "/";

  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  if (request.method === "GET" && (path === "/health" || path === "/")) {
    return jsonResponse({
      ok: true,
      service: "vericrate-gate",
      version: WORKER_VERSION,
      catalog_base_url: env.CATALOG_BASE_URL || "https://vericrate.pages.dev",
      mor_provider: env.MOR_PROVIDER || "polar",
      r2_bound: Boolean(env.PACK_BUNDLES),
      kv_bound: Boolean(env.LICENSES),
      signing_configured: Boolean(env.LICENSE_SIGNING_SECRET),
    });
  }

  if (request.method === "POST" && path === "/webhooks/mor") {
    return handleMorWebhook(request, env, null);
  }

  const morProviderMatch = path.match(/^\/webhooks\/mor\/(polar|lemonsqueezy|paddle)$/);
  if (request.method === "POST" && morProviderMatch) {
    return handleMorWebhook(request, env, morProviderMatch[1]);
  }

  if (request.method === "GET" && path === "/api/v1/license/verify") {
    return handleLicenseVerify(request, env, url);
  }

  const packBundleMatch = path.match(/^\/api\/v1\/packs\/([a-z0-9-]+)\/bundle$/);
  if (request.method === "GET" && packBundleMatch) {
    return handleBundleDelivery(request, env, packBundleMatch[1], url.searchParams.get("version"));
  }

  if (request.method === "POST" && path === "/api/v1/bundle") {
    let body;
    try {
      body = await request.json();
    } catch {
      return jsonResponse({ ok: false, error: "Request body must be JSON with 'slug'" }, 400);
    }
    const slug = String(body?.slug || body?.pack_id || "").trim();
    const version = body?.version ? String(body.version).trim() : null;
    return handleBundleDelivery(request, env, slug, version);
  }

  if (request.method === "POST" && path === "/api/v1/admin/issue-token") {
    return handleAdminIssueToken(request, env);
  }

  return jsonResponse({ ok: false, error: `Not found: ${request.method} ${path}` }, 404);
}

export default {
  async fetch(request, env) {
    return handleRequest(request, env);
  },
};
