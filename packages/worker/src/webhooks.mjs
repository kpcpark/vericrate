/**
 * MoR-agnostic webhook cryptographic signature verification & event normalization.
 *
 * Primary adapter:  Polar.sh (Standard Webhooks — `webhook-id`, `webhook-timestamp`, `webhook-signature`)
 * Fallback adapters: Paddle Billing (`Paddle-Signature`), Lemon Squeezy (`X-Signature`)
 */

import {
  SLUG_REGEX,
  base64ToBytes,
  bytesToBase64,
  bytesToHex,
  hexToBytes,
  hmacSha256,
  timingSafeEqual,
} from "./crypto.mjs";

const encoder = new TextEncoder();

function getHeader(headers, name) {
  if (!headers) return "";
  if (typeof headers.get === "function") {
    return headers.get(name) || headers.get(name.toLowerCase()) || "";
  }
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) {
      return String(v ?? "");
    }
  }
  return "";
}

/**
 * Derive HMAC key bytes for Polar / Standard Webhooks secrets:
 * - `whsec_<base64>` -> Standard Webhooks spec (strip prefix, base64-decode key bytes)
 * - `polar_whs_...` or bare string -> Polar SDK convention (UTF-8 literal secret bytes)
 */
export function derivePolarSecretKeyBytes(secret) {
  const trimmed = String(secret || "").trim();
  if (trimmed.startsWith("whsec_")) {
    return base64ToBytes(trimmed.slice("whsec_".length));
  }
  return encoder.encode(trimmed);
}

/**
 * Verify Polar.sh / Standard Webhooks HMAC-SHA256 signature with replay-window check.
 */
export async function verifyPolarWebhook(rawBody, headers, secret, options = {}) {
  if (!secret || typeof secret !== "string") {
    return { valid: false, error: "POLAR_WEBHOOK_SECRET is not configured" };
  }
  const webhookId = getHeader(headers, "webhook-id").trim();
  const webhookTimestamp = getHeader(headers, "webhook-timestamp").trim();
  const webhookSignature = getHeader(headers, "webhook-signature").trim();

  if (!webhookId || !webhookTimestamp || !webhookSignature) {
    return {
      valid: false,
      error: "Missing Standard Webhooks headers (webhook-id, webhook-timestamp, webhook-signature)",
    };
  }

  const ts = Number(webhookTimestamp);
  if (!Number.isInteger(ts) || ts <= 0) {
    return { valid: false, error: "Invalid webhook-timestamp header" };
  }
  const nowSec = typeof options.nowSec === "number" ? options.nowSec : Math.floor(Date.now() / 1000);
  const toleranceSec = typeof options.toleranceSec === "number" ? options.toleranceSec : 300;
  if (Math.abs(nowSec - ts) > toleranceSec) {
    return { valid: false, error: "Webhook timestamp outside allowed replay window" };
  }

  let keyBytes;
  try {
    keyBytes = derivePolarSecretKeyBytes(secret);
  } catch {
    return { valid: false, error: "Malformed webhook secret encoding" };
  }

  const signedContent = `${webhookId}.${webhookTimestamp}.${rawBody}`;
  const expectedSigBytes = await hmacSha256(keyBytes, signedContent);
  const expectedB64 = bytesToBase64(expectedSigBytes);

  const candidates = webhookSignature.split(/\s+/).filter(Boolean);
  for (const entry of candidates) {
    const commaIdx = entry.indexOf(",");
    if (commaIdx <= 0) continue;
    const version = entry.slice(0, commaIdx);
    const sigValue = entry.slice(commaIdx + 1);
    if (version !== "v1" || !sigValue) continue;
    if (timingSafeEqual(sigValue, expectedB64)) {
      return { valid: true, webhook_id: webhookId, timestamp: ts };
    }
  }

  return { valid: false, error: "Polar webhook signature verification failed" };
}

/**
 * Verify Lemon Squeezy `X-Signature` (hex HMAC-SHA256 over raw body).
 */
export async function verifyLemonSqueezyWebhook(rawBody, headers, secret) {
  if (!secret || typeof secret !== "string") {
    return { valid: false, error: "LEMONSQUEEZY_WEBHOOK_SECRET is not configured" };
  }
  const providedHex = getHeader(headers, "x-signature").trim().toLowerCase();
  const providedBytes = hexToBytes(providedHex);
  if (!providedBytes || providedBytes.length !== 32) {
    return { valid: false, error: "Missing or malformed X-Signature header" };
  }
  const expectedBytes = await hmacSha256(secret, rawBody);
  if (!timingSafeEqual(providedBytes, expectedBytes)) {
    return { valid: false, error: "Lemon Squeezy webhook signature verification failed" };
  }
  return { valid: true };
}

/**
 * Verify Paddle Billing `Paddle-Signature` (`ts=<unix>;h1=<hex_hmac_sha256>`).
 */
export async function verifyPaddleWebhook(rawBody, headers, secret, options = {}) {
  if (!secret || typeof secret !== "string") {
    return { valid: false, error: "PADDLE_WEBHOOK_SECRET is not configured" };
  }
  const sigHeader = getHeader(headers, "paddle-signature").trim();
  if (!sigHeader) {
    return { valid: false, error: "Missing Paddle-Signature header" };
  }

  let tsStr = "";
  const h1List = [];
  for (const part of sigHeader.split(";")) {
    const [k, v] = part.split("=", 2).map((s) => (s || "").trim());
    if (k === "ts") tsStr = v;
    if (k === "h1" && v) h1List.push(v.toLowerCase());
  }

  const ts = Number(tsStr);
  if (!Number.isInteger(ts) || ts <= 0 || h1List.length === 0) {
    return { valid: false, error: "Malformed Paddle-Signature header" };
  }

  const nowSec = typeof options.nowSec === "number" ? options.nowSec : Math.floor(Date.now() / 1000);
  const toleranceSec = typeof options.toleranceSec === "number" ? options.toleranceSec : 300;
  if (Math.abs(nowSec - ts) > toleranceSec) {
    return { valid: false, error: "Paddle webhook timestamp outside allowed replay window" };
  }

  const expectedHex = bytesToHex(await hmacSha256(secret, `${tsStr}:${rawBody}`));
  for (const candidate of h1List) {
    if (timingSafeEqual(candidate, expectedHex)) {
      return { valid: true, timestamp: ts };
    }
  }
  return { valid: false, error: "Paddle webhook signature verification failed" };
}

export function detectProvider(explicitProvider, headers, defaultProvider = "polar") {
  if (explicitProvider) {
    return explicitProvider.toLowerCase();
  }
  if (getHeader(headers, "webhook-signature")) return "polar";
  if (getHeader(headers, "paddle-signature")) return "paddle";
  if (getHeader(headers, "x-signature")) return "lemonsqueezy";
  return String(defaultProvider || "polar").toLowerCase();
}

export async function verifyMorWebhook(provider, rawBody, headers, env, options = {}) {
  if (provider === "polar") {
    return verifyPolarWebhook(rawBody, headers, env.POLAR_WEBHOOK_SECRET, options);
  }
  if (provider === "lemonsqueezy") {
    return verifyLemonSqueezyWebhook(rawBody, headers, env.LEMONSQUEEZY_WEBHOOK_SECRET);
  }
  if (provider === "paddle") {
    return verifyPaddleWebhook(rawBody, headers, env.PADDLE_WEBHOOK_SECRET, options);
  }
  return { valid: false, error: `Unsupported MoR provider: ${provider}` };
}

function firstValidSlug(...candidates) {
  for (const candidate of candidates) {
    if (typeof candidate === "string") {
      const cleaned = candidate.trim().toLowerCase();
      if (SLUG_REGEX.test(cleaned)) {
        return cleaned;
      }
    }
  }
  return null;
}

/**
 * Normalize Polar.sh, Paddle Billing, and Lemon Squeezy webhook payloads into a single canonical event.
 */
export function normalizeMorEvent(provider, payload) {
  if (!payload || typeof payload !== "object") {
    throw new Error("Webhook body must be a JSON object");
  }

  if (provider === "polar") {
    const eventType = String(payload.type || "");
    const data = payload.data || {};
    const orderId = String(data.id || data.order_id || "");
    const packId = firstValidSlug(
      data.metadata?.pack_id,
      data.metadata?.vericrate_slug,
      data.product?.metadata?.pack_id,
      data.product?.metadata?.vericrate_slug,
      data.checkout?.metadata?.pack_id
    );
    const email = String(data.customer?.email || data.user?.email || data.customer_email || "");

    if (eventType === "order.paid" || (eventType === "order.created" && data.paid === true)) {
      return { action: "issue", provider, event_type: eventType, order_id: orderId, pack_id: packId, customer_email: email };
    }
    if (eventType === "order.refunded" || eventType === "subscription.revoked") {
      return { action: "revoke", provider, event_type: eventType, order_id: orderId, pack_id: packId, customer_email: email };
    }
    return { action: "ignore", provider, event_type: eventType, order_id: orderId, pack_id: packId, customer_email: email };
  }

  if (provider === "lemonsqueezy") {
    const eventType = String(payload.meta?.event_name || "");
    const data = payload.data || {};
    const attrs = data.attributes || {};
    const orderId = String(data.id || attrs.identifier || "");
    const packId = firstValidSlug(
      payload.meta?.custom_data?.pack_id,
      payload.meta?.custom_data?.vericrate_slug,
      attrs.first_order_item?.variant_name
    );
    const email = String(attrs.user_email || "");

    if (eventType === "order_created" && (attrs.status === "paid" || !attrs.status)) {
      return { action: "issue", provider, event_type: eventType, order_id: orderId, pack_id: packId, customer_email: email };
    }
    if (eventType === "order_refunded") {
      return { action: "revoke", provider, event_type: eventType, order_id: orderId, pack_id: packId, customer_email: email };
    }
    return { action: "ignore", provider, event_type: eventType, order_id: orderId, pack_id: packId, customer_email: email };
  }

  if (provider === "paddle") {
    const eventType = String(payload.event_type || "");
    const data = payload.data || {};
    const orderId = String(data.transaction_id || data.id || "");
    const packId = firstValidSlug(
      data.custom_data?.pack_id,
      data.custom_data?.vericrate_slug,
      data.items?.[0]?.product?.custom_data?.pack_id
    );
    const email = String(data.customer?.email || data.details?.customer?.email || data.custom_data?.customer_email || "");

    if (eventType === "transaction.completed" || eventType === "transaction.paid") {
      return { action: "issue", provider, event_type: eventType, order_id: orderId, pack_id: packId, customer_email: email };
    }
    if (
      eventType === "adjustment.created" &&
      ["refund", "chargeback", "credit"].includes(String(data.action || "").toLowerCase())
    ) {
      return { action: "revoke", provider, event_type: eventType, order_id: orderId, pack_id: packId, customer_email: email };
    }
    return { action: "ignore", provider, event_type: eventType, order_id: orderId, pack_id: packId, customer_email: email };
  }

  throw new Error(`Unsupported MoR provider: ${provider}`);
}
