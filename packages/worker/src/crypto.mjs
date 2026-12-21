/**
 * Zero-dependency Web Crypto HMAC-SHA256 license token issuance & verification.
 *
 * Token format: `vc1.<base64url(payload_json)>.<base64url(hmac_sha256)>`
 * Works identically on Cloudflare Workers and Node.js 18+ (`globalThis.crypto.subtle`).
 */

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export const TOKEN_PREFIX = "vc1";
export const SLUG_REGEX = /^[a-z0-9][a-z0-9-]{2,63}$/;
export const SHA256_REGEX = /^[0-9a-f]{64}$/;

export function bytesToBase64(bytes) {
  let binary = "";
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  for (let i = 0; i < arr.length; i += 1) {
    binary += String.fromCharCode(arr[i]);
  }
  return btoa(binary);
}

export function base64ToBytes(b64) {
  const cleaned = String(b64).trim();
  const binary = atob(cleaned);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function base64UrlEncode(bytes) {
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

export function base64UrlDecode(str) {
  if (typeof str !== "string" || !/^[A-Za-z0-9_-]+$/.test(str)) {
    throw new Error("Invalid base64url encoding");
  }
  const padded = str.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - (str.length % 4)) % 4);
  return base64ToBytes(padded);
}

export function bytesToHex(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  return Array.from(arr, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function hexToBytes(hex) {
  if (typeof hex !== "string" || hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function timingSafeEqual(a, b) {
  const arrA = a instanceof Uint8Array ? a : encoder.encode(String(a));
  const arrB = b instanceof Uint8Array ? b : encoder.encode(String(b));
  if (arrA.length !== arrB.length) return false;
  let diff = 0;
  for (let i = 0; i < arrA.length; i += 1) {
    diff |= arrA[i] ^ arrB[i];
  }
  return diff === 0;
}

export async function sha256Hex(input) {
  const bytes = input instanceof Uint8Array ? input : encoder.encode(String(input));
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return bytesToHex(new Uint8Array(digest));
}

export async function hmacSha256(keyBytes, message) {
  const rawKey = keyBytes instanceof Uint8Array ? keyBytes : encoder.encode(String(keyBytes));
  const msgBytes = message instanceof Uint8Array ? message : encoder.encode(String(message));
  const cryptoKey = await globalThis.crypto.subtle.importKey(
    "raw",
    rawKey,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await globalThis.crypto.subtle.sign("HMAC", cryptoKey, msgBytes);
  return new Uint8Array(sig);
}

/**
 * Issue a deterministic HMAC-SHA256 signed VeriCrate license token (`vc1.<payload>.<sig>`).
 */
export async function issueLicenseToken(claims, secret) {
  if (typeof secret !== "string" || secret.length < 16) {
    throw new Error("LICENSE_SIGNING_SECRET must be at least 16 characters");
  }
  const packId = String(claims.pack_id || "").trim();
  const orderId = String(claims.order_id || "").trim();
  const emailHash = String(claims.email_hash || "").trim().toLowerCase();
  const provider = String(claims.provider || "polar").trim().toLowerCase();
  const issuer = String(claims.iss || "vericrate-gate").trim();
  const issuedAt = claims.issued_at ? String(claims.issued_at) : new Date().toISOString();
  const exp = claims.exp === undefined ? null : claims.exp;

  if (!SLUG_REGEX.test(packId)) {
    throw new Error(`Invalid pack_id for license token: ${packId}`);
  }
  if (!orderId || orderId.length > 128) {
    throw new Error("Invalid order_id for license token");
  }
  if (!SHA256_REGEX.test(emailHash)) {
    throw new Error("email_hash must be a 64-hex SHA-256 digest");
  }
  if (exp !== null && (!Number.isInteger(exp) || exp <= 0)) {
    throw new Error("exp must be null or a positive integer Unix timestamp");
  }

  // Canonical field order guarantees deterministic re-derivation on webhook retries
  const payload = {
    v: 1,
    iss: issuer,
    pack_id: packId,
    order_id: orderId,
    provider,
    email_hash: emailHash,
    issued_at: issuedAt,
    exp,
  };

  const payloadB64 = base64UrlEncode(encoder.encode(JSON.stringify(payload)));
  const signingInput = `${TOKEN_PREFIX}.${payloadB64}`;
  const sigBytes = await hmacSha256(secret, signingInput);
  const sigB64 = base64UrlEncode(sigBytes);
  return `${signingInput}.${sigB64}`;
}

/**
 * Verify a VeriCrate `vc1.*` signed license token (Fail-Closed).
 */
export async function verifyLicenseToken(token, secret, options = {}) {
  if (typeof secret !== "string" || secret.length < 16) {
    return { valid: false, code: "server_misconfigured", error: "License signing secret is not configured" };
  }
  if (typeof token !== "string" || !token.trim()) {
    return { valid: false, code: "missing_token", error: "Missing license token" };
  }

  const parts = token.trim().split(".");
  if (parts.length !== 3 || parts[0] !== TOKEN_PREFIX) {
    return { valid: false, code: "malformed_token", error: "Malformed license token format (expected vc1.<payload>.<sig>)" };
  }

  const [, payloadB64, sigB64] = parts;
  let providedSig;
  try {
    providedSig = base64UrlDecode(sigB64);
  } catch {
    return { valid: false, code: "malformed_signature", error: "Malformed license token signature encoding" };
  }

  const signingInput = `${TOKEN_PREFIX}.${payloadB64}`;
  const expectedSig = await hmacSha256(secret, signingInput);
  if (!timingSafeEqual(providedSig, expectedSig)) {
    return { valid: false, code: "invalid_signature", error: "License token signature verification failed" };
  }

  let claims;
  try {
    const rawPayload = decoder.decode(base64UrlDecode(payloadB64));
    claims = JSON.parse(rawPayload);
  } catch {
    return { valid: false, code: "malformed_payload", error: "License token payload could not be decoded" };
  }

  if (
    !claims ||
    typeof claims !== "object" ||
    claims.v !== 1 ||
    typeof claims.pack_id !== "string" ||
    !SLUG_REGEX.test(claims.pack_id) ||
    typeof claims.order_id !== "string" ||
    !claims.order_id ||
    typeof claims.email_hash !== "string" ||
    !SHA256_REGEX.test(claims.email_hash) ||
    typeof claims.issued_at !== "string"
  ) {
    return { valid: false, code: "invalid_claims", error: "License token claims failed schema checks" };
  }

  const nowSec = typeof options.nowSec === "number" ? options.nowSec : Math.floor(Date.now() / 1000);
  if (claims.exp !== null && claims.exp !== undefined) {
    if (typeof claims.exp !== "number" || nowSec > claims.exp) {
      return { valid: false, code: "token_expired", error: "License token has expired" };
    }
  }

  if (options.expectedPackId && claims.pack_id !== options.expectedPackId) {
    return {
      valid: false,
      code: "pack_mismatch",
      error: `License token is bound to '${claims.pack_id}', not '${options.expectedPackId}'`,
    };
  }

  const tokenFingerprint = (await sha256Hex(token.trim())).slice(0, 16);
  return {
    valid: true,
    claims,
    token_fingerprint: tokenFingerprint,
  };
}
