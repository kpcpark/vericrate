# VeriCrate Phase 1B — Non-Custodial MoR Payment & License Gate (`$0/month` Fixed Cost)

> **Principle:** Zero payment custody, zero global VAT/sales-tax registration overhead, `$0/month` fixed infrastructure cost, **Zero Pay-to-Win**, and **Fail-Closed local SHA-256 verification** on every downloaded pack.

---

## 1. Architecture Overview

VeriCrate separates **Public Spec** (always free, indexed in `catalog.json`, `/llms.txt`, and `@vericrate/mcp`) from **Gated Payload** (paid `SKILL.md`, `verify.py`, and test vectors stored in a private Cloudflare R2 bucket):

```text
Buyer -> Polar.sh (MoR Checkout, global VAT/tax handled)
           │
           │  POST /webhooks/mor (Standard Webhooks HMAC-SHA256 verified)
           ▼
    vericrate-gate (Cloudflare Worker, $0/mo Free Tier)
      ├── Issues stateless HMAC-SHA256 license token `vc1.<payload>.<sig>`
      │   bound to (pack_id, order_id, email_hash, issued_at, provider)
      └── Optional KV (`LICENSES`): idempotent order record + instant refund revocation
           │
           │  vericrate add <slug> --target claude --license-token vc1....
           ▼
    vericrate CLI (client-side Fail-Closed)
      1. Fetches public catalog pin (`bundle_sha256`) from vericrate.pages.dev/catalog.json
      2. Calls GET /api/v1/packs/<slug>/bundle (Authorization: Bearer vc1....)
      3. Streams private pack files from R2 bucket `vericrate-gated-bundles`
      4. Recomputes local `compute_bundle_sha256()` -> refuses install on any mismatch
      5. Mounts identically into Claude Code / Cursor / Codex / Antigravity / MCP
```

### Fixed Cost Breakdown (`$0/month`)
| Component | Provider / Tier | Fixed Cost |
| :--- | :--- | :---: |
| Static Site & Free Catalog | Cloudflare Pages Free | `$0/mo` |
| License Gate & Webhook API | Cloudflare Workers Free (100k req/day) | `$0/mo` |
| Private Gated Bundles | Cloudflare R2 Free (10 GB, 1M Class A, 10M Class B, `$0` egress) | `$0/mo` |
| Revocation / Idempotency Store | Cloudflare KV Free (optional; tokens verify statelessly even without KV) | `$0/mo` |
| Checkout, Billing, Global Tax | Merchant of Record (Polar.sh: 4% + $0.40 per transaction only) | `$0/mo` |

---

## 2. Merchant-of-Record (MoR) Selection & Adapters

`packages/worker/src/webhooks.mjs` ships with 3 verified cryptographic adapters behind `POST /webhooks/mor` (or `/webhooks/mor/<provider>`):

| Provider | Status | Signature Spec | South Korea Payout Support |
| :--- | :--- | :--- | :--- |
| **Polar.sh** *(Primary)* | Open, developer-first, sandbox included | Standard Webhooks (`webhook-id`, `webhook-timestamp`, `webhook-signature`; supports both `polar_whs_` and `whsec_`) | Supported via Stripe Connect Express + local KR cards / Kakao Pay / Naver Pay / Samsung Pay |
| **Paddle Billing** *(Fallback)* | Open, established MoR | `Paddle-Signature` (`ts=...;h1=...`) with ±300s replay defense | Supported via bank wire / Payoneer + local KR payment methods |
| **Lemon Squeezy** *(Legacy Adapter)* | Closed to new sellers (transitioned to Stripe) | `X-Signature` (hex HMAC-SHA256) | Legacy existing accounts only |

---

## 3. Worker Endpoints

| Method & Path | Auth | Purpose |
| :--- | :--- | :--- |
| `GET /health` | Public | Returns service version, R2/KV binding status, and signing readiness |
| `POST /webhooks/mor` | MoR HMAC signature | Auto-detects provider from signature headers; issues deterministic `vc1.*` token on paid orders and revokes on refunds |
| `POST /webhooks/mor/:provider` | MoR HMAC signature | Explicit provider route (`polar`, `paddle`, `lemonsqueezy`) |
| `GET /api/v1/license/verify` | `Authorization: Bearer <token>` | Read-only token signature, expiry, optional `?pack=<slug>`, and KV revocation check |
| `GET /api/v1/packs/:slug/bundle` | `Authorization: Bearer <token>` | Streams private bundle JSON (`files`, `bundle_sha256`, `version`) from R2 after verifying pack-bound token |
| `POST /api/v1/bundle` | `Authorization: Bearer <token>` | JSON-body equivalent (`{"slug": "...", "version?": "..."}`) |
| `POST /api/v1/admin/issue-token` | `X-Admin-Key` (optional) | Disabled unless `ADMIN_API_KEY` secret is configured; supports sandbox testing or manual enterprise licenses |

---

## 4. Deployment & Operations (Windows PowerShell 5.1)

### 4.1 Create Private R2 Bucket & Optional KV Namespace
```powershell
cd packages/worker
npx.cmd wrangler login
npx.cmd wrangler r2 bucket create vericrate-gated-bundles

# Optional (recommended for webhook idempotency + instant refund revocation):
npx.cmd wrangler kv namespace create VERICRATE_LICENSES
# Paste returned namespace ID into packages/worker/wrangler.toml under [[kv_namespaces]]
```

### 4.2 Set Cryptographic Secrets (Never Commit)
```powershell
cd packages/worker
# Generate a strong 32-byte hex secret locally before pasting when prompted:
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"

npx.cmd wrangler secret put LICENSE_SIGNING_SECRET
npx.cmd wrangler secret put POLAR_WEBHOOK_SECRET
# Optional for smoke-testing or manual enterprise grants:
npx.cmd wrangler secret put ADMIN_API_KEY
```

### 4.3 Deploy Worker
```powershell
cd packages/worker
npx.cmd wrangler deploy
```

### 4.4 Package & Upload a Verified Gated Pack (R2 Primary or Zero-Card KV Fallback)
Every paid pack **must** still pass full Tier 0 Safety Gate + Tier 1 deterministic self-tests before uploading (**Zero Pay-to-Win**):
```powershell
# 1. Verify Tier 0 + Tier 1 locally
$env:PYTHONPATH = "$PWD\packages\cli"
uv run --no-project python -m vericrate_cli check pack packs/<slug>

# 2. Package deterministic JSON envelope (never exported to public/)
node packages/worker/scripts/package-bundle.mjs packs/<slug> tmp/<slug>-bundle.json

# 3a. Zero-card Free Tier option (Cloudflare KV — up to 25 MiB per bundle, $0/month, no card required):
cd packages/worker
npx.cmd wrangler kv key put --binding=LICENSES --remote "bundle:<slug>:latest" --path ../../tmp/<slug>-bundle.json

# 3b. Or once R2 is activated in Cloudflare Dashboard (10 GB free, $0 egress):
npx.cmd wrangler r2 object put vericrate-gated-bundles/packs/<slug>/latest.json --file ../../tmp/<slug>-bundle.json --remote
```

### 4.5 Buyer Install Command
```bash
vericrate add <slug> --target claude --license-token vc1.<payload>.<sig>
# Or via environment variable (avoids shell history exposure):
export VERICRATE_LICENSE_TOKEN="vc1.<payload>.<sig>"
uvx vericrate add <slug> --target claude
```

---

## 5. Non-Negotiable Security & Privacy Invariants

1. **Zero Pay-to-Win:** Paid packs pass the exact same `vericrate check pack` Tier 0 Safety Gate (`secrets_access: false`, AST RCE blocker, hidden Unicode/bidi scan, prompt-injection scan) and Tier 1 self-test as free packs.
2. **Public Spec / Gated Payload:** `vericrate build-catalog` never writes gated pack files into `packages/web/public/packs/`.
3. **Fail-Closed Client Verification:** `vericrate add` validates the bundle's recomputed SHA-256 digest against the public `catalog.json` `bundle_sha256` pin before writing a single byte to the user's workspace.
4. **Zero Plaintext PII / Secret Storage:** KV records store only `sha256(lowercase(email))` and a 16-hex token fingerprint; deterministic HMAC re-derivation handles webhook retries idempotently without storing raw tokens at rest.
