# Integrating EdgeShield Into Your Website

This guide walks through deploying **EdgeShield** with **100% architectural parity**—keeping unforgeable `remoteAddr.hostname` inspection, dual-stack HMAC attestation, single-use nonces, and fail-closed PostgreSQL enforcement intact.

---

## Architecture Overview

1. **Supabase PostgreSQL (`supabase/migrations/`)** stores rate limits, nonces, bans, device/IP identity graphs, quotas, and denial events behind `RESTRICTIVE` deny-all RLS and `SECURITY DEFINER` RPCs.
2. **Deno Deploy (`edge-functions/`)** runs the 5 stateless edge gates (`attest-ip`, `check-ip-security`, `verify-session`, `check-quota`, `protected-action`).
3. **Browser SDK ([`sdk/client.ts`](../sdk/client.ts))** collects fingerprints (`monitoring: false`), dual-stack attestations, and CSPRNG nonces from any web frontend (Next.js, React, Vue, Svelte, or vanilla TS).
4. **Backend Receipt Verifier ([`sdk/server.ts`](../sdk/server.ts))** verifies the signed HMAC-SHA256 `SignedActionReceipt` returned by `protected-action` before your API serves a metered resource.

> [!IMPORTANT]
> **Do not place a reverse proxy (e.g., Cloudflare orange-cloud proxy) in front of your Deno Deploy edge functions.**
> EdgeShield intentionally ignores `X-Forwarded-For` and `CF-Connecting-IP` and reads only the TCP socket `remoteAddr.hostname`. Putting a CDN proxy in front causes every visitor to appear as the proxy's IP. Use **DNS-only** records pointing directly to Deno Deploy.

---

## Step 1: Provision PostgreSQL (Supabase)

1. Link your Supabase project and push all 3 migrations:
   ```bash
   supabase link --project-ref <your-project-ref>
   supabase db push
   ```
2. Verify in the Supabase SQL Editor that:
   - All 11 security tables exist with RLS enabled (`0001_core_security_tables.sql`).
   - All atomic `SECURITY DEFINER` RPCs (`0002_atomic_security_rpcs.sql`) exist and execute only as `service_role`.
   - `pg_cron` retention and risk-decay jobs (`0003_retention_and_cron.sql`) are scheduled (if `pg_cron` is unavailable on your tier, schedule the cleanup SQL functions via an external cron runner using `service_role`).

---

## Step 2: Deploy the 5 Edge Functions (Deno Deploy)

Deploy each entrypoint under `edge-functions/<name>/index.ts` as its own Deno Deploy project:

```bash
deployctl deploy --project=<prefix>-attest-ip-v4   edge-functions/attest-ip/index.ts
deployctl deploy --project=<prefix>-attest-ip-v6   edge-functions/attest-ip/index.ts
deployctl deploy --project=<prefix>-check-ip       edge-functions/check-ip-security/index.ts
deployctl deploy --project=<prefix>-verify-session edge-functions/verify-session/index.ts
deployctl deploy --project=<prefix>-check-quota    edge-functions/check-quota/index.ts
deployctl deploy --project=<prefix>-action         edge-functions/protected-action/index.ts
```

### Dual-Stack DNS Setup for `attest-ip`
- Bind `<prefix>-attest-ip-v4` to a subdomain with **only an `A` record** (e.g., `v4.your-domain.example`) and set `EXPECTED_IP_FAMILY=v4`.
- Bind `<prefix>-attest-ip-v6` to a subdomain with **only an `AAAA` record** (e.g., `v6.your-domain.example`) and set `EXPECTED_IP_FAMILY=v6`.

### Required Secrets (Set on Every Deno Deploy Project)
Generate two **separate** 256-bit secrets (`openssl rand -hex 32`):
- `SUPABASE_URL`, `SUPABASE_SERVICE_ROLE_KEY`
- `ALLOWED_ORIGINS` — comma-separated exact origins **with no trailing `/` and never `*`** (e.g. `https://app.your-domain.example`)
- `ATTESTATION_HMAC_SECRET` — shared between `attest-ip`, `verify-session`, and `protected-action`
- `RECEIPT_HMAC_SECRET` — shared between `protected-action` and your backend API (`sdk/server.ts`)
- `PROXY_CHECK` (`PROXY_CHECK_2`..`PROXY_CHECK_5` optional) — set on `check-ip-security` and `protected-action` (or set `IP_REPUTATION_FAIL_OPEN=true` only if you explicitly accept failing open on VPN lookup errors)
- Optional: `REQUIRED_OAUTH_PROVIDER`, `REQUIRED_GUILD_ID`, `SECURITY_WEBHOOK_URL`, `DAILY_USER_LIMIT`, `DAILY_IP_LIMIT` (see [`.env.example`](../.env.example)).

---

## Step 3: Wire Your Frontend (`sdk/client.ts`)

Copy [`sdk/client.ts`](../sdk/client.ts) into your frontend (and install `@fingerprintjs/fingerprintjs`), or import it directly:

```ts
import { createEdgeShieldClient } from "./sdk/client";
import { supabase } from "./lib/supabase";

export const shield = createEdgeShieldClient({
  endpoints: {
    attestV4: import.meta.env.VITE_FN_ATTEST_V4,
    attestV6: import.meta.env.VITE_FN_ATTEST_V6,
    checkIpSecurity: import.meta.env.VITE_FN_CHECK_IP,
    verifySession: import.meta.env.VITE_FN_VERIFY_SESSION,
    checkQuota: import.meta.env.VITE_FN_CHECK_QUOTA,
    protectedAction: import.meta.env.VITE_FN_PROTECTED_ACTION,
  },
  getAccessToken: async () => {
    const { data } = await supabase.auth.getSession();
    return data.session?.access_token ?? null;
  },
});

// 1. Pre-login gate (read-only)
const preCheck = await shield.checkIpSecurity();
if (!preCheck.ok || preCheck.data?.isBanned || preCheck.data?.isRestricted) {
  throw new Error(preCheck.data?.banReason ?? "Access restricted.");
}

// 2. After OAuth sign-in, verify & stamp the session
const sessionCheck = await shield.verifySession();
if (!sessionCheck.ok) {
  throw new Error(sessionCheck.error ?? "Session verification failed.");
}

// 3. Before executing a protected backend action, mint a signed receipt
const gate = await shield.protectedAction("export-report");
if (!gate.ok || !gate.data?.receipt) {
  throw new Error(gate.error ?? "Action blocked by security policy.");
}

// Send gate.data.receipt to your own backend API!
```

Also include the hardened CSP and security headers from [`index.html`](../index.html) and [`public/_headers`](../public/_headers) on your static host.

---

## Step 4: Verify Action Receipts on Your Backend (`sdk/server.ts`)

Never trust a client call to your backend API without verifying the `SignedActionReceipt` issued by `protected-action`—including HMAC signature, timestamp freshness, resource binding, and single-use nonce consumption:

```ts
import { verifyProtectedReceipt } from "./sdk/server";

const verification = await verifyProtectedReceipt({
  receipt: body.receipt,
  secret: process.env.RECEIPT_HMAC_SECRET!,
  expectedResourceId: "export-report",
  expectedAccountId: verifiedUserAccountId, // optional
  consumeNonceOnce: async (nonce) => {
    // Reuse PostgreSQL's atomic register_nonce_once RPC in a dedicated scope:
    const { data, error } = await supabaseAdmin.rpc("register_nonce_once", {
      p_scope_id: `backend:${verifiedUserAccountId}`,
      p_nonce: nonce,
      p_ttl_minutes: 5,
    });
    if (error) throw new Error(error.message);
    return data === true;
  },
});

if (!verification.valid) {
  return new Response(JSON.stringify({ error: verification.reason }), { status: 403 });
}
```

---

## Step 5: Verify Your Live Deployment

Run the built-in config & HTTP smoke verifier:

```bash
bun run verify:live
```

This checks your `.env` hygiene (`ALLOWED_ORIGINS` exactness, distinct `>= 32`-char HMAC secrets, HTTPS endpoints) and probes your live endpoints for `403` origin rejection, `204` preflight handling, `401`/`403` unauthenticated fail-closed behavior, and (when `SMOKE_BEARER_TOKEN` is set) live receipt verification + `409 replay_detected`.

### Common Deployment Pitfalls
- **Trailing slash in `ALLOWED_ORIGINS`:** `https://app.example.com/` will fail `isOriginAllowed` because browsers send `Origin: https://app.example.com` without a trailing slash.
- **`503 service_unavailable` on every request:** Usually caused by missing `PROXY_CHECK` tokens when `IP_REPUTATION_FAIL_OPEN` is `false`, or missing `SUPABASE_SERVICE_ROLE_KEY`.
- **Every user shares one IP bucket:** A CDN/reverse proxy is sitting in front of Deno Deploy. Switch those DNS records to unproxied/DNS-only.
