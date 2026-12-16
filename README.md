# EdgeShield — Zero-Trust Edge Anti-Abuse & Security Architecture

**EdgeShield** is a production-hardened reference architecture for protecting browser-facing serverless APIs against multi-accounting, VPN/proxy evasion, IPv6 rotation, quota stacking, replay attacks, and targeted denial-of-service.

It implements a multi-layer edge security stack combining **Deno Deploy edge enforcement** (with no platform JWT gate), **PostgreSQL `SECURITY DEFINER` atomic primitives**, **Web Crypto HMAC-SHA256 dual-stack IPv4/IPv6 attestation**, and an **interactive AppSec Operations Console** that executes the real handlers offline against an in-browser deterministic database simulator.

---

## Interactive AppSec Console

![EdgeShield Interactive AppSec Console](docs/console-preview.jpg)

---

## Architecture

```mermaid
flowchart TD
    Client["Client Browser<br/>FingerprintJS (monitoring:false) · Dual-Stack Attestation · CSPRNG Nonce · Blocker Differential Probe"]

    subgraph Edge["Edge Runtime Layer (Zero Platform JWT Gate · Shared _shared/ Security Core)"]
        AttestV4["GET attest-ip (v4 A-only)<br/>HMAC-SHA256 IPv4 Proof"]
        AttestV6["GET attest-ip (v6 AAAA-only)<br/>HMAC-SHA256 IPv6 Proof"]
        PreGate["GET check-ip-security<br/>Origin → remoteAddr → RL(10/5m) → Read-Only Device & IP Ban → VPN Vault"]
        Verify["POST verify-session<br/>Origin → IP RL → Auth → User RL → Dual-Stack Resolution → 3 Ban Families → Device/IP Graph → Link → Stamp/Refresh"]
        Quota["POST check-quota<br/>Origin → IP RL → Auth + Stamp Expiry → Ban Screen → Decoupled Quota → Scoped IP-Only Anomaly Ban"]
        Action["POST protected-action<br/>Origin → UA → Pre-Auth IP RL → Auth + Stamp Expiry → Skew → Burst RL → Nonce (409) → Dual-Stack → Ban/Alt/VPN → Atomic Link → Quota & Receipt"]
    end

    subgraph DB["PostgreSQL (Supabase) — RESTRICTIVE Deny-All RLS + service_role SECURITY DEFINER RPCs"]
        RL["rate_limit_state<br/>enforce_rate_limit_atomic (64-bit lock + boundary cooldown)"]
        Nonces["request_nonces<br/>register_nonce_once (SKIP LOCKED cleanup)"]
        Quotas["daily_account_quotas + daily_ip_quotas<br/>consume_daily_quota_atomic (sorted 64-bit locks)"]
        Graph["device_fingerprints + user_fingerprints<br/>(ipv4, ipv6, quarantined claimed_alt_ip)"]
        Bans["banned_accounts + banned_ips + banned_devices<br/>is_ip_banned / is_account_banned (FOUND)"]
        Vault["ip_cache (6h clean / 24h VPN)"]
        Audit["security_events (Denials Only)<br/>log_security_event + pg_cron retention"]
    end

    Client -->|A / AAAA| AttestV4 & AttestV6
    Client -->|Pre-Login + ?vid=| PreGate
    Client -->|OAuth + Attestations + vid| Verify
    Client -->|Bearer| Quota
    Client -->|Bearer + Nonce + Timestamp + Attestations| Action

    AttestV4 & AttestV6 -.->|Signed HMAC Token| Client
    PreGate --> RL & Graph & Bans & Vault & Audit
    Verify --> RL & Graph & Bans & Audit
    Quota --> RL & Quotas & Bans & Audit
    Action --> RL & Nonces & Graph & Bans & Vault & Quotas & Audit
```

---

## Defense-in-Depth Controls Matrix

| Layer | Control | Implementation | Failure Mode |
|---|---|---|---|
| **Origin & Preflight** | Strict CORS allowlist before `OPTIONS` | [`http.ts`](edge-functions/_shared/http.ts) | **Fail Closed (`403`)** — disallowed origins never receive `Access-Control-Allow-Origin` or `204` |
| **Network Identity** | Unforgeable client IP + Dual-Stack Attestation | [`ip.ts`](edge-functions/_shared/ip.ts), [`attest-ip`](edge-functions/attest-ip/handler.ts) | **Fail Closed (`503`)** — exclusively reads `remoteAddr.hostname`; ignores `X-Forwarded-For` / `CF-Connecting-IP` |
| **IPv6 Canonicalization** | RFC 4941 `/64` prefix collapsing + full `::ffff:0:0/96` unwrapping | [`ip_match_key()`](supabase/migrations/0001_core_security_tables.sql), `ipGroupKey()` | Deterministic key across hex/expanded forms, TS rate limits/cache, and SQL generated columns |
| **IP Trust Boundary** | 3-tier IP split (`observedIp` + single-use `jti` `attestedAltIp` vs. `claimed_alt_ip`) | [`dual-stack.ts`](edge-functions/_shared/dual-stack.ts) | Quarantines client probes; consumes attestation `jti` once via `register_nonce_once` |
| **Rate Limiting** | Pre-auth IP buckets + per-account burst + boundary cooldown | `enforce_rate_limit_atomic` (`64-bit` advisory lock) | **Fail Closed (`503`)** when limiter RPC unavailable; `429` + `Retry-After` when exceeded |
| **Anti-Replay** | Timestamp skew (`<=2m` stale, `<=30s` future) + single-use nonces & attestations | [`replay.ts`](edge-functions/_shared/replay.ts), `register_nonce_once` | **Fail Closed (`503`)**; reuse returns `409 replay_detected` and increments linked device risk |
| **3-Family Ban Wall** | Account + IPv4/IPv6 `/64` + Device bans (multi-device + risk fallback, non-downgrading `ip_key`) | `is_ip_banned`, `is_account_banned`, `checkAnyLinkedDeviceBanned` | **Fail Closed (`503`)** on any indeterminate query error; manual/permanent bans never shortened |
| **Alt-Account Detection** | One-Device-One-Account (atomic lock) + Risk-Poisoning Guard + CGNAT IP graph | `checkDeviceIdentityGraph`, `link_device_to_account_atomic`, `penalizeOwnedOrLinkedDevice`, `decay_device_risk_scores` | Deterministic graph/risk blocks fail closed on both `verify-session` and `protected-action`; foreign `visitor_id`s cannot be poisoned; IP graph fails open on DB error |
| **VPN / Proxy Vault** | 5-token ProxyCheck rotation, exhausted (`5m`) & rejected (`60s`) breakers, canonical IPv6 lookup, split TTLs (`6h`/`24h`) | [`vpn-vault.ts`](edge-functions/_shared/vpn-vault.ts) | Screens both `observedIp` and `attestedAltIp`; stale cache wins over fail-open |
| **Daily Quotas** | Decoupled `daily_account_quotas` + `daily_ip_quotas` with sorted 64-bit locks & explicit UTC dates | `consume_daily_quota_atomic`, `read_daily_quota_counts` | **Fail Closed (`503`)** on DB error; switching networks never clears prior IP usage |
| **Database Hardening** | `RESTRICTIVE` deny-all RLS + `SECURITY DEFINER SET search_path = public` | [`0001_core_security_tables.sql`](supabase/migrations/0001_core_security_tables.sql) | `anon` and `authenticated` roles blocked at both privilege and RLS layers |
| **Forensic Logging** | Attack-proportional append-only audit log (`security_events`) | `log_security_event` + `pg_cron` retention | Non-blocking sink; clean allows never logged |

---

## Quickstart (Local Adversarial Testbed & Test Suite)

No Supabase project or external API keys are required to run the full test suite or the interactive AppSec Console:

```bash
bun install
bun test        # Runs unit, HMAC, replay, VPN vault, SDK, adversarial, SQL-invariant, and sanitization suites
bun run typecheck
bun run build
bun run lint
bun run dev     # Launches the interactive AppSec Operations Console at http://localhost:5173
```

---

## Adopt in Your Website (Turnkey SDK)

Drop [`sdk/client.ts`](sdk/client.ts) into any frontend and [`sdk/server.ts`](sdk/server.ts) into your API backend to get **100% parity** with EdgeShield's security stack without rewriting the client plumbing:

```ts
// Frontend (sdk/client.ts) — handles fingerprinting (monitoring:false), fresh single-use
// dual-stack attestations, CSPRNG nonces, and safe transport retries automatically.
import { createEdgeShieldClient } from "./sdk/client";

const shield = createEdgeShieldClient({
  endpoints: {
    attestV4: import.meta.env.VITE_FN_ATTEST_V4,
    attestV6: import.meta.env.VITE_FN_ATTEST_V6,
    checkIpSecurity: import.meta.env.VITE_FN_CHECK_IP,
    verifySession: import.meta.env.VITE_FN_VERIFY_SESSION,
    checkQuota: import.meta.env.VITE_FN_CHECK_QUOTA,
    protectedAction: import.meta.env.VITE_FN_PROTECTED_ACTION,
  },
  getAccessToken: async () => session?.access_token ?? null,
});

const gate = await shield.protectedAction("export-report");
if (gate.ok && gate.data?.receipt) {
  // Forward gate.data.receipt to your backend API
}
```

```ts
// Backend (sdk/server.ts) — verifies HMAC-SHA256 signature, freshness, resource/account
// binding, and optional single-use nonce consumption before serving the request.
import { verifyProtectedReceipt } from "./sdk/server";

const check = await verifyProtectedReceipt({
  receipt: body.receipt,
  secret: process.env.RECEIPT_HMAC_SECRET!,
  expectedResourceId: "export-report",
});
```

See the full **[Turnkey Integration Guide (`docs/INTEGRATION.md`)](docs/INTEGRATION.md)** for complete setup instructions.

---

## Production Deployment Guide

### 1. Apply PostgreSQL Migrations
```bash
supabase link --project-ref <your-project-ref>
supabase db push
```
This provisions all 11 RLS-locked tables, generated `/64` match-key columns, atomic `SECURITY DEFINER` RPCs, and 8 `pg_cron` retention/decay jobs.

### 2. Deploy Edge Functions (Deno Deploy)
Deploy each directory under `edge-functions/` as an independent project (`edge-functions/<name>/index.ts`):
- `attest-ip` — bind two **unproxied (DNS-only)** hostnames: an **A-record only** host (`v4.yourdomain`, `EXPECTED_IP_FAMILY=v4`) and an **AAAA-record only** host (`v6.yourdomain`, `EXPECTED_IP_FAMILY=v6`) so dual-stack clients prove both addresses via TCP/TLS + HMAC-SHA256.
- `check-ip-security` — pre-login gate (`GET /?vid=...`).
- `verify-session` — session verifier, identity graph, and `app_metadata` stamper (`POST`).
- `check-quota` — quota reader and scoped IP-only anomaly responder (`POST`).
- `protected-action` — full 12-stage zero-trust metered gateway (`POST`).

Configure secrets from [`.env.example`](.env.example).

### 3. Deploy Static Frontend & Verify Live
Set `VITE_*` variables from `.env.example`, deploy `dist/` (`bun run build`) to any static host supporting `_headers` (`X-Frame-Options: DENY`, `Content-Security-Policy: frame-ancestors 'none'`), and run the live deployment smoke verifier:
```bash
bun run verify:live
```

---

## Documentation & Adoption

- **[Turnkey Integration Guide (`docs/INTEGRATION.md`)](docs/INTEGRATION.md)** — step-by-step setup for Supabase, Deno Deploy, dual-stack DNS, browser SDK ([`sdk/client.ts`](sdk/client.ts)), backend receipt verifier ([`sdk/server.ts`](sdk/server.ts)), and live smoke checks (`bun run verify:live`).
- [Formal Threat Model (`docs/THREAT_MODEL.md`)](docs/THREAT_MODEL.md)
- [Production Security Post-Mortems (`docs/SECURITY_POSTMORTEMS.md`)](docs/SECURITY_POSTMORTEMS.md)

---

## License

MIT — see [LICENSE](LICENSE).
