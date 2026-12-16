# Threat Model — EdgeShield Zero-Trust Architecture

## 1. Security Philosophy
No internet-facing web application without mandatory hardware-backed attestation (e.g., WebAuthn device-bound keys or enterprise mTLS) is strictly "unbreakable" against a determined adversary with unlimited residential IPs, headless browsers, and fresh verified OAuth accounts.

**EdgeShield's objective is asymmetric cost escalation and zero silent-bypass failure modes:**
1. Eliminate free/cheap bypasses (header spoofing, IPv6 `/128` suffix rotation, dual-stack IPv4/IPv6 switching, multi-account quota stacking, nonce replay, fingerprint suppression, upsert-before-check and TOCTOU device-binding races, and cross-user `visitor_id` risk poisoning).
2. Fail **closed** (`503`) whenever a ban check, rate limiter, or quota RPC cannot answer cleanly.
3. Separate **server-observed evidence** from **client-claimed hints** so attackers can never weaponize security controls against legitimate third parties (e.g., targeted DoS via `claimed_alt_ip` spoofing or foreign `visitor_id` risk-score poisoning).
4. Ensure forensic visibility scales with attack volume, not clean traffic volume.

---

## 2. Adversary Profiles

| Tier | Capability | Primary Attack Vectors Targeted |
|---|---|---|
| **T1: Automated Scraper** | `curl`/Python scripts, forged `X-Forwarded-For` / `CF-Connecting-IP` / `Origin`, stolen JWT replay | Spoofed IP headers, invalid-token GoTrue flooding, replay attacks, body size/JSON bombs |
| **T2: Multi-Account Abuser** | Multiple OAuth accounts, incognito browsers, residential IPv6 privacy rotation (RFC 4941), dual-stack switching | Alt accounts on same device, `/128` suffix rotation, dual-stack IPv4↔IPv6 quota evasion, shared-IP quota stacking, suppressing `visitor_id` |
| **T3: Commercial VPN / Datacenter Attacker** | Rotating VPN endpoints, Tor exit nodes, hosting ASNs | Bypassing reputation checks when primary API keys hit quota or return partial/unrecognized payloads |
| **T4: Malicious Authenticated Insider** | Valid OAuth JWT, direct API requests bypassing UI, `supabase.auth.updateUser({ data })` | Mutating `user_metadata`, claiming victim IP hints (`client_ipv6`) to poison ownership graphs, calling protected endpoints directly after stamp expiry or ban |

---

## 3. Trust Boundaries

```
[Untrusted Client]  -- (HTTPS / TLS) -->  [Edge Handler (Deno Deploy)]  -- (service_role) -->  [PostgreSQL RPCs]
```

1. **Client Browser (Untrusted):**
   - `user_metadata`, HTTP headers (`User-Agent`, `X-Forwarded-For`, `CF-Connecting-IP`, `CF-Ray`), request timestamps, `visitor_id`, and `client_ipv4` / `client_ipv6` hints are all **attacker-controlled**.
   - Client-probed IPs (`client_ipv4`, `client_ipv6`) are quarantined in `claimed_alt_ip`: screened against bans, never trusted for ownership or quota attribution.
2. **Edge Runtime (Semi-Trusted Stateless Boundary):**
   - No platform `verify_jwt` gate exists; every edge function validates `Origin`, `Authorization` JWT, `app_metadata.verified_member`, and `verified_at` expiry directly.
   - Only `info.remoteAddr.hostname` and HMAC-SHA256 tokens signed by `attest-ip` (`ATTESTATION_HMAC_SECRET`) are accepted as server-observed network addresses.
3. **PostgreSQL Database (Source of Truth):**
   - All 11 security tables enable RLS with `RESTRICTIVE` deny-all policies (`USING (false)`) and `REVOKE ALL` from `anon`/`authenticated`.
   - All mutations flow through `SECURITY DEFINER` RPCs pinned with `SET search_path = public` and restricted exclusively to `service_role`.

---

## 4. Fail-Closed vs. Fail-Open Design Matrix

| Component | On Indeterminate / Error State | Rationale |
|---|---|---|
| `is_ip_banned`, `is_account_banned`, `checkDeviceBanned`, `checkAnyLinkedDeviceBanned` | **Fail Closed (`503`)** | A transient DB hiccup must never turn the entire ban wall into "allowed". |
| `enforce_rate_limit_atomic`, `register_nonce_once`, `consume_daily_quota_atomic` | **Fail Closed (`503`)** | Unmetered requests during DB degradation enable burst/quota exhaustion attacks. |
| `checkDeviceIdentityGraph`, `checkAnyLinkedDeviceSuspicious`, `link_device_to_account_atomic` | **Fail Closed (`503`)** | Deterministic 1-device-1-account, atomic binding, and device-risk traps must not open on DB errors. |
| `checkIpSecurityWithCache` (VPN Vault) | **Stale Cache First → Fail Closed (`503`)** (unless `IP_REPUTATION_FAIL_OPEN=true`) | Preserves known VPN blocks during provider outages; avoids free VPN bypass. |
| `check_ip_account_graph` (THE NET) | **Fail Open (logged)** | Probabilistic CGNAT threshold heuristic; deterministic ban checks handle hard blocks. |
| `log_security_event` / `sendSecurityAlert` | **Swallow Errors** | Telemetry/webhook outages must never break request verdicts or block legitimate users. |
| Client-side Blocker / IP Probes | **Advisory Only** | Network filters or IPv4-only ISPs must never lock out legitimate visitors pre-login. |

---

## 5. Honest Residual Limitations (Known Trade-offs)
Senior reviewers expect explicit boundaries rather than security theater:
1. **Browser Fingerprint Mutability:** Open-source FingerprintJS can be altered by anti-detect browsers or clearing/spoofing Canvas/WebGL entropy. EdgeShield mitigates this via multi-layer correlation (`check_ip_account_graph` on `/64`, decoupled `daily_ip_quotas`, scheduled risk-score decay on non-banned devices, and linked-device ban + risk enforcement when fingerprints are omitted).
2. **Residential Proxies:** IP reputation feeds flag known VPN, Tor, and datacenter subnets (`proxy`, `type`, `risk >= 66`), but clean residential P2P proxies remain indistinguishable at Layer 3. Behavioral rate limits, burst cooldowns, and IP-subnet aggregate quotas bound per-subnet impact.
3. **Shared CGNAT Carriers:** Mobile carriers and university NAT gateways legitimately place many distinct users behind one IPv4 or shared `/64`. `IP_GRAPH_MAX_ACCOUNTS`, `IP_GRAPH_WINDOW_DAYS`, and `DAILY_IP_LIMIT` must be tuned carefully for high-CGNAT user bases.
4. **Module-Level Circuit Breakers:** In-isolate cooldown variables (`poolExhaustedUntil` for `5m` quota exhaustion and `60s` rejected-key cooldown) apply per Deno Deploy isolate; distributed rate limits (`rate_limit_state`) provide global coordination.
