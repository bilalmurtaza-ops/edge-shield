# Production Security Post-Mortems & Architectural Fixes

This document catalogs **13 real-world production vulnerability classes** discovered during deep static, architectural, and external security audits of this stack and resolved in **EdgeShield**. Every fix below is paired with automated regression coverage in [`tests/pipeline-adversarial.test.ts`](../tests/pipeline-adversarial.test.ts) and [`tests/sql-invariants.test.ts`](../tests/sql-invariants.test.ts).

---

## 1. Composite `RECORD IS NOT NULL` Silently Disabled All Permanent Bans
- **Root Cause:** PostgreSQL evaluates `record_var IS NOT NULL` as `TRUE` **only if every column inside the composite record is non-null**. When `is_ip_banned` selected `(id, reason, expires_at) INTO v_ban` and permanent bans carried `expires_at = NULL`, `v_ban IS NOT NULL` evaluated to `FALSE`—silently turning off every permanent IP ban. The same defect affected `is_account_banned` whenever `reason` was `NULL`.
- **Structural Fix:** Replaced composite null checks across `is_ip_banned`, `is_account_banned`, and `enforce_rate_limit_atomic` with `IF FOUND THEN` / `IF NOT FOUND THEN`, which reflects row presence regardless of nullable columns.

## 2. `supabase-js` Returns Errors by Value (Silent Ban-Wall Fail-Open)
- **Root Cause:** `supabase.rpc(...)` returns `{ data, error }` rather than throwing. Guards written as `if (!banError && ban?.banned)` treated any database error or timeout as "not banned", silently opening the entire ban wall whenever the database hiccuped.
- **Structural Fix:** Every security wrapper in [`_shared/security-db.ts`](../edge-functions/_shared/security-db.ts) returns an explicit `{ available, banned, reason }` union; any `available === false` state forces an immediate HTTP `503`.

## 3. Upsert-Before-Check Neutralized Alt-Account Detection on Action Endpoints
- **Root Cause:** Writing `(account_id, visitor_id)` into `user_fingerprints` *before* running `checkDeviceIdentityGraph` meant `linkedAccountIds.includes(currentAccountId)` was always `true` at check time—allowing any alt account to reuse an existing banned/foreign device fingerprint on the action endpoint.
- **Structural Fix:** [`protected-action/handler.ts`](../edge-functions/protected-action/handler.ts) runs all ban, device-graph, and VPN checks *before* invoking `linkDeviceToAccount`.

## 4. Client-Supplied Alt-IP Hints as a Targeted Victim-Lockout Primitive
- **Root Cause:** Merging client-submitted `client_ipv4` / `client_ipv6` directly into the same `alt_ip_address` column used by ownership graphs and ban cascades allowed an attacker to claim a victim's home IP before the victim ever registered, then trigger a ban cascade onto the victim's address.
- **Structural Fix:** Introduced a strict 3-tier trust boundary ([`_shared/dual-stack.ts`](../edge-functions/_shared/dual-stack.ts)):
  - Tier 1 (`observedIp` + HMAC-signed `attestedAltIp` from [`attest-ip`](../edge-functions/attest-ip/handler.ts)): confers ownership, participates in `/64` quotas, feeds cascades.
  - Tier 2 (`storedAltIp`): previously server-observed sibling from `user_fingerprints`.
  - Tier 3 (`claimedAltIp`): quarantined in `user_fingerprints.claimed_alt_ip`—ban-screened only, zero `ip_key`, never cascades.

## 5. RFC 4941 IPv6 Suffix Rotation & `::ffff:` Prefix Collision
- **Root Cause:** Exact-string IPv6 matching let residential subscribers bypass bans and mint unlimited rate-limit buckets daily when privacy extensions rotated the lower 64 interface bits. Conversely, naive `/64` masking of IPv4-mapped `::ffff:1.2.3.4` collapsed every IPv4-mapped client onto a global `::` key, while case-sensitive `.replace("::ffff:", "")` broke on `::FFFF:1.2.3.4`.
- **Structural Fix:** Case-insensitive `::ffff:` unwrapping prior to IPv6 `/64` extraction in both TypeScript ([`normalizeIp` / `ipGroupKey`](../edge-functions/_shared/ip.ts)) and PostgreSQL ([`ip_match_key()`](../supabase/migrations/0001_core_security_tables.sql)) materialized generated columns.

## 6. Quota Stacking, Advisory Lock Races & Mutable-IP Quota Teleportation
- **Root Cause:**
  1. Selecting `MAX(usage_count)` let multiple accounts on one IP stack `N * (limit - 1)` calls, and hashing `(user_id | ip | alt_ip)` with 32-bit `hashtext` raced under concurrency.
  2. Storing `ipv4_address` / `ipv6_address` on a single `PRIMARY KEY (account_id)` quota row and computing IP quota via `SUM()` allowed an account to erase IP `X`'s consumed quota (`29 -> 0`) and teleport all 30 units onto shared IP `Y` simply by switching networks.
- **Structural Fix:** Decoupled counters into [`daily_account_quotas` and `daily_ip_quotas`](../supabase/migrations/0001_core_security_tables.sql) indexed by `(account_id, limit_date)` and `(ip_key, limit_date)`, coordinated via deterministic sorted 64-bit `pg_advisory_xact_lock(hashtextextended(...))` (`ORDER BY k`) in [`consume_daily_quota_atomic`](../supabase/migrations/0002_atomic_security_rpcs.sql).

## 7. Read-Endpoint Anomaly Trap Causing Self-Inflicted Cascading Destruction
- **Root Cause:** A concurrency race of `31` against a `30` limit caused the read-only quota check endpoint to call `ban_ip(..., p_account_id, NULL)`—permanently destroying the user's account, all linked devices, and all linked IPs on page mount.
- **Structural Fix:** [`check-quota/handler.ts`](../edge-functions/check-quota/handler.ts) triggers only far above the limit (`> 2x`), passes `p_account_id: null` (temporary, address-only, zero cascade), and rate-limits alerts to once per ban window.

## 8. Fingerprint Suppression Fallback Blind Spot & Length Drift
- **Root Cause:** When an attacker suppressed `visitor_id`, the fallback queried `user_fingerprints` with `.limit(1)`, missing bans on secondary devices. Simultaneously, the protected action gateway accepted `8..64`-char visitor IDs at input validation while device-check thresholds drifted (`< 10`).
- **Structural Fix:** Unified [`VISITOR_ID_REGEX`](../edge-functions/_shared/ip.ts) (`8..64` chars) across all functions and SQL, and updated [`checkAnyLinkedDeviceBanned`](../edge-functions/_shared/security-db.ts) to fetch and bulk-screen *all* linked `visitor_id`s.

## 9. Missing Pre-Auth IP Throttles, Stamp Expiry Gaps & Nonce Table Flooding
- **Root Cause:** Downstream endpoints skipped pre-auth IP rate limits before `auth.getUser()`, skipped `verified_at` stamp expiry checks (`STAMP_MAX_AGE_DAYS`), and inserted into `request_nonces` *before* burst throttling.
- **Structural Fix:** Every authenticated function enforces an IP rate limit prior to `auth.getUser()`, verifies `validateStampFreshness` on every request, and runs burst throttling prior to `register_nonce_once`.

## 10. ProxyCheck Echo Mismatch, Broken `pg_cron` Retention & Client-Writable `user_metadata`
- **Root Cause:**
  1. Exact-case `data[ip]` lookup on IPv6 responses fell through to a `clean` verdict cached for 24h; unparseable responses were not treated as errors.
  2. Cleanup routines checked `auth.role() = 'service_role'`, which is `NULL` inside `pg_cron` jobs, silently failing every night while tables grew unbounded.
  3. `user_metadata` (client-writable via `supabase.auth.updateUser`) was consulted as an identity fallback and passed unescaped into webhook embeds.
- **Structural Fix:** Canonical IPv6 comparison via `canonicalIpKey()` (backed by `expandIpv6()`) in [`vpn-vault.ts`](../edge-functions/_shared/vpn-vault.ts) treating missing entries as `api_unparseable` errors and rotating past revoked API keys (`status: "error"`); `REVOKE/GRANT` privilege gates replacing `auth.role()` checks in [`0003_retention_and_cron.sql`](../supabase/migrations/0003_retention_and_cron.sql); and strict exclusion of `user_metadata` in [`auth.ts`](../edge-functions/_shared/auth.ts).

## 11. Stamped-Session Graph Bypass, Unauthenticated Risk Poisoning & Omitted `visitor_id` Gaps
- **Root Cause:**
  1. Stamped-user Path A in [`verify-session`](../edge-functions/verify-session/handler.ts) skipped `checkDeviceIdentityGraph` and `checkIpAccountGraph` before linking devices, letting a stamped alt hijack another account's `visitor_id`.
  2. Unauthenticated `check-ip-security` wrote sightings and risk-score increments to arbitrary caller-supplied `?vid=` values, allowing permanent targeted DoS (`risk_score >= 50` with no decay job).
  3. Omitting optional `visitor_id` on `protected-action` bypassed `device_fingerprints.risk_score` checks and skipped risk penalties.
- **Structural Fix:** Enforced device/IP identity graphs on `verify-session` Path A prior to linking; removed all risk writes and sighting mutations from unauthenticated [`check-ip-security`](../edge-functions/check-ip-security/handler.ts) alongside scheduled quiet-period risk decay (`decay_device_risk_scores`); and added [`checkAnyLinkedDeviceSuspicious`](../edge-functions/_shared/security-db.ts) plus linked-device penalty propagation when `visitor_id` is omitted.

## 12. Hex IPv4-Mapped Bypass, Ban Downgrades, Streaming DoS & Single-Use Attestation `jti`
- **Root Cause:** Literal `::ffff:` string prefix checks missed hex (`::ffff:7f00:1`) and expanded (`0:0:0:0:0:ffff:127.0.0.1`) IPv4-mapped addresses; `ban_ip` overwrote permanent manual bans on conflict; `readBoundedJson` buffered bodies before checking `maxBytes`; and `attest-ip` `jti` claims were reusable for 120s.
- **Structural Fix:** Full `::ffff:0:0/96` unwrapping in both TS and PostgreSQL `inet` arithmetic; `UNIQUE (ip_key)` with non-downgrading `GREATEST` expiry preservation in `ban_ip`; `ReadableStream` chunk-bounded JSON reading in [`http.ts`](../edge-functions/_shared/http.ts); and single-use `jti` consumption via `register_nonce_once` in [`dual-stack.ts`](../edge-functions/_shared/dual-stack.ts).

## 13. Authenticated Cross-User `visitor_id` Poisoning, Device-Link TOCTOU & Rejected-Pool Cooldown
- **Root Cause:**
  1. Authenticated handlers (`verify-session`, `protected-action`) trusted caller-supplied `visitor_id` strings for risk-score penalties before proving device ownership—allowing an attacker knowing a victim's `visitor_id` to lock the victim out (`risk_score >= 50`) in two requests via Gate 8 replay or alt-account collision.
  2. `checkDeviceIdentityGraph` (`SELECT`) and `linkDeviceToAccount` (`UPSERT`) ran as separate non-locking round-trips with `PRIMARY KEY (user_id, visitor_id)`, allowing concurrent requests from two accounts to both bind the same fresh `visitor_id`.
  3. When every ProxyCheck key returned `401`/`403`/`status: "error"`, the vault breaker never tripped (`allQuotaExhausted = false`), causing full-pool upstream retry fan-out on every request.
- **Structural Fix:** Added [`penalizeOwnedOrLinkedDevice`](../edge-functions/_shared/security-db.ts) (routing penalties away from foreign `visitor_id`s onto the caller's own linked devices) alongside returning `linkedAccountIds` even on elevated-risk verdicts; added [`link_device_to_account_atomic`](../supabase/migrations/0002_atomic_security_rpcs.sql) serialized under `pg_advisory_xact_lock(hashtextextended('dev:' || p_visitor_id, 0))` with explicit `(now() AT TIME ZONE 'UTC')::date` quota rollovers; and added a `60s` rejected-key circuit breaker (`POOL_REJECTED_COOLDOWN_MS`) in [`vpn-vault.ts`](../edge-functions/_shared/vpn-vault.ts).
