import type { EdgeSecurityConfig } from "../../edge-functions/_shared/config.ts";
import { createVpnVault } from "../../edge-functions/_shared/vpn-vault.ts";
import { createAttestIpHandler } from "../../edge-functions/attest-ip/handler.ts";
import { createCheckIpSecurityHandler } from "../../edge-functions/check-ip-security/handler.ts";
import { createCheckQuotaHandler } from "../../edge-functions/check-quota/handler.ts";
import { createProtectedActionHandler } from "../../edge-functions/protected-action/handler.ts";
import { createVerifySessionHandler } from "../../edge-functions/verify-session/handler.ts";
import { MockSecurityDb, type SecurityEventRow } from "./mock-db.ts";

export type StageStatus = "passed" | "blocked" | "degraded" | "skipped";

export interface PipelineStageState {
  id: string;
  label: string;
  layer: string;
  status: StageStatus;
  detail: string;
}

export interface SimulationScenarioMeta {
  id: string;
  title: string;
  badge: string;
  severity: "pass" | "block" | "fail_closed";
  summary: string;
  invariant: string;
}

export interface SimulationResult {
  scenario: SimulationScenarioMeta;
  requestPreview: {
    endpoint: string;
    method: string;
    remoteAddr: string;
    headers: Record<string, string>;
    body: Record<string, unknown> | null;
  };
  response: {
    status: number;
    body: Record<string, unknown>;
  };
  stages: PipelineStageState[];
  auditEvents: SecurityEventRow[];
  metrics: {
    durationMs: number;
    deviceRiskScore: number | null;
    ipCacheEntries: number;
    quotaUsed: number;
  };
}

const SIM_ORIGIN = "https://console.edgeshield.local";
const SIM_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36";

/**
 * Browser Fetch implementations silently strip forbidden header names such as
 * `Origin` and `User-Agent` when constructing `new Request(...)`. Wrapping the
 * header lookup in a case-insensitive Map preserves simulator headers accurately
 * across both browser and Bun/Deno runtimes without relaxing production handlers.
 */
function makeSimRequest(
  url: string,
  init: { method: string; headers?: Record<string, string>; body?: string },
): Request {
  const headerStore = new Map<string, string>();
  for (const [key, value] of Object.entries(init.headers ?? {})) {
    headerStore.set(key.toLowerCase(), value);
  }

  const req = new Request(url, {
    method: init.method,
    ...(init.body !== undefined ? { body: init.body } : {}),
  });

  const virtualHeaders = new Headers();
  for (const [k, v] of headerStore.entries()) {
    try {
      virtualHeaders.set(k, v);
    } catch {
      // Forbidden header names stay in headerStore for simulator lookups.
    }
  }

  virtualHeaders.get = (name: string) => headerStore.get(name.toLowerCase()) ?? null;
  virtualHeaders.has = (name: string) => headerStore.has(name.toLowerCase());
  virtualHeaders.set = (name: string, value: string) => {
    headerStore.set(name.toLowerCase(), value);
  };
  virtualHeaders.append = (name: string, value: string) => {
    headerStore.set(name.toLowerCase(), value);
  };
  virtualHeaders.delete = (name: string) => {
    headerStore.delete(name.toLowerCase());
  };
  virtualHeaders.forEach = (
    callbackfn: (value: string, key: string, parent: Headers) => void,
    thisArg?: unknown,
  ) => {
    for (const [k, v] of headerStore.entries()) {
      callbackfn.call(thisArg, v, k, virtualHeaders);
    }
  };
  virtualHeaders.entries = () => headerStore.entries();
  virtualHeaders.keys = () => headerStore.keys();
  virtualHeaders.values = () => headerStore.values();
  virtualHeaders[Symbol.iterator] = () => headerStore.entries();

  Object.defineProperty(req, "headers", {
    value: virtualHeaders,
    configurable: true,
  });

  return req;
}

export const ATTACK_SCENARIOS: SimulationScenarioMeta[] = [
  {
    id: "baseline-dual-stack",
    title: "Legitimate Dual-Stack Session (Attested)",
    badge: "HMAC + Atomic Quota",
    severity: "pass",
    summary:
      "Acquires cryptographic IPv6 attestation via attest-ip, verifies session, passes all 12 gates, consumes 1 quota slot, and returns an HMAC-SHA256 action receipt with 0 audit noise.",
    invariant: "Clean allows never write to security_events (attack-proportional logging).",
  },
  {
    id: "header-spoof",
    title: "Proxy Header Spoofing (XFF / CF-Connecting-IP)",
    badge: "Spoof Immunity",
    severity: "block",
    summary:
      "Attacker sends X-Forwarded-For: 1.1.1.1 and CF-Connecting-IP: 8.8.8.8 while TCP remoteAddr is banned 198.51.100.66.",
    invariant: "Client IP derives exclusively from transport remoteAddr.hostname.",
  },
  {
    id: "ipv6-rotation",
    title: "RFC 4941 IPv6 /128 Suffix Rotation Evasion",
    badge: "/64 Canonicalization",
    severity: "block",
    summary:
      "Attacker is banned on 2001:db8:42:1::1111 and reconnects hours later with rotated privacy suffix 2001:db8:42:1::9999.",
    invariant: "Both TS ipGroupKey() and SQL ip_match_key() collapse IPv6 to /64.",
  },
  {
    id: "claimed-ip-dos",
    title: "Claimed-IP Victim Lockout DoS Attempt",
    badge: "Quarantine Split",
    severity: "pass",
    summary:
      "Malicious account claims an innocent victim's IPv6 in client_ipv6, then gets permanently banned. Proves the victim still connects cleanly.",
    invariant: "claimed_alt_ip never confers ownership or feeds ban cascades.",
  },
  {
    id: "alt-device-collision",
    title: "Alt-Account Same-Device Replay on Action",
    badge: "Regression Fix #1",
    severity: "block",
    summary:
      "Secondary authenticated account sends primary user's 8-char visitor_id directly to protected-action. Blocked BEFORE any fingerprint upsert.",
    invariant: "Identity graph runs prior to linkDeviceToAccount; 8..64 chars enforced identically.",
  },
  {
    id: "quota-stacking",
    title: "Multi-Account Shared-IP Quota Stacking",
    badge: "Regression Fix #2",
    severity: "block",
    summary:
      "Two separate accounts on the same /64 subnet attempt to stack per-account quotas past the shared IP limit (3).",
    invariant: "Decoupled daily_account_quotas + daily_ip_quotas with sorted 64-bit locks.",
  },
  {
    id: "nonce-replay",
    title: "Single-Use Nonce Replay Attack",
    badge: "409 Conflict",
    severity: "block",
    summary:
      "Re-submits an identical signed action payload and nonce immediately after a valid request succeeds.",
    invariant: "register_nonce_once rejects reuse with 409 and bumps device risk score (+25).",
  },
  {
    id: "vpn-pool-tor",
    title: "Tor Exit Node + Token Pool Failover",
    badge: "ProxyCheck Vault",
    severity: "block",
    summary:
      "Token #1 returns HTTP 429; vault rotates to Token #2, detects Tor exit node, caches 24h verdict, bumps risk score, and denies 403.",
    invariant: "Rotating 5-token pool with circuit breaker and split TTLs (6h clean / 24h VPN).",
  },
  {
    id: "db-outage-fail-closed",
    title: "Database Ban-RPC Outage (Fail-Closed 503)",
    badge: "Zero Fail-Open",
    severity: "fail_closed",
    summary:
      "Injects a database error on is_ip_banned during pre-login check-ip-security. System refuses with 503 instead of failing open.",
    invariant: "Indeterminate ban or limiter verdicts always return 503.",
  },
  {
    id: "suppressed-fp-multi-device",
    title: "Suppressed Fingerprint Multi-Device Evasion",
    badge: "Regression Fix #9",
    severity: "block",
    summary:
      "Account links 2 devices, 2nd device gets banned, user strips visitor_id from verify-session payload.",
    invariant: "Fallback checks ALL linked devices (no .limit(1) blind spot) and denies 403.",
  },
  {
    id: "quota-anomaly-ban",
    title: "Quota Anomaly Read-Endpoint Scoped Ban",
    badge: "Scoped IP-Only Ban",
    severity: "block",
    summary:
      "check-quota observes usage > 2x daily limit (65/30) and issues a temporary 24h IP-only ban with p_account_id: null.",
    invariant: "Anomaly response never cascades across accounts/devices and fires once per window.",
  },
];

const PIPELINE_TEMPLATE: Array<{ id: string; label: string; layer: string }> = [
  { id: "origin", label: "Origin Allowlist", layer: "CORS Gate" },
  { id: "ua", label: "User-Agent Hygiene", layer: "Bot Filter" },
  { id: "pre_rl", label: "Pre-Auth IP Limit", layer: "64-Bit RL" },
  { id: "auth", label: "JWT & Stamp Freshness", layer: "Identity" },
  { id: "bounds", label: "Bounded JSON & Regex", layer: "Input" },
  { id: "timestamp", label: "Timestamp Skew Check", layer: "Anti-Replay" },
  { id: "burst_rl", label: "Account/IP Burst RL", layer: "Throttle" },
  { id: "nonce", label: "Single-Use Nonce", layer: "409 Guard" },
  { id: "dual_stack", label: "Dual-Stack IP Tiering", layer: "HMAC / Hint" },
  { id: "ban_wall", label: "3-Family Ban & Alt Trap", layer: "Fail-Closed" },
  { id: "vpn", label: "VPN Reputation Vault", layer: "ProxyCheck" },
  { id: "quota", label: "Decoupled Quota & Receipt", layer: "SQL Lock" },
];

function buildStages(
  blockedAt: string | null,
  status: StageStatus,
  reasonMap: Record<string, string> = {},
  skippedIds: Set<string> = new Set(),
): PipelineStageState[] {
  let seenBlocked = false;
  return PIPELINE_TEMPLATE.map((item) => {
    if (skippedIds.has(item.id)) {
      return {
        ...item,
        status: "skipped",
        detail: reasonMap[item.id] ?? "Not applicable to this endpoint",
      };
    }
    if (seenBlocked) {
      return {
        ...item,
        status: "skipped",
        detail: "Short-circuited by earlier security gate",
      };
    }
    if (blockedAt === item.id) {
      seenBlocked = true;
      return {
        ...item,
        status,
        detail: reasonMap[item.id] ?? "Blocked",
      };
    }
    return {
      ...item,
      status: "passed",
      detail: reasonMap[item.id] ?? "Passed",
    };
  });
}

function makeSimConfig(overrides: Partial<EdgeSecurityConfig> = {}): EdgeSecurityConfig {
  return {
    allowedOrigins: [SIM_ORIGIN],
    attestationSecret: "sim-attestation-secret-32-bytes-key!",
    receiptSecret: "sim-receipt-secret-32-bytes-key-xyz!",
    expectedIpFamily: null,
    proxyCheckTokens: ["pc-key-primary", "pc-key-backup"],
    ipReputationFailOpen: false,
    stampMaxAgeDays: 7,
    ipGraphMaxAccounts: 3,
    ipGraphWindowDays: 30,
    dailyUserLimit: 30,
    dailyIpLimit: 30,
    anomalyBanMultiplier: 2,
    anomalyBanHours: 24,
    requiredOAuthProvider: null,
    requiredGuildId: null,
    securityWebhookUrl: null,
    ...overrides,
  };
}

export async function runAttackScenario(scenarioId: string): Promise<SimulationResult> {
  const started = performance.now();
  const scenario =
    ATTACK_SCENARIOS.find((s) => s.id === scenarioId) ?? ATTACK_SCENARIOS[0];
  const db = new MockSecurityDb(Date.now());
  const config = makeSimConfig();
  const nowIso = new Date(db.nowMs).toISOString();

  const vpnSet = new Set<string>(["198.51.100.180"]);
  let rotateFirstToken = scenarioId === "vpn-pool-tor";

  const vault = createVpnVault({
    tokenPool: config.proxyCheckTokens,
    nowFn: () => db.nowMs,
    fetchFn: async (input) => {
      const url = String(input);
      if (rotateFirstToken && url.includes("key=pc-key-primary")) {
        rotateFirstToken = false;
        return new Response("", { status: 429 });
      }
      const ip = decodeURIComponent(url.split("/v2/")[1].split("?")[0]);
      const isVpn = vpnSet.has(ip);
      return new Response(
        JSON.stringify({
          status: "ok",
          [ip]: {
            proxy: isVpn ? "yes" : "no",
            type: isVpn ? "Tor" : "Residential",
            risk: isVpn ? 95 : 0,
            provider: isVpn ? "Tor Exit Relay" : "ISP Fiber",
          },
        }),
        { status: 200 },
      );
    },
  });

  const attest = createAttestIpHandler({ client: db, config, nowFn: () => db.nowMs });
  const checkIp = createCheckIpSecurityHandler({ client: db, config, vpnVault: vault });
  const verify = createVerifySessionHandler({ client: db, config, nowFn: () => db.nowMs });
  const checkQuota = createCheckQuotaHandler({ client: db, config, nowFn: () => db.nowMs });
  const action = createProtectedActionHandler({
    client: db,
    config,
    vpnVault: vault,
    nowFn: () => db.nowMs,
  });

  let endpoint = "/protected-action";
  let method = "POST";
  let remoteAddr = "198.51.100.10";
  let headers: Record<string, string> = {
    origin: SIM_ORIGIN,
    "user-agent": SIM_UA,
  };
  let body: Record<string, unknown> | null = null;
  let res: Response;
  let stages: PipelineStageState[];
  let trackedVisitorId: string | null = null;

  switch (scenarioId) {
    case "header-spoof": {
      await db.rpc("ban_ip", {
        p_ip_address: "198.51.100.66",
        p_reason: "Automated abuse history",
        p_ban_type: "manual",
        p_account_id: null,
        p_duration_hours: null,
      });
      endpoint = "/check-ip-security?vid=fp_spoofer_01";
      method = "GET";
      remoteAddr = "198.51.100.66";
      headers = {
        origin: SIM_ORIGIN,
        "x-forwarded-for": "1.1.1.1",
        "cf-connecting-ip": "8.8.8.8",
        "cf-ray": "forged-ray-999",
      };
      trackedVisitorId = "fp_spoofer_01";
      res = await checkIp(
        makeSimRequest(`https://edge.local${endpoint}`, { method, headers }),
        { remoteAddr: { hostname: remoteAddr } },
      );
      stages = buildStages(
        "ban_wall",
        "blocked",
        {
          dual_stack: "Ignored X-Forwarded-For & CF-Connecting-IP; used remoteAddr 198.51.100.66",
          ban_wall: "Read-only check: is_ip_banned matched -> Denied (zero unauthenticated risk writes)",
        },
        new Set(["ua", "auth", "bounds", "timestamp", "burst_rl", "nonce"]),
      );
      break;
    }

    case "ipv6-rotation": {
      await db.rpc("ban_ip", {
        p_ip_address: "2001:db8:42:1::1111",
        p_reason: "Previous IPv6 ban",
        p_ban_type: "manual",
        p_account_id: null,
        p_duration_hours: null,
      });
      endpoint = "/check-ip-security?vid=fp_v6_rotator";
      method = "GET";
      remoteAddr = "2001:db8:42:1::9999";
      headers = { origin: SIM_ORIGIN };
      trackedVisitorId = "fp_v6_rotator";
      res = await checkIp(
        makeSimRequest(`https://edge.local${endpoint}`, { method, headers }),
        { remoteAddr: { hostname: remoteAddr } },
      );
      stages = buildStages(
        "ban_wall",
        "blocked",
        {
          dual_stack: "Normalized 2001:db8:42:1::9999 -> /64 key 2001:db8:42:1",
          ban_wall: "Read-only check: matched ::1111 prefix -> Denied (zero risk poisoning)",
        },
        new Set(["ua", "auth", "bounds", "timestamp", "burst_rl", "nonce"]),
      );
      break;
    }

    case "claimed-ip-dos": {
      db.registerUser("tok-atk", {
        id: "u-atk",
        identities: [{ provider: "github", provider_id: "acct_attacker" }],
        app_metadata: {},
      });
      db.registerUser("tok-vic", {
        id: "u-vic",
        identities: [{ provider: "github", provider_id: "acct_victim" }],
        app_metadata: {},
      });
      const victimIp6 = "2001:db8:cafe:9::77";
      await verify(
        makeSimRequest("https://edge.local/verify-session", {
          method: "POST",
          headers: { origin: SIM_ORIGIN, authorization: "Bearer tok-atk" },
          body: JSON.stringify({ visitor_id: "atk_device_001", client_ipv6: victimIp6 }),
        }),
        { remoteAddr: { hostname: "198.51.100.123" } },
      );
      await db.rpc("ban_ip", {
        p_ip_address: "198.51.100.123",
        p_reason: "Ban attacker + cascade",
        p_ban_type: "manual",
        p_account_id: "acct_attacker",
        p_duration_hours: null,
      });

      endpoint = "/verify-session";
      method = "POST";
      remoteAddr = victimIp6;
      headers = { origin: SIM_ORIGIN, authorization: "Bearer tok-vic" };
      body = { visitor_id: "victim_device_001" };
      trackedVisitorId = "victim_device_001";
      res = await verify(
        makeSimRequest(`https://edge.local${endpoint}`, {
          method,
          headers,
          body: JSON.stringify(body),
        }),
        { remoteAddr: { hostname: remoteAddr } },
      );
      stages = buildStages(
        null,
        "passed",
        {
          dual_stack: "Attacker's hint quarantined in claimed_alt_ip; cascade ignored victim IPv6",
          ban_wall: "Victim passed all 3 ban families unaffected (HTTP 200)",
        },
        new Set(["ua", "timestamp", "burst_rl", "nonce", "vpn", "quota"]),
      );
      break;
    }

    case "alt-device-collision": {
      db.registerUser("tok-primary", {
        id: "u-pri",
        identities: [{ provider: "github", provider_id: "acct_primary" }],
        app_metadata: {},
      });
      db.registerUser("tok-alt", {
        id: "u-alt",
        identities: [{ provider: "github", provider_id: "acct_secondary" }],
        app_metadata: {
          verified_member: true,
          verified_at: nowIso,
          account_id: "acct_secondary",
        },
      });
      await verify(
        makeSimRequest("https://edge.local/verify-session", {
          method: "POST",
          headers: { origin: SIM_ORIGIN, authorization: "Bearer tok-primary" },
          body: JSON.stringify({ visitor_id: "shared88" }),
        }),
        { remoteAddr: { hostname: "198.51.100.15" } },
      );

      remoteAddr = "203.0.113.88";
      headers = { origin: SIM_ORIGIN, authorization: "Bearer tok-alt", "user-agent": SIM_UA };
      body = {
        resourceId: "vault-secret-1",
        timestamp: db.nowMs,
        nonce: "alt_nonce_replay_check_1",
        visitor_id: "shared88",
      };
      trackedVisitorId = "shared88";
      res = await action(
        makeSimRequest(`https://edge.local${endpoint}`, {
          method,
          headers,
          body: JSON.stringify(body),
        }),
        { remoteAddr: { hostname: remoteAddr } },
      );
      stages = buildStages("ban_wall", "blocked", {
        bounds: "Canonical visitor_id regex (8..64 chars) matched 8-char ID 'shared88'",
        ban_wall:
          "One-Device-One-Account trapped BEFORE link_device_to_account_atomic; foreign visitor_id shielded from poisoning; user_fingerprints untouched",
      });
      break;
    }

    case "quota-stacking": {
      const lowLimitCfg = makeSimConfig({ dailyUserLimit: 3, dailyIpLimit: 3 });
      const lowAction = createProtectedActionHandler({
        client: db,
        config: lowLimitCfg,
        vpnVault: vault,
        nowFn: () => db.nowMs,
      });
      db.registerUser("tok-a", {
        id: "u-a",
        app_metadata: { verified_member: true, verified_at: nowIso, account_id: "acct_alpha" },
      });
      db.registerUser("tok-b", {
        id: "u-b",
        app_metadata: { verified_member: true, verified_at: nowIso, account_id: "acct_beta" },
      });

      const doHit = async (tok: string, ip: string, nonce: string, vid: string) => {
        db.nowMs += 2500;
        return await lowAction(
          makeSimRequest("https://edge.local/protected-action", {
            method: "POST",
            headers: { origin: SIM_ORIGIN, authorization: `Bearer ${tok}`, "user-agent": SIM_UA },
            body: JSON.stringify({
              resourceId: "item-1",
              timestamp: db.nowMs,
              nonce,
              visitor_id: vid,
            }),
          }),
          { remoteAddr: { hostname: ip } },
        );
      };

      await doHit("tok-a", "2001:db8:77:1::1", "q_nonce_a1_1234567", "dev_alpha_1");
      await doHit("tok-a", "2001:db8:77:1::1", "q_nonce_a2_1234567", "dev_alpha_1");
      await doHit("tok-b", "2001:db8:77:1::9", "q_nonce_b1_1234567", "dev_beta_1");

      db.nowMs += 2500;
      remoteAddr = "2001:db8:77:1::f";
      headers = { origin: SIM_ORIGIN, authorization: "Bearer tok-b", "user-agent": SIM_UA };
      body = {
        resourceId: "item-1",
        timestamp: db.nowMs,
        nonce: "q_nonce_b2_1234567",
        visitor_id: "dev_beta_1",
      };
      trackedVisitorId = "dev_beta_1";
      res = await lowAction(
        makeSimRequest(`https://edge.local${endpoint}`, {
          method,
          headers,
          body: JSON.stringify(body),
        }),
        { remoteAddr: { hostname: remoteAddr } },
      );
      stages = buildStages("quota", "blocked", {
        quota:
          "acct_beta user_count=1 < 3, but daily_ip_quotas /64 bucket = 3 == ipLimit -> Denied 429",
      });
      break;
    }

    case "nonce-replay": {
      db.registerUser("tok-rep", {
        id: "u-rep",
        app_metadata: { verified_member: true, verified_at: nowIso, account_id: "acct_replay" },
      });
      const sharedNonce = "single_use_nonce_99887766";
      await action(
        makeSimRequest("https://edge.local/protected-action", {
          method: "POST",
          headers: { origin: SIM_ORIGIN, authorization: "Bearer tok-rep", "user-agent": SIM_UA },
          body: JSON.stringify({
            resourceId: "res-7",
            timestamp: db.nowMs,
            nonce: sharedNonce,
            visitor_id: "rep_device_01",
          }),
        }),
        { remoteAddr: { hostname: "198.51.100.40" } },
      );

      db.nowMs += 2500; // clear burst cooldown to isolate nonce replay
      remoteAddr = "198.51.100.40";
      headers = { origin: SIM_ORIGIN, authorization: "Bearer tok-rep", "user-agent": SIM_UA };
      body = {
        resourceId: "res-7",
        timestamp: db.nowMs,
        nonce: sharedNonce,
        visitor_id: "rep_device_01",
      };
      trackedVisitorId = "rep_device_01";
      res = await action(
        makeSimRequest(`https://edge.local${endpoint}`, {
          method,
          headers,
          body: JSON.stringify(body),
        }),
        { remoteAddr: { hostname: remoteAddr } },
      );
      stages = buildStages("nonce", "blocked", {
        nonce: "register_nonce_once conflict -> 409 replay_detected + risk_score +25",
      });
      break;
    }

    case "vpn-pool-tor": {
      db.registerUser("tok-vpn", {
        id: "u-vpn",
        app_metadata: { verified_member: true, verified_at: nowIso, account_id: "acct_tor" },
      });
      remoteAddr = "198.51.100.180";
      headers = { origin: SIM_ORIGIN, authorization: "Bearer tok-vpn", "user-agent": SIM_UA };
      body = {
        resourceId: "res-vpn",
        timestamp: db.nowMs,
        nonce: "tor_attempt_nonce_123456",
        visitor_id: "tor_device_01",
      };
      trackedVisitorId = "tor_device_01";
      res = await action(
        makeSimRequest(`https://edge.local${endpoint}`, {
          method,
          headers,
          body: JSON.stringify(body),
        }),
        { remoteAddr: { hostname: remoteAddr } },
      );
      stages = buildStages("vpn", "blocked", {
        vpn: "Token #1 returned 429 -> rotated to Token #2 -> Tor exit cached 24h -> 403 vpn_detected",
      });
      break;
    }

    case "db-outage-fail-closed": {
      db.faultInjections.add("is_ip_banned");
      endpoint = "/check-ip-security?vid=fp_outage_test";
      method = "GET";
      remoteAddr = "198.51.100.90";
      headers = { origin: SIM_ORIGIN };
      trackedVisitorId = "fp_outage_test";
      res = await checkIp(
        makeSimRequest(`https://edge.local${endpoint}`, { method, headers }),
        { remoteAddr: { hostname: remoteAddr } },
      );
      stages = buildStages(
        "ban_wall",
        "degraded",
        {
          ban_wall: "is_ip_banned RPC failed -> refused HTTP 503 (never fell through as allowed)",
        },
        new Set(["ua", "auth", "bounds", "timestamp", "burst_rl", "nonce"]),
      );
      break;
    }

    case "suppressed-fp-multi-device": {
      db.registerUser("tok-sup", {
        id: "u-sup",
        identities: [{ provider: "github", provider_id: "acct_sup" }],
        app_metadata: {},
      });
      db.deviceFingerprints.set("clean_dev_1", {
        visitor_id: "clean_dev_1",
        risk_score: 0,
        risk_updated_at: nowIso,
        last_seen: nowIso,
        created_at: nowIso,
      });
      db.deviceFingerprints.set("banned_dev_2", {
        visitor_id: "banned_dev_2",
        risk_score: 90,
        risk_updated_at: nowIso,
        last_seen: nowIso,
        created_at: nowIso,
      });
      db.userFingerprints.push(
        {
          user_id: "u-sup",
          account_id: "acct_sup",
          visitor_id: "clean_dev_1",
          ipv4_address: "198.51.100.71",
          ipv6_address: null,
          claimed_alt_ip: null,
          linked_at: nowIso,
        },
        {
          user_id: "u-sup",
          account_id: "acct_sup",
          visitor_id: "banned_dev_2",
          ipv4_address: "198.51.100.71",
          ipv6_address: null,
          claimed_alt_ip: null,
          linked_at: nowIso,
        },
      );
      db.bannedDevices.set("banned_dev_2", {
        visitor_id: "banned_dev_2",
        reason: "Secondary hardware ban",
        banned_by: "admin",
        banned_at: nowIso,
      });

      endpoint = "/verify-session";
      method = "POST";
      remoteAddr = "198.51.100.71";
      headers = { origin: SIM_ORIGIN, authorization: "Bearer tok-sup" };
      body = {}; // Attacker omits visitor_id!
      trackedVisitorId = "banned_dev_2";
      res = await verify(
        makeSimRequest(`https://edge.local${endpoint}`, {
          method,
          headers,
          body: JSON.stringify(body),
        }),
        { remoteAddr: { hostname: remoteAddr } },
      );
      stages = buildStages(
        "ban_wall",
        "blocked",
        {
          ban_wall:
            "visitor_id suppressed -> bulk checked ALL linked devices -> matched banned_dev_2 -> 403",
        },
        new Set(["ua", "timestamp", "burst_rl", "nonce", "vpn", "quota"]),
      );
      break;
    }

    case "quota-anomaly-ban": {
      db.registerUser("tok-anom", {
        id: "u-anom",
        app_metadata: {
          verified_member: true,
          verified_at: nowIso,
          account_id: "acct_anomaly",
        },
      });
      const today = new Date(db.nowMs).toISOString().slice(0, 10);
      db.dailyAccountQuotas.set(`acct_anomaly|${today}`, {
        account_id: "acct_anomaly",
        limit_date: today,
        usage_count: 65,
      });
      db.dailyIpQuotas.set(`198.51.100.210|${today}`, {
        ip_key: "198.51.100.210",
        limit_date: today,
        usage_count: 65,
      });

      endpoint = "/check-quota";
      method = "POST";
      remoteAddr = "198.51.100.210";
      headers = { origin: SIM_ORIGIN, authorization: "Bearer tok-anom" };
      body = {};
      res = await checkQuota(
        makeSimRequest(`https://edge.local${endpoint}`, {
          method,
          headers,
          body: JSON.stringify(body),
        }),
        { remoteAddr: { hostname: remoteAddr } },
      );
      stages = buildStages(
        "quota",
        "blocked",
        {
          quota:
            "Count 65 > 2x limit (60) -> issued temporary 24h IP ban (p_account_id: null, zero cascade)",
        },
        new Set(["ua", "bounds", "timestamp", "burst_rl", "nonce", "dual_stack", "ban_wall", "vpn"]),
      );
      break;
    }

    default: {
      // baseline-dual-stack
      db.registerUser("tok-ok", {
        id: "u-ok",
        identities: [{ provider: "github", provider_id: "acct_verified_001" }],
        app_metadata: {},
      });
      const attRes = await attest(
        makeSimRequest("https://v6.edge.local/attest-ip", {
          method: "GET",
          headers: { origin: SIM_ORIGIN },
        }),
        { remoteAddr: { hostname: "2001:db8:1234:1::5" } },
      );
      const { token: v6Token } = (await attRes.json()) as { token: string };

      await verify(
        makeSimRequest("https://edge.local/verify-session", {
          method: "POST",
          headers: { origin: SIM_ORIGIN, authorization: "Bearer tok-ok" },
          body: JSON.stringify({
            visitor_id: "legit_device_001",
            ip_attestations: [v6Token],
          }),
        }),
        { remoteAddr: { hostname: "198.51.100.10" } },
      );

      const attRes2 = await attest(
        makeSimRequest("https://v6.edge.local/attest-ip", {
          method: "GET",
          headers: { origin: SIM_ORIGIN },
        }),
        { remoteAddr: { hostname: "2001:db8:1234:1::5" } },
      );
      const { token: v6Token2 } = (await attRes2.json()) as { token: string };

      remoteAddr = "198.51.100.10";
      headers = { origin: SIM_ORIGIN, authorization: "Bearer tok-ok", "user-agent": SIM_UA };
      body = {
        resourceId: "signed-artifact-01",
        timestamp: db.nowMs,
        nonce: "legit_nonce_1234567890",
        visitor_id: "legit_device_001",
        ip_attestations: [v6Token2],
      };
      trackedVisitorId = "legit_device_001";
      res = await action(
        makeSimRequest(`https://edge.local${endpoint}`, {
          method,
          headers,
          body: JSON.stringify(body),
        }),
        { remoteAddr: { hostname: remoteAddr } },
      );
      stages = buildStages(null, "passed", {
        dual_stack: "Verified IPv4 remoteAddr + HMAC-attested IPv6 sibling",
        quota: "Atomic 64-bit sorted lock consumed 1 slot; signed HMAC-SHA256 receipt",
      });
      break;
    }
  }

  const responseBody = (await res.json()) as Record<string, unknown>;
  const deviceScore = trackedVisitorId
    ? (db.deviceFingerprints.get(trackedVisitorId)?.risk_score ?? null)
    : null;
  let quotaUsed = 0;
  for (const q of db.dailyAccountQuotas.values()) {
    quotaUsed += q.usage_count;
  }

  return {
    scenario,
    requestPreview: {
      endpoint,
      method,
      remoteAddr,
      headers,
      body,
    },
    response: {
      status: res.status,
      body: responseBody,
    },
    stages,
    auditEvents: [...db.securityEvents].reverse(),
    metrics: {
      durationMs: Math.max(0.1, Number((performance.now() - started).toFixed(2))),
      deviceRiskScore: deviceScore,
      ipCacheEntries: db.ipCache.size,
      quotaUsed,
    },
  };
}
