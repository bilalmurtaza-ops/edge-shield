import { describe, expect, test } from "bun:test";
import { signIpAttestation } from "../edge-functions/_shared/attestation.ts";
import type { EdgeSecurityConfig } from "../edge-functions/_shared/config.ts";
import { resolveDualStackIps } from "../edge-functions/_shared/dual-stack.ts";
import { createVpnVault } from "../edge-functions/_shared/vpn-vault.ts";
import { createAttestIpHandler } from "../edge-functions/attest-ip/handler.ts";
import { createCheckIpSecurityHandler } from "../edge-functions/check-ip-security/handler.ts";
import { createCheckQuotaHandler } from "../edge-functions/check-quota/handler.ts";
import { createProtectedActionHandler } from "../edge-functions/protected-action/handler.ts";
import { createVerifySessionHandler } from "../edge-functions/verify-session/handler.ts";
import { MockSecurityDb } from "./helpers/mock-db.ts";

const ORIGIN = "https://app.example.test";
const BROWSER_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36";

function makeConfig(overrides: Partial<EdgeSecurityConfig> = {}): EdgeSecurityConfig {
  return {
    allowedOrigins: [ORIGIN],
    attestationSecret: "attest-secret-32-bytes-minimum-key-123",
    receiptSecret: "receipt-secret-32-bytes-minimum-key-123",
    expectedIpFamily: null,
    proxyCheckTokens: ["proxy-test-token"],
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

function makeHandlers(db: MockSecurityDb, config: EdgeSecurityConfig, vpnIps = new Set<string>(), apiDown = false) {
  const vault = createVpnVault({
    tokenPool: config.proxyCheckTokens,
    nowFn: () => db.nowMs,
    fetchFn: async (input) => {
      if (apiDown) return new Response("", { status: 500 });
      const ip = decodeURIComponent(String(input).split("/v2/")[1].split("?")[0]);
      const isVpn = vpnIps.has(ip);
      return new Response(
        JSON.stringify({
          status: "ok",
          [ip]: {
            proxy: isVpn ? "yes" : "no",
            type: isVpn ? "VPN" : "Residential",
            risk: isVpn ? 90 : 0,
          },
        }),
        { status: 200 },
      );
    },
  });

  return {
    attest: createAttestIpHandler({ client: db, config, nowFn: () => db.nowMs }),
    checkIp: createCheckIpSecurityHandler({ client: db, config, vpnVault: vault }),
    verify: createVerifySessionHandler({ client: db, config, nowFn: () => db.nowMs }),
    checkQuota: createCheckQuotaHandler({ client: db, config, nowFn: () => db.nowMs }),
    action: createProtectedActionHandler({
      client: db,
      config,
      vpnVault: vault,
      nowFn: () => db.nowMs,
    }),
  };
}

describe("End-to-end adversarial pipeline & 12 bug-fix regressions", () => {
  test("Origin allowlist blocks disallowed origin BEFORE OPTIONS preflight", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    const { checkIp, action } = makeHandlers(db, makeConfig());

    const preflightBad = await checkIp(
      new Request("https://edge.example/check-ip-security", {
        method: "OPTIONS",
        headers: { origin: "https://evil.attacker" },
      }),
      { remoteAddr: { hostname: "198.51.100.10" } },
    );
    expect(preflightBad.status).toBe(403);
    expect(preflightBad.headers.get("access-control-allow-origin")).toBeNull();

    const preflightGood = await action(
      new Request("https://edge.example/protected-action", {
        method: "OPTIONS",
        headers: { origin: ORIGIN },
      }),
      { remoteAddr: { hostname: "198.51.100.10" } },
    );
    expect(preflightGood.status).toBe(204);
    expect(preflightGood.headers.get("access-control-allow-origin")).toBe(ORIGIN);
  });

  test("Regression #1 & #4: protected-action blocks alt-account reusing another account's visitor_id (even 8-char ID) BEFORE upserting user_fingerprints", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    const config = makeConfig();
    const { verify, action } = makeHandlers(db, config);

    db.registerUser("tok-victim", {
      id: "uuid-victim",
      identities: [{ provider: "github", provider_id: "acct_victim_001" }],
      app_metadata: {},
    });
    db.registerUser("tok-alt", {
      id: "uuid-alt",
      identities: [{ provider: "github", provider_id: "acct_alt_002" }],
      app_metadata: {},
    });

    // 8-char visitor_id must still be enforced everywhere
    const shortVisitorId = "vis_1234";

    const res1 = await verify(
      new Request("https://edge.example/verify-session", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-victim" },
        body: JSON.stringify({ visitor_id: shortVisitorId }),
      }),
      { remoteAddr: { hostname: "198.51.100.20" } },
    );
    expect(res1.status).toBe(200);

    // Alt account authenticates with another device first so it gets a stamp,
    // then calls protected-action presenting victim's 8-char visitor_id!
    const resAltSetup = await verify(
      new Request("https://edge.example/verify-session", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-alt" },
        body: JSON.stringify({ visitor_id: "alt_device_888" }),
      }),
      { remoteAddr: { hostname: "203.0.113.55" } },
    );
    expect(resAltSetup.status).toBe(200);

    const attack = await action(
      new Request("https://edge.example/protected-action", {
        method: "POST",
        headers: {
          origin: ORIGIN,
          authorization: "Bearer tok-alt",
          "user-agent": BROWSER_UA,
        },
        body: JSON.stringify({
          resourceId: "res-1",
          timestamp: db.nowMs,
          nonce: "alt_attack_nonce_123456",
          visitor_id: shortVisitorId,
        }),
      }),
      { remoteAddr: { hostname: "203.0.113.55" } },
    );

    expect(attack.status).toBe(403);
    expect((await attack.json()).error).toBe("suspicious_device");

    // Ensure victim's device was NEVER linked to uuid-alt in user_fingerprints!
    const poisoned = db.userFingerprints.find(
      (uf) => uf.user_id === "uuid-alt" && uf.visitor_id === shortVisitorId,
    );
    expect(poisoned).toBeUndefined();
  });

  test("Regression #2: decoupled daily_ip_quotas blocks multi-account quota stacking on one /64", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    const config = makeConfig({ dailyUserLimit: 3, dailyIpLimit: 4 });
    const { action } = makeHandlers(db, config);

    const nowIso = new Date(db.nowMs).toISOString();
    db.registerUser("tok-1", {
      id: "u1",
      identities: [{ provider: "github", provider_id: "acct_1" }],
      app_metadata: { verified_member: true, verified_at: nowIso, account_id: "acct_1" },
    });
    db.registerUser("tok-2", {
      id: "u2",
      identities: [{ provider: "github", provider_id: "acct_2" }],
      app_metadata: { verified_member: true, verified_at: nowIso, account_id: "acct_2" },
    });

    const callAction = async (token: string, ip: string, nonce: string, vid: string) => {
      db.nowMs += 3000;
      return await action(
        new Request("https://edge.example/protected-action", {
          method: "POST",
          headers: { origin: ORIGIN, authorization: `Bearer ${token}`, "user-agent": BROWSER_UA },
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

    // Account 1 spends 2 units from 2001:db8:99:1::11
    expect((await callAction("tok-1", "2001:db8:99:1::11", "nonce_a1_1234567890", "device_one_1")).status).toBe(200);
    expect((await callAction("tok-1", "2001:db8:99:1::11", "nonce_a2_1234567890", "device_one_1")).status).toBe(200);

    // Account 2 rotates IPv6 suffix on SAME /64 and spends 2 more -> IP SUM hits 4
    expect((await callAction("tok-2", "2001:db8:99:1::99", "nonce_b1_1234567890", "device_two_2")).status).toBe(200);
    expect((await callAction("tok-2", "2001:db8:99:1::aa", "nonce_b2_1234567890", "device_two_2")).status).toBe(200);

    // 5th call from Account 2 (userCount=2 < 3, but IP SUM=4 == ipLimit 4) MUST BE BLOCKED!
    const blocked = await callAction("tok-2", "2001:db8:99:1::bb", "nonce_b3_1234567890", "device_two_2");
    expect(blocked.status).toBe(429);
    expect((await blocked.json()).error).toBe("daily_quota_exceeded");
  });

  test("Regression #5, #6, #7, #8: protected-action enforces pre-auth RL, banned_accounts, stamp expiry & fail-closed VPN 503", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    const config = makeConfig({ stampMaxAgeDays: 7 });
    const { action } = makeHandlers(db, config, new Set(), true); // VPN API down!

    const expiredIso = new Date(db.nowMs - 8 * 86_400_000).toISOString();
    const freshIso = new Date(db.nowMs).toISOString();

    db.registerUser("tok-expired", {
      id: "u-exp",
      app_metadata: { verified_member: true, verified_at: expiredIso, account_id: "acct_exp" },
    });
    db.registerUser("tok-banned-acct", {
      id: "u-ban",
      app_metadata: { verified_member: true, verified_at: freshIso, account_id: "acct_banned" },
    });
    db.bannedAccounts.set("acct_banned", {
      account_id: "acct_banned",
      reason: "Banned account",
      banned_by: "admin",
      banned_at: freshIso,
    });
    db.registerUser("tok-fresh", {
      id: "u-fresh",
      app_metadata: { verified_member: true, verified_at: freshIso, account_id: "acct_fresh" },
    });

    // Stamp expiry rejected with 403 stamp_expired
    const expRes = await action(
      new Request("https://edge.example/protected-action", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-expired", "user-agent": BROWSER_UA },
        body: JSON.stringify({
          resourceId: "r1",
          timestamp: db.nowMs,
          nonce: "exp_nonce_1234567890",
        }),
      }),
      { remoteAddr: { hostname: "198.51.100.31" } },
    );
    expect(expRes.status).toBe(403);
    expect((await expRes.json()).error).toBe("stamp_expired");

    // VPN outage fails CLOSED (503) rather than letting tok-fresh succeed
    const vpnOutageRes = await action(
      new Request("https://edge.example/protected-action", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-fresh", "user-agent": BROWSER_UA },
        body: JSON.stringify({
          resourceId: "r1",
          timestamp: db.nowMs,
          nonce: "vpn_fail_nonce_123456",
          visitor_id: "fresh_vid_001",
        }),
      }),
      { remoteAddr: { hostname: "198.51.100.32" } },
    );
    expect(vpnOutageRes.status).toBe(503);

    // Put clean cache entry for 198.51.100.33 so VPN succeeds, then test banned_accounts
    db.ipCache.set("198.51.100.33", {
      ip_key: "198.51.100.33",
      is_vpn: false,
      proxy_type: "Residential",
      provider: "ISP",
      risk_score: 0,
      last_checked: freshIso,
    });
    const acctBanRes = await action(
      new Request("https://edge.example/protected-action", {
        method: "POST",
        headers: {
          origin: ORIGIN,
          authorization: "Bearer tok-banned-acct",
          "user-agent": BROWSER_UA,
        },
        body: JSON.stringify({
          resourceId: "r1",
          timestamp: db.nowMs,
          nonce: "ban_acct_nonce_12345",
          visitor_id: "banned_acct_vid",
        }),
      }),
      { remoteAddr: { hostname: "198.51.100.33" } },
    );
    expect(acctBanRes.status).toBe(403);
    expect((await acctBanRes.json()).error).toBe("account_banned");

    // Pre-auth IP RL stops invalid-token spam at 60/min BEFORE auth.getUser()
    for (let i = 0; i < 60; i++) {
      await action(
        new Request("https://edge.example/protected-action", {
          method: "POST",
          headers: { origin: ORIGIN, authorization: "Bearer bogus-jwt", "user-agent": BROWSER_UA },
          body: "{}",
        }),
        { remoteAddr: { hostname: "198.51.100.250" } },
      );
    }
    const flooded = await action(
      new Request("https://edge.example/protected-action", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer bogus-jwt", "user-agent": BROWSER_UA },
        body: "{}",
      }),
      { remoteAddr: { hostname: "198.51.100.250" } },
    );
    expect(flooded.status).toBe(429);
  });

  test("Regression #9: no-fingerprint fallback catches ban on 2nd linked device (no .limit(1) blind spot)", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    const config = makeConfig();
    const { verify } = makeHandlers(db, config);

    db.registerUser("tok-multi", {
      id: "u-multi",
      identities: [{ provider: "github", provider_id: "acct_multi" }],
      app_metadata: {},
    });

    // User has 2 devices; 2nd device is banned
    db.deviceFingerprints.set("clean_device_1", {
      visitor_id: "clean_device_1",
      risk_score: 0,
      risk_updated_at: new Date(db.nowMs).toISOString(),
      last_seen: new Date(db.nowMs).toISOString(),
      created_at: new Date(db.nowMs).toISOString(),
    });
    db.deviceFingerprints.set("banned_device_2", {
      visitor_id: "banned_device_2",
      risk_score: 80,
      risk_updated_at: new Date(db.nowMs).toISOString(),
      last_seen: new Date(db.nowMs).toISOString(),
      created_at: new Date(db.nowMs).toISOString(),
    });
    db.userFingerprints.push(
      {
        user_id: "u-multi",
        account_id: "acct_multi",
        visitor_id: "clean_device_1",
        ipv4_address: "198.51.100.70",
        ipv6_address: null,
        claimed_alt_ip: null,
        linked_at: new Date(db.nowMs).toISOString(),
      },
      {
        user_id: "u-multi",
        account_id: "acct_multi",
        visitor_id: "banned_device_2",
        ipv4_address: "198.51.100.70",
        ipv6_address: null,
        claimed_alt_ip: null,
        linked_at: new Date(db.nowMs).toISOString(),
      },
    );
    db.bannedDevices.set("banned_device_2", {
      visitor_id: "banned_device_2",
      reason: "Secondary device evasion",
      banned_by: "admin",
      banned_at: new Date(db.nowMs).toISOString(),
    });

    // Attacker suppresses visitor_id completely!
    const res = await verify(
      new Request("https://edge.example/verify-session", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-multi" },
        body: JSON.stringify({}),
      }),
      { remoteAddr: { hostname: "198.51.100.70" } },
    );

    expect(res.status).toBe(403);
    expect((await res.json()).error).toBe("device_banned");
  });

  test("Trust split: claimed_alt_ip cannot hijack victim ownership, while HMAC attestation proves dual-stack IPv6 on request #1", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    const config = makeConfig();
    const { attest, verify } = makeHandlers(db, config);

    db.registerUser("tok-attacker", {
      id: "u-atk",
      identities: [{ provider: "github", provider_id: "acct_atk" }],
      app_metadata: {},
    });
    db.registerUser("tok-target", {
      id: "u-tgt",
      identities: [{ provider: "github", provider_id: "acct_tgt" }],
      app_metadata: {},
    });

    // 1. Attacker connects over IPv4 and claims target's IPv6 address in client_ipv6
    const targetV6 = "2001:db8:cafe:1::77";
    const atkRes = await verify(
      new Request("https://edge.example/verify-session", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-attacker" },
        body: JSON.stringify({
          visitor_id: "atk_device_01",
          client_ipv6: targetV6,
        }),
      }),
      { remoteAddr: { hostname: "198.51.100.111" } },
    );
    expect(atkRes.status).toBe(200);

    // Quarantined in claimed_alt_ip, NEVER ipv6_address!
    const atkRow = db.userFingerprints.find((r) => r.account_id === "acct_atk")!;
    expect(atkRow.ipv6_address).toBeNull();
    expect(atkRow.claimed_alt_ip).toBe(targetV6);

    // Now ban attacker's IP — target's IPv6 must NOT be banned!
    await db.rpc("ban_ip", {
      p_ip_address: "198.51.100.111",
      p_reason: "Abuse",
      p_ban_type: "manual",
      p_account_id: "acct_atk",
      p_duration_hours: null,
    });

    const targetRes = await verify(
      new Request("https://edge.example/verify-session", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-target" },
        body: JSON.stringify({ visitor_id: "target_device_01" }),
      }),
      { remoteAddr: { hostname: targetV6 } },
    );
    expect(targetRes.status).toBe(200);

    // 2. Cryptographic HMAC attestation on request #1 DOES bind dual-stack ipv4 + ipv6!
    db.registerUser("tok-dual", {
      id: "u-dual",
      identities: [{ provider: "github", provider_id: "acct_dual" }],
      app_metadata: {},
    });
    const attRes = await attest(
      new Request("https://v6.edge.example/attest-ip", {
        method: "GET",
        headers: { origin: ORIGIN },
      }),
      { remoteAddr: { hostname: "2001:db8:4444:1::5" } },
    );
    expect(attRes.status).toBe(200);
    const { token: v6Proof } = (await attRes.json()) as { token: string };

    // Client connects over IPv4 presenting the signed v6 proof
    const dualVerify = await verify(
      new Request("https://edge.example/verify-session", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-dual" },
        body: JSON.stringify({
          visitor_id: "dual_device_01",
          ip_attestations: [v6Proof],
        }),
      }),
      { remoteAddr: { hostname: "203.0.113.44" } },
    );
    expect(dualVerify.status).toBe(200);

    const dualRow = db.userFingerprints.find((r) => r.account_id === "acct_dual")!;
    expect(dualRow.ipv4_address).toBe("203.0.113.44");
    expect(dualRow.ipv6_address).toBe("2001:db8:4444:1::5");

    // Verify attestation token works directly too
    const signedAlt = await signIpAttestation({
      ip: "2001:db8:4444:1::5",
      family: "v6",
      secret: config.attestationSecret,
      nowMs: db.nowMs,
    });
    expect(signedAlt.includes(".")).toBe(true);
  });

  test("Fail-closed 503 fault injection & scoped temporary anomaly ban on check-quota", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    const config = makeConfig({ dailyUserLimit: 10, anomalyBanMultiplier: 2, anomalyBanHours: 24 });
    const { checkIp, checkQuota } = makeHandlers(db, config);

    db.faultInjections.add("is_ip_banned");
    const banOutage = await checkIp(
      new Request("https://edge.example/check-ip-security?vid=vid_fault_test", {
        method: "GET",
        headers: { origin: ORIGIN },
      }),
      { remoteAddr: { hostname: "198.51.100.80" } },
    );
    expect(banOutage.status).toBe(503);
    db.faultInjections.delete("is_ip_banned");

    // Check-quota anomaly: count=25 > 10*2=20 -> temporary IP-only ban (NO banned_accounts entry!)
    const nowIso = new Date(db.nowMs).toISOString();
    db.registerUser("tok-anom", {
      id: "u-anom",
      app_metadata: { verified_member: true, verified_at: nowIso, account_id: "acct_anom" },
    });
    const today = new Date(db.nowMs).toISOString().slice(0, 10);
    db.dailyAccountQuotas.set(`acct_anom|${today}`, {
      account_id: "acct_anom",
      limit_date: today,
      usage_count: 25,
    });
    db.dailyIpQuotas.set(`198.51.100.81|${today}`, {
      ip_key: "198.51.100.81",
      limit_date: today,
      usage_count: 25,
    });

    const qRes = await checkQuota(
      new Request("https://edge.example/check-quota", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-anom" },
      }),
      { remoteAddr: { hostname: "198.51.100.81" } },
    );
    expect(qRes.status).toBe(200);
    expect(db.bannedIps.has("198.51.100.81")).toBe(true);
    expect(db.bannedIps.get("198.51.100.81")?.expires_at).not.toBeNull();
    expect(db.bannedAccounts.has("acct_anom")).toBe(false);
  });
});

describe("Audit Remediation Regressions (F-01 through F-16)", () => {
  test("F-01: verify-session Path A enforces device & IP identity graphs BEFORE linking stamped accounts", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    const config = makeConfig({ ipGraphMaxAccounts: 2 });
    const { verify, action } = makeHandlers(db, config);
    const nowIso = new Date(db.nowMs).toISOString();

    db.registerUser("tok-victim", {
      id: "u-vic",
      identities: [{ provider: "github", provider_id: "acct_vic" }],
      app_metadata: {},
    });
    db.registerUser("tok-alt-stamped", {
      id: "u-alt-s",
      identities: [{ provider: "github", provider_id: "acct_alt_s" }],
      app_metadata: { verified_member: true, verified_at: nowIso, account_id: "acct_alt_s" },
    });

    // Victim links clean_vic_dev on verify-session
    expect(
      (
        await verify(
          new Request("https://edge.example/verify-session", {
            method: "POST",
            headers: { origin: ORIGIN, authorization: "Bearer tok-victim" },
            body: JSON.stringify({ visitor_id: "clean_vic_dev" }),
          }),
          { remoteAddr: { hostname: "198.51.100.10" } },
        )
      ).status,
    ).toBe(200);

    // Stamped alt account sends clean_vic_dev to verify-session Path A -> MUST block 403 & NOT link!
    const hijackRes = await verify(
      new Request("https://edge.example/verify-session", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-alt-stamped" },
        body: JSON.stringify({ visitor_id: "clean_vic_dev" }),
      }),
      { remoteAddr: { hostname: "203.0.113.50" } },
    );
    expect(hijackRes.status).toBe(403);
    expect((await hijackRes.json()).error).toBe("suspicious_device");
    expect(
      db.userFingerprints.find((r) => r.account_id === "acct_alt_s" && r.visitor_id === "clean_vic_dev"),
    ).toBeUndefined();
    // Victim's device risk_score MUST remain 0 (shielded from cross-user poisoning)
    expect(db.deviceFingerprints.get("clean_vic_dev")?.risk_score).toBe(0);

    // Follow-up protected-action by alt with clean_vic_dev still blocked
    const followUp = await action(
      new Request("https://edge.example/protected-action", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-alt-stamped", "user-agent": BROWSER_UA },
        body: JSON.stringify({
          resourceId: "r-1",
          timestamp: db.nowMs,
          nonce: "f01_followup_nonce_1234",
          visitor_id: "clean_vic_dev",
        }),
      }),
      { remoteAddr: { hostname: "203.0.113.50" } },
    );
    expect(followUp.status).toBe(403);
    expect((await followUp.json()).error).toBe("suspicious_device");

    // Path A must also enforce checkIpAccountGraph (> ipGraphMaxAccounts=2) before linking
    db.registerUser("tok-farm-2", {
      id: "u-f2",
      identities: [{ provider: "github", provider_id: "acct_farm_2" }],
      app_metadata: {},
    });
    db.registerUser("tok-farm-3-stamped", {
      id: "u-f3",
      identities: [{ provider: "github", provider_id: "acct_farm_3" }],
      app_metadata: { verified_member: true, verified_at: nowIso, account_id: "acct_farm_3" },
    });
    await verify(
      new Request("https://edge.example/verify-session", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-farm-2" },
        body: JSON.stringify({ visitor_id: "farm_dev_2" }),
      }),
      { remoteAddr: { hostname: "198.51.100.10" } },
    );
    const farm3 = await verify(
      new Request("https://edge.example/verify-session", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-farm-3-stamped" },
        body: JSON.stringify({ visitor_id: "farm_dev_3" }),
      }),
      { remoteAddr: { hostname: "198.51.100.10" } },
    );
    expect(farm3.status).toBe(403);
    expect((await farm3.json()).error).toBe("suspicious_device");
  });

  test("F-02: check-ip-security performs zero unauthenticated risk-score writes or table bloat, and risk decays over quiet periods", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    const config = makeConfig();
    const vpnIps = new Set(["198.51.100.199"]);
    const { checkIp } = makeHandlers(db, config, vpnIps);
    const nowIso = new Date(db.nowMs).toISOString();

    db.deviceFingerprints.set("innocent_vid_01", {
      visitor_id: "innocent_vid_01",
      risk_score: 0,
      risk_updated_at: nowIso,
      last_seen: nowIso,
      created_at: nowIso,
    });
    await db.rpc("ban_ip", {
      p_ip_address: "198.51.100.188",
      p_reason: "Ban",
      p_ban_type: "manual",
      p_account_id: null,
      p_duration_hours: null,
    });

    // Attacker spams victim's vid from banned IP and VPN IP
    expect(
      (
        await checkIp(
          new Request("https://edge.example/check-ip-security?vid=innocent_vid_01", {
            method: "GET",
            headers: { origin: ORIGIN },
          }),
          { remoteAddr: { hostname: "198.51.100.188" } },
        )
      ).status,
    ).toBe(200);
    expect(
      (
        await checkIp(
          new Request("https://edge.example/check-ip-security?vid=innocent_vid_01", {
            method: "GET",
            headers: { origin: ORIGIN },
          }),
          { remoteAddr: { hostname: "198.51.100.199" } },
        )
      ).status,
    ).toBe(200);

    // Victim's persistent risk_score MUST remain 0
    expect(db.deviceFingerprints.get("innocent_vid_01")?.risk_score).toBe(0);

    // Unknown queried vid must NOT bloat device_fingerprints
    await checkIp(
      new Request("https://edge.example/check-ip-security?vid=random_probe_99", {
        method: "GET",
        headers: { origin: ORIGIN },
      }),
      { remoteAddr: { hostname: "198.51.100.199" } },
    );
    expect(db.deviceFingerprints.has("random_probe_99")).toBe(false);

    // Risk score decay reduces quiet non-banned devices but preserves banned devices
    await db.rpc("increment_device_risk_score", { p_visitor_id: "innocent_vid_01", p_delta: 40 });
    db.deviceFingerprints.set("perm_banned_vid", {
      visitor_id: "perm_banned_vid",
      risk_score: 90,
      risk_updated_at: nowIso,
      last_seen: nowIso,
      created_at: nowIso,
    });
    db.bannedDevices.set("perm_banned_vid", {
      visitor_id: "perm_banned_vid",
      reason: "Banned",
      banned_by: "admin",
      banned_at: nowIso,
    });

    db.nowMs += 25 * 3600_000;
    const decayed = await db.rpc<number>("decay_device_risk_scores", {
      p_decay_amount: 15,
      p_quiet_hours: 24,
    });
    expect(decayed.data).toBe(1);
    expect(db.deviceFingerprints.get("innocent_vid_01")?.risk_score).toBe(25);
    expect(db.deviceFingerprints.get("perm_banned_vid")?.risk_score).toBe(90);
  });

  test("F-03: omitting visitor_id on protected-action enforces linked device risk score, propagates penalties, and requires >= 1 linked device", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    const config = makeConfig();
    const { verify, action } = makeHandlers(db, config);
    const nowIso = new Date(db.nowMs).toISOString();

    // 1. Account with zero linked devices omitting visitor_id -> 400 missing_device_id
    db.registerUser("tok-nolink", {
      id: "u-nl",
      app_metadata: { verified_member: true, verified_at: nowIso, account_id: "acct_nl" },
    });
    const noLinkRes = await action(
      new Request("https://edge.example/protected-action", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-nolink", "user-agent": BROWSER_UA },
        body: JSON.stringify({ resourceId: "r1", timestamp: db.nowMs, nonce: "nolink_nonce_123456" }),
      }),
      { remoteAddr: { hostname: "198.51.100.41" } },
    );
    expect(noLinkRes.status).toBe(400);
    expect((await noLinkRes.json()).error).toBe("missing_device_id");

    // 2. Link clean device first
    db.registerUser("tok-risk", {
      id: "u-rk",
      identities: [{ provider: "github", provider_id: "acct_rk" }],
      app_metadata: {},
    });
    await verify(
      new Request("https://edge.example/verify-session", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-risk" },
        body: JSON.stringify({ visitor_id: "rk_linked_dev" }),
      }),
      { remoteAddr: { hostname: "198.51.100.42" } },
    );

    // Valid call with visitor_id consumes nonce
    const okRes = await action(
      new Request("https://edge.example/protected-action", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-risk", "user-agent": BROWSER_UA },
        body: JSON.stringify({
          resourceId: "r1",
          timestamp: db.nowMs,
          nonce: "shared_replay_omit_vid",
          visitor_id: "rk_linked_dev",
        }),
      }),
      { remoteAddr: { hostname: "198.51.100.42" } },
    );
    expect(okRes.status).toBe(200);

    // Replay nonce while omitting visitor_id -> 409 AND propagates +25 to linked device!
    db.nowMs += 2500;
    const replayOmit = await action(
      new Request("https://edge.example/protected-action", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-risk", "user-agent": BROWSER_UA },
        body: JSON.stringify({
          resourceId: "r1",
          timestamp: db.nowMs,
          nonce: "shared_replay_omit_vid",
        }),
      }),
      { remoteAddr: { hostname: "198.51.100.42" } },
    );
    expect(replayOmit.status).toBe(409);
    expect(db.deviceFingerprints.get("rk_linked_dev")?.risk_score).toBe(25);

    // Raise linked device risk to 55 and omit visitor_id -> MUST reject 403 suspicious_device!
    await db.rpc("increment_device_risk_score", { p_visitor_id: "rk_linked_dev", p_delta: 30 });
    db.nowMs += 2500;
    const blockedOmit = await action(
      new Request("https://edge.example/protected-action", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-risk", "user-agent": BROWSER_UA },
        body: JSON.stringify({
          resourceId: "r1",
          timestamp: db.nowMs,
          nonce: "fresh_after_high_risk",
        }),
      }),
      { remoteAddr: { hostname: "198.51.100.42" } },
    );
    expect(blockedOmit.status).toBe(403);
    expect((await blockedOmit.json()).error).toBe("suspicious_device");
  });

  test("F-04: decoupled daily account/IP quotas prevent IP-switch resets and cross-network quota teleportation", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    const config = makeConfig({ dailyUserLimit: 3, dailyIpLimit: 3 });
    const { action } = makeHandlers(db, config);
    const nowIso = new Date(db.nowMs).toISOString();

    for (const [tok, uid, acct] of [
      ["tok-a", "ua", "acct_A"],
      ["tok-b", "ub", "acct_B"],
      ["tok-c", "uc", "acct_C"],
    ]) {
      db.registerUser(tok, {
        id: uid,
        app_metadata: { verified_member: true, verified_at: nowIso, account_id: acct },
      });
    }

    const hit = async (tok: string, ip: string, nonce: string, vid: string) => {
      db.nowMs += 2500;
      return await action(
        new Request("https://edge.example/protected-action", {
          method: "POST",
          headers: { origin: ORIGIN, authorization: `Bearer ${tok}`, "user-agent": BROWSER_UA },
          body: JSON.stringify({ resourceId: "q1", timestamp: db.nowMs, nonce, visitor_id: vid }),
        }),
        { remoteAddr: { hostname: ip } },
      );
    };

    const ipX = "198.51.100.10";
    const ipY = "203.0.113.20";

    // Account A spends 2 on IP X, then switches to IP Y for its 3rd call
    expect((await hit("tok-a", ipX, "f04_a1_1234567890", "visitor_a_01")).status).toBe(200);
    expect((await hit("tok-a", ipX, "f04_a2_1234567890", "visitor_a_01")).status).toBe(200);
    expect((await hit("tok-a", ipY, "f04_a3_1234567890", "visitor_a_01")).status).toBe(200);

    // IP X still has 2/3 recorded: Account B gets 1 allowed, 2nd denied 429 (no bypass!)
    expect((await hit("tok-b", ipX, "f04_b1_1234567890", "visitor_b_01")).status).toBe(200);
    const bBlocked = await hit("tok-b", ipX, "f04_b2_1234567890", "visitor_b_01");
    expect(bBlocked.status).toBe(429);

    // IP Y only received 1 unit from Account A's hop (NOT 3!): innocent Account C on IP Y still works!
    const cRes = await hit("tok-c", ipY, "f04_c1_1234567890", "visitor_c_01");
    expect(cRes.status).toBe(200);
    expect((await cRes.json()).quota.ipCount).toBe(2);
  });

  test("F-05: temporary bans never downgrade permanent manual bans, check-quota checks bans first, and temporary bans never permanently ban accounts", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    const config = makeConfig({ dailyUserLimit: 10, anomalyBanMultiplier: 2 });
    const { checkQuota } = makeHandlers(db, config);
    const nowIso = new Date(db.nowMs).toISOString();

    await db.rpc("ban_ip", {
      p_ip_address: "198.51.100.220",
      p_reason: "Permanent manual abuse ban",
      p_ban_type: "manual",
      p_account_id: null,
      p_duration_hours: null,
    });

    // Attempting a 24h auto ban MUST preserve manual + expires_at === null
    await db.rpc("ban_ip", {
      p_ip_address: "198.51.100.220",
      p_reason: "24h auto downgrade attempt",
      p_ban_type: "auto",
      p_account_id: null,
      p_duration_hours: 24,
    });
    const banRow = db.bannedIps.get("198.51.100.220");
    expect(banRow?.ban_type).toBe("manual");
    expect(banRow?.expires_at).toBeNull();

    // check-quota blocks banned IP before reaching anomaly auto-ban
    db.registerUser("tok-qban", {
      id: "u-qb",
      app_metadata: { verified_member: true, verified_at: nowIso, account_id: "acct_qb" },
    });
    const qRes = await checkQuota(
      new Request("https://edge.example/check-quota", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-qban" },
      }),
      { remoteAddr: { hostname: "198.51.100.220" } },
    );
    expect(qRes.status).toBe(403);
    expect((await qRes.json()).error).toBe("ip_banned");

    // Temporary ban_ip with p_account_id does NOT write permanent banned_accounts / banned_devices
    db.deviceFingerprints.set("tmp_dev", {
      visitor_id: "tmp_dev",
      risk_score: 0,
      risk_updated_at: nowIso,
      last_seen: nowIso,
      created_at: nowIso,
    });
    db.userFingerprints.push({
      user_id: "u-tmp",
      account_id: "acct_tmp",
      visitor_id: "tmp_dev",
      ipv4_address: "198.51.100.221",
      ipv6_address: null,
      claimed_alt_ip: null,
      linked_at: nowIso,
    });
    await db.rpc("ban_ip", {
      p_ip_address: "198.51.100.221",
      p_reason: "Temp cooldown",
      p_ban_type: "auto",
      p_account_id: "acct_tmp",
      p_duration_hours: 24,
    });
    expect(db.bannedAccounts.has("acct_tmp")).toBe(false);
    expect(db.bannedDevices.has("tmp_dev")).toBe(false);
  });

  test("F-06 & F-07: expired stamps refresh without REQUIRED_GUILD_ID, check update errors, and allow multi-provider OAuth users", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    const config = makeConfig({ requiredOAuthProvider: "discord", requiredGuildId: null });
    const { verify, action } = makeHandlers(db, config);
    const expiredIso = new Date(db.nowMs - 8 * 86_400_000).toISOString();
    const freshIso = new Date(db.nowMs).toISOString();

    db.registerUser("tok-exp-noguild", {
      id: "u-en",
      identities: [
        { provider: "google", provider_id: "g_111" },
        { provider: "discord", provider_id: "d_222" },
      ],
      app_metadata: { verified_member: true, verified_at: expiredIso, account_id: "d_222" },
    });

    // F-06: refresh without REQUIRED_GUILD_ID works without provider_token!
    const refreshRes = await verify(
      new Request("https://edge.example/verify-session", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-exp-noguild" },
        body: JSON.stringify({ visitor_id: "dev_multi_01" }),
      }),
      { remoteAddr: { hostname: "198.51.100.55" } },
    );
    expect(refreshRes.status).toBe(200);
    expect(db.getUserById("u-en")?.app_metadata?.verified_at).toBe(freshIso);

    // F-07: protected-action with multi-provider user + requiredOAuthProvider=discord succeeds (does NOT auto-revoke!)
    const actRes = await action(
      new Request("https://edge.example/protected-action", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-exp-noguild", "user-agent": BROWSER_UA },
        body: JSON.stringify({
          resourceId: "r-multi",
          timestamp: db.nowMs,
          nonce: "multi_oauth_nonce_1234",
          visitor_id: "dev_multi_01",
        }),
      }),
      { remoteAddr: { hostname: "198.51.100.55" } },
    );
    expect(actRes.status).toBe(200);
    expect(db.getUserById("u-en")?.app_metadata?.verified_member).toBe(true);

    // F-06 error handling: updateUserById failure on expired stamp returns 500
    db.registerUser("tok-fail-update", {
      id: "u-fu",
      identities: [{ provider: "discord", provider_id: "d_333" }],
      app_metadata: { verified_member: true, verified_at: expiredIso, account_id: "d_333" },
    });
    db.faultInjections.add("auth.admin.updateUserById");
    const errRes = await verify(
      new Request("https://edge.example/verify-session", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-fail-update" },
        body: JSON.stringify({ visitor_id: "dev_fail_upd" }),
      }),
      { remoteAddr: { hostname: "198.51.100.56" } },
    );
    expect(errRes.status).toBe(500);
    expect((await errRes.json()).error).toBe("verification_failed");
  });

  test("F-12 & F-16: single-use attestation jti blocks replay, split-tunnel attestedAltIp VPN blocked, ip_banned returned consistently, and account_id fallback works", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    const vpnIps = new Set(["2001:db8:666::1"]);
    const config = makeConfig();
    const { attest, verify, action } = makeHandlers(db, config, vpnIps);
    const nowIso = new Date(db.nowMs).toISOString();

    // F-12: First account uses attestation; second account replaying same attestation gets rejected (not promoted)
    const att1 = await attest(
      new Request("https://v6.edge.example/attest-ip", { method: "GET", headers: { origin: ORIGIN } }),
      { remoteAddr: { hostname: "2001:db8:555::5" } },
    );
    const { token: singleToken } = (await att1.json()) as { token: string };

    db.registerUser("tok-u1", {
      id: "u1",
      identities: [{ provider: "github", provider_id: "acct_u1" }],
      app_metadata: {},
    });
    db.registerUser("tok-u2", {
      id: "u2",
      identities: [{ provider: "github", provider_id: "acct_u2" }],
      app_metadata: {},
    });

    expect(
      (
        await verify(
          new Request("https://edge.example/verify-session", {
            method: "POST",
            headers: { origin: ORIGIN, authorization: "Bearer tok-u1" },
            body: JSON.stringify({ visitor_id: "dev_att_1", ip_attestations: [singleToken] }),
          }),
          { remoteAddr: { hostname: "198.51.100.60" } },
        )
      ).status,
    ).toBe(200);
    expect(db.userFingerprints.find((r) => r.account_id === "acct_u1")?.ipv6_address).toBe(
      "2001:db8:555::5",
    );

    // Account 2 replays exact same attestation token -> ipv6_address NOT bound, attestation_replay logged
    await verify(
      new Request("https://edge.example/verify-session", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-u2" },
        body: JSON.stringify({ visitor_id: "dev_att_2", ip_attestations: [singleToken] }),
      }),
      { remoteAddr: { hostname: "198.51.100.61" } },
    );
    expect(db.userFingerprints.find((r) => r.account_id === "acct_u2")?.ipv6_address).toBeNull();
    expect(db.securityEvents.some((e) => e.event_type === "attestation_replay")).toBe(true);

    // F-16 (split-tunnel VPN on attestedAltIp): clean IPv4 + VPN IPv6 attestation -> 403 vpn_detected
    const attVpn = await attest(
      new Request("https://v6.edge.example/attest-ip", { method: "GET", headers: { origin: ORIGIN } }),
      { remoteAddr: { hostname: "2001:db8:666::1" } },
    );
    const { token: vpnToken } = (await attVpn.json()) as { token: string };
    const splitVpn = await action(
      new Request("https://edge.example/protected-action", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-u1", "user-agent": BROWSER_UA },
        body: JSON.stringify({
          resourceId: "r-vpn",
          timestamp: db.nowMs,
          nonce: "split_vpn_nonce_12345",
          visitor_id: "dev_att_1",
          ip_attestations: [vpnToken],
        }),
      }),
      { remoteAddr: { hostname: "198.51.100.60" } },
    );
    expect(splitVpn.status).toBe(403);
    expect((await splitVpn.json()).error).toBe("vpn_detected");

    // F-16 (ip_banned consistency on verify-session Path A & B)
    await db.rpc("ban_ip", {
      p_ip_address: "198.51.100.91",
      p_reason: "Blocked net",
      p_ban_type: "manual",
      p_account_id: null,
      p_duration_hours: null,
    });
    const banVerify = await verify(
      new Request("https://edge.example/verify-session", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-u1" },
        body: JSON.stringify({ visitor_id: "dev_att_1" }),
      }),
      { remoteAddr: { hostname: "198.51.100.91" } },
    );
    expect(banVerify.status).toBe(403);
    expect((await banVerify.json()).error).toBe("ip_banned");

    // F-16 (account_id lookup in Path B fallback when user_id changed)
    db.registerUser("tok-reauthed", {
      id: "new-uuid-after-recreate",
      identities: [{ provider: "github", provider_id: "acct_recreate" }],
      app_metadata: {},
    });
    db.deviceFingerprints.set("recreate_banned_dev", {
      visitor_id: "recreate_banned_dev",
      risk_score: 100,
      risk_updated_at: nowIso,
      last_seen: nowIso,
      created_at: nowIso,
    });
    db.userFingerprints.push({
      user_id: "old-uuid-deleted",
      account_id: "acct_recreate",
      visitor_id: "recreate_banned_dev",
      ipv4_address: "198.51.100.92",
      ipv6_address: null,
      claimed_alt_ip: null,
      linked_at: nowIso,
    });
    db.bannedDevices.set("recreate_banned_dev", {
      visitor_id: "recreate_banned_dev",
      reason: "Hardware ban across recreated auth user",
      banned_by: "admin",
      banned_at: nowIso,
    });
    const crossUid = await verify(
      new Request("https://edge.example/verify-session", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-reauthed" },
        body: JSON.stringify({}),
      }),
      { remoteAddr: { hostname: "198.51.100.92" } },
    );
    expect(crossUid.status).toBe(403);
    expect((await crossUid.json()).error).toBe("device_banned");
  });
});

describe("Re-Audit Hardening Regressions (N-01 through N-06)", () => {
  test("N-01: verify-session rejects & revokes identity_mismatch without Path B re-stamping, and extractVerifiedAccountId respects identities", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    const config = makeConfig({ requiredOAuthProvider: "discord", requiredGuildId: null });
    const { verify } = makeHandlers(db, config);
    const nowIso = new Date(db.nowMs).toISOString();

    // 1. Stamped user whose app_metadata.account_id conflicts with verified Discord identity
    db.registerUser("tok-mismatch", {
      id: "u-mm",
      identities: [{ provider: "discord", provider_id: "discord_real_999" }],
      app_metadata: {
        verified_member: true,
        verified_at: nowIso,
        account_id: "stale_tampered_111",
      },
    });
    const mmRes = await verify(
      new Request("https://edge.example/verify-session", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-mismatch" },
        body: JSON.stringify({ visitor_id: "mm_device_01" }),
      }),
      { remoteAddr: { hostname: "198.51.100.120" } },
    );
    expect(mmRes.status).toBe(403);
    expect((await mmRes.json()).error).toBe("identity_mismatch");
    expect(db.getUserById("u-mm")?.app_metadata?.verified_member).toBe(false);
    expect(db.securityEvents.some((e) => e.event_type === "identity_mismatch")).toBe(true);

    // 2. Unstamped user with stale app_metadata.account_id re-authenticates: live Discord identity wins
    db.registerUser("tok-reauth-clean", {
      id: "u-rc",
      identities: [{ provider: "discord", provider_id: "discord_live_777" }],
      app_metadata: { verified_member: false, account_id: "old_google_111" },
    });
    const reauthRes = await verify(
      new Request("https://edge.example/verify-session", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-reauth-clean" },
        body: JSON.stringify({ visitor_id: "rc_device_01" }),
      }),
      { remoteAddr: { hostname: "198.51.100.121" } },
    );
    expect(reauthRes.status).toBe(200);
    expect(db.getUserById("u-rc")?.app_metadata?.account_id).toBe("discord_live_777");

    // 3. Unstamped user missing REQUIRED_OAUTH_PROVIDER gets 403 identity_missing (ignores stale metadata)
    db.registerUser("tok-wrong-prov", {
      id: "u-wp",
      identities: [{ provider: "google", provider_id: "google_only_123" }],
      app_metadata: { verified_member: false, account_id: "stale_discord_456" },
    });
    const wpRes = await verify(
      new Request("https://edge.example/verify-session", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-wrong-prov" },
        body: JSON.stringify({ visitor_id: "wp_device_01" }),
      }),
      { remoteAddr: { hostname: "198.51.100.122" } },
    );
    expect(wpRes.status).toBe(403);
    expect((await wpRes.json()).error).toBe("identity_missing");
  });

  test("N-02: check-quota blocks banned linked devices (403 device_banned) and revokes stamp on identity_mismatch", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    const config = makeConfig({ requiredOAuthProvider: "discord" });
    const { checkQuota } = makeHandlers(db, config);
    const nowIso = new Date(db.nowMs).toISOString();

    // 1. Banned linked device must block check-quota 403 device_banned
    db.registerUser("tok-qdev", {
      id: "u-qdev",
      identities: [{ provider: "discord", provider_id: "acct_qdev" }],
      app_metadata: { verified_member: true, verified_at: nowIso, account_id: "acct_qdev" },
    });
    db.deviceFingerprints.set("qdev_banned_1", {
      visitor_id: "qdev_banned_1",
      risk_score: 90,
      risk_updated_at: nowIso,
      last_seen: nowIso,
      created_at: nowIso,
    });
    db.userFingerprints.push({
      user_id: "u-qdev",
      account_id: "acct_qdev",
      visitor_id: "qdev_banned_1",
      ipv4_address: "198.51.100.130",
      ipv6_address: null,
      claimed_alt_ip: null,
      linked_at: nowIso,
    });
    db.bannedDevices.set("qdev_banned_1", {
      visitor_id: "qdev_banned_1",
      reason: "Banned device check-quota parity",
      banned_by: "admin",
      banned_at: nowIso,
    });

    const devBanRes = await checkQuota(
      new Request("https://edge.example/check-quota", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-qdev" },
      }),
      { remoteAddr: { hostname: "198.51.100.131" } },
    );
    expect(devBanRes.status).toBe(403);
    expect((await devBanRes.json()).error).toBe("device_banned");

    // 2. identity_mismatch revokes verified_member on check-quota
    db.registerUser("tok-qmm", {
      id: "u-qmm",
      identities: [{ provider: "discord", provider_id: "discord_real_q" }],
      app_metadata: { verified_member: true, verified_at: nowIso, account_id: "wrong_acct_q" },
    });
    const mmRes = await checkQuota(
      new Request("https://edge.example/check-quota", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-qmm" },
      }),
      { remoteAddr: { hostname: "198.51.100.132" } },
    );
    expect(mmRes.status).toBe(403);
    expect((await mmRes.json()).error).toBe("membership_required");
    expect(db.getUserById("u-qmm")?.app_metadata?.verified_member).toBe(false);
  });

  test("N-03: protected-action fails closed (503) if user_fingerprints upsert fails without consuming quota", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    const config = makeConfig();
    const { action } = makeHandlers(db, config);
    const nowIso = new Date(db.nowMs).toISOString();

    db.registerUser("tok-upfail", {
      id: "u-uf",
      app_metadata: { verified_member: true, verified_at: nowIso, account_id: "acct_uf" },
    });
    db.faultInjections.add("user_fingerprints.upsert");

    const res = await action(
      new Request("https://edge.example/protected-action", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-upfail", "user-agent": BROWSER_UA },
        body: JSON.stringify({
          resourceId: "r-uf",
          timestamp: db.nowMs,
          nonce: "upfail_nonce_12345678",
          visitor_id: "uf_device_01",
        }),
      }),
      { remoteAddr: { hostname: "198.51.100.140" } },
    );
    expect(res.status).toBe(503);
    expect((await res.json()).error).toBe("service_unavailable");
    const today = nowIso.slice(0, 10);
    expect(db.dailyAccountQuotas.get(`acct_uf|${today}`)).toBeUndefined();
    expect(db.securityEvents.some((e) => e.event_type === "fingerprint_persist_failed")).toBe(true);
  });

  test("N-04: expired temporary manual IP ban is replaced cleanly by subsequent auto ban", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    const targetIp = "198.51.100.150";

    // Temporary 2h manual ban tied to acct_old
    await db.rpc("ban_ip", {
      p_ip_address: targetIp,
      p_reason: "Expired 2h manual warning",
      p_ban_type: "manual",
      p_account_id: "acct_old",
      p_duration_hours: 2,
    });
    expect(db.bannedIps.get(targetIp)?.ban_type).toBe("manual");

    // Advance clock past 2h expiry (before daily 03:30 cleanup runs)
    db.nowMs += 3 * 3600_000;

    // Subsequent auto ban must overwrite expired manual metadata cleanly
    await db.rpc("ban_ip", {
      p_ip_address: targetIp,
      p_reason: "Fresh auto quota anomaly",
      p_ban_type: "auto",
      p_account_id: null,
      p_duration_hours: 24,
    });

    const row = db.bannedIps.get(targetIp)!;
    expect(row.ban_type).toBe("auto");
    expect(row.reason).toBe("Fresh auto quota anomaly");
    expect(row.account_id).toBeNull();
    expect(row.expires_at).not.toBeNull();
  });

  test("N-06: symmetric user_id+account_id penalty propagation & ban_account cascade excludes claimed_alt_ip", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    const config = makeConfig();
    const { action } = makeHandlers(db, config);
    const nowIso = new Date(db.nowMs).toISOString();

    // Device linked under user_id with distinct account_id; replay without visitor_id bumps it
    db.registerUser("tok-sym", {
      id: "u-sym-current",
      app_metadata: { verified_member: true, verified_at: nowIso, account_id: "acct_sym" },
    });
    db.deviceFingerprints.set("sym_dev_01", {
      visitor_id: "sym_dev_01",
      risk_score: 0,
      risk_updated_at: nowIso,
      last_seen: nowIso,
      created_at: nowIso,
    });
    db.userFingerprints.push({
      user_id: "u-sym-current",
      account_id: "acct_other_alias",
      visitor_id: "sym_dev_01",
      ipv4_address: "198.51.100.160",
      ipv6_address: null,
      claimed_alt_ip: "2001:db8:999::77",
      linked_at: nowIso,
    });

    // Pre-consume nonce so replay triggers immediately via user_id lookup even when row account_id differs
    db.nonces.set("acct_sym|sym_shared_nonce_1234", {
      scopeId: "acct_sym",
      nonce: "sym_shared_nonce_1234",
      createdAtMs: db.nowMs,
    });

    // Replay while omitting visitor_id propagates +25 via user_id lookup even when account_id differs
    const rep = await action(
      new Request("https://edge.example/protected-action", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-sym", "user-agent": BROWSER_UA },
        body: JSON.stringify({
          resourceId: "r-sym",
          timestamp: db.nowMs,
          nonce: "sym_shared_nonce_1234",
        }),
      }),
      { remoteAddr: { hostname: "198.51.100.160" } },
    );
    expect(rep.status).toBe(409);
    expect(db.deviceFingerprints.get("sym_dev_01")?.risk_score).toBe(25);

    // ban_account cascades to observed ipv4 198.51.100.160 + sym_dev_01, ignoring claimed_alt_ip
    await db.rpc("ban_account", {
      p_account_id: "acct_other_alias",
      p_reason: "Admin ban",
      p_banned_by: "secops",
    });
    expect(db.bannedAccounts.has("acct_other_alias")).toBe(true);
    expect(db.bannedIps.has("198.51.100.160")).toBe(true);
    expect(db.bannedIps.has("2001:db8:999")).toBe(false);
    expect(db.bannedDevices.has("sym_dev_01")).toBe(true);
  });

  test("R-01: validateStampFreshness rejects & revokes unlinked/empty identities when REQUIRED_OAUTH_PROVIDER is set", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    const config = makeConfig({ requiredOAuthProvider: "discord" });
    const { verify, checkQuota, action } = makeHandlers(db, config);
    const nowIso = new Date(db.nowMs).toISOString();

    db.registerUser("tok-empty-id", {
      id: "u-empty",
      identities: [],
      app_metadata: { verified_member: true, verified_at: nowIso, account_id: "discord_unlinked_1" },
    });
    db.registerUser("tok-undef-id", {
      id: "u-undef",
      app_metadata: { verified_member: true, verified_at: nowIso, account_id: "discord_unlinked_2" },
    });
    db.registerUser("tok-empty-act", {
      id: "u-empty-act",
      identities: [],
      app_metadata: { verified_member: true, verified_at: nowIso, account_id: "discord_unlinked_3" },
    });

    const vRes = await verify(
      new Request("https://edge.example/verify-session", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-empty-id" },
        body: JSON.stringify({ visitor_id: "r01_dev_01" }),
      }),
      { remoteAddr: { hostname: "198.51.100.170" } },
    );
    expect(vRes.status).toBe(403);
    expect((await vRes.json()).error).toBe("identity_mismatch");
    expect(db.getUserById("u-empty")?.app_metadata?.verified_member).toBe(false);

    const qRes = await checkQuota(
      new Request("https://edge.example/check-quota", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-undef-id" },
      }),
      { remoteAddr: { hostname: "198.51.100.171" } },
    );
    expect(qRes.status).toBe(403);
    expect((await qRes.json()).error).toBe("membership_required");
    expect(db.getUserById("u-undef")?.app_metadata?.verified_member).toBe(false);

    const aRes = await action(
      new Request("https://edge.example/protected-action", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-empty-act", "user-agent": BROWSER_UA },
        body: JSON.stringify({
          resourceId: "r-01",
          timestamp: db.nowMs,
          nonce: "r01_empty_ident_nonce",
          visitor_id: "r01_dev_03",
        }),
      }),
      { remoteAddr: { hostname: "198.51.100.172" } },
    );
    expect(aRes.status).toBe(403);
    expect((await aRes.json()).error).toBe("membership_required");
    expect(db.getUserById("u-empty-act")?.app_metadata?.verified_member).toBe(false);
  });

  test("R-03: dual-stack resolution canonicalizes IPv6 hints to prevent duplicate ipsToBanScreen & rejects %zone hints", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    const config = makeConfig();
    const token = await signIpAttestation({
      ip: "2001:db8:42::1",
      family: "v6",
      secret: config.attestationSecret,
      nowMs: db.nowMs,
    });

    // Matching hint with uppercase/leading-zero expansion must NOT become claimedAltIp or duplicate ipsToBanScreen
    const resolved = await resolveDualStackIps({
      client: db,
      accountId: "acct_canon",
      observedIp: "198.51.100.180",
      attestationSecret: config.attestationSecret,
      ipAttestations: [token],
      clientIpv6Hint: "2001:DB8:0042:0000::1",
      nowMs: db.nowMs,
    });
    expect(resolved.attestedAltIp).toBe("2001:db8:42::1");
    expect(resolved.claimedAltIp).toBeNull();
    expect(resolved.ipsToBanScreen).toEqual(["198.51.100.180", "2001:db8:42::1"]);

    // Zoned IPv6 hint is rejected cleanly
    const zoned = await resolveDualStackIps({
      client: db,
      accountId: "acct_canon",
      observedIp: "198.51.100.181",
      attestationSecret: config.attestationSecret,
      clientIpv6Hint: "2001:db8:42:1::1%eth0",
      nowMs: db.nowMs,
    });
    expect(zoned.claimedAltIp).toBeNull();
  });

  test("S-01: cross-user visitor_id risk poisoning is blocked across protected-action Gate 8/10 and verify-session Path A/B", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    const config = makeConfig();
    const { verify, action } = makeHandlers(db, config);

    db.registerUser("tok-vic", {
      id: "u-vic-s01",
      identities: [{ provider: "github", provider_id: "acct_vic_s01" }],
      app_metadata: {},
    });
    db.registerUser("tok-atk", {
      id: "u-atk-s01",
      identities: [{ provider: "github", provider_id: "acct_atk_s01" }],
      app_metadata: {},
    });

    // Victim binds their device cleanly; risk_score starts at 0
    expect(
      (
        await verify(
          new Request("https://edge.example/verify-session", {
            method: "POST",
            headers: { origin: ORIGIN, authorization: "Bearer tok-vic" },
            body: JSON.stringify({ visitor_id: "victim_real_dev" }),
          }),
          { remoteAddr: { hostname: "198.51.100.200" } },
        )
      ).status,
    ).toBe(200);

    // Attacker links their own device so penalties have a real target
    expect(
      (
        await verify(
          new Request("https://edge.example/verify-session", {
            method: "POST",
            headers: { origin: ORIGIN, authorization: "Bearer tok-atk" },
            body: JSON.stringify({ visitor_id: "attacker_real_dev" }),
          }),
          { remoteAddr: { hostname: "203.0.113.200" } },
        )
      ).status,
    ).toBe(200);
    db.registerUser("tok-atk-fresh", {
      id: "u-atk-s01-f",
      identities: [{ provider: "github", provider_id: "acct_atk_s01" }],
      app_metadata: {},
    });

    // 1. Pre-consume nonce so Gate 8 triggers 409 immediately while attacker supplies victim_real_dev
    db.nonces.set("acct_atk_s01|s01_replay_nonce_123", {
      scopeId: "acct_atk_s01",
      nonce: "s01_replay_nonce_123",
      createdAtMs: db.nowMs,
    });
    const gate8Res = await action(
      new Request("https://edge.example/protected-action", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-atk", "user-agent": BROWSER_UA },
        body: JSON.stringify({
          resourceId: "res-s01",
          timestamp: db.nowMs,
          nonce: "s01_replay_nonce_123",
          visitor_id: "victim_real_dev",
        }),
      }),
      { remoteAddr: { hostname: "203.0.113.200" } },
    );
    expect(gate8Res.status).toBe(409);
    expect(db.deviceFingerprints.get("victim_real_dev")?.risk_score).toBe(0);
    expect(db.deviceFingerprints.get("attacker_real_dev")?.risk_score).toBe(25);

    // Clear burst window so next request reaches Gate 10 (alt-account collision)
    db.nowMs += 2500;
    const gate10Res = await action(
      new Request("https://edge.example/protected-action", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-atk", "user-agent": BROWSER_UA },
        body: JSON.stringify({
          resourceId: "res-s01",
          timestamp: db.nowMs,
          nonce: "s01_alt_nonce_123456",
          visitor_id: "victim_real_dev",
        }),
      }),
      { remoteAddr: { hostname: "203.0.113.200" } },
    );
    expect(gate10Res.status).toBe(403);
    expect((await gate10Res.json()).error).toBe("suspicious_device");
    expect(db.deviceFingerprints.get("victim_real_dev")?.risk_score).toBe(0);
    expect(db.deviceFingerprints.get("attacker_real_dev")?.risk_score).toBe(60);

    // 2. verify-session Path A (already stamped) & Path B (fresh user): victim_real_dev remains 0
    const pathARes = await verify(
      new Request("https://edge.example/verify-session", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-atk" },
        body: JSON.stringify({ visitor_id: "victim_real_dev" }),
      }),
      { remoteAddr: { hostname: "203.0.113.201" } },
    );
    expect(pathARes.status).toBe(403);
    expect(db.deviceFingerprints.get("victim_real_dev")?.risk_score).toBe(0);
    expect(db.deviceFingerprints.get("attacker_real_dev")?.risk_score).toBe(95);

    const pathBRes = await verify(
      new Request("https://edge.example/verify-session", {
        method: "POST",
        headers: { origin: ORIGIN, authorization: "Bearer tok-atk-fresh" },
        body: JSON.stringify({ visitor_id: "victim_real_dev" }),
      }),
      { remoteAddr: { hostname: "203.0.113.202" } },
    );
    expect(pathBRes.status).toBe(403);
    expect(db.deviceFingerprints.get("victim_real_dev")?.risk_score).toBe(0);
  });

  test("S-02: atomic link_device_to_account_atomic closes TOCTOU race across concurrent accounts on verify-session", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    const config = makeConfig();
    const { verify } = makeHandlers(db, config);

    db.registerUser("tok-race-a", {
      id: "u-race-a",
      identities: [{ provider: "github", provider_id: "acct_race_a" }],
      app_metadata: {},
    });
    db.registerUser("tok-race-b", {
      id: "u-race-b",
      identities: [{ provider: "github", provider_id: "acct_race_b" }],
      app_metadata: {},
    });

    // Fire concurrently so both requests pass checkDeviceIdentityGraph before either persists
    const [resA, resB] = await Promise.all([
      verify(
        new Request("https://edge.example/verify-session", {
          method: "POST",
          headers: { origin: ORIGIN, authorization: "Bearer tok-race-a" },
          body: JSON.stringify({ visitor_id: "raced_device_01" }),
        }),
        { remoteAddr: { hostname: "198.51.100.210" } },
      ),
      verify(
        new Request("https://edge.example/verify-session", {
          method: "POST",
          headers: { origin: ORIGIN, authorization: "Bearer tok-race-b" },
          body: JSON.stringify({ visitor_id: "raced_device_01" }),
        }),
        { remoteAddr: { hostname: "198.51.100.211" } },
      ),
    ]);

    const statuses = [resA.status, resB.status].sort();
    expect(statuses).toEqual([200, 403]);

    // Exactly ONE account owns raced_device_01; loser was neither linked nor stamped
    const links = db.userFingerprints.filter((uf) => uf.visitor_id === "raced_device_01");
    expect(links.length).toBe(1);
    const directDeny = await db.rpc<Record<string, unknown>>("link_device_to_account_atomic", {
      p_user_id: "u-race-c",
      p_account_id: "acct_race_c",
      p_visitor_id: "raced_device_01",
    });
    expect(directDeny.data?.allowed).toBe(false);
    expect(db.deviceFingerprints.get("raced_device_01")?.risk_score).toBe(0);
  });
});
