import { describe, expect, test } from "bun:test";
import type { EdgeSecurityConfig } from "../edge-functions/_shared/config.ts";
import { createVpnVault } from "../edge-functions/_shared/vpn-vault.ts";
import { createAttestIpHandler } from "../edge-functions/attest-ip/handler.ts";
import { createCheckIpSecurityHandler } from "../edge-functions/check-ip-security/handler.ts";
import { createCheckQuotaHandler } from "../edge-functions/check-quota/handler.ts";
import { createProtectedActionHandler } from "../edge-functions/protected-action/handler.ts";
import { createVerifySessionHandler } from "../edge-functions/verify-session/handler.ts";
import { runLiveSmokeChecks, validateDeploymentEnv } from "../scripts/verify-live.ts";
import { createEdgeShieldClient, type FetchLike } from "../sdk/client.ts";
import { verifyProtectedReceipt } from "../sdk/server.ts";
import { MockSecurityDb } from "./helpers/mock-db.ts";

const ORIGIN = "https://app.example.test";
const BROWSER_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36";

function makeConfig(): EdgeSecurityConfig {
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
  };
}

function createRoutedFetch(db: MockSecurityDb, config: EdgeSecurityConfig): FetchLike {
  const vault = createVpnVault({
    tokenPool: config.proxyCheckTokens,
    nowFn: () => db.nowMs,
    fetchFn: async (input) => {
      const ip = decodeURIComponent(String(input).split("/v2/")[1].split("?")[0]);
      return new Response(
        JSON.stringify({
          status: "ok",
          [ip]: { proxy: "no", type: "Residential", risk: 0 },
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

  return async (input, init) => {
    const urlStr = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
    const url = new URL(urlStr);
    const headers = new Headers(init?.headers);
    if (!headers.has("origin")) headers.set("origin", ORIGIN);
    if (!headers.has("user-agent")) headers.set("user-agent", BROWSER_UA);
    const req = new Request(urlStr, {
      method: init?.method ?? "GET",
      headers,
      body: init?.body,
    });

    if (url.hostname === "v4.edge.test") {
      return await attest(req, { remoteAddr: { hostname: "198.51.100.10" } });
    }
    if (url.hostname === "v6.edge.test") {
      return await attest(req, { remoteAddr: { hostname: "2001:db8:1234:1::5" } });
    }
    if (url.pathname.endsWith("/check-ip-security")) {
      return await checkIp(req, { remoteAddr: { hostname: "198.51.100.10" } });
    }
    if (url.pathname.endsWith("/verify-session")) {
      return await verify(req, { remoteAddr: { hostname: "198.51.100.10" } });
    }
    if (url.pathname.endsWith("/check-quota")) {
      return await checkQuota(req, { remoteAddr: { hostname: "198.51.100.10" } });
    }
    if (url.pathname.endsWith("/protected-action")) {
      return await action(req, { remoteAddr: { hostname: "198.51.100.10" } });
    }
    return new Response("Not Found", { status: 404 });
  };
}

describe("Turnkey Browser & Server SDKs + Live Verifier", () => {
  test("createEdgeShieldClient runs full lifecycle end-to-end with fresh attestations, safe retry, and backend receipt verification", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    const config = makeConfig();
    db.registerUser("tok-sdk-1", {
      id: "u-sdk-1",
      identities: [{ provider: "github", provider_id: "acct_sdk_001" }],
      app_metadata: {},
    });

    const baseFetch = createRoutedFetch(db, config);
    let injectNextActionFailure = false;
    const flakyFetch: FetchLike = async (input, init) => {
      const urlStr = String(input);
      if (injectNextActionFailure && urlStr.includes("/protected-action")) {
        injectNextActionFailure = false;
        throw new TypeError("Simulated transient transport reset");
      }
      return await baseFetch(input, init);
    };

    const shield = createEdgeShieldClient({
      endpoints: {
        attestV4: "https://v4.edge.test/attest-ip",
        attestV6: "https://v6.edge.test/attest-ip",
        checkIpSecurity: "https://edge.test/check-ip-security",
        verifySession: "https://edge.test/verify-session",
        checkQuota: "https://edge.test/check-quota",
        protectedAction: "https://edge.test/protected-action",
      },
      getAccessToken: () => "tok-sdk-1",
      getVisitorId: async () => "sdk_device_01",
      fetchFn: flakyFetch,
      nowFn: () => db.nowMs,
      retryDelayMs: 1,
    });

    const pre = await shield.checkIpSecurity();
    expect(pre.ok).toBe(true);
    expect(pre.data?.isBanned).toBe(false);

    const ver = await shield.verifySession();
    expect(ver.ok).toBe(true);
    expect(ver.status).toBe(200);

    const quota = await shield.checkQuota();
    expect(quota.ok).toBe(true);
    expect(quota.data?.remaining).toBe(30);

    // Action #1 succeeds and returns valid HMAC receipt
    const act1 = await shield.protectedAction("export-report");
    expect(act1.ok).toBe(true);
    expect(act1.data?.dualStack?.attestedSibling).toBe(true);
    expect(act1.data?.receipt).toBeDefined();

    // Backend verifies receipt + enforces single-use nonce consumption
    const usedBackendNonces = new Set<string>();
    const receiptCheck = await verifyProtectedReceipt({
      receipt: act1.data?.receipt,
      secret: config.receiptSecret,
      expectedResourceId: "export-report",
      expectedAccountId: "acct_sdk_001",
      nowMs: db.nowMs,
      consumeNonceOnce: (nonce) => {
        if (usedBackendNonces.has(nonce)) return false;
        usedBackendNonces.add(nonce);
        return true;
      },
    });
    expect(receiptCheck.valid).toBe(true);

    // Replaying exact same receipt on backend must be rejected
    const replayCheck = await verifyProtectedReceipt({
      receipt: act1.data?.receipt,
      secret: config.receiptSecret,
      expectedResourceId: "export-report",
      expectedAccountId: "acct_sdk_001",
      nowMs: db.nowMs,
      consumeNonceOnce: (nonce) => {
        if (usedBackendNonces.has(nonce)) return false;
        usedBackendNonces.add(nonce);
        return true;
      },
    });
    expect(replayCheck).toEqual({ valid: false, reason: "receipt_replayed" });

    // Action #2 suffers transport drop on attempt 1 -> retries cleanly with FRESH nonce & FRESH attestation!
    db.nowMs += 2500;
    injectNextActionFailure = true;
    const act2 = await shield.protectedAction("export-report");
    expect(act2.ok).toBe(true);
    expect(act2.status).toBe(200);
    expect(act2.data?.receipt?.nonce).not.toBe(act1.data?.receipt?.nonce);
    expect(db.securityEvents.some((e) => e.event_type === "attestation_replay")).toBe(false);
  });

  test("verifyProtectedReceipt rejects wrong secret, resource mismatch, account mismatch, expiry, and future skew", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    const config = makeConfig();
    db.registerUser("tok-rec", {
      id: "u-rec",
      identities: [{ provider: "github", provider_id: "acct_real_999" }],
      app_metadata: {
        verified_member: true,
        verified_at: new Date(db.nowMs).toISOString(),
        account_id: "acct_real_999",
      },
    });

    const shield = createEdgeShieldClient({
      endpoints: { protectedAction: "https://edge.test/protected-action" },
      getAccessToken: () => "tok-rec",
      getVisitorId: async () => "rec_device_01",
      fetchFn: createRoutedFetch(db, config),
      nowFn: () => db.nowMs,
    });

    const res = await shield.protectedAction("billing-export");
    const receipt = res.data?.receipt;
    expect(receipt).toBeDefined();

    expect(
      await verifyProtectedReceipt({
        receipt,
        secret: "wrong-secret-at-least-16-characters",
        nowMs: db.nowMs,
      }),
    ).toEqual({ valid: false, reason: "invalid_signature" });

    expect(
      await verifyProtectedReceipt({
        receipt,
        secret: config.receiptSecret,
        expectedResourceId: "other-resource",
        nowMs: db.nowMs,
      }),
    ).toEqual({ valid: false, reason: "resource_mismatch" });

    expect(
      await verifyProtectedReceipt({
        receipt,
        secret: config.receiptSecret,
        expectedAccountId: "acct_other_111",
        nowMs: db.nowMs,
      }),
    ).toEqual({ valid: false, reason: "account_mismatch" });

    expect(
      await verifyProtectedReceipt({
        receipt,
        secret: config.receiptSecret,
        nowMs: db.nowMs + 121_000,
      }),
    ).toEqual({ valid: false, reason: "receipt_expired" });

    expect(
      await verifyProtectedReceipt({
        receipt,
        secret: config.receiptSecret,
        nowMs: db.nowMs - 31_000,
      }),
    ).toEqual({ valid: false, reason: "receipt_future_skew" });
  });

  test("validateDeploymentEnv & runLiveSmokeChecks catch misconfigurations and verify live edge gates", async () => {
    const bad = validateDeploymentEnv({
      ALLOWED_ORIGINS: "*,https://app.example.com/",
      ATTESTATION_HMAC_SECRET: "short",
      RECEIPT_HMAC_SECRET: "short",
      VITE_FN_CHECK_IP: "http://insecure.example.com/check-ip-security",
    });
    expect(bad.valid).toBe(false);
    expect(bad.errors.length).toBeGreaterThanOrEqual(4);

    const sameSecret = validateDeploymentEnv({
      ALLOWED_ORIGINS: "https://app.example.com",
      ATTESTATION_HMAC_SECRET: "same-32-char-secret-for-both-keys!!",
      RECEIPT_HMAC_SECRET: "same-32-char-secret-for-both-keys!!",
      PROXY_CHECK: "pc-key",
    });
    expect(sameSecret.valid).toBe(false);
    expect(sameSecret.errors[0]).toContain("separate keys");

    const db = new MockSecurityDb(1_780_000_000_000);
    const config = makeConfig();
    db.registerUser("tok-smoke", {
      id: "u-smoke",
      identities: [{ provider: "github", provider_id: "acct_smoke_1" }],
      app_metadata: {
        verified_member: true,
        verified_at: new Date(db.nowMs).toISOString(),
        account_id: "acct_smoke_1",
      },
    });

    const smoke = await runLiveSmokeChecks({
      origin: ORIGIN,
      endpoints: {
        attestV4: "https://v4.edge.test/attest-ip",
        attestV6: "https://v6.edge.test/attest-ip",
        checkIpSecurity: "https://edge.test/check-ip-security",
        verifySession: "https://edge.test/verify-session",
        checkQuota: "https://edge.test/check-quota",
        protectedAction: "https://edge.test/protected-action",
      },
      fetchFn: createRoutedFetch(db, config),
      nowFn: () => db.nowMs,
      beforeReplayWait: () => {
        db.nowMs += 2500;
      },
      bearerToken: "tok-smoke",
      receiptSecret: config.receiptSecret,
      visitorId: "smoke_device_1",
    });

    expect(smoke.passed).toBe(true);
    expect(smoke.checks.some((c) => c.name.includes("409") && c.passed)).toBe(true);
  });
});
