import { describe, expect, test } from "bun:test";
import {
  IP_CACHE_TTL_CLEAN_MS,
  IP_CACHE_TTL_VPN_MS,
  createVpnVault,
} from "../edge-functions/_shared/vpn-vault.ts";
import { MockSecurityDb } from "./helpers/mock-db.ts";

describe("VPN Reputation Vault: pool rotation, circuit breaker, split TTLs & stale fallback", () => {
  test("rotates through 5-token pool on 402/429/denied and opens cooldown on total exhaustion", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    let calls = 0;
    const vault = createVpnVault({
      tokenPool: ["tok1", "tok2", "tok3", "tok4", "tok5"],
      nowFn: () => db.nowMs,
      fetchFn: async (input) => {
        calls += 1;
        const url = String(input);
        if (url.includes("key=tok1")) return new Response("", { status: 402 });
        if (url.includes("key=tok2")) return new Response("", { status: 429 });
        if (url.includes("key=tok3")) {
          return new Response(JSON.stringify({ status: "denied" }), { status: 200 });
        }
        return new Response(
          JSON.stringify({
            status: "ok",
            "198.51.100.5": { proxy: "yes", type: "VPN", risk: 85, provider: "ExampleVPN" },
          }),
          { status: 200 },
        );
      },
    });

    const verdict = await vault.checkIpSecurityWithCache("198.51.100.5", "198.51.100.5", db);
    expect(calls).toBe(4);
    expect(verdict.source).toBe("api");
    expect(verdict.isVpn).toBe(true);
    expect(verdict.provider).toBe("ExampleVPN");

    // Second lookup hits fresh cache (0 upstream calls)
    const cached = await vault.checkIpSecurityWithCache("198.51.100.5", "198.51.100.5", db);
    expect(calls).toBe(4);
    expect(cached.source).toBe("cache");
    expect(cached.isVpn).toBe(true);

    // Exhaust pool -> enters circuit breaker cooldown
    let exhaustedCalls = 0;
    const exhaustedVault = createVpnVault({
      tokenPool: ["a", "b"],
      nowFn: () => db.nowMs,
      fetchFn: async () => {
        exhaustedCalls += 1;
        return new Response("", { status: 429 });
      },
    });

    const err1 = await exhaustedVault.checkIpSecurityWithCache("203.0.113.9", "203.0.113.9", db);
    const err2 = await exhaustedVault.checkIpSecurityWithCache("203.0.113.9", "203.0.113.9", db);
    expect(err1.source).toBe("error");
    expect(err2.source).toBe("error");
    expect(err2.reason).toBe("all_tokens_exhausted");
    expect(exhaustedCalls).toBe(2); // Second request skipped API immediately due to cooldown
  });

  test("matches echoed IPv6 key case-insensitively and treats missing entry as error (never cached clean)", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    const vault = createVpnVault({
      tokenPool: ["tok1"],
      nowFn: () => db.nowMs,
      fetchFn: async (input) => {
        if (String(input).includes("2001%3Adb8%3Aabcd%3A1%3A%3A1")) {
          return new Response(
            JSON.stringify({
              status: "ok",
              "2001:DB8:ABCD:1::1": { proxy: "no", type: "Hosting", risk: 75 },
            }),
            { status: 200 },
          );
        }
        // Unparseable / missing queried IP
        return new Response(JSON.stringify({ status: "ok" }), { status: 200 });
      },
    });

    const v6 = await vault.checkIpSecurityWithCache("2001:db8:abcd:1::1", "2001:db8:abcd:1", db);
    expect(v6.source).toBe("api");
    expect(v6.isVpn).toBe(true);
    expect(v6.reason).toBe("high_risk_ip");

    const bad = await vault.checkIpSecurityWithCache("203.0.113.88", "203.0.113.88", db);
    expect(bad.source).toBe("error");
    expect(bad.reason).toBe("api_unparseable");
    expect(db.ipCache.has("203.0.113.88")).toBe(false);
  });

  test("enforces split TTLs (6h clean vs 24h VPN) and serves stale cache on API failure", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    let apiUp = true;

    const vault = createVpnVault({
      tokenPool: ["tok1"],
      nowFn: () => db.nowMs,
      fetchFn: async (input) => {
        if (!apiUp) return new Response("", { status: 500 });
        const ip = decodeURIComponent(String(input).split("/v2/")[1].split("?")[0]);
        const isVpn = ip === "198.51.100.77";
        return new Response(
          JSON.stringify({
            status: "ok",
            [ip]: { proxy: isVpn ? "yes" : "no", type: isVpn ? "Tor" : "Residential", risk: 0 },
          }),
          { status: 200 },
        );
      },
    });

    await vault.checkIpSecurityWithCache("198.51.100.10", "198.51.100.10", db);
    await vault.checkIpSecurityWithCache("198.51.100.77", "198.51.100.77", db);

    // Advance 7 hours: clean entry is stale (>6h), VPN entry is still fresh (<24h)
    db.nowMs += IP_CACHE_TTL_CLEAN_MS + 3600_000;
    apiUp = false;

    const staleCleanFallback = await vault.checkIpSecurityWithCache(
      "198.51.100.10",
      "198.51.100.10",
      db,
    );
    expect(staleCleanFallback.source).toBe("stale_cache");
    expect(staleCleanFallback.isVpn).toBe(false);

    const freshVpn = await vault.checkIpSecurityWithCache("198.51.100.77", "198.51.100.77", db);
    expect(freshVpn.source).toBe("cache");
    expect(freshVpn.isVpn).toBe(true);

    // Advance past 24h -> VPN entry becomes stale, still serves stale_cache on outage!
    db.nowMs += IP_CACHE_TTL_VPN_MS;
    const staleVpn = await vault.checkIpSecurityWithCache("198.51.100.77", "198.51.100.77", db);
    expect(staleVpn.source).toBe("stale_cache");
    expect(staleVpn.isVpn).toBe(true);
  });

  test("canonicalizes uncompressed IPv6 queries against RFC 5952 compressed ProxyCheck responses (F-10)", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    const vault = createVpnVault({
      tokenPool: ["tok1"],
      nowFn: () => db.nowMs,
      fetchFn: async () =>
        new Response(
          JSON.stringify({
            status: "ok",
            // ProxyCheck echoes compressed canonical form while caller queried expanded form
            "2001:db8::1": { proxy: "yes", type: "VPN", risk: 88, provider: "EdgeVPN" },
          }),
          { status: 200 },
        ),
    });

    const verdict = await vault.checkIpSecurityWithCache(
      "2001:0db8:0000:0000::1",
      "2001:db8:0:0",
      db,
    );
    expect(verdict.source).toBe("api");
    expect(verdict.isVpn).toBe(true);
    expect(verdict.provider).toBe("EdgeVPN");
  });

  test("rotates past invalid/revoked API keys without opening breaker, but stops on upstream 5xx (F-16)", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    let calls = 0;
    const vault = createVpnVault({
      tokenPool: ["revoked-key", "good-key"],
      nowFn: () => db.nowMs,
      fetchFn: async (input) => {
        calls += 1;
        if (String(input).includes("key=revoked-key")) {
          return new Response(
            JSON.stringify({ status: "error", message: "API key invalid" }),
            { status: 200 },
          );
        }
        return new Response(
          JSON.stringify({
            status: "ok",
            "198.51.100.12": { proxy: "no", type: "Residential", risk: 0 },
          }),
          { status: 200 },
        );
      },
    });

    const res = await vault.checkIpSecurityWithCache("198.51.100.12", "198.51.100.12", db);
    expect(calls).toBe(2);
    expect(res.source).toBe("api");
    expect(res.isVpn).toBe(false);

    // HTTP 500 is an upstream server failure, not a bad token: must NOT burn through backup tokens
    let errCalls = 0;
    const outageVault = createVpnVault({
      tokenPool: ["k1", "k2"],
      nowFn: () => db.nowMs,
      fetchFn: async () => {
        errCalls += 1;
        return new Response("", { status: 500 });
      },
    });
    const outage = await outageVault.checkIpSecurityWithCache("198.51.100.13", "198.51.100.13", db);
    expect(outage.source).toBe("error");
    expect(outage.reason).toBe("api_error");
    expect(errCalls).toBe(1);
  });

  test("opens rejected-key circuit breaker for cooldown window when ALL tokens are invalid/revoked", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    let calls = 0;
    const vault = createVpnVault({
      tokenPool: ["bad-1", "bad-2"],
      nowFn: () => db.nowMs,
      fetchFn: async () => {
        calls += 1;
        return new Response(JSON.stringify({ status: "error", message: "API key invalid" }), {
          status: 401,
        });
      },
    });

    const first = await vault.checkIpSecurityWithCache("198.51.100.30", "198.51.100.30", db);
    expect(first.source).toBe("error");
    expect(first.reason).toBe("all_tokens_rejected");
    expect(calls).toBe(2);

    // Immediate follow-up short-circuits without hitting ProxyCheck again
    const second = await vault.checkIpSecurityWithCache("198.51.100.31", "198.51.100.31", db);
    expect(second.source).toBe("error");
    expect(second.reason).toBe("all_tokens_rejected");
    expect(calls).toBe(2);

    // After 60s rejectedCooldownMs elapses, pool retries once more
    db.nowMs += 60_001;
    const third = await vault.checkIpSecurityWithCache("198.51.100.32", "198.51.100.32", db);
    expect(third.source).toBe("error");
    expect(third.reason).toBe("all_tokens_rejected");
    expect(calls).toBe(4);
  });
});
