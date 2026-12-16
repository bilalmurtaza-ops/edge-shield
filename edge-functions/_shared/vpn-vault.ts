import { canonicalIpKey } from "./ip.ts";
import type { DbClientLike, FetchLike, IpCheckResult } from "./types.ts";

export const IP_CACHE_TTL_CLEAN_MS = 6 * 60 * 60 * 1000; // 6 hours
export const IP_CACHE_TTL_VPN_MS = 24 * 60 * 60 * 1000; // 24 hours
export const POOL_EXHAUSTED_COOLDOWN_MS = 5 * 60 * 1000; // 5 minutes
export const POOL_REJECTED_COOLDOWN_MS = 60 * 1000; // 1 minute
export const PROXYCHECK_TIMEOUT_MS = 3000;
export const RISK_SCORE_THRESHOLD = 66;

export const BLOCKED_PROXY_TYPES = new Set([
  "vpn",
  "tor",
  "public proxy",
  "web proxy",
  "compromised server",
]);

interface IpCacheRow {
  ip_key: string;
  is_vpn: boolean;
  last_checked: string;
  proxy_type: string | null;
  provider: string | null;
  risk_score?: number | null;
}

export interface VpnVaultOptions {
  tokenPool: string[];
  fetchFn?: FetchLike;
  nowFn?: () => number;
  cleanTtlMs?: number;
  vpnTtlMs?: number;
  cooldownMs?: number;
  rejectedCooldownMs?: number;
  timeoutMs?: number;
}

export function isCacheFresh(
  lastChecked: string,
  isVpn: boolean,
  nowMs: number,
  cleanTtlMs = IP_CACHE_TTL_CLEAN_MS,
  vpnTtlMs = IP_CACHE_TTL_VPN_MS,
): boolean {
  const checkedAt = Date.parse(lastChecked);
  if (!Number.isFinite(checkedAt)) return false;
  const ttl = isVpn ? vpnTtlMs : cleanTtlMs;
  return nowMs - checkedAt < ttl;
}

export function createVpnVault(options: VpnVaultOptions) {
  const fetchFn: FetchLike = options.fetchFn ?? ((input, init) => fetch(input, init));
  const nowFn = options.nowFn ?? (() => Date.now());
  const cleanTtlMs = options.cleanTtlMs ?? IP_CACHE_TTL_CLEAN_MS;
  const vpnTtlMs = options.vpnTtlMs ?? IP_CACHE_TTL_VPN_MS;
  const cooldownMs = options.cooldownMs ?? POOL_EXHAUSTED_COOLDOWN_MS;
  const rejectedCooldownMs = options.rejectedCooldownMs ?? POOL_REJECTED_COOLDOWN_MS;
  const timeoutMs = options.timeoutMs ?? PROXYCHECK_TIMEOUT_MS;

  let poolExhaustedUntil = 0;
  let poolCooldownReason: "all_tokens_exhausted" | "all_tokens_rejected" =
    "all_tokens_exhausted";

  async function readCache(
    cacheKey: string,
    client: DbClientLike,
  ): Promise<
    | { hit: true; entry: IpCacheRow; fresh: boolean }
    | { hit: false; degraded: boolean }
  > {
    try {
      const { data, error } = await client
        .from("ip_cache")
        .select("ip_key, is_vpn, last_checked, proxy_type, provider, risk_score")
        .eq("ip_key", cacheKey)
        .maybeSingle();

      if (error || !data || typeof data !== "object") {
        return { hit: false, degraded: Boolean(error) };
      }

      const entry = data as IpCacheRow;
      return {
        hit: true,
        entry,
        fresh: isCacheFresh(entry.last_checked, entry.is_vpn, nowFn(), cleanTtlMs, vpnTtlMs),
      };
    } catch {
      return { hit: false, degraded: true };
    }
  }

  async function writeCache(
    cacheKey: string,
    result: IpCheckResult,
    client: DbClientLike,
  ): Promise<void> {
    try {
      await client.from("ip_cache").upsert(
        {
          ip_key: cacheKey,
          is_vpn: result.isVpn,
          last_checked: new Date(nowFn()).toISOString(),
          proxy_type: result.proxyType ?? null,
          provider: result.provider ?? null,
          risk_score: result.riskScore ?? null,
        },
        { onConflict: "ip_key" },
      );
    } catch {
      // Cache write failure does not invalidate the computed verdict.
    }
  }

  async function callWithToken(
    ip: string,
    token: string,
  ): Promise<IpCheckResult & { quotaExhausted?: boolean; rotateToken?: boolean }> {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), timeoutMs);

    try {
      const url = `https://proxycheck.io/v2/${encodeURIComponent(ip)}?key=${encodeURIComponent(
        token,
      )}&vpn=1&asn=1&risk=1`;
      const response = await fetchFn(url, { signal: controller.signal });

      if (response.status === 402 || response.status === 429) {
        return {
          isVpn: false,
          reason: "quota_exhausted",
          source: "error",
          quotaExhausted: true,
          rotateToken: true,
        };
      }

      if (response.status === 401 || response.status === 403) {
        return {
          isVpn: false,
          reason: "invalid_api_key",
          source: "error",
          rotateToken: true,
        };
      }

      if (!response.ok) {
        return { isVpn: false, reason: "api_error", source: "error", rotateToken: false };
      }

      const data = (await response.json()) as Record<string, unknown>;
      if (data?.status === "denied") {
        return {
          isVpn: false,
          reason: "quota_exhausted",
          source: "error",
          quotaExhausted: true,
          rotateToken: true,
        };
      }

      if (data?.status === "error") {
        return {
          isVpn: false,
          reason: "invalid_api_key",
          source: "error",
          rotateToken: true,
        };
      }

      if (data?.status && data.status !== "ok" && data.status !== "warning") {
        return { isVpn: false, reason: "api_error", source: "error", rotateToken: false };
      }

      // Canonical IPv6/IPv4 echoed IP lookup so compression or hex casing
      // differences never degrade into false api_unparseable errors or clean misses.
      let ipInfo: Record<string, unknown> | undefined;
      const direct = data?.[ip];
      if (typeof direct === "object" && direct !== null) {
        ipInfo = direct as Record<string, unknown>;
      } else {
        const wanted = canonicalIpKey(ip);
        for (const [key, value] of Object.entries(data ?? {})) {
          if (key === "status") continue;
          if (
            typeof value === "object" &&
            value !== null &&
            canonicalIpKey(key) === wanted
          ) {
            ipInfo = value as Record<string, unknown>;
            break;
          }
        }
      }

      if (!ipInfo) {
        return { isVpn: false, reason: "api_unparseable", source: "error" };
      }

      const proxyFlag = String(ipInfo.proxy ?? "no").toLowerCase();
      const proxyType = typeof ipInfo.type === "string" ? ipInfo.type : undefined;
      const riskRaw = Number(ipInfo.risk);
      const riskScore = Number.isFinite(riskRaw) ? riskRaw : 0;

      const flaggedByProxy = proxyFlag === "yes";
      const flaggedByType =
        proxyType !== undefined && BLOCKED_PROXY_TYPES.has(proxyType.toLowerCase());
      const flaggedByRisk = riskScore >= RISK_SCORE_THRESHOLD;
      const isVpn = flaggedByProxy || flaggedByType || flaggedByRisk;

      let reason = "clean";
      if (flaggedByProxy || flaggedByType) reason = "proxy_or_vpn";
      else if (flaggedByRisk) reason = "high_risk_ip";

      return {
        isVpn,
        reason,
        source: "api",
        proxyType,
        provider: typeof ipInfo.provider === "string" ? ipInfo.provider : undefined,
        riskScore,
      };
    } catch (err) {
      const aborted = err instanceof DOMException && err.name === "AbortError";
      return {
        isVpn: false,
        reason: aborted ? "api_timeout" : "api_error",
        source: "error",
      };
    } finally {
      clearTimeout(timeoutId);
    }
  }

  async function callProviderPool(ip: string): Promise<IpCheckResult> {
    if (options.tokenPool.length === 0) {
      return { isVpn: false, reason: "api_key_missing", source: "error" };
    }

    if (nowFn() < poolExhaustedUntil) {
      return { isVpn: false, reason: poolCooldownReason, source: "error" };
    }

    let allQuotaExhausted = true;
    for (const token of options.tokenPool) {
      const res = await callWithToken(ip, token);
      if (!res.rotateToken) {
        const { quotaExhausted: _dropQ, rotateToken: _dropR, ...clean } = res;
        return clean;
      }
      if (!res.quotaExhausted) {
        allQuotaExhausted = false;
      }
    }

    poolCooldownReason = allQuotaExhausted ? "all_tokens_exhausted" : "all_tokens_rejected";
    poolExhaustedUntil = nowFn() + (allQuotaExhausted ? cooldownMs : rejectedCooldownMs);
    return {
      isVpn: false,
      reason: poolCooldownReason,
      source: "error",
    };
  }

  async function checkIpSecurityWithCache(
    ip: string,
    cacheKey: string,
    client: DbClientLike,
  ): Promise<IpCheckResult> {
    const cacheResult = await readCache(cacheKey, client);

    if (cacheResult.hit && cacheResult.fresh) {
      return {
        isVpn: cacheResult.entry.is_vpn,
        reason: cacheResult.entry.is_vpn ? "proxy_or_vpn" : "clean",
        source: "cache",
        proxyType: cacheResult.entry.proxy_type ?? undefined,
        provider: cacheResult.entry.provider ?? undefined,
        riskScore: cacheResult.entry.risk_score ?? undefined,
      };
    }

    const apiResult = await callProviderPool(ip);
    if (apiResult.source === "api") {
      await writeCache(cacheKey, apiResult, client);
      return apiResult;
    }

    // Stale cached verdict always wins over fail-open/error during an outage.
    if (cacheResult.hit) {
      return {
        isVpn: cacheResult.entry.is_vpn,
        reason: cacheResult.entry.is_vpn ? "proxy_or_vpn" : "clean",
        source: "stale_cache",
        proxyType: cacheResult.entry.proxy_type ?? undefined,
        provider: cacheResult.entry.provider ?? undefined,
        riskScore: cacheResult.entry.risk_score ?? undefined,
      };
    }

    return apiResult;
  }

  return {
    checkIpSecurityWithCache,
    resetCircuitBreaker: () => {
      poolExhaustedUntil = 0;
    },
  };
}
