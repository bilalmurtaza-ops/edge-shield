import type { EdgeSecurityConfig } from "../_shared/config.ts";
import { getCorsHeaders, isOriginAllowed, jsonResponse } from "../_shared/http.ts";
import {
  getTrustedClientIp,
  ipGroupKey,
  isValidIpAddress,
  isValidVisitorId,
  normalizeIp,
} from "../_shared/ip.ts";
import {
  checkDeviceBanned,
  checkIpBanned,
  logSecurityEvent,
  rateLimitSafe,
} from "../_shared/security-db.ts";
import type { DbClientLike, IpCheckResult, ServeInfoLike } from "../_shared/types.ts";

export interface VpnVaultLike {
  checkIpSecurityWithCache(
    ip: string,
    cacheKey: string,
    client: DbClientLike,
  ): Promise<IpCheckResult>;
}

export interface CheckIpSecurityDeps {
  client: DbClientLike | null;
  config: Pick<
    EdgeSecurityConfig,
    "allowedOrigins" | "proxyCheckTokens" | "ipReputationFailOpen"
  >;
  vpnVault: VpnVaultLike;
}

const SOURCE = "check-ip-security";

export function createCheckIpSecurityHandler(deps: CheckIpSecurityDeps) {
  return async (req: Request, info: ServeInfoLike): Promise<Response> => {
    const origin = req.headers.get("origin");
    const corsHeaders = getCorsHeaders(origin, deps.config.allowedOrigins, "GET, OPTIONS");

    // 1. Origin allowlist BEFORE OPTIONS so disallowed origins never get 204/200.
    if (!isOriginAllowed(origin, deps.config.allowedOrigins)) {
      await logSecurityEvent(deps.client, {
        source: SOURCE,
        eventType: "forbidden_origin",
        severity: "warn",
        ip: getTrustedClientIp(info),
        reason: origin ? `origin=${origin.slice(0, 120)}` : "origin header absent",
      });
      return jsonResponse(
        { isRestricted: true, isBanned: false, reason: "forbidden" },
        403,
        corsHeaders,
      );
    }

    if (req.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    if (req.method !== "GET") {
      return jsonResponse(
        { isRestricted: true, isBanned: false, reason: "method_not_allowed" },
        405,
        corsHeaders,
      );
    }

    let visitorId: string | null = null;
    try {
      const rawVid = new URL(req.url).searchParams.get("vid")?.trim() ?? null;
      visitorId = isValidVisitorId(rawVid) ? rawVid : null;
    } catch {
      visitorId = null;
    }

    try {
      if (!deps.client) {
        return jsonResponse(
          { isRestricted: true, isBanned: false, reason: "service_unavailable", banReason: null },
          503,
          corsHeaders,
        );
      }

      const rawHostname = info?.remoteAddr?.hostname;
      if (!rawHostname || typeof rawHostname !== "string") {
        await logSecurityEvent(deps.client, {
          source: SOURCE,
          eventType: "ip_unverifiable",
          severity: "warn",
          visitorId,
        });
        return jsonResponse(
          { isRestricted: true, isBanned: false, reason: "ip_unverifiable" },
          503,
          corsHeaders,
        );
      }

      const normalizedIp = normalizeIp(rawHostname);
      if (!isValidIpAddress(normalizedIp)) {
        await logSecurityEvent(deps.client, {
          source: SOURCE,
          eventType: "invalid_ip",
          severity: "warn",
          ip: rawHostname.slice(0, 45),
          visitorId,
        });
        return jsonResponse(
          { isRestricted: true, isBanned: false, reason: "invalid_ip" },
          400,
          corsHeaders,
        );
      }

      const groupKey = ipGroupKey(normalizedIp);

      // 2. Rate limit BEFORE ban checks so forged Origin requests cannot hammer DB.
      const rl = await rateLimitSafe(deps.client, `ipsec:${groupKey}`, 300, 10);
      if (!rl.available || !rl.allowed) {
        await logSecurityEvent(
          deps.client,
          {
            source: SOURCE,
            eventType: rl.available ? "rate_limited" : "rate_limiter_unavailable",
            severity: rl.available ? "deny" : "warn",
            ip: normalizedIp,
            visitorId,
            metadata: { group_key: groupKey },
          },
        );
        return jsonResponse(
          {
            isRestricted: true,
            isBanned: false,
            reason: rl.available ? "rate_limited" : "service_unavailable",
          },
          rl.available ? 429 : 503,
          corsHeaders,
          rl.available ? { "Retry-After": String(rl.retryAfterSeconds) } : undefined,
        );
      }

      // 3. Read-only device ban check (no unauthenticated DB writes or risk mutations).
      if (visitorId) {
        const device = await checkDeviceBanned(deps.client, visitorId);
        if (!device.available) {
          await logSecurityEvent(deps.client, {
            source: SOURCE,
            eventType: "device_check_unavailable",
            severity: "warn",
            ip: normalizedIp,
            visitorId,
          });
          return jsonResponse(
            { isRestricted: true, isBanned: false, reason: "ban_check_unavailable", banReason: null },
            503,
            corsHeaders,
          );
        }

        if (device.banned) {
          await logSecurityEvent(deps.client, {
            source: SOURCE,
            eventType: "device_banned",
            ip: normalizedIp,
            visitorId,
            reason: device.reason,
          });
          return jsonResponse(
            {
              isRestricted: false,
              isBanned: true,
              reason: "banned",
              banReason: device.reason || "This device has been restricted due to abuse.",
            },
            200,
            corsHeaders,
          );
        }
      }

      // 4. IP ban check (3-path SQL lookup, fail closed).
      const ipBan = await checkIpBanned(deps.client, normalizedIp);
      if (!ipBan.available) {
        await logSecurityEvent(deps.client, {
          source: SOURCE,
          eventType: "ban_check_unavailable",
          severity: "warn",
          ip: normalizedIp,
          visitorId,
        });
        return jsonResponse(
          { isRestricted: true, isBanned: false, reason: "ban_check_unavailable", banReason: null },
          503,
          corsHeaders,
        );
      }

      if (ipBan.banned) {
        await logSecurityEvent(deps.client, {
          source: SOURCE,
          eventType: "ip_banned",
          ip: normalizedIp,
          visitorId,
          reason: ipBan.reason,
          metadata: { group_key: groupKey },
        });
        return jsonResponse(
          {
            isRestricted: false,
            isBanned: true,
            reason: "banned",
            banReason: ipBan.reason || "Your IP has been restricted due to abuse.",
          },
          200,
          corsHeaders,
        );
      }

      // 5. Reputation lookup (cache -> pool -> stale cache -> fail-closed/open policy).
      if (deps.config.proxyCheckTokens.length === 0) {
        await logSecurityEvent(deps.client, {
          source: SOURCE,
          eventType: "reputation_unconfigured",
          severity: "warn",
          ip: normalizedIp,
          visitorId,
        });
        return jsonResponse(
          {
            isRestricted: !deps.config.ipReputationFailOpen,
            isBanned: false,
            reason: "service_unavailable",
            banReason: null,
          },
          503,
          corsHeaders,
        );
      }

      const repResult = await deps.vpnVault.checkIpSecurityWithCache(
        normalizedIp,
        groupKey,
        deps.client,
      );

      if (repResult.source === "error") {
        await logSecurityEvent(deps.client, {
          source: SOURCE,
          eventType: "reputation_unavailable",
          severity: "warn",
          ip: normalizedIp,
          visitorId,
          reason: repResult.reason,
        });
        return jsonResponse(
          {
            isRestricted: !deps.config.ipReputationFailOpen,
            isBanned: false,
            reason: "ip_reputation_unavailable",
            banReason: null,
          },
          503,
          corsHeaders,
        );
      }

      if (repResult.isVpn) {
        await logSecurityEvent(deps.client, {
          source: SOURCE,
          eventType: "vpn_restricted",
          ip: normalizedIp,
          visitorId,
          reason: repResult.reason,
          metadata: {
            verdict_source: repResult.source,
            proxy_type: repResult.proxyType ?? null,
            provider: repResult.provider ?? null,
          },
        });
      }

      // Clean allows are intentionally NOT logged to keep write volume proportional to attacks.
      return jsonResponse(
        {
          isRestricted: repResult.isVpn,
          isBanned: false,
          reason: repResult.reason,
          banReason: null,
        },
        200,
        corsHeaders,
      );
    } catch (err) {
      await logSecurityEvent(deps.client, {
        source: SOURCE,
        eventType: "unexpected_error",
        severity: "warn",
        visitorId,
        reason: err instanceof Error ? err.message : String(err),
      });
      return jsonResponse(
        { isRestricted: true, isBanned: false, reason: "unexpected_error", banReason: null },
        500,
        corsHeaders,
      );
    }
  };
}
