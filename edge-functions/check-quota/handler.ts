import {
  escapeWebhookInline,
  getStampedAccountId,
  sendSecurityAlert,
  validateStampFreshness,
} from "../_shared/auth.ts";
import type { EdgeSecurityConfig } from "../_shared/config.ts";
import {
  extractBearerToken,
  getCorsHeaders,
  isOriginAllowed,
  jsonResponse,
} from "../_shared/http.ts";
import {
  getTrustedClientIp,
  ipGroupKey,
  splitDualStackIps,
} from "../_shared/ip.ts";
import {
  checkAccountBanned,
  checkAnyLinkedDeviceBanned,
  checkIpBanned,
  logSecurityEvent,
  rateLimitSafe,
  resolveStoredSiblingIp,
} from "../_shared/security-db.ts";
import type { DbClientLike, FetchLike, ServeInfoLike } from "../_shared/types.ts";

export interface CheckQuotaDeps {
  client: DbClientLike | null;
  config: Pick<
    EdgeSecurityConfig,
    | "allowedOrigins"
    | "stampMaxAgeDays"
    | "dailyUserLimit"
    | "dailyIpLimit"
    | "anomalyBanMultiplier"
    | "anomalyBanHours"
    | "requiredOAuthProvider"
    | "securityWebhookUrl"
  >;
  fetchFn?: FetchLike;
  nowFn?: () => number;
}

const SOURCE = "check-quota";

export function createCheckQuotaHandler(deps: CheckQuotaDeps) {
  const fetchFn: FetchLike = deps.fetchFn ?? ((input, init) => fetch(input, init));
  const nowFn = deps.nowFn ?? (() => Date.now());

  return async (req: Request, info: ServeInfoLike): Promise<Response> => {
    const origin = req.headers.get("origin");
    const corsHeaders = getCorsHeaders(origin, deps.config.allowedOrigins, "POST, OPTIONS");

    if (!isOriginAllowed(origin, deps.config.allowedOrigins)) {
      return jsonResponse({ success: false, error: "forbidden" }, 403, corsHeaders);
    }

    if (req.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    if (req.method !== "POST") {
      return jsonResponse({ success: false, error: "method_not_allowed" }, 405, corsHeaders);
    }

    const token = extractBearerToken(req);
    if (!token) {
      return jsonResponse({ success: false, error: "unauthorized" }, 401, corsHeaders);
    }

    if (!deps.client) {
      return jsonResponse({ success: false, error: "service_unavailable" }, 503, corsHeaders);
    }

    const clientIp = getTrustedClientIp(info);
    if (!clientIp) {
      return jsonResponse({ success: false, error: "service_unavailable" }, 503, corsHeaders);
    }

    // Pre-auth IP rate limit BEFORE auth.getUser()
    const preAuth = await rateLimitSafe(
      deps.client,
      `quota-ip:${ipGroupKey(clientIp)}`,
      60,
      60,
    );
    if (!preAuth.available) {
      return jsonResponse({ success: false, error: "service_unavailable" }, 503, corsHeaders);
    }
    if (!preAuth.allowed) {
      return jsonResponse({ success: false, error: "rate_limited" }, 429, corsHeaders);
    }

    const { data: userData, error: authError } = await deps.client.auth.getUser(token);
    if (authError || !userData?.user) {
      return jsonResponse({ success: false, error: "unauthorized" }, 401, corsHeaders);
    }

    const nowMs = nowFn();
    // Enforce verified stamp + stamp expiry on every downstream endpoint
    const stamp = validateStampFreshness(
      userData.user,
      deps.config.stampMaxAgeDays,
      nowMs,
      deps.config.requiredOAuthProvider,
    );
    if (!stamp.valid || !stamp.accountId) {
      if (stamp.reason === "identity_mismatch") {
        await deps.client.auth.admin
          .updateUserById(userData.user.id, {
            app_metadata: {
              ...(userData.user.app_metadata ?? {}),
              verified_member: false,
              membership_revoked_at: new Date(nowMs).toISOString(),
            },
          })
          .catch(() => {});
        await logSecurityEvent(deps.client, {
          source: SOURCE,
          eventType: "identity_mismatch",
          ip: clientIp,
          accountId: getStampedAccountId(userData.user),
          reason: "Stamped account_id does not match verified OAuth identities",
        });
      }
      return jsonResponse(
        {
          success: false,
          error: stamp.reason === "stamp_expired" ? "stamp_expired" : "membership_required",
        },
        403,
        corsHeaders,
      );
    }

    const accountId = stamp.accountId;

    const userRl = await rateLimitSafe(
      deps.client,
      `check-quota:${userData.user.id}`,
      60,
      20,
    );
    if (!userRl.available) {
      return jsonResponse({ success: false, error: "service_unavailable" }, 503, corsHeaders);
    }
    if (!userRl.allowed) {
      return jsonResponse({ success: false, error: "rate_limited" }, 429, corsHeaders);
    }

    const siblingIp = await resolveStoredSiblingIp(deps.client, accountId, clientIp);
    const { ipv4, ipv6 } = splitDualStackIps(clientIp, siblingIp);

    // Fail-closed 3-family ban screening before quota reads or anomaly auto-ban writes
    // so permanently banned accounts, IPs, or devices cannot reach ban_ip().
    const ipsToScreen = Array.from(
      new Set([clientIp, ...(siblingIp ? [siblingIp] : [])]),
    );
    const [acctBan, ipBans, devBan] = await Promise.all([
      checkAccountBanned(deps.client, accountId),
      Promise.all(ipsToScreen.map((ip) => checkIpBanned(deps.client!, ip))),
      checkAnyLinkedDeviceBanned(deps.client, [
        { column: "user_id", value: userData.user.id },
        { column: "account_id", value: accountId },
      ]),
    ]);
    if (!acctBan.available || ipBans.some((b) => !b.available) || !devBan.available) {
      return jsonResponse(
        { success: false, error: "service_unavailable", message: "Unable to verify status." },
        503,
        corsHeaders,
      );
    }
    if (acctBan.banned) {
      await logSecurityEvent(deps.client, {
        source: SOURCE,
        eventType: "account_banned",
        ip: clientIp,
        accountId,
        reason: acctBan.reason,
      });
      return jsonResponse(
        { success: false, error: "account_banned", message: acctBan.reason || "Account suspended." },
        403,
        corsHeaders,
      );
    }
    const matchedIpBan = ipBans.find((b) => b.banned);
    if (matchedIpBan) {
      await logSecurityEvent(deps.client, {
        source: SOURCE,
        eventType: "ip_banned",
        ip: clientIp,
        accountId,
        reason: matchedIpBan.reason,
      });
      return jsonResponse(
        { success: false, error: "ip_banned", message: matchedIpBan.reason || "Network restricted." },
        403,
        corsHeaders,
      );
    }
    if (devBan.banned) {
      await logSecurityEvent(deps.client, {
        source: SOURCE,
        eventType: "device_banned",
        ip: clientIp,
        accountId,
        reason: devBan.reason,
      });
      return jsonResponse(
        { success: false, error: "device_banned", message: devBan.reason || "Device restricted." },
        403,
        corsHeaders,
      );
    }

    const { data: quotaData, error: quotaError } = await deps.client.rpc<Record<string, unknown>>(
      "read_daily_quota_counts",
      {
        p_account_id: accountId,
        p_ipv4: ipv4,
        p_ipv6: ipv6,
        p_user_limit: deps.config.dailyUserLimit,
        p_ip_limit: deps.config.dailyIpLimit,
      },
    );

    if (quotaError || !quotaData || typeof quotaData !== "object") {
      return jsonResponse(
        { success: false, error: "service_unavailable", message: "Unable to read quota." },
        503,
        corsHeaders,
      );
    }

    const userCount = Number(quotaData.user_count ?? 0);
    const ipCount = Number(quotaData.ip_count ?? 0);
    const maxCount = Number(quotaData.max_count ?? Math.max(userCount, ipCount));
    const remaining = Math.max(0, Number(quotaData.remaining ?? 0));

    // Scoped anomaly response: triggers only far above the per-account limit,
    // is temporary, and sets p_account_id: null so it NEVER cascades across accounts.
    const anomalyThreshold =
      deps.config.dailyUserLimit * Math.max(2, deps.config.anomalyBanMultiplier);
    if (userCount > anomalyThreshold) {
      const guard = await rateLimitSafe(
        deps.client,
        `quota-anomaly:${accountId}`,
        deps.config.anomalyBanHours * 3600,
        1,
      );
      if (guard.available && guard.allowed) {
        const reason = `Daily quota anomaly (user_count=${userCount}, limit=${deps.config.dailyUserLimit}, threshold=${anomalyThreshold})`;
        const { error: banError } = await deps.client.rpc("ban_ip", {
          p_ip_address: clientIp,
          p_reason: reason,
          p_ban_type: "auto",
          p_account_id: null,
          p_duration_hours: deps.config.anomalyBanHours,
        });

        await logSecurityEvent(deps.client, {
          source: SOURCE,
          eventType: "daily_quota_anomaly",
          severity: "warn",
          ip: clientIp,
          accountId,
          reason,
          metadata: {
            user_count: userCount,
            threshold: anomalyThreshold,
            banned: !banError,
            ban_hours: deps.config.anomalyBanHours,
          },
        });

        await sendSecurityAlert(
          deps.config.securityWebhookUrl,
          {
            title: "Daily Quota Anomaly — Temporary IP Restriction",
            fields: [
              { name: "IP Address", value: `\`${escapeWebhookInline(clientIp)}\``, inline: true },
              { name: "Account Count", value: `${userCount} / ${deps.config.dailyUserLimit}`, inline: true },
              { name: "Duration", value: `${deps.config.anomalyBanHours}h (address only, no cascade)`, inline: true },
            ],
          },
          fetchFn,
        );
      }
    }

    return jsonResponse(
      {
        success: true,
        user_count: userCount,
        ip_count: ipCount,
        current_count: maxCount,
        remaining,
        user_limit: deps.config.dailyUserLimit,
        ip_limit: deps.config.dailyIpLimit,
      },
      200,
      corsHeaders,
    );
  };
}
