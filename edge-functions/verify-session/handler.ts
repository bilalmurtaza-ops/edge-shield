import {
  escapeWebhookInline,
  extractVerifiedAccountId,
  getStampedAccountId,
  sendSecurityAlert,
  validateIdentityBinding,
  validateStampFreshness,
} from "../_shared/auth.ts";
import type { EdgeSecurityConfig } from "../_shared/config.ts";
import { resolveDualStackIps } from "../_shared/dual-stack.ts";
import {
  extractBearerToken,
  getCorsHeaders,
  isOriginAllowed,
  jsonResponse,
  readBoundedJson,
} from "../_shared/http.ts";
import {
  getTrustedClientIp,
  ipGroupKey,
  isValidVisitorId,
} from "../_shared/ip.ts";
import {
  checkAccountBanned,
  checkAnyLinkedDeviceBanned,
  checkAnyLinkedDeviceSuspicious,
  checkDeviceBanned,
  checkDeviceIdentityGraph,
  checkIpAccountGraph,
  checkIpBanned,
  linkDeviceToAccount,
  logSecurityEvent,
  penalizeOwnedOrLinkedDevice,
  rateLimitSafe,
} from "../_shared/security-db.ts";
import type { DbClientLike, FetchLike, ServeInfoLike } from "../_shared/types.ts";

export interface ExternalMembershipProvider {
  getAccountId(providerToken: string): Promise<{ ok: true; accountId: string } | { ok: false; status: number }>;
  checkGuildMembership(
    providerToken: string,
    guildId: string,
    mode: "stamped_recheck" | "fresh_login",
  ): Promise<"member" | "not_member" | "invalid_token" | "unavailable">;
}

export interface VerifySessionDeps {
  client: DbClientLike | null;
  config: Pick<
    EdgeSecurityConfig,
    | "allowedOrigins"
    | "attestationSecret"
    | "stampMaxAgeDays"
    | "ipGraphMaxAccounts"
    | "ipGraphWindowDays"
    | "requiredOAuthProvider"
    | "requiredGuildId"
    | "securityWebhookUrl"
  >;
  fetchFn?: FetchLike;
  membershipProvider?: ExternalMembershipProvider;
  nowFn?: () => number;
}

interface VerifySessionRequest {
  provider_token?: unknown;
  visitor_id?: unknown;
  ip_attestations?: unknown;
  client_ipv4?: unknown;
  client_ipv6?: unknown;
}

const SOURCE = "verify-session";

function createDefaultDiscordProvider(fetchFn: FetchLike): ExternalMembershipProvider {
  return {
    async getAccountId(providerToken: string) {
      const controller = new AbortController();
      const timeoutId = setTimeout(() => controller.abort(), 5000);
      try {
        const res = await fetchFn("https://discord.com/api/users/@me", {
          signal: controller.signal,
          headers: {
            Authorization: `Bearer ${providerToken}`,
            "User-Agent": "edgeshield-verify-session",
          },
        });
        if (!res.ok) return { ok: false, status: res.status };
        const data = (await res.json()) as { id?: unknown };
        if (typeof data?.id === "string" && /^\d{17,20}$/.test(data.id)) {
          return { ok: true, accountId: data.id };
        }
        return { ok: false, status: 502 };
      } catch {
        return { ok: false, status: 503 };
      } finally {
        clearTimeout(timeoutId);
      }
    },

    async checkGuildMembership(providerToken, guildId, mode) {
      if (mode === "stamped_recheck") {
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 5000);
        try {
          const res = await fetchFn(
            `https://discord.com/api/users/@me/guilds/${encodeURIComponent(guildId)}/member`,
            {
              signal: controller.signal,
              headers: {
                Authorization: `Bearer ${providerToken}`,
                "User-Agent": "edgeshield-verify-session",
              },
            },
          );
          if (res.status === 200) return "member";
          if (res.status === 401) return "invalid_token";
          if (res.status === 403 || res.status === 404) return "not_member";
          return "unavailable";
        } catch {
          return "unavailable";
        } finally {
          clearTimeout(timeoutId);
        }
      }

      const maxRetries = 3;
      for (let attempt = 1; attempt <= maxRetries; attempt++) {
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 5000);
        try {
          const res = await fetchFn("https://discord.com/api/users/@me/guilds", {
            signal: controller.signal,
            headers: {
              Authorization: `Bearer ${providerToken}`,
              "User-Agent": "edgeshield-verify-session",
            },
          });

          if (res.status === 401 || res.status === 403) return "invalid_token";
          if (!res.ok) {
            if (attempt < maxRetries) {
              await new Promise((r) => setTimeout(r, 200 * attempt));
              continue;
            }
            return "unavailable";
          }

          const payload: unknown = await res.json();
          if (!Array.isArray(payload)) return "unavailable";
          const isMember = payload.some(
            (g) =>
              g !== null &&
              typeof g === "object" &&
              (g as { id?: unknown }).id === guildId,
          );
          return isMember ? "member" : "not_member";
        } catch {
          if (attempt < maxRetries) {
            await new Promise((r) => setTimeout(r, 200 * attempt));
            continue;
          }
          return "unavailable";
        } finally {
          clearTimeout(timeoutId);
        }
      }
      return "unavailable";
    },
  };
}

export function createVerifySessionHandler(deps: VerifySessionDeps) {
  const fetchFn: FetchLike = deps.fetchFn ?? ((input, init) => fetch(input, init));
  const nowFn = deps.nowFn ?? (() => Date.now());
  const provider = deps.membershipProvider ?? createDefaultDiscordProvider(fetchFn);

  return async (req: Request, info: ServeInfoLike): Promise<Response> => {
    const origin = req.headers.get("origin");
    const corsHeaders = getCorsHeaders(origin, deps.config.allowedOrigins, "POST, OPTIONS");

    if (!isOriginAllowed(origin, deps.config.allowedOrigins)) {
      await logSecurityEvent(deps.client, {
        source: SOURCE,
        eventType: "forbidden_origin",
        severity: "warn",
        ip: getTrustedClientIp(info),
        reason: origin ? `origin=${origin.slice(0, 120)}` : "origin header absent",
      });
      return jsonResponse({ success: false, error: "forbidden" }, 403, corsHeaders);
    }

    if (req.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: corsHeaders });
    }

    if (req.method !== "POST") {
      return jsonResponse({ success: false, error: "method_not_allowed" }, 405, corsHeaders);
    }

    const accessToken = extractBearerToken(req);
    if (!accessToken) {
      return jsonResponse({ success: false, error: "missing_auth_token" }, 401, corsHeaders);
    }

    if (!deps.client) {
      return jsonResponse({ success: false, error: "verification_unavailable" }, 503, corsHeaders);
    }

    const clientIp = getTrustedClientIp(info);
    if (!clientIp) {
      return jsonResponse({ success: false, error: "verification_unavailable" }, 503, corsHeaders);
    }

    // Pre-auth IP rate limit BEFORE auth.getUser() to prevent GoTrue amplification.
    const preAuth = await rateLimitSafe(
      deps.client,
      `session-ip:${ipGroupKey(clientIp)}`,
      60,
      60,
    );
    if (!preAuth.available) {
      return jsonResponse({ success: false, error: "verification_unavailable" }, 503, corsHeaders);
    }
    if (!preAuth.allowed) {
      await logSecurityEvent(deps.client, {
        source: SOURCE,
        eventType: "pre_auth_rate_limited",
        ip: clientIp,
      });
      return jsonResponse({ success: false, error: "too_many_requests" }, 429, corsHeaders);
    }

    const { data: userData, error: userError } = await deps.client.auth.getUser(accessToken);
    if (userError || !userData?.user) {
      return jsonResponse({ success: false, error: "invalid_auth_token" }, 401, corsHeaders);
    }

    const user = userData.user;
    const perUserRl = await rateLimitSafe(
      deps.client,
      `verify-session:${user.id}`,
      60,
      30,
    );
    if (!perUserRl.available) {
      return jsonResponse({ success: false, error: "verification_unavailable" }, 503, corsHeaders);
    }
    if (!perUserRl.allowed) {
      return jsonResponse({ success: false, error: "too_many_requests" }, 429, corsHeaders);
    }

    const parsedBody = await readBoundedJson<VerifySessionRequest>(req, 4096);
    if (!parsedBody.ok) {
      return jsonResponse({ success: false, error: parsedBody.error }, parsedBody.status, corsHeaders);
    }

    const body = parsedBody.data;
    const providerToken =
      typeof body.provider_token === "string" ? body.provider_token.trim() : "";
    const rawVisitorId =
      typeof body.visitor_id === "string" ? body.visitor_id.trim() : "";

    // Canonical visitor_id validation BEFORE stamped/fresh path split.
    if (rawVisitorId.length > 0 && !isValidVisitorId(rawVisitorId)) {
      return jsonResponse({ success: false, error: "invalid_visitor_id" }, 400, corsHeaders);
    }
    const visitorId = rawVisitorId.length > 0 ? rawVisitorId : null;

    const nowMs = nowFn();
    const nowIso = new Date(nowMs).toISOString();
    const stampCheck = validateStampFreshness(
      user,
      deps.config.stampMaxAgeDays,
      nowMs,
      deps.config.requiredOAuthProvider,
    );

    const revokeStamp = async (extra: Record<string, unknown> = {}) => {
      if (!deps.client) return;
      try {
        await deps.client.auth.admin.updateUserById(user.id, {
          app_metadata: {
            ...(user.app_metadata ?? {}),
            verified_member: false,
            membership_revoked_at: nowIso,
            ...extra,
          },
        });
      } catch {
        // Best-effort revocation; caller still fails closed.
      }
    };

    if (stampCheck.reason === "identity_mismatch") {
      await revokeStamp();
      await logSecurityEvent(deps.client, {
        source: SOURCE,
        eventType: "identity_mismatch",
        ip: clientIp,
        visitorId,
        accountId: getStampedAccountId(user),
        reason: "Stamped account_id does not match verified OAuth identities",
      });
      return jsonResponse({ success: false, error: "identity_mismatch" }, 403, corsHeaders);
    }

    // ========================================================================
    // PATH A: ALREADY STAMPED USER
    // ========================================================================
    if (user.app_metadata?.verified_member === true && stampCheck.accountId) {
      const accountId = stampCheck.accountId;

      if (
        deps.config.requiredGuildId &&
        !providerToken &&
        stampCheck.reason === "stamp_expired"
      ) {
        return jsonResponse(
          { success: false, error: "missing_provider_token" },
          400,
          corsHeaders,
        );
      }

      let shouldRefreshStamp = false;
      if (providerToken && deps.config.requiredGuildId) {
        if (providerToken.length > 500) {
          return jsonResponse({ success: false, error: "invalid_provider_token" }, 400, corsHeaders);
        }

        const extUser = await provider.getAccountId(providerToken);
        if (!extUser.ok) {
          return jsonResponse({ success: false, error: "invalid_provider_token" }, 401, corsHeaders);
        }

        const binding = validateIdentityBinding(
          user,
          extUser.accountId,
          deps.config.requiredOAuthProvider,
        );
        if (!binding.ok) {
          return jsonResponse({ success: false, error: binding.error }, 403, corsHeaders);
        }

        const guildVerdict = await provider.checkGuildMembership(
          providerToken,
          deps.config.requiredGuildId,
          "stamped_recheck",
        );

        if (guildVerdict === "invalid_token") {
          return jsonResponse({ success: false, error: "invalid_provider_token" }, 401, corsHeaders);
        }
        if (guildVerdict === "unavailable") {
          return jsonResponse({ success: false, error: "verification_unavailable" }, 503, corsHeaders);
        }
        if (guildVerdict === "not_member") {
          await revokeStamp();
          return jsonResponse(
            { success: false, error: "not_a_member", message: "Organization membership required." },
            403,
            corsHeaders,
          );
        }

        shouldRefreshStamp = true;
      } else if (!deps.config.requiredGuildId && stampCheck.reason === "stamp_expired") {
        shouldRefreshStamp = true;
      }

      const dualStack = await resolveDualStackIps({
        client: deps.client,
        accountId,
        observedIp: clientIp,
        attestationSecret: deps.config.attestationSecret,
        ipAttestations: body.ip_attestations,
        clientIpv4Hint: body.client_ipv4,
        clientIpv6Hint: body.client_ipv6,
        nowMs,
      });

      if (dualStack.attestationReplayDetected) {
        await logSecurityEvent(deps.client, {
          source: SOURCE,
          eventType: "attestation_replay",
          severity: "warn",
          ip: clientIp,
          visitorId,
          accountId,
        });
      }

      const pathALinkedLookups = [
        { column: "user_id" as const, value: user.id },
        { column: "account_id" as const, value: accountId },
      ];

      // Run all 3 ban families + device/risk graphs STRICTLY BEFORE linking or stamp refresh.
      const [acctBan, ipBans, devBan, pathADeviceGraph] = await Promise.all([
        checkAccountBanned(deps.client, accountId),
        Promise.all(dualStack.ipsToBanScreen.map((ip) => checkIpBanned(deps.client!, ip))),
        visitorId
          ? checkDeviceBanned(deps.client, visitorId)
          : checkAnyLinkedDeviceBanned(deps.client, pathALinkedLookups),
        visitorId
          ? checkDeviceIdentityGraph(deps.client, visitorId, accountId)
          : checkAnyLinkedDeviceSuspicious(deps.client, pathALinkedLookups),
      ]);

      if (
        !acctBan.available ||
        ipBans.some((b) => !b.available) ||
        !devBan.available ||
        !pathADeviceGraph.available
      ) {
        return jsonResponse({ success: false, error: "verification_unavailable" }, 503, corsHeaders);
      }

      if (acctBan.banned) {
        await revokeStamp();
        await logSecurityEvent(deps.client, {
          source: SOURCE,
          eventType: "account_banned",
          ip: clientIp,
          visitorId,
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
        await revokeStamp();
        await logSecurityEvent(deps.client, {
          source: SOURCE,
          eventType: "ip_banned",
          ip: clientIp,
          visitorId,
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
        await revokeStamp();
        await logSecurityEvent(deps.client, {
          source: SOURCE,
          eventType: "device_banned",
          ip: clientIp,
          visitorId,
          accountId,
          reason: devBan.reason,
        });
        return jsonResponse(
          { success: false, error: "device_banned", message: devBan.reason || "Device restricted." },
          403,
          corsHeaders,
        );
      }

      if (!visitorId && "linkedDeviceCount" in pathADeviceGraph && pathADeviceGraph.linkedDeviceCount === 0) {
        return jsonResponse(
          {
            success: false,
            error: "missing_device_id",
            message: "Device verification required. Disable blockers and try again.",
          },
          400,
          corsHeaders,
        );
      }

      if (pathADeviceGraph.suspicious) {
        await penalizeOwnedOrLinkedDevice(deps.client, {
          visitorId,
          accountId,
          linkedLookups: pathALinkedLookups,
          delta: 35,
          ...(visitorId ? { knownLinkedAccountIds: pathADeviceGraph.linkedAccountIds } : {}),
        });
        await logSecurityEvent(deps.client, {
          source: SOURCE,
          eventType: "suspicious_device",
          ip: clientIp,
          visitorId,
          accountId,
          reason: pathADeviceGraph.reason,
          metadata: { linked_accounts: pathADeviceGraph.linkedAccountIds },
        });
        void sendSecurityAlert(
          deps.config.securityWebhookUrl,
          {
            title: "Alt / High-Risk Device Blocked (Stamped Session)",
            description: escapeWebhookInline(pathADeviceGraph.reason),
            fields: [
              { name: "Account ID", value: `\`${escapeWebhookInline(accountId)}\``, inline: true },
              { name: "Visitor ID", value: `\`${escapeWebhookInline(visitorId)}\``, inline: true },
            ],
          },
          fetchFn,
        );
        return jsonResponse(
          { success: false, error: "suspicious_device", message: "Access denied due to security policy." },
          403,
          corsHeaders,
        );
      }

      for (const ipToGraph of dualStack.verifiedIps) {
        const ipGraph = await checkIpAccountGraph(
          deps.client,
          ipToGraph,
          accountId,
          deps.config.ipGraphWindowDays,
          deps.config.ipGraphMaxAccounts,
        );
        if (ipGraph.suspicious) {
          await penalizeOwnedOrLinkedDevice(deps.client, {
            visitorId,
            accountId,
            linkedLookups: pathALinkedLookups,
            delta: 25,
            ...(visitorId ? { knownLinkedAccountIds: pathADeviceGraph.linkedAccountIds } : {}),
          });
          await logSecurityEvent(deps.client, {
            source: SOURCE,
            eventType: "ip_graph_threshold",
            ip: ipToGraph,
            visitorId,
            accountId,
            reason: ipGraph.reason,
            metadata: { linked_accounts: ipGraph.linkedAccountIds },
          });
          void sendSecurityAlert(
            deps.config.securityWebhookUrl,
            {
              title: "Multi-Account Farm Detected (IP Graph)",
              description: escapeWebhookInline(ipGraph.reason),
              fields: [
                { name: "Account ID", value: `\`${escapeWebhookInline(accountId)}\``, inline: true },
                { name: "IP Address", value: `\`${escapeWebhookInline(ipToGraph)}\``, inline: true },
              ],
            },
            fetchFn,
          );
          return jsonResponse(
            { success: false, error: "suspicious_device", message: "Access denied due to security policy." },
            403,
            corsHeaders,
          );
        }
      }

      if (visitorId) {
        let linkResult: Awaited<ReturnType<typeof linkDeviceToAccount>>;
        try {
          linkResult = await linkDeviceToAccount(deps.client, {
            userId: user.id,
            accountId,
            visitorId,
            ipv4Address: dualStack.ipv4Address,
            ipv6Address: dualStack.ipv6Address,
            claimedAltIp: dualStack.claimedAltIp,
            nowIso,
          });
        } catch {
          return jsonResponse({ success: false, error: "verification_unavailable" }, 503, corsHeaders);
        }

        if (!linkResult.allowed) {
          await penalizeOwnedOrLinkedDevice(deps.client, {
            visitorId,
            accountId,
            linkedLookups: pathALinkedLookups,
            delta: 35,
            knownLinkedAccountIds: linkResult.linkedAccountIds,
          });
          await logSecurityEvent(deps.client, {
            source: SOURCE,
            eventType: "suspicious_device",
            ip: clientIp,
            visitorId,
            accountId,
            reason: linkResult.reason,
            metadata: { linked_accounts: linkResult.linkedAccountIds },
          });
          return jsonResponse(
            { success: false, error: "suspicious_device", message: "Access denied due to security policy." },
            403,
            corsHeaders,
          );
        }
      }

      if (shouldRefreshStamp) {
        const { error: refreshError } = await deps.client.auth.admin.updateUserById(user.id, {
          app_metadata: {
            ...(user.app_metadata ?? {}),
            verified_at: nowIso,
          },
        });
        if (refreshError) {
          return jsonResponse({ success: false, error: "verification_failed" }, 500, corsHeaders);
        }
      }

      return jsonResponse({ success: true, message: "verified" }, 200, corsHeaders);
    }

    // ========================================================================
    // PATH B: FRESH VERIFICATION & IDENTITY GRAPH ENFORCEMENT
    // ========================================================================
    let accountId: string | null = null;

    if (deps.config.requiredGuildId) {
      if (!providerToken) {
        return jsonResponse({ success: false, error: "missing_provider_token" }, 400, corsHeaders);
      }
      if (providerToken.length > 500) {
        return jsonResponse({ success: false, error: "invalid_provider_token" }, 400, corsHeaders);
      }

      const extUser = await provider.getAccountId(providerToken);
      if (!extUser.ok) {
        return jsonResponse({ success: false, error: "provider_fetch_failed" }, 403, corsHeaders);
      }

      const binding = validateIdentityBinding(
        user,
        extUser.accountId,
        deps.config.requiredOAuthProvider,
      );
      if (!binding.ok) {
        return jsonResponse({ success: false, error: binding.error }, 403, corsHeaders);
      }
      accountId = extUser.accountId;
    } else {
      accountId = extractVerifiedAccountId(user, deps.config.requiredOAuthProvider);
      if (!accountId) {
        return jsonResponse({ success: false, error: "identity_missing" }, 403, corsHeaders);
      }
    }

    // Smart-fail fingerprint handling: if fingerprint suppressed, allow ONLY if
    // the account already has verified linked devices AND NONE are banned or high-risk.
    let skipDeviceChecks = false;
    if (!visitorId) {
      const linkedLookups = [
        { column: "user_id" as const, value: user.id },
        { column: "account_id" as const, value: accountId },
      ];
      const [linkedBan, linkedSuspicious] = await Promise.all([
        checkAnyLinkedDeviceBanned(deps.client, linkedLookups),
        checkAnyLinkedDeviceSuspicious(deps.client, linkedLookups),
      ]);

      if (!linkedBan.available || !linkedSuspicious.available) {
        return jsonResponse({ success: false, error: "verification_unavailable" }, 503, corsHeaders);
      }
      if (linkedBan.banned) {
        await logSecurityEvent(deps.client, {
          source: SOURCE,
          eventType: "device_banned",
          ip: clientIp,
          accountId,
          reason: linkedBan.reason,
        });
        return jsonResponse(
          { success: false, error: "device_banned", message: linkedBan.reason || "Device banned." },
          403,
          corsHeaders,
        );
      }
      if (linkedSuspicious.linkedDeviceCount === 0) {
        return jsonResponse(
          {
            success: false,
            error: "missing_device_id",
            message: "Device verification required. Disable blockers and try again.",
          },
          400,
          corsHeaders,
        );
      }
      if (linkedSuspicious.suspicious) {
        await logSecurityEvent(deps.client, {
          source: SOURCE,
          eventType: "suspicious_device",
          ip: clientIp,
          accountId,
          reason: linkedSuspicious.reason,
        });
        return jsonResponse(
          { success: false, error: "suspicious_device", message: "Access denied due to security policy." },
          403,
          corsHeaders,
        );
      }
      skipDeviceChecks = true;
    }

    const dualStack = await resolveDualStackIps({
      client: deps.client,
      accountId,
      observedIp: clientIp,
      attestationSecret: deps.config.attestationSecret,
      ipAttestations: body.ip_attestations,
      clientIpv4Hint: body.client_ipv4,
      clientIpv6Hint: body.client_ipv6,
      nowMs,
    });

    if (dualStack.attestationReplayDetected) {
      await logSecurityEvent(deps.client, {
        source: SOURCE,
        eventType: "attestation_replay",
        severity: "warn",
        ip: clientIp,
        visitorId,
        accountId,
      });
    }

    // 1. All 3 Ban Families (fail closed 503)
    const [acctBan, ipBans, devBan] = await Promise.all([
      checkAccountBanned(deps.client, accountId),
      Promise.all(dualStack.ipsToBanScreen.map((ip) => checkIpBanned(deps.client!, ip))),
      !skipDeviceChecks && visitorId
        ? checkDeviceBanned(deps.client, visitorId)
        : Promise.resolve({ banned: false, reason: null, available: true }),
    ]);

    if (!acctBan.available || ipBans.some((b) => !b.available) || !devBan.available) {
      return jsonResponse({ success: false, error: "verification_unavailable" }, 503, corsHeaders);
    }

    if (acctBan.banned) {
      await logSecurityEvent(deps.client, {
        source: SOURCE,
        eventType: "account_banned",
        ip: clientIp,
        visitorId,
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
        visitorId,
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
        visitorId,
        accountId,
        reason: devBan.reason,
      });
      void sendSecurityAlert(
        deps.config.securityWebhookUrl,
        {
          title: "Banned Device Attempt",
          description: escapeWebhookInline(devBan.reason || "Banned device attempted login"),
          fields: [
            { name: "Account ID", value: `\`${escapeWebhookInline(accountId)}\``, inline: true },
            { name: "Visitor ID", value: `\`${escapeWebhookInline(visitorId)}\``, inline: true },
          ],
        },
        fetchFn,
      );
      return jsonResponse(
        { success: false, error: "device_banned", message: devBan.reason || "Device banned." },
        403,
        corsHeaders,
      );
    }

    const pathBLinkedLookups = [
      { column: "user_id" as const, value: user.id },
      { column: "account_id" as const, value: accountId },
    ];
    let pathBLinkedAccountIds: string[] | undefined;

    // 2. THE TRAP: Strict One-Device-One-Account + Risk Score check
    if (!skipDeviceChecks && visitorId) {
      const deviceGraph = await checkDeviceIdentityGraph(deps.client, visitorId, accountId);
      if (!deviceGraph.available) {
        return jsonResponse({ success: false, error: "verification_unavailable" }, 503, corsHeaders);
      }
      pathBLinkedAccountIds = deviceGraph.linkedAccountIds;
      if (deviceGraph.suspicious) {
        await penalizeOwnedOrLinkedDevice(deps.client, {
          visitorId,
          accountId,
          linkedLookups: pathBLinkedLookups,
          delta: 35,
          knownLinkedAccountIds: deviceGraph.linkedAccountIds,
        });
        await logSecurityEvent(deps.client, {
          source: SOURCE,
          eventType: "suspicious_device",
          ip: clientIp,
          visitorId,
          accountId,
          reason: deviceGraph.reason,
          metadata: { linked_accounts: deviceGraph.linkedAccountIds },
        });
        void sendSecurityAlert(
          deps.config.securityWebhookUrl,
          {
            title: "Alt Account Blocked (Device Identity Graph)",
            description: escapeWebhookInline(deviceGraph.reason),
            fields: [
              { name: "Account ID", value: `\`${escapeWebhookInline(accountId)}\``, inline: true },
              { name: "Visitor ID", value: `\`${escapeWebhookInline(visitorId)}\``, inline: true },
            ],
          },
          fetchFn,
        );
        return jsonResponse(
          { success: false, error: "suspicious_device", message: "Access denied due to security policy." },
          403,
          corsHeaders,
        );
      }
    }

    // 3. THE NET: CGNAT-safe /64 sliding-window IP account graph across verified IPs
    for (const ipToGraph of dualStack.verifiedIps) {
      const ipGraph = await checkIpAccountGraph(
        deps.client,
        ipToGraph,
        accountId,
        deps.config.ipGraphWindowDays,
        deps.config.ipGraphMaxAccounts,
      );
      if (ipGraph.suspicious) {
        await penalizeOwnedOrLinkedDevice(deps.client, {
          visitorId,
          accountId,
          linkedLookups: pathBLinkedLookups,
          delta: 25,
          ...(pathBLinkedAccountIds !== undefined
            ? { knownLinkedAccountIds: pathBLinkedAccountIds }
            : {}),
        });
        await logSecurityEvent(deps.client, {
          source: SOURCE,
          eventType: "ip_graph_threshold",
          ip: ipToGraph,
          visitorId,
          accountId,
          reason: ipGraph.reason,
          metadata: { linked_accounts: ipGraph.linkedAccountIds },
        });
        void sendSecurityAlert(
          deps.config.securityWebhookUrl,
          {
            title: "Multi-Account Farm Detected (IP Graph)",
            description: escapeWebhookInline(ipGraph.reason),
            fields: [
              { name: "Account ID", value: `\`${escapeWebhookInline(accountId)}\``, inline: true },
              { name: "IP Address", value: `\`${escapeWebhookInline(ipToGraph)}\``, inline: true },
            ],
          },
          fetchFn,
        );
        return jsonResponse(
          { success: false, error: "suspicious_device", message: "Access denied due to security policy." },
          403,
          corsHeaders,
        );
      }
    }

    // 4. Optional guild membership check (when REQUIRED_GUILD_ID is configured)
    if (deps.config.requiredGuildId) {
      const guildVerdict = await provider.checkGuildMembership(
        providerToken,
        deps.config.requiredGuildId,
        "fresh_login",
      );
      if (guildVerdict === "invalid_token") {
        return jsonResponse({ success: false, error: "invalid_provider_token" }, 401, corsHeaders);
      }
      if (guildVerdict === "unavailable") {
        return jsonResponse({ success: false, error: "verification_unavailable" }, 503, corsHeaders);
      }
      if (guildVerdict === "not_member") {
        return jsonResponse(
          { success: false, error: "not_a_member", message: "Required guild membership not found." },
          403,
          corsHeaders,
        );
      }
    }

    // 5. ONLY NOW persist the device & dual-stack fingerprint link atomically
    if (visitorId) {
      let linkResult: Awaited<ReturnType<typeof linkDeviceToAccount>>;
      try {
        linkResult = await linkDeviceToAccount(deps.client, {
          userId: user.id,
          accountId,
          visitorId,
          ipv4Address: dualStack.ipv4Address,
          ipv6Address: dualStack.ipv6Address,
          claimedAltIp: dualStack.claimedAltIp,
          nowIso,
        });
      } catch {
        return jsonResponse({ success: false, error: "verification_unavailable" }, 503, corsHeaders);
      }

      if (!linkResult.allowed) {
        await penalizeOwnedOrLinkedDevice(deps.client, {
          visitorId,
          accountId,
          linkedLookups: pathBLinkedLookups,
          delta: 35,
          knownLinkedAccountIds: linkResult.linkedAccountIds,
        });
        await logSecurityEvent(deps.client, {
          source: SOURCE,
          eventType: "suspicious_device",
          ip: clientIp,
          visitorId,
          accountId,
          reason: linkResult.reason,
          metadata: { linked_accounts: linkResult.linkedAccountIds },
        });
        return jsonResponse(
          { success: false, error: "suspicious_device", message: "Access denied due to security policy." },
          403,
          corsHeaders,
        );
      }
    }

    // 6. Stamp verified_member + verified_at + account_id into server-controlled app_metadata
    const { error: stampError } = await deps.client.auth.admin.updateUserById(user.id, {
      app_metadata: {
        ...(user.app_metadata ?? {}),
        verified_member: true,
        verified_at: nowIso,
        account_id: accountId,
      },
    });

    if (stampError) {
      return jsonResponse({ success: false, error: "verification_failed" }, 500, corsHeaders);
    }

    return jsonResponse({ success: true, message: "verified" }, 200, corsHeaders);
  };
}
