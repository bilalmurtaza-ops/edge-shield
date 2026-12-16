import {
  maskAccountForDisplay,
  maskIpForDisplay,
  signActionReceipt,
} from "../_shared/attestation.ts";
import {
  escapeWebhookInline,
  sendSecurityAlert,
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
  validateBrowserUserAgent,
} from "../_shared/http.ts";
import {
  getTrustedClientIp,
  ipGroupKey,
  isValidNonce,
  isValidResourceId,
  isValidVisitorId,
} from "../_shared/ip.ts";
import { consumeNonceOnce, validateRequestTimestamp } from "../_shared/replay.ts";
import {
  checkAccountBanned,
  checkAnyLinkedDeviceBanned,
  checkAnyLinkedDeviceSuspicious,
  checkDeviceBanned,
  checkDeviceIdentityGraph,
  checkIpBanned,
  linkDeviceToAccount,
  logSecurityEvent,
  penalizeOwnedOrLinkedDevice,
  rateLimitSafe,
} from "../_shared/security-db.ts";
import type {
  DbClientLike,
  FetchLike,
  IpCheckResult,
  ServeInfoLike,
} from "../_shared/types.ts";
import type { VpnVaultLike } from "../check-ip-security/handler.ts";

export interface ProtectedActionDeps {
  client: DbClientLike | null;
  config: Pick<
    EdgeSecurityConfig,
    | "allowedOrigins"
    | "attestationSecret"
    | "receiptSecret"
    | "proxyCheckTokens"
    | "ipReputationFailOpen"
    | "stampMaxAgeDays"
    | "dailyUserLimit"
    | "dailyIpLimit"
    | "requiredOAuthProvider"
    | "securityWebhookUrl"
  >;
  vpnVault: VpnVaultLike;
  fetchFn?: FetchLike;
  nowFn?: () => number;
}

interface ProtectedActionRequest {
  resourceId?: unknown;
  timestamp?: unknown;
  nonce?: unknown;
  visitor_id?: unknown;
  ip_attestations?: unknown;
  client_ipv4?: unknown;
  client_ipv6?: unknown;
}

const SOURCE = "protected-action";
const MAX_REQUEST_BODY_BYTES = 8 * 1024;

export function createProtectedActionHandler(deps: ProtectedActionDeps) {
  const fetchFn: FetchLike = deps.fetchFn ?? ((input, init) => fetch(input, init));
  const nowFn = deps.nowFn ?? (() => Date.now());

  return async (req: Request, info: ServeInfoLike): Promise<Response> => {
    const origin = req.headers.get("origin");
    const corsHeaders = getCorsHeaders(origin, deps.config.allowedOrigins, "POST, OPTIONS");

    // 1. Origin allowlist BEFORE OPTIONS preflight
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

    // 2. Low-cost bot UA hygiene filter
    if (!validateBrowserUserAgent(req.headers.get("user-agent"))) {
      await logSecurityEvent(deps.client, {
        source: SOURCE,
        eventType: "invalid_user_agent",
        severity: "warn",
        ip: getTrustedClientIp(info),
      });
      return jsonResponse({ success: false, error: "forbidden" }, 403, corsHeaders);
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

    const groupKey = ipGroupKey(clientIp);

    // 3. Pre-auth IP rate limit BEFORE auth.getUser()
    const preAuthRl = await rateLimitSafe(
      deps.client,
      `action-ip-pre:${groupKey}`,
      60,
      60,
    );
    if (!preAuthRl.available) {
      return jsonResponse({ success: false, error: "service_unavailable" }, 503, corsHeaders);
    }
    if (!preAuthRl.allowed) {
      await logSecurityEvent(deps.client, {
        source: SOURCE,
        eventType: "pre_auth_rate_limited",
        ip: clientIp,
      });
      return jsonResponse(
        { success: false, error: "rate_limit_exceeded" },
        429,
        corsHeaders,
        { "Retry-After": String(preAuthRl.retryAfterSeconds) },
      );
    }

    // 4. Authenticate JWT + enforce verified_member stamp freshness
    const { data: userData, error: authError } = await deps.client.auth.getUser(token);
    if (authError || !userData?.user) {
      return jsonResponse({ success: false, error: "unauthorized" }, 401, corsHeaders);
    }

    const user = userData.user;
    const nowMs = nowFn();
    const stamp = validateStampFreshness(
      user,
      deps.config.stampMaxAgeDays,
      nowMs,
      deps.config.requiredOAuthProvider,
    );
    if (!stamp.valid || !stamp.accountId) {
      if (stamp.reason === "identity_mismatch") {
        await deps.client.auth.admin
          .updateUserById(user.id, {
            app_metadata: {
              ...(user.app_metadata ?? {}),
              verified_member: false,
              membership_revoked_at: new Date(nowMs).toISOString(),
            },
          })
          .catch(() => {});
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

    // 5. Parse bounded JSON & validate canonical identifiers
    const parsedBody = await readBoundedJson<ProtectedActionRequest>(req, MAX_REQUEST_BODY_BYTES);
    if (!parsedBody.ok) {
      return jsonResponse({ success: false, error: parsedBody.error }, parsedBody.status, corsHeaders);
    }
    const body = parsedBody.data;

    const rawVisitorId =
      typeof body.visitor_id === "string" ? body.visitor_id.trim() : "";
    if (rawVisitorId.length > 0 && !isValidVisitorId(rawVisitorId)) {
      return jsonResponse({ success: false, error: "invalid_visitor_id" }, 400, corsHeaders);
    }
    const visitorId = rawVisitorId.length > 0 ? rawVisitorId : null;

    const rawNonce = typeof body.nonce === "string" ? body.nonce.trim() : "";
    if (!isValidNonce(rawNonce)) {
      return jsonResponse({ success: false, error: "invalid_nonce" }, 400, corsHeaders);
    }

    const rawResourceId = typeof body.resourceId === "string" ? body.resourceId.trim() : "";
    if (!isValidResourceId(rawResourceId)) {
      return jsonResponse({ success: false, error: "invalid_resource_id" }, 400, corsHeaders);
    }

    // 6. Timestamp clock-skew enforcement
    const tsCheck = validateRequestTimestamp(body.timestamp, nowMs);
    if (!tsCheck.valid) {
      await logSecurityEvent(deps.client, {
        source: SOURCE,
        eventType: "invalid_timestamp",
        ip: clientIp,
        visitorId,
        accountId,
        reason: tsCheck.error,
      });
      return jsonResponse({ success: false, error: "request_rejected" }, 400, corsHeaders);
    }

    // 7. Burst rate limit BEFORE nonce write to prevent request_nonces flooding
    const [acctBurst, ipBurst] = await Promise.all([
      rateLimitSafe(deps.client, `action-acct:${accountId}`, 60, 10, 2000),
      rateLimitSafe(deps.client, `action-ip:${groupKey}`, 60, 20, 0),
    ]);

    if (!acctBurst.available || !ipBurst.available) {
      return jsonResponse({ success: false, error: "service_unavailable" }, 503, corsHeaders);
    }

    if (!acctBurst.allowed || !ipBurst.allowed) {
      const retryAfter = Math.max(acctBurst.retryAfterSeconds, ipBurst.retryAfterSeconds);
      await logSecurityEvent(deps.client, {
        source: SOURCE,
        eventType: "rate_limit_exceeded",
        ip: clientIp,
        visitorId,
        accountId,
      });
      return jsonResponse(
        { success: false, error: "rate_limit_exceeded" },
        429,
        corsHeaders,
        { "Retry-After": String(retryAfter) },
      );
    }

    // 8. Single-use atomic nonce replay check
    const nonceResult = await consumeNonceOnce(deps.client, accountId, rawNonce, 10);
    if (!nonceResult.available) {
      return jsonResponse({ success: false, error: "service_unavailable" }, 503, corsHeaders);
    }
    if (!nonceResult.accepted) {
      await penalizeOwnedOrLinkedDevice(deps.client, {
        visitorId,
        accountId,
        linkedLookups: [
          { column: "user_id", value: user.id },
          { column: "account_id", value: accountId },
        ],
        delta: 25,
      });
      await logSecurityEvent(deps.client, {
        source: SOURCE,
        eventType: "replay_detected",
        ip: clientIp,
        visitorId,
        accountId,
        metadata: { nonce_prefix: rawNonce.slice(0, 8) },
      });
      return jsonResponse({ success: false, error: "replay_detected" }, 409, corsHeaders);
    }

    // 9. Three-tier dual-stack IP resolution (single-use jti consumption)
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

    const linkedLookups = [
      { column: "user_id" as const, value: user.id },
      { column: "account_id" as const, value: accountId },
    ];

    const vpnTargets: Array<{ ip: string; groupKey: string }> = [];
    const seenVpnGroups = new Set<string>();
    for (const candidateIp of [
      clientIp,
      ...(dualStack.attestedAltIp ? [dualStack.attestedAltIp] : []),
    ]) {
      const gk = ipGroupKey(candidateIp);
      if (!seenVpnGroups.has(gk)) {
        seenVpnGroups.add(gk);
        vpnTargets.push({ ip: candidateIp, groupKey: gk });
      }
    }

    // 10. Parallel fail-closed ban wall, alt-account/risk trap & dual-stack VPN vault
    //     Runs STRICTLY BEFORE writing user_fingerprints (fixes upsert-before-check bypass).
    const [accountBan, ipBans, deviceBan, deviceGraph, vpnResults] = await Promise.all([
      checkAccountBanned(deps.client, accountId),
      Promise.all(dualStack.ipsToBanScreen.map((ip) => checkIpBanned(deps.client!, ip))),
      visitorId
        ? checkDeviceBanned(deps.client, visitorId)
        : checkAnyLinkedDeviceBanned(deps.client, linkedLookups),
      visitorId
        ? checkDeviceIdentityGraph(deps.client, visitorId, accountId)
        : checkAnyLinkedDeviceSuspicious(deps.client, linkedLookups),
      deps.config.proxyCheckTokens.length > 0
        ? Promise.all(
            vpnTargets.map(async (target) => ({
              ip: target.ip,
              verdict: await deps.vpnVault.checkIpSecurityWithCache(
                target.ip,
                target.groupKey,
                deps.client!,
              ),
            })),
          )
        : Promise.resolve<Array<{ ip: string; verdict: IpCheckResult }>>([
            {
              ip: clientIp,
              verdict: {
                isVpn: false,
                reason: "api_key_missing",
                source: "error",
              },
            },
          ]),
    ]);

    if (
      !accountBan.available ||
      ipBans.some((b) => !b.available) ||
      !deviceBan.available ||
      !deviceGraph.available
    ) {
      await logSecurityEvent(deps.client, {
        source: SOURCE,
        eventType: "ban_check_unavailable",
        severity: "warn",
        ip: clientIp,
        visitorId,
        accountId,
      });
      return jsonResponse({ success: false, error: "service_unavailable" }, 503, corsHeaders);
    }

    const vpnError = vpnResults.find((r) => r.verdict.source === "error");
    if (vpnError && !deps.config.ipReputationFailOpen) {
      await logSecurityEvent(deps.client, {
        source: SOURCE,
        eventType: "reputation_unavailable",
        severity: "warn",
        ip: vpnError.ip,
        visitorId,
        accountId,
        reason: vpnError.verdict.reason,
      });
      return jsonResponse({ success: false, error: "service_unavailable" }, 503, corsHeaders);
    }

    if (accountBan.banned) {
      await logSecurityEvent(deps.client, {
        source: SOURCE,
        eventType: "account_banned",
        ip: clientIp,
        visitorId,
        accountId,
        reason: accountBan.reason,
      });
      return jsonResponse(
        { success: false, error: "account_banned", message: "Account suspended." },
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
        { success: false, error: "ip_banned", message: "Network restricted." },
        403,
        corsHeaders,
      );
    }

    if (deviceBan.banned) {
      await logSecurityEvent(deps.client, {
        source: SOURCE,
        eventType: "device_banned",
        ip: clientIp,
        visitorId,
        accountId,
        reason: deviceBan.reason,
      });
      return jsonResponse(
        { success: false, error: "device_banned", message: "Device restricted." },
        403,
        corsHeaders,
      );
    }

    if (!visitorId && "linkedDeviceCount" in deviceGraph && deviceGraph.linkedDeviceCount === 0) {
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

    if (deviceGraph.suspicious) {
      await penalizeOwnedOrLinkedDevice(deps.client, {
        visitorId,
        accountId,
        linkedLookups,
        delta: 35,
        ...(visitorId ? { knownLinkedAccountIds: deviceGraph.linkedAccountIds } : {}),
      });
      await logSecurityEvent(deps.client, {
        source: SOURCE,
        eventType: "alt_account_detected",
        ip: clientIp,
        visitorId,
        accountId,
        reason: deviceGraph.reason,
        metadata: { linked_accounts: deviceGraph.linkedAccountIds },
      });
      void sendSecurityAlert(
        deps.config.securityWebhookUrl,
        {
          title: "Alt Account / High-Risk Device Blocked on Protected Action",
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

    const matchedVpn = vpnResults.find((r) => r.verdict.isVpn);
    if (matchedVpn) {
      await penalizeOwnedOrLinkedDevice(deps.client, {
        visitorId,
        accountId,
        linkedLookups,
        delta: 20,
        ...(visitorId ? { knownLinkedAccountIds: deviceGraph.linkedAccountIds } : {}),
      });
      await logSecurityEvent(deps.client, {
        source: SOURCE,
        eventType: "vpn_restricted",
        ip: matchedVpn.ip,
        visitorId,
        accountId,
        reason: matchedVpn.verdict.reason,
      });
      return jsonResponse(
        { success: false, error: "vpn_detected", message: "VPN or proxy connections are restricted." },
        403,
        corsHeaders,
      );
    }

    // 11. Fail-closed atomic device & dual-stack fingerprint persistence before quota/receipt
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
          nowIso: new Date(nowMs).toISOString(),
        });
      } catch {
        await logSecurityEvent(deps.client, {
          source: SOURCE,
          eventType: "fingerprint_persist_failed",
          severity: "warn",
          ip: clientIp,
          visitorId,
          accountId,
        });
        return jsonResponse({ success: false, error: "service_unavailable" }, 503, corsHeaders);
      }

      if (!linkResult.allowed) {
        await penalizeOwnedOrLinkedDevice(deps.client, {
          visitorId,
          accountId,
          linkedLookups,
          delta: 35,
          knownLinkedAccountIds: linkResult.linkedAccountIds,
        });
        await logSecurityEvent(deps.client, {
          source: SOURCE,
          eventType: "alt_account_detected",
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

    // 12. Atomic daily quota consumption (sorted 64-bit locks + decoupled account/IP counters)
    const { data: quotaData, error: quotaError } = await deps.client.rpc<Record<string, unknown>>(
      "consume_daily_quota_atomic",
      {
        p_account_id: accountId,
        p_ipv4: dualStack.ipv4Address,
        p_ipv6: dualStack.ipv6Address,
        p_user_limit: deps.config.dailyUserLimit,
        p_ip_limit: deps.config.dailyIpLimit,
      },
    );

    if (quotaError || !quotaData || typeof quotaData !== "object") {
      return jsonResponse({ success: false, error: "service_unavailable" }, 503, corsHeaders);
    }

    if (quotaData.allowed !== true) {
      await logSecurityEvent(deps.client, {
        source: SOURCE,
        eventType: "daily_quota_exceeded",
        severity: "info",
        ip: clientIp,
        visitorId,
        accountId,
        metadata: {
          user_count: quotaData.user_count,
          ip_count: quotaData.ip_count,
        },
      });
      return jsonResponse(
        {
          success: false,
          error: "daily_quota_exceeded",
          message: "Daily quota exhausted.",
          quota: {
            userCount: Number(quotaData.user_count ?? 0),
            ipCount: Number(quotaData.ip_count ?? 0),
            remaining: 0,
            userLimit: deps.config.dailyUserLimit,
            ipLimit: deps.config.dailyIpLimit,
          },
        },
        429,
        corsHeaders,
      );
    }

    const receiptSecret = deps.config.receiptSecret || deps.config.attestationSecret;
    if (receiptSecret.length < 16) {
      return jsonResponse({ success: false, error: "service_unavailable" }, 503, corsHeaders);
    }

    const receipt = await signActionReceipt(
      {
        resourceId: rawResourceId,
        accountIdMasked: maskAccountForDisplay(accountId),
        nonce: rawNonce,
        issuedAt: nowMs,
      },
      receiptSecret,
    );

    return jsonResponse(
      {
        success: true,
        receipt,
        quota: {
          userCount: Number(quotaData.user_count ?? 1),
          ipCount: Number(quotaData.ip_count ?? 1),
          remaining: Math.max(0, Number(quotaData.remaining ?? 0)),
          userLimit: deps.config.dailyUserLimit,
          ipLimit: deps.config.dailyIpLimit,
        },
        dualStack: {
          ipv4Masked: dualStack.ipv4Address ? maskIpForDisplay(dualStack.ipv4Address) : null,
          ipv6Masked: dualStack.ipv6Address ? maskIpForDisplay(dualStack.ipv6Address) : null,
          attestedSibling: Boolean(dualStack.attestedAltIp),
        },
      },
      200,
      corsHeaders,
    );
  };
}
