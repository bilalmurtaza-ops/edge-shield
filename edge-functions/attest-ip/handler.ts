import { maskIpForDisplay, signIpAttestation } from "../_shared/attestation.ts";
import type { EdgeSecurityConfig } from "../_shared/config.ts";
import { getCorsHeaders, isOriginAllowed, jsonResponse } from "../_shared/http.ts";
import { getTrustedClientIp, ipGroupKey, isIpv4, isValidPublicIp } from "../_shared/ip.ts";
import { logSecurityEvent, rateLimitSafe } from "../_shared/security-db.ts";
import type { DbClientLike, ServeInfoLike } from "../_shared/types.ts";

export interface AttestIpDeps {
  client: DbClientLike | null;
  config: Pick<EdgeSecurityConfig, "allowedOrigins" | "attestationSecret" | "expectedIpFamily">;
  nowFn?: () => number;
}

const SOURCE = "attest-ip";

export function createAttestIpHandler(deps: AttestIpDeps) {
  const nowFn = deps.nowFn ?? (() => Date.now());

  return async (req: Request, info: ServeInfoLike): Promise<Response> => {
    const origin = req.headers.get("origin");
    const corsHeaders = getCorsHeaders(origin, deps.config.allowedOrigins, "GET, OPTIONS");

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

    if (req.method !== "GET") {
      return jsonResponse({ success: false, error: "method_not_allowed" }, 405, corsHeaders);
    }

    if (!deps.client || deps.config.attestationSecret.length < 16) {
      return jsonResponse({ success: false, error: "service_unavailable" }, 503, corsHeaders);
    }

    const clientIp = getTrustedClientIp(info);
    if (!clientIp) {
      return jsonResponse({ success: false, error: "ip_unverifiable" }, 503, corsHeaders);
    }

    if (!isValidPublicIp(clientIp)) {
      await logSecurityEvent(deps.client, {
        source: SOURCE,
        eventType: "non_public_ip_rejected",
        severity: "warn",
        ip: clientIp,
      });
      return jsonResponse({ success: false, error: "invalid_ip" }, 400, corsHeaders);
    }

    const family: "v4" | "v6" = isIpv4(clientIp) ? "v4" : "v6";
    if (deps.config.expectedIpFamily && deps.config.expectedIpFamily !== family) {
      return jsonResponse({ success: false, error: "family_mismatch" }, 400, corsHeaders);
    }

    const groupKey = ipGroupKey(clientIp);
    const rl = await rateLimitSafe(deps.client, `attest:${groupKey}`, 300, 20);
    if (!rl.available) {
      return jsonResponse({ success: false, error: "service_unavailable" }, 503, corsHeaders);
    }
    if (!rl.allowed) {
      await logSecurityEvent(deps.client, {
        source: SOURCE,
        eventType: "rate_limited",
        ip: clientIp,
        metadata: { group_key: groupKey },
      });
      return jsonResponse(
        { success: false, error: "rate_limited" },
        429,
        corsHeaders,
        { "Retry-After": String(rl.retryAfterSeconds) },
      );
    }

    const ttlSeconds = 120;
    const token = await signIpAttestation({
      ip: clientIp,
      family,
      secret: deps.config.attestationSecret,
      ttlSeconds,
      nowMs: nowFn(),
    });

    return jsonResponse(
      {
        success: true,
        token,
        family,
        ip_masked: maskIpForDisplay(clientIp),
        expires_in: ttlSeconds,
      },
      200,
      corsHeaders,
    );
  };
}
