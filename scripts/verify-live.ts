import { createRequestNonce, type EdgeShieldEndpoints, type FetchLike } from "../sdk/client.ts";
import { verifyProtectedReceipt } from "../sdk/server.ts";

export interface EnvValidationResult {
  valid: boolean;
  errors: string[];
  warnings: string[];
}

export interface SmokeCheckItem {
  name: string;
  passed: boolean;
  detail: string;
}

export interface LiveSmokeResult {
  passed: boolean;
  checks: SmokeCheckItem[];
}

const DEFAULT_BROWSER_UA =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36";

function isLocalUrl(raw: string): boolean {
  try {
    const parsed = new URL(raw);
    return parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1";
  } catch {
    return false;
  }
}

export function validateDeploymentEnv(
  env: Record<string, string | undefined>,
): EnvValidationResult {
  const errors: string[] = [];
  const warnings: string[] = [];

  const originsRaw = env.ALLOWED_ORIGINS?.trim() ?? "";
  if (!originsRaw) {
    errors.push("ALLOWED_ORIGINS is empty; configure at least one exact origin.");
  } else {
    const origins = originsRaw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    for (const origin of origins) {
      if (origin === "*") {
        errors.push("ALLOWED_ORIGINS must never contain wildcard '*'.");
      } else if (origin.endsWith("/")) {
        errors.push(`ALLOWED_ORIGINS entry '${origin}' must not have a trailing slash.`);
      } else {
        try {
          const parsed = new URL(origin);
          if (parsed.origin !== origin) {
            errors.push(`ALLOWED_ORIGINS entry '${origin}' must be an origin only (no path/query).`);
          }
          if (parsed.protocol !== "https:" && !isLocalUrl(origin)) {
            warnings.push(`ALLOWED_ORIGINS entry '${origin}' uses non-HTTPS protocol.`);
          }
        } catch {
          errors.push(`ALLOWED_ORIGINS entry '${origin}' is not a valid URL.`);
        }
      }
    }
  }

  const attSecret = env.ATTESTATION_HMAC_SECRET?.trim() ?? "";
  const recSecret = env.RECEIPT_HMAC_SECRET?.trim() ?? "";
  if (attSecret && attSecret.length < 32) {
    errors.push("ATTESTATION_HMAC_SECRET must be at least 32 characters.");
  }
  if (recSecret && recSecret.length < 32) {
    errors.push("RECEIPT_HMAC_SECRET must be at least 32 characters.");
  }
  if (attSecret && recSecret && attSecret === recSecret) {
    errors.push("ATTESTATION_HMAC_SECRET and RECEIPT_HMAC_SECRET must be separate keys.");
  }

  const endpointKeys = [
    "VITE_FN_ATTEST_V4",
    "VITE_FN_ATTEST_V6",
    "VITE_FN_CHECK_IP",
    "VITE_FN_VERIFY_SESSION",
    "VITE_FN_CHECK_QUOTA",
    "VITE_FN_PROTECTED_ACTION",
  ] as const;

  for (const key of endpointKeys) {
    const val = env[key]?.trim();
    if (!val) continue;
    try {
      const parsed = new URL(val);
      if (parsed.protocol !== "https:" && !isLocalUrl(val)) {
        errors.push(`${key} must use https:// in production.`);
      }
    } catch {
      errors.push(`${key} is not a valid URL: '${val}'.`);
    }
  }

  if (!env.PROXY_CHECK?.trim()) {
    warnings.push("PROXY_CHECK is not set; VPN reputation checks will fail closed (503) unless IP_REPUTATION_FAIL_OPEN=true.");
  }

  return {
    valid: errors.length === 0,
    errors,
    warnings,
  };
}

export async function runLiveSmokeChecks(options: {
  origin: string;
  endpoints: EdgeShieldEndpoints;
  fetchFn?: FetchLike;
  nowFn?: () => number;
  beforeReplayWait?: () => Promise<void> | void;
  bearerToken?: string;
  receiptSecret?: string;
  resourceId?: string;
  visitorId?: string;
}): Promise<LiveSmokeResult> {
  const fetchFn: FetchLike = options.fetchFn ?? ((input, init) => fetch(input, init));
  const nowFn = options.nowFn ?? (() => Date.now());
  const beforeReplayWait =
    options.beforeReplayWait ??
    (() => new Promise<void>((resolve) => globalThis.setTimeout(resolve, 2100)));
  const checks: SmokeCheckItem[] = [];
  const origin = options.origin.replace(/\/+$/, "");

  const endpointEntries: Array<[string, string | undefined]> = [
    ["check-ip-security", options.endpoints.checkIpSecurity],
    ["verify-session", options.endpoints.verifySession],
    ["check-quota", options.endpoints.checkQuota],
    ["protected-action", options.endpoints.protectedAction],
    ["attest-ip (v4)", options.endpoints.attestV4],
    ["attest-ip (v6)", options.endpoints.attestV6],
  ];

  for (const [label, url] of endpointEntries) {
    if (!url) continue;

    // 1. Disallowed origin must be rejected BEFORE CORS preflight succeeds
    try {
      const badRes = await fetchFn(url, {
        method: "OPTIONS",
        headers: { Origin: "https://disallowed-origin-probe.invalid" },
      });
      const acao = badRes.headers.get("access-control-allow-origin");
      const ok = badRes.status === 403 && acao === null;
      checks.push({
        name: `${label}: reject disallowed Origin`,
        passed: ok,
        detail: `status=${badRes.status}, ACAO=${acao ?? "absent"}`,
      });
    } catch (err) {
      checks.push({
        name: `${label}: reject disallowed Origin`,
        passed: false,
        detail: err instanceof Error ? err.message : "Network error",
      });
    }

    // 2. Allowed origin preflight must return 204 + exact ACAO
    try {
      const goodRes = await fetchFn(url, {
        method: "OPTIONS",
        headers: { Origin: origin },
      });
      const acao = goodRes.headers.get("access-control-allow-origin");
      const ok = goodRes.status === 204 && acao === origin;
      checks.push({
        name: `${label}: allow configured Origin preflight`,
        passed: ok,
        detail: `status=${goodRes.status}, ACAO=${acao ?? "absent"}`,
      });
    } catch (err) {
      checks.push({
        name: `${label}: allow configured Origin preflight`,
        passed: false,
        detail: err instanceof Error ? err.message : "Network error",
      });
    }
  }

  // 3. Unauthenticated protected endpoints must reject cleanly (401/403)
  for (const [label, url] of [
    ["verify-session", options.endpoints.verifySession],
    ["check-quota", options.endpoints.checkQuota],
    ["protected-action", options.endpoints.protectedAction],
  ] as const) {
    if (!url) continue;
    try {
      const res = await fetchFn(url, {
        method: "POST",
        headers: {
          Origin: origin,
          "Content-Type": "application/json",
          "User-Agent": DEFAULT_BROWSER_UA,
        },
        body: JSON.stringify({}),
      });
      const ok = res.status === 401 || res.status === 403;
      checks.push({
        name: `${label}: reject unauthenticated request`,
        passed: ok,
        detail: `status=${res.status}`,
      });
    } catch (err) {
      checks.push({
        name: `${label}: reject unauthenticated request`,
        passed: false,
        detail: err instanceof Error ? err.message : "Network error",
      });
    }
  }

  // 4. Optional authenticated live protected-action + receipt + replay probe
  if (options.bearerToken && options.endpoints.protectedAction) {
    const nonce = createRequestNonce();
    const resourceId = options.resourceId ?? "smoke-check-1";
    const payload = {
      resourceId,
      timestamp: nowFn(),
      nonce,
      ...(options.visitorId ? { visitor_id: options.visitorId } : {}),
    };

    try {
      const res = await fetchFn(options.endpoints.protectedAction, {
        method: "POST",
        headers: {
          Origin: origin,
          Authorization: `Bearer ${options.bearerToken}`,
          "Content-Type": "application/json",
          "User-Agent": DEFAULT_BROWSER_UA,
        },
        body: JSON.stringify(payload),
      });
      const json = (await res.json().catch(() => null)) as {
        success?: boolean;
        receipt?: unknown;
        error?: string;
      } | null;

      let ok = res.status === 200 && json?.success === true;
      let detail = `status=${res.status}`;

      if (ok && options.receiptSecret) {
        const verified = await verifyProtectedReceipt({
          receipt: json?.receipt,
          secret: options.receiptSecret,
          expectedResourceId: resourceId,
          nowMs: nowFn(),
        });
        ok = verified.valid;
        detail += verified.valid ? ", receipt=valid" : `, receipt=${verified.reason}`;
      }

      checks.push({
        name: "protected-action: authenticated execution & receipt",
        passed: ok,
        detail,
      });

      if (res.status === 200) {
        await beforeReplayWait();
        const replayRes = await fetchFn(options.endpoints.protectedAction, {
          method: "POST",
          headers: {
            Origin: origin,
            Authorization: `Bearer ${options.bearerToken}`,
            "Content-Type": "application/json",
            "User-Agent": DEFAULT_BROWSER_UA,
          },
          body: JSON.stringify(payload),
        });
        checks.push({
          name: "protected-action: single-use nonce replay rejected (409)",
          passed: replayRes.status === 409,
          detail: `status=${replayRes.status}`,
        });
      }
    } catch (err) {
      checks.push({
        name: "protected-action: authenticated execution & receipt",
        passed: false,
        detail: err instanceof Error ? err.message : "Network error",
      });
    }
  }

  return {
    passed: checks.length > 0 && checks.every((c) => c.passed),
    checks,
  };
}

if (import.meta.main) {
  const env = process.env;
  const envResult = validateDeploymentEnv(env);

  for (const warn of envResult.warnings) {
    console.warn(`[WARN] ${warn}`);
  }
  if (!envResult.valid) {
    for (const err of envResult.errors) {
      console.error(`[ERROR] ${err}`);
    }
    process.exit(1);
  }

  const firstOrigin = (env.ALLOWED_ORIGINS ?? "").split(",")[0]?.trim() ?? "";
  const endpoints: EdgeShieldEndpoints = {
    attestV4: env.VITE_FN_ATTEST_V4?.trim() || undefined,
    attestV6: env.VITE_FN_ATTEST_V6?.trim() || undefined,
    checkIpSecurity: env.VITE_FN_CHECK_IP?.trim() || undefined,
    verifySession: env.VITE_FN_VERIFY_SESSION?.trim() || undefined,
    checkQuota: env.VITE_FN_CHECK_QUOTA?.trim() || undefined,
    protectedAction: env.VITE_FN_PROTECTED_ACTION?.trim() || undefined,
  };

  if (!Object.values(endpoints).some(Boolean)) {
    console.log("Environment configuration valid. No VITE_FN_* endpoints set to probe.");
    process.exit(0);
  }

  const smoke = await runLiveSmokeChecks({
    origin: firstOrigin,
    endpoints,
    bearerToken: env.SMOKE_BEARER_TOKEN?.trim() || undefined,
    receiptSecret: env.RECEIPT_HMAC_SECRET?.trim() || undefined,
    visitorId: env.SMOKE_VISITOR_ID?.trim() || undefined,
  });

  for (const check of smoke.checks) {
    console.log(`[${check.passed ? "PASS" : "FAIL"}] ${check.name} (${check.detail})`);
  }

  process.exit(smoke.passed ? 0 : 1);
}
