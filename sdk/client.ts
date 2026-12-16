import FingerprintJS, { type Agent } from "@fingerprintjs/fingerprintjs";

export type FetchLike = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export interface FunctionError {
  message: string;
  status?: number;
}

export interface FunctionResult<T> {
  data: T | null;
  error: FunctionError | null;
}

export interface DualStackSignals {
  ipv4: string | null;
  ipv6: string | null;
  ipv4Masked: string | null;
  ipv6Masked: string | null;
  attestations: string[];
  mode: "cryptographic_attestation" | "advisory_probe";
}

export interface EdgeShieldEndpoints {
  attestV4?: string;
  attestV6?: string;
  checkIpSecurity?: string;
  verifySession?: string;
  checkQuota?: string;
  protectedAction?: string;
}

export interface EdgeShieldClientConfig {
  endpoints: EdgeShieldEndpoints;
  getAccessToken: () => Promise<string | null> | string | null;
  timeoutMs?: number;
  probeTimeoutMs?: number;
  retryDelayMs?: number;
  enableAdvisoryFallback?: boolean;
  fetchFn?: FetchLike;
  nowFn?: () => number;
  getVisitorId?: () => Promise<string | null>;
}

export interface CheckIpSecurityVerdict {
  isRestricted: boolean;
  isBanned: boolean;
  reason?: string;
  banReason?: string | null;
  isVpn?: boolean;
  source?: string;
}

export interface ActionReceipt {
  resourceId: string;
  accountIdMasked: string;
  nonce: string;
  issuedAt: number;
  signature: string;
}

export interface QuotaSnapshot {
  userCount: number;
  ipCount: number;
  maxCount?: number;
  userLimit: number;
  ipLimit: number;
  allowed?: boolean;
  remaining: number;
  isBanned?: boolean;
  banReason?: string | null;
}

export interface SdkCallResult<T> {
  ok: boolean;
  status: number;
  data: T | null;
  error: string | null;
}

export interface ProtectedActionResponse {
  success: boolean;
  receipt?: ActionReceipt;
  quota?: QuotaSnapshot;
  dualStack?: {
    ipv4Masked: string | null;
    ipv6Masked: string | null;
    attestedSibling: boolean;
  };
  error?: string;
  message?: string;
}

const DEFAULT_FUNCTION_TIMEOUT_MS = 10_000;
const DEFAULT_PROBE_TIMEOUT_MS = 4_000;

const IPV4_ENDPOINTS = ["https://ipv4.icanhazip.com", "https://v4.ident.me"] as const;
const IPV6_ENDPOINTS = ["https://ipv6.icanhazip.com", "https://v6.ident.me"] as const;

let fpPromise: Promise<Agent> | null = null;

function getFingerprintAgent(): Promise<Agent> {
  if (!fpPromise) {
    // monitoring:false suppresses FingerprintJS's external telemetry beacon.
    fpPromise = FingerprintJS.load({ monitoring: false });
  }
  return fpPromise;
}

/**
 * Generates a URL-safe cryptographic nonce for single-use backend replay protection.
 */
export function createRequestNonce(): string {
  if (typeof crypto !== "undefined" && typeof crypto.randomUUID === "function") {
    return crypto.randomUUID();
  }

  const bytes = new Uint8Array(24);
  if (typeof crypto !== "undefined" && typeof crypto.getRandomValues === "function") {
    crypto.getRandomValues(bytes);
  } else {
    throw new Error("CSPRNG unavailable for nonce generation");
  }

  const base64url = btoa(String.fromCharCode(...bytes))
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");

  return `${Date.now().toString(36)}.${base64url}`;
}

export async function getDeviceFingerprint(): Promise<string | null> {
  if (typeof window === "undefined") return null;
  try {
    const agent = await getFingerprintAgent();
    const result = await agent.get();
    return result.visitorId || null;
  } catch {
    return null;
  }
}

export async function getDeviceFingerprintDetails(): Promise<{
  visitorId: string;
  confidenceScore: number;
  componentCount: number;
} | null> {
  if (typeof window === "undefined") return null;
  try {
    const agent = await getFingerprintAgent();
    const result = await agent.get();
    return {
      visitorId: result.visitorId,
      confidenceScore: result.confidence?.score ?? 0,
      componentCount: Object.keys(result.components ?? {}).length,
    };
  } catch {
    return null;
  }
}

async function fetchPlainIp(
  url: string,
  family: "ipv4" | "ipv6",
  fetchFn: FetchLike,
  timeoutMs: number,
): Promise<string | null> {
  const controller = new AbortController();
  const timer = globalThis.setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchFn(url, {
      signal: controller.signal,
      cache: "no-store",
      credentials: "omit",
    });
    if (!res.ok) return null;
    const ip = (await res.text()).trim();
    if (!ip || ip.length > 45) return null;
    if (family === "ipv6" && ip.includes(":")) return ip;
    if (family === "ipv4" && ip.includes(".") && !ip.includes(":")) return ip;
    return null;
  } catch {
    return null;
  } finally {
    globalThis.clearTimeout(timer);
  }
}

export function raceIpEndpoints(
  urls: readonly string[],
  family: "ipv4" | "ipv6",
  fetchFn: FetchLike = (input, init) => fetch(input, init),
  timeoutMs = DEFAULT_PROBE_TIMEOUT_MS,
): Promise<string | null> {
  if (urls.length === 0) return Promise.resolve(null);
  return new Promise<string | null>((resolve) => {
    let settled = false;
    let remaining = urls.length;
    for (const url of urls) {
      fetchPlainIp(url, family, fetchFn, timeoutMs).then((ip) => {
        if (!settled && ip) {
          settled = true;
          resolve(ip);
          return;
        }
        remaining -= 1;
        if (remaining === 0 && !settled) {
          settled = true;
          resolve(null);
        }
      });
    }
  });
}

async function fetchAttestation(
  url: string,
  fetchFn: FetchLike,
  timeoutMs: number,
): Promise<{ token: string; ipMasked: string } | null> {
  if (!url) return null;
  const controller = new AbortController();
  const timer = globalThis.setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchFn(url, {
      method: "GET",
      signal: controller.signal,
      cache: "no-store",
    });
    if (!res.ok) return null;
    const json = (await res.json()) as {
      success?: boolean;
      token?: unknown;
      ip_masked?: unknown;
    };
    if (json.success && typeof json.token === "string") {
      return {
        token: json.token,
        ipMasked: typeof json.ip_masked === "string" ? json.ip_masked : "masked",
      };
    }
    return null;
  } catch {
    return null;
  } finally {
    globalThis.clearTimeout(timer);
  }
}

/**
 * Fetches fresh single-use Tier-1 HMAC attestations from attest-ip v4/v6 hosts
 * when configured; falls back to Tier-3 advisory probes if enabled and needed.
 */
export async function collectDualStackSignals(options: {
  attestV4Url?: string;
  attestV6Url?: string;
  enableAdvisoryFallback?: boolean;
  fetchFn?: FetchLike;
  timeoutMs?: number;
} = {}): Promise<DualStackSignals> {
  const fetchFn: FetchLike = options.fetchFn ?? ((input, init) => fetch(input, init));
  const timeoutMs = options.timeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS;
  const attestV4Url = options.attestV4Url ?? "";
  const attestV6Url = options.attestV6Url ?? "";

  if (attestV4Url || attestV6Url) {
    const [attV4, attV6] = await Promise.all([
      fetchAttestation(attestV4Url, fetchFn, timeoutMs),
      fetchAttestation(attestV6Url, fetchFn, timeoutMs),
    ]);
    const attestations = [attV4?.token, attV6?.token].filter((v): v is string => Boolean(v));
    if (attestations.length > 0) {
      return {
        ipv4: null,
        ipv6: null,
        ipv4Masked: attV4?.ipMasked ?? null,
        ipv6Masked: attV6?.ipMasked ?? null,
        attestations,
        mode: "cryptographic_attestation",
      };
    }
  }

  if (options.enableAdvisoryFallback === false) {
    return {
      ipv4: null,
      ipv6: null,
      ipv4Masked: null,
      ipv6Masked: null,
      attestations: [],
      mode: "advisory_probe",
    };
  }

  const [ipv4, ipv6] = await Promise.all([
    raceIpEndpoints(IPV4_ENDPOINTS, "ipv4", fetchFn, timeoutMs),
    raceIpEndpoints(IPV6_ENDPOINTS, "ipv6", fetchFn, timeoutMs),
  ]);

  return {
    ipv4,
    ipv6,
    ipv4Masked: null,
    ipv6Masked: null,
    attestations: [],
    mode: "advisory_probe",
  };
}

export async function callFunction<T = Record<string, unknown>>(
  url: string,
  body: Record<string, unknown>,
  accessToken?: string,
  timeoutMs = DEFAULT_FUNCTION_TIMEOUT_MS,
  fetchFn: FetchLike = (input, init) => fetch(input, init),
): Promise<FunctionResult<T>> {
  const controller = new AbortController();
  const timer = globalThis.setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetchFn(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(accessToken ? { Authorization: `Bearer ${accessToken}` } : {}),
      },
      body: JSON.stringify(body),
      signal: controller.signal,
    });

    let json: unknown = null;
    try {
      json = await res.json();
    } catch {
      return {
        data: null,
        error: { message: res.statusText || "Invalid JSON response", status: res.status },
      };
    }

    if (!res.ok) {
      const errMsg =
        json && typeof json === "object" && "error" in json
          ? String((json as { error: unknown }).error)
          : res.statusText;
      return {
        data: json as T,
        error: { message: errMsg, status: res.status },
      };
    }

    return { data: json as T, error: null };
  } catch (err) {
    return {
      data: null,
      error: { message: err instanceof Error ? err.message : "Network error" },
    };
  } finally {
    globalThis.clearTimeout(timer);
  }
}

/**
 * Retries ONLY on genuine transport failures (no HTTP status), taking a body
 * factory so each retry mints a fresh CSPRNG nonce, timestamp, and attestations
 * rather than self-triggering 409 replay_detected.
 */
export async function invokeWithRetry<T = Record<string, unknown>>(
  url: string,
  bodyFactory: () => Promise<Record<string, unknown>> | Record<string, unknown>,
  accessToken?: string,
  delayMs = 1500,
  timeoutMs = DEFAULT_FUNCTION_TIMEOUT_MS,
  fetchFn: FetchLike = (input, init) => fetch(input, init),
): Promise<FunctionResult<T>> {
  const first = await callFunction<T>(url, await bodyFactory(), accessToken, timeoutMs, fetchFn);
  if (first.error && (first.error.status === undefined || first.error.status === null)) {
    await new Promise<void>((resolve) => globalThis.setTimeout(resolve, delayMs));
    return callFunction<T>(url, await bodyFactory(), accessToken, timeoutMs, fetchFn);
  }
  return first;
}

export function createEdgeShieldClient(config: EdgeShieldClientConfig) {
  const fetchFn: FetchLike = config.fetchFn ?? ((input, init) => fetch(input, init));
  const nowFn = config.nowFn ?? (() => Date.now());
  const timeoutMs = config.timeoutMs ?? DEFAULT_FUNCTION_TIMEOUT_MS;
  const probeTimeoutMs = config.probeTimeoutMs ?? DEFAULT_PROBE_TIMEOUT_MS;
  const retryDelayMs = config.retryDelayMs ?? 1500;
  const resolveVisitorId = config.getVisitorId ?? getDeviceFingerprint;

  async function resolveDualStack(): Promise<DualStackSignals> {
    return await collectDualStackSignals({
      attestV4Url: config.endpoints.attestV4,
      attestV6Url: config.endpoints.attestV6,
      enableAdvisoryFallback: config.enableAdvisoryFallback,
      fetchFn,
      timeoutMs: probeTimeoutMs,
    });
  }

  function buildDualStackBodyFields(signals: DualStackSignals): Record<string, unknown> {
    const out: Record<string, unknown> = {};
    if (signals.attestations.length > 0) out.ip_attestations = signals.attestations;
    if (signals.ipv4) out.client_ipv4 = signals.ipv4;
    if (signals.ipv6) out.client_ipv6 = signals.ipv6;
    return out;
  }

  async function checkIpSecurity(
    visitorIdOverride?: string | null,
  ): Promise<SdkCallResult<CheckIpSecurityVerdict>> {
    const baseUrl = config.endpoints.checkIpSecurity;
    if (!baseUrl) {
      return { ok: false, status: 0, data: null, error: "check_ip_endpoint_unconfigured" };
    }

    const vid = visitorIdOverride !== undefined ? visitorIdOverride : await resolveVisitorId();
    const url = new URL(baseUrl);
    if (vid) {
      url.searchParams.set("vid", vid);
    }

    const controller = new AbortController();
    const timer = globalThis.setTimeout(() => controller.abort(), timeoutMs);
    try {
      const res = await fetchFn(url.toString(), {
        method: "GET",
        signal: controller.signal,
        cache: "no-store",
      });
      const json = (await res.json().catch(() => null)) as CheckIpSecurityVerdict | null;
      return {
        ok: res.ok,
        status: res.status,
        data: json,
        error: res.ok ? null : (json?.reason ?? (res.statusText || "request_failed")),
      };
    } catch (err) {
      return {
        ok: false,
        status: 0,
        data: null,
        error: err instanceof Error ? err.message : "Network error",
      };
    } finally {
      globalThis.clearTimeout(timer);
    }
  }

  async function verifySession(
    opts: { providerToken?: string; visitorId?: string | null } = {},
  ): Promise<SdkCallResult<{ success: boolean; message?: string; error?: string }>> {
    const url = config.endpoints.verifySession;
    if (!url) {
      return { ok: false, status: 0, data: null, error: "verify_session_endpoint_unconfigured" };
    }

    const accessToken = await config.getAccessToken();
    if (!accessToken) {
      return { ok: false, status: 401, data: null, error: "missing_auth_token" };
    }

    const [visitorId, signals] = await Promise.all([
      opts.visitorId !== undefined ? Promise.resolve(opts.visitorId) : resolveVisitorId(),
      resolveDualStack(),
    ]);

    const body: Record<string, unknown> = {
      ...buildDualStackBodyFields(signals),
      ...(visitorId ? { visitor_id: visitorId } : {}),
      ...(opts.providerToken ? { provider_token: opts.providerToken } : {}),
    };

    const result = await callFunction<{ success: boolean; message?: string; error?: string }>(
      url,
      body,
      accessToken,
      timeoutMs,
      fetchFn,
    );

    const status = result.error?.status ?? (result.data ? 200 : 0);
    return {
      ok: !result.error,
      status,
      data: result.data,
      error: result.error?.message ?? null,
    };
  }

  async function checkQuota(): Promise<SdkCallResult<QuotaSnapshot>> {
    const url = config.endpoints.checkQuota;
    if (!url) {
      return { ok: false, status: 0, data: null, error: "check_quota_endpoint_unconfigured" };
    }

    const accessToken = await config.getAccessToken();
    if (!accessToken) {
      return { ok: false, status: 401, data: null, error: "missing_auth_token" };
    }

    const result = await callFunction<QuotaSnapshot>(url, {}, accessToken, timeoutMs, fetchFn);
    const status = result.error?.status ?? (result.data ? 200 : 0);
    return {
      ok: !result.error,
      status,
      data: result.data,
      error: result.error?.message ?? null,
    };
  }

  async function protectedAction(
    resourceId: string,
    opts: { visitorId?: string | null } = {},
  ): Promise<SdkCallResult<ProtectedActionResponse>> {
    const url = config.endpoints.protectedAction;
    if (!url) {
      return { ok: false, status: 0, data: null, error: "protected_action_endpoint_unconfigured" };
    }

    const accessToken = await config.getAccessToken();
    if (!accessToken) {
      return { ok: false, status: 401, data: null, error: "missing_auth_token" };
    }

    const result = await invokeWithRetry<ProtectedActionResponse>(
      url,
      async () => {
        const [visitorId, signals] = await Promise.all([
          opts.visitorId !== undefined ? Promise.resolve(opts.visitorId) : resolveVisitorId(),
          resolveDualStack(),
        ]);
        return {
          resourceId,
          timestamp: nowFn(),
          nonce: createRequestNonce(),
          ...buildDualStackBodyFields(signals),
          ...(visitorId ? { visitor_id: visitorId } : {}),
        };
      },
      accessToken,
      retryDelayMs,
      timeoutMs,
      fetchFn,
    );

    const status = result.error?.status ?? (result.data ? 200 : 0);
    return {
      ok: !result.error,
      status,
      data: result.data,
      error: result.error?.message ?? null,
    };
  }

  return {
    checkIpSecurity,
    verifySession,
    checkQuota,
    protectedAction,
  };
}
