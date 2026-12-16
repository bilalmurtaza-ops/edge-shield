import { FN } from "@/lib/functions";

const PROBE_TIMEOUT_MS = 4000;

const IPV4_ENDPOINTS = [
  "https://ipv4.icanhazip.com",
  "https://v4.ident.me",
];

const IPV6_ENDPOINTS = [
  "https://ipv6.icanhazip.com",
  "https://v6.ident.me",
];

export interface DualStackProbeResult {
  ipv4: string | null;
  ipv6: string | null;
  ipv4Masked: string | null;
  ipv6Masked: string | null;
  attestations: string[];
  mode: "cryptographic_attestation" | "advisory_probe";
}

async function fetchPlainIp(
  url: string,
  family: "ipv4" | "ipv6",
  timeoutMs = PROBE_TIMEOUT_MS,
): Promise<string | null> {
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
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
    window.clearTimeout(timer);
  }
}

async function raceEndpoints(
  urls: readonly string[],
  family: "ipv4" | "ipv6",
): Promise<string | null> {
  return new Promise<string | null>((resolve) => {
    let settled = false;
    let remaining = urls.length;
    for (const url of urls) {
      fetchPlainIp(url, family).then((ip) => {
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

let cachedV4: string | null | undefined;
let cachedV6: string | null | undefined;

export async function probeIPv4(force = false): Promise<string | null> {
  if (!force && cachedV4 !== undefined) return cachedV4;
  cachedV4 = await raceEndpoints(IPV4_ENDPOINTS, "ipv4");
  return cachedV4;
}

export async function probeIPv6(force = false): Promise<string | null> {
  if (!force && cachedV6 !== undefined) return cachedV6;
  cachedV6 = await raceEndpoints(IPV6_ENDPOINTS, "ipv6");
  return cachedV6;
}

async function fetchAttestation(url: string): Promise<{
  token: string;
  ipMasked: string;
} | null> {
  if (!url) return null;
  const controller = new AbortController();
  const timer = window.setTimeout(() => controller.abort(), PROBE_TIMEOUT_MS);
  try {
    const res = await fetch(url, {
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
    window.clearTimeout(timer);
  }
}

/**
 * Tier-1 cryptographic dual-stack attestation when VITE_FN_ATTEST_V4 / V6 are
 * configured; gracefully falls back to Tier-3 advisory probes (quarantined in
 * claimed_alt_ip on the server). Never gates site access on probe failure.
 */
export async function collectDualStackTelemetry(
  force = false,
): Promise<DualStackProbeResult> {
  if (FN.attestV4 || FN.attestV6) {
    const [attV4, attV6] = await Promise.all([
      fetchAttestation(FN.attestV4),
      fetchAttestation(FN.attestV6),
    ]);
    const attestations = [attV4?.token, attV6?.token].filter(
      (v): v is string => Boolean(v),
    );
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

  const [ipv4, ipv6] = await Promise.all([probeIPv4(force), probeIPv6(force)]);
  return {
    ipv4,
    ipv6,
    ipv4Masked: null,
    ipv6Masked: null,
    attestations: [],
    mode: "advisory_probe",
  };
}
