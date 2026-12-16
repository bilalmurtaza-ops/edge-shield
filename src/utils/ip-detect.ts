import { FN } from "@/lib/functions";
import {
  collectDualStackSignals,
  raceIpEndpoints,
  type DualStackSignals,
} from "../../sdk/client.ts";

export type DualStackProbeResult = DualStackSignals;

const IPV4_ENDPOINTS = ["https://ipv4.icanhazip.com", "https://v4.ident.me"] as const;
const IPV6_ENDPOINTS = ["https://ipv6.icanhazip.com", "https://v6.ident.me"] as const;

let cachedV4: string | null | undefined;
let cachedV6: string | null | undefined;

export async function probeIPv4(force = false): Promise<string | null> {
  if (!force && cachedV4 !== undefined) return cachedV4;
  cachedV4 = await raceIpEndpoints(IPV4_ENDPOINTS, "ipv4");
  return cachedV4;
}

export async function probeIPv6(force = false): Promise<string | null> {
  if (!force && cachedV6 !== undefined) return cachedV6;
  cachedV6 = await raceIpEndpoints(IPV6_ENDPOINTS, "ipv6");
  return cachedV6;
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
    const attested = await collectDualStackSignals({
      attestV4Url: FN.attestV4,
      attestV6Url: FN.attestV6,
      enableAdvisoryFallback: false,
    });
    if (attested.attestations.length > 0) {
      return attested;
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
