import { verifyIpAttestation } from "./attestation.ts";
import { canonicalIpKey, isIpv4, isValidPublicIp, normalizeIp } from "./ip.ts";
import { consumeNonceOnce } from "./replay.ts";
import { resolveStoredSiblingIp } from "./security-db.ts";
import type { DbClientLike } from "./types.ts";

export interface DualStackResolution {
  /** Server-observed IP of this TCP/TLS connection. */
  observedIp: string;
  /** Server-verified opposite-family IP from HMAC attestation (this request). */
  attestedAltIp: string | null;
  /** Server-verified opposite-family IP previously observed in user_fingerprints. */
  storedAltIp: string | null;
  /** Effective server-verified sibling IP (prefers fresh attestation). */
  validatedAltIp: string | null;
  /** Untrusted client-probed hint (quarantined: ban-screened only, never confers ownership). */
  claimedAltIp: string | null;
  /** Server-verified IPv4 address (if observed on this or prior requests). */
  ipv4Address: string | null;
  /** Server-verified IPv6 address (if observed on this or prior requests). */
  ipv6Address: string | null;
  /** Deduplicated list of ALL addresses to ban-screen (includes claimedAltIp). */
  ipsToBanScreen: string[];
  /** Deduplicated list of server-verified addresses eligible for graph & quota checks. */
  verifiedIps: string[];
  /** True if a cryptographically valid attestation carried a previously consumed jti. */
  attestationReplayDetected: boolean;
}

function dedupeByCanonicalIp(values: Array<string | null>): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const val of values) {
    if (!val) continue;
    const key = canonicalIpKey(val);
    if (!seen.has(key)) {
      seen.add(key);
      out.push(val);
    }
  }
  return out;
}

export async function resolveDualStackIps(opts: {
  client: DbClientLike;
  accountId: string;
  observedIp: string;
  attestationSecret: string;
  ipAttestations?: unknown;
  clientIpv4Hint?: unknown;
  clientIpv6Hint?: unknown;
  nowMs?: number;
}): Promise<DualStackResolution> {
  const observedIp = normalizeIp(opts.observedIp);
  const observedKey = canonicalIpKey(observedIp);
  const currentIsV4 = isIpv4(observedIp);

  let attestedAltIp: string | null = null;
  let attestationReplayDetected = false;
  if (Array.isArray(opts.ipAttestations) && opts.attestationSecret) {
    for (const rawToken of opts.ipAttestations.slice(0, 2)) {
      if (typeof rawToken !== "string") continue;
      const verified = await verifyIpAttestation(rawToken, {
        secret: opts.attestationSecret,
        nowMs: opts.nowMs,
      });
      if (
        verified.valid &&
        canonicalIpKey(verified.payload.ip) !== observedKey &&
        isIpv4(verified.payload.ip) !== currentIsV4
      ) {
        const nonceRes = await consumeNonceOnce(
          opts.client,
          "attest",
          verified.payload.jti,
          5,
        );
        if (nonceRes.available && nonceRes.accepted) {
          attestedAltIp = verified.payload.ip;
          break;
        }
        if (nonceRes.available && !nonceRes.accepted) {
          attestationReplayDetected = true;
        }
      }
    }
  }

  const storedAltIp = await resolveStoredSiblingIp(
    opts.client,
    opts.accountId,
    observedIp,
  );
  const validatedAltIp = attestedAltIp ?? storedAltIp;
  const attestedKey = attestedAltIp ? canonicalIpKey(attestedAltIp) : null;
  const storedKey = storedAltIp ? canonicalIpKey(storedAltIp) : null;

  let claimedAltIp: string | null = null;
  for (const rawHint of [opts.clientIpv4Hint, opts.clientIpv6Hint]) {
    if (typeof rawHint !== "string") continue;
    if (!isValidPublicIp(rawHint)) continue;
    const candidate = normalizeIp(rawHint);
    const candidateKey = canonicalIpKey(candidate);
    if (
      candidateKey !== observedKey &&
      candidateKey !== attestedKey &&
      candidateKey !== storedKey &&
      isIpv4(candidate) !== currentIsV4
    ) {
      claimedAltIp = candidate;
      break;
    }
  }

  const ipv4Address = currentIsV4 ? observedIp : validatedAltIp;
  const ipv6Address = !currentIsV4 ? observedIp : validatedAltIp;

  const verifiedIps = dedupeByCanonicalIp([observedIp, attestedAltIp, storedAltIp]);
  const ipsToBanScreen = dedupeByCanonicalIp([
    observedIp,
    attestedAltIp,
    storedAltIp,
    claimedAltIp,
  ]);

  return {
    observedIp,
    attestedAltIp,
    storedAltIp,
    validatedAltIp,
    claimedAltIp,
    ipv4Address,
    ipv6Address,
    ipsToBanScreen,
    verifiedIps,
    attestationReplayDetected,
  };
}
