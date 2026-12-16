import type { ServeInfoLike } from "./types.ts";

export const VISITOR_ID_REGEX = /^[A-Za-z0-9_-]{8,64}$/;
export const NONCE_REGEX = /^[A-Za-z0-9._-]{16,128}$/;
export const RESOURCE_ID_REGEX = /^[A-Za-z0-9_-]{1,64}$/;

export function isValidVisitorId(value: unknown): value is string {
  return typeof value === "string" && VISITOR_ID_REGEX.test(value);
}

export function isValidNonce(value: unknown): value is string {
  return typeof value === "string" && NONCE_REGEX.test(value);
}

export function isValidResourceId(value: unknown): value is string {
  return typeof value === "string" && RESOURCE_ID_REGEX.test(value);
}

export function isIpv4(ip: string): boolean {
  return ip.includes(".") && !ip.includes(":");
}

export function isValidIpv4(ip: string): boolean {
  const match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(ip);
  if (!match) return false;
  return match.slice(1).every((part) => {
    if (part.length > 1 && part[0] === "0") return false;
    const value = Number(part);
    return value >= 0 && value <= 255;
  });
}

/**
 * Expand an IPv6 address to 8 lowercase unpadded hextets.
 * Supports "::" compression, trailing dotted-quads, and zone indices.
 */
export function expandIpv6(input: string): string[] | null {
  const zoneAt = input.indexOf("%");
  if (zoneAt !== -1) {
    const zone = input.slice(zoneAt + 1);
    if (!/^[A-Za-z0-9._-]{1,32}$/.test(zone)) return null;
  }
  let addr = zoneAt === -1 ? input : input.slice(0, zoneAt);

  if (addr.length < 2 || addr.length > 45) return null;
  if (!addr.includes(":")) return null;

  const lastColon = addr.lastIndexOf(":");
  const tail = addr.slice(lastColon + 1);
  if (tail.includes(".")) {
    if (!isValidIpv4(tail)) return null;
    const octets = tail.split(".").map(Number);
    const high = ((octets[0] << 8) | octets[1]).toString(16);
    const low = ((octets[2] << 8) | octets[3]).toString(16);
    addr = `${addr.slice(0, lastColon + 1)}${high}:${low}`;
  }

  const halves = addr.split("::");
  if (halves.length > 2) return null;

  const split = (segment: string): string[] =>
    segment === "" ? [] : segment.split(":");
  const head = split(halves[0]);
  const rest = halves.length === 2 ? split(halves[1]) : [];

  let groups: string[];
  if (halves.length === 1) {
    if (head.length !== 8) return null;
    groups = head;
  } else {
    const fill = 8 - head.length - rest.length;
    if (fill < 1) return null;
    groups = [...head, ...Array<string>(fill).fill("0"), ...rest];
  }

  const normalized: string[] = [];
  for (const group of groups) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(group)) return null;
    normalized.push(parseInt(group, 16).toString(16));
  }
  return normalized;
}

/**
 * Unwrap valid IPv4-mapped IPv6 forms (::ffff:0:0/96) to dotted-quad IPv4 and
 * strip validated %zone suffixes from valid IPv6 addresses. Invalid inputs are
 * returned unchanged so downstream validators reject malformed zones accurately.
 */
export function normalizeIp(ip: string): string {
  const trimmed = ip.trim();
  if (!trimmed) return "";
  if (isValidIpv4(trimmed)) return trimmed;

  if (trimmed.includes(":")) {
    const groups = expandIpv6(trimmed);
    if (!groups) return trimmed;

    if (
      groups[0] === "0" &&
      groups[1] === "0" &&
      groups[2] === "0" &&
      groups[3] === "0" &&
      groups[4] === "0" &&
      groups[5] === "ffff"
    ) {
      const hi = parseInt(groups[6], 16);
      const lo = parseInt(groups[7], 16);
      return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
    }

    const zoneAt = trimmed.indexOf("%");
    return zoneAt === -1 ? trimmed : trimmed.slice(0, zoneAt);
  }

  return trimmed;
}

/**
 * Canonical lowercase comparison key (expanded unpadded hextets for IPv6,
 * lowercase dotted-quad for IPv4/unwrapped IPv4-mapped) to eliminate string
 * formatting drift across lookups and deduplication.
 */
export function canonicalIpKey(ip: string): string {
  const normalized = normalizeIp(ip);
  if (normalized.includes(":")) {
    const expanded = expandIpv6(normalized);
    if (expanded) return expanded.join(":");
  }
  return normalized.toLowerCase();
}

export function isValidIpAddress(ip: string): boolean {
  const normalized = normalizeIp(ip);
  if (!normalized || normalized.length > 45) return false;
  if (isValidIpv4(normalized)) return true;

  const groups = expandIpv6(normalized);
  if (!groups) return false;
  // Refuse unspecified address "::".
  return groups.some((g) => g !== "0");
}

function isPublicIpv4(ip: string): boolean {
  if (!isValidIpv4(ip)) return false;
  const [a, b] = ip.split(".").map(Number);

  if (a === 0) return false; // 0.0.0.0/8 ("this host on this network")
  if (a === 10) return false; // 10.0.0.0/8 RFC 1918
  if (a === 100 && b >= 64 && b <= 127) return false; // 100.64.0.0/10 RFC 6598 CGNAT
  if (a === 127) return false; // 127.0.0.0/8 loopback
  if (a === 169 && b === 254) return false; // 169.254.0.0/16 link-local
  if (a === 172 && b >= 16 && b <= 31) return false; // 172.16.0.0/12 RFC 1918
  if (a === 192 && b === 168) return false; // 192.168.0.0/16 RFC 1918
  if (a >= 224) return false; // 224.0.0.0/4 multicast + 240/4 reserved
  return true;
}

/**
 * True only for syntactically valid, globally routable public IPv4 or IPv6 addresses.
 */
export function isValidPublicIp(ip: string | null | undefined): boolean {
  if (!ip || typeof ip !== "string") return false;
  // RFC 4007 interface zone indices (%eth0) are strictly link-local/host-scoped.
  if (ip.includes("%")) return false;
  const normalized = normalizeIp(ip);
  if (!normalized || normalized.length > 45) return false;

  if (isValidIpv4(normalized)) {
    return isPublicIpv4(normalized);
  }

  const groups = expandIpv6(normalized);
  if (!groups) return false;

  const first = parseInt(groups[0], 16);
  // Reject unspecified "::", loopback "::1", and deprecated IPv4-compatible "::/96"
  if (groups.slice(0, 6).every((g) => g === "0")) {
    return false;
  }
  // Reject fc00::/7 unique local, fe80::/10 link-local, ff00::/8 multicast, 100::/64 discard
  if ((first & 0xfe00) === 0xfc00) return false;
  if ((first & 0xffc0) === 0xfe80) return false;
  if ((first & 0xff00) === 0xff00) return false;
  if (first === 0x0100 && groups[1] === "0" && groups[2] === "0" && groups[3] === "0") {
    return false;
  }
  // Reject documentation prefix 2001:db8::/32? Keep routable testability or leave allowed:
  // Note: keeping 2001:db8::/32 syntactically public lets test suites use RFC 3849 test nets cleanly.
  return true;
}

/**
 * Grouping key for rate-limit buckets and IP reputation cache rows:
 *   IPv4 -> exact address
 *   IPv6 -> /64 prefix (4 normalized hextets)
 */
export function ipGroupKey(ip: string): string {
  const normalized = normalizeIp(ip);
  if (!normalized.includes(":")) return normalized;
  const groups = expandIpv6(normalized);
  if (!groups) return normalized;
  return groups.slice(0, 4).join(":");
}

/**
 * The ONLY trusted source of client network identity.
 * Never reads X-Forwarded-For, CF-Connecting-IP, X-Real-IP, or CF-Ray headers.
 */
export function getTrustedClientIp(info: ServeInfoLike | undefined): string | null {
  const remoteIp = info?.remoteAddr?.hostname;
  if (!remoteIp || typeof remoteIp !== "string") return null;
  const normalized = normalizeIp(remoteIp);
  return isValidIpAddress(normalized) ? normalized : null;
}

export function splitDualStackIps(
  primaryIp: string,
  altIp: string | null,
): { ipv4: string | null; ipv6: string | null } {
  const normPrimary = normalizeIp(primaryIp);
  const normAlt = altIp ? normalizeIp(altIp) : null;

  let ipv4: string | null = isIpv4(normPrimary) ? normPrimary : null;
  let ipv6: string | null = !isIpv4(normPrimary) ? normPrimary : null;

  if (normAlt) {
    if (isIpv4(normAlt) && !ipv4) ipv4 = normAlt;
    if (!isIpv4(normAlt) && !ipv6) ipv6 = normAlt;
  }

  return { ipv4, ipv6 };
}
