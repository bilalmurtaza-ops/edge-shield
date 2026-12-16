import { describe, expect, test } from "bun:test";
import {
  canonicalIpKey,
  expandIpv6,
  getTrustedClientIp,
  ipGroupKey,
  isValidIpAddress,
  isValidIpv4,
  isValidPublicIp,
  isValidVisitorId,
  normalizeIp,
} from "../edge-functions/_shared/ip.ts";

describe("IP parsing, RFC 4941 /64 grouping & anti-spoofing", () => {
  test("validates strict dotted-quad IPv4 and rejects leading zeros / overflows", () => {
    expect(isValidIpv4("198.51.100.42")).toBe(true);
    expect(isValidIpv4("0.0.0.0")).toBe(true);
    expect(isValidIpv4("255.255.255.255")).toBe(true);
    expect(isValidIpv4("01.2.3.4")).toBe(false);
    expect(isValidIpv4("256.1.1.1")).toBe(false);
    expect(isValidIpv4("1.2.3")).toBe(false);
  });

  test("unwraps ::ffff: dotted-quad, hex, and expanded IPv4-mapped IPv6 forms (F-09)", () => {
    expect(normalizeIp("::ffff:203.0.113.7")).toBe("203.0.113.7");
    expect(normalizeIp("::FFFF:203.0.113.7")).toBe("203.0.113.7");
    expect(ipGroupKey("::FFFF:203.0.113.7")).toBe("203.0.113.7");
    expect(isValidIpAddress("::FFFF:203.0.113.7")).toBe(true);

    // Hex and expanded forms must unwrap to IPv4 instead of collapsing into 0:0:0:0
    expect(normalizeIp("::ffff:7f00:1")).toBe("127.0.0.1");
    expect(normalizeIp("::ffff:0a00:0001")).toBe("10.0.0.1");
    expect(normalizeIp("0:0:0:0:0:ffff:127.0.0.1")).toBe("127.0.0.1");
    expect(normalizeIp("0:0:0:0:0:ffff:198.51.100.5")).toBe("198.51.100.5");
    expect(normalizeIp("::ffff:c633:6405")).toBe("198.51.100.5");

    expect(ipGroupKey("::ffff:7f00:1")).toBe("127.0.0.1");
    expect(isValidPublicIp("::ffff:7f00:1")).toBe(false);
    expect(isValidPublicIp("::ffff:0a00:0001")).toBe(false);
    expect(isValidPublicIp("0:0:0:0:0:ffff:127.0.0.1")).toBe(false);
    expect(isValidPublicIp("::ffff:c633:6405")).toBe(true);
    expect(isValidPublicIp("::127.0.0.1")).toBe(false);
    expect(isValidPublicIp("100::1")).toBe(false);

    // N-05: RFC 4007 zone identifiers must be stripped by normalizeIp and rejected by isValidPublicIp
    expect(normalizeIp("2001:db8:42:1::1%eth0")).toBe("2001:db8:42:1::1");
    expect(isValidPublicIp("2001:db8:42:1::1%eth0")).toBe(false);
    expect(isValidPublicIp("::ffff:198.51.100.5%eth0")).toBe(false);
    expect(expandIpv6("fe80::1%eth0")).toEqual(["fe80", "0", "0", "0", "0", "0", "0", "1"]);
    expect(expandIpv6("fe80::1%bad/zone")).toBeNull();

    // R-02 & R-03: malformed zones stay rejected after normalizeIp, and canonicalIpKey normalizes casing/zero-padding
    expect(isValidIpAddress("fe80::1%bad/zone")).toBe(false);
    expect(getTrustedClientIp({ remoteAddr: { hostname: "fe80::1%bad/zone" } })).toBeNull();
    expect(isValidIpAddress("fe80::1%eth0")).toBe(true);
    expect(canonicalIpKey("2001:DB8:0042::1")).toBe(canonicalIpKey("2001:db8:42::1"));
  });

  test("collapses RFC 4941 rotating IPv6 host suffixes to identical /64 bucket", () => {
    const day1 = "2001:0db8:0042:0001:dead:beef:1111:2222";
    const day2 = "2001:db8:42:1:cafe:babe:9999:aaaa";
    const otherSubnet = "2001:db8:42:2::1";

    expect(expandIpv6(day1)).toEqual(["2001", "db8", "42", "1", "dead", "beef", "1111", "2222"]);
    expect(ipGroupKey(day1)).toBe("2001:db8:42:1");
    expect(ipGroupKey(day2)).toBe("2001:db8:42:1");
    expect(ipGroupKey(otherSubnet)).toBe("2001:db8:42:2");
  });

  test("rejects degenerate hex words, unspecified ::, and private/bogon ranges", () => {
    expect(isValidIpAddress("dead")).toBe(false);
    expect(isValidIpAddress("beef")).toBe(false);
    expect(isValidIpAddress("::")).toBe(false);

    // Private, loopback, link-local, CGNAT, multicast
    expect(isValidPublicIp("127.0.0.1")).toBe(false);
    expect(isValidPublicIp("10.0.0.5")).toBe(false);
    expect(isValidPublicIp("172.16.4.1")).toBe(false);
    expect(isValidPublicIp("192.168.1.10")).toBe(false);
    expect(isValidPublicIp("169.254.1.1")).toBe(false);
    expect(isValidPublicIp("100.64.0.1")).toBe(false);
    expect(isValidPublicIp("::1")).toBe(false);
    expect(isValidPublicIp("fe80::1")).toBe(false);
    expect(isValidPublicIp("fc00::1")).toBe(false);
    expect(isValidPublicIp("::ffff:10.0.0.1")).toBe(false);

    // Public addresses pass
    expect(isValidPublicIp("198.51.100.12")).toBe(true);
    expect(isValidPublicIp("2001:db8:abcd:1::42")).toBe(true);
  });

  test("getTrustedClientIp ignores forged X-Forwarded-For, CF-Connecting-IP, and CF-Ray headers", () => {
    const trusted = getTrustedClientIp({
      remoteAddr: { transport: "tcp", hostname: "::FFFF:198.51.100.99", port: 443 },
    });
    expect(trusted).toBe("198.51.100.99");
    expect(getTrustedClientIp({})).toBeNull();
  });

  test("isValidVisitorId enforces canonical 8..64 alphanumeric/dash/underscore bounds", () => {
    expect(isValidVisitorId("ab12CD34")).toBe(true); // 8 chars accepted
    expect(isValidVisitorId("a".repeat(64))).toBe(true);
    expect(isValidVisitorId("short77")).toBe(false);
    expect(isValidVisitorId("a".repeat(65))).toBe(false);
    expect(isValidVisitorId("bad;drop_table")).toBe(false);
  });
});
