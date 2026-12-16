import { describe, expect, test } from "bun:test";
import {
  signActionReceipt,
  signIpAttestation,
  verifyActionReceipt,
  verifyIpAttestation,
} from "../edge-functions/_shared/attestation.ts";

const TEST_SECRET = "0123456789abcdef0123456789abcdef";
const OTHER_SECRET = "fedcba9876543210fedcba9876543210";

describe("Web Crypto HMAC-SHA256 dual-stack IP attestation & action receipts", () => {
  test("issues and verifies valid IPv4 and IPv6 attestations", async () => {
    const now = 1_780_000_000_000;
    const v4Token = await signIpAttestation({
      ip: "::FFFF:198.51.100.44",
      family: "v4",
      secret: TEST_SECRET,
      nowMs: now,
    });
    const v6Token = await signIpAttestation({
      ip: "2001:db8:abcd:0001::42",
      family: "v6",
      secret: TEST_SECRET,
      nowMs: now,
    });

    const v4Res = await verifyIpAttestation(v4Token, {
      secret: TEST_SECRET,
      expectedFamily: "v4",
      nowMs: now + 30_000,
    });
    expect(v4Res.valid).toBe(true);
    if (v4Res.valid) {
      expect(v4Res.payload.ip).toBe("198.51.100.44");
      expect(v4Res.payload.fam).toBe("v4");
    }

    const v6Res = await verifyIpAttestation(v6Token, {
      secret: TEST_SECRET,
      expectedFamily: "v6",
      nowMs: now + 30_000,
    });
    expect(v6Res.valid).toBe(true);
  });

  test("rejects tampered payload, tampered signature, wrong secret, and expired tokens", async () => {
    const now = 1_780_000_000_000;
    const token = await signIpAttestation({
      ip: "2001:db8:abcd:1::42",
      family: "v6",
      secret: TEST_SECRET,
      ttlSeconds: 60,
      nowMs: now,
    });

    const [payloadPart, sigPart] = token.split(".");
    const tamperedPayload = btoa(
      JSON.stringify({
        ip: "2001:db8:ffff:1::99",
        fam: "v6",
        iat: Math.floor(now / 1000),
        exp: Math.floor(now / 1000) + 60,
        jti: "tampered",
        aud: "edge-shield",
      }),
    )
      .replace(/\+/g, "-")
      .replace(/\//g, "_")
      .replace(/=+$/g, "");

    expect(
      (await verifyIpAttestation(`${tamperedPayload}.${sigPart}`, { secret: TEST_SECRET, nowMs: now }))
        .valid,
    ).toBe(false);
    expect(
      (await verifyIpAttestation(`${payloadPart}.${sigPart}x`, { secret: TEST_SECRET, nowMs: now }))
        .valid,
    ).toBe(false);
    expect(
      (await verifyIpAttestation(token, { secret: OTHER_SECRET, nowMs: now })).valid,
    ).toBe(false);

    const expired = await verifyIpAttestation(token, {
      secret: TEST_SECRET,
      nowMs: now + 120_000,
    });
    expect(expired.valid).toBe(false);
    if (!expired.valid) {
      expect(expired.reason).toBe("attestation_expired");
    }
  });

  test("signs and verifies protected-action HMAC receipts", async () => {
    const receipt = await signActionReceipt(
      {
        resourceId: "audit-resource-42",
        accountIdMasked: "acc***999",
        nonce: "nonce_value_1234567890",
        issuedAt: 1_780_000_000_000,
      },
      TEST_SECRET,
    );
    expect(await verifyActionReceipt(receipt, TEST_SECRET)).toBe(true);
    expect(await verifyActionReceipt({ ...receipt, resourceId: "tampered" }, TEST_SECRET)).toBe(
      false,
    );
  });
});
