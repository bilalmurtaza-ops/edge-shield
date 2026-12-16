import { isIpv4, isValidPublicIp, normalizeIp } from "./ip.ts";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export interface IpAttestationPayload {
  ip: string;
  fam: "v4" | "v6";
  iat: number;
  exp: number;
  jti: string;
  aud: string;
}

export interface ActionReceiptPayload {
  resourceId: string;
  accountIdMasked: string;
  nonce: string;
  issuedAt: number;
}

export interface SignedActionReceipt extends ActionReceiptPayload {
  signature: string;
}

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function fromBase64Url(encoded: string): Uint8Array | null {
  if (!/^[A-Za-z0-9_-]+$/.test(encoded)) return null;
  const padLen = (4 - (encoded.length % 4)) % 4;
  const padded = encoded.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(padLen);
  try {
    const binary = atob(padded);
    const out = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      out[i] = binary.charCodeAt(i);
    }
    return out;
  } catch {
    return null;
  }
}

async function importHmacKey(secret: string): Promise<CryptoKey> {
  return await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign", "verify"],
  );
}

function generateJti(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return toBase64Url(bytes);
}

export async function signIpAttestation(opts: {
  ip: string;
  family: "v4" | "v6";
  secret: string;
  ttlSeconds?: number;
  audience?: string;
  nowMs?: number;
  jti?: string;
}): Promise<string> {
  if (!opts.secret || opts.secret.length < 16) {
    throw new Error("Attestation secret is missing or too short");
  }

  const normalized = normalizeIp(opts.ip);
  if (!isValidPublicIp(normalized)) {
    throw new Error("Cannot attest non-public or invalid IP");
  }

  const actualFamily = isIpv4(normalized) ? "v4" : "v6";
  if (actualFamily !== opts.family) {
    throw new Error("IP address does not match declared family");
  }

  const nowSec = Math.floor((opts.nowMs ?? Date.now()) / 1000);
  const ttl = Math.max(10, Math.min(opts.ttlSeconds ?? 120, 300));
  const payload: IpAttestationPayload = {
    ip: normalized,
    fam: opts.family,
    iat: nowSec,
    exp: nowSec + ttl,
    jti: opts.jti ?? generateJti(),
    aud: opts.audience ?? "edge-shield",
  };

  const payloadEncoded = toBase64Url(textEncoder.encode(JSON.stringify(payload)));
  const key = await importHmacKey(opts.secret);
  const sigBuf = await crypto.subtle.sign("HMAC", key, textEncoder.encode(payloadEncoded));
  const sigEncoded = toBase64Url(new Uint8Array(sigBuf));

  return `${payloadEncoded}.${sigEncoded}`;
}

export async function verifyIpAttestation(
  token: string,
  opts: {
    secret: string;
    expectedFamily?: "v4" | "v6";
    audience?: string;
    nowMs?: number;
  },
): Promise<
  | { valid: true; payload: IpAttestationPayload }
  | { valid: false; reason: string }
> {
  if (!opts.secret || opts.secret.length < 16) {
    return { valid: false, reason: "attestation_unconfigured" };
  }
  if (!token || typeof token !== "string" || token.length > 1024) {
    return { valid: false, reason: "invalid_token_format" };
  }

  const parts = token.split(".");
  if (parts.length !== 2 || !parts[0] || !parts[1]) {
    return { valid: false, reason: "invalid_token_format" };
  }

  const [payloadEncoded, sigEncoded] = parts;
  const sigBytes = fromBase64Url(sigEncoded);
  if (!sigBytes) {
    return { valid: false, reason: "invalid_signature_encoding" };
  }

  try {
    const key = await importHmacKey(opts.secret);
    const sigVerified = await crypto.subtle.verify(
      "HMAC",
      key,
      new Uint8Array(sigBytes).buffer,
      textEncoder.encode(payloadEncoded),
    );
    if (!sigVerified) {
      return { valid: false, reason: "invalid_signature" };
    }
  } catch {
    return { valid: false, reason: "signature_verification_error" };
  }

  const payloadBytes = fromBase64Url(payloadEncoded);
  if (!payloadBytes) {
    return { valid: false, reason: "invalid_payload_encoding" };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(textDecoder.decode(payloadBytes));
  } catch {
    return { valid: false, reason: "invalid_payload_json" };
  }

  if (!parsed || typeof parsed !== "object") {
    return { valid: false, reason: "invalid_payload" };
  }

  const p = parsed as Partial<IpAttestationPayload>;
  if (
    typeof p.ip !== "string" ||
    (p.fam !== "v4" && p.fam !== "v6") ||
    typeof p.iat !== "number" ||
    typeof p.exp !== "number" ||
    typeof p.jti !== "string" ||
    typeof p.aud !== "string"
  ) {
    return { valid: false, reason: "missing_claims" };
  }

  const expectedAud = opts.audience ?? "edge-shield";
  if (p.aud !== expectedAud) {
    return { valid: false, reason: "audience_mismatch" };
  }

  const nowSec = Math.floor((opts.nowMs ?? Date.now()) / 1000);
  if (p.iat > nowSec + 15) {
    return { valid: false, reason: "issued_in_future" };
  }
  if (nowSec > p.exp) {
    return { valid: false, reason: "attestation_expired" };
  }

  const normalized = normalizeIp(p.ip);
  if (!isValidPublicIp(normalized)) {
    return { valid: false, reason: "invalid_attested_ip" };
  }

  const actualFamily = isIpv4(normalized) ? "v4" : "v6";
  if (actualFamily !== p.fam) {
    return { valid: false, reason: "family_claim_mismatch" };
  }

  if (opts.expectedFamily && p.fam !== opts.expectedFamily) {
    return { valid: false, reason: "unexpected_family" };
  }

  return {
    valid: true,
    payload: {
      ip: normalized,
      fam: p.fam,
      iat: p.iat,
      exp: p.exp,
      jti: p.jti,
      aud: p.aud,
    },
  };
}

export async function signActionReceipt(
  payload: ActionReceiptPayload,
  secret: string,
): Promise<SignedActionReceipt> {
  if (!secret || secret.length < 16) {
    throw new Error("Receipt HMAC secret is missing or too short");
  }
  const canonical = `${payload.resourceId}|${payload.accountIdMasked}|${payload.nonce}|${payload.issuedAt}`;
  const key = await importHmacKey(secret);
  const sigBuf = await crypto.subtle.sign("HMAC", key, textEncoder.encode(canonical));
  return {
    ...payload,
    signature: toBase64Url(new Uint8Array(sigBuf)),
  };
}

export async function verifyActionReceipt(
  receipt: SignedActionReceipt,
  secret: string,
): Promise<boolean> {
  if (!secret || secret.length < 16) return false;
  const sigBytes = fromBase64Url(receipt.signature);
  if (!sigBytes) return false;

  const canonical = `${receipt.resourceId}|${receipt.accountIdMasked}|${receipt.nonce}|${receipt.issuedAt}`;
  const key = await importHmacKey(secret);
  return await crypto.subtle.verify(
    "HMAC",
    key,
    new Uint8Array(sigBytes).buffer,
    textEncoder.encode(canonical),
  );
}

export function maskIpForDisplay(ip: string): string {
  const normalized = normalizeIp(ip);
  if (isIpv4(normalized)) {
    const parts = normalized.split(".");
    return `${parts[0]}.${parts[1]}.x.x`;
  }
  const colonParts = normalized.split(":").filter(Boolean);
  if (colonParts.length >= 2) {
    return `${colonParts[0]}:${colonParts[1]}::/64`;
  }
  return "masked";
}

export function maskAccountForDisplay(accountId: string): string {
  if (accountId.length <= 6) return "***";
  return `${accountId.slice(0, 3)}***${accountId.slice(-3)}`;
}
