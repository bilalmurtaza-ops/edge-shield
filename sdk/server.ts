import {
  maskAccountForDisplay,
  verifyActionReceipt,
  type SignedActionReceipt,
} from "../edge-functions/_shared/attestation.ts";

export type { SignedActionReceipt };

export interface VerifyProtectedReceiptOptions {
  receipt: unknown;
  secret: string;
  expectedResourceId?: string;
  expectedAccountId?: string;
  maxAgeMs?: number;
  maxFutureSkewMs?: number;
  nowMs?: number;
  consumeNonceOnce?: (nonce: string) => Promise<boolean> | boolean;
}

export type VerifyProtectedReceiptResult =
  | { valid: true; receipt: SignedActionReceipt }
  | { valid: false; reason: string };

const DEFAULT_MAX_RECEIPT_AGE_MS = 2 * 60 * 1000;
const DEFAULT_MAX_FUTURE_SKEW_MS = 30 * 1000;

/**
 * Verifies an HMAC-SHA256 action receipt returned by `protected-action` on the
 * adopter's own API backend: checks signature, freshness window, optional
 * resource/account binding, and optional single-use nonce consumption.
 */
export async function verifyProtectedReceipt(
  options: VerifyProtectedReceiptOptions,
): Promise<VerifyProtectedReceiptResult> {
  if (!options.secret || options.secret.length < 16) {
    return { valid: false, reason: "receipt_secret_unconfigured" };
  }

  const raw = options.receipt;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return { valid: false, reason: "invalid_receipt_format" };
  }

  const r = raw as Partial<SignedActionReceipt>;
  if (
    typeof r.resourceId !== "string" ||
    r.resourceId.length === 0 ||
    r.resourceId.length > 64 ||
    typeof r.accountIdMasked !== "string" ||
    r.accountIdMasked.length === 0 ||
    r.accountIdMasked.length > 64 ||
    typeof r.nonce !== "string" ||
    r.nonce.length < 16 ||
    r.nonce.length > 128 ||
    typeof r.issuedAt !== "number" ||
    !Number.isFinite(r.issuedAt) ||
    typeof r.signature !== "string" ||
    r.signature.length === 0 ||
    r.signature.length > 256
  ) {
    return { valid: false, reason: "missing_receipt_claims" };
  }

  const receipt: SignedActionReceipt = {
    resourceId: r.resourceId,
    accountIdMasked: r.accountIdMasked,
    nonce: r.nonce,
    issuedAt: r.issuedAt,
    signature: r.signature,
  };

  const sigValid = await verifyActionReceipt(receipt, options.secret);
  if (!sigValid) {
    return { valid: false, reason: "invalid_signature" };
  }

  if (options.expectedResourceId !== undefined && receipt.resourceId !== options.expectedResourceId) {
    return { valid: false, reason: "resource_mismatch" };
  }

  if (
    options.expectedAccountId !== undefined &&
    maskAccountForDisplay(options.expectedAccountId) !== receipt.accountIdMasked
  ) {
    return { valid: false, reason: "account_mismatch" };
  }

  const nowMs = options.nowMs ?? Date.now();
  const maxAgeMs = Math.max(1000, options.maxAgeMs ?? DEFAULT_MAX_RECEIPT_AGE_MS);
  const maxFutureSkewMs = Math.max(0, options.maxFutureSkewMs ?? DEFAULT_MAX_FUTURE_SKEW_MS);

  if (nowMs - receipt.issuedAt > maxAgeMs) {
    return { valid: false, reason: "receipt_expired" };
  }

  if (receipt.issuedAt > nowMs + maxFutureSkewMs) {
    return { valid: false, reason: "receipt_future_skew" };
  }

  if (options.consumeNonceOnce) {
    try {
      const accepted = await options.consumeNonceOnce(receipt.nonce);
      if (!accepted) {
        return { valid: false, reason: "receipt_replayed" };
      }
    } catch {
      return { valid: false, reason: "nonce_store_unavailable" };
    }
  }

  return { valid: true, receipt };
}
