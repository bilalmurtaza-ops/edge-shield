import type { DbClientLike } from "./types.ts";

export const MAX_REQUEST_AGE_MS = 2 * 60 * 1000; // 2 minutes
export const MAX_FUTURE_SKEW_MS = 30 * 1000; // 30 seconds
export const MIN_VALID_TIMESTAMP_MS = 1577836800000; // 2020-01-01T00:00:00Z
export const MAX_VALID_TIMESTAMP_MS = 2524608000000; // 2050-01-01T00:00:00Z

export function validateRequestTimestamp(
  timestamp: unknown,
  nowMs: number = Date.now(),
): { valid: true } | { valid: false; error: string } {
  if (typeof timestamp !== "number" || !Number.isFinite(timestamp)) {
    return { valid: false, error: "missing_timestamp" };
  }

  if (timestamp < MIN_VALID_TIMESTAMP_MS || timestamp > MAX_VALID_TIMESTAMP_MS) {
    return { valid: false, error: "invalid_timestamp_range" };
  }

  if (nowMs - timestamp > MAX_REQUEST_AGE_MS) {
    return { valid: false, error: "stale_request" };
  }

  if (timestamp > nowMs + MAX_FUTURE_SKEW_MS) {
    return { valid: false, error: "future_timestamp" };
  }

  return { valid: true };
}

export async function consumeNonceOnce(
  client: DbClientLike,
  scopeId: string,
  nonce: string,
  ttlMinutes = 10,
): Promise<{ accepted: boolean; available: boolean }> {
  try {
    const { data, error } = await client.rpc<boolean>("register_nonce_once", {
      p_scope_id: scopeId,
      p_nonce: nonce,
      p_ttl_minutes: ttlMinutes,
    });

    if (error) {
      return { accepted: false, available: false };
    }

    return { accepted: data === true, available: true };
  } catch {
    return { accepted: false, available: false };
  }
}
