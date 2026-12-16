import type { AuthUserLike, FetchLike } from "./types.ts";

export const ACCOUNT_ID_REGEX = /^[A-Za-z0-9._:-]{3,64}$/;

export function isValidAccountId(value: unknown): value is string {
  return typeof value === "string" && ACCOUNT_ID_REGEX.test(value);
}

/**
 * Extract canonical external account identifier from SERVER-CONTROLLED fields only:
 *   1. user.identities[].provider_id (GoTrue OAuth verified, takes precedence)
 *   2. user.app_metadata.account_id (service-role fallback when no identities exist)
 *
 * user.user_metadata is strictly excluded because authenticated clients can
 * mutate it via supabase.auth.updateUser({ data }).
 */
export function extractVerifiedAccountId(
  user: AuthUserLike | null | undefined,
  requiredProvider?: string | null,
): string | null {
  if (!user) return null;

  const metaAccountId = isValidAccountId(user.app_metadata?.account_id)
    ? (user.app_metadata!.account_id as string)
    : null;

  const validIdentities = Array.isArray(user.identities)
    ? user.identities.filter((id) => isValidAccountId(id?.provider_id))
    : [];

  // Verified OAuth identities take precedence over cached app_metadata.account_id
  // so stale/mismatched metadata cannot override live identity binding.
  if (validIdentities.length > 0) {
    if (requiredProvider) {
      const match = validIdentities.find((id) => id?.provider === requiredProvider);
      return isValidAccountId(match?.provider_id) ? match.provider_id : null;
    }
    if (metaAccountId && validIdentities.some((id) => id?.provider_id === metaAccountId)) {
      return metaAccountId;
    }
    const firstId = validIdentities[0]?.provider_id;
    return isValidAccountId(firstId) ? firstId : null;
  }

  if (requiredProvider) {
    return null;
  }

  if (metaAccountId) {
    return metaAccountId;
  }

  // Fallback for single-provider setups with server-issued UUID subject
  if (isValidAccountId(user.id)) {
    return user.id;
  }

  return null;
}

export function getIdentityAccountId(
  user: AuthUserLike | null | undefined,
  requiredProvider?: string | null,
): string | null {
  if (!user?.identities || !Array.isArray(user.identities)) return null;
  const match = requiredProvider
    ? user.identities.find((id) => id?.provider === requiredProvider)
    : user.identities.find((id) => isValidAccountId(id?.provider_id));
  return isValidAccountId(match?.provider_id) ? match.provider_id : null;
}

export function getStampedAccountId(user: AuthUserLike | null | undefined): string | null {
  const stamped = user?.app_metadata?.account_id;
  return isValidAccountId(stamped) ? stamped : null;
}

export function validateIdentityBinding(
  user: AuthUserLike,
  providerAccountId: string,
  requiredProvider?: string | null,
): { ok: true } | { ok: false; error: "identity_missing" | "identity_mismatch" } {
  const identityAccountId = getIdentityAccountId(user, requiredProvider);
  const stampedAccountId = getStampedAccountId(user);

  if (!identityAccountId && !stampedAccountId) {
    return { ok: false, error: "identity_missing" };
  }

  if (identityAccountId && identityAccountId !== providerAccountId) {
    return { ok: false, error: "identity_mismatch" };
  }

  if (stampedAccountId && stampedAccountId !== providerAccountId) {
    return { ok: false, error: "identity_mismatch" };
  }

  return { ok: true };
}

export function validateStampFreshness(
  user: AuthUserLike | null | undefined,
  maxAgeDays: number,
  nowMs: number = Date.now(),
  requiredProvider?: string | null,
): {
  valid: boolean;
  reason: "unstamped" | "missing_account_id" | "stamp_expired" | "identity_mismatch" | null;
  accountId: string | null;
} {
  if (user?.app_metadata?.verified_member !== true) {
    return { valid: false, reason: "unstamped", accountId: null };
  }

  const stampedAccountId = getStampedAccountId(user);
  if (!stampedAccountId) {
    return { valid: false, reason: "missing_account_id", accountId: null };
  }

  const validIdentities = Array.isArray(user.identities)
    ? user.identities.filter((id) => isValidAccountId(id?.provider_id))
    : [];
  if (requiredProvider) {
    const providerIdentity = validIdentities.find((id) => id?.provider === requiredProvider);
    if (!providerIdentity || providerIdentity.provider_id !== stampedAccountId) {
      return { valid: false, reason: "identity_mismatch", accountId: null };
    }
  } else if (
    validIdentities.length > 0 &&
    !validIdentities.some((id) => id?.provider_id === stampedAccountId)
  ) {
    return { valid: false, reason: "identity_mismatch", accountId: null };
  }

  const verifiedAtRaw = user.app_metadata?.verified_at;
  const verifiedAtMs = typeof verifiedAtRaw === "string" ? Date.parse(verifiedAtRaw) : NaN;
  const maxAgeMs = Math.max(1, maxAgeDays) * 86_400_000;

  if (!Number.isFinite(verifiedAtMs) || nowMs - verifiedAtMs > maxAgeMs) {
    return { valid: false, reason: "stamp_expired", accountId: stampedAccountId };
  }

  return { valid: true, reason: null, accountId: stampedAccountId };
}

export function escapeWebhookInline(value: unknown): string {
  return String(value ?? "")
    .replace(/`/g, "'")
    .replace(/@/g, "@\u200B")
    .replace(/[\r\n]+/g, " ")
    .slice(0, 256);
}

export async function sendSecurityAlert(
  webhookUrl: string | null,
  embed: Record<string, unknown>,
  fetchFn?: FetchLike,
): Promise<void> {
  if (!webhookUrl) return;
  const doFetch: FetchLike = fetchFn ?? ((input, init) => fetch(input, init));
  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), 4000);
  try {
    await doFetch(webhookUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ embeds: [embed] }),
      signal: controller.signal,
    });
  } catch {
    // Alerting errors must never disrupt security verdicts.
  } finally {
    clearTimeout(timeoutId);
  }
}
