export interface EdgeSecurityConfig {
  allowedOrigins: string[];
  attestationSecret: string;
  receiptSecret: string;
  expectedIpFamily: "v4" | "v6" | null;
  proxyCheckTokens: string[];
  ipReputationFailOpen: boolean;
  stampMaxAgeDays: number;
  ipGraphMaxAccounts: number;
  ipGraphWindowDays: number;
  dailyUserLimit: number;
  dailyIpLimit: number;
  anomalyBanMultiplier: number;
  anomalyBanHours: number;
  requiredOAuthProvider: string | null;
  requiredGuildId: string | null;
  securityWebhookUrl: string | null;
}

export function parseAllowedOrigins(raw: string | undefined): string[] {
  if (!raw) return [];
  return raw
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0 && entry !== "*");
}

export function parsePositiveInt(
  raw: string | undefined,
  fallback: number,
  min = 1,
): number {
  const parsed = Number(raw);
  if (!Number.isFinite(parsed) || parsed < min) {
    return fallback;
  }
  return Math.floor(parsed);
}

export function parseTokenPool(env: Record<string, string | undefined>): string[] {
  return [
    env.PROXY_CHECK,
    env.PROXY_CHECK_2,
    env.PROXY_CHECK_3,
    env.PROXY_CHECK_4,
    env.PROXY_CHECK_5,
  ].filter((t): t is string => typeof t === "string" && t.trim().length > 0);
}

export function buildEdgeConfig(
  env: Record<string, string | undefined>,
): EdgeSecurityConfig {
  const familyRaw = env.EXPECTED_IP_FAMILY?.trim().toLowerCase();
  const expectedIpFamily =
    familyRaw === "v4" || familyRaw === "v6" ? familyRaw : null;

  const provider = env.REQUIRED_OAUTH_PROVIDER?.trim() || null;
  const guildId = env.REQUIRED_GUILD_ID?.trim() || null;
  const webhookUrl = env.SECURITY_WEBHOOK_URL?.trim() || null;

  return {
    allowedOrigins: parseAllowedOrigins(env.ALLOWED_ORIGINS),
    attestationSecret: env.ATTESTATION_HMAC_SECRET?.trim() ?? "",
    receiptSecret: env.RECEIPT_HMAC_SECRET?.trim() ?? "",
    expectedIpFamily,
    proxyCheckTokens: parseTokenPool(env),
    ipReputationFailOpen: env.IP_REPUTATION_FAIL_OPEN === "true",
    stampMaxAgeDays: parsePositiveInt(env.STAMP_MAX_AGE_DAYS, 7, 1),
    ipGraphMaxAccounts: parsePositiveInt(env.IP_GRAPH_MAX_ACCOUNTS, 3, 1),
    ipGraphWindowDays: parsePositiveInt(env.IP_GRAPH_WINDOW_DAYS, 30, 1),
    dailyUserLimit: parsePositiveInt(env.DAILY_USER_LIMIT, 30, 1),
    dailyIpLimit: parsePositiveInt(env.DAILY_IP_LIMIT, 30, 1),
    anomalyBanMultiplier: parsePositiveInt(env.ANOMALY_BAN_MULTIPLIER, 2, 2),
    anomalyBanHours: parsePositiveInt(env.ANOMALY_BAN_HOURS, 24, 1),
    requiredOAuthProvider: provider,
    requiredGuildId: guildId,
    securityWebhookUrl: webhookUrl,
  };
}
