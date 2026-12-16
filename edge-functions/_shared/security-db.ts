import { isIpv4, isValidVisitorId, normalizeIp } from "./ip.ts";
import type { BanVerdict, DbClientLike, SecurityEventInput } from "./types.ts";

export interface AtomicRateLimitResult {
  allowed: boolean;
  retryAfterSeconds: number;
  currentCount: number;
}

export async function enforceAtomicRateLimit(
  client: DbClientLike,
  identifier: string,
  windowSeconds: number,
  maxRequests: number,
  cooldownMs = 0,
): Promise<AtomicRateLimitResult> {
  const { data, error } = await client.rpc<Record<string, unknown>>(
    "enforce_rate_limit_atomic",
    {
      p_identifier: identifier,
      p_window_seconds: windowSeconds,
      p_max_requests: maxRequests,
      p_cooldown_ms: cooldownMs,
    },
  );

  if (error || !data || typeof data !== "object") {
    throw new Error("rate_limit_unavailable");
  }

  const retryRaw = Number(data.retry_after ?? 1);
  const countRaw = Number(data.current_count ?? 0);

  return {
    allowed: data.allowed === true,
    retryAfterSeconds: Number.isFinite(retryRaw) && retryRaw > 0 ? retryRaw : 1,
    currentCount: Number.isFinite(countRaw) && countRaw >= 0 ? countRaw : 0,
  };
}

export async function rateLimitSafe(
  client: DbClientLike,
  identifier: string,
  windowSeconds: number,
  maxRequests: number,
  cooldownMs = 0,
): Promise<{ allowed: boolean; retryAfterSeconds: number; available: boolean }> {
  try {
    const res = await enforceAtomicRateLimit(
      client,
      identifier,
      windowSeconds,
      maxRequests,
      cooldownMs,
    );
    return {
      allowed: res.allowed,
      retryAfterSeconds: res.retryAfterSeconds,
      available: true,
    };
  } catch {
    return { allowed: false, retryAfterSeconds: 1, available: false };
  }
}

export async function checkIpBanned(
  client: DbClientLike,
  ipAddress: string,
): Promise<BanVerdict> {
  if (!ipAddress) {
    return { banned: false, reason: null, available: false };
  }

  try {
    const { data, error } = await client.rpc<Record<string, unknown>>("is_ip_banned", {
      p_ip_address: ipAddress,
    });

    if (error || !data || typeof data !== "object") {
      return { banned: false, reason: null, available: false };
    }

    return {
      banned: data.banned === true,
      reason: typeof data.reason === "string" ? data.reason : null,
      expiresAt: typeof data.expires_at === "string" ? data.expires_at : null,
      available: true,
    };
  } catch {
    return { banned: false, reason: null, available: false };
  }
}

export async function checkAccountBanned(
  client: DbClientLike,
  accountId: string,
): Promise<BanVerdict> {
  if (!accountId) {
    return { banned: false, reason: null, available: false };
  }

  try {
    const { data, error } = await client.rpc<Record<string, unknown>>("is_account_banned", {
      p_account_id: accountId,
    });

    if (error || !data || typeof data !== "object") {
      return { banned: false, reason: null, available: false };
    }

    return {
      banned: data.banned === true,
      reason: typeof data.reason === "string" ? data.reason : null,
      available: true,
    };
  } catch {
    return { banned: false, reason: null, available: false };
  }
}

export async function checkDeviceBanned(
  client: DbClientLike,
  visitorId: string,
): Promise<BanVerdict> {
  if (!isValidVisitorId(visitorId)) {
    return { banned: false, reason: null, available: false };
  }

  try {
    const { data, error } = await client
      .from("banned_devices")
      .select("reason")
      .eq("visitor_id", visitorId)
      .maybeSingle();

    if (error) {
      return { banned: false, reason: null, available: false };
    }

    if (data && typeof data === "object") {
      const row = data as Record<string, unknown>;
      return {
        banned: true,
        reason: typeof row.reason === "string" ? row.reason : null,
        available: true,
      };
    }

    return { banned: false, reason: null, available: true };
  } catch {
    return { banned: false, reason: null, available: false };
  }
}

export type LinkedLookup = { column: "user_id" | "account_id"; value: string };

/**
 * Fetches deduplicated linked `visitor_id`s across user_id and/or account_id lookups,
 * ordered deterministically newest-first by `linked_at`.
 * Fails closed (`available: false`) on any query error.
 */
export async function fetchLinkedVisitorIds(
  client: DbClientLike,
  lookups: LinkedLookup | LinkedLookup[],
): Promise<{ visitorIds: string[]; available: boolean }> {
  const validLookups = (Array.isArray(lookups) ? lookups : [lookups]).filter((l) =>
    Boolean(l.value),
  );
  if (validLookups.length === 0) {
    return { visitorIds: [], available: false };
  }

  try {
    const results = await Promise.all(
      validLookups.map((l) =>
        client
          .from("user_fingerprints")
          .select("visitor_id, linked_at")
          .eq(l.column, l.value)
          .not("visitor_id", "is", null)
          .order("linked_at", { ascending: false }),
      ),
    );

    const combined: Array<{ visitorId: string; linkedAt: string }> = [];
    for (const res of results) {
      if (res.error) {
        return { visitorIds: [], available: false };
      }
      const rows = Array.isArray(res.data)
        ? (res.data as Array<{ visitor_id?: string | null; linked_at?: string | null }>)
        : [];
      for (const r of rows) {
        if (r.visitor_id) {
          combined.push({
            visitorId: r.visitor_id,
            linkedAt: typeof r.linked_at === "string" ? r.linked_at : "",
          });
        }
      }
    }

    combined.sort((a, b) => b.linkedAt.localeCompare(a.linkedAt));
    const visitorIdSet = new Set<string>();
    for (const item of combined) {
      visitorIdSet.add(item.visitorId);
    }

    return { visitorIds: Array.from(visitorIdSet), available: true };
  } catch {
    return { visitorIds: [], available: false };
  }
}

/**
 * Checks ALL devices linked to a user/account (no `.limit(1)` blind spot) so
 * suppressing `visitor_id` cannot conceal a secondary banned device.
 */
export async function checkAnyLinkedDeviceBanned(
  client: DbClientLike,
  lookup: LinkedLookup | LinkedLookup[],
): Promise<BanVerdict> {
  const linked = await fetchLinkedVisitorIds(client, lookup);
  if (!linked.available) {
    return { banned: false, reason: null, available: false };
  }
  if (linked.visitorIds.length === 0) {
    return { banned: false, reason: null, available: true };
  }

  try {
    const { data: bans, error: bansError } = await client
      .from("banned_devices")
      .select("visitor_id, reason")
      .in("visitor_id", linked.visitorIds)
      .limit(1);

    if (bansError) {
      return { banned: false, reason: null, available: false };
    }

    const banRows = Array.isArray(bans) ? (bans as Array<{ reason?: string | null }>) : [];
    if (banRows.length > 0) {
      return {
        banned: true,
        reason: typeof banRows[0]?.reason === "string" ? banRows[0].reason : null,
        available: true,
      };
    }

    return { banned: false, reason: null, available: true };
  } catch {
    return { banned: false, reason: null, available: false };
  }
}

/**
 * Checks risk_score across ALL devices linked to user_id / account_id when
 * `visitor_id` is omitted, preventing attackers from dropping `visitor_id`
 * to evade `device_fingerprints.risk_score >= riskThreshold`.
 */
export async function checkAnyLinkedDeviceSuspicious(
  client: DbClientLike,
  lookups: LinkedLookup | LinkedLookup[],
  riskThreshold = 50,
): Promise<DeviceIdentityGraphResult & { linkedDeviceCount: number }> {
  const linked = await fetchLinkedVisitorIds(client, lookups);
  if (!linked.available) {
    return {
      suspicious: false,
      reason: null,
      linkedAccountIds: [],
      available: false,
      linkedDeviceCount: 0,
    };
  }
  if (linked.visitorIds.length === 0) {
    return {
      suspicious: false,
      reason: null,
      linkedAccountIds: [],
      available: true,
      linkedDeviceCount: 0,
    };
  }

  try {
    const { data, error } = await client
      .from("device_fingerprints")
      .select("visitor_id, risk_score")
      .in("visitor_id", linked.visitorIds);

    if (error) {
      return {
        suspicious: false,
        reason: null,
        linkedAccountIds: [],
        available: false,
        linkedDeviceCount: linked.visitorIds.length,
      };
    }

    const rows = Array.isArray(data)
      ? (data as Array<{ visitor_id?: string | null; risk_score?: number | null }>)
      : [];
    let maxScore = 0;
    for (const row of rows) {
      if (typeof row.risk_score === "number" && row.risk_score > maxScore) {
        maxScore = row.risk_score;
      }
    }

    if (maxScore >= riskThreshold) {
      return {
        suspicious: true,
        reason: `Elevated linked device risk score (${maxScore})`,
        linkedAccountIds: [],
        available: true,
        linkedDeviceCount: linked.visitorIds.length,
      };
    }

    return {
      suspicious: false,
      reason: null,
      linkedAccountIds: [],
      available: true,
      linkedDeviceCount: linked.visitorIds.length,
    };
  } catch {
    return {
      suspicious: false,
      reason: null,
      linkedAccountIds: [],
      available: false,
      linkedDeviceCount: linked.visitorIds.length,
    };
  }
}

export async function penalizeOwnedOrLinkedDevice(
  client: DbClientLike,
  params: {
    visitorId: string | null | undefined;
    accountId: string;
    linkedLookups: LinkedLookup | LinkedLookup[];
    delta: number;
    maxScore?: number;
    knownLinkedAccountIds?: string[];
  },
): Promise<void> {
  if (params.delta <= 0) return;

  const visitorId = params.visitorId;
  if (!visitorId || !isValidVisitorId(visitorId)) {
    await incrementLinkedDevicesRiskScore(
      client,
      params.linkedLookups,
      params.delta,
      params.maxScore ?? 100,
    );
    return;
  }

  let linkedAccountIds = params.knownLinkedAccountIds;
  if (linkedAccountIds === undefined) {
    try {
      const { data, error } = await client
        .from("user_fingerprints")
        .select("account_id")
        .eq("visitor_id", visitorId);

      if (error) {
        // Fail safe on lookup error: never increment an unverified visitor_id.
        await incrementLinkedDevicesRiskScore(
          client,
          params.linkedLookups,
          params.delta,
          params.maxScore ?? 100,
        );
        return;
      }

      const rows = Array.isArray(data)
        ? (data as Array<{ account_id?: string | null }>)
        : [];
      linkedAccountIds = Array.from(
        new Set(rows.map((r) => r.account_id).filter((v): v is string => Boolean(v))),
      );
    } catch {
      await incrementLinkedDevicesRiskScore(
        client,
        params.linkedLookups,
        params.delta,
        params.maxScore ?? 100,
      );
      return;
    }
  }

  // Never poison another user's linked visitor_id when an attacker replays it.
  if (linkedAccountIds.length > 0 && !linkedAccountIds.includes(params.accountId)) {
    await incrementLinkedDevicesRiskScore(
      client,
      params.linkedLookups,
      params.delta,
      params.maxScore ?? 100,
    );
    return;
  }

  await incrementDeviceRiskScore(client, visitorId, params.delta, params.maxScore ?? 100);
}

export async function incrementLinkedDevicesRiskScore(
  client: DbClientLike,
  lookups: LinkedLookup | LinkedLookup[],
  delta: number,
  maxScore = 100,
): Promise<void> {
  if (delta <= 0) return;
  const linked = await fetchLinkedVisitorIds(client, lookups);
  if (!linked.available || linked.visitorIds.length === 0) return;
  await Promise.all(
    linked.visitorIds.slice(0, 10).map((vid) => incrementDeviceRiskScore(client, vid, delta, maxScore)),
  );
}

export async function incrementDeviceRiskScore(
  client: DbClientLike,
  visitorId: string | null | undefined,
  delta: number,
  maxScore = 100,
): Promise<number | null> {
  if (!isValidVisitorId(visitorId) || delta <= 0) return null;

  try {
    const { data, error } = await client.rpc<Record<string, unknown>>(
      "increment_device_risk_score",
      {
        p_visitor_id: visitorId,
        p_delta: delta,
        p_max_score: maxScore,
      },
    );

    if (error || !data || typeof data !== "object") return null;
    const score = Number(data.risk_score);
    return Number.isFinite(score) ? score : null;
  } catch {
    return null;
  }
}

/**
 * Scans recent `user_fingerprints` rows for this account (newest first) to
 * find the most recently server-observed sibling IP in the opposite address family.
 */
export async function resolveStoredSiblingIp(
  client: DbClientLike,
  accountId: string,
  currentIp: string,
): Promise<string | null> {
  try {
    const { data, error } = await client
      .from("user_fingerprints")
      .select("ipv4_address, ipv6_address, linked_at")
      .eq("account_id", accountId)
      .order("linked_at", { ascending: false })
      .limit(20);

    if (error || !Array.isArray(data)) {
      return null;
    }

    const currentIsV4 = isIpv4(normalizeIp(currentIp));
    for (const row of data as Array<{ ipv4_address?: string | null; ipv6_address?: string | null }>) {
      if (currentIsV4 && row.ipv6_address) {
        return normalizeIp(row.ipv6_address);
      }
      if (!currentIsV4 && row.ipv4_address) {
        return normalizeIp(row.ipv4_address);
      }
    }

    return null;
  } catch {
    return null;
  }
}

export interface DeviceIdentityGraphResult {
  suspicious: boolean;
  reason: string | null;
  linkedAccountIds: string[];
  available: boolean;
}

export async function checkDeviceIdentityGraph(
  client: DbClientLike,
  visitorId: string,
  currentAccountId: string,
  riskThreshold = 50,
): Promise<DeviceIdentityGraphResult> {
  if (!isValidVisitorId(visitorId) || !currentAccountId) {
    return { suspicious: false, reason: null, linkedAccountIds: [], available: false };
  }

  try {
    const [deviceResult, linksResult] = await Promise.all([
      client
        .from("device_fingerprints")
        .select("risk_score")
        .eq("visitor_id", visitorId)
        .maybeSingle(),
      client
        .from("user_fingerprints")
        .select("account_id")
        .eq("visitor_id", visitorId),
    ]);

    if (deviceResult.error || linksResult.error) {
      return { suspicious: false, reason: null, linkedAccountIds: [], available: false };
    }

    const rows = Array.isArray(linksResult.data)
      ? (linksResult.data as Array<{ account_id?: string | null }>)
      : [];
    const linkedAccountIds = Array.from(
      new Set(rows.map((r) => r.account_id).filter((v): v is string => Boolean(v))),
    );

    const deviceData = deviceResult.data as { risk_score?: number } | null;
    if (deviceData && typeof deviceData.risk_score === "number" && deviceData.risk_score >= riskThreshold) {
      return {
        suspicious: true,
        reason: `Elevated device risk score (${deviceData.risk_score})`,
        linkedAccountIds,
        available: true,
      };
    }

    if (linkedAccountIds.length > 0 && !linkedAccountIds.includes(currentAccountId)) {
      return {
        suspicious: true,
        reason: "Multi-account detected: device already bound to another account.",
        linkedAccountIds,
        available: true,
      };
    }

    return {
      suspicious: false,
      reason: null,
      linkedAccountIds,
      available: true,
    };
  } catch {
    return { suspicious: false, reason: null, linkedAccountIds: [], available: false };
  }
}

export async function checkIpAccountGraph(
  client: DbClientLike,
  ipAddress: string,
  currentAccountId: string,
  windowDays: number,
  maxAccounts: number,
): Promise<{ suspicious: boolean; reason: string | null; linkedAccountIds: string[] }> {
  try {
    const { data, error } = await client.rpc<Record<string, unknown>>(
      "check_ip_account_graph",
      {
        p_ip_address: ipAddress,
        p_account_id: currentAccountId,
        p_window_days: windowDays,
        p_max_accounts: maxAccounts,
      },
    );

    if (error || !data || typeof data !== "object") {
      // Heuristic check: fails open deliberately on transient DB failure, while
      // deterministic ban checks fail closed.
      return { suspicious: false, reason: null, linkedAccountIds: [] };
    }

    const linkedAccountIds = Array.isArray(data.linked_account_ids)
      ? (data.linked_account_ids as string[])
      : [];
    const accountCount = Number(data.account_count ?? 0);

    if (data.suspicious === true) {
      return {
        suspicious: true,
        reason: `Multi-account IP graph threshold exceeded: ${accountCount} accounts in ${windowDays}d (limit ${maxAccounts}).`,
        linkedAccountIds,
      };
    }

    return { suspicious: false, reason: null, linkedAccountIds };
  } catch {
    return { suspicious: false, reason: null, linkedAccountIds: [] };
  }
}

export interface LinkDeviceResult {
  allowed: boolean;
  reason: string | null;
  linkedAccountIds: string[];
}

export async function linkDeviceToAccount(
  client: DbClientLike,
  params: {
    userId: string;
    accountId: string;
    visitorId: string;
    ipv4Address: string | null;
    ipv6Address: string | null;
    claimedAltIp: string | null;
    nowIso?: string;
    riskThreshold?: number;
  },
): Promise<LinkDeviceResult> {
  const nowIso = params.nowIso ?? new Date().toISOString();

  const { data, error } = await client.rpc<Record<string, unknown>>(
    "link_device_to_account_atomic",
    {
      p_user_id: params.userId,
      p_account_id: params.accountId,
      p_visitor_id: params.visitorId,
      p_ipv4: params.ipv4Address,
      p_ipv6: params.ipv6Address,
      p_claimed_alt_ip: params.claimedAltIp,
      p_now: nowIso,
      p_risk_threshold: params.riskThreshold ?? 50,
    },
  );

  if (error || !data || typeof data !== "object") {
    throw new Error(
      `link_device_to_account_atomic failed: ${error?.message ?? "invalid response"}`,
    );
  }

  return {
    allowed: data.allowed === true,
    reason: typeof data.reason === "string" ? data.reason : null,
    linkedAccountIds: Array.isArray(data.linked_account_ids)
      ? (data.linked_account_ids as string[])
      : [],
  };
}

export async function logSecurityEvent(
  client: DbClientLike | null,
  input: SecurityEventInput,
): Promise<void> {
  if (!client) return;
  try {
    await client.rpc("log_security_event", {
      p_source: input.source,
      p_event_type: input.eventType,
      p_severity: input.severity ?? "deny",
      p_ip_address: input.ip ?? null,
      p_visitor_id: input.visitorId ?? null,
      p_account_id: input.accountId ?? null,
      p_reason: input.reason ?? null,
      p_metadata: input.metadata ?? null,
    });
  } catch {
    // Audit log writes must never throw or break a security verdict.
  }
}
