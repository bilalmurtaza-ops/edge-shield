import { ipGroupKey, isValidVisitorId, normalizeIp } from "../../edge-functions/_shared/ip.ts";
import type {
  AuthUserLike,
  DbClientLike,
  DbError,
  DbFilterBuilder,
  DbResult,
  DbTableBuilder,
} from "../../edge-functions/_shared/types.ts";

export interface DeviceFingerprintRow {
  visitor_id: string;
  risk_score: number;
  risk_updated_at: string;
  last_seen: string;
  created_at: string;
}

export interface UserFingerprintRow {
  user_id: string;
  account_id: string;
  visitor_id: string;
  ipv4_address: string | null;
  ipv6_address: string | null;
  claimed_alt_ip: string | null;
  linked_at: string;
}

export interface BannedAccountRow {
  account_id: string;
  reason: string | null;
  banned_by: string | null;
  banned_at: string;
}

export interface BannedIpRow {
  ip_address: string;
  ip_key: string;
  reason: string;
  ban_type: "auto" | "manual";
  account_id: string | null;
  expires_at: string | null;
}

export interface BannedDeviceRow {
  visitor_id: string;
  reason: string | null;
  banned_by: string | null;
  banned_at: string;
}

export interface IpCacheRow {
  ip_key: string;
  is_vpn: boolean;
  proxy_type: string | null;
  provider: string | null;
  risk_score: number | null;
  last_checked: string;
}

export interface DailyAccountQuotaRow {
  account_id: string;
  limit_date: string;
  usage_count: number;
}

export interface DailyIpQuotaRow {
  ip_key: string;
  limit_date: string;
  usage_count: number;
}

export interface SecurityEventRow {
  id: number;
  occurred_at: string;
  source: string;
  event_type: string;
  severity: "info" | "warn" | "deny";
  ip_address: string | null;
  ip_key: string | null;
  visitor_id: string | null;
  account_id: string | null;
  reason: string | null;
  metadata: Record<string, unknown> | null;
}

interface RateLimitRow {
  identifier: string;
  windowStartMs: number;
  requestCount: number;
  lastSeenMs: number;
}

interface NonceRow {
  scopeId: string;
  nonce: string;
  createdAtMs: number;
}

export function sqlIpMatchKey(ip: string | null | undefined): string | null {
  if (!ip) return null;
  const trimmed = ip.trim();
  if (!trimmed) return null;
  const zoneFree = trimmed.includes("%") ? trimmed.split("%")[0] : trimmed;
  const normalized = normalizeIp(zoneFree);
  if (!normalized.includes(":")) return normalized;
  const key = ipGroupKey(normalized);
  return key === "0:0:0:0" ? normalized : key;
}

export class MockSecurityDb implements DbClientLike {
  public nowMs: number;
  public faultInjections = new Set<string>();

  public deviceFingerprints = new Map<string, DeviceFingerprintRow>();
  public userFingerprints: UserFingerprintRow[] = [];
  public bannedAccounts = new Map<string, BannedAccountRow>();
  public bannedIps = new Map<string, BannedIpRow>();
  public bannedDevices = new Map<string, BannedDeviceRow>();
  public ipCache = new Map<string, IpCacheRow>();
  public rateLimits = new Map<string, RateLimitRow>();
  public nonces = new Map<string, NonceRow>();
  public dailyAccountQuotas = new Map<string, DailyAccountQuotaRow>();
  public dailyIpQuotas = new Map<string, DailyIpQuotaRow>();
  public securityEvents: SecurityEventRow[] = [];

  private usersByToken = new Map<string, AuthUserLike>();
  private usersById = new Map<string, AuthUserLike>();
  private nextEventId = 1;

  constructor(initialNowMs = Date.now()) {
    this.nowMs = initialNowMs;
  }

  public registerUser(token: string, user: AuthUserLike): void {
    const cloned = structuredClone(user);
    this.usersByToken.set(token, cloned);
    this.usersById.set(cloned.id, cloned);
  }

  public getUserById(userId: string): AuthUserLike | undefined {
    return this.usersById.get(userId);
  }

  private todayDateString(): string {
    return new Date(this.nowMs).toISOString().slice(0, 10);
  }

  public auth = {
    getUser: async (
      token: string,
    ): Promise<{ data: { user: AuthUserLike | null }; error: DbError | null }> => {
      if (this.faultInjections.has("auth.getUser")) {
        return { data: { user: null }, error: { message: "auth_service_unavailable" } };
      }
      const user = this.usersByToken.get(token) ?? null;
      if (!user) {
        return { data: { user: null }, error: { message: "invalid_jwt" } };
      }
      return { data: { user: structuredClone(user) }, error: null };
    },
    admin: {
      updateUserById: async (
        userId: string,
        attributes: { app_metadata: Record<string, unknown> },
      ): Promise<{ error: DbError | null }> => {
        if (this.faultInjections.has("auth.admin.updateUserById")) {
          return { error: { message: "admin_update_failed" } };
        }
        const existing = this.usersById.get(userId);
        if (!existing) {
          return { error: { message: "user_not_found" } };
        }
        existing.app_metadata = structuredClone(attributes.app_metadata);
        for (const [tok, u] of this.usersByToken.entries()) {
          if (u.id === userId) {
            this.usersByToken.set(tok, existing);
          }
        }
        return { error: null };
      },
    },
  };

  public rpc<T = unknown>(
    fn: string,
    args: Record<string, unknown> = {},
  ): PromiseLike<DbResult<T>> {
    return this.executeRpc<T>(fn, args);
  }

  private async executeRpc<T>(
    fn: string,
    args: Record<string, unknown>,
  ): Promise<DbResult<T>> {
    if (this.faultInjections.has(fn)) {
      return { data: null, error: { message: `Injected fault on RPC ${fn}` } };
    }

    switch (fn) {
      case "enforce_rate_limit_atomic": {
        const identifier = String(args.p_identifier ?? "");
        const windowSeconds = Number(args.p_window_seconds ?? 60);
        const maxRequests = Number(args.p_max_requests ?? 10);
        const cooldownMs = Number(args.p_cooldown_ms ?? 0);

        if (!identifier.trim() || windowSeconds <= 0 || maxRequests <= 0) {
          return {
            data: { allowed: false, retry_after: 1, current_count: 0 } as T,
            error: null,
          };
        }

        const existing = this.rateLimits.get(identifier);
        if (!existing) {
          this.rateLimits.set(identifier, {
            identifier,
            windowStartMs: this.nowMs,
            requestCount: 1,
            lastSeenMs: this.nowMs,
          });
          return {
            data: { allowed: true, retry_after: 0, current_count: 1 } as T,
            error: null,
          };
        }

        if (cooldownMs > 0 && this.nowMs - existing.lastSeenMs < cooldownMs) {
          const retryAfter = Math.max(
            1,
            Math.ceil((cooldownMs - (this.nowMs - existing.lastSeenMs)) / 1000),
          );
          return {
            data: {
              allowed: false,
              retry_after: retryAfter,
              current_count: existing.requestCount,
            } as T,
            error: null,
          };
        }

        if ((this.nowMs - existing.windowStartMs) / 1000 >= windowSeconds) {
          this.rateLimits.set(identifier, {
            identifier,
            windowStartMs: this.nowMs,
            requestCount: 1,
            lastSeenMs: this.nowMs,
          });
          return {
            data: { allowed: true, retry_after: 0, current_count: 1 } as T,
            error: null,
          };
        }

        if (existing.requestCount >= maxRequests) {
          const elapsedSec = (this.nowMs - existing.windowStartMs) / 1000;
          const retryAfter = Math.max(1, Math.ceil(windowSeconds - elapsedSec));
          return {
            data: {
              allowed: false,
              retry_after: retryAfter,
              current_count: existing.requestCount,
            } as T,
            error: null,
          };
        }

        existing.requestCount += 1;
        existing.lastSeenMs = this.nowMs;
        return {
          data: {
            allowed: true,
            retry_after: 0,
            current_count: existing.requestCount,
          } as T,
          error: null,
        };
      }

      case "register_nonce_once": {
        const scopeId = String(args.p_scope_id ?? "");
        const nonce = String(args.p_nonce ?? "");
        const ttlMinutes = Math.max(1, Number(args.p_ttl_minutes ?? 10));
        if (!scopeId.trim() || !/^[A-Za-z0-9._-]{16,128}$/.test(nonce)) {
          return { data: false as T, error: null };
        }
        const cutoff = this.nowMs - ttlMinutes * 2 * 60_000;
        for (const [k, row] of this.nonces.entries()) {
          if (row.createdAtMs < cutoff) this.nonces.delete(k);
        }
        const key = `${scopeId}|${nonce}`;
        if (this.nonces.has(key)) {
          return { data: false as T, error: null };
        }
        this.nonces.set(key, { scopeId, nonce, createdAtMs: this.nowMs });
        return { data: true as T, error: null };
      }

      case "is_ip_banned": {
        const ip = typeof args.p_ip_address === "string" ? args.p_ip_address : "";
        const key = sqlIpMatchKey(ip);
        if (!key) {
          return {
            data: { banned: false, reason: null, expires_at: null } as T,
            error: null,
          };
        }

        const sortBans = (a: BannedIpRow, b: BannedIpRow) => {
          if (a.expires_at === null && b.expires_at !== null) return -1;
          if (a.expires_at !== null && b.expires_at === null) return 1;
          if (a.expires_at && b.expires_at) {
            return Date.parse(b.expires_at) - Date.parse(a.expires_at);
          }
          return 0;
        };

        const directMatches = Array.from(this.bannedIps.values())
          .filter((ban) => {
            const active = ban.expires_at === null || Date.parse(ban.expires_at) > this.nowMs;
            return active && ban.ip_key === key;
          })
          .sort(sortBans);

        if (directMatches.length > 0) {
          const ban = directMatches[0];
          return {
            data: { banned: true, reason: ban.reason, expires_at: ban.expires_at } as T,
            error: null,
          };
        }

        // Cross-IP cascade via server-observed ipv4_address / ipv6_address ONLY
        const matchingAccounts = new Set<string>();
        for (const uf of this.userFingerprints) {
          if (sqlIpMatchKey(uf.ipv4_address) === key || sqlIpMatchKey(uf.ipv6_address) === key) {
            matchingAccounts.add(uf.account_id);
          }
        }

        const cascadeMatches = Array.from(this.bannedIps.values())
          .filter((ban) => {
            const active = ban.expires_at === null || Date.parse(ban.expires_at) > this.nowMs;
            return active && Boolean(ban.account_id) && matchingAccounts.has(ban.account_id!);
          })
          .sort(sortBans);

        if (cascadeMatches.length > 0) {
          const ban = cascadeMatches[0];
          return {
            data: { banned: true, reason: ban.reason, expires_at: ban.expires_at } as T,
            error: null,
          };
        }

        for (const acctId of matchingAccounts) {
          const acctBan = this.bannedAccounts.get(acctId);
          if (acctBan) {
            return {
              data: { banned: true, reason: acctBan.reason, expires_at: null } as T,
              error: null,
            };
          }
        }

        return {
          data: { banned: false, reason: null, expires_at: null } as T,
          error: null,
        };
      }

      case "is_account_banned": {
        const accountId = typeof args.p_account_id === "string" ? args.p_account_id : "";
        const ban = this.bannedAccounts.get(accountId);
        if (ban) {
          return { data: { banned: true, reason: ban.reason } as T, error: null };
        }
        return { data: { banned: false, reason: null } as T, error: null };
      }

      case "ban_ip": {
        const ip = String(args.p_ip_address ?? "");
        const reason = String(args.p_reason ?? "Policy violation");
        const banType: "auto" | "manual" = args.p_ban_type === "manual" ? "manual" : "auto";
        const accountId = typeof args.p_account_id === "string" ? args.p_account_id : null;
        const durationHours =
          typeof args.p_duration_hours === "number" ? args.p_duration_hours : null;
        const expiresAt =
          durationHours === null
            ? null
            : new Date(this.nowMs + Math.max(1, durationHours) * 3600_000).toISOString();

        const key = sqlIpMatchKey(ip);
        if (!key) {
          return { data: { success: false, error: "invalid_ip" } as T, error: null };
        }

        const upsertBan = (targetIp: string, targetKey: string, targetAcct: string | null) => {
          const prev = this.bannedIps.get(targetKey);
          const prevActive =
            prev !== undefined &&
            (prev.expires_at === null || Date.parse(prev.expires_at) > this.nowMs);
          if (!prev || !prevActive) {
            this.bannedIps.set(targetKey, {
              ip_address: targetIp,
              ip_key: targetKey,
              reason,
              ban_type: banType,
              account_id: targetAcct,
              expires_at: expiresAt,
            });
            return;
          }
          const keepManual = prev.ban_type === "manual" && banType !== "manual";
          const mergedExpiresAt =
            prev.expires_at === null || expiresAt === null
              ? null
              : Date.parse(prev.expires_at) >= Date.parse(expiresAt)
              ? prev.expires_at
              : expiresAt;
          this.bannedIps.set(targetKey, {
            ip_address: keepManual ? prev.ip_address : targetIp,
            ip_key: targetKey,
            reason: keepManual ? prev.reason : reason,
            ban_type: prev.ban_type === "manual" ? "manual" : banType,
            account_id: prev.account_id ?? targetAcct,
            expires_at: mergedExpiresAt,
          });
        };

        upsertBan(ip, key, accountId);

        let bannedIpsCount = 1;
        let bannedVisitorsCount = 0;

        if (accountId && accountId.trim() !== "") {
          const seenKeys = new Set<string>([key]);
          for (const uf of this.userFingerprints) {
            if (uf.account_id !== accountId) continue;
            for (const candidate of [uf.ipv4_address, uf.ipv6_address]) {
              if (!candidate) continue;
              const k = sqlIpMatchKey(candidate);
              if (k && !seenKeys.has(k)) {
                seenKeys.add(k);
                upsertBan(candidate, k, accountId);
                bannedIpsCount += 1;
              }
            }
          }

          if (expiresAt === null) {
            for (const uf of this.userFingerprints) {
              if (uf.account_id !== accountId) continue;
              if (!this.bannedDevices.has(uf.visitor_id)) {
                this.bannedDevices.set(uf.visitor_id, {
                  visitor_id: uf.visitor_id,
                  reason,
                  banned_by: `ban_ip:${accountId}`,
                  banned_at: new Date(this.nowMs).toISOString(),
                });
                bannedVisitorsCount += 1;
              }
            }
            if (!this.bannedAccounts.has(accountId)) {
              this.bannedAccounts.set(accountId, {
                account_id: accountId,
                reason,
                banned_by: "ban_ip:auto",
                banned_at: new Date(this.nowMs).toISOString(),
              });
            }
          }
        }

        return {
          data: {
            success: true,
            banned_ips: bannedIpsCount,
            banned_visitors: bannedVisitorsCount,
          } as T,
          error: null,
        };
      }

      case "ban_account": {
        const accountId = typeof args.p_account_id === "string" ? args.p_account_id : "";
        const reason = typeof args.p_reason === "string" ? args.p_reason : "Policy violation";
        const bannedBy = typeof args.p_banned_by === "string" ? args.p_banned_by : null;
        if (!accountId.trim()) {
          return { data: { success: false, error: "account_id required" } as T, error: null };
        }

        const nowIso = new Date(this.nowMs).toISOString();
        this.bannedAccounts.set(accountId, {
          account_id: accountId,
          reason,
          banned_by: bannedBy,
          banned_at: nowIso,
        });

        let bannedIpsCount = 0;
        let bannedVisitorsCount = 0;
        const seenKeys = new Set<string>();
        const seenVisitors = new Set<string>();

        for (const uf of this.userFingerprints) {
          if (uf.account_id !== accountId) continue;
          for (const candidate of [uf.ipv4_address, uf.ipv6_address]) {
            if (!candidate) continue;
            const k = sqlIpMatchKey(candidate);
            if (k && !seenKeys.has(k)) {
              seenKeys.add(k);
              this.bannedIps.set(k, {
                ip_address: candidate,
                ip_key: k,
                reason,
                ban_type: "manual",
                account_id: accountId,
                expires_at: null,
              });
              bannedIpsCount += 1;
            }
          }
          if (uf.visitor_id && !seenVisitors.has(uf.visitor_id)) {
            seenVisitors.add(uf.visitor_id);
            this.bannedDevices.set(uf.visitor_id, {
              visitor_id: uf.visitor_id,
              reason,
              banned_by: bannedBy,
              banned_at: nowIso,
            });
            bannedVisitorsCount += 1;
          }
        }

        return {
          data: {
            success: true,
            banned_ips: bannedIpsCount,
            banned_visitors: bannedVisitorsCount,
          } as T,
          error: null,
        };
      }

      case "increment_device_risk_score": {
        const visitorId = typeof args.p_visitor_id === "string" ? args.p_visitor_id : "";
        if (!isValidVisitorId(visitorId)) {
          return { data: { updated: false, risk_score: 0 } as T, error: null };
        }
        const delta = Math.max(0, Number(args.p_delta ?? 0));
        const maxScore = Math.min(100, Math.max(1, Number(args.p_max_score ?? 100)));
        const nowIso = new Date(this.nowMs).toISOString();
        const existing = this.deviceFingerprints.get(visitorId);
        if (existing) {
          existing.risk_score = Math.min(maxScore, existing.risk_score + delta);
          existing.risk_updated_at = nowIso;
          existing.last_seen = nowIso;
          return {
            data: {
              updated: true,
              visitor_id: visitorId,
              risk_score: existing.risk_score,
            } as T,
            error: null,
          };
        }
        const createdScore = Math.min(maxScore, delta);
        this.deviceFingerprints.set(visitorId, {
          visitor_id: visitorId,
          risk_score: createdScore,
          risk_updated_at: nowIso,
          last_seen: nowIso,
          created_at: nowIso,
        });
        return {
          data: { updated: true, visitor_id: visitorId, risk_score: createdScore } as T,
          error: null,
        };
      }

      case "decay_device_risk_scores": {
        const decayAmount = Math.max(1, Number(args.p_decay_amount ?? 10));
        const quietHours = Math.max(1, Number(args.p_quiet_hours ?? 24));
        const cutoffMs = this.nowMs - quietHours * 3600_000;
        const nowIso = new Date(this.nowMs).toISOString();
        let updated = 0;
        for (const [vid, row] of this.deviceFingerprints.entries()) {
          if (
            row.risk_score > 0 &&
            Date.parse(row.risk_updated_at) < cutoffMs &&
            !this.bannedDevices.has(vid)
          ) {
            row.risk_score = Math.max(0, row.risk_score - decayAmount);
            row.risk_updated_at = nowIso;
            updated += 1;
          }
        }
        return { data: updated as T, error: null };
      }

      case "check_ip_account_graph": {
        const ip = typeof args.p_ip_address === "string" ? args.p_ip_address : "";
        const accountId = typeof args.p_account_id === "string" ? args.p_account_id : "";
        const windowDays = Math.max(1, Number(args.p_window_days ?? 30));
        const maxAccounts = Math.max(1, Number(args.p_max_accounts ?? 3));

        const key = sqlIpMatchKey(ip);
        if (!key || !accountId.trim()) {
          return {
            data: {
              suspicious: false,
              account_count: 0,
              self_already_linked: false,
              linked_account_ids: [],
            } as T,
            error: null,
          };
        }

        const cutoff = this.nowMs - windowDays * 86_400_000;
        const others = new Set<string>();
        let selfLinked = false;
        for (const uf of this.userFingerprints) {
          if (Date.parse(uf.linked_at) <= cutoff) continue;
          const matches =
            sqlIpMatchKey(uf.ipv4_address) === key || sqlIpMatchKey(uf.ipv6_address) === key;
          if (!matches) continue;
          if (uf.account_id === accountId) selfLinked = true;
          else others.add(uf.account_id);
        }

        const accountCount = others.size + 1;
        return {
          data: {
            suspicious: accountCount > maxAccounts,
            account_count: accountCount,
            self_already_linked: selfLinked,
            linked_account_ids: Array.from(others).slice(0, 10),
          } as T,
          error: null,
        };
      }

      case "read_daily_quota_counts": {
        const accountId = typeof args.p_account_id === "string" ? args.p_account_id : "";
        const ipv4 = typeof args.p_ipv4 === "string" ? args.p_ipv4 : null;
        const ipv6 = typeof args.p_ipv6 === "string" ? args.p_ipv6 : null;
        const userLimit = Math.max(1, Number(args.p_user_limit ?? 30));
        const ipLimit = Math.max(1, Number(args.p_ip_limit ?? 30));
        const today = this.todayDateString();

        const userCount = accountId.trim()
          ? (this.dailyAccountQuotas.get(`${accountId}|${today}`)?.usage_count ?? 0)
          : 0;

        const v4Key = sqlIpMatchKey(ipv4);
        const v6Key = sqlIpMatchKey(ipv6);
        const v4Count = v4Key ? (this.dailyIpQuotas.get(`${v4Key}|${today}`)?.usage_count ?? 0) : 0;
        const v6Count = v6Key ? (this.dailyIpQuotas.get(`${v6Key}|${today}`)?.usage_count ?? 0) : 0;
        const ipCount = Math.max(v4Count, v6Count);

        return {
          data: {
            user_count: userCount,
            ip_count: ipCount,
            max_count: Math.max(userCount, ipCount),
            user_limit: userLimit,
            ip_limit: ipLimit,
            allowed: userCount < userLimit && ipCount < ipLimit,
            remaining: Math.max(
              0,
              Math.min(userLimit - userCount, ipLimit - ipCount),
            ),
          } as T,
          error: null,
        };
      }

      case "consume_daily_quota_atomic": {
        const accountId = typeof args.p_account_id === "string" ? args.p_account_id : "";
        const ipv4 = typeof args.p_ipv4 === "string" ? args.p_ipv4 : null;
        const ipv6 = typeof args.p_ipv6 === "string" ? args.p_ipv6 : null;
        const userLimit = Math.max(1, Number(args.p_user_limit ?? 30));
        const ipLimit = Math.max(1, Number(args.p_ip_limit ?? 30));
        const v4Key = sqlIpMatchKey(ipv4);
        const v6Key = sqlIpMatchKey(ipv6);

        if (!accountId.trim() && !v4Key && !v6Key) {
          return {
            data: {
              allowed: false,
              user_count: 0,
              ip_count: 0,
              remaining: 0,
              user_limit: userLimit,
              ip_limit: ipLimit,
            } as T,
            error: null,
          };
        }

        const before = (await this.executeRpc<Record<string, unknown>>(
          "read_daily_quota_counts",
          {
            p_account_id: accountId,
            p_ipv4: ipv4,
            p_ipv6: ipv6,
            p_user_limit: userLimit,
            p_ip_limit: ipLimit,
          },
        )).data!;

        if (before.allowed !== true) {
          return {
            data: {
              allowed: false,
              user_count: Number(before.user_count ?? 0),
              ip_count: Number(before.ip_count ?? 0),
              remaining: Number(before.remaining ?? 0),
              user_limit: userLimit,
              ip_limit: ipLimit,
            } as T,
            error: null,
          };
        }

        const today = this.todayDateString();
        if (accountId.trim()) {
          const acctKey = `${accountId}|${today}`;
          const prevAcct = this.dailyAccountQuotas.get(acctKey);
          this.dailyAccountQuotas.set(acctKey, {
            account_id: accountId,
            limit_date: today,
            usage_count: (prevAcct?.usage_count ?? 0) + 1,
          });
        }

        const distinctIpKeys = Array.from(
          new Set([v4Key, v6Key].filter((k): k is string => Boolean(k))),
        );
        for (const ipKey of distinctIpKeys) {
          const mapKey = `${ipKey}|${today}`;
          const prevIp = this.dailyIpQuotas.get(mapKey);
          this.dailyIpQuotas.set(mapKey, {
            ip_key: ipKey,
            limit_date: today,
            usage_count: (prevIp?.usage_count ?? 0) + 1,
          });
        }

        const after = (await this.executeRpc<Record<string, unknown>>(
          "read_daily_quota_counts",
          {
            p_account_id: accountId,
            p_ipv4: ipv4,
            p_ipv6: ipv6,
            p_user_limit: userLimit,
            p_ip_limit: ipLimit,
          },
        )).data!;

        return {
          data: {
            allowed: true,
            user_count: Number(after.user_count ?? 1),
            ip_count: Number(after.ip_count ?? 1),
            remaining: Number(after.remaining ?? 0),
            user_limit: userLimit,
            ip_limit: ipLimit,
          } as T,
          error: null,
        };
      }

      case "log_security_event": {
        const source = String(args.p_source ?? "");
        const eventType = String(args.p_event_type ?? "");
        if (!source.trim() || !eventType.trim()) {
          return { data: false as T, error: null };
        }
        const ipAddr = typeof args.p_ip_address === "string" ? args.p_ip_address.slice(0, 45) : null;
        this.securityEvents.push({
          id: this.nextEventId++,
          occurred_at: new Date(this.nowMs).toISOString(),
          source: source.slice(0, 64),
          event_type: eventType.slice(0, 64),
          severity:
            args.p_severity === "info" || args.p_severity === "warn"
              ? args.p_severity
              : "deny",
          ip_address: ipAddr,
          ip_key: sqlIpMatchKey(ipAddr),
          visitor_id:
            typeof args.p_visitor_id === "string" ? args.p_visitor_id.slice(0, 64) : null,
          account_id:
            typeof args.p_account_id === "string" ? args.p_account_id.slice(0, 64) : null,
          reason: typeof args.p_reason === "string" ? args.p_reason.slice(0, 500) : null,
          metadata:
            args.p_metadata && typeof args.p_metadata === "object"
              ? (args.p_metadata as Record<string, unknown>)
              : null,
        });
        return { data: true as T, error: null };
      }

      case "link_device_to_account_atomic": {
        if (
          this.faultInjections.has("user_fingerprints.upsert") ||
          this.faultInjections.has("device_fingerprints.upsert")
        ) {
          return { data: null, error: { message: "Injected fault on user_fingerprints.upsert" } };
        }

        const userId = typeof args.p_user_id === "string" ? args.p_user_id : "";
        const accountId = typeof args.p_account_id === "string" ? args.p_account_id : "";
        const visitorId = typeof args.p_visitor_id === "string" ? args.p_visitor_id : "";
        const ipv4 = typeof args.p_ipv4 === "string" && args.p_ipv4.trim() ? args.p_ipv4 : null;
        const ipv6 = typeof args.p_ipv6 === "string" && args.p_ipv6.trim() ? args.p_ipv6 : null;
        const claimedAltIp =
          typeof args.p_claimed_alt_ip === "string" && args.p_claimed_alt_ip.trim()
            ? args.p_claimed_alt_ip
            : null;
        const nowIso =
          typeof args.p_now === "string" && args.p_now.trim()
            ? args.p_now
            : new Date(this.nowMs).toISOString();
        const threshold = Math.max(1, Number(args.p_risk_threshold ?? 50));

        if (!userId.trim() || !accountId.trim() || !visitorId.trim()) {
          return {
            data: {
              allowed: false,
              reason: "Invalid device link arguments.",
              linked_account_ids: [],
            } as T,
            error: null,
          };
        }

        const linkedAccounts = Array.from(
          new Set(
            this.userFingerprints
              .filter((r) => r.visitor_id === visitorId)
              .map((r) => r.account_id)
              .filter(Boolean),
          ),
        );

        const existingDevice = this.deviceFingerprints.get(visitorId);
        const riskScore = existingDevice?.risk_score ?? 0;
        if (riskScore >= threshold) {
          return {
            data: {
              allowed: false,
              reason: `Elevated device risk score (${riskScore})`,
              linked_account_ids: linkedAccounts,
            } as T,
            error: null,
          };
        }

        if (linkedAccounts.length > 0 && !linkedAccounts.includes(accountId)) {
          return {
            data: {
              allowed: false,
              reason: "Multi-account detected: device already bound to another account.",
              linked_account_ids: linkedAccounts,
            } as T,
            error: null,
          };
        }

        if (existingDevice) {
          existingDevice.last_seen = nowIso;
        } else {
          this.deviceFingerprints.set(visitorId, {
            visitor_id: visitorId,
            risk_score: 0,
            risk_updated_at: nowIso,
            last_seen: nowIso,
            created_at: nowIso,
          });
        }

        const existingLink = this.userFingerprints.find(
          (r) => r.user_id === userId && r.visitor_id === visitorId,
        );
        if (existingLink) {
          existingLink.account_id = accountId;
          if (ipv4) existingLink.ipv4_address = ipv4;
          if (ipv6) existingLink.ipv6_address = ipv6;
          if (claimedAltIp) existingLink.claimed_alt_ip = claimedAltIp;
          existingLink.linked_at = nowIso;
        } else {
          this.userFingerprints.push({
            user_id: userId,
            account_id: accountId,
            visitor_id: visitorId,
            ipv4_address: ipv4,
            ipv6_address: ipv6,
            claimed_alt_ip: claimedAltIp,
            linked_at: nowIso,
          });
        }

        return {
          data: {
            allowed: true,
            reason: null,
            linked_account_ids: [accountId],
          } as T,
          error: null,
        };
      }

      default:
        return { data: null, error: { message: `Unknown RPC: ${fn}` } };
    }
  }

  public from(table: string): DbTableBuilder {
    return {
      select: (_columns: string) => this.buildFilter(table),
      upsert: (values: Record<string, unknown>, _options?: { onConflict?: string }) =>
        this.executeUpsert(table, values),
    };
  }

  private async executeUpsert(
    table: string,
    values: Record<string, unknown>,
  ): Promise<DbResult<unknown>> {
    if (this.faultInjections.has(`${table}.upsert`)) {
      return { data: null, error: { message: `Injected fault on ${table}.upsert` } };
    }

    if (table === "ip_cache") {
      const ipKey = String(values.ip_key ?? "");
      this.ipCache.set(ipKey, {
        ip_key: ipKey,
        is_vpn: Boolean(values.is_vpn),
        proxy_type: typeof values.proxy_type === "string" ? values.proxy_type : null,
        provider: typeof values.provider === "string" ? values.provider : null,
        risk_score: typeof values.risk_score === "number" ? values.risk_score : null,
        last_checked: String(values.last_checked ?? new Date(this.nowMs).toISOString()),
      });
      return { data: null, error: null };
    }

    if (table === "device_fingerprints") {
      const visitorId = String(values.visitor_id ?? "");
      const existing = this.deviceFingerprints.get(visitorId);
      const nowIso = String(values.last_seen ?? new Date(this.nowMs).toISOString());
      if (existing) {
        existing.last_seen = nowIso;
      } else {
        this.deviceFingerprints.set(visitorId, {
          visitor_id: visitorId,
          risk_score: typeof values.risk_score === "number" ? values.risk_score : 0,
          risk_updated_at: nowIso,
          last_seen: nowIso,
          created_at: nowIso,
        });
      }
      return { data: null, error: null };
    }

    if (table === "user_fingerprints") {
      const userId = String(values.user_id ?? "");
      const accountId = String(values.account_id ?? "");
      const visitorId = String(values.visitor_id ?? "");
      const existing = this.userFingerprints.find(
        (r) => r.user_id === userId && r.visitor_id === visitorId,
      );
      if (existing) {
        existing.account_id = accountId;
        if (typeof values.ipv4_address === "string") existing.ipv4_address = values.ipv4_address;
        if (typeof values.ipv6_address === "string") existing.ipv6_address = values.ipv6_address;
        if (typeof values.claimed_alt_ip === "string") {
          existing.claimed_alt_ip = values.claimed_alt_ip;
        }
        existing.linked_at = String(values.linked_at ?? new Date(this.nowMs).toISOString());
      } else {
        this.userFingerprints.push({
          user_id: userId,
          account_id: accountId,
          visitor_id: visitorId,
          ipv4_address: typeof values.ipv4_address === "string" ? values.ipv4_address : null,
          ipv6_address: typeof values.ipv6_address === "string" ? values.ipv6_address : null,
          claimed_alt_ip:
            typeof values.claimed_alt_ip === "string" ? values.claimed_alt_ip : null,
          linked_at: String(values.linked_at ?? new Date(this.nowMs).toISOString()),
        });
      }
      return { data: null, error: null };
    }

    return { data: null, error: { message: `Unsupported upsert table ${table}` } };
  }

  private buildFilter(table: string): DbFilterBuilder<unknown> {
    const eqFilters: Array<{ col: string; val: unknown }> = [];
    const inFilters: Array<{ col: string; vals: unknown[] }> = [];
    const notNullCols: string[] = [];
    let orderSpec: { col: string; ascending: boolean } | null = null;
    let limitCount: number | null = null;

    const runQuery = async (single: boolean): Promise<DbResult<unknown>> => {
      if (this.faultInjections.has(`${table}.select`) || this.faultInjections.has(table)) {
        return { data: null, error: { message: `Injected fault on ${table}.select` } };
      }

      let rows: Array<Record<string, unknown>> = [];
      if (table === "ip_cache") {
        rows = Array.from(this.ipCache.values()).map((r) => ({ ...r }));
      } else if (table === "device_fingerprints") {
        rows = Array.from(this.deviceFingerprints.values()).map((r) => ({ ...r }));
      } else if (table === "user_fingerprints") {
        rows = this.userFingerprints.map((r) => ({ ...r }));
      } else if (table === "banned_devices") {
        rows = Array.from(this.bannedDevices.values()).map((r) => ({ ...r }));
      }

      rows = rows.filter((row) => {
        for (const f of eqFilters) {
          if (row[f.col] !== f.val) return false;
        }
        for (const f of inFilters) {
          if (!f.vals.includes(row[f.col])) return false;
        }
        for (const col of notNullCols) {
          if (row[col] === null || row[col] === undefined) return false;
        }
        return true;
      });

      if (orderSpec) {
        const { col, ascending } = orderSpec;
        rows.sort((a, b) => {
          const av = String(a[col] ?? "");
          const bv = String(b[col] ?? "");
          return ascending ? av.localeCompare(bv) : bv.localeCompare(av);
        });
      }

      if (limitCount !== null) {
        rows = rows.slice(0, limitCount);
      }

      if (single) {
        return { data: rows[0] ?? null, error: null };
      }
      return { data: rows, error: null };
    };

    const builder: DbFilterBuilder<unknown> = {
      eq(column: string, value: unknown) {
        eqFilters.push({ col: column, val: value });
        return builder;
      },
      in(column: string, values: unknown[]) {
        inFilters.push({ col: column, vals: values });
        return builder;
      },
      not(column: string, operator: string, value: unknown) {
        if (operator === "is" && value === null) {
          notNullCols.push(column);
        }
        return builder;
      },
      order(column: string, options?: { ascending?: boolean }) {
        orderSpec = { col: column, ascending: options?.ascending ?? true };
        return builder;
      },
      limit(count: number) {
        limitCount = count;
        return builder;
      },
      maybeSingle() {
        return runQuery(true);
      },
      then(onfulfilled, onrejected) {
        return runQuery(false).then(onfulfilled, onrejected);
      },
    };

    return builder;
  }
}
