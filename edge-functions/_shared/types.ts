export interface DbError {
  message: string;
}

export interface DbResult<T = unknown> {
  data: T | null;
  error: DbError | null;
}

export interface DbFilterBuilder<T = unknown> extends PromiseLike<DbResult<T>> {
  eq(column: string, value: unknown): DbFilterBuilder<T>;
  in(column: string, values: unknown[]): DbFilterBuilder<T>;
  not(column: string, operator: string, value: unknown): DbFilterBuilder<T>;
  order(column: string, options?: { ascending?: boolean }): DbFilterBuilder<T>;
  limit(count: number): DbFilterBuilder<T>;
  maybeSingle(): PromiseLike<DbResult<T>>;
}

export interface DbTableBuilder {
  select(columns: string): DbFilterBuilder<unknown>;
  upsert(
    values: Record<string, unknown>,
    options?: { onConflict?: string },
  ): PromiseLike<DbResult<unknown>>;
}

export interface AuthUserIdentity {
  provider?: string;
  provider_id?: string;
}

export interface AuthUserLike {
  id: string;
  email?: string | null;
  identities?: AuthUserIdentity[] | null;
  app_metadata?: Record<string, unknown> | null;
  // Client-writable via supabase.auth.updateUser({ data }); NEVER trusted for identity or authorization.
  user_metadata?: Record<string, unknown> | null;
}

export interface DbClientLike {
  rpc<T = unknown>(fn: string, args?: Record<string, unknown>): PromiseLike<DbResult<T>>;
  from(table: string): DbTableBuilder;
  auth: {
    getUser(token: string): Promise<{ data: { user: AuthUserLike | null }; error: DbError | null }>;
    admin: {
      updateUserById(
        userId: string,
        attributes: { app_metadata: Record<string, unknown> },
      ): Promise<{ error: DbError | null }>;
    };
  };
}

export interface ServeInfoLike {
  remoteAddr?: {
    transport?: string;
    hostname?: string;
    port?: number;
  };
}

export type FetchLike = (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>;

export interface BanVerdict {
  banned: boolean;
  reason: string | null;
  expiresAt?: string | null;
  available: boolean;
}

export interface IpCheckResult {
  isVpn: boolean;
  reason: string;
  source: "cache" | "stale_cache" | "api" | "error";
  proxyType?: string;
  provider?: string;
  riskScore?: number;
}

export interface SecurityEventInput {
  source: string;
  eventType: string;
  severity?: "info" | "warn" | "deny";
  ip?: string | null;
  visitorId?: string | null;
  accountId?: string | null;
  reason?: string | null;
  metadata?: Record<string, unknown> | null;
}
