-- ============================================================================
-- 0001_core_security_tables.sql
-- Consolidated zero-trust security schema for EdgeShield
-- ============================================================================
-- Design invariants:
--   1. Every table enables Row Level Security (RLS) with an explicit
--      RESTRICTIVE deny-all policy for PUBLIC (anon/authenticated blocked).
--   2. Direct privileges are revoked from anon and authenticated; only
--      service_role (inside edge functions) and SECURITY DEFINER RPCs mutate state.
--   3. IPv6 addresses are canonicalized to their /64 prefix via ip_match_key()
--      and materialized as STORED generated columns so RFC 4941 daily suffix
--      rotation cannot evade bans, identity graphs, or daily IP quotas.
--   4. Unverified client-reported IP hints live exclusively in claimed_alt_ip
--      with NO generated match key and never feed ban cascades or ownership.
-- ============================================================================

CREATE EXTENSION IF NOT EXISTS pgcrypto;

-- ============================================================================
-- 1. CANONICAL IP MATCH KEY (IPv4 exact, IPv6 /64, ::ffff: unwrapped)
-- ============================================================================
CREATE OR REPLACE FUNCTION public.ip_match_key(p_ip text)
RETURNS text
LANGUAGE plpgsql
IMMUTABLE
PARALLEL SAFE
AS $$
DECLARE
  v_raw  text;
  v_inet inet;
  v_key  text;
BEGIN
  IF p_ip IS NULL THEN
    RETURN NULL;
  END IF;

  v_raw := btrim(p_ip);
  IF v_raw = '' THEN
    RETURN NULL;
  END IF;

  -- Strip IPv6 zone identifier (e.g. fe80::1%eth0) before ::inet cast.
  IF position('%' IN v_raw) > 0 THEN
    v_raw := split_part(v_raw, '%', 1);
  END IF;

  BEGIN
    v_inet := v_raw::inet;
  EXCEPTION WHEN OTHERS THEN
    -- Never raise on the hot path; fall back to exact string matching.
    RETURN v_raw;
  END;

  IF family(v_inet) = 6 THEN
    -- Unwrap ALL IPv4-mapped IPv6 forms (dotted-quad, hex ::ffff:7f00:1, and
    -- expanded 0:0:0:0:0:ffff:127.0.0.1) so they never collapse onto a global key.
    IF v_inet <<= '::ffff:0:0/96'::inet THEN
      RETURN host('0.0.0.0'::inet + (v_inet - '::ffff:0.0.0.0'::inet));
    END IF;
    v_key := host(network(set_masklen(v_inet, 64)));
    -- Refuse the catch-all unspecified prefix '::'.
    IF v_key IS NULL OR v_key = '::' THEN
      RETURN host(v_inet);
    END IF;
    RETURN v_key;
  END IF;

  RETURN host(v_inet);
END;
$$;

COMMENT ON FUNCTION public.ip_match_key(text) IS
  'Canonicalizes IPv4 to host address and IPv6 to its /64 network prefix. Unwraps all ::ffff:0:0/96 IPv4-mapped forms mathematically.';

REVOKE ALL ON FUNCTION public.ip_match_key(text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.ip_match_key(text) TO service_role;

-- ============================================================================
-- 2. DEVICE FINGERPRINTS & IDENTITY GRAPH
-- ============================================================================
CREATE TABLE IF NOT EXISTS public.device_fingerprints (
  visitor_id      TEXT PRIMARY KEY,
  risk_score      INTEGER NOT NULL DEFAULT 0 CHECK (risk_score >= 0 AND risk_score <= 100),
  risk_updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen       TIMESTAMPTZ NOT NULL DEFAULT now(),
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_device_fingerprints_risk_score
  ON public.device_fingerprints(risk_score, risk_updated_at)
  WHERE risk_score > 0;

CREATE TABLE IF NOT EXISTS public.user_fingerprints (
  user_id        UUID NOT NULL,
  account_id     TEXT NOT NULL,
  visitor_id     TEXT NOT NULL REFERENCES public.device_fingerprints(visitor_id) ON DELETE CASCADE,
  ipv4_address   TEXT,
  ipv6_address   TEXT,
  -- Quarantined client-probed IP hint: ban-screened only, NEVER confers
  -- ownership, NEVER has an ip_key, and NEVER participates in ban cascades.
  claimed_alt_ip TEXT,
  ipv4_key       TEXT GENERATED ALWAYS AS (public.ip_match_key(ipv4_address)) STORED,
  ipv6_key       TEXT GENERATED ALWAYS AS (public.ip_match_key(ipv6_address)) STORED,
  linked_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (user_id, visitor_id)
);

CREATE INDEX IF NOT EXISTS idx_user_fingerprints_visitor_id
  ON public.user_fingerprints(visitor_id);
CREATE INDEX IF NOT EXISTS idx_user_fingerprints_account_linked
  ON public.user_fingerprints(account_id, linked_at DESC);
CREATE INDEX IF NOT EXISTS idx_user_fingerprints_ipv4_key_account
  ON public.user_fingerprints(ipv4_key, account_id)
  WHERE ipv4_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_user_fingerprints_ipv6_key_account
  ON public.user_fingerprints(ipv6_key, account_id)
  WHERE ipv6_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_user_fingerprints_linked_at
  ON public.user_fingerprints(linked_at);

-- ============================================================================
-- 3. THREE-FAMILY BAN WALL (ACCOUNTS, IPS, DEVICES)
-- ============================================================================
CREATE TABLE IF NOT EXISTS public.banned_accounts (
  account_id TEXT PRIMARY KEY,
  reason     TEXT,
  banned_by  TEXT,
  banned_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS public.banned_ips (
  id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  ip_address TEXT NOT NULL,
  ip_key     TEXT GENERATED ALWAYS AS (public.ip_match_key(ip_address)) STORED,
  reason     TEXT NOT NULL,
  ban_type   TEXT NOT NULL DEFAULT 'auto' CHECK (ban_type IN ('auto', 'manual')),
  account_id TEXT,
  expires_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  CONSTRAINT uq_banned_ips_ip_key UNIQUE (ip_key)
);

CREATE INDEX IF NOT EXISTS idx_banned_ips_expires
  ON public.banned_ips(expires_at)
  WHERE expires_at IS NOT NULL;

CREATE TABLE IF NOT EXISTS public.banned_devices (
  visitor_id TEXT PRIMARY KEY REFERENCES public.device_fingerprints(visitor_id) ON DELETE CASCADE,
  reason     TEXT NOT NULL DEFAULT 'Policy violation',
  banned_by  TEXT,
  banned_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ============================================================================
-- 4. REPUTATION VAULT, DISTRIBUTED RATE LIMITER & NONCE REPLAY STORE
-- ============================================================================
CREATE TABLE IF NOT EXISTS public.ip_cache (
  ip_key       TEXT PRIMARY KEY,
  is_vpn       BOOLEAN NOT NULL DEFAULT false,
  proxy_type   TEXT,
  provider     TEXT,
  risk_score   INTEGER,
  last_checked TIMESTAMPTZ NOT NULL DEFAULT now(),
  created_at   TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_ip_cache_last_checked
  ON public.ip_cache(last_checked);

CREATE TABLE IF NOT EXISTS public.rate_limit_state (
  identifier    TEXT PRIMARY KEY,
  window_start  TIMESTAMPTZ NOT NULL DEFAULT now(),
  request_count INTEGER NOT NULL DEFAULT 1 CHECK (request_count >= 0),
  last_seen     TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_rate_limit_state_window_start
  ON public.rate_limit_state(window_start);

CREATE TABLE IF NOT EXISTS public.request_nonces (
  scope_id   TEXT NOT NULL,
  nonce      TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (scope_id, nonce)
);

CREATE INDEX IF NOT EXISTS idx_request_nonces_created_at
  ON public.request_nonces(created_at);

-- ============================================================================
-- 5. DECOUPLED DUAL-STACK ATOMIC DAILY QUOTAS & AUDIT LOG
-- ============================================================================
CREATE TABLE IF NOT EXISTS public.daily_account_quotas (
  account_id  TEXT NOT NULL,
  limit_date  DATE NOT NULL DEFAULT CURRENT_DATE,
  usage_count INTEGER NOT NULL DEFAULT 0 CHECK (usage_count >= 0),
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (account_id, limit_date)
);

CREATE INDEX IF NOT EXISTS idx_daily_account_quotas_limit_date
  ON public.daily_account_quotas(limit_date);

CREATE TABLE IF NOT EXISTS public.daily_ip_quotas (
  ip_key      TEXT NOT NULL,
  limit_date  DATE NOT NULL DEFAULT CURRENT_DATE,
  usage_count INTEGER NOT NULL DEFAULT 0 CHECK (usage_count >= 0),
  updated_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
  PRIMARY KEY (ip_key, limit_date)
);

CREATE INDEX IF NOT EXISTS idx_daily_ip_quotas_limit_date
  ON public.daily_ip_quotas(limit_date);

CREATE TABLE IF NOT EXISTS public.security_events (
  id          BIGSERIAL PRIMARY KEY,
  occurred_at TIMESTAMPTZ NOT NULL DEFAULT now(),
  source      TEXT NOT NULL,
  event_type  TEXT NOT NULL,
  severity    TEXT NOT NULL DEFAULT 'deny' CHECK (severity IN ('info', 'warn', 'deny')),
  ip_address  TEXT,
  ip_key      TEXT GENERATED ALWAYS AS (public.ip_match_key(ip_address)) STORED,
  visitor_id  TEXT,
  account_id  TEXT,
  reason      TEXT,
  metadata    JSONB
);

CREATE INDEX IF NOT EXISTS idx_security_events_occurred
  ON public.security_events(occurred_at DESC);
CREATE INDEX IF NOT EXISTS idx_security_events_ip_key
  ON public.security_events(ip_key, occurred_at DESC)
  WHERE ip_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_security_events_visitor
  ON public.security_events(visitor_id, occurred_at DESC)
  WHERE visitor_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_security_events_type
  ON public.security_events(event_type, occurred_at DESC);

-- ============================================================================
-- 6. MANDATORY DENY-ALL RLS + LEAST-PRIVILEGE GRANTS
-- ============================================================================
DO $$
DECLARE
  v_table text;
  v_tables text[] := ARRAY[
    'device_fingerprints',
    'user_fingerprints',
    'banned_accounts',
    'banned_ips',
    'banned_devices',
    'ip_cache',
    'rate_limit_state',
    'request_nonces',
    'daily_account_quotas',
    'daily_ip_quotas',
    'security_events'
  ];
BEGIN
  FOREACH v_table IN ARRAY v_tables LOOP
    EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', v_table);
    EXECUTE format('DROP POLICY IF EXISTS "Deny all public access to %s" ON public.%I', v_table, v_table);
    EXECUTE format(
      'CREATE POLICY "Deny all public access to %s" ON public.%I AS RESTRICTIVE FOR ALL TO PUBLIC USING (false) WITH CHECK (false)',
      v_table,
      v_table
    );
    EXECUTE format('REVOKE ALL ON TABLE public.%I FROM PUBLIC', v_table);
    EXECUTE format('REVOKE ALL ON TABLE public.%I FROM anon', v_table);
    EXECUTE format('REVOKE ALL ON TABLE public.%I FROM authenticated', v_table);
    EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON TABLE public.%I TO service_role', v_table);
  END LOOP;
END $$;

GRANT USAGE, SELECT ON SEQUENCE public.security_events_id_seq TO service_role;
