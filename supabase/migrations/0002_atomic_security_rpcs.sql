-- ============================================================================
-- 0002_atomic_security_rpcs.sql
-- Hardened SECURITY DEFINER RPCs for EdgeShield
-- ============================================================================
-- Security guarantees:
--   * Every function specifies SET search_path = public (search_path hijack proof).
--   * PUBLIC execution revoked; granted exclusively to service_role.
--   * Composite RECORD IS NOT NULL avoided everywhere (uses FOUND instead so
--     nullable columns such as expires_at = NULL or reason = NULL never
--     silently disable permanent bans).
--   * 64-bit hashtextextended advisory locks prevent hash collisions.
--   * consume_daily_quota_atomic sorts lock keys deterministically to prevent
--     deadlocks and atomically increments decoupled account and IP/subnet quotas.
-- ============================================================================

-- ============================================================================
-- 1. ATOMIC DISTRIBUTED RATE LIMITER (64-bit lock + row lock)
-- ============================================================================
CREATE OR REPLACE FUNCTION public.enforce_rate_limit_atomic(
  p_identifier     TEXT,
  p_window_seconds INTEGER,
  p_max_requests   INTEGER,
  p_cooldown_ms    INTEGER DEFAULT 0
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_now         TIMESTAMPTZ := now();
  v_row         public.rate_limit_state%ROWTYPE;
  v_retry_after INTEGER := 0;
  v_elapsed_ms  BIGINT := 0;
BEGIN
  IF p_identifier IS NULL OR btrim(p_identifier) = ''
     OR p_window_seconds IS NULL OR p_window_seconds <= 0
     OR p_max_requests IS NULL OR p_max_requests <= 0 THEN
    RETURN jsonb_build_object(
      'allowed', false,
      'retry_after', 1,
      'current_count', 0
    );
  END IF;

  PERFORM pg_advisory_xact_lock(hashtextextended('rl:' || p_identifier, 0));

  SELECT *
  INTO v_row
  FROM public.rate_limit_state
  WHERE identifier = p_identifier
  FOR UPDATE;

  IF NOT FOUND THEN
    INSERT INTO public.rate_limit_state (identifier, window_start, request_count, last_seen)
    VALUES (p_identifier, v_now, 1, v_now);

    RETURN jsonb_build_object(
      'allowed', true,
      'retry_after', 0,
      'current_count', 1
    );
  END IF;

  IF COALESCE(p_cooldown_ms, 0) > 0 THEN
    v_elapsed_ms := (EXTRACT(EPOCH FROM (v_now - v_row.last_seen)) * 1000)::BIGINT;
    IF v_elapsed_ms < p_cooldown_ms THEN
      v_retry_after := GREATEST(1, CEIL((p_cooldown_ms - v_elapsed_ms) / 1000.0)::INTEGER);
      RETURN jsonb_build_object(
        'allowed', false,
        'retry_after', v_retry_after,
        'current_count', v_row.request_count
      );
    END IF;
  END IF;

  IF EXTRACT(EPOCH FROM (v_now - v_row.window_start)) >= p_window_seconds THEN
    UPDATE public.rate_limit_state
    SET window_start = v_now,
        request_count = 1,
        last_seen = v_now
    WHERE identifier = p_identifier;

    RETURN jsonb_build_object(
      'allowed', true,
      'retry_after', 0,
      'current_count', 1
    );
  END IF;

  IF v_row.request_count >= p_max_requests THEN
    v_retry_after := GREATEST(
      1,
      CEIL((p_window_seconds - EXTRACT(EPOCH FROM (v_now - v_row.window_start)))::NUMERIC)::INTEGER
    );
    RETURN jsonb_build_object(
      'allowed', false,
      'retry_after', v_retry_after,
      'current_count', v_row.request_count
    );
  END IF;

  UPDATE public.rate_limit_state
  SET request_count = request_count + 1,
      last_seen = v_now
  WHERE identifier = p_identifier
  RETURNING request_count INTO v_row.request_count;

  RETURN jsonb_build_object(
    'allowed', true,
    'retry_after', 0,
    'current_count', v_row.request_count
  );
END;
$$;

REVOKE ALL ON FUNCTION public.enforce_rate_limit_atomic(TEXT, INTEGER, INTEGER, INTEGER) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.enforce_rate_limit_atomic(TEXT, INTEGER, INTEGER, INTEGER) TO service_role;

-- ============================================================================
-- 2. ONE-TIME NONCE REPLAY PROTECTION
-- ============================================================================
CREATE OR REPLACE FUNCTION public.register_nonce_once(
  p_scope_id    TEXT,
  p_nonce       TEXT,
  p_ttl_minutes INTEGER DEFAULT 10
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_inserted INTEGER := 0;
  v_ttl      INTEGER := GREATEST(COALESCE(p_ttl_minutes, 10), 1);
BEGIN
  IF p_scope_id IS NULL OR btrim(p_scope_id) = '' THEN
    RETURN false;
  END IF;

  IF p_nonce IS NULL OR p_nonce !~ '^[A-Za-z0-9._-]{16,128}$' THEN
    RETURN false;
  END IF;

  -- Bounded lock-free opportunistic cleanup (avoids row-lock contention under
  -- high concurrency; primary retention is handled by pg_cron).
  DELETE FROM public.request_nonces
  WHERE ctid IN (
    SELECT ctid
    FROM public.request_nonces
    WHERE created_at < now() - make_interval(mins => v_ttl * 2)
    LIMIT 50
    FOR UPDATE SKIP LOCKED
  );

  INSERT INTO public.request_nonces (scope_id, nonce)
  VALUES (p_scope_id, p_nonce)
  ON CONFLICT (scope_id, nonce) DO NOTHING;

  GET DIAGNOSTICS v_inserted = ROW_COUNT;
  RETURN v_inserted > 0;
END;
$$;

REVOKE ALL ON FUNCTION public.register_nonce_once(TEXT, TEXT, INTEGER) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.register_nonce_once(TEXT, TEXT, INTEGER) TO service_role;

-- ============================================================================
-- 3. FAIL-SAFE BAN CHECKS (FOUND instead of composite IS NOT NULL)
-- ============================================================================
CREATE OR REPLACE FUNCTION public.is_ip_banned(p_ip_address TEXT)
RETURNS JSONB
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_reason     TEXT;
  v_expires_at TIMESTAMPTZ;
  v_key        TEXT := public.ip_match_key(p_ip_address);
BEGIN
  IF v_key IS NULL THEN
    RETURN jsonb_build_object('banned', false, 'reason', NULL, 'expires_at', NULL);
  END IF;

  -- Path 1: Direct /64 (IPv6) or host (IPv4) match in banned_ips (permanent first)
  SELECT b.reason, b.expires_at
    INTO v_reason, v_expires_at
  FROM public.banned_ips b
  WHERE b.ip_key = v_key
    AND (b.expires_at IS NULL OR b.expires_at > now())
  ORDER BY b.expires_at NULLS FIRST, b.expires_at DESC
  LIMIT 1;

  IF FOUND THEN
    RETURN jsonb_build_object('banned', true, 'reason', v_reason, 'expires_at', v_expires_at);
  END IF;

  -- Path 2: Cross-IP cascade — IP belongs to an account with another banned IP
  -- Strictly ignores claimed_alt_ip.
  SELECT b.reason, b.expires_at
    INTO v_reason, v_expires_at
  FROM public.banned_ips b
  WHERE b.account_id IS NOT NULL
    AND (b.expires_at IS NULL OR b.expires_at > now())
    AND b.account_id IN (
      SELECT uf.account_id
      FROM public.user_fingerprints uf
      WHERE (uf.ipv4_key = v_key OR uf.ipv6_key = v_key)
        AND uf.account_id IS NOT NULL
    )
  ORDER BY b.expires_at NULLS FIRST, b.expires_at DESC
  LIMIT 1;

  IF FOUND THEN
    RETURN jsonb_build_object('banned', true, 'reason', v_reason, 'expires_at', v_expires_at);
  END IF;

  -- Path 3: Cross-reference via banned_accounts
  SELECT ba.reason
    INTO v_reason
  FROM public.banned_accounts ba
  WHERE ba.account_id IN (
    SELECT uf.account_id
    FROM public.user_fingerprints uf
    WHERE (uf.ipv4_key = v_key OR uf.ipv6_key = v_key)
      AND uf.account_id IS NOT NULL
  )
  LIMIT 1;

  IF FOUND THEN
    RETURN jsonb_build_object('banned', true, 'reason', v_reason, 'expires_at', NULL);
  END IF;

  RETURN jsonb_build_object('banned', false, 'reason', NULL, 'expires_at', NULL);
END;
$$;

REVOKE ALL ON FUNCTION public.is_ip_banned(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.is_ip_banned(TEXT) TO service_role;

CREATE OR REPLACE FUNCTION public.is_account_banned(p_account_id TEXT)
RETURNS JSONB
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_reason TEXT;
BEGIN
  IF p_account_id IS NULL OR btrim(p_account_id) = '' THEN
    RETURN jsonb_build_object('banned', false, 'reason', NULL);
  END IF;

  SELECT ba.reason
    INTO v_reason
  FROM public.banned_accounts ba
  WHERE ba.account_id = p_account_id
  LIMIT 1;

  IF FOUND THEN
    RETURN jsonb_build_object('banned', true, 'reason', v_reason);
  END IF;

  RETURN jsonb_build_object('banned', false, 'reason', NULL);
END;
$$;

REVOKE ALL ON FUNCTION public.is_account_banned(TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.is_account_banned(TEXT) TO service_role;

-- ============================================================================
-- 4. CASCADING BAN MUTATORS (/64 deduplicated, never cascades claimed_alt_ip)
-- ============================================================================
CREATE OR REPLACE FUNCTION public.ban_ip(
  p_ip_address     TEXT,
  p_reason         TEXT,
  p_ban_type       TEXT DEFAULT 'auto',
  p_account_id     TEXT DEFAULT NULL,
  p_duration_hours INTEGER DEFAULT NULL
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_effective_type TEXT := CASE WHEN p_ban_type = 'manual' THEN 'manual' ELSE 'auto' END;
  v_expires_at     TIMESTAMPTZ;
  v_key            TEXT := public.ip_match_key(p_ip_address);
  v_other_ip       TEXT;
  v_visitor_id     TEXT;
  v_banned_count   INTEGER := 0;
  v_visitor_count  INTEGER := 0;
BEGIN
  IF p_ip_address IS NULL OR btrim(p_ip_address) = '' THEN
    RETURN jsonb_build_object('success', false, 'error', 'ip_address required');
  END IF;

  IF v_key IS NULL THEN
    RETURN jsonb_build_object('success', false, 'error', 'invalid_ip');
  END IF;

  IF p_duration_hours IS NULL THEN
    v_expires_at := NULL;
  ELSE
    v_expires_at := now() + make_interval(hours => GREATEST(p_duration_hours, 1));
  END IF;

  INSERT INTO public.banned_ips (ip_address, reason, ban_type, account_id, expires_at, updated_at)
  VALUES (p_ip_address, p_reason, v_effective_type, p_account_id, v_expires_at, now())
  ON CONFLICT (ip_key) DO UPDATE SET
    ip_address = CASE
      WHEN (public.banned_ips.expires_at IS NULL OR public.banned_ips.expires_at > now())
           AND public.banned_ips.ban_type = 'manual'
           AND EXCLUDED.ban_type <> 'manual'
      THEN public.banned_ips.ip_address
      ELSE EXCLUDED.ip_address
    END,
    reason     = CASE
      WHEN (public.banned_ips.expires_at IS NULL OR public.banned_ips.expires_at > now())
           AND public.banned_ips.ban_type = 'manual'
           AND EXCLUDED.ban_type <> 'manual'
      THEN public.banned_ips.reason
      ELSE EXCLUDED.reason
    END,
    ban_type   = CASE
      WHEN (public.banned_ips.expires_at IS NULL OR public.banned_ips.expires_at > now())
           AND public.banned_ips.ban_type = 'manual'
      THEN 'manual'
      ELSE EXCLUDED.ban_type
    END,
    account_id = CASE
      WHEN (public.banned_ips.expires_at IS NULL OR public.banned_ips.expires_at > now())
      THEN COALESCE(public.banned_ips.account_id, EXCLUDED.account_id)
      ELSE EXCLUDED.account_id
    END,
    expires_at = CASE
      WHEN NOT (public.banned_ips.expires_at IS NULL OR public.banned_ips.expires_at > now())
      THEN EXCLUDED.expires_at
      WHEN public.banned_ips.expires_at IS NULL OR EXCLUDED.expires_at IS NULL THEN NULL
      ELSE GREATEST(public.banned_ips.expires_at, EXCLUDED.expires_at)
    END,
    updated_at = now();

  v_banned_count := 1;

  -- Cascade across sibling IPs for an explicit account_id; only cascade into
  -- permanent banned_devices / banned_accounts when the ban itself is permanent.
  IF p_account_id IS NOT NULL AND btrim(p_account_id) <> '' THEN
    FOR v_other_ip IN
      SELECT DISTINCT ON (public.ip_match_key(ip)) ip
      FROM (
        SELECT ipv4_address AS ip
        FROM public.user_fingerprints
        WHERE account_id = p_account_id AND ipv4_address IS NOT NULL
        UNION
        SELECT ipv6_address AS ip
        FROM public.user_fingerprints
        WHERE account_id = p_account_id AND ipv6_address IS NOT NULL
      ) combined
      WHERE public.ip_match_key(ip) IS DISTINCT FROM v_key
      ORDER BY public.ip_match_key(ip), ip
    LOOP
      INSERT INTO public.banned_ips (ip_address, reason, ban_type, account_id, expires_at, updated_at)
      VALUES (v_other_ip, p_reason, v_effective_type, p_account_id, v_expires_at, now())
      ON CONFLICT (ip_key) DO UPDATE SET
        ip_address = CASE
          WHEN (public.banned_ips.expires_at IS NULL OR public.banned_ips.expires_at > now())
               AND public.banned_ips.ban_type = 'manual'
               AND EXCLUDED.ban_type <> 'manual'
          THEN public.banned_ips.ip_address
          ELSE EXCLUDED.ip_address
        END,
        reason     = CASE
          WHEN (public.banned_ips.expires_at IS NULL OR public.banned_ips.expires_at > now())
               AND public.banned_ips.ban_type = 'manual'
               AND EXCLUDED.ban_type <> 'manual'
          THEN public.banned_ips.reason
          ELSE EXCLUDED.reason
        END,
        ban_type   = CASE
          WHEN (public.banned_ips.expires_at IS NULL OR public.banned_ips.expires_at > now())
               AND public.banned_ips.ban_type = 'manual'
          THEN 'manual'
          ELSE EXCLUDED.ban_type
        END,
        account_id = CASE
          WHEN (public.banned_ips.expires_at IS NULL OR public.banned_ips.expires_at > now())
          THEN COALESCE(public.banned_ips.account_id, EXCLUDED.account_id)
          ELSE EXCLUDED.account_id
        END,
        expires_at = CASE
          WHEN NOT (public.banned_ips.expires_at IS NULL OR public.banned_ips.expires_at > now())
          THEN EXCLUDED.expires_at
          WHEN public.banned_ips.expires_at IS NULL OR EXCLUDED.expires_at IS NULL THEN NULL
          ELSE GREATEST(public.banned_ips.expires_at, EXCLUDED.expires_at)
        END,
        updated_at = now();
      v_banned_count := v_banned_count + 1;
    END LOOP;

    IF v_expires_at IS NULL THEN
      FOR v_visitor_id IN
        SELECT DISTINCT uf.visitor_id
        FROM public.user_fingerprints uf
        WHERE uf.account_id = p_account_id
          AND uf.visitor_id IS NOT NULL
      LOOP
        INSERT INTO public.banned_devices (visitor_id, reason, banned_by)
        VALUES (v_visitor_id, p_reason, 'ban_ip:' || p_account_id)
        ON CONFLICT (visitor_id) DO UPDATE SET
          reason    = EXCLUDED.reason,
          banned_by = EXCLUDED.banned_by;
        v_visitor_count := v_visitor_count + 1;
      END LOOP;

      INSERT INTO public.banned_accounts (account_id, reason, banned_by)
      VALUES (p_account_id, p_reason, 'ban_ip:auto')
      ON CONFLICT (account_id) DO NOTHING;
    END IF;
  END IF;

  RETURN jsonb_build_object(
    'success', true,
    'banned_ips', v_banned_count,
    'banned_visitors', v_visitor_count
  );
END;
$$;

REVOKE ALL ON FUNCTION public.ban_ip(TEXT, TEXT, TEXT, TEXT, INTEGER) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.ban_ip(TEXT, TEXT, TEXT, TEXT, INTEGER) TO service_role;

CREATE OR REPLACE FUNCTION public.ban_account(
  p_account_id TEXT,
  p_reason     TEXT DEFAULT 'Policy violation',
  p_banned_by  TEXT DEFAULT NULL
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_ip_address    TEXT;
  v_visitor_id    TEXT;
  v_ip_count      INTEGER := 0;
  v_visitor_count INTEGER := 0;
BEGIN
  IF p_account_id IS NULL OR btrim(p_account_id) = '' THEN
    RETURN jsonb_build_object('success', false, 'error', 'account_id required');
  END IF;

  INSERT INTO public.banned_accounts (account_id, reason, banned_by)
  VALUES (p_account_id, p_reason, p_banned_by)
  ON CONFLICT (account_id) DO UPDATE SET
    reason     = EXCLUDED.reason,
    banned_by  = EXCLUDED.banned_by,
    updated_at = now();

  FOR v_ip_address IN
    SELECT DISTINCT ON (public.ip_match_key(ip)) ip
    FROM (
      SELECT ipv4_address AS ip
      FROM public.user_fingerprints
      WHERE account_id = p_account_id AND ipv4_address IS NOT NULL
      UNION
      SELECT ipv6_address AS ip
      FROM public.user_fingerprints
      WHERE account_id = p_account_id AND ipv6_address IS NOT NULL
    ) combined
    ORDER BY public.ip_match_key(ip), ip
  LOOP
    INSERT INTO public.banned_ips (ip_address, reason, ban_type, account_id, expires_at, updated_at)
    VALUES (v_ip_address, p_reason, 'manual', p_account_id, NULL, now())
    ON CONFLICT (ip_key) DO UPDATE SET
      ip_address = EXCLUDED.ip_address,
      reason     = EXCLUDED.reason,
      ban_type   = 'manual',
      account_id = COALESCE(EXCLUDED.account_id, public.banned_ips.account_id),
      expires_at = NULL,
      updated_at = now();
    v_ip_count := v_ip_count + 1;
  END LOOP;

  FOR v_visitor_id IN
    SELECT DISTINCT uf.visitor_id
    FROM public.user_fingerprints uf
    WHERE uf.account_id = p_account_id
      AND uf.visitor_id IS NOT NULL
  LOOP
    INSERT INTO public.banned_devices (visitor_id, reason, banned_by)
    VALUES (v_visitor_id, p_reason, p_banned_by)
    ON CONFLICT (visitor_id) DO UPDATE SET
      reason    = EXCLUDED.reason,
      banned_by = EXCLUDED.banned_by;
    v_visitor_count := v_visitor_count + 1;
  END LOOP;

  RETURN jsonb_build_object(
    'success', true,
    'banned_ips', v_ip_count,
    'banned_visitors', v_visitor_count
  );
END;
$$;

REVOKE ALL ON FUNCTION public.ban_account(TEXT, TEXT, TEXT) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.ban_account(TEXT, TEXT, TEXT) TO service_role;

-- ============================================================================
-- 5. ACTIVE RISK SCORE ACCUMULATION
-- ============================================================================

CREATE OR REPLACE FUNCTION public.increment_device_risk_score(
  p_visitor_id TEXT,
  p_delta      INTEGER,
  p_max_score  INTEGER DEFAULT 100
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_max   INTEGER := LEAST(GREATEST(COALESCE(p_max_score, 100), 1), 100);
  v_delta INTEGER := GREATEST(COALESCE(p_delta, 0), 0);
  v_score INTEGER := 0;
BEGIN
  IF p_visitor_id IS NULL OR p_visitor_id !~ '^[A-Za-z0-9_-]{8,64}$' THEN
    RETURN jsonb_build_object('updated', false, 'risk_score', 0);
  END IF;

  INSERT INTO public.device_fingerprints (visitor_id, risk_score, risk_updated_at, last_seen)
  VALUES (p_visitor_id, LEAST(v_max, v_delta), now(), now())
  ON CONFLICT (visitor_id) DO UPDATE SET
    risk_score      = LEAST(v_max, public.device_fingerprints.risk_score + v_delta),
    risk_updated_at = now(),
    last_seen       = now()
  RETURNING risk_score INTO v_score;

  RETURN jsonb_build_object('updated', true, 'visitor_id', p_visitor_id, 'risk_score', v_score);
END;
$$;

REVOKE ALL ON FUNCTION public.increment_device_risk_score(TEXT, INTEGER, INTEGER) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.increment_device_risk_score(TEXT, INTEGER, INTEGER) TO service_role;

-- ============================================================================
-- 6. CGNAT-SAFE SLIDING-WINDOW IP ACCOUNT GRAPH
-- ============================================================================
CREATE OR REPLACE FUNCTION public.check_ip_account_graph(
  p_ip_address   TEXT,
  p_account_id   TEXT,
  p_window_days  INTEGER DEFAULT 30,
  p_max_accounts INTEGER DEFAULT 3
)
RETURNS JSONB
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_key         TEXT := public.ip_match_key(p_ip_address);
  v_window      INTEGER := GREATEST(COALESCE(p_window_days, 30), 1);
  v_max         INTEGER := GREATEST(COALESCE(p_max_accounts, 3), 1);
  v_others      TEXT[];
  v_self_linked BOOLEAN := false;
  v_count       INTEGER := 0;
BEGIN
  IF v_key IS NULL OR p_account_id IS NULL OR btrim(p_account_id) = '' THEN
    RETURN jsonb_build_object(
      'suspicious', false,
      'account_count', 0,
      'self_already_linked', false,
      'linked_account_ids', '[]'::jsonb
    );
  END IF;

  SELECT
    COALESCE(array_agg(DISTINCT uf.account_id) FILTER (WHERE uf.account_id <> p_account_id), '{}'::TEXT[]),
    COALESCE(bool_or(uf.account_id = p_account_id), false)
  INTO v_others, v_self_linked
  FROM public.user_fingerprints uf
  WHERE (uf.ipv4_key = v_key OR uf.ipv6_key = v_key)
    AND uf.account_id IS NOT NULL
    AND uf.linked_at > now() - make_interval(days => v_window);

  v_count := COALESCE(array_length(v_others, 1), 0) + 1;

  RETURN jsonb_build_object(
    'suspicious', v_count > v_max,
    'account_count', v_count,
    'self_already_linked', v_self_linked,
    'linked_account_ids', to_jsonb(v_others[1:10])
  );
END;
$$;

REVOKE ALL ON FUNCTION public.check_ip_account_graph(TEXT, TEXT, INTEGER, INTEGER) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.check_ip_account_graph(TEXT, TEXT, INTEGER, INTEGER) TO service_role;

-- ============================================================================
-- 7. DECOUPLED DUAL-STACK ATOMIC DAILY QUOTAS (SORTED 64-BIT LOCKS)
-- ============================================================================
CREATE OR REPLACE FUNCTION public.read_daily_quota_counts(
  p_account_id TEXT,
  p_ipv4       TEXT DEFAULT NULL,
  p_ipv6       TEXT DEFAULT NULL,
  p_user_limit INTEGER DEFAULT 30,
  p_ip_limit   INTEGER DEFAULT 30
)
RETURNS JSONB
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_today      DATE := (now() AT TIME ZONE 'UTC')::date;
  v_user_count INTEGER := 0;
  v_v4_count   INTEGER := 0;
  v_v6_count   INTEGER := 0;
  v_ip_count   INTEGER := 0;
  v_v4_key     TEXT := public.ip_match_key(p_ipv4);
  v_v6_key     TEXT := public.ip_match_key(p_ipv6);
  v_u_lim      INTEGER := GREATEST(COALESCE(p_user_limit, 30), 1);
  v_ip_lim     INTEGER := GREATEST(COALESCE(p_ip_limit, 30), 1);
BEGIN
  IF p_account_id IS NOT NULL AND btrim(p_account_id) <> '' THEN
    SELECT dq.usage_count
      INTO v_user_count
    FROM public.daily_account_quotas dq
    WHERE dq.account_id = p_account_id
      AND dq.limit_date = v_today;
    v_user_count := COALESCE(v_user_count, 0);
  END IF;

  -- Read independent per-IP/subnet counters so switching networks never erases
  -- previously consumed shared-IP usage or teleports prior usage onto new IPs.
  IF v_v4_key IS NOT NULL THEN
    SELECT iq.usage_count
      INTO v_v4_count
    FROM public.daily_ip_quotas iq
    WHERE iq.ip_key = v_v4_key
      AND iq.limit_date = v_today;
    v_v4_count := COALESCE(v_v4_count, 0);
  END IF;

  IF v_v6_key IS NOT NULL AND v_v6_key IS DISTINCT FROM v_v4_key THEN
    SELECT iq.usage_count
      INTO v_v6_count
    FROM public.daily_ip_quotas iq
    WHERE iq.ip_key = v_v6_key
      AND iq.limit_date = v_today;
    v_v6_count := COALESCE(v_v6_count, 0);
  END IF;

  v_ip_count := GREATEST(v_v4_count, v_v6_count);

  RETURN jsonb_build_object(
    'user_count', v_user_count,
    'ip_count', v_ip_count,
    'max_count', GREATEST(v_user_count, v_ip_count),
    'user_limit', v_u_lim,
    'ip_limit', v_ip_lim,
    'allowed', (v_user_count < v_u_lim AND v_ip_count < v_ip_lim),
    'remaining', GREATEST(0, LEAST(v_u_lim - v_user_count, v_ip_lim - v_ip_count))
  );
END;
$$;

REVOKE ALL ON FUNCTION public.read_daily_quota_counts(TEXT, TEXT, TEXT, INTEGER, INTEGER) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.read_daily_quota_counts(TEXT, TEXT, TEXT, INTEGER, INTEGER) TO service_role;

CREATE OR REPLACE FUNCTION public.consume_daily_quota_atomic(
  p_account_id TEXT,
  p_ipv4       TEXT DEFAULT NULL,
  p_ipv6       TEXT DEFAULT NULL,
  p_user_limit INTEGER DEFAULT 30,
  p_ip_limit   INTEGER DEFAULT 30
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_today     DATE := (now() AT TIME ZONE 'UTC')::date;
  v_v4_key    TEXT := public.ip_match_key(p_ipv4);
  v_v6_key    TEXT := public.ip_match_key(p_ipv6);
  v_u_lim     INTEGER := GREATEST(COALESCE(p_user_limit, 30), 1);
  v_ip_lim    INTEGER := GREATEST(COALESCE(p_ip_limit, 30), 1);
  v_lock_keys TEXT[];
  v_lock_key  TEXT;
  v_ip_key    TEXT;
  v_before    JSONB;
  v_after     JSONB;
BEGIN
  IF (p_account_id IS NULL OR btrim(p_account_id) = '')
     AND v_v4_key IS NULL AND v_v6_key IS NULL THEN
    RETURN jsonb_build_object(
      'allowed', false,
      'user_count', 0,
      'ip_count', 0,
      'remaining', 0,
      'user_limit', v_u_lim,
      'ip_limit', v_ip_lim
    );
  END IF;

  -- Acquire 64-bit advisory locks in deterministic sorted order across the
  -- account and both IP match keys to prevent concurrent shared-IP races AND
  -- eliminate lock-order deadlocks.
  v_lock_keys := ARRAY[
    CASE WHEN p_account_id IS NOT NULL AND btrim(p_account_id) <> '' THEN 'quota:acct:' || btrim(p_account_id) END,
    CASE WHEN v_v4_key IS NOT NULL THEN 'quota:ip:' || v_v4_key END,
    CASE WHEN v_v6_key IS NOT NULL THEN 'quota:ip:' || v_v6_key END
  ];

  FOR v_lock_key IN
    SELECT DISTINCT k
    FROM unnest(v_lock_keys) AS k
    WHERE k IS NOT NULL
    ORDER BY k
  LOOP
    PERFORM pg_advisory_xact_lock(hashtextextended(v_lock_key, 0));
  END LOOP;

  v_before := public.read_daily_quota_counts(p_account_id, p_ipv4, p_ipv6, v_u_lim, v_ip_lim);
  IF COALESCE((v_before ->> 'allowed')::BOOLEAN, false) IS FALSE THEN
    RETURN jsonb_build_object(
      'allowed', false,
      'user_count', COALESCE((v_before ->> 'user_count')::INTEGER, 0),
      'ip_count', COALESCE((v_before ->> 'ip_count')::INTEGER, 0),
      'remaining', COALESCE((v_before ->> 'remaining')::INTEGER, 0),
      'user_limit', v_u_lim,
      'ip_limit', v_ip_lim
    );
  END IF;

  IF p_account_id IS NOT NULL AND btrim(p_account_id) <> '' THEN
    INSERT INTO public.daily_account_quotas (account_id, limit_date, usage_count, updated_at)
    VALUES (p_account_id, v_today, 1, now())
    ON CONFLICT (account_id, limit_date) DO UPDATE SET
      usage_count = public.daily_account_quotas.usage_count + 1,
      updated_at  = now();
  END IF;

  FOR v_ip_key IN
    SELECT DISTINCT k
    FROM unnest(ARRAY[v_v4_key, v_v6_key]) AS k
    WHERE k IS NOT NULL
  LOOP
    INSERT INTO public.daily_ip_quotas (ip_key, limit_date, usage_count, updated_at)
    VALUES (v_ip_key, v_today, 1, now())
    ON CONFLICT (ip_key, limit_date) DO UPDATE SET
      usage_count = public.daily_ip_quotas.usage_count + 1,
      updated_at  = now();
  END LOOP;

  v_after := public.read_daily_quota_counts(p_account_id, p_ipv4, p_ipv6, v_u_lim, v_ip_lim);

  RETURN jsonb_build_object(
    'allowed', true,
    'user_count', COALESCE((v_after ->> 'user_count')::INTEGER, 1),
    'ip_count', COALESCE((v_after ->> 'ip_count')::INTEGER, 1),
    'remaining', COALESCE((v_after ->> 'remaining')::INTEGER, 0),
    'user_limit', v_u_lim,
    'ip_limit', v_ip_lim
  );
END;
$$;

REVOKE ALL ON FUNCTION public.consume_daily_quota_atomic(TEXT, TEXT, TEXT, INTEGER, INTEGER) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.consume_daily_quota_atomic(TEXT, TEXT, TEXT, INTEGER, INTEGER) TO service_role;

-- ============================================================================
-- 8. ATTACK-PROPORTIONAL FORENSIC AUDIT LOGGER
-- ============================================================================
CREATE OR REPLACE FUNCTION public.log_security_event(
  p_source     TEXT,
  p_event_type TEXT,
  p_severity   TEXT DEFAULT 'deny',
  p_ip_address TEXT DEFAULT NULL,
  p_visitor_id TEXT DEFAULT NULL,
  p_account_id TEXT DEFAULT NULL,
  p_reason     TEXT DEFAULT NULL,
  p_metadata   JSONB DEFAULT NULL
)
RETURNS BOOLEAN
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
BEGIN
  IF p_source IS NULL OR btrim(p_source) = ''
     OR p_event_type IS NULL OR btrim(p_event_type) = '' THEN
    RETURN false;
  END IF;

  INSERT INTO public.security_events
    (source, event_type, severity, ip_address, visitor_id, account_id, reason, metadata)
  VALUES (
    left(p_source, 64),
    left(p_event_type, 64),
    CASE WHEN p_severity IN ('info', 'warn', 'deny') THEN p_severity ELSE 'deny' END,
    left(p_ip_address, 45),
    left(p_visitor_id, 64),
    left(p_account_id, 64),
    left(p_reason, 500),
    p_metadata
  );

  RETURN true;
EXCEPTION WHEN OTHERS THEN
  RETURN false;
END;
$$;

REVOKE ALL ON FUNCTION public.log_security_event(TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, JSONB) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.log_security_event(TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, TEXT, JSONB) TO service_role;

-- ============================================================================
-- 9. ATOMIC ONE-DEVICE-ONE-ACCOUNT FINGERPRINT LINKER
-- ============================================================================
CREATE OR REPLACE FUNCTION public.link_device_to_account_atomic(
  p_user_id        UUID,
  p_account_id     TEXT,
  p_visitor_id     TEXT,
  p_ipv4           TEXT DEFAULT NULL,
  p_ipv6           TEXT DEFAULT NULL,
  p_claimed_alt_ip TEXT DEFAULT NULL,
  p_now            TIMESTAMPTZ DEFAULT now(),
  p_risk_threshold INTEGER DEFAULT 50
)
RETURNS JSONB
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_now             TIMESTAMPTZ := COALESCE(p_now, now());
  v_threshold       INTEGER := GREATEST(COALESCE(p_risk_threshold, 50), 1);
  v_risk_score      INTEGER := 0;
  v_linked_accounts TEXT[] := ARRAY[]::TEXT[];
BEGIN
  IF p_user_id IS NULL
     OR p_account_id IS NULL OR btrim(p_account_id) = ''
     OR p_visitor_id IS NULL OR btrim(p_visitor_id) = '' THEN
    RETURN jsonb_build_object(
      'allowed', false,
      'reason', 'Invalid device link arguments.',
      'linked_account_ids', '[]'::jsonb
    );
  END IF;

  -- Serialize concurrent linking attempts per visitor_id to close the
  -- check-then-upsert TOCTOU race condition across different accounts.
  PERFORM pg_advisory_xact_lock(hashtextextended('dev:' || p_visitor_id, 0));

  SELECT COALESCE(array_agg(DISTINCT uf.account_id), ARRAY[]::TEXT[])
    INTO v_linked_accounts
  FROM public.user_fingerprints uf
  WHERE uf.visitor_id = p_visitor_id;

  SELECT COALESCE(df.risk_score, 0)
    INTO v_risk_score
  FROM public.device_fingerprints df
  WHERE df.visitor_id = p_visitor_id;

  v_risk_score := COALESCE(v_risk_score, 0);

  IF v_risk_score >= v_threshold THEN
    RETURN jsonb_build_object(
      'allowed', false,
      'reason', format('Elevated device risk score (%s)', v_risk_score),
      'linked_account_ids', to_jsonb(v_linked_accounts)
    );
  END IF;

  IF COALESCE(array_length(v_linked_accounts, 1), 0) > 0
     AND NOT (p_account_id = ANY(v_linked_accounts)) THEN
    RETURN jsonb_build_object(
      'allowed', false,
      'reason', 'Multi-account detected: device already bound to another account.',
      'linked_account_ids', to_jsonb(v_linked_accounts)
    );
  END IF;

  INSERT INTO public.device_fingerprints (visitor_id, last_seen, created_at)
  VALUES (p_visitor_id, v_now, v_now)
  ON CONFLICT (visitor_id) DO UPDATE SET
    last_seen = EXCLUDED.last_seen;

  INSERT INTO public.user_fingerprints
    (user_id, account_id, visitor_id, ipv4_address, ipv6_address, claimed_alt_ip, linked_at)
  VALUES
    (p_user_id, p_account_id, p_visitor_id, p_ipv4, p_ipv6, p_claimed_alt_ip, v_now)
  ON CONFLICT (user_id, visitor_id) DO UPDATE SET
    account_id     = EXCLUDED.account_id,
    ipv4_address   = COALESCE(EXCLUDED.ipv4_address, public.user_fingerprints.ipv4_address),
    ipv6_address   = COALESCE(EXCLUDED.ipv6_address, public.user_fingerprints.ipv6_address),
    claimed_alt_ip = COALESCE(EXCLUDED.claimed_alt_ip, public.user_fingerprints.claimed_alt_ip),
    linked_at      = EXCLUDED.linked_at;

  RETURN jsonb_build_object(
    'allowed', true,
    'reason', NULL,
    'linked_account_ids', to_jsonb(ARRAY[p_account_id])
  );
END;
$$;

REVOKE ALL ON FUNCTION public.link_device_to_account_atomic(UUID, TEXT, TEXT, TEXT, TEXT, TEXT, TIMESTAMPTZ, INTEGER) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.link_device_to_account_atomic(UUID, TEXT, TEXT, TEXT, TEXT, TEXT, TIMESTAMPTZ, INTEGER) TO service_role;
