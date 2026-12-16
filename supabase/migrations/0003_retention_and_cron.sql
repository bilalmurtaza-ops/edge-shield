-- ============================================================================
-- 0003_retention_and_cron.sql
-- Automated retention cleanup & pg_cron scheduling
-- ============================================================================
-- Note: None of these cleanup functions check auth.role() in-body because
-- pg_cron executes without a JWT (auth.role() is NULL). Access is enforced via
-- REVOKE ALL FROM PUBLIC + explicit GRANT EXECUTE to service_role and postgres.
-- ============================================================================

CREATE OR REPLACE FUNCTION public.cleanup_old_rate_limit_state()
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_deleted INTEGER;
BEGIN
  DELETE FROM public.rate_limit_state
  WHERE window_start < now() - INTERVAL '2 hours';

  GET DIAGNOSTICS v_deleted = ROW_COUNT;
  RETURN v_deleted;
END;
$$;

CREATE OR REPLACE FUNCTION public.cleanup_expired_nonces()
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_deleted INTEGER;
BEGIN
  DELETE FROM public.request_nonces
  WHERE created_at < now() - INTERVAL '30 minutes';

  GET DIAGNOSTICS v_deleted = ROW_COUNT;
  RETURN v_deleted;
END;
$$;

CREATE OR REPLACE FUNCTION public.cleanup_stale_ip_cache()
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_deleted INTEGER;
BEGIN
  DELETE FROM public.ip_cache
  WHERE last_checked < now() - INTERVAL '7 days';

  GET DIAGNOSTICS v_deleted = ROW_COUNT;
  RETURN v_deleted;
END;
$$;

CREATE OR REPLACE FUNCTION public.cleanup_old_daily_quotas()
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_acct_deleted INTEGER := 0;
  v_ip_deleted   INTEGER := 0;
BEGIN
  DELETE FROM public.daily_account_quotas
  WHERE limit_date < ((now() AT TIME ZONE 'UTC')::date - 30);
  GET DIAGNOSTICS v_acct_deleted = ROW_COUNT;

  DELETE FROM public.daily_ip_quotas
  WHERE limit_date < ((now() AT TIME ZONE 'UTC')::date - 30);
  GET DIAGNOSTICS v_ip_deleted = ROW_COUNT;

  RETURN v_acct_deleted + v_ip_deleted;
END;
$$;

CREATE OR REPLACE FUNCTION public.cleanup_expired_ip_bans()
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_deleted INTEGER;
BEGIN
  DELETE FROM public.banned_ips
  WHERE expires_at IS NOT NULL AND expires_at < now();

  GET DIAGNOSTICS v_deleted = ROW_COUNT;
  RETURN v_deleted;
END;
$$;

CREATE OR REPLACE FUNCTION public.cleanup_old_security_events()
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_deleted INTEGER;
BEGIN
  DELETE FROM public.security_events
  WHERE occurred_at < now() - INTERVAL '90 days';

  GET DIAGNOSTICS v_deleted = ROW_COUNT;
  RETURN v_deleted;
END;
$$;

CREATE OR REPLACE FUNCTION public.cleanup_orphan_device_fingerprints()
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_deleted INTEGER;
BEGIN
  DELETE FROM public.device_fingerprints df
  WHERE df.last_seen < now() - INTERVAL '30 days'
    AND NOT EXISTS (
      SELECT 1 FROM public.user_fingerprints uf WHERE uf.visitor_id = df.visitor_id
    )
    AND NOT EXISTS (
      SELECT 1 FROM public.banned_devices bd WHERE bd.visitor_id = df.visitor_id
    );

  GET DIAGNOSTICS v_deleted = ROW_COUNT;
  RETURN v_deleted;
END;
$$;

REVOKE ALL ON FUNCTION public.cleanup_old_rate_limit_state() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.cleanup_old_rate_limit_state() TO service_role, postgres;

REVOKE ALL ON FUNCTION public.cleanup_expired_nonces() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.cleanup_expired_nonces() TO service_role, postgres;

REVOKE ALL ON FUNCTION public.cleanup_stale_ip_cache() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.cleanup_stale_ip_cache() TO service_role, postgres;

REVOKE ALL ON FUNCTION public.cleanup_old_daily_quotas() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.cleanup_old_daily_quotas() TO service_role, postgres;

REVOKE ALL ON FUNCTION public.cleanup_expired_ip_bans() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.cleanup_expired_ip_bans() TO service_role, postgres;

REVOKE ALL ON FUNCTION public.cleanup_old_security_events() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.cleanup_old_security_events() TO service_role, postgres;

CREATE OR REPLACE FUNCTION public.decay_device_risk_scores(
  p_decay_amount INTEGER DEFAULT 10,
  p_quiet_hours  INTEGER DEFAULT 24
)
RETURNS INTEGER
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public
AS $$
DECLARE
  v_decay   INTEGER := GREATEST(COALESCE(p_decay_amount, 10), 1);
  v_hours   INTEGER := GREATEST(COALESCE(p_quiet_hours, 24), 1);
  v_updated INTEGER;
BEGIN
  UPDATE public.device_fingerprints df
  SET risk_score      = GREATEST(0, df.risk_score - v_decay),
      risk_updated_at = now()
  WHERE df.risk_score > 0
    AND df.risk_updated_at < now() - make_interval(hours => v_hours)
    AND NOT EXISTS (
      SELECT 1 FROM public.banned_devices bd WHERE bd.visitor_id = df.visitor_id
    );

  GET DIAGNOSTICS v_updated = ROW_COUNT;
  RETURN v_updated;
END;
$$;

REVOKE ALL ON FUNCTION public.cleanup_orphan_device_fingerprints() FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.cleanup_orphan_device_fingerprints() TO service_role, postgres;

REVOKE ALL ON FUNCTION public.decay_device_risk_scores(INTEGER, INTEGER) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION public.decay_device_risk_scores(INTEGER, INTEGER) TO service_role, postgres;

-- Idempotent pg_cron scheduling (best-effort if extension is available)
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_available_extensions WHERE name = 'pg_cron') THEN
    CREATE EXTENSION IF NOT EXISTS pg_cron WITH SCHEMA pg_catalog;
  END IF;

  IF EXISTS (SELECT 1 FROM pg_extension WHERE extname = 'pg_cron') THEN
    PERFORM cron.unschedule('edgeshield-cleanup-rate-limits')
      WHERE EXISTS (SELECT 1 FROM cron.job WHERE jobname = 'edgeshield-cleanup-rate-limits');
    PERFORM cron.schedule('edgeshield-cleanup-rate-limits', '*/15 * * * *',
      $job$SELECT public.cleanup_old_rate_limit_state()$job$);

    PERFORM cron.unschedule('edgeshield-cleanup-nonces')
      WHERE EXISTS (SELECT 1 FROM cron.job WHERE jobname = 'edgeshield-cleanup-nonces');
    PERFORM cron.schedule('edgeshield-cleanup-nonces', '*/15 * * * *',
      $job$SELECT public.cleanup_expired_nonces()$job$);

    PERFORM cron.unschedule('edgeshield-cleanup-ip-cache')
      WHERE EXISTS (SELECT 1 FROM cron.job WHERE jobname = 'edgeshield-cleanup-ip-cache');
    PERFORM cron.schedule('edgeshield-cleanup-ip-cache', '0 3 * * *',
      $job$SELECT public.cleanup_stale_ip_cache()$job$);

    PERFORM cron.unschedule('edgeshield-cleanup-ip-bans')
      WHERE EXISTS (SELECT 1 FROM cron.job WHERE jobname = 'edgeshield-cleanup-ip-bans');
    PERFORM cron.schedule('edgeshield-cleanup-ip-bans', '30 3 * * *',
      $job$SELECT public.cleanup_expired_ip_bans()$job$);

    PERFORM cron.unschedule('edgeshield-cleanup-daily-quotas')
      WHERE EXISTS (SELECT 1 FROM cron.job WHERE jobname = 'edgeshield-cleanup-daily-quotas');
    PERFORM cron.schedule('edgeshield-cleanup-daily-quotas', '0 4 * * 0',
      $job$SELECT public.cleanup_old_daily_quotas()$job$);

    PERFORM cron.unschedule('edgeshield-cleanup-security-events')
      WHERE EXISTS (SELECT 1 FROM cron.job WHERE jobname = 'edgeshield-cleanup-security-events');
    PERFORM cron.schedule('edgeshield-cleanup-security-events', '15 4 * * 0',
      $job$SELECT public.cleanup_old_security_events()$job$);

    PERFORM cron.unschedule('edgeshield-cleanup-orphan-devices')
      WHERE EXISTS (SELECT 1 FROM cron.job WHERE jobname = 'edgeshield-cleanup-orphan-devices');
    PERFORM cron.schedule('edgeshield-cleanup-orphan-devices', '45 4 * * 0',
      $job$SELECT public.cleanup_orphan_device_fingerprints()$job$);

    PERFORM cron.unschedule('edgeshield-decay-device-risk')
      WHERE EXISTS (SELECT 1 FROM cron.job WHERE jobname = 'edgeshield-decay-device-risk');
    PERFORM cron.schedule('edgeshield-decay-device-risk', '0 2 * * *',
      $job$SELECT public.decay_device_risk_scores(10, 24)$job$);
  END IF;
EXCEPTION WHEN OTHERS THEN
  RAISE WARNING 'pg_cron scheduling skipped (%). Schedule cleanup routines manually.', SQLERRM;
END $$;
