import { describe, expect, test } from "bun:test";
import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";

const MIGRATIONS_DIR = path.resolve(import.meta.dir, "..", "supabase", "migrations");
const MIGRATION_FILES = readdirSync(MIGRATIONS_DIR)
  .filter((f) => f.endsWith(".sql"))
  .sort();

const ALL_SQL = MIGRATION_FILES.map((f) => ({
  name: f,
  sql: readFileSync(path.join(MIGRATIONS_DIR, f), "utf8"),
}));

const stripSqlComments = (sql: string): string =>
  sql
    .split(/\r?\n/)
    .map((line) => line.replace(/--.*$/, ""))
    .join("\n");

describe("PostgreSQL SQL security invariants static verifier", () => {
  test("every table enforces RLS with RESTRICTIVE deny-all policy and revokes anon/authenticated", () => {
    const tablesSql = ALL_SQL.map((m) => stripSqlComments(m.sql)).join("\n");
    const createdTables = Array.from(
      tablesSql.matchAll(/CREATE TABLE IF NOT EXISTS public\.([a-z_]+)/g),
    ).map((m) => m[1]);

    expect(createdTables.length).toBe(11);
    for (const table of createdTables) {
      expect(tablesSql).toContain(`'${table}'`);
    }
    expect(tablesSql).toContain("ENABLE ROW LEVEL SECURITY");
    expect(tablesSql).toContain("AS RESTRICTIVE FOR ALL TO PUBLIC USING (false) WITH CHECK (false)");
    expect(tablesSql).toContain("REVOKE ALL ON TABLE public.%I FROM anon");
    expect(tablesSql).toContain("REVOKE ALL ON TABLE public.%I FROM authenticated");
  });

  test("all SECURITY DEFINER functions pin search_path = public and revoke PUBLIC execution", () => {
    const rpcSql = stripSqlComments(ALL_SQL.find((m) => m.name.includes("0002"))!.sql);
    const definerMatches = Array.from(rpcSql.matchAll(/CREATE OR REPLACE FUNCTION public\.([a-z_]+)\(/g));
    expect(definerMatches.length).toBeGreaterThanOrEqual(11);

    for (const match of definerMatches) {
      const fnName = match[1];
      expect(rpcSql).toContain(`REVOKE ALL ON FUNCTION public.${fnName}`);
      expect(rpcSql).toContain(`GRANT EXECUTE ON FUNCTION public.${fnName}`);
    }

    const searchPathCount = (rpcSql.match(/SET search_path = public/g) ?? []).length;
    expect(searchPathCount).toBe(definerMatches.length);
  });

  test("forbids composite RECORD IS NOT NULL ban bug and auth.role() in pg_cron cleanups", () => {
    const joined = ALL_SQL.map((m) => stripSqlComments(m.sql)).join("\n");
    expect(joined).not.toMatch(/v_ban\s+IS\s+NOT\s+NULL/i);
    expect(joined).toContain("IF FOUND THEN");

    const cronSql = stripSqlComments(ALL_SQL.find((m) => m.name.includes("0003"))!.sql);
    expect(cronSql).not.toMatch(/auth\.role\s*\(\s*\)/i);
  });

  test("enforces decoupled daily account/IP quotas, 64-bit sorted locks, and mathematical ::ffff:0:0/96 unwrapping", () => {
    const schemaSql = stripSqlComments(ALL_SQL.find((m) => m.name.includes("0001"))!.sql);
    const rpcSql = stripSqlComments(ALL_SQL.find((m) => m.name.includes("0002"))!.sql);
    const cronSql = stripSqlComments(ALL_SQL.find((m) => m.name.includes("0003"))!.sql);

    // F-04: decoupled daily_account_quotas + daily_ip_quotas with sorted 64-bit locks
    expect(schemaSql).toContain("CREATE TABLE IF NOT EXISTS public.daily_account_quotas");
    expect(schemaSql).toContain("CREATE TABLE IF NOT EXISTS public.daily_ip_quotas");
    expect(rpcSql).toContain("FROM public.daily_account_quotas");
    expect(rpcSql).toContain("FROM public.daily_ip_quotas");
    expect(rpcSql).toContain("GREATEST(v_v4_count, v_v6_count)");
    expect(rpcSql).toContain("hashtextextended(");
    expect(rpcSql).toContain("ORDER BY k");

    // F-05: UNIQUE(ip_key), deterministic ban ordering, non-downgrading expiry, gated cascade
    expect(schemaSql).toContain("CONSTRAINT uq_banned_ips_ip_key UNIQUE (ip_key)");
    expect(rpcSql).toContain("ORDER BY b.expires_at NULLS FIRST, b.expires_at DESC");
    expect(rpcSql).toContain("GREATEST(public.banned_ips.expires_at, EXCLUDED.expires_at)");
    expect(rpcSql).toContain("IF v_expires_at IS NULL THEN");

    // F-09 & F-14 & F-02 & N-04 & N-06 invariants
    expect(schemaSql).toContain("'::ffff:0:0/96'::inet");
    expect(rpcSql).toContain("FOR UPDATE SKIP LOCKED");
    expect(rpcSql).toContain("public.banned_ips.expires_at > now()");
    expect(rpcSql).not.toContain("touch_device_sighting");
    expect(rpcSql).toContain("link_device_to_account_atomic");
    expect(rpcSql).toContain("hashtextextended('dev:' || p_visitor_id, 0)");
    expect(rpcSql).toContain("(now() AT TIME ZONE 'UTC')::date");
    expect(rpcSql).not.toContain("CURRENT_DATE");
    expect(cronSql).toContain("(now() AT TIME ZONE 'UTC')::date");
    expect(cronSql).not.toContain("CURRENT_DATE");
    expect(cronSql).toContain("CREATE OR REPLACE FUNCTION public.decay_device_risk_scores(");
    expect(cronSql).toContain("GRANT EXECUTE ON FUNCTION public.decay_device_risk_scores");
  });
});
