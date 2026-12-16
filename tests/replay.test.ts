import { describe, expect, test } from "bun:test";
import { readBoundedJson } from "../edge-functions/_shared/http.ts";
import {
  MAX_FUTURE_SKEW_MS,
  MAX_REQUEST_AGE_MS,
  consumeNonceOnce,
  validateRequestTimestamp,
} from "../edge-functions/_shared/replay.ts";
import { MockSecurityDb } from "./helpers/mock-db.ts";

describe("Timestamp skew, single-use nonces, cooldown rollover & bounded streaming JSON", () => {
  test("accepts fresh timestamps and rejects stale, future-skewed, and absurd values", () => {
    const now = 1_780_000_000_000;

    expect(validateRequestTimestamp(now, now).valid).toBe(true);
    expect(validateRequestTimestamp(now - MAX_REQUEST_AGE_MS, now).valid).toBe(true);
    expect(validateRequestTimestamp(now + MAX_FUTURE_SKEW_MS, now).valid).toBe(true);

    const stale = validateRequestTimestamp(now - MAX_REQUEST_AGE_MS - 1, now);
    expect(stale.valid).toBe(false);
    if (!stale.valid) expect(stale.error).toBe("stale_request");

    const future = validateRequestTimestamp(now + MAX_FUTURE_SKEW_MS + 1, now);
    expect(future.valid).toBe(false);
    if (!future.valid) expect(future.error).toBe("future_timestamp");

    expect(validateRequestTimestamp(1000, now).valid).toBe(false);
    expect(validateRequestTimestamp(undefined, now).valid).toBe(false);
  });

  test("register_nonce_once admits nonce exactly once per scope and fails closed on outage", async () => {
    const db = new MockSecurityDb();
    const first = await consumeNonceOnce(db, "acct-1", "unique_nonce_1234567890", 10);
    const replay = await consumeNonceOnce(db, "acct-1", "unique_nonce_1234567890", 10);
    const otherScope = await consumeNonceOnce(db, "acct-2", "unique_nonce_1234567890", 10);

    expect(first).toEqual({ accepted: true, available: true });
    expect(replay).toEqual({ accepted: false, available: true });
    expect(otherScope).toEqual({ accepted: true, available: true });

    db.faultInjections.add("register_nonce_once");
    const unavailable = await consumeNonceOnce(db, "acct-1", "fresh_nonce_1234567890", 10);
    expect(unavailable).toEqual({ accepted: false, available: false });
  });

  test("readBoundedJson rejects oversized Content-Length and cancels oversized streams before buffering (F-08)", async () => {
    // 1. Content-Length pre-check rejects before reading body
    const headerTooLarge = new Request("https://edge.example/action", {
      method: "POST",
      headers: { "content-length": "50000" },
      body: JSON.stringify({ hello: "world" }),
    });
    const res1 = await readBoundedJson(headerTooLarge, 4096);
    expect(res1).toEqual({ ok: false, status: 413, error: "request_too_large" });

    // 2. Chunked stream without Content-Length cancels mid-stream before final chunk is read
    let chunksPulled = 0;
    let streamCancelled = false;
    const encoder = new TextEncoder();
    const oversizedStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        chunksPulled += 1;
        if (chunksPulled <= 3) {
          controller.enqueue(encoder.encode("a".repeat(100)));
        } else {
          controller.close();
        }
      },
      cancel() {
        streamCancelled = true;
      },
    });
    const streamReq = new Request("https://edge.example/action", {
      method: "POST",
      body: oversizedStream,
    });
    const res2 = await readBoundedJson(streamReq, 150);
    expect(res2).toEqual({ ok: false, status: 413, error: "request_too_large" });
    expect(streamCancelled).toBe(true);
    expect(chunksPulled).toBe(2);

    // 3. Valid multi-chunk JSON under limit succeeds
    let i = 0;
    const parts = [encoder.encode('{"ok":true,'), encoder.encode('"count":42}')];
    const validStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        if (i < parts.length) controller.enqueue(parts[i++]);
        else controller.close();
      },
    });
    const validReq = new Request("https://edge.example/action", {
      method: "POST",
      body: validStream,
    });
    const res3 = await readBoundedJson<{ ok: boolean; count: number }>(validReq, 1024);
    expect(res3).toEqual({ ok: true, data: { ok: true, count: 42 } });
  });

  test("enforce_rate_limit_atomic enforces cooldown across window rollover boundaries (F-14)", async () => {
    const db = new MockSecurityDb(1_780_000_000_000);
    // Request #0 starts the 60s window at t0
    const r0 = await db.rpc<{ allowed: boolean; current_count: number }>(
      "enforce_rate_limit_atomic",
      {
        p_identifier: "action-acct:u1",
        p_window_seconds: 60,
        p_max_requests: 10,
        p_cooldown_ms: 2000,
      },
    );
    expect(r0.data?.allowed).toBe(true);

    // Request #1 near end of window (t0 + 59.5s)
    db.nowMs += 59_500;
    const r1 = await db.rpc<{ allowed: boolean; current_count: number }>(
      "enforce_rate_limit_atomic",
      {
        p_identifier: "action-acct:u1",
        p_window_seconds: 60,
        p_max_requests: 10,
        p_cooldown_ms: 2000,
      },
    );
    expect(r1.data?.allowed).toBe(true);
    expect(r1.data?.current_count).toBe(2);

    // Window rolls over at t0 + 60.5s, only 1000ms after last_seen -> cooldown STILL blocks!
    db.nowMs += 1000;
    const r2 = await db.rpc<{ allowed: boolean; retry_after: number }>(
      "enforce_rate_limit_atomic",
      {
        p_identifier: "action-acct:u1",
        p_window_seconds: 60,
        p_max_requests: 10,
        p_cooldown_ms: 2000,
      },
    );
    expect(r2.data?.allowed).toBe(false);

    // Once cooldown elapses (+1500ms -> 2500ms since r1), rolled window resets to 1
    db.nowMs += 1500;
    const r3 = await db.rpc<{ allowed: boolean; current_count: number }>(
      "enforce_rate_limit_atomic",
      {
        p_identifier: "action-acct:u1",
        p_window_seconds: 60,
        p_max_requests: 10,
        p_cooldown_ms: 2000,
      },
    );
    expect(r3.data?.allowed).toBe(true);
    expect(r3.data?.current_count).toBe(1);
  });
});
