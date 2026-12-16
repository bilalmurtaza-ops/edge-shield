const textDecoder = new TextDecoder();

export function isOriginAllowed(
  origin: string | null,
  allowedOrigins: readonly string[],
): boolean {
  if (!origin) return false;
  return allowedOrigins.includes(origin);
}

export function getCorsHeaders(
  origin: string | null,
  allowedOrigins: readonly string[],
  allowedMethods: string,
): Record<string, string> {
  const headers: Record<string, string> = {
    "Access-Control-Allow-Methods": allowedMethods,
    "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
    // Responses differ per origin — prevent intermediary caches from reusing
    // one origin's CORS decision for another.
    "Vary": "Origin",
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'none'; frame-ancestors 'none'",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Cache-Control": "no-store, no-cache, must-revalidate, private",
    "Pragma": "no-cache",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  };

  // Omit Access-Control-Allow-Origin completely when disallowed.
  if (isOriginAllowed(origin, allowedOrigins) && origin) {
    headers["Access-Control-Allow-Origin"] = origin;
  }

  return headers;
}

export function jsonResponse(
  body: Record<string, unknown>,
  status: number,
  corsHeaders: Record<string, string>,
  extraHeaders?: Record<string, string>,
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      ...corsHeaders,
      ...(extraHeaders ?? {}),
      "Content-Type": "application/json",
    },
  });
}

export async function readBoundedJson<T extends object>(
  req: Request,
  maxBytes: number,
): Promise<
  | { ok: true; data: T }
  | { ok: false; status: 400 | 413; error: "invalid_json" | "request_too_large" }
> {
  const contentLengthRaw = req.headers.get("content-length");
  if (contentLengthRaw !== null) {
    const contentLength = Number(contentLengthRaw);
    if (Number.isFinite(contentLength) && contentLength > maxBytes) {
      if (req.body) {
        await req.body.cancel().catch(() => {});
      }
      return { ok: false, status: 413, error: "request_too_large" };
    }
  }

  if (!req.body) {
    return { ok: false, status: 400, error: "invalid_json" };
  }

  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;

  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      totalBytes += value.byteLength;
      if (totalBytes > maxBytes) {
        await reader.cancel().catch(() => {});
        return { ok: false, status: 413, error: "request_too_large" };
      }
      chunks.push(value);
    }
  } catch {
    return { ok: false, status: 400, error: "invalid_json" };
  } finally {
    try {
      reader.releaseLock();
    } catch {
      // Stream may already be cancelled/closed.
    }
  }

  const combined = new Uint8Array(totalBytes);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }

  const bodyText = textDecoder.decode(combined);

  try {
    const parsed: unknown = JSON.parse(bodyText);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { ok: false, status: 400, error: "invalid_json" };
    }
    return { ok: true, data: parsed as T };
  } catch {
    return { ok: false, status: 400, error: "invalid_json" };
  }
}

export function extractBearerToken(req: Request): string | null {
  const authHeader =
    req.headers.get("authorization") ?? req.headers.get("Authorization");
  if (!authHeader) return null;
  const match = authHeader.match(/^Bearer\s+(.+)$/i);
  const token = match?.[1]?.trim() ?? "";
  return token.length > 0 ? token : null;
}

const BOT_UA_PATTERNS = [
  /curl/i,
  /wget/i,
  /python-requests/i,
  /python-urllib/i,
  /httpie/i,
  /postman/i,
  /insomnia/i,
  /axios/i,
  /node-fetch/i,
  /go-http-client/i,
  /java/i,
  /okhttp/i,
  /scrapy/i,
  /bot/i,
  /spider/i,
  /crawler/i,
];

const BROWSER_UA_PATTERNS = [
  /mozilla/i,
  /chrome/i,
  /safari/i,
  /firefox/i,
  /edge/i,
  /opera/i,
];

/**
 * Low-cost heuristic hygiene filter that turns away default CLI scrapers before
 * hitting auth/DB resources. Never relied upon as a strong security boundary.
 */
export function validateBrowserUserAgent(userAgent: string | null): boolean {
  if (!userAgent || userAgent.length < 10) return false;
  if (BOT_UA_PATTERNS.some((re) => re.test(userAgent))) return false;
  return BROWSER_UA_PATTERNS.some((re) => re.test(userAgent));
}
