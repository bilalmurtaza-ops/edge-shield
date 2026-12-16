export interface FunctionError {
  message: string;
  status?: number;
}

export interface FunctionResult<T> {
  data: T | null;
  error: FunctionError | null;
}

const DEFAULT_FUNCTION_TIMEOUT_MS = 10_000;

export async function callFunction<T = Record<string, unknown>>(
  url: string,
  body: Record<string, unknown>,
  accessToken?: string,
  timeoutMs = DEFAULT_FUNCTION_TIMEOUT_MS,
): Promise<FunctionResult<T>> {
  const controller = new AbortController();
  const timer = globalThis.setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(accessToken ? { Authorization: `Bearer ${accessToken}` } : {}),
      },
      body: JSON.stringify(body),
      signal: controller.signal,
    });

    let json: unknown = null;
    try {
      json = await res.json();
    } catch {
      return {
        data: null,
        error: { message: res.statusText || "Invalid JSON response", status: res.status },
      };
    }

    if (!res.ok) {
      const errMsg =
        json && typeof json === "object" && "error" in json
          ? String((json as { error: unknown }).error)
          : res.statusText;
      return {
        data: json as T,
        error: { message: errMsg, status: res.status },
      };
    }

    return { data: json as T, error: null };
  } catch (err) {
    return {
      data: null,
      error: { message: err instanceof Error ? err.message : "Network error" },
    };
  } finally {
    globalThis.clearTimeout(timer);
  }
}

/**
 * Retries ONLY on genuine transport failures (no HTTP status), taking a body
 * factory so each retry mints a fresh CSPRNG nonce and timestamp rather than
 * self-triggering 409 replay_detected.
 */
export async function invokeWithRetry<T = Record<string, unknown>>(
  url: string,
  bodyFactory: () => Record<string, unknown>,
  accessToken?: string,
  delayMs = 1500,
): Promise<FunctionResult<T>> {
  const first = await callFunction<T>(url, bodyFactory(), accessToken);
  if (first.error && (first.error.status === undefined || first.error.status === null)) {
    await new Promise<void>((resolve) => window.setTimeout(resolve, delayMs));
    return callFunction<T>(url, bodyFactory(), accessToken);
  }
  return first;
}

export const FN = {
  attestV4: (import.meta.env.VITE_FN_ATTEST_V4 as string | undefined) ?? "",
  attestV6: (import.meta.env.VITE_FN_ATTEST_V6 as string | undefined) ?? "",
  checkIp: (import.meta.env.VITE_FN_CHECK_IP as string | undefined) ?? "",
  verifySession: (import.meta.env.VITE_FN_VERIFY_SESSION as string | undefined) ?? "",
  checkQuota: (import.meta.env.VITE_FN_CHECK_QUOTA as string | undefined) ?? "",
  protectedAction: (import.meta.env.VITE_FN_PROTECTED_ACTION as string | undefined) ?? "",
};
