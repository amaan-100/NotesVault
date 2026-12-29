import { clearAccountLocalData } from "./local-drafts";

export class ApiError extends Error {
  constructor(
    message: string,
    public readonly status: number,
    public readonly code: string,
    public readonly details?: unknown,
  ) {
    super(message);
    this.name = "ApiError";
  }
}

interface ApiOptions {
  method?: "GET" | "POST" | "PATCH" | "DELETE";
  body?: unknown;
  signal?: AbortSignal;
}

export async function api<T>(path: string, options: ApiOptions = {}): Promise<T> {
  const headers: Record<string, string> = { Accept: "application/json" };
  let body: string | undefined;
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(options.body);
  }

  let res: Response;
  try {
    res = await fetch(`/api${path}`, {
      method: options.method ?? "GET",
      headers,
      body,
      credentials: "include",
      signal: options.signal,
    });
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") throw error;
    throw new ApiError(
      "Couldn't reach the server. Check your connection and try again.",
      0,
      "NETWORK_ERROR",
    );
  }

  if (res.status === 204) return undefined as T;

  let payload: unknown = null;
  const contentType = res.headers.get("content-type") ?? "";
  if (contentType.includes("application/json")) {
    payload = await res.json().catch(() => null);
  } else {
    const text = await res.text().catch(() => "");
    payload = text ? { error: { message: text } } : null;
  }

  if (!res.ok) {
    const errObj = (
      payload as { error?: { code?: string; message?: string; details?: unknown } } | null
    )?.error;
    const message = errObj?.message ?? `Request failed (${res.status})`;
    const code = errObj?.code ?? "REQUEST_FAILED";
    if (
      res.status === 401 &&
      typeof window !== "undefined" &&
      (window.location.pathname.startsWith("/app") ||
        window.location.pathname.startsWith("/account"))
    ) {
      if (code === "ACCOUNT_DELETED") {
        clearAccountLocalData();
        // Clear the cached session cookie too, otherwise the login page would bounce back to /app.
        try {
          await fetch("/api/auth/sign-out", {
            method: "POST",
            credentials: "include",
            headers: { "Content-Type": "application/json" },
            body: "{}",
          });
        } catch {
          // still redirect to the login notice
        }
        window.location.assign("/login?deleted=1");
      } else {
        window.location.assign("/login");
      }
    }
    throw new ApiError(message, res.status, code, errObj?.details);
  }

  return payload as T;
}
