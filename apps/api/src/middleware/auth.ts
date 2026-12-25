import { createMiddleware } from "hono/factory";
import { env } from "../env";
import { purgeIfDueForUser } from "../lib/account-purge";
import { errorBody } from "../lib/http";

export interface SessionUser {
  id: string;
  name: string;
  email: string;
  image: string | null;
}

export type AppEnv = {
  Variables: {
    user: SessionUser;
  };
};

const AUTH_ORIGIN = env.NEON_AUTH_BASE_URL.replace(/\/$/, "");

interface NeonAuthSessionPayload {
  user?: {
    id?: string;
    name?: string;
    email?: string;
    image?: string | null;
  };
}

function toSessionUser(payload: unknown): SessionUser | null {
  const user = (payload as NeonAuthSessionPayload | null)?.user;
  if (!user?.id || !user.email) return null;
  return {
    id: user.id,
    name: user.name ?? user.email,
    email: user.email,
    image: user.image ?? null,
  };
}

type SessionLookup = { ok: true; user: SessionUser | null } | { ok: false };

/**
 * Managed Neon Auth owns sessions. The browser talks to Neon Auth through the
 * web app's `/api/auth/*` proxy, so the session cookies live on the web origin
 * and are forwarded to this API by the same proxy. Verify them by asking the
 * branch's Auth server who the cookies belong to.
 */
async function lookupSession(cookieHeader: string): Promise<SessionLookup> {
  let res: Response;
  try {
    res = await fetch(`${AUTH_ORIGIN}/get-session`, {
      headers: { accept: "application/json", cookie: cookieHeader },
      signal: AbortSignal.timeout(8000),
    });
  } catch {
    return { ok: false };
  }

  if (res.status >= 500) return { ok: false };
  if (!res.ok) return { ok: true, user: null };

  const payload = await res.json().catch(() => null);
  return { ok: true, user: toSessionUser(payload) };
}

export const requireAuth = createMiddleware<AppEnv>(async (c, next) => {
  const cookie = c.req.header("cookie");
  if (!cookie) {
    return c.json(errorBody("UNAUTHORIZED", "Sign in to continue"), 401);
  }

  const result = await lookupSession(cookie);
  if (!result.ok) {
    return c.json(
      errorBody("AUTH_UNAVAILABLE", "Couldn't verify your session right now. Try again."),
      503,
    );
  }
  if (!result.user) {
    return c.json(errorBody("UNAUTHORIZED", "Sign in to continue"), 401);
  }

  try {
    if (await purgeIfDueForUser(result.user.id)) {
      return c.json(
        errorBody("ACCOUNT_DELETED", "Your account and data were permanently deleted."),
        401,
      );
    }
  } catch (error) {
    console.error("[api] account deletion check failed", error);
  }

  c.set("user", result.user);
  await next();
});
