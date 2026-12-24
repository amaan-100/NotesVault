import { createNeonAuth } from "@neon/auth/next/server";

type NeonAuth = ReturnType<typeof createNeonAuth>;

let instance: NeonAuth | null = null;

/**
 * Created on the first auth request rather than at module load, so `next build`
 * can collect route configuration without runtime auth secrets (e.g. in CI).
 */
export function getAuth(): NeonAuth {
  if (instance) return instance;
  const baseUrl = process.env.NEON_AUTH_BASE_URL;
  const secret = process.env.NEON_AUTH_COOKIE_SECRET;
  if (!baseUrl) throw new Error("NEON_AUTH_BASE_URL is not set");
  if (!secret) throw new Error("NEON_AUTH_COOKIE_SECRET is not set");
  instance = createNeonAuth({
    baseUrl,
    cookies: { secret },
  });
  return instance;
}
