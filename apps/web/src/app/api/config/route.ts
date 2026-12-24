import type { AppConfig } from "@notesvault/shared";
import { NextResponse } from "next/server";

export const dynamic = "force-dynamic";

/**
 * Social providers are configured in Neon Auth (project settings). This flag
 * only controls which buttons the sign-in UI shows, so keep it in sync with
 * the providers enabled on the Neon Auth branch (comma-separated, e.g. "google,github").
 */
export function GET() {
  const enabled = new Set(
    (process.env.AUTH_PROVIDERS ?? "")
      .split(",")
      .map((provider) => provider.trim().toLowerCase())
      .filter(Boolean),
  );
  const body: AppConfig = {
    providers: {
      github: enabled.has("github"),
      google: enabled.has("google"),
    },
  };
  return NextResponse.json(body);
}
