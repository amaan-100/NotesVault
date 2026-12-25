import { NextResponse } from "next/server";

export const dynamic = "force-dynamic";

/**
 * Daily Vercel Cron (see vercel.json). Vercel sends `Authorization: Bearer CRON_SECRET`
 * when the CRON_SECRET env var is configured. We forward to the API, which performs
 * the actual purge of accounts whose deletion grace period has ended.
 */
export async function GET(request: Request) {
  const secret = process.env.CRON_SECRET;
  if (!secret) {
    return NextResponse.json(
      { ok: false, error: "CRON_SECRET is not configured" },
      { status: 503 },
    );
  }
  if (request.headers.get("authorization") !== `Bearer ${secret}`) {
    return NextResponse.json({ ok: false, error: "Unauthorized" }, { status: 401 });
  }

  const apiOrigin = (process.env.API_ORIGIN ?? "http://localhost:8787").replace(/\/$/, "");
  try {
    const res = await fetch(`${apiOrigin}/api/maintenance/purge`, {
      method: "POST",
      headers: { "x-cron-secret": secret },
      cache: "no-store",
    });
    const body = (await res.json().catch(() => null)) as { purged?: number } | null;
    if (!res.ok) {
      return NextResponse.json({ ok: false, error: "Purge request failed" }, { status: 502 });
    }
    return NextResponse.json({ ok: true, purged: body?.purged ?? 0 });
  } catch {
    return NextResponse.json({ ok: false, error: "Could not reach the API" }, { status: 502 });
  }
}
