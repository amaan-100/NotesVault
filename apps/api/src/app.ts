import { timingSafeEqual } from "node:crypto";
import { sql } from "drizzle-orm";
import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { cors } from "hono/cors";
import { HTTPException } from "hono/http-exception";
import { secureHeaders } from "hono/secure-headers";
import { db } from "./db/client";
import { env } from "./env";
import { purgeDueAccountDeletions } from "./lib/account-purge";
import { AppError, errorBody } from "./lib/http";
import { accountRoutes } from "./routes/account";
import { notesRoutes } from "./routes/notes";
import { profileRoutes } from "./routes/profile";
import { tagsRoutes } from "./routes/tags";

export const app = new Hono();

app.use("*", secureHeaders());
app.use("/api/*", async (_c, next) => {
  // Opportunistic cleanup: run any account deletions whose grace period has ended.
  // Throttled in memory; the daily Vercel cron calls the maintenance route to force it.
  try {
    await purgeDueAccountDeletions();
  } catch (error) {
    console.error("[api] deletion sweep failed", error);
  }
  await next();
});
app.use(
  "/api/*",
  cors({
    origin: env.WEB_ORIGIN,
    credentials: true,
    allowMethods: ["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
    allowHeaders: ["Content-Type"],
    maxAge: 600,
  }),
);
app.use(
  "/api/notes",
  bodyLimit({
    maxSize: 3 * 1024 * 1024,
    onError: (c) => c.json(errorBody("PAYLOAD_TOO_LARGE", "Request body is too large"), 413),
  }),
);
app.use(
  "/api/notes/*",
  bodyLimit({
    maxSize: 3 * 1024 * 1024,
    onError: (c) => c.json(errorBody("PAYLOAD_TOO_LARGE", "Request body is too large"), 413),
  }),
);

app.get("/api/health", async (c) => {
  try {
    await db.execute(sql`select 1`);
    return c.json({ ok: true, service: "notesvault-api" });
  } catch (error) {
    console.error("[api] health check failed", error);
    return c.json({ ok: false }, 503);
  }
});

// Called by the Vercel cron route (and usable by any scheduler) to force due account purges.
app.post("/api/maintenance/purge", async (c) => {
  const expected = env.CRON_SECRET;
  const provided = c.req.header("x-cron-secret") ?? "";
  let matches = false;
  if (expected) {
    const providedBuf = Buffer.from(provided);
    const expectedBuf = Buffer.from(expected);
    matches =
      providedBuf.length === expectedBuf.length && timingSafeEqual(providedBuf, expectedBuf);
  }
  if (!matches) {
    return c.json(errorBody("NOT_FOUND", "Route not found"), 404);
  }

  const purged = await purgeDueAccountDeletions({ force: true });
  return c.json({ ok: true, purged });
});

app.route("/api/account", accountRoutes);
app.route("/api/notes", notesRoutes);
app.route("/api/profile", profileRoutes);
app.route("/api/tags", tagsRoutes);

app.notFound((c) => c.json(errorBody("NOT_FOUND", "Route not found"), 404));

app.onError((err, c) => {
  if (err instanceof AppError) {
    return c.json(errorBody(err.code, err.message, err.details), err.status);
  }
  if (err instanceof HTTPException) {
    return c.json(errorBody("HTTP_ERROR", err.message), err.status);
  }
  console.error("[api] unhandled error", err);
  return c.json(errorBody("INTERNAL_ERROR", "Something went wrong on our side"), 500);
});
