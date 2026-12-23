import { sql } from "drizzle-orm";
import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { cors } from "hono/cors";
import { HTTPException } from "hono/http-exception";
import { secureHeaders } from "hono/secure-headers";
import { auth } from "./auth";
import { db } from "./db/client";
import { env, oauthEnabled } from "./env";
import { AppError, errorBody } from "./lib/http";
import { notesRoutes } from "./routes/notes";
import { tagsRoutes } from "./routes/tags";

export const app = new Hono();

app.use("*", secureHeaders());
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

app.get("/api/config", (c) => c.json({ providers: oauthEnabled }));

app.on(["GET", "POST"], "/api/auth/*", (c) => auth.handler(c.req.raw));

app.route("/api/notes", notesRoutes);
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
