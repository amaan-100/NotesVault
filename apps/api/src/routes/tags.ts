import { sql } from "drizzle-orm";
import { Hono } from "hono";
import { db } from "../db/client";
import { notes } from "../db/schema";
import { type AppEnv, requireAuth } from "../middleware/auth";

export const tagsRoutes = new Hono<AppEnv>();

tagsRoutes.use("*", requireAuth);

tagsRoutes.get("/", async (c) => {
  const user = c.get("user");
  const result = await db.execute<{ tag: string; count: number }>(sql`
    SELECT tag, count(*)::int AS count
    FROM notes, unnest(${notes.tags}) AS tag
    WHERE ${notes.userId} = ${user.id} AND ${notes.trashedAt} IS NULL
    GROUP BY tag
    ORDER BY count DESC, lower(tag) ASC
    LIMIT 100
  `);
  return c.json({ tags: result.rows });
});
