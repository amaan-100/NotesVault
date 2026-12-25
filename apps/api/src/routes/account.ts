import { zValidator } from "@hono/zod-validator";
import { accountDeletionRequestSchema, LIMITS } from "@notesvault/shared";
import { eq } from "drizzle-orm";
import { Hono } from "hono";
import { db } from "../db/client";
import { accountDeletions } from "../db/schema";
import { purgeDueAccountDeletions } from "../lib/account-purge";
import { type AppEnv, requireAuth } from "../middleware/auth";

export const accountRoutes = new Hono<AppEnv>();

accountRoutes.use("*", requireAuth);

function toDeletionDTO(row: { requestedAt: Date; executeAfter: Date }) {
  return {
    requestedAt: row.requestedAt.toISOString(),
    executeAfter: row.executeAfter.toISOString(),
  };
}

// ── Deletion status ───────────────────────────────────────────────────────

accountRoutes.get("/deletion", async (c) => {
  // Opening the app is a good moment to sweep any other accounts whose grace period ended.
  await purgeDueAccountDeletions({ force: true }).catch((error) => {
    console.error("[api] deletion sweep failed", error);
  });

  const user = c.get("user");
  const [row] = await db
    .select()
    .from(accountDeletions)
    .where(eq(accountDeletions.userId, user.id))
    .limit(1);
  return c.json({ deletion: row ? toDeletionDTO(row) : null });
});

// ── Schedule deletion (7-day grace period) ────────────────────────────────

accountRoutes.post("/deletion", zValidator("json", accountDeletionRequestSchema), async (c) => {
  const user = c.get("user");
  const now = new Date();
  const executeAfter = new Date(
    now.getTime() + LIMITS.accountDeletionGraceDays * 24 * 60 * 60 * 1000,
  );

  const [row] = await db
    .insert(accountDeletions)
    .values({ userId: user.id, requestedAt: now, executeAfter })
    .onConflictDoUpdate({
      target: accountDeletions.userId,
      set: { requestedAt: now, executeAfter },
    })
    .returning();

  if (!row) throw new Error("Could not schedule account deletion");
  return c.json({ deletion: toDeletionDTO(row) });
});

// ── Cancel a scheduled deletion ───────────────────────────────────────────

accountRoutes.delete("/deletion", async (c) => {
  const user = c.get("user");
  const deleted = await db
    .delete(accountDeletions)
    .where(eq(accountDeletions.userId, user.id))
    .returning({ userId: accountDeletions.userId });
  return c.json({ cancelled: deleted.length > 0 });
});
