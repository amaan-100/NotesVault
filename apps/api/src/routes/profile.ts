import { zValidator } from "@hono/zod-validator";
import { profileAvatarSchema } from "@notesvault/shared";
import { eq } from "drizzle-orm";
import { Hono } from "hono";
import { db } from "../db/client";
import { userProfiles } from "../db/schema";
import { type AppEnv, requireAuth } from "../middleware/auth";

export const profileRoutes = new Hono<AppEnv>();

profileRoutes.use("*", requireAuth);

/** Returns the signed-in user's app-level profile preferences. */
profileRoutes.get("/", async (c) => {
  const user = c.get("user");
  const [row] = await db
    .select({ avatar: userProfiles.avatar })
    .from(userProfiles)
    .where(eq(userProfiles.userId, user.id))
    .limit(1);
  return c.json({ profile: { avatar: row?.avatar ?? "initials" } });
});

/** Updates the chosen preset avatar. */
profileRoutes.patch("/", zValidator("json", profileAvatarSchema), async (c) => {
  const user = c.get("user");
  const { avatar } = c.req.valid("json");
  const [row] = await db
    .insert(userProfiles)
    .values({ userId: user.id, avatar })
    .onConflictDoUpdate({
      target: userProfiles.userId,
      set: { avatar, updatedAt: new Date() },
    })
    .returning({ avatar: userProfiles.avatar });
  return c.json({ profile: { avatar: row?.avatar ?? avatar } });
});
