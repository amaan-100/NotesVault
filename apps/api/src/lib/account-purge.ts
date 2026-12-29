import { eq, lte, sql } from "drizzle-orm";
import { db } from "../db/client";
import { accountDeletions, notes, userProfiles } from "../db/schema";

const SWEEP_INTERVAL_MS = 60_000;
let lastSweepAt = 0;

interface NeonAuthTables extends Record<string, unknown> {
  member: string | null;
  invitation: string | null;
}

/**
 * Permanently deletes one account's data:
 * - all of their notes and drawings in `public.notes`
 * - their Neon Auth user, sessions, linked accounts and pending verifications
 * - the deletion request itself
 *
 * Uses the credential we already have (the app's database connection), so no
 * admin keys are needed and it works even if the user never signs in again.
 */
export async function purgeAccountData(userId: string): Promise<void> {
  const tables = await db.execute<NeonAuthTables>(sql`
    SELECT
      to_regclass('neon_auth.member')::text AS member,
      to_regclass('neon_auth.invitation')::text AS invitation
  `);
  const hasMember = Boolean(tables.rows[0]?.member);
  const hasInvitation = Boolean(tables.rows[0]?.invitation);

  await db.transaction(async (tx) => {
    const userRows = await tx.execute<{ email: string | null }>(sql`
      SELECT email FROM neon_auth."user" WHERE id::text = ${userId} LIMIT 1
    `);
    const email = userRows.rows[0]?.email ?? null;

    await tx.delete(notes).where(eq(notes.userId, userId));
    await tx.delete(userProfiles).where(eq(userProfiles.userId, userId));

    await tx.execute(sql`DELETE FROM neon_auth.session WHERE "userId"::text = ${userId}`);
    await tx.execute(sql`DELETE FROM neon_auth.account WHERE "userId"::text = ${userId}`);
    if (hasMember) {
      await tx.execute(sql`DELETE FROM neon_auth.member WHERE "userId"::text = ${userId}`);
    }
    if (hasInvitation) {
      if (email) {
        await tx.execute(sql`
          DELETE FROM neon_auth.invitation
          WHERE lower(email) = lower(${email}) OR "inviterId"::text = ${userId}
        `);
      } else {
        await tx.execute(sql`DELETE FROM neon_auth.invitation WHERE "inviterId"::text = ${userId}`);
      }
    }
    if (email) {
      await tx.execute(sql`DELETE FROM neon_auth.verification WHERE identifier = ${email}`);
    }

    await tx.execute(sql`DELETE FROM neon_auth."user" WHERE id::text = ${userId}`);
    await tx.delete(accountDeletions).where(eq(accountDeletions.userId, userId));
  });
}

/**
 * Purges every account whose grace period has ended. Called opportunistically by
 * the API (throttled) and by the scheduled cron route (forced).
 */
export async function purgeDueAccountDeletions(
  options: { force?: boolean; now?: Date } = {},
): Promise<number> {
  const now = options.now ?? new Date();
  if (!options.force && Date.now() - lastSweepAt < SWEEP_INTERVAL_MS) return 0;
  lastSweepAt = Date.now();

  const due = await db
    .select({ userId: accountDeletions.userId })
    .from(accountDeletions)
    .where(lte(accountDeletions.executeAfter, now));

  let purged = 0;
  for (const row of due) {
    try {
      await purgeAccountData(row.userId);
      purged += 1;
    } catch (error) {
      console.error("[api] failed to purge scheduled account", row.userId, error);
    }
  }
  return purged;
}

/**
 * Returns true (and purges the account) if this user's deletion grace period is over.
 * Checked on every authenticated request so an expired account cannot keep using the API.
 */
export async function purgeIfDueForUser(userId: string, now = new Date()): Promise<boolean> {
  const [row] = await db
    .select({ executeAfter: accountDeletions.executeAfter })
    .from(accountDeletions)
    .where(eq(accountDeletions.userId, userId))
    .limit(1);
  if (!row || row.executeAfter.getTime() > now.getTime()) return false;
  await purgeAccountData(userId);
  return true;
}
