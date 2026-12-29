import type { Drawing } from "@notesvault/shared";
import { sql } from "drizzle-orm";
import {
  boolean,
  customType,
  index,
  integer,
  jsonb,
  pgTable,
  text,
  timestamp,
  uuid,
} from "drizzle-orm/pg-core";

const tsvector = customType<{ data: string }>({
  dataType() {
    return "tsvector";
  },
});

// ── Notes ─────────────────────────────────────────────────────────────────
// `user_id` holds the Neon Auth user id (neon_auth.users_sync / JWT subject).
// Auth state lives in Neon's managed `neon_auth` schema; no local auth tables.

export const notes = pgTable(
  "notes",
  {
    id: uuid("id").primaryKey().defaultRandom(),
    userId: text("user_id").notNull(),
    title: text("title").notNull().default("Untitled"),
    contentHtml: text("content_html").notNull().default(""),
    contentText: text("content_text").notNull().default(""),
    drawing: jsonb("drawing").$type<Drawing | null>(),
    tags: text("tags").array().notNull().default(sql`'{}'::text[]`),
    pinned: boolean("pinned").notNull().default(false),
    trashedAt: timestamp("trashed_at", { withTimezone: true }),
    version: integer("version").notNull().default(1),
    searchVector: tsvector("search_vector"),
    createdAt: timestamp("created_at", { withTimezone: true }).notNull().defaultNow(),
    updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
  },
  (table) => [
    index("notes_user_updated_idx").on(table.userId, table.updatedAt),
    index("notes_user_trashed_idx").on(table.userId, table.trashedAt),
    index("notes_tags_idx").using("gin", table.tags),
    index("notes_search_idx").using("gin", table.searchVector),
  ],
);

export type NoteRow = typeof notes.$inferSelect;
export type NewNoteRow = typeof notes.$inferInsert;

// ── Account deletion requests ─────────────────────────────────────────────
// A user can ask for their account and data to be deleted. During the grace
// period they can cancel; afterwards the notes, drawings and Neon Auth user
// are purged permanently.

export const accountDeletions = pgTable("account_deletions", {
  userId: text("user_id").primaryKey(),
  requestedAt: timestamp("requested_at", { withTimezone: true }).notNull().defaultNow(),
  executeAfter: timestamp("execute_after", { withTimezone: true }).notNull(),
});

export type AccountDeletionRow = typeof accountDeletions.$inferSelect;

// ── User profiles ─────────────────────────────────────────────────────────
// Lightweight app-level preferences kept outside Neon Auth, such as the chosen
// preset avatar. No row means the default ("initials").

export const userProfiles = pgTable("user_profiles", {
  userId: text("user_id").primaryKey(),
  avatar: text("avatar").notNull().default("initials"),
  updatedAt: timestamp("updated_at", { withTimezone: true }).notNull().defaultNow(),
});

export type UserProfileRow = typeof userProfiles.$inferSelect;
