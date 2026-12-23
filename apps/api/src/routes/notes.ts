import { zValidator } from "@hono/zod-validator";
import {
  importRequestSchema,
  LIMITS,
  normalizeTags,
  noteCreateSchema,
  noteListQuerySchema,
  notePatchSchema,
} from "@notesvault/shared";
import { and, asc, desc, eq, isNotNull, isNull, lt, sql } from "drizzle-orm";
import { Hono } from "hono";
import { z } from "zod";
import { db } from "../db/client";
import { type NoteRow, notes } from "../db/schema";
import { errorBody, escapeLike, notFound } from "../lib/http";
import { markdownToNoteHtml, noteToMarkdown } from "../lib/markdown";
import { htmlToPlainText, sanitizeNoteHtml, sanitizeTitle } from "../lib/sanitize";
import { toNote, toNoteSummary, toNoteSummaryFromList } from "../lib/serialize";
import { type AppEnv, requireAuth } from "../middleware/auth";

export const notesRoutes = new Hono<AppEnv>();

notesRoutes.use("*", requireAuth);

const idParamSchema = z.object({
  id: z.uuid("Invalid note id"),
});

const deleteQuerySchema = z.object({
  permanent: z
    .string()
    .optional()
    .transform((v) => v === "1" || v === "true"),
});

function normalizeDrawing(drawing: NoteRow["drawing"] | undefined): NoteRow["drawing"] | undefined {
  if (drawing === undefined) return undefined;
  if (drawing === null || drawing.strokes.length === 0) return null;
  return drawing;
}

async function purgeExpiredTrash(userId: string) {
  const cutoff = new Date(Date.now() - LIMITS.trashRetentionDays * 24 * 60 * 60 * 1000);
  await db
    .delete(notes)
    .where(and(eq(notes.userId, userId), isNotNull(notes.trashedAt), lt(notes.trashedAt, cutoff)));
}

// ── List ──────────────────────────────────────────────────────────────────

notesRoutes.get("/", zValidator("query", noteListQuerySchema), async (c) => {
  const user = c.get("user");
  const { q, sort, view, tag } = c.req.valid("query");

  await purgeExpiredTrash(user.id);

  const conditions = [eq(notes.userId, user.id)];
  if (view === "trash") {
    conditions.push(isNotNull(notes.trashedAt));
  } else {
    conditions.push(isNull(notes.trashedAt));
    if (view === "pinned") conditions.push(eq(notes.pinned, true));
  }
  if (tag) {
    conditions.push(sql`${tag} = ANY(${notes.tags})`);
  }
  if (q) {
    const pattern = `%${escapeLike(q)}%`;
    const tsQuery = sql`websearch_to_tsquery('english', ${q})`;
    conditions.push(
      sql`(${notes.searchVector} @@ ${tsQuery}
        OR ${notes.title} ILIKE ${pattern} ESCAPE '\\'
        OR ${notes.contentText} ILIKE ${pattern} ESCAPE '\\'
        OR EXISTS (SELECT 1 FROM unnest(${notes.tags}) AS search_tag(tag) WHERE search_tag.tag ILIKE ${pattern} ESCAPE '\\'))`,
    );
  }

  const orderBy =
    sort === "title"
      ? [asc(sql`lower(${notes.title})`), desc(notes.updatedAt)]
      : sort === "last-edited"
        ? [desc(notes.updatedAt)]
        : [desc(notes.createdAt)];

  const rows = await db
    .select({
      id: notes.id,
      title: notes.title,
      contentText: notes.contentText,
      tags: notes.tags,
      pinned: notes.pinned,
      trashedAt: notes.trashedAt,
      version: notes.version,
      createdAt: notes.createdAt,
      updatedAt: notes.updatedAt,
      // Only ask the database whether a drawing exists — don't transfer stroke JSON for lists
      hasDrawing: sql<boolean>`CASE WHEN ${notes.drawing} IS NOT NULL AND jsonb_array_length(COALESCE(${notes.drawing}->'strokes', '[]'::jsonb)) > 0 THEN true ELSE false END`,
    })
    .from(notes)
    .where(and(...conditions))
    .orderBy(...orderBy)
    .limit(500);

  return c.json({ notes: rows.map(toNoteSummaryFromList) });
});

// ── Create ────────────────────────────────────────────────────────────────

notesRoutes.post("/", zValidator("json", noteCreateSchema), async (c) => {
  const user = c.get("user");
  const data = c.req.valid("json");

  const contentHtml = sanitizeNoteHtml(data.contentHtml ?? "");
  const contentText = htmlToPlainText(contentHtml);
  const drawing = normalizeDrawing(data.drawing ?? null) ?? null;

  const [row] = await db
    .insert(notes)
    .values({
      userId: user.id,
      title: sanitizeTitle(data.title),
      contentHtml,
      contentText,
      tags: normalizeTags(data.tags ?? []),
      drawing,
    })
    .returning();

  if (!row) throw new Error("Insert did not return a row");
  return c.json({ note: toNote(row) }, 201);
});

// ── Import (Markdown) ─────────────────────────────────────────────────────

notesRoutes.post("/import", zValidator("json", importRequestSchema), async (c) => {
  const user = c.get("user");
  const { files } = c.req.valid("json");

  const created: NoteRow[] = [];
  for (const file of files) {
    const parsed = markdownToNoteHtml(file.name, file.content);
    const contentHtml = sanitizeNoteHtml(parsed.html);
    const contentText = htmlToPlainText(contentHtml);
    const [row] = await db
      .insert(notes)
      .values({
        userId: user.id,
        title: sanitizeTitle(parsed.title),
        contentHtml,
        contentText,
      })
      .returning();
    if (row) created.push(row);
  }

  return c.json({ notes: created.map(toNoteSummary) }, 201);
});

// ── Read one ──────────────────────────────────────────────────────────────

async function findOwnedNote(id: string, userId: string): Promise<NoteRow | undefined> {
  const [row] = await db
    .select()
    .from(notes)
    .where(and(eq(notes.id, id), eq(notes.userId, userId)))
    .limit(1);
  return row;
}

notesRoutes.get("/:id", zValidator("param", idParamSchema), async (c) => {
  const user = c.get("user");
  const { id } = c.req.valid("param");
  const row = await findOwnedNote(id, user.id);
  if (!row) throw notFound();
  return c.json({ note: toNote(row) });
});

// ── Update (autosave, pin, conflict detection) ────────────────────────────

notesRoutes.patch(
  "/:id",
  zValidator("param", idParamSchema),
  zValidator("json", notePatchSchema),
  async (c) => {
    const user = c.get("user");
    const { id } = c.req.valid("param");
    const data = c.req.valid("json");

    const existing = await findOwnedNote(id, user.id);
    if (!existing) throw notFound();

    const contentChanged =
      data.title !== undefined ||
      data.contentHtml !== undefined ||
      data.tags !== undefined ||
      data.drawing !== undefined;

    if (data.baseVersion !== undefined && contentChanged && data.baseVersion !== existing.version) {
      return c.json(
        errorBody(
          "CONFLICT",
          "This note was changed somewhere else. Choose which version to keep.",
          { note: toNote(existing) },
        ),
        409,
      );
    }

    const values: Partial<typeof notes.$inferInsert> = { updatedAt: new Date() };

    if (data.title !== undefined) values.title = sanitizeTitle(data.title);
    if (data.contentHtml !== undefined) {
      values.contentHtml = sanitizeNoteHtml(data.contentHtml);
      values.contentText = htmlToPlainText(values.contentHtml);
    }
    if (data.tags !== undefined) values.tags = normalizeTags(data.tags);
    if (data.drawing !== undefined) values.drawing = normalizeDrawing(data.drawing) ?? null;
    if (data.pinned !== undefined) values.pinned = data.pinned;

    const where = and(
      eq(notes.id, id),
      eq(notes.userId, user.id),
      contentChanged && data.baseVersion !== undefined
        ? eq(notes.version, data.baseVersion)
        : undefined,
    );

    const [updated] = await db
      .update(notes)
      .set({
        ...values,
        ...(contentChanged ? { version: sql`${notes.version} + 1` } : {}),
      })
      .where(where)
      .returning();

    if (!updated) {
      const fresh = await findOwnedNote(id, user.id);
      if (!fresh) throw notFound();
      return c.json(
        errorBody(
          "CONFLICT",
          "This note was changed somewhere else. Choose which version to keep.",
          { note: toNote(fresh) },
        ),
        409,
      );
    }

    return c.json({ note: toNote(updated) });
  },
);

// ── Restore from trash ────────────────────────────────────────────────────

notesRoutes.post("/:id/restore", zValidator("param", idParamSchema), async (c) => {
  const user = c.get("user");
  const { id } = c.req.valid("param");
  const existing = await findOwnedNote(id, user.id);
  if (!existing?.trashedAt) throw notFound("Note not found in trash");

  const [updated] = await db
    .update(notes)
    .set({ trashedAt: null, updatedAt: new Date() })
    .where(and(eq(notes.id, id), eq(notes.userId, user.id)))
    .returning();
  if (!updated) throw notFound();
  return c.json({ note: toNote(updated) });
});

// ── Export (Markdown) ─────────────────────────────────────────────────────

notesRoutes.get("/:id/export", zValidator("param", idParamSchema), async (c) => {
  const user = c.get("user");
  const { id } = c.req.valid("param");
  const row = await findOwnedNote(id, user.id);
  if (!row) throw notFound();

  const markdown = noteToMarkdown({ title: row.title, contentHtml: row.contentHtml });
  const safeAscii =
    (row.title || "note")
      .normalize("NFKD")
      .replace(/[^\w\s-]/g, "")
      .trim()
      .replace(/\s+/g, "-")
      .slice(0, 60) || "note";
  const encoded = encodeURIComponent(`${row.title || "note"}.md`);

  return c.body(markdown, 200, {
    "Content-Type": "text/markdown; charset=utf-8",
    "Content-Disposition": `attachment; filename="${safeAscii}.md"; filename*=UTF-8''${encoded}`,
    "Cache-Control": "no-store",
  });
});

// ── Delete (soft delete → trash, or permanent) ────────────────────────────

notesRoutes.delete(
  "/:id",
  zValidator("param", idParamSchema),
  zValidator("query", deleteQuerySchema),
  async (c) => {
    const user = c.get("user");
    const { id } = c.req.valid("param");
    const { permanent } = c.req.valid("query");

    if (permanent) {
      const [deleted] = await db
        .delete(notes)
        .where(and(eq(notes.id, id), eq(notes.userId, user.id)))
        .returning({ id: notes.id });
      if (!deleted) throw notFound();
      return c.json({ deleted: true });
    }

    const [updated] = await db
      .update(notes)
      .set({ trashedAt: new Date(), pinned: false, updatedAt: new Date() })
      .where(and(eq(notes.id, id), eq(notes.userId, user.id)))
      .returning();
    if (!updated) throw notFound();
    return c.json({ note: toNoteSummary(updated) });
  },
);
