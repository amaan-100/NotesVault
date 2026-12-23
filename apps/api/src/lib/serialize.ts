import type { Note, NoteSummary } from "@notesvault/shared";
import type { NoteRow } from "../db/schema";
import { makeExcerpt } from "./sanitize";

export function toNoteSummary(row: NoteRow): NoteSummary {
  return {
    id: row.id,
    title: row.title,
    excerpt: makeExcerpt(row.contentText),
    tags: row.tags ?? [],
    pinned: row.pinned,
    trashedAt: row.trashedAt ? row.trashedAt.toISOString() : null,
    hasDrawing: Boolean(row.drawing && row.drawing.strokes.length > 0),
    hasContent: row.contentText.trim().length > 0,
    version: row.version,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}

export function toNote(row: NoteRow): Note {
  return {
    ...toNoteSummary(row),
    contentHtml: row.contentHtml,
    drawing: row.drawing ?? null,
  };
}
