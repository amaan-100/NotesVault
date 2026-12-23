import type { Note, NoteSummary } from "@notesvault/shared";
import type { NoteRow } from "../db/schema";
import { makeExcerpt } from "./sanitize";

/** Columns needed to build a note-list summary (no HTML body and no full drawing payload). */
export interface NoteSummaryRow {
  id: string;
  title: string;
  contentText: string;
  tags: string[];
  pinned: boolean;
  trashedAt: Date | null;
  hasDrawing: boolean;
  version: number;
  createdAt: Date;
  updatedAt: Date;
}

export function toNoteSummaryFromList(row: NoteSummaryRow): NoteSummary {
  return {
    id: row.id,
    title: row.title,
    excerpt: makeExcerpt(row.contentText),
    tags: row.tags ?? [],
    pinned: row.pinned,
    trashedAt: row.trashedAt ? row.trashedAt.toISOString() : null,
    hasDrawing: row.hasDrawing,
    hasContent: row.contentText.trim().length > 0,
    version: row.version,
    createdAt: row.createdAt.toISOString(),
    updatedAt: row.updatedAt.toISOString(),
  };
}

export function toNoteSummary(row: NoteRow): NoteSummary {
  return toNoteSummaryFromList({
    ...row,
    hasDrawing: Boolean(row.drawing && row.drawing.strokes.length > 0),
  });
}

export function toNote(row: NoteRow): Note {
  return {
    ...toNoteSummary(row),
    contentHtml: row.contentHtml,
    drawing: row.drawing ?? null,
  };
}
