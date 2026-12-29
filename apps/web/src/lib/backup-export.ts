import { drawingToPngBlob } from "./drawing-export";
import { downloadFile, fetchNote, fetchNoteMarkdown, fetchNotes, safeFilename } from "./notes-api";

export interface BackupResult {
  notes: number;
  drawings: number;
}

/**
 * Downloads every active note as Markdown plus every drawing as PNG and JSON
 * inside a single `notesvault-export.zip`. Returns what was included.
 */
export async function exportAllNotes(): Promise<BackupResult> {
  const list = await fetchNotes({ view: "all", sort: "newest" });
  if (list.notes.length === 0) return { notes: 0, drawings: 0 };

  // Load the zip library only when someone actually exports the whole notebook
  const { default: JSZip } = await import("jszip");
  const zip = new JSZip();
  const used = new Map<string, number>();
  let drawingCount = 0;

  for (let i = 0; i < list.notes.length; i += 4) {
    const batch = list.notes.slice(i, i + 4);
    const parts = await Promise.all(
      batch.map(async (n) => {
        const markdown = await fetchNoteMarkdown(n.id);
        const drawing = n.hasDrawing ? ((await fetchNote(n.id)).note.drawing ?? null) : null;
        return { note: n, markdown, drawing };
      }),
    );
    for (const { note, markdown, drawing } of parts) {
      const base = safeFilename(note.title, "note");
      const count = used.get(base) ?? 0;
      used.set(base, count + 1);
      const name = count > 0 ? `${base}-${count + 1}` : base;
      zip.file(`${name}.md`, markdown);
      if (drawing && drawing.strokes.length > 0) {
        try {
          const png = await drawingToPngBlob(drawing);
          zip.file(`drawings/${name}.png`, png);
          zip.file(`drawings/${name}.json`, JSON.stringify(drawing));
          drawingCount += 1;
        } catch {
          // Keep exporting the rest even if one drawing fails to render
        }
      }
    }
  }

  const blob = await zip.generateAsync({ type: "blob" });
  downloadFile("notesvault-export.zip", blob, "application/zip");
  return { notes: list.notes.length, drawings: drawingCount };
}

export function backupSummary({ notes, drawings }: BackupResult): string {
  return `Exported ${notes} note${notes === 1 ? "" : "s"}${
    drawings > 0 ? ` · ${drawings} drawing${drawings === 1 ? "" : "s"}` : ""
  }`;
}
