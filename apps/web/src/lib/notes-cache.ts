import type { Note, NoteSummary } from "@notesvault/shared";
import type { QueryClient } from "@tanstack/react-query";
import type { NotesResponse } from "./notes-api";
import { noteSummaryFromNote } from "./notes-api";

/** Keeps list caches in step with a note that was just fetched or saved. */
export function syncNoteIntoCaches(
  queryClient: QueryClient,
  note: Note,
  options: { removeIfTrashed?: boolean } = {},
) {
  queryClient.setQueryData(["note", note.id], { note });
  const summary = noteSummaryFromNote(note);
  queryClient.setQueriesData<NotesResponse>({ queryKey: ["notes"] }, (old) => {
    if (!old?.notes) return old;
    const exists = old.notes.some((n) => n.id === note.id);
    if (options.removeIfTrashed && summary.trashedAt) {
      return { notes: old.notes.filter((n) => n.id !== note.id) };
    }
    if (!exists) return old;
    return {
      notes: old.notes.map((n) => (n.id === note.id ? { ...n, ...summary } : n)),
    };
  });
}

export function updateSummaryInListCaches(
  queryClient: QueryClient,
  summary: NoteSummary,
  options: { remove?: boolean } = {},
) {
  queryClient.setQueriesData<NotesResponse>({ queryKey: ["notes"] }, (old) => {
    if (!old?.notes) return old;
    if (options.remove) return { notes: old.notes.filter((n) => n.id !== summary.id) };
    if (!old.notes.some((n) => n.id === summary.id)) return old;
    return {
      notes: old.notes.map((n) => (n.id === summary.id ? { ...n, ...summary } : n)),
    };
  });
}

export function removeNoteFromCaches(queryClient: QueryClient, noteId: string) {
  queryClient.removeQueries({ queryKey: ["note", noteId] });
  queryClient.setQueriesData<NotesResponse>({ queryKey: ["notes"] }, (old) => {
    if (!old?.notes) return old;
    return { notes: old.notes.filter((n) => n.id !== noteId) };
  });
}
