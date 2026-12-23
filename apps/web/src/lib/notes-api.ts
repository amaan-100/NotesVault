import type {
  AppConfig,
  Drawing,
  Note,
  NoteCreateInput,
  NoteListQuery,
  NotePatchInput,
  NoteSummary,
  TagCount,
} from "@notesvault/shared";
import { api } from "./api";

export interface NotesResponse {
  notes: NoteSummary[];
}

export interface NoteResponse {
  note: Note;
}

export interface TagsResponse {
  tags: TagCount[];
}

export function fetchNotes(
  query: Partial<NoteListQuery>,
  signal?: AbortSignal,
): Promise<NotesResponse> {
  const params = new URLSearchParams();
  if (query.q) params.set("q", query.q);
  if (query.sort) params.set("sort", query.sort);
  if (query.view) params.set("view", query.view);
  if (query.tag) params.set("tag", query.tag);
  const qs = params.toString();
  return api<NotesResponse>(`/notes${qs ? `?${qs}` : ""}`, { signal });
}

export function fetchNote(id: string, signal?: AbortSignal): Promise<NoteResponse> {
  return api<NoteResponse>(`/notes/${id}`, { signal });
}

export function createNote(input: NoteCreateInput = {}): Promise<NoteResponse> {
  return api<NoteResponse>("/notes", { method: "POST", body: input });
}

export function patchNote(id: string, patch: NotePatchInput): Promise<NoteResponse> {
  return api<NoteResponse>(`/notes/${id}`, { method: "PATCH", body: patch });
}

export function trashNote(id: string): Promise<NoteResponse> {
  return api<NoteResponse>(`/notes/${id}`, { method: "DELETE" });
}

export function restoreNote(id: string): Promise<NoteResponse> {
  return api<NoteResponse>(`/notes/${id}/restore`, { method: "POST" });
}

export function deleteNoteForever(id: string): Promise<{ deleted: boolean }> {
  return api<{ deleted: boolean }>(`/notes/${id}?permanent=1`, { method: "DELETE" });
}

export function fetchTags(signal?: AbortSignal): Promise<TagsResponse> {
  return api<TagsResponse>("/tags", { signal });
}

export function fetchConfig(): Promise<AppConfig> {
  return api<AppConfig>("/config");
}

export function importNotes(
  files: Array<{ name: string; content: string }>,
): Promise<NotesResponse> {
  return api<NotesResponse>("/notes/import", { method: "POST", body: { files } });
}

export async function fetchNoteMarkdown(id: string): Promise<string> {
  const res = await fetch(`/api/notes/${id}/export`, { credentials: "include" });
  if (!res.ok) throw new Error("Couldn't export this note.");
  return res.text();
}

export function noteSummaryFromNote(note: Note): NoteSummary {
  const { contentHtml: _contentHtml, drawing: _drawing, ...summary } = note;
  return summary;
}

export function downloadFile(filename: string, content: BlobPart, mime: string) {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = filename;
  document.body.appendChild(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export function safeFilename(title: string, fallback = "note"): string {
  const base = title
    .normalize("NFKD")
    .replace(/[^\w\s-]/g, "")
    .trim()
    .replace(/\s+/g, "-")
    .slice(0, 60);
  return base || fallback;
}

export type { Drawing };
