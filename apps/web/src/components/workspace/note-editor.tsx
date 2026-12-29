"use client";

import {
  type Drawing,
  LIMITS,
  type Note,
  type NotePatchInput,
  parseTagInput,
  TRASH_RETENTION_LABEL,
} from "@notesvault/shared";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  ArrowLeft,
  Check,
  Download,
  LoaderCircle,
  Maximize2,
  Minimize2,
  Pen,
  PenLine,
  Pin,
  Plus,
  RotateCcw,
  Tag,
  Trash2,
} from "lucide-react";
import dynamic from "next/dynamic";
import { useEffect, useRef, useState } from "react";
import { DrawingPreview } from "@/components/ui/drawing-preview";
import { TagPill } from "@/components/ui/tag-pill";
import { useToast } from "@/components/ui/toast";
import { ApiError } from "@/lib/api";
import { drawingToPngBlob } from "@/lib/drawing-export";
import { DRAFT_PREFIX } from "@/lib/local-drafts";
import { downloadFile, fetchNote, patchNote, safeFilename } from "@/lib/notes-api";
import { syncNoteIntoCaches } from "@/lib/notes-cache";
import { useTheme } from "@/lib/theme";
import { cn, formatDateTime, formatRelativeTime } from "@/lib/utils";

// The editor engines are the heaviest part of the workspace — load them on demand
const TextEditor = dynamic(() => import("./text-editor").then((mod) => mod.TextEditor), {
  ssr: false,
  loading: () => <EditorLoading label="Loading the text editor…" heightClass="h-[320px]" />,
});
const DrawEditor = dynamic(() => import("./draw-editor").then((mod) => mod.DrawEditor), {
  ssr: false,
  loading: () => <EditorLoading label="Loading the drawing canvas…" heightClass="h-[360px]" />,
});

function EditorLoading({ label, heightClass }: { label: string; heightClass: string }) {
  return (
    <div
      className={cn(
        "flex animate-pulse items-center justify-center rounded-xl border border-line bg-surface-2/30 text-[12px] text-ink-3",
        heightClass,
      )}
      role="status"
      aria-label={label}
    >
      {label}
    </div>
  );
}

type DraftField = "title" | "contentHtml" | "tags" | "drawing";

interface Draft {
  title: string;
  tagsInput: string;
  contentHtml: string;
  drawing: Drawing | null;
}

interface StoredBackup {
  baseVersion: number;
  title: string;
  tagsInput: string;
  contentHtml: string;
  drawing: Drawing | null;
  savedAt: number;
}

interface RecoveryDraft {
  baseVersion: number;
  draft: Draft;
  savedAt: number;
}

function backupKey(noteId: string) {
  return `${DRAFT_PREFIX}${noteId}`;
}

function readBackup(noteId: string): StoredBackup | null {
  try {
    const raw = window.localStorage.getItem(backupKey(noteId));
    if (!raw) return null;
    const parsed = JSON.parse(raw) as Partial<StoredBackup>;
    if (typeof parsed?.baseVersion !== "number" || typeof parsed.title !== "string") return null;
    return {
      baseVersion: parsed.baseVersion,
      title: parsed.title,
      tagsInput: typeof parsed.tagsInput === "string" ? parsed.tagsInput : "",
      contentHtml: typeof parsed.contentHtml === "string" ? parsed.contentHtml : "",
      drawing: parsed.drawing ?? null,
      savedAt: typeof parsed.savedAt === "number" ? parsed.savedAt : Date.now(),
    };
  } catch {
    return null;
  }
}

function writeBackup(noteId: string, backup: StoredBackup) {
  try {
    window.localStorage.setItem(backupKey(noteId), JSON.stringify(backup));
  } catch {
    // storage may be full or unavailable; autosave still runs in memory
  }
}

function clearBackup(noteId: string) {
  try {
    window.localStorage.removeItem(backupKey(noteId));
  } catch {
    // ignore
  }
}

function displayTitleFor(note: Note): string {
  const blank =
    note.title === "Untitled" &&
    note.contentHtml === "" &&
    !note.hasDrawing &&
    note.tags.length === 0;
  return blank ? "" : note.title;
}

function draftsEqual(a: Draft, b: Draft): boolean {
  return (
    a.title === b.title &&
    a.contentHtml === b.contentHtml &&
    a.tagsInput === b.tagsInput &&
    JSON.stringify(a.drawing) === JSON.stringify(b.drawing)
  );
}

interface NoteEditorProps {
  noteId: string;
  userId: string;
  saveNowRef: React.RefObject<(() => Promise<void>) | null>;
  onBack: () => void;
  onRequestTrash: (note: Note) => void;
  onRestore: (note: Note) => void;
  onRequestDeleteForever: (note: Note) => void;
  onExport: (note: Note) => void;
  exporting: boolean;
  onMissing: () => void;
  expanded: boolean;
  onToggleExpanded: () => void;
}

export function NoteEditor({
  noteId,
  userId,
  saveNowRef,
  onBack,
  onRequestTrash,
  onRestore,
  onRequestDeleteForever,
  onExport,
  exporting,
  onMissing,
  expanded,
  onToggleExpanded,
}: NoteEditorProps) {
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const { resolvedTheme } = useTheme();

  const noteQuery = useQuery({
    queryKey: ["note", noteId],
    queryFn: ({ signal }) => fetchNote(noteId, signal),
  });
  const note = noteQuery.data?.note ?? null;

  const [title, setTitle] = useState("");
  const [tagsInput, setTagsInput] = useState("");
  const [drawing, setDrawing] = useState<Drawing | null>(null);
  const [mode, setMode] = useState<"text" | "draw">("text");
  const [status, setStatus] = useState<"idle" | "dirty" | "saving" | "saved" | "error">("saved");
  const [savedAt, setSavedAt] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState("");
  const [conflictNote, setConflictNote] = useState<Note | null>(null);
  const [recovery, setRecovery] = useState<RecoveryDraft | null>(null);
  const [syncVersion, setSyncVersion] = useState(0);
  const [downloadingDrawing, setDownloadingDrawing] = useState(false);
  const [tagsOpen, setTagsOpen] = useState(false);
  const tagsInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!tagsOpen) return;
    const timer = window.setTimeout(() => tagsInputRef.current?.focus(), 20);
    return () => window.clearTimeout(timer);
  }, [tagsOpen]);
  // Expanded notes hide the side panels and get a wider reading column.
  const contentColumn = cn(
    "mx-auto w-full px-4 py-5 transition-[max-width] duration-300 ease-out md:px-10 md:py-9",
    expanded ? "max-w-[1040px]" : "max-w-[820px]",
  );

  const draftRef = useRef<Draft>({ title: "", tagsInput: "", contentHtml: "", drawing: null });
  const dirtyRef = useRef<Set<DraftField>>(new Set());
  const noteRef = useRef<Note | null>(null);
  const serverVersionRef = useRef(0);
  const loadedIdRef = useRef<string | null>(null);
  const savingRef = useRef(false);
  const pendingRef = useRef(false);
  const conflictRef = useRef<Note | null>(null);
  const mountedRef = useRef(true);
  const timerRef = useRef<number | null>(null);
  const backupTimerRef = useRef<number | null>(null);
  const saveNowInternalRef = useRef<() => Promise<void>>(async () => {});
  const missingReportedRef = useRef(false);
  const titleInputRef = useRef<HTMLInputElement | null>(null);
  const focusTitleRef = useRef(false);

  // ── Server → local ──────────────────────────────────────────────────────

  function applyServerNote(next: Note) {
    noteRef.current = next;
    serverVersionRef.current = next.version;
    const draft: Draft = {
      title: displayTitleFor(next),
      tagsInput: next.tags.join(", "),
      contentHtml: next.contentHtml,
      drawing: next.drawing,
    };
    draftRef.current = draft;
    dirtyRef.current = new Set();
    conflictRef.current = null;
    setConflictNote(null);
    setTitle(draft.title);
    setTagsInput(draft.tagsInput);
    setDrawing(draft.drawing);
    setSyncVersion((v) => v + 1);
    setErrorMessage("");
    setStatus("saved");
    setSavedAt(next.updatedAt);
  }

  // biome-ignore lint/correctness/useExhaustiveDependencies: local helpers are recreated each render; this effect reacts to server note changes
  useEffect(() => {
    if (!note) return;

    if (loadedIdRef.current !== noteId) {
      loadedIdRef.current = noteId;
      setMode("text");
      setRecovery(null);
      focusTitleRef.current =
        note.title === "Untitled" && !note.hasContent && !note.hasDrawing && note.tags.length === 0;
      applyServerNote(note);
      const backup = readBackup(noteId);
      if (backup) {
        const backupDraft: Draft = {
          title: backup.title,
          tagsInput: backup.tagsInput,
          contentHtml: backup.contentHtml,
          drawing: backup.drawing,
        };
        if (backup.baseVersion === note.version && !draftsEqual(backupDraft, draftRef.current)) {
          setRecovery({
            baseVersion: backup.baseVersion,
            draft: backupDraft,
            savedAt: backup.savedAt,
          });
        } else {
          clearBackup(noteId);
        }
      }
      return;
    }

    // Same note refreshed from the server: adopt it only when we have nothing unsaved
    noteRef.current = note;
    const clean = dirtyRef.current.size === 0 && !savingRef.current && !conflictRef.current;
    if (clean && note.version !== serverVersionRef.current) {
      applyServerNote(note);
    }
  }, [note, noteId]);

  // biome-ignore lint/correctness/useExhaustiveDependencies: focus the title again when a freshly created note loads
  useEffect(() => {
    if (!focusTitleRef.current) return;
    focusTitleRef.current = false;
    const timer = window.setTimeout(() => titleInputRef.current?.focus(), 80);
    return () => window.clearTimeout(timer);
  }, [noteId, note]);

  useEffect(() => {
    if (missingReportedRef.current) return;
    if (noteQuery.error instanceof ApiError && noteQuery.error.status === 404) {
      missingReportedRef.current = true;
      onMissing();
    }
  }, [noteQuery.error, onMissing]);

  // ── Autosave ────────────────────────────────────────────────────────────

  function buildPayload(
    fields: Set<DraftField>,
    baseVersion: number,
    forceAll: boolean,
  ): NotePatchInput {
    const draft = draftRef.current;
    const payload: NotePatchInput = { baseVersion };
    if (forceAll || fields.has("title")) payload.title = draft.title;
    if (forceAll || fields.has("contentHtml")) payload.contentHtml = draft.contentHtml;
    if (forceAll || fields.has("tags")) payload.tags = parseTagInput(draft.tagsInput);
    if (forceAll || fields.has("drawing")) payload.drawing = draft.drawing;
    return payload;
  }

  function stillDirtyFields(fields: Set<DraftField>, sent: Draft): DraftField[] {
    const changed: DraftField[] = [];
    const current = draftRef.current;
    for (const field of fields) {
      if (field === "title" && current.title !== sent.title) changed.push(field);
      if (field === "contentHtml" && current.contentHtml !== sent.contentHtml) changed.push(field);
      if (field === "tags" && current.tagsInput !== sent.tagsInput) changed.push(field);
      if (field === "drawing" && JSON.stringify(current.drawing) !== JSON.stringify(sent.drawing)) {
        changed.push(field);
      }
    }
    return changed;
  }

  function scheduleBackup() {
    if (backupTimerRef.current !== null) window.clearTimeout(backupTimerRef.current);
    backupTimerRef.current = window.setTimeout(() => {
      backupTimerRef.current = null;
      const base = noteRef.current?.version;
      if (base === undefined || dirtyRef.current.size === 0) return;
      writeBackup(noteId, {
        baseVersion: base,
        ...draftRef.current,
        savedAt: Date.now(),
      });
    }, 350);
  }

  function scheduleSave(delay = 900) {
    if (timerRef.current !== null) window.clearTimeout(timerRef.current);
    timerRef.current = window.setTimeout(() => {
      timerRef.current = null;
      void saveNow();
    }, delay);
  }

  async function saveNow(
    options: { forceAll?: boolean; baseVersion?: number } = {},
  ): Promise<void> {
    if (timerRef.current !== null) {
      window.clearTimeout(timerRef.current);
      timerRef.current = null;
    }
    if (!options.forceAll) {
      if (conflictRef.current) return;
      if (dirtyRef.current.size === 0) return;
    }
    const current = noteRef.current;
    if (!current) return;
    if (savingRef.current) {
      pendingRef.current = true;
      return;
    }

    const fields = new Set(dirtyRef.current);
    if (options.forceAll) {
      fields.add("title");
      fields.add("contentHtml");
      fields.add("tags");
      fields.add("drawing");
    }
    const sent: Draft = { ...draftRef.current };
    const baseVersion = options.baseVersion ?? current.version;
    const payload = buildPayload(fields, baseVersion, Boolean(options.forceAll));

    savingRef.current = true;
    pendingRef.current = false;
    setStatus("saving");
    setErrorMessage("");
    if (backupTimerRef.current !== null) {
      window.clearTimeout(backupTimerRef.current);
      backupTimerRef.current = null;
    }
    writeBackup(noteId, { baseVersion, ...sent, savedAt: Date.now() });

    try {
      const res = await patchNote(noteId, payload);
      const updated = res.note;
      noteRef.current = updated;
      serverVersionRef.current = updated.version;
      conflictRef.current = null;
      syncNoteIntoCaches(queryClient, updated);
      if (mountedRef.current) {
        setConflictNote(null);
        const remaining = stillDirtyFields(fields, sent);
        dirtyRef.current = new Set(remaining);
        if (fields.has("tags") || options.forceAll) {
          void queryClient.invalidateQueries({ queryKey: ["tags"] });
        }
        if (remaining.length > 0) {
          setStatus("dirty");
          scheduleBackup();
          scheduleSave(300);
        } else {
          setStatus("saved");
          setSavedAt(updated.updatedAt);
          clearBackup(noteId);
        }
      }
    } catch (error) {
      if (error instanceof ApiError && error.status === 409) {
        const serverNote = (error.details as { note?: Note } | undefined)?.note ?? null;
        if (serverNote) {
          noteRef.current = serverNote;
          serverVersionRef.current = serverNote.version;
          conflictRef.current = serverNote;
          queryClient.setQueryData(["note", noteId], { note: serverNote });
          if (mountedRef.current) {
            setConflictNote(serverNote);
            setStatus("error");
            setErrorMessage("This note changed in another tab.");
          }
        }
      } else if (error instanceof ApiError && error.status === 401) {
        // api() redirects to /login; nothing else to do here
      } else if (mountedRef.current) {
        setStatus("error");
        setErrorMessage(error instanceof Error ? error.message : "Couldn't save this note.");
      }
    } finally {
      savingRef.current = false;
      if (pendingRef.current) {
        pendingRef.current = false;
        if (dirtyRef.current.size > 0 && !conflictRef.current) scheduleSave(60);
      }
    }
  }

  saveNowInternalRef.current = () => saveNow();

  function touch(fields: DraftField[]) {
    for (const field of fields) dirtyRef.current.add(field);
    setStatus("dirty");
    setErrorMessage("");
    scheduleBackup();
    scheduleSave();
  }

  function updateTitle(value: string) {
    if (value === draftRef.current.title) return;
    draftRef.current = { ...draftRef.current, title: value };
    setTitle(value);
    touch(["title"]);
  }

  function updateContent(html: string) {
    if (html === draftRef.current.contentHtml) return;
    // The TipTap editor owns the live HTML; keeping it in a ref avoids re-rendering this whole
    // pane on every keystroke. Draft state for the editor comes from this ref on remount.
    draftRef.current = { ...draftRef.current, contentHtml: html };
    touch(["contentHtml"]);
  }

  function updateTagsInput(value: string) {
    if (value === draftRef.current.tagsInput) return;
    draftRef.current = { ...draftRef.current, tagsInput: value };
    setTagsInput(value);
    touch(["tags"]);
  }

  function updateDrawing(next: Drawing | null) {
    draftRef.current = { ...draftRef.current, drawing: next };
    setDrawing(next);
    touch(["drawing"]);
  }

  function normalizeTagsOnBlur() {
    const formatted = parseTagInput(tagsInput).join(", ");
    if (formatted !== tagsInput) updateTagsInput(formatted);
  }

  async function handleDownloadDrawing() {
    const current = draftRef.current.drawing ?? drawing;
    if (!current || current.strokes.length === 0 || downloadingDrawing) return;
    setDownloadingDrawing(true);
    try {
      const blob = await drawingToPngBlob(current);
      const base = safeFilename(
        (draftRef.current.title || note?.title || "").trim() || "drawing",
        "drawing",
      );
      downloadFile(`${base}-drawing.png`, blob, "image/png");
      toast("Drawing downloaded");
    } catch (error) {
      toast(error instanceof Error ? error.message : "Couldn't download the drawing.", "err");
    } finally {
      setDownloadingDrawing(false);
    }
  }

  // Flush pending edits when the tab hides, reloads, or the note closes
  // biome-ignore lint/correctness/useExhaustiveDependencies: listeners read refs and stable helpers for one note id
  useEffect(() => {
    const flushKeepalive = () => {
      const current = noteRef.current;
      if (!current || dirtyRef.current.size === 0 || conflictRef.current || savingRef.current)
        return;
      if (backupTimerRef.current !== null) {
        window.clearTimeout(backupTimerRef.current);
        backupTimerRef.current = null;
      }
      writeBackup(noteId, {
        baseVersion: current.version,
        ...draftRef.current,
        savedAt: Date.now(),
      });
      const payload = buildPayload(new Set(dirtyRef.current), current.version, false);
      try {
        void fetch(`/api/notes/${noteId}`, {
          method: "PATCH",
          keepalive: true,
          credentials: "include",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(payload),
        });
      } catch {
        // best effort
      }
    };

    const onBeforeUnload = (event: BeforeUnloadEvent) => {
      if (dirtyRef.current.size > 0 && !conflictRef.current) {
        flushKeepalive();
        event.preventDefault();
        event.returnValue = "";
      }
    };
    const onPageHide = () => flushKeepalive();
    const onVisibility = () => {
      if (document.visibilityState === "hidden") void saveNowInternalRef.current();
    };

    window.addEventListener("beforeunload", onBeforeUnload);
    window.addEventListener("pagehide", onPageHide);
    document.addEventListener("visibilitychange", onVisibility);

    return () => {
      window.removeEventListener("beforeunload", onBeforeUnload);
      window.removeEventListener("pagehide", onPageHide);
      document.removeEventListener("visibilitychange", onVisibility);
      if (timerRef.current !== null) window.clearTimeout(timerRef.current);
      if (backupTimerRef.current !== null) window.clearTimeout(backupTimerRef.current);
    };
  }, [noteId]);

  // Save immediately when unmounting with unsaved changes (e.g. switching notes)
  // biome-ignore lint/correctness/useExhaustiveDependencies: refs and stable helpers are read on unmount
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
      if (saveNowRef.current === saveNowInternalRef.current) saveNowRef.current = null;
      const current = noteRef.current;
      if (!current || dirtyRef.current.size === 0 || conflictRef.current || savingRef.current)
        return;
      const payload = buildPayload(new Set(dirtyRef.current), current.version, false);
      void patchNote(noteId, payload)
        .then((res) => {
          syncNoteIntoCaches(queryClient, res.note);
          clearBackup(noteId);
        })
        .catch(() => {
          // keep the draft backup for recovery on next open
        });
    };
  }, [noteId, queryClient, saveNowRef]);

  useEffect(() => {
    saveNowRef.current = () => saveNow();
    return () => {
      if (saveNowRef.current === saveNowInternalRef.current) saveNowRef.current = null;
    };
  });

  // ── Conflict & recovery actions ─────────────────────────────────────────

  async function keepMyVersion() {
    const server = conflictRef.current;
    if (!server) return;
    conflictRef.current = null;
    setConflictNote(null);
    dirtyRef.current = new Set<DraftField>(["title", "contentHtml", "tags", "drawing"]);
    await saveNow({ forceAll: true, baseVersion: server.version });
  }

  function loadTheirVersion() {
    const server = conflictRef.current;
    if (!server) return;
    queryClient.setQueryData(["note", noteId], { note: server });
    syncNoteIntoCaches(queryClient, server);
    applyServerNote(server);
    clearBackup(noteId);
    toast("Loaded the newer version");
  }

  function restoreDraft() {
    const saved = recovery;
    if (!saved) return;
    draftRef.current = saved.draft;
    dirtyRef.current = new Set<DraftField>(["title", "contentHtml", "tags", "drawing"]);
    setTitle(saved.draft.title);
    setTagsInput(saved.draft.tagsInput);
    setDrawing(saved.draft.drawing);
    setSyncVersion((v) => v + 1);
    setRecovery(null);
    setStatus("dirty");
    setErrorMessage("");
    scheduleBackup();
    scheduleSave(100);
  }

  function discardDraft() {
    clearBackup(noteId);
    setRecovery(null);
  }

  // ── Pin ─────────────────────────────────────────────────────────────────

  const pinMutation = useMutation({
    mutationFn: (pinned: boolean) => patchNote(noteId, { pinned }),
    onSuccess: (res) => {
      syncNoteIntoCaches(queryClient, res.note);
      void queryClient.invalidateQueries({ queryKey: ["notes"] });
    },
    onError: () => toast("Couldn't update the pin. Try again.", "err"),
  });

  // ── Render ──────────────────────────────────────────────────────────────

  if (noteQuery.isLoading && !note) {
    return (
      <div className="flex h-full flex-col">
        <div className="h-14 flex-none border-b border-line" />
        <div className="mx-auto w-full max-w-[820px] flex-1 animate-pulse px-6 py-9 md:px-10">
          <div className="h-10 w-2/3 rounded-lg bg-surface-2" />
          <div className="mt-4 h-4 w-40 rounded bg-surface-2" />
          <div className="mt-10 h-9 w-full rounded-lg bg-surface-2" />
          <div className="mt-6 space-y-3">
            <div className="h-4 w-full rounded bg-surface-2" />
            <div className="h-4 w-11/12 rounded bg-surface-2" />
            <div className="h-4 w-4/5 rounded bg-surface-2" />
          </div>
        </div>
      </div>
    );
  }

  if (!note) {
    return (
      <div className="flex h-full flex-col items-center justify-center px-6 text-center">
        <p className="font-display text-[26px] font-medium tracking-[-0.02em] text-ink">
          This note could not be opened
        </p>
        <p className="mt-2 max-w-[36ch] text-[14px] text-ink-2">
          {noteQuery.error instanceof ApiError
            ? noteQuery.error.message
            : "Check your connection and try again."}
        </p>
        <div className="mt-6 flex gap-2.5">
          <button
            type="button"
            onClick={() => void noteQuery.refetch()}
            className="inline-flex h-10 items-center rounded-lg border border-line-2 px-4 text-[13.5px] font-medium text-ink"
          >
            Try again
          </button>
          <button
            type="button"
            onClick={onBack}
            className="inline-flex h-10 items-center rounded-lg bg-accent px-4 text-[13.5px] font-medium text-accent-fg"
          >
            Back to notes
          </button>
        </div>
      </div>
    );
  }

  if (note.trashedAt) {
    const tagList = note.tags;
    return (
      <>
        <div className="flex h-14 flex-none items-center justify-between gap-3 border-b border-line bg-bg/90 px-3 backdrop-blur md:px-6">
          <button
            type="button"
            onClick={onBack}
            className="inline-flex h-9 items-center gap-1.5 rounded-lg px-2 text-[13px] font-medium text-ink-2 transition-colors hover:bg-surface-2 hover:text-ink md:hidden"
          >
            <ArrowLeft size={16} /> Notes
          </button>
          <span className="hidden text-[12px] font-medium text-ink-3 md:inline">In Trash</span>
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => onRestore(note)}
              className="inline-flex h-9 items-center gap-1.5 rounded-lg bg-accent px-3 text-[13px] font-medium text-accent-fg transition-colors hover:bg-accent-hover"
            >
              <RotateCcw size={14} /> Restore
            </button>
            <button
              type="button"
              onClick={() => onRequestDeleteForever(note)}
              className="inline-flex h-9 items-center gap-1.5 rounded-lg border border-danger/40 px-3 text-[13px] font-medium text-danger transition-colors hover:bg-danger-soft"
            >
              <Trash2 size={14} /> Delete forever
            </button>
          </div>
        </div>

        <div className="nv-scroll flex-1 overflow-y-auto">
          <div className={contentColumn}>
            <div className="mb-6 flex items-start gap-2.5 rounded-xl border border-warn/30 bg-warn-soft px-4 py-3 text-[13px] text-ink">
              <AlertTriangle size={15} className="mt-0.5 flex-none text-warn" />
              <span>
                This note is in Trash. Restore it to keep editing. Trashed notes are removed after{" "}
                {TRASH_RETENTION_LABEL}.
              </span>
            </div>

            <h1 className="font-display text-[clamp(30px,3.2vw,40px)] leading-[1.1] font-medium tracking-[-0.025em] text-ink">
              {note.title}
            </h1>
            <p className="mt-2 text-[12px] text-ink-3">
              Deleted {formatRelativeTime(note.trashedAt)} · created{" "}
              {formatDateTime(note.createdAt)}
            </p>

            {tagList.length > 0 && (
              <div className="mt-4 flex flex-wrap gap-1.5">
                {tagList.map((tag) => (
                  <TagPill key={tag} tag={tag} />
                ))}
              </div>
            )}

            {note.drawing && note.drawing.strokes.length > 0 && (
              <div className="mt-6 overflow-hidden rounded-xl border border-line bg-canvas p-2">
                <DrawingPreview
                  drawing={note.drawing}
                  className="h-[260px] w-full"
                  label="Drawing in this note"
                  theme={resolvedTheme}
                />
              </div>
            )}

            {note.contentHtml && (
              <div
                className="nv-prose mt-6"
                dangerouslySetInnerHTML={{ __html: note.contentHtml }}
              />
            )}
          </div>
        </div>
      </>
    );
  }

  const parsedTags = parseTagInput(tagsInput);
  const hasConflict = Boolean(conflictNote);

  return (
    <>
      <div className="flex h-14 flex-none items-center justify-between gap-2 border-b border-line bg-bg/90 px-2.5 backdrop-blur md:px-6">
        <button
          type="button"
          onClick={onBack}
          aria-label="Back to notes"
          className="inline-flex h-9 w-9 items-center justify-center rounded-lg text-ink-2 transition-colors hover:bg-surface-2 hover:text-ink md:hidden"
        >
          <ArrowLeft size={17} />
        </button>
        <span className="hidden text-[12px] font-medium text-ink-3 md:inline">
          {mode === "draw" ? "Draw mode" : "Text mode"}
        </span>

        <div className="flex items-center gap-1">
          <div role="group" aria-label="Editor mode" className="flex rounded-lg bg-surface-2 p-0.5">
            <button
              type="button"
              aria-pressed={mode === "text"}
              onClick={() => setMode("text")}
              className={cn(
                "inline-flex h-8 items-center gap-1.5 rounded-md px-2.5 text-[12px] font-medium transition-colors",
                mode === "text" ? "bg-surface text-ink shadow-sm" : "text-ink-3 hover:text-ink",
              )}
            >
              <PenLine size={13} /> Text
            </button>
            <button
              type="button"
              aria-pressed={mode === "draw"}
              onClick={() => setMode("draw")}
              className={cn(
                "inline-flex h-8 items-center gap-1.5 rounded-md px-2.5 text-[12px] font-medium transition-colors",
                mode === "draw" ? "bg-surface text-ink shadow-sm" : "text-ink-3 hover:text-ink",
              )}
            >
              <Pen size={13} /> Draw
            </button>
          </div>

          <span className="mx-1 hidden h-5 w-px bg-line sm:block" aria-hidden />

          <button
            type="button"
            title={expanded ? "Exit expanded view (Esc)" : "Expand note (Ctrl/⌘ ⇧ E)"}
            aria-label={expanded ? "Exit expanded view" : "Expand note"}
            aria-pressed={expanded}
            onClick={onToggleExpanded}
            className={cn(
              "hidden h-8 w-8 items-center justify-center rounded-lg transition-colors md:inline-flex",
              expanded
                ? "bg-accent-soft text-accent"
                : "text-ink-2 hover:bg-surface-2 hover:text-ink",
            )}
          >
            {expanded ? <Minimize2 size={15} /> : <Maximize2 size={15} />}
          </button>

          <button
            type="button"
            title={note.pinned ? "Unpin note" : "Pin note"}
            aria-label={note.pinned ? "Unpin note" : "Pin note"}
            aria-pressed={note.pinned}
            onClick={() => pinMutation.mutate(!note.pinned)}
            disabled={pinMutation.isPending}
            className={cn(
              "inline-flex h-8 w-8 items-center justify-center rounded-lg transition-colors disabled:opacity-50",
              note.pinned
                ? "bg-accent-soft text-accent"
                : "text-ink-2 hover:bg-surface-2 hover:text-ink",
            )}
          >
            <Pin size={15} className={note.pinned ? "fill-current" : undefined} />
          </button>
          <button
            type="button"
            title="Export as Markdown"
            aria-label="Export as Markdown"
            onClick={() => onExport(note)}
            disabled={exporting}
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg text-ink-2 transition-colors hover:bg-surface-2 hover:text-ink disabled:opacity-50"
          >
            {exporting ? <LoaderCircle size={15} className="nv-spin" /> : <Download size={15} />}
          </button>
          <button
            type="button"
            title="Move to Trash"
            aria-label="Move to Trash"
            onClick={() => onRequestTrash(note)}
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg text-ink-2 transition-colors hover:bg-danger-soft hover:text-danger"
          >
            <Trash2 size={15} />
          </button>
        </div>
      </div>

      <div className="nv-scroll flex-1 overflow-y-auto">
        <div className={contentColumn}>
          {recovery && (
            <div className="mb-5 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-accent/25 bg-accent-soft px-4 py-3">
              <p className="text-[12.5px] text-ink">
                An unsaved draft from an earlier session is available for this note.
              </p>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={restoreDraft}
                  className="inline-flex h-8 items-center rounded-lg bg-accent px-3 text-[12px] font-medium text-accent-fg transition-colors hover:bg-accent-hover"
                >
                  Restore draft
                </button>
                <button
                  type="button"
                  onClick={discardDraft}
                  className="inline-flex h-8 items-center rounded-lg px-2.5 text-[12px] font-medium text-ink-2 transition-colors hover:bg-surface hover:text-ink"
                >
                  Discard
                </button>
              </div>
            </div>
          )}

          {hasConflict && conflictNote && (
            <div className="mb-5 rounded-xl border border-warn/30 bg-warn-soft px-4 py-3.5">
              <div className="flex items-start gap-2.5">
                <AlertTriangle size={15} className="mt-0.5 flex-none text-warn" />
                <div>
                  <p className="text-[13px] font-medium text-ink">
                    This note changed in another tab
                  </p>
                  <p className="mt-0.5 text-[12px] leading-relaxed text-ink-2">
                    The newer version was saved {formatRelativeTime(conflictNote.updatedAt)}. Keep
                    what you have here, or load the newer version.
                  </p>
                </div>
              </div>
              <div className="mt-3 flex flex-wrap gap-2 pl-[26px]">
                <button
                  type="button"
                  onClick={() => void keepMyVersion()}
                  className="inline-flex h-8 items-center rounded-lg bg-accent px-3 text-[12px] font-medium text-accent-fg transition-colors hover:bg-accent-hover"
                >
                  Keep my version
                </button>
                <button
                  type="button"
                  onClick={loadTheirVersion}
                  className="inline-flex h-8 items-center rounded-lg border border-line-2 bg-surface px-3 text-[12px] font-medium text-ink transition-colors hover:border-ink-3"
                >
                  Use their version
                </button>
              </div>
            </div>
          )}

          {status === "error" && !hasConflict && (
            <div className="mb-5 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-danger/25 bg-danger-soft px-4 py-3 text-[12.5px] text-danger">
              <span className="inline-flex items-center gap-2">
                <AlertTriangle size={14} className="flex-none" />
                Couldn&apos;t save{errorMessage ? ` — ${errorMessage}` : ""}. Your draft is kept on
                this device.
              </span>
              <button
                type="button"
                onClick={() => void saveNow()}
                className="inline-flex h-8 items-center rounded-lg bg-danger px-3 text-[12px] font-medium text-danger-fg"
              >
                Retry
              </button>
            </div>
          )}

          <input
            ref={titleInputRef}
            type="text"
            value={title}
            onChange={(e) => updateTitle(e.target.value)}
            onBlur={() => {
              const trimmed = title.trim();
              if (!trimmed) updateTitle("Untitled");
              else if (trimmed !== title) updateTitle(trimmed);
            }}
            placeholder="Untitled"
            maxLength={LIMITS.titleMax}
            aria-label="Note title"
            className="w-full bg-transparent font-display text-[clamp(30px,3.3vw,42px)] leading-[1.1] font-medium tracking-[-0.028em] text-ink outline-none placeholder:text-ink-3/45"
          />

          <div className="mt-2.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[12px] text-ink-3">
            <span
              className={cn(
                "inline-flex items-center gap-1.5",
                status === "error" && "text-danger",
              )}
              title={savedAt ? `Last saved ${formatDateTime(savedAt)}` : undefined}
            >
              {status === "saving" || status === "dirty" ? (
                <>
                  <LoaderCircle size={12} className="nv-spin" /> Saving…
                </>
              ) : status === "error" ? (
                <>
                  <AlertTriangle size={12} /> Not saved
                </>
              ) : (
                <>
                  <Check size={13} className="text-ok" />
                  Saved{savedAt ? ` ${formatRelativeTime(savedAt)}` : ""}
                </>
              )}
            </span>
            <span aria-hidden>·</span>
            <span>Version {note.version}</span>
          </div>

          <div key={mode} className="nv-list-swap mt-7">
            {mode === "text" ? (
              <TextEditor
                key={`text-${noteId}`}
                initialHtml={draftRef.current.contentHtml}
                syncVersion={syncVersion}
                onChange={updateContent}
              />
            ) : (
              <DrawEditor
                key={`draw-${noteId}`}
                initialDrawing={drawing}
                syncVersion={syncVersion}
                userId={userId}
                expanded={expanded}
                onChange={updateDrawing}
                onDownloadDrawing={() => void handleDownloadDrawing()}
                downloadingDrawing={downloadingDrawing}
              />
            )}
          </div>

          <div className="mt-5 border-t border-line pt-4">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1.5">
              <span className="inline-flex items-center gap-1.5 text-[12px] font-medium text-ink-3">
                <Tag size={12} /> Tags
              </span>
              {parsedTags.map((tag) => (
                <TagPill key={tag} tag={tag} />
              ))}
              <button
                type="button"
                data-tags-toggle="true"
                onClick={() => {
                  if (tagsOpen) {
                    normalizeTagsOnBlur();
                    setTagsOpen(false);
                  } else {
                    setTagsOpen(true);
                  }
                }}
                aria-expanded={tagsOpen}
                aria-controls={`tags-${noteId}`}
                className="inline-flex h-7 items-center gap-1 rounded-full border border-dashed border-line-2 px-2.5 text-[11.5px] font-medium text-ink-3 transition-colors hover:border-ink-3 hover:text-ink"
              >
                {tagsOpen ? (
                  "Done"
                ) : parsedTags.length > 0 ? (
                  "Edit"
                ) : (
                  <>
                    <Plus size={12} /> Add tags
                  </>
                )}
              </button>
            </div>
            {tagsOpen && (
              <input
                id={`tags-${noteId}`}
                ref={tagsInputRef}
                type="text"
                value={tagsInput}
                aria-label="Tags"
                onChange={(e) => updateTagsInput(e.target.value)}
                onBlur={(event) => {
                  const next = event.relatedTarget as HTMLElement | null;
                  normalizeTagsOnBlur();
                  if (!next?.closest("[data-tags-toggle]")) setTagsOpen(false);
                }}
                onKeyDown={(event) => {
                  if (event.key === "Enter") {
                    event.preventDefault();
                    normalizeTagsOnBlur();
                    setTagsOpen(false);
                  } else if (event.key === "Escape") {
                    setTagsOpen(false);
                  }
                }}
                placeholder="Add tags, separated by commas"
                className="nv-reveal mt-2.5 h-10 w-full rounded-lg border border-line bg-surface px-3 text-[14px] text-ink outline-none transition-[border-color,box-shadow] placeholder:text-ink-3/60 focus:border-accent focus:ring-[3px] focus:ring-accent/15"
              />
            )}
          </div>
        </div>
      </div>
    </>
  );
}
