"use client";

import {
  LIMITS,
  type NoteSort,
  type NoteSummary,
  type NoteView,
  TRASH_RETENTION_LABEL,
} from "@notesvault/shared";
import { keepPreviousData, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  AlertTriangle,
  Download,
  FileDown,
  FileText,
  Keyboard,
  LoaderCircle,
  LogOut,
  Maximize2,
  Minimize2,
  Moon,
  Pin,
  Plus,
  Sun,
  Trash2,
  Upload,
} from "lucide-react";
import { useRouter } from "next/navigation";
import { useCallback, useEffect, useRef, useState } from "react";
import { ConfirmDialog } from "@/components/ui/confirm-dialog";
import { Kbd, useModKey } from "@/components/ui/kbd";
import { Logo } from "@/components/ui/logo";
import { useToast } from "@/components/ui/toast";
import {
  cancelAccountDeletion,
  fetchAccountDeletion,
  scheduleAccountDeletion,
} from "@/lib/account-api";
import { authClient } from "@/lib/auth-client";
import { drawingToPngBlob } from "@/lib/drawing-export";
import { clearAllLocalDrafts } from "@/lib/local-drafts";
import {
  createNote,
  deleteNoteForever,
  downloadFile,
  fetchNote,
  fetchNoteMarkdown,
  fetchNotes,
  fetchTags,
  importNotes,
  type NoteResponse,
  noteSummaryFromNote,
  restoreNote,
  safeFilename,
  trashNote,
} from "@/lib/notes-api";
import {
  removeNoteFromCaches,
  syncNoteIntoCaches,
  updateSummaryInListCaches,
} from "@/lib/notes-cache";
import { getSession } from "@/lib/session";
import { setSignedInHint } from "@/lib/session-hint";
import { useTheme } from "@/lib/theme";
import { cn, formatFullDate } from "@/lib/utils";
import { CommandPalette, type PaletteAction } from "./command-palette";
import { DeleteAccountDialog } from "./delete-account-dialog";
import { NoteEditor } from "./note-editor";
import { NoteList } from "./note-list";
import { ShortcutsDialog } from "./shortcuts-dialog";
import { Sidebar } from "./sidebar";

/** Pinned, Trash and tag lists stay search-free until they hold at least this many notes. */
const SUBSET_SEARCH_MIN = 6;

export function Workspace() {
  const router = useRouter();

  const sessionQuery = useQuery({
    queryKey: ["session"],
    queryFn: ({ signal }) => getSession(signal),
    staleTime: 60_000,
    retry: 1,
  });

  useEffect(() => {
    if (sessionQuery.isSuccess && sessionQuery.data === null) {
      setSignedInHint(false);
      router.replace("/login");
    } else if (sessionQuery.data?.user) {
      setSignedInHint(true);
    }
  }, [sessionQuery.isSuccess, sessionQuery.data, router]);

  if (sessionQuery.isError) {
    return (
      <WorkspaceSplash
        error="The notebook server is not answering yet. On the free plan it can take up to a minute to wake up."
        retrying={sessionQuery.isFetching}
        onRetry={() => void sessionQuery.refetch()}
      />
    );
  }

  if (!sessionQuery.data?.user) {
    return <WorkspaceSplash />;
  }

  return <Notebook user={sessionQuery.data.user} />;
}

function WorkspaceSplash({
  error,
  onRetry,
  retrying,
}: {
  error?: string;
  onRetry?: () => void;
  retrying?: boolean;
}) {
  const [slow, setSlow] = useState(false);
  useEffect(() => {
    const t = window.setTimeout(() => setSlow(true), 2500);
    return () => window.clearTimeout(t);
  }, []);

  return (
    <div className="flex min-h-svh flex-col items-center justify-center bg-bg px-6 text-center">
      <Logo href="/" />
      <div className="mt-7 max-w-[340px]">
        {error ? (
          <>
            <p className="text-[14px] leading-relaxed text-ink-2">{error}</p>
            <button
              type="button"
              onClick={onRetry}
              disabled={retrying}
              className="mt-4 inline-flex h-10 items-center gap-2 rounded-lg bg-accent px-4 text-[13.5px] font-medium text-accent-fg transition-colors hover:bg-accent-hover disabled:opacity-60"
            >
              {retrying && <LoaderCircle size={14} className="nv-spin" />}
              Try again
            </button>
          </>
        ) : (
          <div className="flex flex-col items-center gap-2">
            <LoaderCircle size={18} className="nv-spin text-accent" />
            <p className="text-[13.5px] text-ink-2">
              {slow
                ? "Waking up the server — this can take up to a minute on the free plan."
                : "Opening your notebook…"}
            </p>
          </div>
        )}
      </div>
    </div>
  );
}

function Notebook({
  user,
}: {
  user: { id: string; name: string; email: string; image: string | null; createdAt: string };
}) {
  const toast = useToast().toast;
  const queryClient = useQueryClient();
  const router = useRouter();
  const { resolvedTheme, setTheme } = useTheme();

  const [view, setView] = useState<NoteView>("all");
  const [activeTag, setActiveTag] = useState<string | null>(null);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [sort, setSort] = useState<NoteSort>("newest");
  const [q, setQ] = useState("");
  const [debouncedQ, setDebouncedQ] = useState("");
  const [sidebarOpen, setSidebarOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);
  const [shortcutsOpen, setShortcutsOpen] = useState(false);
  const [accountDialogOpen, setAccountDialogOpen] = useState(false);
  const [expanded, setExpanded] = useState(false);
  const [creating, setCreating] = useState(false);
  const [exportingId, setExportingId] = useState<string | null>(null);
  const [exportingAll, setExportingAll] = useState(false);
  const [confirm, setConfirm] = useState<{
    kind: "trash" | "deleteForever";
    note: NoteSummary;
  } | null>(null);
  const [confirmBusy, setConfirmBusy] = useState(false);

  const toggleExpanded = useCallback(() => {
    if (!selectedId) return;
    setExpanded((value) => !value);
    setSidebarOpen(false);
  }, [selectedId]);

  // Leave expanded view if the note was closed/removed
  useEffect(() => {
    if (!selectedId && expanded) setExpanded(false);
  }, [selectedId, expanded]);

  const searchInputRef = useRef<HTMLInputElement | null>(null);
  const importInputRef = useRef<HTMLInputElement | null>(null);
  const saveNowRef = useRef<(() => Promise<void>) | null>(null);

  // ── Boot: read view / tag / note from the URL and sort from storage ────
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const v = params.get("view");
    if (v === "pinned" || v === "trash") setView(v);
    const t = params.get("tag");
    if (t) {
      setActiveTag(t);
      setView("all");
    }
    const n = params.get("note");
    if (n) setSelectedId(n);
    try {
      const storedSort = window.localStorage.getItem("nv-sort");
      if (storedSort === "newest" || storedSort === "last-edited" || storedSort === "title") {
        setSort(storedSort);
      }
    } catch {
      // ignore storage errors
    }
  }, []);

  useEffect(() => {
    const t = window.setTimeout(() => setDebouncedQ(q.trim()), 250);
    return () => window.clearTimeout(t);
  }, [q]);

  // ── Queries ─────────────────────────────────────────────────────────────
  const notesQuery = useQuery({
    queryKey: ["notes", { view, tag: activeTag, q: debouncedQ, sort }],
    queryFn: ({ signal }) =>
      fetchNotes({ view, tag: activeTag ?? undefined, q: debouncedQ, sort }, signal),
    placeholderData: keepPreviousData,
  });

  const tagsQuery = useQuery({
    queryKey: ["tags"],
    queryFn: ({ signal }) => fetchTags(signal),
  });

  const deletionQuery = useQuery({
    queryKey: ["account-deletion"],
    queryFn: ({ signal }) => fetchAccountDeletion(signal),
    staleTime: 30_000,
    retry: 0,
  });

  const notes = notesQuery.data?.notes ?? [];
  // All notes keeps its search box permanently. Subset lists (Pinned, Trash, tags) only reveal
  // search once the settled list is long enough to need it, or while a query is still active so
  // it can always be cleared. Using the settled count avoids flashes while switching views.
  const isSubsetView = view !== "all" || activeTag !== null;
  const settledCount = !notesQuery.isPlaceholderData && !notesQuery.isLoading ? notes.length : null;
  const searchVisible =
    !isSubsetView || q.length > 0 || (settledCount !== null && settledCount >= SUBSET_SEARCH_MIN);
  const tags = tagsQuery.data?.tags ?? [];
  const deletion = deletionQuery.data?.deletion ?? null;

  // ── URL helpers ─────────────────────────────────────────────────────────
  function writeUrl(nextView: NoteView, nextTag: string | null, nextNote: string | null) {
    const params = new URLSearchParams();
    if (nextView !== "all") params.set("view", nextView);
    if (nextTag) params.set("tag", nextTag);
    if (nextNote) params.set("note", nextNote);
    const qs = params.toString();
    window.history.replaceState(null, "", `${window.location.pathname}${qs ? `?${qs}` : ""}`);
  }

  function selectNote(id: string) {
    setSelectedId(id);
    writeUrl(view, activeTag, id);
    setSidebarOpen(false);
  }

  function backToList() {
    setSelectedId(null);
    writeUrl(view, activeTag, null);
  }

  function changeView(next: NoteView) {
    setView(next);
    setActiveTag(null);
    setSelectedId(null);
    clearSearch();
    writeUrl(next, null, null);
    setSidebarOpen(false);
  }

  function chooseTag(tag: string) {
    setView("all");
    setActiveTag(tag);
    setSelectedId(null);
    writeUrl("all", tag, null);
    setSidebarOpen(false);
  }

  function clearSearch() {
    setQ("");
    setDebouncedQ("");
  }

  function changeSort(next: NoteSort) {
    setSort(next);
    try {
      window.localStorage.setItem("nv-sort", next);
    } catch {
      // ignore
    }
  }

  const prefetchNote = useCallback(
    (id: string) => {
      if (queryClient.getQueryData(["note", id])) return;
      void queryClient.prefetchQuery({
        queryKey: ["note", id],
        queryFn: ({ signal }) => fetchNote(id, signal),
      });
    },
    [queryClient],
  );

  // ── Actions ─────────────────────────────────────────────────────────────
  async function handleNewNote() {
    if (creating) return;
    setCreating(true);
    setPaletteOpen(false);
    try {
      const res = await createNote({});
      const note = res.note;
      queryClient.setQueryData(["note", note.id], { note });
      setView("all");
      setActiveTag(null);
      setQ("");
      setDebouncedQ("");
      setSelectedId(note.id);
      writeUrl("all", null, note.id);
      setSidebarOpen(false);
      void queryClient.invalidateQueries({ queryKey: ["notes"] });
    } catch (error) {
      toast(error instanceof Error ? error.message : "Couldn't create a note.", "err");
    } finally {
      setCreating(false);
    }
  }
  const handleNewNoteRef = useRef(handleNewNote);
  handleNewNoteRef.current = handleNewNote;

  function requestTrash(note: NoteSummary) {
    setConfirm({ kind: "trash", note });
  }

  function requestDeleteForever(note: NoteSummary) {
    setConfirm({ kind: "deleteForever", note });
  }

  async function runConfirm() {
    if (!confirm) return;
    setConfirmBusy(true);
    const { kind, note } = confirm;
    try {
      if (kind === "trash") {
        await trashNote(note.id);
        updateSummaryInListCaches(
          queryClient,
          { ...note, trashedAt: new Date().toISOString(), pinned: false },
          { remove: true },
        );
        if (selectedId === note.id) {
          queryClient.removeQueries({ queryKey: ["note", note.id] });
          setSelectedId(null);
          writeUrl(view, activeTag, null);
        }
        toast("Moved to Trash");
        void queryClient.invalidateQueries({ queryKey: ["notes"] });
        void queryClient.invalidateQueries({ queryKey: ["tags"] });
      } else {
        await deleteNoteForever(note.id);
        removeNoteFromCaches(queryClient, note.id);
        if (selectedId === note.id) {
          setSelectedId(null);
          writeUrl(view, activeTag, null);
        }
        toast("Note deleted");
        void queryClient.invalidateQueries({ queryKey: ["notes"] });
      }
    } catch (error) {
      toast(error instanceof Error ? error.message : "Something went wrong. Try again.", "err");
    } finally {
      setConfirmBusy(false);
      setConfirm(null);
    }
  }

  async function handleRestore(note: NoteSummary) {
    try {
      const res = await restoreNote(note.id);
      syncNoteIntoCaches(queryClient, res.note);
      setView("all");
      setActiveTag(null);
      setSelectedId(res.note.id);
      writeUrl("all", null, res.note.id);
      toast("Note restored");
      void queryClient.invalidateQueries({ queryKey: ["notes"] });
      void queryClient.invalidateQueries({ queryKey: ["tags"] });
    } catch (error) {
      toast(error instanceof Error ? error.message : "Couldn't restore that note.", "err");
    }
  }

  async function handleExport(note: NoteSummary) {
    if (exportingId) return;
    setExportingId(note.id);
    try {
      const markdown = await fetchNoteMarkdown(note.id);
      downloadFile(`${safeFilename(note.title)}.md`, markdown, "text/markdown;charset=utf-8");
      toast("Markdown exported");
    } catch (error) {
      toast(error instanceof Error ? error.message : "Couldn't export that note.", "err");
    } finally {
      setExportingId(null);
    }
  }

  async function handleExportAll() {
    if (exportingAll) return;
    setExportingAll(true);
    try {
      const list = await fetchNotes({ view: "all", sort: "newest" });
      if (list.notes.length === 0) {
        toast("There are no notes to export yet.", "info");
        return;
      }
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
      toast(
        `Exported ${list.notes.length} note${list.notes.length === 1 ? "" : "s"}${
          drawingCount > 0 ? ` · ${drawingCount} drawing${drawingCount === 1 ? "" : "s"}` : ""
        }`,
      );
    } catch (error) {
      toast(error instanceof Error ? error.message : "Couldn't export all notes.", "err");
    } finally {
      setExportingAll(false);
    }
  }

  async function handleScheduleAccountDeletion() {
    const res = await scheduleAccountDeletion();
    queryClient.setQueryData(["account-deletion"], res);
    clearAllLocalDrafts();
    if (res.deletion) {
      toast(`Account scheduled for deletion on ${formatFullDate(res.deletion.executeAfter)}`);
    }
  }

  async function handleCancelAccountDeletion() {
    await cancelAccountDeletion();
    queryClient.setQueryData(["account-deletion"], { deletion: null });
    toast("Account deletion cancelled");
  }

  function openImportPicker() {
    setPaletteOpen(false);
    importInputRef.current?.click();
  }

  async function handleImportFiles(files: File[]) {
    if (files.length === 0) return;
    const valid: Array<{ name: string; content: string }> = [];
    let skipped = 0;
    for (const file of files) {
      if (file.size > LIMITS.importFileBytesMax) {
        skipped += 1;
        continue;
      }
      try {
        valid.push({ name: file.name, content: await file.text() });
      } catch {
        skipped += 1;
      }
    }
    if (valid.length === 0) {
      toast(
        `Files need to be text under ${Math.round(LIMITS.importFileBytesMax / 1000)} KB.`,
        "err",
      );
      return;
    }
    let imported = 0;
    try {
      for (let i = 0; i < valid.length; i += 5) {
        const res = await importNotes(valid.slice(i, i + 5));
        imported += res.notes.length;
      }
      toast(
        `Imported ${imported} note${imported === 1 ? "" : "s"}${skipped ? ` · ${skipped} skipped` : ""}`,
      );
      if (view === "trash") {
        setView("all");
        setActiveTag(null);
        setSelectedId(null);
        writeUrl("all", null, null);
      }
      void queryClient.invalidateQueries({ queryKey: ["notes"] });
      void queryClient.invalidateQueries({ queryKey: ["tags"] });
    } catch (error) {
      toast(error instanceof Error ? error.message : "Couldn't import those files.", "err");
    }
  }

  async function handleLogout() {
    try {
      await authClient.signOut();
    } catch {
      // clear locally even if the request fails
    }
    setSignedInHint(false);
    queryClient.clear();
    router.replace("/login");
  }

  function handleMissingNote() {
    toast("That note no longer exists.", "err");
    queryClient.removeQueries({ queryKey: ["note", selectedId] });
    setSelectedId(null);
    writeUrl(view, activeTag, null);
    void queryClient.invalidateQueries({ queryKey: ["notes"] });
  }

  function toggleTheme() {
    setTheme(resolvedTheme === "dark" ? "light" : "dark");
  }

  // ── Global shortcuts ────────────────────────────────────────────────────
  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      const modKey = event.metaKey || event.ctrlKey;
      const key = event.key.toLowerCase();
      if (modKey && key === "k") {
        event.preventDefault();
        setShortcutsOpen(false);
        setPaletteOpen((open) => !open);
        return;
      }
      if (modKey && key === "s") {
        event.preventDefault();
        void saveNowRef.current?.();
        return;
      }
      if (modKey && event.shiftKey && key === "e") {
        event.preventDefault();
        toggleExpanded();
        return;
      }
      if (paletteOpen || shortcutsOpen || confirm || accountDialogOpen) return;
      if (event.key === "Escape" && expanded) {
        event.preventDefault();
        setExpanded(false);
        return;
      }
      const target = event.target as HTMLElement | null;
      const editable =
        !!target &&
        (target.tagName === "INPUT" ||
          target.tagName === "TEXTAREA" ||
          target.tagName === "SELECT" ||
          target.isContentEditable);
      if (editable) return;
      if (event.key === "?") {
        event.preventDefault();
        setShortcutsOpen(true);
        return;
      }
      if (event.key === "/") {
        event.preventDefault();
        if (searchVisible) searchInputRef.current?.focus();
        return;
      }
      if (!modKey && !event.altKey && key === "n") {
        event.preventDefault();
        void handleNewNoteRef.current();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [
    paletteOpen,
    shortcutsOpen,
    confirm,
    accountDialogOpen,
    expanded,
    toggleExpanded,
    searchVisible,
  ]);

  // ── Palette actions ─────────────────────────────────────────────────────
  const cachedNote = selectedId
    ? queryClient.getQueryData<NoteResponse>(["note", selectedId])?.note
    : undefined;

  const paletteActions: PaletteAction[] = [
    {
      id: "new",
      label: "New note",
      hint: "N",
      keywords: "create add blank",
      icon: <Plus size={14} />,
      run: () => void handleNewNote(),
    },
    {
      id: "import",
      label: "Import Markdown files",
      keywords: "upload md",
      icon: <Upload size={14} />,
      run: openImportPicker,
    },
    ...(cachedNote && !cachedNote.trashedAt
      ? [
          {
            id: "export-note",
            label: "Export this note as Markdown",
            keywords: "download md",
            icon: <FileDown size={14} />,
            run: () => void handleExport(noteSummaryFromNote(cachedNote)),
          } satisfies PaletteAction,
        ]
      : []),
    {
      id: "export-all",
      label: "Export all notes & drawings as a zip",
      keywords: "download backup drawings",
      icon: <Download size={14} />,
      run: () => void handleExportAll(),
    },
    ...(selectedId
      ? [
          {
            id: "toggle-expanded",
            label: expanded ? "Exit expanded note" : "Expand note",
            keywords: "fullscreen focus zen hide sidebar notes list distraction",
            icon: expanded ? <Minimize2 size={14} /> : <Maximize2 size={14} />,
            run: toggleExpanded,
          } satisfies PaletteAction,
        ]
      : []),
    {
      id: "go-all",
      label: "Go to All notes",
      keywords: "view list",
      icon: <FileText size={14} />,
      run: () => changeView("all"),
    },
    {
      id: "go-pinned",
      label: "Go to Pinned notes",
      keywords: "view pinned",
      icon: <Pin size={14} />,
      run: () => changeView("pinned"),
    },
    {
      id: "go-trash",
      label: "Go to Trash",
      keywords: "view deleted",
      icon: <Trash2 size={14} />,
      run: () => changeView("trash"),
    },
    {
      id: "theme",
      label: resolvedTheme === "dark" ? "Switch to light theme" : "Switch to dark theme",
      keywords: "appearance colour color",
      icon: resolvedTheme === "dark" ? <Sun size={14} /> : <Moon size={14} />,
      run: toggleTheme,
    },
    {
      id: "shortcuts",
      label: "Show keyboard shortcuts",
      hint: "?",
      keywords: "keys help",
      icon: <Keyboard size={14} />,
      run: () => setShortcutsOpen(true),
    },
    {
      id: "account-deletion",
      label: "Delete account & data…",
      keywords: "remove erase gdpr close export backup",
      icon: <AlertTriangle size={14} />,
      run: () => {
        setPaletteOpen(false);
        setAccountDialogOpen(true);
      },
    },
    {
      id: "logout",
      label: "Log out",
      keywords: "sign out exit",
      icon: <LogOut size={14} />,
      run: () => void handleLogout(),
    },
  ];

  const confirmCopy =
    confirm?.kind === "trash"
      ? {
          title: "Move this note to Trash?",
          message: `“${confirm.note.title || "Untitled"}” will move to Trash. You can restore it for ${TRASH_RETENTION_LABEL}.`,
          confirmLabel: "Move to Trash",
        }
      : confirm
        ? {
            title: "Delete this note forever?",
            message: `“${confirm.note.title || "Untitled"}” will be deleted permanently. This cannot be undone.`,
            confirmLabel: "Delete forever",
          }
        : null;

  const searchValue = q;

  return (
    <div className="nv-app flex h-svh overflow-hidden bg-bg text-ink">
      {deletion && (
        <div className="pointer-events-none fixed inset-x-0 top-3 z-[70] flex justify-center px-4">
          <div
            role="status"
            className="pointer-events-auto flex max-w-[760px] flex-wrap items-center justify-center gap-x-3 gap-y-2 rounded-xl border border-warn/35 bg-warn-soft px-4 py-2.5 text-[12.5px] text-ink shadow-[var(--shadow-soft)]"
          >
            <AlertTriangle size={15} className="flex-none text-warn" />
            <span>
              Account deletion scheduled for{" "}
              <strong className="font-medium">{formatFullDate(deletion.executeAfter)}</strong>.
            </span>
            <span className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => void handleExportAll()}
                disabled={exportingAll}
                className="inline-flex h-7 items-center rounded-lg border border-warn/30 bg-surface px-2.5 text-[12px] font-medium text-ink transition-colors hover:border-warn/60 disabled:opacity-60"
              >
                {exportingAll ? "Preparing…" : "Download backup"}
              </button>
              <button
                type="button"
                onClick={() => {
                  void handleCancelAccountDeletion().catch((error: unknown) => {
                    toast(
                      error instanceof Error ? error.message : "Couldn't cancel deletion.",
                      "err",
                    );
                  });
                }}
                className="inline-flex h-7 items-center rounded-lg bg-accent px-2.5 text-[12px] font-medium text-accent-fg transition-colors hover:bg-accent-hover"
              >
                Cancel deletion
              </button>
              <button
                type="button"
                onClick={() => setAccountDialogOpen(true)}
                className="inline-flex h-7 items-center rounded-lg px-2 text-[12px] font-medium text-ink-2 transition-colors hover:bg-surface hover:text-ink"
              >
                Details
              </button>
            </span>
          </div>
        </div>
      )}
      {sidebarOpen && !expanded && (
        <div
          className="nv-fade fixed inset-0 z-30 bg-[var(--overlay)] lg:hidden"
          onClick={() => setSidebarOpen(false)}
          aria-hidden
        />
      )}

      <Sidebar
        open={sidebarOpen}
        collapsed={expanded}
        onClose={() => setSidebarOpen(false)}
        user={user}
        view={view}
        activeTag={activeTag}
        tags={tags}
        onSelectView={changeView}
        onSelectTag={chooseTag}
        onNewNote={() => void handleNewNote()}
        creating={creating}
        onOpenShortcuts={() => {
          setSidebarOpen(false);
          setShortcutsOpen(true);
        }}
        onLogout={() => void handleLogout()}
        onDeleteAccount={() => setAccountDialogOpen(true)}
      />

      <section
        className={cn(
          "flex min-h-0 min-w-0 flex-1 flex-col overflow-hidden border-line bg-bg transition-[width,opacity,border-color] duration-300 ease-out md:flex-none md:border-r",
          selectedId ? "hidden md:flex" : "flex nv-pane-enter-left",
          expanded
            ? "md:w-0 md:border-r-0 md:pointer-events-none md:opacity-0"
            : "md:w-[330px] xl:w-[352px]",
        )}
        aria-label="Notes"
        aria-hidden={expanded || undefined}
        inert={expanded || undefined}
      >
        <div className="flex min-h-0 w-full flex-1 flex-col md:w-[330px] xl:w-[352px]">
          <NoteList
            view={view}
            activeTag={activeTag}
            sort={sort}
            onSortChange={changeSort}
            q={searchValue}
            onQChange={setQ}
            onClearSearch={clearSearch}
            onShowAll={() => changeView("all")}
            notes={notes}
            showSearch={searchVisible}
            isLoading={notesQuery.isLoading && !notesQuery.data}
            isError={notesQuery.isError}
            errorMessage={notesQuery.error instanceof Error ? notesQuery.error.message : undefined}
            onRetry={() => void notesQuery.refetch()}
            selectedId={selectedId}
            onSelect={selectNote}
            onPrefetch={prefetchNote}
            onNew={() => void handleNewNote()}
            creating={creating}
            searchInputRef={searchInputRef}
            onOpenSidebar={() => setSidebarOpen(true)}
            onTrashRequest={requestTrash}
            onRestoreRequest={(note) => void handleRestore(note)}
            onDeleteForeverRequest={requestDeleteForever}
            onImport={openImportPicker}
            onExportAll={() => void handleExportAll()}
            exportingAll={exportingAll}
          />
        </div>
      </section>

      <section
        className={cn(
          "min-h-0 min-w-0 flex-1 flex-col",
          selectedId ? "flex nv-pane-enter-right" : "hidden md:flex",
        )}
        aria-label="Editor"
      >
        {selectedId ? (
          <NoteEditor
            key={selectedId}
            noteId={selectedId}
            saveNowRef={saveNowRef}
            onBack={backToList}
            onRequestTrash={requestTrash}
            onRestore={(note) => void handleRestore(note)}
            onRequestDeleteForever={requestDeleteForever}
            onExport={(note) => void handleExport(note)}
            exporting={exportingId === selectedId}
            onMissing={handleMissingNote}
            expanded={expanded}
            onToggleExpanded={toggleExpanded}
          />
        ) : (
          <EmptyEditor onNew={() => void handleNewNote()} creating={creating} />
        )}
      </section>

      <input
        ref={importInputRef}
        type="file"
        accept=".md,.markdown,.txt,.text"
        multiple
        className="hidden"
        onChange={(event) => {
          const files = Array.from(event.target.files ?? []);
          event.target.value = "";
          void handleImportFiles(files);
        }}
      />

      <CommandPalette
        open={paletteOpen}
        onClose={() => setPaletteOpen(false)}
        actions={paletteActions}
        onSelectNote={selectNote}
      />
      <ShortcutsDialog open={shortcutsOpen} onClose={() => setShortcutsOpen(false)} />
      <ConfirmDialog
        open={Boolean(confirm)}
        title={confirmCopy?.title ?? ""}
        message={confirmCopy?.message ?? ""}
        confirmLabel={confirmCopy?.confirmLabel ?? "Confirm"}
        danger
        busy={confirmBusy}
        onConfirm={() => void runConfirm()}
        onCancel={() => {
          if (!confirmBusy) setConfirm(null);
        }}
      />
      <DeleteAccountDialog
        open={accountDialogOpen}
        deletion={deletion}
        exporting={exportingAll}
        onClose={() => setAccountDialogOpen(false)}
        onDownloadAll={handleExportAll}
        onSchedule={handleScheduleAccountDeletion}
        onCancelDeletion={handleCancelAccountDeletion}
      />
      <span className="sr-only" aria-live="polite">
        {notesQuery.isFetching ? "Loading notes" : `${notes.length} notes shown`}
      </span>
    </div>
  );
}

function EmptyEditor({ onNew, creating }: { onNew: () => void; creating: boolean }) {
  const mod = useModKey();
  return (
    <div className="flex h-full flex-col items-center justify-center px-8 text-center">
      <span className="flex h-12 w-12 items-center justify-center rounded-2xl border border-line bg-surface text-ink-3">
        <FileText size={20} />
      </span>
      <h2 className="mt-5 max-w-[17ch] font-display text-[clamp(28px,3vw,38px)] leading-[1.05] font-medium tracking-[-0.025em] text-ink">
        Pick a note, or start a new one.
      </h2>
      <p className="mt-3 max-w-[40ch] text-[13.5px] leading-relaxed text-ink-2">
        Every edit saves on its own. Press <Kbd>N</Kbd> for a new note or <Kbd>{mod}</Kbd>
        <Kbd>K</Kbd> to search and run commands.
      </p>
      <button
        type="button"
        onClick={onNew}
        disabled={creating}
        className="mt-6 inline-flex h-11 items-center gap-2 rounded-[10px] bg-accent px-5 text-[14.5px] font-medium text-accent-fg transition-colors hover:bg-accent-hover disabled:opacity-60"
      >
        {creating ? <LoaderCircle size={15} className="nv-spin" /> : <Plus size={16} />}
        Start a new note
      </button>
      <p className="mt-8 flex flex-wrap items-center justify-center gap-x-5 gap-y-2 text-[11.5px] text-ink-3">
        <span>
          <Kbd>/</Kbd> search
        </span>
        <span>
          <Kbd>{mod}</Kbd>
          <Kbd>K</Kbd> commands
        </span>
        <span>
          <Kbd>?</Kbd> shortcuts
        </span>
      </p>
    </div>
  );
}
