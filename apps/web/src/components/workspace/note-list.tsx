"use client";

import {
  NOTE_SORTS,
  type NoteSort,
  type NoteSummary,
  type NoteView,
  SORT_LABELS,
  TRASH_RETENTION_LABEL,
} from "@notesvault/shared";
import {
  ChevronDown,
  Download,
  FileText,
  LoaderCircle,
  PanelLeft,
  PenLine,
  Pin,
  Plus,
  RotateCcw,
  Search,
  Trash2,
  Upload,
  X,
} from "lucide-react";
import { TagPill } from "@/components/ui/tag-pill";
import { cn, formatRelativeTime } from "@/lib/utils";

/** Below this many trashed notes, Trash stays search-free. */
const TRASH_SEARCH_MIN = 8;

interface NoteListProps {
  view: NoteView;
  activeTag: string | null;
  sort: NoteSort;
  onSortChange: (sort: NoteSort) => void;
  q: string;
  onQChange: (q: string) => void;
  onClearSearch: () => void;
  onShowAll: () => void;
  notes: NoteSummary[];
  /** Number of notes currently in Trash, or null while the list is still loading. */
  trashCount: number | null;
  isLoading: boolean;
  isError: boolean;
  errorMessage?: string;
  onRetry: () => void;
  selectedId: string | null;
  onSelect: (id: string) => void;
  onPrefetch: (id: string) => void;
  onNew: () => void;
  creating: boolean;
  searchInputRef: React.RefObject<HTMLInputElement | null>;
  onOpenSidebar: () => void;
  onTrashRequest: (note: NoteSummary) => void;
  onRestoreRequest: (note: NoteSummary) => void;
  onDeleteForeverRequest: (note: NoteSummary) => void;
  onImport: () => void;
  onExportAll: () => void;
  exportingAll: boolean;
}

export function NoteList({
  view,
  activeTag,
  sort,
  onSortChange,
  q,
  onQChange,
  onClearSearch,
  onShowAll,
  notes,
  trashCount,
  isLoading,
  isError,
  errorMessage,
  onRetry,
  selectedId,
  onSelect,
  onPrefetch,
  onNew,
  creating,
  searchInputRef,
  onOpenSidebar,
  onTrashRequest,
  onRestoreRequest,
  onDeleteForeverRequest,
  onImport,
  onExportAll,
  exportingAll,
}: NoteListProps) {
  const isTrash = view === "trash";
  const heading = isTrash
    ? "Trash"
    : activeTag
      ? `#${activeTag}`
      : view === "pinned"
        ? "Pinned"
        : "All notes";
  const searchLabel = isTrash ? "Search trash" : "Search notes";
  // Trash is usually small, so keep it uncluttered until enough deleted notes justify search.
  const showSearch =
    !isTrash || q.length > 0 || (trashCount !== null && trashCount >= TRASH_SEARCH_MIN);

  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex-none border-b border-line px-3 pt-3.5 pb-3 md:px-4">
        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={onOpenSidebar}
            aria-label="Open sidebar"
            className="inline-flex h-8 w-8 flex-none items-center justify-center rounded-lg text-ink-2 transition-colors hover:bg-surface-2 hover:text-ink lg:hidden"
          >
            <PanelLeft size={17} />
          </button>
          <h1 className="min-w-0 flex-1 truncate font-display text-[24px] leading-none font-medium tracking-[-0.02em] text-ink">
            {heading}
            <span className="ml-2 align-middle font-sans text-[11.5px] font-medium text-ink-3">
              {isLoading ? "" : notes.length}
            </span>
          </h1>

          {!isTrash && (
            <>
              <button
                type="button"
                title="Import Markdown files"
                aria-label="Import Markdown files"
                onClick={onImport}
                className="inline-flex h-8 w-8 flex-none items-center justify-center rounded-lg text-ink-2 transition-colors hover:bg-surface-2 hover:text-ink"
              >
                <Upload size={15} />
              </button>
              <button
                type="button"
                title="Export all notes & drawings as a zip"
                aria-label="Export all notes & drawings as a zip"
                onClick={onExportAll}
                disabled={exportingAll}
                className="inline-flex h-8 w-8 flex-none items-center justify-center rounded-lg text-ink-2 transition-colors hover:bg-surface-2 hover:text-ink disabled:opacity-50"
              >
                {exportingAll ? (
                  <LoaderCircle size={15} className="nv-spin" />
                ) : (
                  <Download size={15} />
                )}
              </button>
            </>
          )}
          <button
            type="button"
            title="New note (N)"
            aria-label="New note"
            onClick={onNew}
            disabled={creating}
            className="inline-flex h-8 w-8 flex-none items-center justify-center rounded-lg bg-accent text-accent-fg transition-colors hover:bg-accent-hover disabled:opacity-60"
          >
            {creating ? <LoaderCircle size={15} className="nv-spin" /> : <Plus size={16} />}
          </button>
        </div>

        {(!isTrash || showSearch) && (
          <div className="mt-3 flex items-center gap-2">
            {showSearch && (
              <div className="relative min-w-0 flex-1">
                <Search
                  size={14}
                  className="pointer-events-none absolute top-1/2 left-2.5 -translate-y-1/2 text-ink-3"
                />
                <input
                  ref={searchInputRef}
                  type="text"
                  value={q}
                  onChange={(e) => onQChange(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === "Escape") {
                      if (q) onClearSearch();
                      else e.currentTarget.blur();
                    }
                  }}
                  placeholder={`${searchLabel}…`}
                  aria-label={searchLabel}
                  className="h-9 w-full rounded-lg border border-line-2 bg-surface pr-8 pl-8 text-[13px] text-ink outline-none transition-[border-color,box-shadow] placeholder:text-ink-3/70 focus:border-accent focus:ring-[3px] focus:ring-accent/15"
                />
                {q && (
                  <button
                    type="button"
                    onClick={onClearSearch}
                    aria-label="Clear search"
                    className="absolute top-1/2 right-1.5 inline-flex h-6 w-6 -translate-y-1/2 items-center justify-center rounded-md text-ink-3 transition-colors hover:bg-surface-2 hover:text-ink"
                  >
                    <X size={13} />
                  </button>
                )}
              </div>
            )}
            {!isTrash && (
              <div className="relative flex-none">
                <select
                  value={sort}
                  onChange={(e) => onSortChange(e.target.value as NoteSort)}
                  aria-label="Sort notes"
                  className="h-9 appearance-none rounded-lg border border-line-2 bg-surface pr-7 pl-2.5 text-[12px] font-medium text-ink-2 outline-none focus:border-accent"
                >
                  {NOTE_SORTS.map((s) => (
                    <option key={s} value={s}>
                      {SORT_LABELS[s]}
                    </option>
                  ))}
                </select>
                <ChevronDown
                  size={13}
                  className="pointer-events-none absolute top-1/2 right-2 -translate-y-1/2 text-ink-3"
                />
              </div>
            )}
          </div>
        )}

        {isTrash && (
          <p className="mt-2.5 text-[11.5px] leading-snug text-ink-3">
            Notes are permanently removed {TRASH_RETENTION_LABEL} after they were deleted.
          </p>
        )}
      </div>

      <div
        key={`${view}:${activeTag ?? ""}:${sort}`}
        className="nv-scroll nv-list-swap min-h-0 flex-1 overflow-y-auto"
      >
        {isLoading ? (
          <div className="space-y-1 p-2" aria-hidden>
            {[0, 1, 2, 3].map((i) => (
              <div key={i} className="animate-pulse rounded-xl px-3 py-3.5">
                <div className="h-3.5 w-2/3 rounded bg-surface-2" />
                <div className="mt-2 h-3 w-full rounded bg-surface-2/70" />
                <div className="mt-1.5 h-3 w-4/5 rounded bg-surface-2/70" />
              </div>
            ))}
          </div>
        ) : isError ? (
          <div className="px-5 py-12 text-center">
            <p className="text-[14px] font-medium text-ink">Couldn&apos;t load notes</p>
            <p className="mt-1 text-[12.5px] leading-relaxed text-ink-2">
              {errorMessage ?? "The server may be waking up. Give it a moment and try again."}
            </p>
            <button
              type="button"
              onClick={onRetry}
              className="mt-4 inline-flex h-9 items-center rounded-lg border border-line-2 px-3.5 text-[13px] font-medium text-ink transition-colors hover:border-ink-3"
            >
              Try again
            </button>
          </div>
        ) : notes.length === 0 ? (
          <EmptyList
            view={view}
            activeTag={activeTag}
            q={q}
            onClearSearch={onClearSearch}
            onShowAll={onShowAll}
            onNew={onNew}
          />
        ) : (
          <ul className="p-2">
            {notes.map((note) => {
              const active = selectedId === note.id;
              return (
                <li key={note.id} className="group relative">
                  {active && (
                    <span
                      className="absolute inset-y-1.5 left-0 w-[3px] rounded-full bg-accent"
                      aria-hidden
                    />
                  )}
                  <button
                    type="button"
                    onClick={() => onSelect(note.id)}
                    onMouseEnter={() => onPrefetch(note.id)}
                    onFocus={() => onPrefetch(note.id)}
                    aria-current={active ? "true" : undefined}
                    className={cn(
                      "block w-full rounded-xl px-3 py-3 text-left transition-colors",
                      active ? "bg-accent-soft/65" : "hover:bg-surface-2/60",
                    )}
                  >
                    <span className="block truncate text-[14px] leading-snug font-medium text-ink">
                      {note.title || "Untitled"}
                    </span>

                    <span
                      className={cn(
                        "mt-1 line-clamp-2 block text-[12px] leading-relaxed",
                        note.excerpt ? "text-ink-2" : "italic text-ink-3",
                      )}
                    >
                      {note.excerpt || (note.hasDrawing ? "Drawing only" : "Empty note")}
                    </span>

                    {note.tags.length > 0 && (
                      <span className="mt-2 flex flex-wrap items-center gap-1">
                        {note.tags.slice(0, 3).map((tag) => (
                          <TagPill key={tag} tag={tag} />
                        ))}
                        {note.tags.length > 3 && (
                          <span className="text-[10.5px] text-ink-3">+{note.tags.length - 3}</span>
                        )}
                      </span>
                    )}

                    <span
                      className={cn(
                        "mt-2 flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[10.5px] text-ink-3",
                        isTrash ? "pr-[72px]" : "pr-9",
                      )}
                    >
                      <span>
                        {isTrash
                          ? `Deleted ${formatRelativeTime(note.trashedAt ?? note.updatedAt)}`
                          : `Edited ${formatRelativeTime(note.updatedAt)}`}
                      </span>
                      {note.hasDrawing && (
                        <span
                          className="inline-flex items-center gap-1"
                          title="This note includes a drawing"
                        >
                          <PenLine size={11} aria-hidden /> Drawing
                        </span>
                      )}
                      {note.pinned && !isTrash && (
                        <span className="inline-flex items-center gap-1 text-accent">
                          <Pin size={11} className="fill-current" aria-hidden /> Pinned
                        </span>
                      )}
                    </span>
                  </button>

                  {isTrash ? (
                    <span className="absolute right-2 bottom-2 flex items-center gap-0.5">
                      <button
                        type="button"
                        title="Restore note"
                        aria-label={`Restore ${note.title || "Untitled"}`}
                        onClick={() => onRestoreRequest(note)}
                        className="inline-flex h-8 w-8 items-center justify-center rounded-md text-ink-2 transition-colors hover:bg-accent-soft hover:text-accent"
                      >
                        <RotateCcw size={14} />
                      </button>
                      <button
                        type="button"
                        title="Delete forever"
                        aria-label={`Delete ${note.title || "Untitled"} forever`}
                        onClick={() => onDeleteForeverRequest(note)}
                        className="inline-flex h-8 w-8 items-center justify-center rounded-md text-ink-2 transition-colors hover:bg-danger-soft hover:text-danger"
                      >
                        <Trash2 size={14} />
                      </button>
                    </span>
                  ) : (
                    <button
                      type="button"
                      title="Move to Trash"
                      aria-label={`Move ${note.title || "Untitled"} to Trash`}
                      onClick={() => onTrashRequest(note)}
                      className="absolute right-2 bottom-2 inline-flex h-8 w-8 items-center justify-center rounded-md text-ink-3/70 transition-[opacity,background-color,color] hover:bg-danger-soft hover:text-danger focus-visible:opacity-100 md:pointer-events-none md:opacity-0 md:group-hover:pointer-events-auto md:group-hover:opacity-100"
                    >
                      <Trash2 size={14} />
                    </button>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </div>
  );
}

function EmptyList({
  view,
  activeTag,
  q,
  onClearSearch,
  onShowAll,
  onNew,
}: {
  view: NoteView;
  activeTag: string | null;
  q: string;
  onClearSearch: () => void;
  onShowAll: () => void;
  onNew: () => void;
}) {
  let icon = <FileText size={22} />;
  let heading = "No notes yet";
  let body = "Create your first note and it will save on its own.";
  let action: React.ReactNode = (
    <button
      type="button"
      onClick={onNew}
      className="mt-4 inline-flex h-9 items-center gap-1.5 rounded-lg bg-accent px-3.5 text-[13px] font-medium text-accent-fg transition-colors hover:bg-accent-hover"
    >
      <Plus size={15} /> Create a note
    </button>
  );

  if (q) {
    icon = <Search size={21} />;
    heading = `No notes match “${q}”`;
    body =
      view === "trash"
        ? "Try a different word, or clear the search to see every deleted note."
        : "Try a different word, or clear the search to see everything.";
    action = (
      <button
        type="button"
        onClick={onClearSearch}
        className="mt-4 inline-flex h-9 items-center rounded-lg border border-line-2 px-3.5 text-[13px] font-medium text-ink transition-colors hover:border-ink-3"
      >
        Clear search
      </button>
    );
  } else if (view === "trash") {
    icon = <Trash2 size={21} />;
    heading = "Trash is empty";
    body = `Deleted notes appear here and are removed after ${TRASH_RETENTION_LABEL}.`;
    action = null;
  } else if (activeTag) {
    icon = <FileText size={21} />;
    heading = `Nothing tagged “${activeTag}”`;
    body = "Add this tag to a note, or go back to every note.";
    action = (
      <button
        type="button"
        onClick={onShowAll}
        className="mt-4 inline-flex h-9 items-center rounded-lg border border-line-2 px-3.5 text-[13px] font-medium text-ink transition-colors hover:border-ink-3"
      >
        Show all notes
      </button>
    );
  } else if (view === "pinned") {
    icon = <Pin size={21} />;
    heading = "No pinned notes";
    body = "Pin the notes you return to often and they will stay at the top here.";
    action = (
      <button
        type="button"
        onClick={onShowAll}
        className="mt-4 inline-flex h-9 items-center rounded-lg border border-line-2 px-3.5 text-[13px] font-medium text-ink transition-colors hover:border-ink-3"
      >
        Show all notes
      </button>
    );
  }

  return (
    <div className="flex flex-col items-center px-6 py-14 text-center">
      <span className="flex h-12 w-12 items-center justify-center rounded-2xl border border-line bg-surface text-ink-3">
        {icon}
      </span>
      <p className="mt-4 font-display text-[20px] leading-tight font-medium tracking-[-0.015em] text-ink">
        {heading}
      </p>
      <p className="mt-1.5 max-w-[30ch] text-[12.5px] leading-relaxed text-ink-2">{body}</p>
      {action}
    </div>
  );
}
