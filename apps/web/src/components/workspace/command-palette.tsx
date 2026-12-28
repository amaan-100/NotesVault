"use client";

import type { NoteSummary } from "@notesvault/shared";
import { keepPreviousData, useQuery } from "@tanstack/react-query";
import { ArrowDown, ArrowUp, CornerDownLeft, FileText, LoaderCircle, Search } from "lucide-react";
import { useEffect, useMemo, useRef, useState } from "react";
import { Kbd } from "@/components/ui/kbd";
import { fetchNotes } from "@/lib/notes-api";
import { cn } from "@/lib/utils";

export interface PaletteAction {
  id: string;
  label: string;
  hint?: string;
  keywords?: string;
  icon: React.ReactNode;
  run: () => void;
}

interface CommandPaletteProps {
  open: boolean;
  onClose: () => void;
  actions: PaletteAction[];
  onSelectNote: (id: string) => void;
}

type Item =
  | { kind: "action"; action: PaletteAction }
  | { kind: "note"; note: NoteSummary }
  | { kind: "empty"; label: string };

export function CommandPalette({ open, onClose, actions, onSelectNote }: CommandPaletteProps) {
  const [query, setQuery] = useState("");
  const [debounced, setDebounced] = useState("");
  const [activeIndex, setActiveIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);
  const listRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;
    setQuery("");
    setDebounced("");
    setActiveIndex(0);
    const t = window.setTimeout(() => inputRef.current?.focus(), 10);
    return () => window.clearTimeout(t);
  }, [open]);

  useEffect(() => {
    const t = window.setTimeout(() => setDebounced(query.trim()), 160);
    return () => window.clearTimeout(t);
  }, [query]);

  const notesQuery = useQuery({
    queryKey: ["palette-notes", debounced],
    queryFn: ({ signal }) => fetchNotes({ view: "all", q: debounced, sort: "last-edited" }, signal),
    enabled: open,
    placeholderData: keepPreviousData,
    staleTime: 10_000,
  });

  const filteredActions = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return actions;
    return actions.filter((action) =>
      `${action.label} ${action.keywords ?? ""}`.toLowerCase().includes(q),
    );
  }, [actions, query]);

  const noteItems = useMemo(() => {
    const all = notesQuery.data?.notes ?? [];
    return all.slice(0, 6);
  }, [notesQuery.data?.notes]);

  const items: Item[] = useMemo(() => {
    const list: Item[] = filteredActions.map((action) => ({ kind: "action", action }));
    for (const note of noteItems) list.push({ kind: "note", note });
    if (list.length === 0) list.push({ kind: "empty", label: "No notes or actions match." });
    return list;
  }, [filteredActions, noteItems]);

  useEffect(() => {
    if (activeIndex >= items.length) setActiveIndex(0);
  }, [items.length, activeIndex]);

  useEffect(() => {
    if (!open) return;
    const el = listRef.current?.querySelector<HTMLElement>(`[data-index="${activeIndex}"]`);
    el?.scrollIntoView({ block: "nearest" });
  }, [activeIndex, open]);

  function runItem(item: Item) {
    if (item.kind === "action") {
      onClose();
      item.action.run();
    } else if (item.kind === "note") {
      onClose();
      onSelectNote(item.note.id);
    }
  }

  if (!open) return null;

  const actionCount = filteredActions.length;
  const notesLoading = notesQuery.isFetching && !notesQuery.data;

  return (
    <div
      className="nv-fade fixed inset-0 z-[100] flex items-start justify-center bg-[var(--overlay)] px-4 pt-[11vh] backdrop-blur-[2px]"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Command palette"
        className="nv-pop w-full max-w-[580px] overflow-hidden rounded-2xl border border-line-2 bg-surface shadow-[var(--shadow-float)]"
      >
        <div className="flex items-center gap-2.5 border-b border-line px-4 py-3">
          <Search size={16} className="flex-none text-ink-3" />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => {
              setQuery(e.target.value);
              setActiveIndex(0);
            }}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setActiveIndex((i) => (i + 1) % items.length);
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setActiveIndex((i) => (i - 1 + items.length) % items.length);
              } else if (e.key === "Enter") {
                e.preventDefault();
                const item = items[activeIndex];
                if (item) runItem(item);
              } else if (e.key === "Escape") {
                e.preventDefault();
                onClose();
              }
            }}
            role="combobox"
            aria-expanded="true"
            aria-controls="palette-list"
            aria-activedescendant={`palette-item-${activeIndex}`}
            aria-label="Search notes or run a command"
            placeholder="Search notes or run a command…"
            className="min-w-0 flex-1 bg-transparent text-[14.5px] text-ink outline-none placeholder:text-ink-3/70"
          />
          <Kbd>Esc</Kbd>
        </div>

        <div
          ref={listRef}
          id="palette-list"
          role="listbox"
          aria-label="Commands and notes"
          className="nv-scroll max-h-[min(56svh,420px)] overflow-y-auto p-2"
        >
          {filteredActions.length > 0 && (
            <p className="px-2.5 pt-1 pb-1.5 text-[10px] font-medium tracking-[0.08em] text-ink-3 uppercase">
              Actions
            </p>
          )}
          {items.map((item, index) => {
            if (item.kind === "empty") {
              return (
                <p key="empty" className="px-2.5 py-6 text-center text-[12.5px] text-ink-3">
                  {item.label}
                </p>
              );
            }
            const active = index === activeIndex;
            if (item.kind === "action") {
              return (
                <div key={`action-${item.action.id}`}>
                  {index === actionCount && (
                    <p className="px-2.5 pt-3 pb-1.5 text-[10px] font-medium tracking-[0.08em] text-ink-3 uppercase">
                      Notes
                    </p>
                  )}
                  <button
                    id={`palette-item-${index}`}
                    data-index={index}
                    type="button"
                    role="option"
                    aria-selected={active}
                    onMouseEnter={() => setActiveIndex(index)}
                    onClick={() => runItem(item)}
                    className={cn(
                      "flex w-full items-center gap-3 rounded-lg px-2.5 py-2 text-left text-[13px] transition-colors",
                      active ? "bg-accent-soft text-accent" : "text-ink-2 hover:bg-surface-2",
                    )}
                  >
                    <span
                      className={cn(
                        "flex h-6 w-6 flex-none items-center justify-center rounded-md",
                        active ? "bg-surface text-accent" : "bg-surface-2 text-ink-2",
                      )}
                    >
                      {item.action.icon}
                    </span>
                    <span className={cn("min-w-0 flex-1 truncate", active && "font-medium")}>
                      {item.action.label}
                    </span>
                    {item.action.hint && <Kbd>{item.action.hint}</Kbd>}
                  </button>
                </div>
              );
            }
            if (index === actionCount) {
              return (
                <div key={`note-${item.note.id}`}>
                  <p className="px-2.5 pt-3 pb-1.5 text-[10px] font-medium tracking-[0.08em] text-ink-3 uppercase">
                    Notes
                  </p>
                  <NoteRow
                    note={item.note}
                    index={index}
                    active={active}
                    onHover={setActiveIndex}
                    onRun={() => runItem(item)}
                  />
                </div>
              );
            }
            return (
              <NoteRow
                key={`note-${item.note.id}`}
                note={item.note}
                index={index}
                active={active}
                onHover={setActiveIndex}
                onRun={() => runItem(item)}
              />
            );
          })}
          {notesLoading && (
            <p className="flex items-center gap-2 px-2.5 py-3 text-[12px] text-ink-3">
              <LoaderCircle size={13} className="nv-spin" /> Searching notes…
            </p>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-line px-4 py-2 text-[10.5px] text-ink-3">
          <span className="inline-flex items-center gap-1">
            <ArrowUp size={11} />
            <ArrowDown size={11} /> navigate
          </span>
          <span className="inline-flex items-center gap-1">
            <CornerDownLeft size={11} /> open
          </span>
          <span>esc close</span>
        </div>
      </div>
    </div>
  );
}

function NoteRow({
  note,
  index,
  active,
  onHover,
  onRun,
}: {
  note: NoteSummary;
  index: number;
  active: boolean;
  onHover: (index: number) => void;
  onRun: () => void;
}) {
  return (
    <button
      id={`palette-item-${index}`}
      data-index={index}
      type="button"
      role="option"
      aria-selected={active}
      onMouseEnter={() => onHover(index)}
      onClick={onRun}
      className={cn(
        "flex w-full items-center gap-3 rounded-lg px-2.5 py-2 text-left text-[13px] transition-colors",
        active ? "bg-accent-soft text-accent" : "text-ink-2 hover:bg-surface-2",
      )}
    >
      <span
        className={cn(
          "flex h-6 w-6 flex-none items-center justify-center rounded-md",
          active ? "bg-surface text-accent" : "bg-surface-2 text-ink-2",
        )}
      >
        <FileText size={13} />
      </span>
      <span className="min-w-0 flex-1">
        <span className={cn("block truncate", active && "font-medium")}>
          {note.title || "Untitled"}
        </span>
        {note.excerpt && (
          <span className="mt-0.5 block truncate text-[10.5px] text-ink-3">{note.excerpt}</span>
        )}
      </span>
    </button>
  );
}
