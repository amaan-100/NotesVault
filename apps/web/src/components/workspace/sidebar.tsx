"use client";

import type { NoteView, TagCount, Theme, UserDTO } from "@notesvault/shared";
import {
  FileText,
  Keyboard,
  LoaderCircle,
  LogOut,
  Monitor,
  Moon,
  Pin,
  Plus,
  Sun,
  Tag,
  Trash2,
  X,
} from "lucide-react";
import { Kbd, useModKey } from "@/components/ui/kbd";
import { Logo } from "@/components/ui/logo";
import { useTheme } from "@/lib/theme";
import { cn, initials } from "@/lib/utils";

interface SidebarProps {
  open: boolean;
  onClose: () => void;
  user: UserDTO;
  view: NoteView;
  activeTag: string | null;
  tags: TagCount[];
  onSelectView: (view: NoteView) => void;
  onSelectTag: (tag: string) => void;
  onNewNote: () => void;
  creating: boolean;
  onOpenShortcuts: () => void;
  onLogout: () => void;
  onDeleteAccount: () => void;
  /** Desktop only: collapse the sidebar smoothly while an expanded note is open. */
  collapsed?: boolean;
}

const VIEWS: Array<{ id: NoteView; label: string; icon: React.ReactNode }> = [
  { id: "all", label: "All notes", icon: <FileText size={16} /> },
  { id: "pinned", label: "Pinned", icon: <Pin size={16} /> },
  { id: "trash", label: "Trash", icon: <Trash2 size={16} /> },
];

const THEME_OPTIONS: Array<{ id: Theme; label: string; icon: React.ReactNode }> = [
  { id: "light", label: "Light", icon: <Sun size={14} /> },
  { id: "dark", label: "Dark", icon: <Moon size={14} /> },
  { id: "system", label: "System", icon: <Monitor size={14} /> },
];

export function Sidebar({
  open,
  onClose,
  user,
  view,
  activeTag,
  tags,
  onSelectView,
  onSelectTag,
  onNewNote,
  creating,
  onOpenShortcuts,
  onLogout,
  onDeleteAccount,
  collapsed = false,
}: SidebarProps) {
  const { theme, setTheme } = useTheme();
  const mod = useModKey();

  return (
    <aside
      className={cn(
        "fixed inset-y-0 left-0 z-40 flex h-svh w-[272px] flex-none flex-col overflow-hidden border-r border-line bg-bg transition-[transform,width,opacity,border-color] duration-300 ease-out lg:static lg:z-auto lg:w-[256px] lg:translate-x-0",
        open ? "translate-x-0 shadow-[var(--shadow-float)] lg:shadow-none" : "-translate-x-full",
        collapsed && "lg:pointer-events-none lg:w-0 lg:border-r-0 lg:opacity-0",
      )}
      aria-label="Sidebar"
      aria-hidden={collapsed || undefined}
      inert={collapsed || undefined}
    >
      <div className="flex h-full w-[272px] flex-none flex-col lg:w-[256px]">
        <div className="flex h-14 flex-none items-center justify-between px-4">
          <Logo href="/" wordmarkClassName="text-[20px]" />
          <button
            type="button"
            onClick={onClose}
            aria-label="Close sidebar"
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg text-ink-2 transition-colors hover:bg-surface-2 hover:text-ink lg:hidden"
          >
            <X size={17} />
          </button>
        </div>

        <div className="flex-none px-3 pt-1">
          <button
            type="button"
            onClick={onNewNote}
            disabled={creating}
            className="flex h-10 w-full items-center gap-2 rounded-xl bg-accent px-3 text-[13.5px] font-medium text-accent-fg transition-colors hover:bg-accent-hover disabled:opacity-60"
          >
            {creating ? <LoaderCircle size={15} className="nv-spin" /> : <Plus size={16} />}
            <span className="flex-1 text-left">New note</span>
            <Kbd className="border-accent-fg/25 bg-transparent text-accent-fg/80">N</Kbd>
          </button>
        </div>

        <div className="nv-scroll mt-3 min-h-0 flex-1 overflow-y-auto px-3 pb-3">
          <nav aria-label="Note views" className="space-y-0.5">
            {VIEWS.map((item) => {
              const active = !activeTag && view === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onSelectView(item.id)}
                  aria-current={active ? "page" : undefined}
                  className={cn(
                    "flex h-9 w-full items-center gap-2.5 rounded-lg px-2.5 text-[13.5px] transition-colors",
                    active
                      ? "bg-accent-soft font-medium text-accent"
                      : "text-ink-2 hover:bg-surface-2 hover:text-ink",
                  )}
                >
                  {item.icon}
                  {item.label}
                </button>
              );
            })}
          </nav>

          <div className="mt-7">
            <p className="px-2.5 text-[11px] font-medium tracking-[0.08em] text-ink-3 uppercase">
              Tags
            </p>
            {tags.length === 0 ? (
              <p className="mt-2 px-2.5 text-[12px] leading-relaxed text-ink-3">
                Tags you add to a note appear here.
              </p>
            ) : (
              <ul className="mt-1.5 space-y-0.5">
                {tags.map(({ tag, count }) => {
                  const active = activeTag?.toLowerCase() === tag.toLowerCase();
                  return (
                    <li key={tag}>
                      <button
                        type="button"
                        onClick={() => onSelectTag(tag)}
                        className={cn(
                          "flex h-8 w-full items-center gap-2 rounded-lg px-2.5 text-[13px] transition-colors",
                          active
                            ? "bg-accent-soft font-medium text-accent"
                            : "text-ink-2 hover:bg-surface-2 hover:text-ink",
                        )}
                      >
                        <Tag size={13} className="flex-none opacity-70" />
                        <span className="min-w-0 flex-1 truncate text-left">{tag}</span>
                        <span className="text-[11px] text-ink-3">{count}</span>
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        </div>

        <div className="flex-none border-t border-line p-3">
          <div role="group" aria-label="Theme" className="flex rounded-lg bg-surface-2 p-0.5">
            {THEME_OPTIONS.map((option) => (
              <button
                key={option.id}
                type="button"
                onClick={() => setTheme(option.id)}
                aria-pressed={theme === option.id}
                title={`${option.label} theme`}
                className={cn(
                  "flex h-7 flex-1 items-center justify-center gap-1.5 rounded-md text-[11.5px] font-medium transition-colors",
                  theme === option.id
                    ? "bg-surface text-ink shadow-sm"
                    : "text-ink-3 hover:text-ink",
                )}
              >
                {option.icon}
                <span className="hidden xl:inline">{option.label}</span>
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={onOpenShortcuts}
            className="mt-2 flex h-8 w-full items-center gap-2 rounded-lg px-2.5 text-[12.5px] text-ink-2 transition-colors hover:bg-surface-2 hover:text-ink"
          >
            <Keyboard size={14} />
            <span className="flex-1 text-left">Keyboard shortcuts</span>
            <Kbd>?</Kbd>
          </button>

          <button
            type="button"
            onClick={onDeleteAccount}
            className="flex h-8 w-full items-center gap-2 rounded-lg px-2.5 text-[12.5px] text-ink-3 transition-colors hover:bg-danger-soft hover:text-danger"
          >
            <Trash2 size={14} />
            <span className="flex-1 text-left">Delete account…</span>
          </button>

          <div className="mt-2 flex items-center gap-2.5 rounded-xl border border-line bg-surface px-2.5 py-2">
            <span className="flex h-8 w-8 flex-none items-center justify-center rounded-lg bg-accent-soft text-[11px] font-semibold text-accent">
              {initials(user.name)}
            </span>
            <div className="min-w-0 flex-1">
              <p className="truncate text-[12.5px] leading-tight font-medium text-ink">
                {user.name}
              </p>
              <p className="mt-0.5 truncate text-[10.5px] leading-tight text-ink-3">{user.email}</p>
            </div>
            <button
              type="button"
              onClick={onLogout}
              title="Log out"
              aria-label="Log out"
              className="inline-flex h-7 w-7 flex-none items-center justify-center rounded-lg text-ink-3 transition-colors hover:bg-danger-soft hover:text-danger"
            >
              <LogOut size={14} />
            </button>
          </div>
          <p className="mt-1.5 px-1 text-center text-[10px] text-ink-3/80">{mod}K for commands</p>
        </div>
      </div>
    </aside>
  );
}
