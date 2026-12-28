"use client";

import { X } from "lucide-react";
import { useEffect } from "react";
import { Kbd, useModKey } from "@/components/ui/kbd";

const GROUPS = [
  {
    title: "General",
    items: [
      { label: "New note", keys: ["N"] },
      { label: "Search notes", keys: ["/"] },
      { label: "Command palette", keys: ["MOD", "K"] },
      { label: "Save now", keys: ["MOD", "S"] },
      { label: "Expand or exit the note", keys: ["MOD", "⇧", "E"] },
      { label: "Keyboard shortcuts", keys: ["?"] },
      { label: "Close a dialog, or exit expanded note", keys: ["Esc"] },
    ],
  },
  {
    title: "Text editor",
    items: [
      { label: "Bold", keys: ["MOD", "B"] },
      { label: "Italic", keys: ["MOD", "I"] },
      { label: "Underline", keys: ["MOD", "U"] },
      { label: "Strikethrough", keys: ["MOD", "⇧", "S"] },
      { label: "Undo", keys: ["MOD", "Z"] },
      { label: "Redo", keys: ["MOD", "⇧", "Z"] },
    ],
  },
  {
    title: "Draw mode",
    items: [
      { label: "Snap a shape (hold still at the end of a stroke)", keys: ["Hold"] },
      { label: "Undo stroke", keys: ["MOD", "Z"] },
      { label: "Redo stroke", keys: ["MOD", "⇧", "Z"] },
    ],
  },
];

export function ShortcutsDialog({ open, onClose }: { open: boolean; onClose: () => void }) {
  const mod = useModKey();

  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onClose]);

  if (!open) return null;

  return (
    <div
      className="nv-fade fixed inset-0 z-[110] flex items-center justify-center bg-[var(--overlay)] p-4 backdrop-blur-[2px]"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby="shortcuts-title"
        className="nv-pop nv-scroll max-h-[86svh] w-full max-w-[560px] overflow-y-auto rounded-2xl border border-line bg-surface p-6 shadow-[var(--shadow-float)]"
      >
        <div className="flex items-start justify-between gap-4">
          <div>
            <h2
              id="shortcuts-title"
              className="font-display text-[26px] leading-tight font-medium tracking-[-0.02em] text-ink"
            >
              Keyboard shortcuts
            </h2>
            <p className="mt-1 text-[12.5px] text-ink-3">
              Shortcuts pause while you are typing in a field.
            </p>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close shortcuts"
            className="-mt-1 -mr-1 inline-flex h-8 w-8 flex-none items-center justify-center rounded-lg text-ink-3 transition-colors hover:bg-surface-2 hover:text-ink"
          >
            <X size={17} />
          </button>
        </div>

        <div className="mt-6 space-y-6">
          {GROUPS.map((group) => (
            <section key={group.title}>
              <h3 className="text-[11px] font-medium tracking-[0.09em] text-ink-3 uppercase">
                {group.title}
              </h3>
              <ul className="mt-2.5 divide-y divide-line/70">
                {group.items.map((item) => (
                  <li key={item.label} className="flex items-center justify-between gap-4 py-2">
                    <span className="text-[13.5px] text-ink-2">{item.label}</span>
                    <span className="flex flex-none items-center gap-1">
                      {item.keys.map((key) => (
                        <Kbd key={key}>{key === "MOD" ? mod : key}</Kbd>
                      ))}
                    </span>
                  </li>
                ))}
              </ul>
            </section>
          ))}
        </div>
      </div>
    </div>
  );
}
