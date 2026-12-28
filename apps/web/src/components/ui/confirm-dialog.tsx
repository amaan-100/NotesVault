"use client";

import { LoaderCircle } from "lucide-react";
import { useEffect, useId, useRef } from "react";
import { buttonStyles } from "@/components/ui/button";

export function ConfirmDialog({
  open,
  title,
  message,
  confirmLabel,
  cancelLabel = "Cancel",
  danger = false,
  busy = false,
  onConfirm,
  onCancel,
}: {
  open: boolean;
  title: string;
  message: string;
  confirmLabel: string;
  cancelLabel?: string;
  danger?: boolean;
  busy?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  const titleId = useId();
  const descId = useId();
  const cancelRef = useRef<HTMLButtonElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const focusTimer = window.setTimeout(() => cancelRef.current?.focus(), 20);
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape" && !busy) onCancel();
    };
    window.addEventListener("keydown", onKey);
    return () => {
      window.clearTimeout(focusTimer);
      window.removeEventListener("keydown", onKey);
    };
  }, [open, busy, onCancel]);

  if (!open) return null;

  return (
    <div
      className="nv-fade fixed inset-0 z-[110] flex items-center justify-center bg-[var(--overlay)] p-4 backdrop-blur-[2px]"
      onMouseDown={(e) => {
        if (e.target === e.currentTarget && !busy) onCancel();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={descId}
        className="nv-pop w-full max-w-[400px] rounded-2xl border border-line bg-surface p-6 shadow-[var(--shadow-float)]"
      >
        <h2
          id={titleId}
          className="font-display text-[24px] leading-tight font-medium tracking-[-0.02em] text-ink"
        >
          {title}
        </h2>
        <p id={descId} className="mt-2.5 text-[14px] leading-relaxed text-ink-2">
          {message}
        </p>
        <div className="mt-6 flex justify-end gap-2.5">
          <button
            type="button"
            className={buttonStyles("secondary", "sm")}
            onClick={onCancel}
            disabled={busy}
            ref={cancelRef}
          >
            {cancelLabel}
          </button>
          <button
            type="button"
            className={buttonStyles(danger ? "danger" : "primary", "sm")}
            onClick={onConfirm}
            disabled={busy}
          >
            {busy && <LoaderCircle size={14} className="nv-spin" />}
            {confirmLabel}
          </button>
        </div>
      </div>
    </div>
  );
}
