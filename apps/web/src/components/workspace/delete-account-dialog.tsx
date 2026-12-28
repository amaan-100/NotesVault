"use client";

import { ACCOUNT_DELETION_GRACE_LABEL, type AccountDeletionDTO } from "@notesvault/shared";
import { AlertTriangle, Check, Download, LoaderCircle } from "lucide-react";
import { useEffect, useId, useRef, useState } from "react";
import { buttonStyles } from "@/components/ui/button";
import { formatFullDate } from "@/lib/utils";

interface DeleteAccountDialogProps {
  open: boolean;
  deletion: AccountDeletionDTO | null;
  exporting: boolean;
  onClose: () => void;
  onDownloadAll: () => Promise<void>;
  onSchedule: () => Promise<void>;
  onCancelDeletion: () => Promise<void>;
}

export function DeleteAccountDialog({
  open,
  deletion,
  exporting,
  onClose,
  onDownloadAll,
  onSchedule,
  onCancelDeletion,
}: DeleteAccountDialogProps) {
  const titleId = useId();
  const confirmId = useId();
  const inputRef = useRef<HTMLInputElement | null>(null);
  const [confirmText, setConfirmText] = useState("");
  const [step, setStep] = useState<"form" | "askBackup">("form");
  const [downloaded, setDownloaded] = useState(false);
  const [downloading, setDownloading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  useEffect(() => {
    if (!open) return;
    setConfirmText("");
    setStep("form");
    setDownloaded(false);
    setError("");
    setBusy(false);
    setDownloading(false);
    const timer = window.setTimeout(() => inputRef.current?.focus(), 30);
    return () => window.clearTimeout(timer);
  }, [open]);

  useEffect(() => {
    if (!open) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !busy && !downloading) onClose();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, busy, downloading, onClose]);

  if (!open) return null;

  const confirmReady = confirmText.trim() === "DELETE";

  async function download() {
    setError("");
    setDownloading(true);
    try {
      await onDownloadAll();
      setDownloaded(true);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Couldn't prepare the download.");
    } finally {
      setDownloading(false);
    }
  }

  async function schedule() {
    setError("");
    setBusy(true);
    try {
      await onSchedule();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Couldn't schedule deletion.");
    } finally {
      setBusy(false);
    }
  }

  async function cancelScheduledDeletion() {
    setError("");
    setBusy(true);
    try {
      await onCancelDeletion();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Couldn't cancel deletion.");
    } finally {
      setBusy(false);
    }
  }

  const downloadButtonLabel = downloading
    ? "Preparing zip…"
    : downloaded
      ? "Backup downloaded — download again"
      : "Download notes & drawings (.zip)";

  return (
    <div
      className="nv-fade fixed inset-0 z-[110] flex items-center justify-center bg-[var(--overlay)] p-4 backdrop-blur-[2px]"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget && !busy && !downloading) onClose();
      }}
    >
      <div
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        className="nv-pop nv-scroll max-h-[calc(100svh-2rem)] w-full max-w-[480px] overflow-y-auto rounded-2xl border border-line bg-surface p-6 shadow-[var(--shadow-float)]"
      >
        {deletion ? (
          <div>
            <div className="flex items-start gap-3">
              <span className="mt-0.5 flex h-9 w-9 flex-none items-center justify-center rounded-xl bg-warn-soft text-warn">
                <AlertTriangle size={17} />
              </span>
              <div>
                <h2
                  id={titleId}
                  className="font-display text-[25px] leading-tight font-medium tracking-[-0.02em] text-ink"
                >
                  Deletion is scheduled
                </h2>
                <p className="mt-1.5 text-[13.5px] leading-relaxed text-ink-2">
                  Your account, notes, drawings and sign-in will be permanently deleted on{" "}
                  <strong className="font-medium text-ink">
                    {formatFullDate(deletion.executeAfter)}
                  </strong>
                  . Until then you can keep using NotesVault, download a copy, or cancel the
                  deletion. After that it cannot be undone.
                </p>
              </div>
            </div>

            <div className="mt-5 rounded-xl border border-line bg-bg/60 p-3.5">
              <p className="text-[12.5px] font-medium text-ink">Download a copy</p>
              <p className="mt-0.5 text-[12px] leading-relaxed text-ink-2">
                Every note as Markdown, plus every drawing as a PNG and JSON file.
              </p>
              <button
                type="button"
                onClick={() => void download()}
                disabled={downloading || busy || exporting}
                className={buttonStyles("secondary", "sm", "mt-3 gap-2")}
              >
                {downloading || exporting ? (
                  <LoaderCircle size={14} className="nv-spin" />
                ) : downloaded ? (
                  <Check size={14} className="text-ok" />
                ) : (
                  <Download size={14} />
                )}
                {downloadButtonLabel}
              </button>
              {downloaded && (
                <p className="mt-2 text-[12px] text-ok">
                  Your backup was saved to your Downloads folder.
                </p>
              )}
            </div>

            {error && (
              <p
                role="alert"
                className="mt-3 rounded-lg border border-danger/25 bg-danger-soft px-3 py-2 text-[12.5px] text-danger"
              >
                {error}
              </p>
            )}

            <div className="mt-6 flex flex-wrap justify-end gap-2.5">
              <button
                type="button"
                className={buttonStyles("secondary", "sm")}
                onClick={onClose}
                disabled={busy || downloading}
              >
                Close
              </button>
              <button
                type="button"
                className={buttonStyles("primary", "sm")}
                onClick={() => void cancelScheduledDeletion()}
                disabled={busy || downloading}
              >
                {busy && <LoaderCircle size={14} className="nv-spin" />}
                Keep my account
              </button>
            </div>
          </div>
        ) : (
          <div>
            <h2
              id={titleId}
              className="font-display text-[25px] leading-tight font-medium tracking-[-0.02em] text-ink"
            >
              Delete your account and data?
            </h2>
            <p className="mt-2.5 text-[13.5px] leading-relaxed text-ink-2">
              All of your notes, drawings and tags — and the account itself — will be permanently
              deleted {ACCOUNT_DELETION_GRACE_LABEL} after you confirm. You can cancel any time
              before then by coming back to this dialog or signing in; after{" "}
              {ACCOUNT_DELETION_GRACE_LABEL} it cannot be undone.
            </p>

            <div className="mt-4 rounded-xl border border-line bg-bg/60 p-3.5">
              <p className="text-[12.5px] font-medium text-ink">Want a copy first?</p>
              <p className="mt-0.5 text-[12px] leading-relaxed text-ink-2">
                Download every note as Markdown, plus every drawing as a PNG and JSON file.
              </p>
              <button
                type="button"
                onClick={() => void download()}
                disabled={downloading || busy || exporting}
                className={buttonStyles("secondary", "sm", "mt-3 gap-2")}
              >
                {downloading || exporting ? (
                  <LoaderCircle size={14} className="nv-spin" />
                ) : downloaded ? (
                  <Check size={14} className="text-ok" />
                ) : (
                  <Download size={14} />
                )}
                {downloadButtonLabel}
              </button>
              {downloaded && (
                <p className="mt-2 text-[12px] text-ok">
                  Your backup was saved to your Downloads folder.
                </p>
              )}
            </div>

            {step === "form" ? (
              <>
                <label
                  htmlFor={confirmId}
                  className="mt-5 block text-[12.5px] font-medium text-ink"
                >
                  Type DELETE to confirm
                </label>
                <input
                  id={confirmId}
                  ref={inputRef}
                  value={confirmText}
                  onChange={(event) => setConfirmText(event.target.value)}
                  autoComplete="off"
                  spellCheck={false}
                  placeholder="DELETE"
                  className="mt-1.5 h-10 w-full rounded-lg border border-line bg-surface px-3 text-[14px] text-ink outline-none transition-[border-color,box-shadow] placeholder:text-ink-3/50 focus:border-accent focus:ring-[3px] focus:ring-accent/15"
                />
                {error && (
                  <p
                    role="alert"
                    className="mt-3 rounded-lg border border-danger/25 bg-danger-soft px-3 py-2 text-[12.5px] text-danger"
                  >
                    {error}
                  </p>
                )}
                <div className="mt-6 flex flex-wrap justify-end gap-2.5">
                  <button
                    type="button"
                    className={buttonStyles("secondary", "sm")}
                    onClick={onClose}
                    disabled={busy || downloading}
                  >
                    Cancel
                  </button>
                  <button
                    type="button"
                    className={buttonStyles("danger", "sm")}
                    disabled={!confirmReady || busy || downloading}
                    onClick={() => {
                      if (downloaded) {
                        void schedule();
                      } else {
                        setError("");
                        setStep("askBackup");
                      }
                    }}
                  >
                    {busy && <LoaderCircle size={14} className="nv-spin" />}
                    Delete in {ACCOUNT_DELETION_GRACE_LABEL}
                  </button>
                </div>
              </>
            ) : (
              <>
                <div className="mt-5 rounded-xl border border-warn/35 bg-warn-soft px-3.5 py-3">
                  <p className="text-[13px] font-medium text-ink">
                    {downloaded
                      ? "Backup downloaded. Ready when you are."
                      : "You haven't downloaded a copy yet."}
                  </p>
                  <p className="mt-1 text-[12.5px] leading-relaxed text-ink-2">
                    {downloaded
                      ? "You can now schedule deletion, or keep browsing — nothing is deleted until you confirm."
                      : `Would you like to download all your notes and drawings before scheduling deletion? You can also download them during the ${ACCOUNT_DELETION_GRACE_LABEL}.`}
                  </p>
                  <div className="mt-3 flex flex-wrap gap-2">
                    <button
                      type="button"
                      className={buttonStyles("secondary", "sm", "gap-2")}
                      onClick={() => void download()}
                      disabled={downloading || busy || exporting}
                    >
                      {downloading || exporting ? (
                        <LoaderCircle size={14} className="nv-spin" />
                      ) : (
                        <Download size={14} />
                      )}
                      {downloaded ? "Download again" : "Download notes & drawings"}
                    </button>
                    <button
                      type="button"
                      className={buttonStyles("danger", "sm")}
                      onClick={() => void schedule()}
                      disabled={busy || downloading}
                    >
                      {busy && <LoaderCircle size={14} className="nv-spin" />}
                      {downloaded
                        ? `Delete in ${ACCOUNT_DELETION_GRACE_LABEL}`
                        : "Continue without a backup"}
                    </button>
                  </div>
                </div>
                {error && (
                  <p
                    role="alert"
                    className="mt-3 rounded-lg border border-danger/25 bg-danger-soft px-3 py-2 text-[12.5px] text-danger"
                  >
                    {error}
                  </p>
                )}
                <div className="mt-5 flex justify-end">
                  <button
                    type="button"
                    className={buttonStyles("secondary", "sm")}
                    onClick={() => {
                      setStep("form");
                      setError("");
                    }}
                    disabled={busy || downloading}
                  >
                    Back
                  </button>
                </div>
              </>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
