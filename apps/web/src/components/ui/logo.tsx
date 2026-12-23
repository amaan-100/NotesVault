import Link from "next/link";
import { cn } from "@/lib/utils";

export function LogoMark({ className }: { className?: string }) {
  return (
    <span
      aria-hidden
      className={cn(
        "inline-flex h-8 w-8 flex-none items-center justify-center rounded-[9px] bg-accent text-accent-fg",
        className,
      )}
    >
      <svg viewBox="0 0 24 24" fill="none" className="h-[19px] w-[19px]" aria-hidden>
        <path
          d="M6.5 4.5h7.2L17.5 8.3v11.2h-11z"
          stroke="currentColor"
          strokeWidth="1.7"
          strokeLinejoin="round"
        />
        <path
          d="M13.4 4.7v3.8h3.9"
          stroke="currentColor"
          strokeWidth="1.7"
          strokeLinejoin="round"
        />
        <path
          d="M9.4 12.4h5.6M9.4 15.6h3.8"
          stroke="currentColor"
          strokeWidth="1.7"
          strokeLinecap="round"
        />
      </svg>
    </span>
  );
}

export function Logo({
  href = "/",
  className,
  wordmarkClassName,
}: {
  href?: string;
  className?: string;
  wordmarkClassName?: string;
}) {
  return (
    <Link
      href={href}
      className={cn("inline-flex items-center gap-2.5 rounded-lg", className)}
      aria-label="NotesVault home"
    >
      <LogoMark />
      <span
        className={cn(
          "font-display text-[22px] leading-none font-medium tracking-[-0.02em] text-ink",
          wordmarkClassName,
        )}
      >
        NotesVault
      </span>
    </Link>
  );
}
