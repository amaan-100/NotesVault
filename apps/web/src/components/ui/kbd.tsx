"use client";

import { useEffect, useState } from "react";
import { cn } from "@/lib/utils";

export function useModKey(): string {
  const [mod, setMod] = useState("Ctrl");
  useEffect(() => {
    const platform = navigator.platform || navigator.userAgent;
    if (/Mac|iPhone|iPad/.test(platform)) setMod("⌘");
  }, []);
  return mod;
}

export function Kbd({ children, className }: { children: React.ReactNode; className?: string }) {
  return (
    <kbd
      className={cn(
        "inline-flex h-[22px] min-w-[22px] items-center justify-center rounded-md border border-line bg-surface px-1.5 font-sans text-[10.5px] font-medium text-ink-2",
        className,
      )}
    >
      {children}
    </kbd>
  );
}
