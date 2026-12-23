"use client";

import { Menu, X } from "lucide-react";
import Link from "next/link";
import { useEffect, useState } from "react";
import { Button, buttonStyles } from "@/components/ui/button";
import { Logo } from "@/components/ui/logo";
import { hasSignedInHint } from "@/lib/session-hint";

const LINKS = [
  { href: "/#write", label: "Write" },
  { href: "/#draw", label: "Draw" },
  { href: "/#find", label: "Find" },
  { href: "/about", label: "About" },
  { href: "/changelog", label: "Changelog" },
];

export function MarketingNav() {
  const [open, setOpen] = useState(false);
  const [signedIn, setSignedIn] = useState(false);

  useEffect(() => {
    setSignedIn(hasSignedInHint());
  }, []);

  useEffect(() => {
    if (!open) return;
    const previous = document.body.style.overflow;
    document.body.style.overflow = "hidden";
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setOpen(false);
    };
    window.addEventListener("keydown", onKey);
    return () => {
      document.body.style.overflow = previous;
      window.removeEventListener("keydown", onKey);
    };
  }, [open]);

  const ctaHref = signedIn ? "/app" : "/register";

  return (
    <header className="fixed inset-x-0 top-0 z-40 bg-bg/85 backdrop-blur-md">
      <div className="wrap flex h-[72px] items-center justify-between gap-6">
        <Logo href="/" />

        <nav aria-label="Primary" className="hidden items-center gap-8 lg:flex">
          {LINKS.map((link) => (
            <Link
              key={link.href}
              href={link.href}
              className="relative text-[14.5px] font-medium text-ink-2 transition-colors hover:text-ink after:absolute after:-bottom-1 after:left-0 after:h-px after:w-0 after:bg-ink after:transition-[width] after:duration-200 hover:after:w-full"
            >
              {link.label}
            </Link>
          ))}
        </nav>

        <div className="hidden items-center gap-5 lg:flex">
          {signedIn ? (
            <Link
              href="/app"
              className="text-[14.5px] font-medium text-ink-2 transition-colors hover:text-ink"
            >
              Open workspace
            </Link>
          ) : (
            <Link
              href="/login"
              className="text-[14.5px] font-medium text-ink-2 transition-colors hover:text-ink"
            >
              Log in
            </Link>
          )}
          <Link href={ctaHref} className={buttonStyles("primary", "md")}>
            Start a notebook
          </Link>
        </div>

        <button
          type="button"
          className="inline-flex h-11 w-11 items-center justify-center rounded-lg text-ink transition-colors hover:bg-surface-2 lg:hidden"
          aria-label={open ? "Close menu" : "Open menu"}
          aria-expanded={open}
          aria-controls="mobile-menu"
          onClick={() => setOpen((v) => !v)}
        >
          {open ? <X size={22} strokeWidth={1.8} /> : <Menu size={22} strokeWidth={1.8} />}
        </button>
      </div>

      {open && (
        <div
          id="mobile-menu"
          className="nv-fade fixed inset-0 top-0 z-50 flex h-svh flex-col bg-bg lg:hidden"
        >
          <div className="wrap flex h-[72px] flex-none items-center justify-between">
            <Logo href="/" />
            <button
              type="button"
              className="inline-flex h-11 w-11 items-center justify-center rounded-lg text-ink transition-colors hover:bg-surface-2"
              aria-label="Close menu"
              onClick={() => setOpen(false)}
            >
              <X size={22} strokeWidth={1.8} />
            </button>
          </div>
          <nav aria-label="Mobile" className="wrap flex flex-1 flex-col justify-center gap-1 py-8">
            {LINKS.map((link, i) => (
              <Link
                key={link.href}
                href={link.href}
                onClick={() => setOpen(false)}
                className="nv-enter border-b border-line/70 py-4 font-display text-[34px] leading-tight font-medium tracking-[-0.02em] text-ink"
                style={{ animationDelay: `${i * 50}ms` }}
              >
                {link.label}
              </Link>
            ))}
          </nav>
          <div className="wrap flex flex-none flex-col gap-3 pb-10">
            <Link
              href={ctaHref}
              onClick={() => setOpen(false)}
              className={buttonStyles("primary", "lg", "w-full")}
            >
              Start a notebook
            </Link>
            {!signedIn && (
              <Link
                href="/login"
                onClick={() => setOpen(false)}
                className={buttonStyles("secondary", "lg", "w-full")}
              >
                Log in
              </Link>
            )}
            {signedIn && (
              <Link
                href="/app"
                onClick={() => setOpen(false)}
                className={buttonStyles("secondary", "lg", "w-full")}
              >
                Open workspace
              </Link>
            )}
          </div>
        </div>
      )}
    </header>
  );
}

export function NavSpacer() {
  return <div className="h-[72px]" aria-hidden />;
}

export { Button };
