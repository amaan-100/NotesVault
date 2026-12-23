"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { FooterLinks, LegalRow } from "@/components/site/marketing-footer";
import { buttonStyles } from "@/components/ui/button";
import { hasSignedInHint } from "@/lib/session-hint";

export function ClosingFooter() {
  const [signedIn, setSignedIn] = useState(false);
  useEffect(() => {
    setSignedIn(hasSignedInHint());
  }, []);
  const ctaHref = signedIn ? "/app" : "/register";

  return (
    <footer className="band-ink relative overflow-hidden">
      <div className="wrap flex min-h-svh flex-col justify-between pt-24 pb-2 md:pt-28">
        <div>
          <div className="grid grid-cols-1 gap-x-6 gap-y-10 lg:grid-cols-12">
            <div className="lg:col-span-7">
              <h2 className="max-w-[620px] font-display text-[clamp(44px,6.4vw,92px)] leading-[0.98] font-medium tracking-[-0.03em] text-ink">
                Start with a <em className="italic text-accent">blank page.</em>
              </h2>
            </div>
            <div className="flex flex-col items-start gap-5 lg:col-span-5 lg:col-start-8 lg:pt-3">
              <p className="max-w-[380px] text-[17px] leading-relaxed text-ink-2">
                Create a notebook in under a minute. Write, draw and search your notes from any
                browser. Free to use, and your notes export as Markdown whenever you want them.
              </p>
              <div className="flex flex-wrap items-center gap-4">
                <Link href={ctaHref} className={buttonStyles("primary", "lg")}>
                  Start a notebook
                </Link>
                <Link
                  href="/login"
                  className="text-[14.5px] font-medium text-ink-2 underline-offset-4 transition-colors hover:text-ink hover:underline"
                >
                  Log in instead
                </Link>
              </div>
            </div>
          </div>

          <div className="mt-14 border-t border-line pt-10 md:mt-20">
            <FooterLinks />
          </div>
        </div>

        <div className="mt-12">
          <div className="border-t border-line pt-5">
            <LegalRow />
          </div>
          <p
            aria-hidden
            className="pointer-events-none mt-4 -mb-[0.14em] select-none font-display text-[clamp(64px,14.5vw,200px)] leading-[0.82] font-medium tracking-[-0.045em] text-ink/12"
          >
            NotesVault
          </p>
        </div>
      </div>
    </footer>
  );
}
