import Link from "next/link";
import { ClosingFooter } from "@/components/site/closing-footer";
import { MarketingNav } from "@/components/site/marketing-nav";
import { buttonStyles } from "@/components/ui/button";

export default function NotFound() {
  return (
    <div className="paper-scope flex min-h-svh flex-col">
      <MarketingNav />
      <main className="flex flex-1 items-center pt-[120px] pb-24">
        <div className="wrap grid grid-cols-1 gap-x-6 gap-y-10 lg:grid-cols-12">
          <div className="lg:col-span-8">
            <p className="text-[13px] font-medium text-ink-3">404</p>
            <h1 className="mt-4 max-w-[16ch] font-display text-[clamp(48px,6vw,84px)] leading-[0.98] font-medium tracking-[-0.035em] text-ink">
              This page is not in the notebook.
            </h1>
            <p className="mt-6 max-w-[44ch] text-[17px] leading-relaxed text-ink-2">
              The link may be old, or the page may have moved. Head back to the start, or open your
              notes if you are signed in.
            </p>
            <div className="mt-8 flex flex-wrap gap-4">
              <Link href="/" className={buttonStyles("primary", "lg")}>
                Go to the home page
              </Link>
              <Link href="/app" className={buttonStyles("secondary", "lg")}>
                Open workspace
              </Link>
            </div>
          </div>
        </div>
      </main>
      <ClosingFooter />
    </div>
  );
}
