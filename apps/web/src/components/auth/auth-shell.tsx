import Link from "next/link";
import { DrawingPreview } from "@/components/ui/drawing-preview";
import { Logo } from "@/components/ui/logo";
import { TagPill } from "@/components/ui/tag-pill";
import { makeHeroSketch } from "@/lib/demo-sketch";

const SKETCH = makeHeroSketch();

export function AuthShell({
  children,
  footer,
}: {
  children: React.ReactNode;
  footer?: React.ReactNode;
}) {
  return (
    <div className="paper-scope min-h-svh lg:grid lg:grid-cols-12">
      <aside className="band-ink relative hidden min-h-svh flex-col justify-between overflow-hidden p-12 lg:col-span-5 lg:flex xl:p-14">
        <div className="flex items-center justify-between">
          <Logo href="/" />
          <Link
            href="/"
            className="text-[13px] font-medium text-ink-3 transition-colors hover:text-ink"
          >
            Back to site
          </Link>
        </div>

        <div className="my-10">
          <p className="max-w-[15ch] font-display text-[clamp(40px,4vw,58px)] leading-[1.02] font-medium tracking-[-0.03em] text-ink">
            Keep the good <em className="italic text-accent">ideas.</em>
          </p>
          <p className="mt-6 max-w-[34ch] text-[15.5px] leading-relaxed text-ink-2">
            Write, draw and search one notebook that saves as you go. Free to use, and every note
            exports as Markdown.
          </p>

          <div className="mt-10 max-w-[360px] rounded-xl border border-line bg-surface p-4 shadow-[var(--shadow-soft)]">
            <div className="flex items-center justify-between text-[10.5px] text-ink-3">
              <span>Field notes — Monsoon ride</span>
              <span>Saved</span>
            </div>
            <div className="mt-2 flex flex-wrap gap-1.5">
              <TagPill tag="Journal" />
              <TagPill tag="Travel" />
            </div>
            <DrawingPreview
              drawing={SKETCH}
              className="mt-2 h-[132px] w-full rounded-md bg-canvas"
              label="A sketchy hand-drawn bicycle in the rain, with pencil spokes, a rain cloud and a puddle"
            />
          </div>
        </div>

        <ul className="space-y-2 text-[13.5px] text-ink-2">
          <li>Autosave with conflict handling</li>
          <li>Rich text, checklists and drawings</li>
          <li>Markdown import and export</li>
          <li>No analytics and no ads</li>
        </ul>
      </aside>

      <main className="flex min-h-svh flex-col lg:col-span-7">
        <div className="flex items-center justify-between px-6 py-6 lg:hidden">
          <Logo href="/" />
          <Link
            href="/"
            className="text-[13px] font-medium text-ink-3 transition-colors hover:text-ink"
          >
            Back to site
          </Link>
        </div>
        <div className="flex flex-1 items-center justify-center px-6 py-10 sm:px-10 lg:py-16">
          <div className="w-full max-w-[420px]">{children}</div>
        </div>
        {footer && (
          <div className="border-t border-line px-6 py-5 text-center text-[12.5px] text-ink-3">
            {footer}
          </div>
        )}
      </main>
    </div>
  );
}
