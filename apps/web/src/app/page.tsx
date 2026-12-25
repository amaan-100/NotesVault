import { ArrowDown, Check } from "lucide-react";
import type { Metadata } from "next";
import Link from "next/link";
import { ClosingFooter } from "@/components/site/closing-footer";
import { DrawDemo } from "@/components/site/draw-demo";
import {
  AutosaveMock,
  EditorMock,
  FindMock,
  PaletteMock,
  PortableMock,
  WorkspaceHeroMock,
} from "@/components/site/landing-mocks";
import { MarketingNav } from "@/components/site/marketing-nav";
import { buttonStyles } from "@/components/ui/button";

export const metadata: Metadata = {
  title: "NotesVault — A notes app for writing and drawing",
  description:
    "Write rich text, sketch with pen or marker, and autosave to a private notebook that searches every word. Free to use.",
};

const HERO_FACTS = ["Free to use", "Autosaves as you type", "Markdown import & export"];

function FeatureList({ items }: { items: string[] }) {
  return (
    <ul className="mt-8 space-y-3">
      {items.map((item) => (
        <li key={item} className="flex items-start gap-3 text-[14.5px] leading-snug text-ink-2">
          <span className="mt-px flex h-5 w-5 flex-none items-center justify-center rounded-full border border-line bg-surface text-accent">
            <Check size={11} strokeWidth={2.6} />
          </span>
          <span>{item}</span>
        </li>
      ))}
    </ul>
  );
}

function SectionCopy({
  id,
  title,
  body,
  items,
}: {
  id: string;
  title: React.ReactNode;
  body: string;
  items: string[];
}) {
  return (
    <div className="lg:col-span-5">
      <h2
        id={`${id}-title`}
        className="max-w-[13ch] font-display text-[clamp(36px,3.7vw,54px)] leading-[1.02] font-medium tracking-[-0.028em] text-ink"
      >
        {title}
      </h2>
      <p className="mt-6 max-w-[44ch] text-[17px] leading-[1.7] text-ink-2">{body}</p>
      <FeatureList items={items} />
    </div>
  );
}

export default function LandingPage() {
  return (
    <div className="paper-scope min-h-screen">
      <MarketingNav />
      <main>
        {/* ── Hero ─────────────────────────────────────────────────────── */}
        <section className="flex min-h-svh items-center pt-[116px] pb-16">
          <div className="wrap grid grid-cols-1 items-center gap-x-6 gap-y-12 lg:grid-cols-12">
            <div className="nv-enter lg:col-span-6">
              <p className="mb-7 inline-flex items-center gap-2 rounded-full border border-line bg-surface px-3.5 py-1.5 text-[12.5px] font-medium text-ink-2">
                <span className="h-1.5 w-1.5 rounded-full bg-ok" aria-hidden />
                Free to use · No card needed
              </p>
              <h1 className="max-w-[12ch] font-display text-[clamp(48px,6.2vw,88px)] leading-[0.95] font-medium tracking-[-0.038em] text-ink">
                A notes app for writing and <em className="italic text-accent">drawing.</em>
              </h1>
              <p className="mt-7 max-w-[46ch] text-[18px] leading-[1.65] text-ink-2">
                Write rich text, sketch with pen or marker, and let every edit save on its own.
                Search every word from one private notebook.
              </p>
              <div className="mt-9 flex flex-col gap-3 sm:flex-row sm:flex-wrap sm:items-center sm:gap-4">
                <Link
                  href="/register"
                  className={buttonStyles("primary", "lg", "w-full justify-center sm:w-auto")}
                >
                  Start a notebook
                </Link>
                <Link
                  href="#write"
                  className={buttonStyles("secondary", "lg", "w-full justify-center sm:w-auto")}
                >
                  See how it works <ArrowDown size={15} />
                </Link>
              </div>
              <ul className="mt-9 flex flex-wrap gap-x-6 gap-y-2 text-[13.5px] text-ink-2">
                {HERO_FACTS.map((fact) => (
                  <li key={fact} className="inline-flex items-center gap-1.5">
                    <Check size={13} className="text-ok" strokeWidth={2.4} />
                    {fact}
                  </li>
                ))}
              </ul>
            </div>

            <div className="nv-enter nv-enter-d2 lg:col-span-6">
              <WorkspaceHeroMock />
            </div>
          </div>
        </section>

        {/* ── Write ────────────────────────────────────────────────────── */}
        <section
          id="write"
          aria-labelledby="write-title"
          className="flex min-h-svh items-center py-24"
        >
          <div className="wrap grid grid-cols-1 gap-x-6 gap-y-12 lg:grid-cols-12">
            <SectionCopy
              id="write"
              title={<>Write with headings, lists and checklists</>}
              body="Format notes while you type. Headings, bold and italic, links, quotes, bullet lists and checklists are one keystroke away, and the toolbar stays out of your text."
              items={[
                "Bold, italic, underline, strikethrough and code",
                "Headings, quotes, bullet and numbered lists",
                "Checklists you can tick off in place",
              ]}
            />
            <div className="lg:col-span-6 lg:col-start-7">
              <EditorMock />
            </div>
          </div>
        </section>

        {/* ── Draw ─────────────────────────────────────────────────────── */}
        <section
          id="draw"
          aria-labelledby="draw-title"
          className="flex min-h-svh items-center bg-surface py-24"
        >
          <div className="wrap grid grid-cols-1 gap-x-6 gap-y-12 lg:grid-cols-12">
            <SectionCopy
              id="draw"
              title={<>Sketch with pen, pencil and marker</>}
              body="Switch to Draw mode and sketch inside the note. Four tools, ten inks and a pressure-sensitive pen keep drawings as editable vector strokes."
              items={[
                "Pen, pencil, marker and eraser",
                "Ten inks plus a custom colour picker",
                "Undo, redo and clear in one tap",
              ]}
            />
            <div className="lg:col-span-6 lg:col-start-7">
              <DrawDemo />
            </div>
          </div>
        </section>

        {/* ── Find ─────────────────────────────────────────────────────── */}
        <section
          id="find"
          aria-labelledby="find-title"
          className="flex min-h-svh items-center py-24"
        >
          <div className="wrap grid grid-cols-1 gap-x-6 gap-y-12 lg:grid-cols-12">
            <SectionCopy
              id="find"
              title={<>Find any note by word or tag</>}
              body="Search titles, body text and tags from a single field. Filter by tag, pin the notes you use every day and let Trash hold deleted notes for 30 days."
              items={[
                "Full-text search across every word",
                "Tag filters with live counts",
                "Pinned notes and a 30-day Trash",
              ]}
            />
            <div className="lg:col-span-6 lg:col-start-7">
              <FindMock />
            </div>
          </div>
        </section>

        {/* ── Autosave (ink band) ──────────────────────────────────────── */}
        <section
          id="autosave"
          aria-labelledby="autosave-title"
          className="band-ink flex min-h-svh items-center py-24"
        >
          <div className="wrap grid grid-cols-1 gap-x-6 gap-y-12 lg:grid-cols-12">
            <SectionCopy
              id="autosave"
              title={<>Autosave keeps every edit</>}
              body="Changes save a moment after you stop typing, with a status you can trust. If the same note changes in another tab, NotesVault shows both versions so you decide which one to keep."
              items={[
                "Saving, saved and retry states",
                "Conflict banner with both versions",
                "Local draft backup when the network drops",
              ]}
            />
            <div className="lg:col-span-6 lg:col-start-7">
              <AutosaveMock />
            </div>
          </div>
        </section>

        {/* ── Commands ─────────────────────────────────────────────────── */}
        <section
          id="commands"
          aria-labelledby="commands-title"
          className="flex min-h-svh items-center py-24"
        >
          <div className="wrap grid grid-cols-1 gap-x-6 gap-y-12 lg:grid-cols-12">
            <SectionCopy
              id="commands"
              title={<>Run every action from the keyboard</>}
              body="Open the command palette with ⌘K or Ctrl K to search notes, create one, switch views or export Markdown. Every control also has a labelled button for pointer and screen-reader use."
              items={[
                "Search and run actions from one field",
                "Shortcuts for notes, save and drawing",
                "A shortcut sheet on the ? key",
              ]}
            />
            <div className="lg:col-span-6 lg:col-start-7">
              <PaletteMock />
            </div>
          </div>
        </section>

        {/* ── Markdown ─────────────────────────────────────────────────── */}
        <section
          id="markdown"
          aria-labelledby="markdown-title"
          className="flex min-h-svh items-center bg-surface py-24"
        >
          <div className="wrap grid grid-cols-1 gap-x-6 gap-y-12 lg:grid-cols-12">
            <SectionCopy
              id="markdown"
              title={<>Import and export Markdown</>}
              body="Import existing .md files and keep headings and checklists intact. Export a note as Markdown or download your whole notebook — notes and drawings — as a zip, then pick a light, dark or system theme."
              items={[
                "Markdown import with checklists",
                "Single-note or full-notebook export",
                "Light, dark and system themes",
              ]}
            />
            <div className="lg:col-span-6 lg:col-start-7">
              <PortableMock />
            </div>
          </div>
        </section>
      </main>

      <ClosingFooter />
    </div>
  );
}
