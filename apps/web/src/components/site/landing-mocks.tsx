import {
  AlertTriangle,
  ArrowDown,
  ArrowRight,
  Bold,
  Check,
  CheckCircle2,
  ChevronDown,
  Code,
  Download,
  FileText,
  Heading2,
  Italic,
  Keyboard,
  Link2,
  List,
  ListOrdered,
  ListTodo,
  LoaderCircle,
  Monitor,
  Moon,
  PenLine,
  Pin,
  Plus,
  Quote,
  Redo2,
  Search,
  Sun,
  Tag,
  Trash2,
  Underline,
  Undo2,
  Upload,
} from "lucide-react";
import { DrawingPreview } from "@/components/ui/drawing-preview";
import { LogoMark } from "@/components/ui/logo";
import { TagPill } from "@/components/ui/tag-pill";
import { makeHeroSketch } from "@/lib/demo-sketch";

const HERO_SKETCH = makeHeroSketch();

function ToolbarIcon({ children, active }: { children: React.ReactNode; active?: boolean }) {
  return (
    <span
      className={`inline-flex h-7 w-7 items-center justify-center rounded-md ${
        active ? "bg-accent-soft text-accent" : "text-ink-3"
      }`}
    >
      {children}
    </span>
  );
}

export function WorkspaceHeroMock() {
  return (
    <div className="relative">
      <div className="overflow-hidden rounded-[18px] border border-line-2 bg-surface shadow-[var(--shadow-float)]">
        <div className="flex h-12 items-center justify-between border-b border-line bg-surface px-4">
          <div className="flex items-center gap-2">
            <LogoMark className="h-6 w-6 rounded-[7px] [&_svg]:h-[15px] [&_svg]:w-[15px]" />
            <span className="text-[12.5px] font-medium text-ink">NotesVault</span>
          </div>
          <div className="flex items-center gap-3 text-ink-3">
            <Sun size={14} />
            <span className="flex h-5 w-5 items-center justify-center rounded-md bg-accent text-[9px] font-semibold text-accent-fg">
              A
            </span>
          </div>
        </div>

        <div className="grid grid-cols-[50px_minmax(0,1fr)]">
          <div className="flex flex-col items-center gap-1 border-r border-line py-3">
            <span className="flex h-8 w-8 items-center justify-center rounded-lg bg-accent-soft text-accent">
              <FileText size={16} />
            </span>
            <span className="flex h-8 w-8 items-center justify-center rounded-lg text-ink-3">
              <Pin size={15} />
            </span>
            <span className="flex h-8 w-8 items-center justify-center rounded-lg text-ink-3">
              <Trash2 size={15} />
            </span>
            <span className="my-1 h-px w-5 bg-line" />
            <span className="flex h-8 w-8 items-center justify-center rounded-lg text-ink-3">
              <Tag size={15} />
            </span>
            <span className="mt-auto flex h-8 w-8 items-center justify-center rounded-lg text-ink-3">
              <Keyboard size={15} />
            </span>
          </div>

          <div className="min-w-0 p-5">
            <div className="flex items-center justify-between text-[10.5px] text-ink-3">
              <span className="inline-flex items-center gap-1.5">
                <Check size={12} className="text-ok" /> Saved just now
              </span>
              <span>version 14</span>
            </div>
            <h3 className="mt-3 font-display text-[clamp(24px,2.2vw,31px)] leading-[1.08] font-medium tracking-[-0.02em] text-ink">
              Field notes — Monsoon ride
            </h3>
            <div className="mt-2 flex flex-wrap items-center gap-1.5">
              <TagPill tag="Journal" />
              <TagPill tag="Travel" />
              <span className="text-[10.5px] text-ink-3">Edited 2m ago</span>
            </div>

            <div className="mt-3 flex items-center gap-0.5 border-y border-line py-1.5">
              <ToolbarIcon active>
                <Bold size={13} />
              </ToolbarIcon>
              <ToolbarIcon>
                <Italic size={13} />
              </ToolbarIcon>
              <ToolbarIcon>
                <Underline size={13} />
              </ToolbarIcon>
              <span className="mx-1 h-4 w-px bg-line" />
              <ToolbarIcon>
                <Heading2 size={13} />
              </ToolbarIcon>
              <ToolbarIcon>
                <List size={13} />
              </ToolbarIcon>
              <ToolbarIcon>
                <ListTodo size={13} />
              </ToolbarIcon>
              <ToolbarIcon>
                <Quote size={13} />
              </ToolbarIcon>
              <ToolbarIcon>
                <Link2 size={13} />
              </ToolbarIcon>
              <span className="mx-1 h-4 w-px bg-line" />
              <ToolbarIcon>
                <Undo2 size={13} />
              </ToolbarIcon>
              <ToolbarIcon>
                <Redo2 size={13} />
              </ToolbarIcon>
            </div>

            <div className="mt-3 text-[12.5px] leading-[1.65] text-ink">
              <h4 className="font-display text-[18px] leading-tight font-medium">What to pack</h4>
              <p className="mt-1.5 text-ink-2">
                Waterproofs, a dry bag for the camera, and the{" "}
                <strong className="font-medium text-ink">blue thermos</strong>.
              </p>
              <ul className="mt-2 space-y-1">
                <li className="flex items-center gap-2 text-ink-2">
                  <span className="flex h-3.5 w-3.5 flex-none items-center justify-center rounded-[3px] bg-accent text-accent-fg">
                    <Check size={9} strokeWidth={3} />
                  </span>
                  <span className="line-through decoration-line-2">Charge the headlight</span>
                </li>
                <li className="flex items-center gap-2 text-ink-2">
                  <span className="flex h-3.5 w-3.5 flex-none items-center justify-center rounded-[3px] bg-accent text-accent-fg">
                    <Check size={9} strokeWidth={3} />
                  </span>
                  <span className="line-through decoration-line-2">Pack the repair kit</span>
                </li>
                <li className="flex items-center gap-2 text-ink-2">
                  <span className="h-3.5 w-3.5 flex-none rounded-[3px] border border-line-2" />
                  <span>Fill the flask before six</span>
                </li>
              </ul>
              <blockquote className="mt-2 border-l-2 border-accent pl-3 font-display text-[13.5px] italic text-ink-2">
                Leave before six, beat the traffic.
              </blockquote>
            </div>

            <div className="mt-3 overflow-hidden rounded-lg border border-line bg-canvas p-1.5">
              <DrawingPreview
                drawing={HERO_SKETCH}
                className="h-[148px] w-full"
                label="A sketchy hand-drawn bicycle in the rain, with pencil spokes, a rain cloud and a puddle"
              />
            </div>
          </div>
        </div>
      </div>

      <div className="absolute -bottom-4 -left-6 hidden items-center gap-2.5 rounded-xl border border-line bg-surface px-3.5 py-2.5 shadow-[var(--shadow-soft)] lg:flex">
        <span className="flex h-7 w-7 items-center justify-center rounded-full bg-ok-soft text-ok">
          <Check size={14} strokeWidth={2.4} />
        </span>
        <div>
          <p className="text-[12px] font-medium leading-tight text-ink">All changes saved</p>
          <p className="text-[10.5px] leading-tight text-ink-3">just now</p>
        </div>
      </div>
    </div>
  );
}

export function EditorMock() {
  return (
    <div className="overflow-hidden rounded-[18px] border border-line-2 bg-surface shadow-[var(--shadow-soft)] transition-transform duration-200 hover:-translate-y-0.5 hover:shadow-[var(--shadow-float)]">
      <div className="flex items-center justify-between border-b border-line px-5 py-3">
        <div className="flex rounded-lg bg-surface-2 p-0.5">
          <span className="inline-flex items-center gap-1.5 rounded-md bg-surface px-2.5 py-1 text-[11px] font-medium text-ink shadow-sm">
            <PenLine size={12} /> Text
          </span>
          <span className="inline-flex items-center gap-1.5 rounded-md px-2.5 py-1 text-[11px] font-medium text-ink-3">
            <PenLine size={12} /> Draw
          </span>
        </div>
        <span className="inline-flex items-center gap-1.5 text-[10.5px] text-ink-3">
          <Check size={12} className="text-ok" /> Saved
        </span>
      </div>

      <div className="flex items-center gap-0.5 border-b border-line bg-surface-2/40 px-4 py-2">
        <ToolbarIcon active>
          <Bold size={13} />
        </ToolbarIcon>
        <ToolbarIcon>
          <Italic size={13} />
        </ToolbarIcon>
        <ToolbarIcon>
          <Underline size={13} />
        </ToolbarIcon>
        <span className="mx-1 h-4 w-px bg-line" />
        <ToolbarIcon>
          <Heading2 size={13} />
        </ToolbarIcon>
        <ToolbarIcon>
          <List size={13} />
        </ToolbarIcon>
        <ToolbarIcon>
          <ListOrdered size={13} />
        </ToolbarIcon>
        <ToolbarIcon>
          <ListTodo size={13} />
        </ToolbarIcon>
        <ToolbarIcon>
          <Quote size={13} />
        </ToolbarIcon>
        <ToolbarIcon>
          <Code size={13} />
        </ToolbarIcon>
      </div>

      <div className="px-7 py-6">
        <h3 className="font-display text-[clamp(26px,2.4vw,34px)] leading-[1.08] font-medium tracking-[-0.02em]">
          Reading notes — attention
        </h3>
        <div className="mt-2 flex flex-wrap items-center gap-1.5">
          <TagPill tag="Reading" />
          <TagPill tag="Ideas" />
        </div>

        <div className="mt-5 space-y-3 text-[13.5px] leading-[1.7] text-ink">
          <h4 className="font-display text-[21px] leading-tight font-medium">
            Three things worth keeping
          </h4>
          <p className="text-ink-2">
            The room you write in matters less than the <em>one thing</em> you sit down to write
            about. Everything else is{" "}
            <strong className="font-medium text-ink">notes for later</strong>.
          </p>
          <ul className="space-y-1.5">
            {[
              ["Write the first sentence before the plan", true],
              ["Keep a list of questions, not answers", true],
              ["Read a page twice before quoting it", false],
            ].map(([label, checked]) => (
              <li key={String(label)} className="flex items-center gap-2.5 text-ink-2">
                <span
                  className={`flex h-4 w-4 flex-none items-center justify-center rounded-[3px] ${
                    checked ? "bg-accent text-accent-fg" : "border border-line-2"
                  }`}
                >
                  {checked ? <Check size={10} strokeWidth={3} /> : null}
                </span>
                <span className={checked ? "line-through decoration-line-2" : ""}>{label}</span>
              </li>
            ))}
          </ul>
          <blockquote className="border-l-2 border-accent pl-3.5 font-display text-[15px] italic text-ink-2">
            A note is a promise to your future self.
          </blockquote>
          <p className="text-ink-2">
            Filed under{" "}
            <span className="rounded bg-surface-2 px-1 py-0.5 text-[12px]">#reading</span> and
            linked to <span className="text-accent underline underline-offset-2">attention.md</span>
            .
          </p>
        </div>
      </div>
    </div>
  );
}

export function FindMock() {
  const notes = [
    {
      title: "Weekly groceries",
      excerpt: "Oat milk, coffee beans, bread, tomatoes and the good olive oil.",
      tags: ["Personal", "Errands"],
      time: "Edited 18m ago",
      pinned: true,
    },
    {
      title: "Monsoon ride checklist",
      excerpt: "Waterproofs, dry bag, headlight, repair kit, flask.",
      tags: ["Journal", "Travel"],
      time: "Edited 2h ago",
      pinned: false,
    },
    {
      title: "Reading notes — attention",
      excerpt: "Write the first sentence before the plan; keep a list of questions.",
      tags: ["Reading"],
      time: "Edited yesterday",
      pinned: false,
    },
  ];

  return (
    <div className="overflow-hidden rounded-[18px] border border-line-2 bg-surface shadow-[var(--shadow-soft)] transition-transform duration-200 hover:-translate-y-0.5 hover:shadow-[var(--shadow-float)]">
      <div className="border-b border-line px-5 py-4">
        <div className="flex items-center justify-between">
          <h3 className="font-display text-[24px] leading-none font-medium tracking-[-0.02em]">
            All notes{" "}
            <span className="ml-1 align-middle text-[12px] font-sans font-medium text-ink-3">
              24
            </span>
          </h3>
          <span className="inline-flex items-center gap-1.5 rounded-md border border-line px-2 py-1 text-[11px] text-ink-2">
            Last edited <ChevronDown size={12} />
          </span>
        </div>
        <div className="mt-3 flex items-center gap-2 rounded-lg border border-line-2 bg-surface-2/50 px-3 py-2 text-[12.5px] text-ink">
          <Search size={14} className="text-ink-3" />
          <span className="flex-1">oat milk</span>
          <span className="rounded border border-line bg-surface px-1.5 py-0.5 text-[10px] text-ink-3">
            ⌘K
          </span>
        </div>
        <div className="mt-2.5 flex flex-wrap items-center gap-1.5">
          <span className="rounded-md bg-accent px-2 py-0.5 text-[10.5px] font-medium text-accent-fg">
            All
          </span>
          {["Personal", "Errands", "Journal", "Reading"].map((t) => (
            <span
              key={t}
              className="rounded-md border border-line px-2 py-0.5 text-[10.5px] text-ink-2"
            >
              {t}
            </span>
          ))}
        </div>
      </div>

      <ul className="divide-y divide-line">
        {notes.map((n, i) => (
          <li
            key={n.title}
            className={`relative px-5 py-3.5 ${i === 0 ? "bg-accent-soft/60" : ""}`}
          >
            {i === 0 && <span className="absolute inset-y-0 left-0 w-[3px] bg-accent" />}
            <div className="flex items-start justify-between gap-3">
              <p className="text-[14px] font-medium text-ink">{n.title}</p>
              {n.pinned && <Pin size={13} className="mt-0.5 flex-none text-accent" />}
            </div>
            <p className="mt-0.5 line-clamp-2 text-[12px] leading-relaxed text-ink-2">
              {n.excerpt}
            </p>
            <div className="mt-1.5 flex flex-wrap items-center gap-1.5">
              {n.tags.map((t) => (
                <TagPill key={t} tag={t} />
              ))}
              <span className="ml-auto text-[10px] text-ink-3">{n.time}</span>
            </div>
          </li>
        ))}
      </ul>
    </div>
  );
}

export function AutosaveMock() {
  return (
    <div className="grid gap-3">
      <div className="rounded-xl border border-accent/30 bg-surface p-4">
        <div className="flex items-start gap-3">
          <span className="flex h-8 w-8 flex-none items-center justify-center rounded-lg bg-warn-soft text-warn">
            <AlertTriangle size={15} />
          </span>
          <div className="min-w-0">
            <p className="text-[13px] font-medium text-ink">This note changed in another tab</p>
            <p className="mt-0.5 text-[11.5px] leading-relaxed text-ink-2">
              Keep the version you are editing, or load the newer one from the server.
            </p>
          </div>
        </div>
        <div className="mt-3 flex flex-wrap gap-2">
          <span className="inline-flex h-8 items-center rounded-lg bg-accent px-3 text-[11.5px] font-medium text-accent-fg">
            Keep my version
          </span>
          <span className="inline-flex h-8 items-center rounded-lg border border-line-2 px-3 text-[11.5px] font-medium text-ink-2">
            Use their version
          </span>
        </div>
      </div>

      <div className="grid gap-3 sm:grid-cols-2">
        <div className="rounded-xl border border-line bg-surface p-4">
          <div className="flex items-center gap-2 text-[12.5px] font-medium text-ink">
            <LoaderCircle size={14} className="text-accent" /> Saving…
          </div>
          <p className="mt-1 text-[11px] text-ink-3">Title, body and tags</p>
          <div className="mt-3 h-1 overflow-hidden rounded-full bg-surface-2">
            <div className="h-full w-2/3 rounded-full bg-accent" />
          </div>
        </div>

        <div className="rounded-xl border border-line bg-surface p-4">
          <div className="flex items-center gap-2 text-[12.5px] font-medium text-ink">
            <CheckCircle2 size={14} className="text-ok" /> Saved
          </div>
          <p className="mt-1 text-[11px] text-ink-3">just now · version 14</p>
          <div className="mt-3 flex items-center gap-1.5 text-[10.5px] text-ink-3">
            <span className="h-1.5 w-1.5 rounded-full bg-ok" /> Synced to this notebook
          </div>
        </div>
      </div>

      <div className="rounded-xl border border-line bg-surface p-4">
        <div className="flex items-start justify-between gap-3">
          <div>
            <div className="flex items-center gap-2 text-[12.5px] font-medium text-ink">
              <AlertTriangle size={14} className="text-warn" /> Couldn&apos;t save
            </div>
            <p className="mt-1 text-[11.5px] text-ink-2">
              Offline. Your draft is kept on this device until the connection returns.
            </p>
          </div>
          <span className="inline-flex h-8 flex-none items-center rounded-lg border border-line-2 px-3 text-[11.5px] font-medium text-ink-2">
            Retry
          </span>
        </div>
      </div>
    </div>
  );
}

export function PaletteMock() {
  const actions = [
    { icon: <Plus size={14} />, label: "New note", kbd: "N" },
    { icon: <Pin size={14} />, label: "Pin this note", kbd: "P" },
    { icon: <Download size={14} />, label: "Export as Markdown", kbd: "E" },
    { icon: <Keyboard size={14} />, label: "Keyboard shortcuts", kbd: "?" },
  ];
  return (
    <div className="relative overflow-hidden rounded-[18px] border border-line-2 bg-surface shadow-[var(--shadow-soft)]">
      <div
        aria-hidden
        className="pointer-events-none absolute inset-0 bg-bg/70 backdrop-blur-[1px]"
      />
      <div className="relative m-4 rounded-xl border border-line-2 bg-surface shadow-[var(--shadow-float)]">
        <div className="flex items-center gap-2.5 border-b border-line px-4 py-3">
          <Search size={16} className="text-ink-3" />
          <span className="flex-1 text-[13.5px] text-ink-2">Search notes or run a command…</span>
          <span className="rounded border border-line bg-surface-2 px-1.5 py-0.5 text-[10px] text-ink-3">
            Esc
          </span>
        </div>
        <div className="max-h-[360px] overflow-hidden p-2">
          <p className="px-2 pt-1 pb-1.5 text-[10px] font-medium tracking-[0.08em] text-ink-3 uppercase">
            Actions
          </p>
          {actions.map((a) => (
            <div
              key={a.label}
              className="flex items-center gap-3 rounded-lg px-2 py-2 text-[12.5px] text-ink-2"
            >
              <span className="flex h-6 w-6 items-center justify-center rounded-md bg-surface-2 text-ink-2">
                {a.icon}
              </span>
              <span className="flex-1">{a.label}</span>
              <span className="rounded border border-line px-1.5 py-0.5 text-[10px] text-ink-3">
                {a.kbd}
              </span>
            </div>
          ))}
          <p className="px-2 pt-3 pb-1.5 text-[10px] font-medium tracking-[0.08em] text-ink-3 uppercase">
            Notes
          </p>
          <div className="flex items-center gap-3 rounded-lg bg-accent-soft px-2 py-2 text-[12.5px] text-accent">
            <span className="flex h-6 w-6 items-center justify-center rounded-md bg-surface text-accent">
              <FileText size={13} />
            </span>
            <span className="flex-1 font-medium">Weekly groceries</span>
            <ArrowRight size={13} />
          </div>
          <div className="mt-0.5 flex items-center gap-3 rounded-lg px-2 py-2 text-[12.5px] text-ink-2">
            <span className="flex h-6 w-6 items-center justify-center rounded-md bg-surface-2">
              <FileText size={13} />
            </span>
            <span className="flex-1">Reading notes — attention</span>
          </div>
        </div>
        <div className="flex items-center gap-4 border-t border-line px-4 py-2 text-[10px] text-ink-3">
          <span className="inline-flex items-center gap-1">
            <ArrowDown size={10} /> <ArrowDown size={10} className="-ml-1 rotate-180" /> navigate
          </span>
          <span>↵ open</span>
          <span>esc close</span>
        </div>
      </div>
    </div>
  );
}

export function PortableMock() {
  return (
    <div className="overflow-hidden rounded-[18px] border border-line-2 bg-surface shadow-[var(--shadow-soft)] transition-transform duration-200 hover:-translate-y-0.5 hover:shadow-[var(--shadow-float)]">
      <div className="border-b border-line px-5 py-4">
        <p className="flex items-center gap-2 text-[13px] font-medium text-ink">
          <Upload size={15} className="text-accent" /> Import
        </p>
        <div className="mt-3 rounded-xl border border-dashed border-line-2 bg-surface-2/40 px-4 py-6 text-center">
          <Upload size={20} className="mx-auto text-ink-3" />
          <p className="mt-2 text-[12.5px] font-medium text-ink">Drop .md files or browse</p>
          <p className="mt-0.5 text-[10.5px] text-ink-3">Up to 10 files · 300 KB each</p>
        </div>
      </div>

      <div className="flex items-center justify-between gap-4 px-5 py-4">
        <div>
          <p className="text-[12.5px] font-medium text-ink">Notebook export</p>
          <p className="mt-0.5 text-[10.5px] text-ink-3">24 notes · Markdown files in a zip</p>
        </div>
        <span className="inline-flex h-8 flex-none items-center gap-1.5 rounded-lg bg-accent px-3 text-[11.5px] font-medium text-accent-fg">
          <Download size={13} /> Download .zip
        </span>
      </div>

      <div className="border-t border-line px-5 py-4">
        <p className="text-[12.5px] font-medium text-ink">Appearance</p>
        <div className="mt-2.5 flex items-center gap-1 rounded-lg bg-surface-2 p-1 text-[11px] font-medium">
          <span className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-md bg-surface px-2 py-1.5 text-ink shadow-sm">
            <Sun size={12} /> Light
          </span>
          <span className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-md px-2 py-1.5 text-ink-3">
            <Moon size={12} /> Dark
          </span>
          <span className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-md px-2 py-1.5 text-ink-3">
            <Monitor size={12} /> System
          </span>
        </div>
      </div>
    </div>
  );
}
