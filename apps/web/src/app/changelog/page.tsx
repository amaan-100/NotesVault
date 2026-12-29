import type { Metadata } from "next";
import { ArticlePage } from "@/components/site/article-layout";

export const metadata: Metadata = {
  title: "Changelog",
  description: "Every release of NotesVault, with what changed.",
};

const RELEASES = [
  {
    version: "1.8",
    date: "December 2026",
    title: "A sharper drawing toolkit",
    changes: [
      "Snapped shapes are grouped: select, move, resize, duplicate, reorder or delete them as one, and the whole-line eraser removes the whole shape",
      "New Select tool with resize handles, Duplicate, Bring to front / Send to back and Delete (Del or Ctrl/⌘ D)",
      "New Shapes tool to drag out rectangles, circles, polygons, stars, hearts, check marks, speech bubbles, brackets and single-stroke arrows; hold-to-snap also recognises pentagons, hexagons, hearts and check marks",
      "Paper styles (blank, dot grid, ruled, squared), zoom and pan controls, pressure-reactive pencil and marker strokes, and a subtle “Snapped to…” notice",
      "Snap preference is remembered per user; Terms, Privacy and About now describe self-serve account deletion with no contact email",
    ],
  },
  {
    version: "1.7",
    date: "December 2026",
    title: "One notebook, password or Google",
    changes: [
      "Verify your email from Account settings with a six-digit code",
      "Connect Google once your email is verified, then log in with Google or your password — same notes either way",
      "Clear messages on the login page when Google sign-in needs a verified email, instead of silently bouncing back",
    ],
  },
  {
    version: "1.6",
    date: "December 2026",
    title: "Your account, in one place",
    changes: [
      "New Account settings page at /account: choose from ten ink-stamp profile pictures or keep your initials",
      "Change your display name and your password; changing a password can sign out your other devices",
      "Download your backup and delete your account from Account settings, and your chosen avatar now shows in the sidebar",
    ],
  },
  {
    version: "1.5",
    date: "December 2026",
    title: "A way back into your notebook",
    changes: [
      "Forgot password? on the login page sends a one-hour reset link to your email through Neon Auth",
      "Reset page with new-password and confirm fields, password requirements, and clear states for expired or already-used links",
      "Trash stays search-free until it holds six or more deleted notes; every other list keeps its search box",
      "Switching views clears the active search so a filter never carries over by surprise",
    ],
  },
  {
    version: "1.4",
    date: "December 2026",
    title: "A cleaner drawing palette",
    changes: [
      "Redesigned Draw mode: tools and actions on the top row, ink and brush settings underneath",
      "Four quick colours stay on the toolbar; the full palette and a custom colour wheel live in a tidy colour picker",
      "The eraser gets its own contextual row with Area / Whole line and eraser size",
      "Container-aware controls stay compact and overflow-free from small phones to wide desktops",
    ],
  },
  {
    version: "1.3",
    date: "December 2026",
    title: "Room to write",
    changes: [
      "Expand any note to hide the sidebar and notes list and widen the editor and drawing canvas",
      "Smooth collapse animation for the side panels and reading column; toggle with the header button, Ctrl/⌘ Shift E or Esc",
      "Formatting toolbar adapts to the space: Bold, Italic, Underline and a More menu when narrow, the full toolbar when wide",
      "Tags stay in a compact row with an Add tags / Edit button instead of a full input at the bottom",
      "Tighter mobile spacing and touch targets; command palette and shortcuts sheet include the expanded view",
      "Smooth motion when moving between the notes list and a note on phones, switching views, opening menus and dialogs, and revealing the tag input — all skipped for reduced-motion settings",
    ],
  },
  {
    version: "1.2",
    date: "December 2026",
    title: "Delete with a safety net",
    changes: [
      "Delete your account and every note, drawing and tag from the sidebar — scheduled with a 7-day grace period you can cancel any time before it ends",
      "Download all notes and drawings as a zip before you go (Markdown notes, PNG and JSON drawings), with a prompt if you haven't downloaded a copy yet",
      "Download any drawing as a PNG straight from Draw mode",
      "Drawings are now included in the whole-notebook zip export",
    ],
  },
  {
    version: "1.1",
    date: "December 2026",
    title: "New address and managed sign-in",
    changes: [
      "New address: thenotesvault.vercel.app",
      "Accounts moved to Neon Auth (managed Better Auth), with Google sign-in",
      "Hold-to-snap shapes in Draw mode and ink that adapts to light and dark themes",
      "Eraser modes: erase just the area under the eraser (lines split) or remove a whole line, with a ring showing its size",
      "Clearer note-card actions and faster loading of the editor and drawing tools",
    ],
  },
  {
    version: "1.0",
    date: "December 2026",
    title: "First release",
    changes: [
      "Accounts with email and password, plus GitHub and Google sign-in",
      "Rich-text editor with headings, quotes, lists, code and checklists",
      "Draw mode with pen, pencil, marker, eraser, inks and undo",
      "Full-text search, tag filters, pinned notes and a 30-day Trash",
      "Autosave with conflict detection and a local draft backup",
      "Command palette, keyboard shortcuts and light, dark or system themes",
      "Markdown import, single-note export and zip export of the whole notebook",
    ],
  },
];

export default function ChangelogPage() {
  return (
    <ArticlePage
      kicker="Changelog"
      title="What shipped, in order"
      lead="Every release of NotesVault, newest first, with the parts that changed."
      meta="Last updated December 2026"
      aside={
        <div>
          <h2 className="text-[12px] font-medium tracking-[0.1em] text-ink-3 uppercase">
            Releases
          </h2>
          <ol className="mt-4 space-y-3 border-l border-line pl-4 text-[13.5px]">
            {RELEASES.map((release) => (
              <li key={release.version} className="relative">
                <span className="absolute -left-[21px] top-[7px] h-2 w-2 rounded-full border border-bg bg-accent" />
                <p className="font-medium text-ink">
                  {release.version} · <span className="font-normal text-ink-2">{release.date}</span>
                </p>
              </li>
            ))}
          </ol>
          <p className="mt-6 text-[13px] leading-relaxed text-ink-3">
            There is no roadmap hidden behind this page. Anything that ships will be added here with
            its own date.
          </p>
        </div>
      }
    >
      {RELEASES.map((release) => (
        <section key={release.version} className="not-prose">
          <div className="flex items-baseline justify-between gap-6 border-t border-line pt-8">
            <h2 className="font-display text-[30px] leading-tight font-medium tracking-[-0.02em] text-ink">
              {release.version} — {release.title}
            </h2>
            <p className="flex-none text-[13px] text-ink-3">{release.date}</p>
          </div>
          <ul className="mt-5 space-y-2.5">
            {release.changes.map((change) => (
              <li
                key={change}
                className="flex items-start gap-3 text-[15.5px] leading-relaxed text-ink-2"
              >
                <span
                  className="mt-[9px] h-1.5 w-1.5 flex-none rounded-full bg-accent"
                  aria-hidden
                />
                {change}
              </li>
            ))}
          </ul>
        </section>
      ))}

      <section className="not-prose mt-16 border-t border-line pt-8">
        <h2 className="font-display text-[30px] leading-tight font-medium tracking-[-0.02em] text-ink">
          Versioning
        </h2>
        <p className="mt-4 max-w-[60ch] text-[15.5px] leading-relaxed text-ink-2">
          Releases use a simple major number while the app is young. Breaking changes to stored
          notes or exported Markdown will be called out here before they ship.
        </p>
      </section>
    </ArticlePage>
  );
}
