import type { Metadata } from "next";
import Link from "next/link";
import { ArticleAside, ArticlePage } from "@/components/site/article-layout";

export const metadata: Metadata = {
  title: "About",
  description:
    "NotesVault is a free notes app for writing and drawing. Here is what it does, what it runs on, and what it deliberately leaves out.",
};

export default function AboutPage() {
  return (
    <ArticlePage
      kicker="About"
      title="A notes app built for two kinds of thinking"
      lead="NotesVault is a free notes app for writing and drawing. It runs in the browser, keeps every notebook private to its account, and exports to Markdown whenever you want to leave."
      aside={
        <>
          <ArticleAside
            title="What it runs on"
            items={[
              { label: "Frontend", value: "Next.js on Vercel" },
              { label: "API", value: "Hono on Render" },
              { label: "Database", value: "Postgres on Neon" },
              { label: "Sign-in", value: "Email, GitHub or Google" },
            ]}
          />
          <ArticleAside
            title="What it does"
            items={[
              { label: "Writing", value: "Rich text + checklists" },
              { label: "Drawing", value: "Pen, pencil, marker" },
              { label: "Saving", value: "Autosave with conflicts" },
              { label: "Portability", value: "Markdown in and out" },
              { label: "Price", value: "Free to use" },
            ]}
          />
        </>
      }
    >
      <p>
        NotesVault keeps text and drawings in the same note. You can start with a heading and a
        checklist, switch to the canvas and sketch the idea that does not fit in a bullet point,
        then find both again by searching a single word.
      </p>

      <h2>Why a notes app instead of another workspace</h2>
      <p>
        Most note tools ask you to choose between polish and ownership: either a rich editor with no
        way out, or a set of files that never quite feels like an app. NotesVault tries to sit
        between those. The editor is quick, the drawing tools are real, and every note can leave as
        Markdown with its drawings as PNG files.
      </p>
      <p>
        The scope is deliberately small: notes, tags, search, drawing and export. There are no
        dashboards, no notification feed and no collaboration layer. If that changes, it will be on
        the <Link href="/changelog">changelog</Link> first.
      </p>

      <h2>How the notes are stored</h2>
      <p>
        Each account has a private notebook. Notes are stored as sanitised HTML with plain text kept
        alongside for search, drawings are stored as vector strokes that can be reopened and edited,
        and every save is versioned so two tabs cannot quietly overwrite each other.
      </p>
      <p>
        The app uses a Postgres database, a cookie-backed session created at sign-in, and no
        third-party analytics. You can read the details on the{" "}
        <Link href="/privacy">privacy page</Link>.
      </p>

      <h2>Free to use</h2>
      <p>
        NotesVault is free to use. There is no paid tier, no card and no feature held back behind an
        account upgrade. The app runs on free tiers of Vercel, Render and Neon, which keeps it small
        enough to stay free while it is a personal project.
      </p>

      <h2>Who builds it</h2>
      <p>
        NotesVault is built and maintained by Amaan as an independent project. The codebase is a
        TypeScript monorepo with a shared contract between the web app and the API, so changes to
        the editor and the backend stay in step.
      </p>
      <p>
        NotesVault is self-serve: you can export your notes, manage your account and delete your
        account and data yourself from Account settings. Updates are listed on the{" "}
        <Link href="/changelog">changelog</Link>.
      </p>
    </ArticlePage>
  );
}
