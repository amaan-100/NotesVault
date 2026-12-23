import type { Metadata } from "next";
import Link from "next/link";
import { ArticleAside, ArticlePage } from "@/components/site/article-layout";

export const metadata: Metadata = {
  title: "Privacy",
  description: "What NotesVault stores, where it is stored, and how to remove it.",
};

export default function PrivacyPage() {
  return (
    <ArticlePage
      kicker="Privacy"
      title="What NotesVault stores"
      lead="The short version: your account details, your notes and a session cookie. No analytics, no advertising, no third-party scripts."
      meta="Last updated December 2026"
      aside={
        <>
          <ArticleAside
            title="At a glance"
            items={[
              { label: "Account data", value: "Name, email, password hash" },
              { label: "Notes", value: "Text, drawings, tags" },
              { label: "Cookies", value: "Session only" },
              { label: "Analytics", value: "None" },
              { label: "Ads", value: "None" },
            ]}
          />
          <div>
            <h2 className="text-[12px] font-medium tracking-[0.1em] text-ink-3 uppercase">
              Remove your data
            </h2>
            <p className="mt-4 text-[13.5px] leading-relaxed text-ink-2">
              Delete individual notes from Trash, or ask for the whole account to be removed. Every
              note can be exported as Markdown first.
            </p>
            <Link
              href="mailto:hello@notesvault.example?subject=Delete%20my%20NotesVault%20account"
              className="mt-5 inline-flex h-9 items-center rounded-lg border border-line-2 px-3.5 text-[13px] font-medium text-ink transition-colors hover:border-ink-3"
            >
              Email the maintainer
            </Link>
          </div>
        </>
      }
    >
      <p>
        This page explains what NotesVault keeps, why it keeps it and how to get rid of it. It
        applies to the notebook app at this site and to the API behind it.
      </p>

      <h2>What is stored</h2>
      <p>
        When you create an account we store your display name, email address and a password hash. If
        you sign in with GitHub or Google we receive your name, email address and profile image from
        that provider, and we store the account link needed to sign you in again.
      </p>
      <p>
        Your notes are stored with their text, drawings, tags, timestamps and a version number.
        Deleted notes sit in Trash for 30 days before they are removed from the database.
      </p>

      <h2>Cookies and sessions</h2>
      <p>
        NotesVault sets one httpOnly session cookie when you sign in, so the API can recognise your
        browser. It lasts up to 30 days and is removed when you log out. There are no advertising,
        analytics or preference cookies. Your theme choice is kept in your browser&apos;s local
        storage, not on the server.
      </p>

      <h2>Who processes it</h2>
      <p>
        The app is hosted by Vercel (web frontend), Render (API) and Neon (Postgres database).
        Authentication with GitHub or Google is handled by those providers under their own privacy
        policies. There are no other third-party scripts, trackers or data brokers involved.
      </p>

      <h2>Drafts in your browser</h2>
      <p>
        While you edit, NotesVault may keep a temporary draft in your browser&apos;s local storage
        so a dropped connection does not lose your work. That draft is removed after a successful
        save. You can clear it at any time by clearing site data for this site.
      </p>

      <h2>Removing your data</h2>
      <p>
        Delete notes individually, or empty Trash to remove them immediately instead of waiting 30
        days. To remove your account and every note with it,{" "}
        <Link href="mailto:hello@notesvault.example?subject=Delete%20my%20NotesVault%20account">
          email the maintainer
        </Link>
        . Export anything you want to keep first.
      </p>

      <h2>Children</h2>
      <p>
        NotesVault is not directed at children under 13, and we do not knowingly collect their
        personal information.
      </p>

      <h2>Changes</h2>
      <p>
        If this policy changes in a way that affects what is stored, the change will be described on
        the <Link href="/changelog">changelog</Link> and this page will show a new date.
      </p>
    </ArticlePage>
  );
}
