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
            <p className="mt-4 text-[13px] leading-relaxed text-ink-2">
              Delete notes individually from Trash, or delete your whole account and data from
              Account settings. Download a zip of every note and drawing first; deletion runs after
              a 7-day grace period and can be cancelled until then.
            </p>
            <Link
              href="#removing-your-data"
              className="mt-5 inline-flex h-9 items-center rounded-lg border border-line-2 px-3.5 text-[13px] font-medium text-ink transition-colors hover:border-ink-3"
            >
              How deletion works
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
        you sign in with Google we receive your name, email address and profile image from Google,
        and we store the account link needed to sign you in again. We also store the preset profile
        picture you choose in Account settings.
      </p>
      <p>
        Your notes are stored with their text, drawings, tags, timestamps and a version number.
        Deleted notes sit in Trash for 30 days before they are removed from the database.
      </p>

      <h2>Cookies and sessions</h2>
      <p>
        When you sign in, Neon Auth sets httpOnly session cookies (a session token and a signed
        cache of the current session) so the app can recognise your browser. They are removed when
        you log out. There are no advertising, analytics or preference cookies. Your theme choice is
        kept in your browser&apos;s local storage, not on the server.
      </p>

      <h2>Who processes it</h2>
      <p>
        The app is hosted by Vercel (web frontend), Render (API) and Neon (Postgres database and
        Neon Auth for sign-in). Authentication with Google is handled by Google under its own
        privacy policy. Sign-in emails such as password resets and verification codes are delivered
        by Neon Auth&apos;s email service. There are no other third-party scripts, trackers or data
        brokers involved.
      </p>

      <h2>Drafts in your browser</h2>
      <p>
        While you edit, NotesVault may keep a temporary draft in your browser&apos;s local storage
        so a dropped connection does not lose your work. That draft is removed after a successful
        save. You can clear it at any time by clearing site data for this site. Local drafts are
        also cleared when you confirm account deletion and when a scheduled deletion is completed.
      </p>

      <h2 id="removing-your-data">Removing your data</h2>
      <p>
        Delete notes individually from Trash to remove them immediately instead of waiting 30 days.
        To remove your account and every note, drawing and tag with it, open{" "}
        <strong className="font-medium text-ink">Account settings</strong> from the sidebar and
        choose <strong className="font-medium text-ink">Delete account…</strong>. You can download a
        zip of all your notes and drawings first, then type DELETE to confirm. Everything is
        self-serve in the app; there is no need to contact support.
      </p>
      <p>
        Deletion is scheduled with a 7-day grace period: your account keeps working until then and
        you can cancel at any time from Account settings or by signing in. On the scheduled date
        your notes, drawings, profile preferences, account and sessions are permanently removed from
        the database and Neon Auth, and local drafts in your browser are cleared. After that point
        it cannot be undone.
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
