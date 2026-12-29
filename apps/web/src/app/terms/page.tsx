import type { Metadata } from "next";
import Link from "next/link";
import { ArticlePage } from "@/components/site/article-layout";

export const metadata: Metadata = {
  title: "Terms",
  description: "The terms for using NotesVault, a free notes app for writing and drawing.",
};

export default function TermsPage() {
  return (
    <ArticlePage
      kicker="Terms"
      title="Terms of use"
      lead="NotesVault is a free notes app. These terms keep it clear what you can expect from the service and what it expects from you."
      meta="Last updated December 2026"
      aside={
        <div>
          <h2 className="text-[12px] font-medium tracking-[0.1em] text-ink-3 uppercase">
            In short
          </h2>
          <ul className="mt-4 space-y-3 text-[13.5px] leading-relaxed text-ink-2">
            <li>You own your notes.</li>
            <li>Keep your login to yourself.</li>
            <li>Do not use it to harm anyone.</li>
            <li>The service is free and provided as is.</li>
            <li>Export anything you cannot lose.</li>
          </ul>
        </div>
      }
    >
      <p>
        By creating an account or using NotesVault, you agree to these terms. If you do not agree,
        please do not use the service.
      </p>

      <h2>The service</h2>
      <p>
        NotesVault provides a private notebook for writing, drawing and searching notes. It is free
        to use, with no paid tier. The service may change, and features may be added or removed as
        the project develops.
      </p>

      <h2>Your account</h2>
      <p>
        Provide accurate account details and keep your password and sign-in method secure. You are
        responsible for activity under your account. One account is for one person; do not share
        credentials or resell access.
      </p>

      <h2>Your content</h2>
      <p>
        You keep ownership of everything you write, draw or import. You give NotesVault permission
        to store and display that content in order to run the service for you. You can export your
        notes as Markdown and your drawings as PNG and JSON files at any time, subject to the limits
        of the export tools.
      </p>

      <h2>Acceptable use</h2>
      <p>Do not use NotesVault to:</p>
      <ul>
        <li>store or share content that is illegal or infringes someone else&apos;s rights;</li>
        <li>attack, probe or overload the service or another account;</li>
        <li>attempt to access notes that are not yours; or</li>
        <li>upload malware or use the service to distribute it.</li>
      </ul>
      <p>
        Accounts that break these rules may be suspended or removed, and content may be deleted
        where the law requires it.
      </p>

      <h2>Availability and backups</h2>
      <p>
        NotesVault runs on free hosting tiers. That means it may be unavailable during restarts or
        provider incidents, and there is no uptime guarantee. The service is provided as is, without
        warranties. Keep your own exports of anything you cannot afford to lose.
      </p>

      <h2>Ending the agreement</h2>
      <p>
        You can stop using NotesVault at any time. To remove your account and data yourself, open{" "}
        <strong className="font-medium text-ink">Account settings</strong> from the sidebar and
        choose <strong className="font-medium text-ink">Delete account…</strong>: you can download a
        copy of your notes and drawings first, and deletion is scheduled with a 7-day grace period
        that you can cancel until it ends. No request to support is needed. We may end access if
        these terms are broken or if the service is discontinued, with reasonable notice where
        possible.
      </p>

      <h2>Liability</h2>
      <p>
        To the extent permitted by law, NotesVault is not liable for indirect or consequential
        losses, lost notes or lost profits arising from use of the service. Nothing in these terms
        limits rights you have under mandatory consumer law.
      </p>

      <h2>Changes to these terms</h2>
      <p>
        These terms may be updated as the service changes; the date at the top will change with
        them. You can read the <Link href="/privacy">privacy page</Link> for how data is handled and
        how to remove your account and data from Account settings.
      </p>
    </ArticlePage>
  );
}
