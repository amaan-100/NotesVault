import Link from "next/link";
import { Logo } from "@/components/ui/logo";

const COLUMNS = [
  {
    title: "Product",
    links: [
      { href: "/#write", label: "Write" },
      { href: "/#draw", label: "Draw" },
      { href: "/#find", label: "Find" },
      { href: "/#autosave", label: "Autosave" },
      { href: "/#commands", label: "Keyboard" },
      { href: "/#markdown", label: "Markdown" },
    ],
  },
  {
    title: "Pages",
    links: [
      { href: "/about", label: "About" },
      { href: "/changelog", label: "Changelog" },
      { href: "/privacy", label: "Privacy" },
      { href: "/terms", label: "Terms" },
    ],
  },
  {
    title: "Account",
    links: [
      { href: "/login", label: "Log in" },
      { href: "/register", label: "Create an account" },
      { href: "/app", label: "Open workspace" },
    ],
  },
];

export function FooterLinks() {
  return (
    <div className="grid grid-cols-2 gap-x-6 gap-y-10 md:grid-cols-4">
      <div className="col-span-2 pr-8 md:col-span-1">
        <Logo href="/" className="[&_span:last-child]:text-ink" />
        <p className="mt-4 max-w-[230px] text-[14.5px] leading-relaxed text-ink-2">
          A notes app for writing and drawing. Free to use, with Markdown in and out.
        </p>
      </div>
      {COLUMNS.map((col) => (
        <div key={col.title}>
          <h3 className="text-[13px] font-medium text-ink-3">{col.title}</h3>
          <ul className="mt-4 space-y-2.5">
            {col.links.map((link) => (
              <li key={link.href + link.label}>
                <Link
                  href={link.href}
                  className="text-[14.5px] text-ink-2 underline-offset-4 transition-colors hover:text-ink hover:underline"
                >
                  {link.label}
                </Link>
              </li>
            ))}
          </ul>
        </div>
      ))}
    </div>
  );
}

export function LegalRow() {
  return (
    <div className="flex flex-wrap items-center justify-between gap-x-6 gap-y-2 text-[13px] text-ink-3">
      <p>© 2026 NotesVault. Free to use.</p>
      <div className="flex flex-wrap items-center gap-x-5 gap-y-1">
        <Link href="/privacy" className="transition-colors hover:text-ink">
          Privacy
        </Link>
        <Link href="/terms" className="transition-colors hover:text-ink">
          Terms
        </Link>
        <Link href="/about" className="transition-colors hover:text-ink">
          About
        </Link>
        <Link href="/changelog" className="transition-colors hover:text-ink">
          Changelog
        </Link>
      </div>
    </div>
  );
}

/** Compact footer used on About, Changelog, Privacy and Terms pages. */
export function SiteFooter() {
  return (
    <footer className="band-ink mt-24">
      <div className="wrap py-16">
        <FooterLinks />
        <div className="mt-14 border-t border-line pt-6">
          <LegalRow />
        </div>
      </div>
    </footer>
  );
}
