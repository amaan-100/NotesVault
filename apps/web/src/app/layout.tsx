import type { Metadata, Viewport } from "next";
import { Instrument_Sans, Newsreader } from "next/font/google";
import "./globals.css";

const newsreader = Newsreader({
  subsets: ["latin"],
  style: ["normal", "italic"],
  variable: "--font-newsreader",
  display: "swap",
});

const instrumentSans = Instrument_Sans({
  subsets: ["latin"],
  variable: "--font-instrument",
  display: "swap",
});

const siteUrl = process.env.NEXT_PUBLIC_SITE_URL ?? "http://localhost:3000";

export const metadata: Metadata = {
  metadataBase: new URL(siteUrl),
  title: {
    default: "NotesVault — A notes app for writing and drawing",
    template: "%s · NotesVault",
  },
  description:
    "Write rich text, sketch with pen or marker, and autosave to a private notebook that searches every word. Free to use.",
  applicationName: "NotesVault",
  openGraph: {
    title: "NotesVault — A notes app for writing and drawing",
    description:
      "Write rich text, sketch with pen or marker, and autosave to a private notebook that searches every word. Free to use.",
    siteName: "NotesVault",
    type: "website",
  },
  twitter: {
    card: "summary_large_image",
    title: "NotesVault — A notes app for writing and drawing",
    description:
      "Write rich text, sketch with pen or marker, and autosave to a private notebook that searches every word. Free to use.",
  },
};

export const viewport: Viewport = {
  themeColor: [
    { media: "(prefers-color-scheme: light)", color: "#f1ece2" },
    { media: "(prefers-color-scheme: dark)", color: "#12110f" },
  ],
};

const themeScript = `(function(){try{var t=localStorage.getItem("nv-theme")||"system";var d=t==="dark"||(t==="system"&&window.matchMedia("(prefers-color-scheme: dark)").matches);document.documentElement.setAttribute("data-theme",d?"dark":"light");}catch(e){}})();`;

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html
      lang="en"
      data-theme="light"
      data-scroll-behavior="smooth"
      suppressHydrationWarning
      className={`${newsreader.variable} ${instrumentSans.variable}`}
    >
      <head>
        <script dangerouslySetInnerHTML={{ __html: themeScript }} />
      </head>
      <body>{children}</body>
    </html>
  );
}
