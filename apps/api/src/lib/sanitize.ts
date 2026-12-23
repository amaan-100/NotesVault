import { convert } from "html-to-text";
import sanitizeHtml from "sanitize-html";

const SANITIZE_OPTIONS: sanitizeHtml.IOptions = {
  allowedTags: [
    "h1",
    "h2",
    "h3",
    "p",
    "br",
    "hr",
    "strong",
    "em",
    "u",
    "s",
    "code",
    "pre",
    "blockquote",
    "ul",
    "ol",
    "li",
    "a",
    "label",
    "input",
    "span",
    "div",
  ],
  allowedAttributes: {
    a: ["href", "target", "rel"],
    input: ["type", "checked", "disabled"],
    ul: ["data-type"],
    li: ["data-type", "data-checked"],
  },
  allowedSchemes: ["http", "https", "mailto"],
  allowProtocolRelative: false,
  disallowedTagsMode: "discard",
  transformTags: {
    a: (_tagName, attribs) => {
      const href = attribs.href ?? "";
      if (!href) return { tagName: "span", attribs: {} as Record<string, string> };
      return {
        tagName: "a",
        attribs: {
          href,
          target: "_blank",
          rel: "noopener noreferrer nofollow",
        } as Record<string, string>,
      };
    },
    input: (_tagName, attribs) => {
      // Only TipTap checklist checkboxes are kept, always disabled
      if (attribs.type !== "checkbox") return { tagName: "span", attribs: {} };
      const out: Record<string, string> = { type: "checkbox", disabled: "disabled" };
      if (attribs.checked !== undefined) out.checked = "checked";
      return { tagName: "input", attribs: out };
    },
  },
  exclusiveFilter: (frame) => {
    // Drop task-item labels; they are purely visual. TipTap re-creates them from data-checked.
    return frame.tag === "label";
  },
};

/**
 * Sanitises rich-text HTML coming from the editor or a Markdown import against a strict
 * allow-list. Links are forced to open in a new tab with safe rel attributes and checklist
 * checkboxes are always rendered disabled.
 */
export function sanitizeNoteHtml(html: string): string {
  if (!html) return "";
  const clean = sanitizeHtml(html, SANITIZE_OPTIONS);
  return clean.trim();
}

/** Converts sanitised HTML into readable plain text used for search indexing and excerpts. */
export function htmlToPlainText(html: string): string {
  if (!html) return "";
  // Flatten list items into paragraphs so excerpts read as plain sentences without bullet markers
  const flattened = html
    .replace(/<li[^>]*>/gi, "<p>")
    .replace(/<\/li>/gi, "</p>")
    .replace(/<\/?(?:ul|ol)[^>]*>/gi, "");
  const text = convert(flattened, {
    wordwrap: false,
    selectors: [
      { selector: "a", options: { ignoreHref: true } },
      { selector: "img", format: "skip" },
      { selector: "h1", options: { uppercase: false } },
      { selector: "h2", options: { uppercase: false } },
      { selector: "h3", options: { uppercase: false } },
    ],
  });
  return text.replace(/\s+/g, " ").trim();
}

export function makeExcerpt(text: string, max = 200): string {
  const clean = text.replace(/\s+/g, " ").trim();
  if (clean.length <= max) return clean;
  return `${clean.slice(0, max).trimEnd()}…`;
}

export function sanitizeTitle(value: unknown): string {
  const title = typeof value === "string" ? value.replace(/\s+/g, " ").trim() : "";
  if (!title) return "Untitled";
  return title.slice(0, 200);
}
