import { marked } from "marked";
import TurndownService from "turndown";
import { gfm } from "turndown-plugin-gfm";
import { extractTitleFromMarkdown } from "./markdown-title";

let turndown: TurndownService | null = null;

function getTurndown(): TurndownService {
  if (turndown) return turndown;
  const td = new TurndownService({
    headingStyle: "atx",
    bulletListMarker: "-",
    codeBlockStyle: "fenced",
    emDelimiter: "_",
    strongDelimiter: "**",
    hr: "---",
  });
  td.use(gfm);
  // Ignore the visual parts of TipTap task items (label + checkbox live inside the li)
  td.addRule("ignoreTaskMeta", {
    filter: (node) =>
      node.nodeName === "LABEL" ||
      (node.nodeName === "INPUT" && node.getAttribute("type") === "checkbox") ||
      (node.nodeName === "SPAN" && node.parentNode?.nodeName === "LABEL"),
    replacement: () => "",
  });
  td.addRule("tiptapTaskItem", {
    filter: (node) => node.nodeName === "LI" && node.getAttribute("data-type") === "taskItem",
    replacement: (content, node) => {
      const checked = node.getAttribute("data-checked") === "true";
      const text = content
        .replace(/^\n+|\n+$/g, "")
        .replace(/\n+/g, "\n  ")
        .trim();
      return `- [${checked ? "x" : " "}] ${text}\n`;
    },
  });
  td.addRule("tiptapTaskList", {
    filter: (node) => node.nodeName === "UL" && node.getAttribute("data-type") === "taskList",
    replacement: (content) => `\n\n${content.replace(/^\n+|\n+$/g, "")}\n\n`,
  });
  turndown = td;
  return td;
}

export function htmlToMarkdown(html: string): string {
  if (!html) return "";
  return getTurndown()
    .turndown(html)
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

export function noteToMarkdown(note: { title: string; contentHtml: string }): string {
  const body = htmlToMarkdown(note.contentHtml);
  const title = note.title.trim() || "Untitled";
  return `# ${title}\n\n${body ? `${body}\n` : ""}`;
}

/**
 * Turns marked's plain checkbox list items (`<li><input type="checkbox"> text</li>`) into
 * the `data-type="taskItem"` structure TipTap's TaskList extension parses.
 */
export function normalizeChecklistHtml(html: string): string {
  // Work innermost-first so nested plain lists aren't mangled
  return html.replace(/<ul>([\s\S]*?)<\/ul>/g, (whole, inner: string) => {
    if (!/<input[^>]*type="checkbox"/i.test(inner)) return whole;
    const items = inner.replace(
      /<li>\s*<input([^>]*)>\s*([\s\S]*?)<\/li>/gi,
      (_m, attrs: string, body: string) => {
        const checked = /\bchecked\b/i.test(attrs);
        return `<li data-type="taskItem" data-checked="${checked ? "true" : "false"}"><label><input type="checkbox"${checked ? ' checked="checked"' : ""} disabled="disabled"><span></span></label><div>${body.trim()}</div></li>`;
      },
    );
    return `<ul data-type="taskList">${items}</ul>`;
  });
}

export interface ParsedMarkdownNote {
  title: string;
  html: string;
}

export function markdownToNoteHtml(name: string, markdown: string): ParsedMarkdownNote {
  const { title, body } = extractTitleFromMarkdown(name, markdown);
  const raw = marked.parse(body, { gfm: true, breaks: false, async: false });
  const html = typeof raw === "string" ? raw : "";
  return { title, html: normalizeChecklistHtml(html) };
}
