const FRONTMATTER_RE = /^---\r?\n([\s\S]*?)\r?\n---\r?\n?/;

function stripExtension(name: string): string {
  return name.replace(/\.(md|markdown|txt|text)$/i, "").trim();
}

function cleanTitle(raw: string): string {
  return raw
    .replace(/\s+#+\s*$/, "")
    .replace(/[*_`~]/g, "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 200);
}

/**
 * Pulls a title out of a Markdown file: first YAML frontmatter `title`, then a leading
 * `# Heading` (which is removed from the body), then the filename.
 */
export function extractTitleFromMarkdown(
  filename: string,
  input: string,
): { title: string; body: string } {
  let body = input.replace(/\r\n/g, "\n");
  let title = "";

  const fm = body.match(FRONTMATTER_RE);
  if (fm) {
    const fmBody = fm[1] ?? "";
    const titleMatch = fmBody.match(/^title:\s*(.+)$/im);
    if (titleMatch?.[1]) {
      title = cleanTitle(titleMatch[1].replace(/^["']|["']$/g, ""));
      body = body.slice(fm[0].length);
    }
  }

  if (!title) {
    const leading = body.replace(/^\s+/, "");
    const heading = leading.match(/^#\s+(.+?)\s*$/m);
    if (heading && leading.startsWith("#")) {
      title = cleanTitle(heading[1] ?? "");
      body = leading.slice(heading[0].length).replace(/^\n+/, "");
    }
  }

  if (!title) title = cleanTitle(stripExtension(filename)) || "Untitled";
  return { title: title || "Untitled", body: body.trim() };
}
