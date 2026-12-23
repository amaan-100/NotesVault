import { describe, expect, it } from "vitest";
import { htmlToMarkdown, markdownToNoteHtml, noteToMarkdown } from "../src/lib/markdown";
import { extractTitleFromMarkdown } from "../src/lib/markdown-title";
import { htmlToPlainText, sanitizeNoteHtml, sanitizeTitle } from "../src/lib/sanitize";

describe("sanitizeNoteHtml", () => {
  it("strips scripts, event handlers and unsafe links", () => {
    const dirty = `
      <h2 onclick="alert(1)">Hello</h2>
      <p>Safe <strong>bold</strong> <script>alert(1)</script></p>
      <a href="javascript:alert(1)">bad</a>
      <a href="https://example.com">good</a>
      <img src=x onerror="alert(1)">
    `;
    const clean = sanitizeNoteHtml(dirty);
    expect(clean).not.toContain("script");
    expect(clean).not.toContain("onclick");
    expect(clean).not.toContain("onerror");
    expect(clean).not.toContain("javascript:");
    expect(clean).not.toContain("<img");
    expect(clean).toContain("<strong>bold</strong>");
    expect(clean).toContain('href="https://example.com"');
    expect(clean).toContain('rel="noopener noreferrer nofollow"');
  });

  it("keeps TipTap checklist structure and drops visual labels", () => {
    const html =
      '<ul data-type="taskList"><li data-type="taskItem" data-checked="true"><label><input type="checkbox" checked="checked"><span></span></label><div><p>Done thing</p></div></li></ul>';
    const clean = sanitizeNoteHtml(html);
    expect(clean).toContain('data-type="taskList"');
    expect(clean).toContain('data-checked="true"');
    expect(clean).toContain("Done thing");
    expect(clean).not.toContain("<label");
  });

  it("extracts readable text for search and excerpts", () => {
    const text = htmlToPlainText(
      "<h2>Title</h2><p>One <strong>two</strong></p><ul><li>three</li></ul>",
    );
    expect(text).toContain("Title");
    expect(text).toContain("One two");
    expect(text).toContain("three");
  });

  it("falls back to Untitled for empty titles", () => {
    expect(sanitizeTitle("   ")).toBe("Untitled");
    expect(sanitizeTitle("  My   note ")).toBe("My note");
  });
});

describe("markdown conversion", () => {
  it("exports a note as Markdown with tasks, headings and quotes", () => {
    const html = `<h2>Plan</h2><p>Some <strong>bold</strong> text</p><ul data-type="taskList"><li data-type="taskItem" data-checked="true"><div><p>Done</p></div></li><li data-type="taskItem" data-checked="false"><div><p>Todo</p></div></li></ul><blockquote><p>Quoted</p></blockquote>`;
    const md = noteToMarkdown({ title: "Trip", contentHtml: html });
    expect(md).toMatch(/^# Trip/);
    expect(md).toContain("## Plan");
    expect(md).toContain("**bold**");
    expect(md).toContain("- [x] Done");
    expect(md).toContain("- [ ] Todo");
    expect(md).toContain("> Quoted");
  });

  it("round-trips a task list through import normalisation", () => {
    const { title, html } = markdownToNoteHtml(
      "notes.md",
      "# Groceries\n\n- [x] Milk\n- [ ] Bread\n",
    );
    expect(title).toBe("Groceries");
    const clean = sanitizeNoteHtml(html);
    expect(clean).toContain('data-type="taskList"');
    expect(clean).toContain('data-checked="true"');
    expect(clean).toContain('data-checked="false"');
    expect(htmlToPlainText(clean)).toContain("Milk");
    const back = htmlToMarkdown(clean);
    expect(back).toContain("- [x] Milk");
    expect(back).toContain("- [ ] Bread");
  });

  it("reads titles from frontmatter, leading heading or filename", () => {
    expect(extractTitleFromMarkdown("a.md", "---\ntitle: From FM\ntags: x\n---\nBody").title).toBe(
      "From FM",
    );
    expect(extractTitleFromMarkdown("a.md", "# Heading\ntext").title).toBe("Heading");
    const f = extractTitleFromMarkdown("my-note.md", "just text");
    expect(f.title).toBe("my-note");
    expect(f.body).toBe("just text");
  });
});
