"use client";

import Placeholder from "@tiptap/extension-placeholder";
import TaskItem from "@tiptap/extension-task-item";
import TaskList from "@tiptap/extension-task-list";
import { EditorContent, useEditor } from "@tiptap/react";
import StarterKit from "@tiptap/starter-kit";
import {
  Bold,
  Code,
  Heading2,
  Heading3,
  Italic,
  Link2,
  List,
  ListOrdered,
  ListTodo,
  Minus,
  Quote,
  Redo2,
  SquareCode,
  Strikethrough,
  Underline,
  Undo2,
  Unlink,
} from "lucide-react";
import { useEffect, useReducer, useRef, useState } from "react";
import { buttonStyles } from "@/components/ui/button";
import { cn } from "@/lib/utils";

interface TextEditorProps {
  initialHtml: string;
  syncVersion: number;
  onChange: (html: string) => void;
}

export function TextEditor({ initialHtml, syncVersion, onChange }: TextEditorProps) {
  const onChangeRef = useRef(onChange);
  useEffect(() => {
    onChangeRef.current = onChange;
  }, [onChange]);

  const [, forceRender] = useReducer((n: number) => n + 1, 0);

  const editor = useEditor({
    immediatelyRender: false,
    extensions: [
      StarterKit.configure({
        heading: { levels: [2, 3] },
        link: {
          openOnClick: false,
          autolink: true,
          defaultProtocol: "https",
          HTMLAttributes: { target: "_blank", rel: "noopener noreferrer nofollow" },
        },
      }),
      TaskList,
      TaskItem.configure({ nested: true }),
      Placeholder.configure({ placeholder: "Start writing…" }),
    ],
    content: initialHtml || "",
    editorProps: {
      attributes: {
        class: "tiptap",
        "aria-label": "Note content",
        spellcheck: "true",
      },
    },
    onUpdate: ({ editor: instance }) => {
      onChangeRef.current(instance.getHTML());
    },
  });

  useEffect(() => {
    if (!editor) return;
    const rerender = () => forceRender();
    editor.on("transaction", rerender);
    editor.on("selectionUpdate", rerender);
    return () => {
      editor.off("transaction", rerender);
      editor.off("selectionUpdate", rerender);
    };
  }, [editor]);

  const lastSync = useRef(syncVersion);
  useEffect(() => {
    if (!editor || syncVersion === lastSync.current) return;
    lastSync.current = syncVersion;
    editor.commands.setContent(initialHtml || "", { emitUpdate: false });
  }, [editor, syncVersion, initialHtml]);

  const [linkOpen, setLinkOpen] = useState(false);
  const [linkValue, setLinkValue] = useState("");
  const [linkError, setLinkError] = useState("");
  const linkInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!linkOpen) return;
    const timer = window.setTimeout(() => linkInputRef.current?.focus(), 20);
    return () => window.clearTimeout(timer);
  }, [linkOpen]);

  function openLinkDialog() {
    if (!editor) return;
    setLinkValue((editor.getAttributes("link").href as string | undefined) ?? "");
    setLinkError("");
    setLinkOpen(true);
  }

  function applyLink(event: React.FormEvent) {
    event.preventDefault();
    if (!editor) return;
    const raw = linkValue.trim();
    if (!raw) {
      editor.chain().focus().extendMarkRange("link").unsetLink().run();
      setLinkOpen(false);
      return;
    }
    const withProtocol = /^[a-z][a-z0-9+.-]*:/i.test(raw) ? raw : `https://${raw}`;
    if (!/^(https?:|mailto:)/i.test(withProtocol)) {
      setLinkError("Use an http(s) or mailto link.");
      return;
    }
    editor.chain().focus().extendMarkRange("link").setLink({ href: withProtocol }).run();
    setLinkOpen(false);
  }

  if (!editor) {
    return <div className="h-[320px] animate-pulse rounded-xl bg-surface-2/40" aria-hidden />;
  }

  const active = {
    bold: editor.isActive("bold"),
    italic: editor.isActive("italic"),
    underline: editor.isActive("underline"),
    strike: editor.isActive("strike"),
    code: editor.isActive("code"),
    h2: editor.isActive("heading", { level: 2 }),
    h3: editor.isActive("heading", { level: 3 }),
    bullet: editor.isActive("bulletList"),
    ordered: editor.isActive("orderedList"),
    task: editor.isActive("taskList"),
    quote: editor.isActive("blockquote"),
    codeBlock: editor.isActive("codeBlock"),
    link: editor.isActive("link"),
  };

  return (
    <div>
      <div
        role="toolbar"
        aria-label="Text formatting"
        className="mb-5 flex flex-wrap items-center gap-0.5 rounded-xl border border-line bg-surface-2/40 p-1.5"
      >
        <ToolbarButton
          label="Bold"
          active={active.bold}
          onClick={() => editor.chain().focus().toggleBold().run()}
        >
          <Bold size={15} />
        </ToolbarButton>
        <ToolbarButton
          label="Italic"
          active={active.italic}
          onClick={() => editor.chain().focus().toggleItalic().run()}
        >
          <Italic size={15} />
        </ToolbarButton>
        <ToolbarButton
          label="Underline"
          active={active.underline}
          onClick={() => editor.chain().focus().toggleUnderline().run()}
        >
          <Underline size={15} />
        </ToolbarButton>
        <ToolbarButton
          label="Strikethrough"
          active={active.strike}
          onClick={() => editor.chain().focus().toggleStrike().run()}
        >
          <Strikethrough size={15} />
        </ToolbarButton>
        <ToolbarButton
          label="Inline code"
          active={active.code}
          onClick={() => editor.chain().focus().toggleCode().run()}
        >
          <Code size={15} />
        </ToolbarButton>

        <Divider />

        <ToolbarButton
          label="Heading 2"
          active={active.h2}
          onClick={() => editor.chain().focus().toggleHeading({ level: 2 }).run()}
        >
          <Heading2 size={15} />
        </ToolbarButton>
        <ToolbarButton
          label="Heading 3"
          active={active.h3}
          onClick={() => editor.chain().focus().toggleHeading({ level: 3 }).run()}
        >
          <Heading3 size={15} />
        </ToolbarButton>

        <Divider />

        <ToolbarButton
          label="Bullet list"
          active={active.bullet}
          onClick={() => editor.chain().focus().toggleBulletList().run()}
        >
          <List size={15} />
        </ToolbarButton>
        <ToolbarButton
          label="Numbered list"
          active={active.ordered}
          onClick={() => editor.chain().focus().toggleOrderedList().run()}
        >
          <ListOrdered size={15} />
        </ToolbarButton>
        <ToolbarButton
          label="Checklist"
          active={active.task}
          onClick={() => editor.chain().focus().toggleTaskList().run()}
        >
          <ListTodo size={15} />
        </ToolbarButton>

        <Divider />

        <ToolbarButton
          label="Quote"
          active={active.quote}
          onClick={() => editor.chain().focus().toggleBlockquote().run()}
        >
          <Quote size={15} />
        </ToolbarButton>
        <ToolbarButton
          label="Code block"
          active={active.codeBlock}
          onClick={() => editor.chain().focus().toggleCodeBlock().run()}
        >
          <SquareCode size={15} />
        </ToolbarButton>
        <ToolbarButton
          label="Divider"
          onClick={() => editor.chain().focus().setHorizontalRule().run()}
        >
          <Minus size={15} />
        </ToolbarButton>
        <ToolbarButton label="Link" active={active.link} onClick={openLinkDialog}>
          <Link2 size={15} />
        </ToolbarButton>
        {active.link && (
          <ToolbarButton
            label="Remove link"
            onClick={() => editor.chain().focus().extendMarkRange("link").unsetLink().run()}
          >
            <Unlink size={15} />
          </ToolbarButton>
        )}

        <Divider />

        <ToolbarButton
          label="Undo"
          onClick={() => editor.chain().focus().undo().run()}
          disabled={!editor.can().undo()}
        >
          <Undo2 size={15} />
        </ToolbarButton>
        <ToolbarButton
          label="Redo"
          onClick={() => editor.chain().focus().redo().run()}
          disabled={!editor.can().redo()}
        >
          <Redo2 size={15} />
        </ToolbarButton>
      </div>

      <div className="nv-editor">
        <EditorContent editor={editor} />
      </div>

      {linkOpen && (
        <div
          className="nv-fade fixed inset-0 z-[110] flex items-center justify-center bg-[var(--overlay)] p-4"
          onMouseDown={(e) => {
            if (e.target === e.currentTarget) setLinkOpen(false);
          }}
        >
          <form
            onSubmit={applyLink}
            className="w-full max-w-[380px] rounded-2xl border border-line bg-surface p-5 shadow-[var(--shadow-float)]"
            role="dialog"
            aria-modal="true"
            aria-label="Add a link"
          >
            <h2 className="font-display text-[22px] font-medium tracking-[-0.02em]">Add a link</h2>
            <p className="mt-1 text-[12.5px] text-ink-3">
              Leave the field empty to remove the link.
            </p>
            <input
              type="text"
              value={linkValue}
              onChange={(e) => {
                setLinkValue(e.target.value);
                setLinkError("");
              }}
              placeholder="https://example.com"
              className="mt-4 h-10 w-full rounded-lg border border-line-2 bg-surface px-3 text-[14px] outline-none focus:border-accent focus:ring-[3px] focus:ring-accent/15"
              ref={linkInputRef}
            />
            {linkError && <p className="mt-2 text-[12px] text-danger">{linkError}</p>}
            <div className="mt-4 flex justify-end gap-2">
              <button
                type="button"
                className={buttonStyles("ghost", "sm")}
                onClick={() => setLinkOpen(false)}
              >
                Cancel
              </button>
              <button type="submit" className={buttonStyles("primary", "sm")}>
                Apply link
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
}

function Divider() {
  return <span className="mx-1 h-5 w-px flex-none bg-line" aria-hidden />;
}

function ToolbarButton({
  label,
  active,
  disabled,
  onClick,
  children,
}: {
  label: string;
  active?: boolean;
  disabled?: boolean;
  onClick: () => void;
  children: React.ReactNode;
}) {
  return (
    <button
      type="button"
      title={label}
      aria-label={label}
      aria-pressed={active || undefined}
      disabled={disabled}
      onMouseDown={(e) => e.preventDefault()}
      onClick={onClick}
      className={cn(
        "inline-flex h-9 w-9 items-center justify-center rounded-lg text-ink-2 transition-colors hover:bg-surface hover:text-ink disabled:opacity-30 sm:h-8 sm:w-8",
        active && "bg-accent-soft text-accent hover:bg-accent-soft hover:text-accent",
      )}
    >
      {children}
    </button>
  );
}
