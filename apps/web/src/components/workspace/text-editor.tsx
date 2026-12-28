"use client";

import Placeholder from "@tiptap/extension-placeholder";
import TaskItem from "@tiptap/extension-task-item";
import TaskList from "@tiptap/extension-task-list";
import { EditorContent, useEditor } from "@tiptap/react";
import StarterKit from "@tiptap/starter-kit";
import {
  Bold,
  Code,
  Ellipsis,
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
  const [moreOpen, setMoreOpen] = useState(false);
  const linkInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (!linkOpen) return;
    const timer = window.setTimeout(() => linkInputRef.current?.focus(), 20);
    return () => window.clearTimeout(timer);
  }, [linkOpen]);

  useEffect(() => {
    if (!moreOpen) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.stopPropagation();
        setMoreOpen(false);
      }
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [moreOpen]);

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

  type MenuItem = {
    id: string;
    label: string;
    icon: React.ReactNode;
    active?: boolean;
    disabled?: boolean;
    run: () => void;
  };
  const quickIds = new Set(["bold", "italic", "underline"]);
  const menuGroups: Array<{ id: string; title: string; items: MenuItem[] }> = [
    {
      id: "inline",
      title: "Text",
      items: [
        {
          id: "bold",
          label: "Bold",
          icon: <Bold size={15} />,
          active: active.bold,
          run: () => editor.chain().focus().toggleBold().run(),
        },
        {
          id: "italic",
          label: "Italic",
          icon: <Italic size={15} />,
          active: active.italic,
          run: () => editor.chain().focus().toggleItalic().run(),
        },
        {
          id: "underline",
          label: "Underline",
          icon: <Underline size={15} />,
          active: active.underline,
          run: () => editor.chain().focus().toggleUnderline().run(),
        },
        {
          id: "strike",
          label: "Strikethrough",
          icon: <Strikethrough size={15} />,
          active: active.strike,
          run: () => editor.chain().focus().toggleStrike().run(),
        },
        {
          id: "code",
          label: "Inline code",
          icon: <Code size={15} />,
          active: active.code,
          run: () => editor.chain().focus().toggleCode().run(),
        },
      ],
    },
    {
      id: "blocks",
      title: "Blocks",
      items: [
        {
          id: "h2",
          label: "Heading 2",
          icon: <Heading2 size={15} />,
          active: active.h2,
          run: () => editor.chain().focus().toggleHeading({ level: 2 }).run(),
        },
        {
          id: "h3",
          label: "Heading 3",
          icon: <Heading3 size={15} />,
          active: active.h3,
          run: () => editor.chain().focus().toggleHeading({ level: 3 }).run(),
        },
        {
          id: "bullet",
          label: "Bullet list",
          icon: <List size={15} />,
          active: active.bullet,
          run: () => editor.chain().focus().toggleBulletList().run(),
        },
        {
          id: "ordered",
          label: "Numbered list",
          icon: <ListOrdered size={15} />,
          active: active.ordered,
          run: () => editor.chain().focus().toggleOrderedList().run(),
        },
        {
          id: "task",
          label: "Checklist",
          icon: <ListTodo size={15} />,
          active: active.task,
          run: () => editor.chain().focus().toggleTaskList().run(),
        },
        {
          id: "quote",
          label: "Quote",
          icon: <Quote size={15} />,
          active: active.quote,
          run: () => editor.chain().focus().toggleBlockquote().run(),
        },
        {
          id: "codeBlock",
          label: "Code block",
          icon: <SquareCode size={15} />,
          active: active.codeBlock,
          run: () => editor.chain().focus().toggleCodeBlock().run(),
        },
      ],
    },
    {
      id: "insert",
      title: "Insert",
      items: [
        {
          id: "divider",
          label: "Divider",
          icon: <Minus size={15} />,
          run: () => editor.chain().focus().setHorizontalRule().run(),
        },
        {
          id: "link",
          label: "Link",
          icon: <Link2 size={15} />,
          active: active.link,
          run: openLinkDialog,
        },
        ...(active.link
          ? [
              {
                id: "unlink",
                label: "Remove link",
                icon: <Unlink size={15} />,
                run: () => editor.chain().focus().extendMarkRange("link").unsetLink().run(),
              },
            ]
          : []),
      ],
    },
  ];
  const quickItems = menuGroups[0]?.items.filter((item) => quickIds.has(item.id)) ?? [];

  return (
    <div className="@container">
      <div className="relative mb-4">
        <div
          role="toolbar"
          aria-label="Text formatting"
          className="flex min-h-[42px] items-center gap-1 rounded-xl border border-line bg-surface-2/40 p-1.5"
        >
          {/* Compact bar: used when the editor pane is narrow or on phones */}
          <div className="flex min-w-0 flex-1 items-center gap-0.5 @2xl:hidden">
            {quickItems.map((item) => (
              <ToolbarButton
                key={item.id}
                label={item.label}
                active={item.active}
                disabled={item.disabled}
                onClick={item.run}
              >
                {item.icon}
              </ToolbarButton>
            ))}
            <span className="mx-0.5 h-5 w-px flex-none bg-line" aria-hidden />
            <button
              type="button"
              title="More formatting"
              aria-label="More formatting"
              aria-haspopup="menu"
              aria-expanded={moreOpen}
              onMouseDown={(event) => event.preventDefault()}
              onClick={() => setMoreOpen((value) => !value)}
              className={cn(
                "inline-flex h-9 items-center gap-1 rounded-lg px-2 text-[12px] font-medium text-ink-2 transition-colors hover:bg-surface hover:text-ink sm:h-8",
                moreOpen && "bg-surface text-ink",
              )}
            >
              <Ellipsis size={15} />
              More
            </button>
            <span className="ml-auto flex items-center gap-0.5">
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
            </span>
          </div>

          {/* Full toolbar: used when the editor pane is wide */}
          <div className="hidden min-w-0 flex-1 items-center gap-0.5 @2xl:flex">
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
        </div>

        {moreOpen && (
          <>
            <button
              type="button"
              aria-label="Close formatting menu"
              tabIndex={-1}
              className="fixed inset-0 z-20 cursor-default"
              onClick={() => setMoreOpen(false)}
            />
            <div
              role="menu"
              aria-label="Formatting options"
              className="nv-pop absolute top-full left-0 z-30 mt-1.5 w-[min(340px,calc(100vw-2rem))] origin-top-left rounded-xl border border-line bg-surface p-2 shadow-[var(--shadow-float)]"
            >
              {menuGroups.map((group, index) => {
                const items = group.items.filter((item) => !quickIds.has(item.id));
                if (items.length === 0) return null;
                return (
                  <div
                    key={group.id}
                    className={cn(index > 0 && "mt-1.5 border-t border-line pt-1.5")}
                  >
                    <p className="px-2 pb-1 text-[10.5px] font-semibold tracking-[0.12em] text-ink-3 uppercase">
                      {group.title}
                    </p>
                    <div className="grid grid-cols-2 gap-0.5">
                      {items.map((item) => (
                        <button
                          key={item.id}
                          type="button"
                          role="menuitem"
                          disabled={item.disabled}
                          onMouseDown={(event) => event.preventDefault()}
                          onClick={() => {
                            item.run();
                            setMoreOpen(false);
                          }}
                          className={cn(
                            "flex h-10 items-center gap-2 rounded-lg px-2 text-left text-[13px] text-ink-2 transition-colors hover:bg-surface-2 hover:text-ink disabled:opacity-40",
                            item.active &&
                              "bg-accent-soft text-accent hover:bg-accent-soft hover:text-accent",
                          )}
                        >
                          <span className="flex h-7 w-7 flex-none items-center justify-center rounded-md border border-line/70 bg-bg/60">
                            {item.icon}
                          </span>
                          <span className="truncate">{item.label}</span>
                        </button>
                      ))}
                    </div>
                  </div>
                );
              })}
            </div>
          </>
        )}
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
            className="nv-pop w-full max-w-[380px] rounded-2xl border border-line bg-surface p-5 shadow-[var(--shadow-float)]"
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
