import { cn } from "@/lib/utils";

const DOT_COLORS = [
  "#1F4B99",
  "#2E6A4E",
  "#8A5A10",
  "#B3382C",
  "#2B5F75",
  "#7A4B2A",
  "#6B3F5E",
  "#3D4A5C",
];

function dotColor(tag: string): string {
  let hash = 0;
  for (let i = 0; i < tag.length; i++) hash = (hash * 31 + tag.charCodeAt(i)) | 0;
  return DOT_COLORS[Math.abs(hash) % DOT_COLORS.length] ?? DOT_COLORS[0]!;
}

export function TagPill({
  tag,
  className,
  active,
}: {
  tag: string;
  className?: string;
  active?: boolean;
}) {
  return (
    <span
      className={cn(
        "inline-flex max-w-full items-center gap-1.5 rounded-md border px-1.5 py-0.5 text-[11.5px] leading-[1.5] font-medium",
        active
          ? "border-accent/30 bg-accent-soft text-accent"
          : "border-line bg-surface text-ink-2",
        className,
      )}
    >
      <span
        aria-hidden
        className="h-1.5 w-1.5 flex-none rounded-full"
        style={{ background: dotColor(tag) }}
      />
      <span className="truncate">{tag}</span>
    </span>
  );
}
