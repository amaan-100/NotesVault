"use client";

import { DRAW_COLORS } from "@notesvault/shared";
import { Eraser, Highlighter, Pencil, PenLine, Redo2, Trash2, Undo2 } from "lucide-react";
import { useEffect, useRef } from "react";
import { makeDemoSketch } from "@/lib/demo-sketch";
import { drawingPointCount, renderDrawing } from "@/lib/drawing";

const SKETCH = makeDemoSketch();
const TOTAL_POINTS = drawingPointCount(SKETCH);

function ToolButton({
  label,
  active,
  showLabel,
  children,
}: {
  label: string;
  active?: boolean;
  showLabel?: boolean;
  children: React.ReactNode;
}) {
  return (
    <span
      aria-hidden
      className={`inline-flex h-8 flex-none items-center gap-1.5 rounded-lg px-2 text-[11.5px] font-medium ${
        active ? "bg-accent text-accent-fg" : "text-ink-2"
      }`}
    >
      {children}
      {showLabel && <span className="hidden sm:inline">{label}</span>}
    </span>
  );
}

export function DrawDemo() {
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const visibleRef = useRef<number>(TOTAL_POINTS);

  useEffect(() => {
    const wrap = wrapRef.current;
    const canvas = canvasRef.current;
    if (!wrap || !canvas) return;

    const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
    let raf = 0;
    let started = false;

    const paint = (visible: number) => {
      const width = wrap.clientWidth;
      const height = wrap.clientHeight;
      if (width === 0 || height === 0) return;
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      const ctx = canvas.getContext("2d");
      if (!ctx) return;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      renderDrawing(ctx, SKETCH, width, height, visible);
    };

    visibleRef.current = reduced ? TOTAL_POINTS : 0;
    paint(visibleRef.current);

    const onResize = () => paint(visibleRef.current);
    const observer = new ResizeObserver(onResize);
    observer.observe(wrap);

    let intersection: IntersectionObserver | null = null;
    if (!reduced) {
      intersection = new IntersectionObserver(
        (entries) => {
          for (const entry of entries) {
            if (!entry.isIntersecting || started) continue;
            started = true;
            const start = performance.now();
            const duration = 2600;
            const tick = (now: number) => {
              const t = Math.min(1, (now - start) / duration);
              const eased = 1 - (1 - t) * (1 - t);
              visibleRef.current = Math.floor(eased * TOTAL_POINTS);
              paint(visibleRef.current);
              if (t < 1) raf = requestAnimationFrame(tick);
            };
            raf = requestAnimationFrame(tick);
          }
        },
        { threshold: 0.3 },
      );
      intersection.observe(wrap);
    }

    return () => {
      cancelAnimationFrame(raf);
      intersection?.disconnect();
      observer.disconnect();
    };
  }, []);

  const swatches = DRAW_COLORS.slice(0, 8);

  return (
    <div className="overflow-hidden rounded-[18px] border border-line-2 bg-surface shadow-[var(--shadow-soft)]">
      <div
        className="nv-scroll flex items-center gap-1 overflow-x-auto border-b border-line px-2.5 py-2.5"
        aria-hidden
      >
        <ToolButton label="Pen" active showLabel>
          <PenLine size={13} />
        </ToolButton>
        <ToolButton label="Pencil">
          <Pencil size={13} />
        </ToolButton>
        <ToolButton label="Marker">
          <Highlighter size={13} />
        </ToolButton>
        <ToolButton label="Eraser">
          <Eraser size={13} />
        </ToolButton>
        <span className="mx-1 h-5 w-px flex-none bg-line" />
        <span className="flex flex-none items-center gap-1">
          {swatches.map((color, i) => (
            <span
              key={color}
              className={`h-[18px] w-[18px] flex-none rounded-full ${
                i === 6 ? "ring-2 ring-accent ring-offset-2 ring-offset-surface" : ""
              }`}
              style={{ background: color }}
            />
          ))}
        </span>
        <span className="mx-1 h-5 w-px flex-none bg-line" />
        <span className="flex flex-none items-center gap-1.5 px-1">
          <span className="h-1.5 w-1.5 rounded-full bg-ink" />
          <span className="h-[3px] w-12 rounded-full bg-line-2">
            <span className="block h-full w-1/2 rounded-full bg-ink/60" />
          </span>
        </span>
        <span className="ml-auto flex flex-none items-center gap-0.5 pl-1 text-ink-2">
          <span className="flex h-8 w-8 items-center justify-center rounded-lg">
            <Undo2 size={14} />
          </span>
          <span className="flex h-8 w-8 items-center justify-center rounded-lg opacity-40">
            <Redo2 size={14} />
          </span>
          <span className="flex h-8 w-8 items-center justify-center rounded-lg text-danger">
            <Trash2 size={14} />
          </span>
        </span>
      </div>

      <div
        ref={wrapRef}
        className="relative h-[320px] w-full bg-canvas sm:h-[380px]"
        style={{
          backgroundImage:
            "radial-gradient(circle, color-mix(in srgb, var(--ink) 13%, transparent) 1px, transparent 1px)",
          backgroundSize: "22px 22px",
        }}
      >
        <canvas
          ref={canvasRef}
          className="absolute inset-0 block h-full w-full"
          role="img"
          aria-label="A hand-drawn sketch of a coffee cup with steam, a sparkle and a marker underline"
        />
      </div>
    </div>
  );
}
