"use client";

import type { Drawing, DrawingStroke, DrawingTool } from "@notesvault/shared";
import { DRAW_COLORS } from "@notesvault/shared";
import { Eraser, Highlighter, Pencil, PenLine, Redo2, Trash2, Undo2 } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { drawStroke, eraseStrokesAt } from "@/lib/drawing";
import { cn } from "@/lib/utils";

interface DrawEditorProps {
  initialDrawing: Drawing | null;
  syncVersion: number;
  onChange: (drawing: Drawing | null) => void;
}

type ActiveTool = DrawingTool | "eraser";
type ToolOption = { tool: ActiveTool; color: string; size: number };

const TOOLS: Array<{ id: DrawingTool; label: string; icon: React.ReactNode }> = [
  { id: "pen", label: "Pen", icon: <PenLine size={14} /> },
  { id: "pencil", label: "Pencil", icon: <Pencil size={14} /> },
  { id: "marker", label: "Marker", icon: <Highlighter size={14} /> },
];

export function DrawEditor({ initialDrawing, syncVersion, onChange }: DrawEditorProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const strokesRef = useRef<DrawingStroke[]>(initialDrawing?.strokes ?? []);
  const pastRef = useRef<DrawingStroke[][]>([]);
  const futureRef = useRef<DrawingStroke[][]>([]);
  const optionsRef = useRef<ToolOption>({ tool: "pen", color: DRAW_COLORS[0], size: 4 });
  const onChangeRef = useRef(onChange);
  const controllerRef = useRef<{
    undo: () => void;
    redo: () => void;
    clear: () => void;
  } | null>(null);

  const [tool, setTool] = useState<ActiveTool>("pen");
  const [color, setColor] = useState<string>(DRAW_COLORS[0]);
  const [size, setSize] = useState(4);
  const [strokeCount, setStrokeCount] = useState(strokesRef.current.length);
  const [historyTick, setHistoryTick] = useState(0);
  const [customColor, setCustomColor] = useState("#7A4B2A");

  useEffect(() => {
    onChangeRef.current = onChange;
  }, [onChange]);

  useEffect(() => {
    optionsRef.current = { tool, color, size };
  }, [tool, color, size]);

  useEffect(() => {
    const canvas = canvasRef.current;
    const wrap = wrapRef.current;
    if (!canvas || !wrap) return;

    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    let width = 0;
    let height = 0;
    let dpr = 1;
    let raf = 0;
    let activePointer: number | null = null;
    let live: DrawingStroke | null = null;
    let erasing = false;
    let eraseBase: DrawingStroke[] = [];
    let didErase = false;

    const paint = () => {
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, width, height);
      for (const stroke of strokesRef.current) {
        drawStroke(ctx, stroke, stroke.points, width, height);
      }
      if (live) drawStroke(ctx, live, live.points, width, height);
    };

    const schedulePaint = () => {
      if (raf) return;
      raf = window.requestAnimationFrame(() => {
        raf = 0;
        paint();
      });
    };

    const resize = () => {
      const rect = wrap.getBoundingClientRect();
      width = Math.max(1, Math.floor(rect.width));
      height = Math.max(1, Math.floor(rect.height));
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      paint();
    };

    const normalize = (event: PointerEvent) => {
      const rect = canvas.getBoundingClientRect();
      const x = Math.min(1, Math.max(0, (event.clientX - rect.left) / rect.width));
      const y = Math.min(1, Math.max(0, (event.clientY - rect.top) / rect.height));
      const pressure = event.pointerType === "mouse" ? 0.5 : event.pressure || 0.5;
      return [x, y, pressure] as [number, number, number];
    };

    const emit = (strokes: DrawingStroke[]) => {
      setStrokeCount(strokes.length);
      onChangeRef.current(strokes.length ? { version: 1, strokes } : null);
    };

    const pushHistory = (snapshot: DrawingStroke[]) => {
      pastRef.current.push(snapshot);
      if (pastRef.current.length > 60) pastRef.current.shift();
      futureRef.current = [];
      setHistoryTick((t) => t + 1);
    };

    const eraseAt = (point: [number, number, number]) => {
      const { size: brushSize } = optionsRef.current;
      const radius = (7 + brushSize * 2.1) / Math.max(width, 1);
      const result = eraseStrokesAt(strokesRef.current, point[0], point[1], radius, height / width);
      if (!result.changed) return;
      strokesRef.current = result.strokes;
      didErase = true;
      setStrokeCount(result.strokes.length);
      schedulePaint();
    };

    const onPointerDown = (event: PointerEvent) => {
      if (activePointer !== null) return;
      if (event.button !== 0 && event.pointerType === "mouse") return;
      event.preventDefault();
      activePointer = event.pointerId;
      canvas.setPointerCapture(event.pointerId);
      const point = normalize(event);
      const opts = optionsRef.current;
      if (opts.tool === "eraser") {
        erasing = true;
        eraseBase = strokesRef.current;
        didErase = false;
        eraseAt(point);
      } else {
        live = {
          tool: opts.tool,
          color: opts.color,
          size: opts.size,
          points: [point],
        };
        schedulePaint();
      }
    };

    const onPointerMove = (event: PointerEvent) => {
      if (activePointer !== event.pointerId) return;
      event.preventDefault();
      if (erasing) {
        eraseAt(normalize(event));
        return;
      }
      if (!live) return;
      const coalesced = event.getCoalescedEvents?.() ?? [event];
      for (const evt of coalesced) {
        const point = normalize(evt);
        const last = live.points[live.points.length - 1];
        if (
          last &&
          Math.abs(last[0] - point[0]) < 0.0004 &&
          Math.abs(last[1] - point[1]) < 0.0004
        ) {
          continue;
        }
        if (live.points.length >= 4000) break;
        live.points.push(point);
      }
      schedulePaint();
    };

    const finish = (event: PointerEvent) => {
      if (activePointer !== event.pointerId) return;
      activePointer = null;
      try {
        canvas.releasePointerCapture(event.pointerId);
      } catch {
        // pointer may already be released
      }
      if (erasing) {
        if (didErase) {
          pushHistory(eraseBase);
          emit(strokesRef.current);
          schedulePaint();
        }
        erasing = false;
        eraseBase = [];
        didErase = false;
        return;
      }
      if (live) {
        pushHistory(strokesRef.current);
        strokesRef.current = [...strokesRef.current, live];
        live = null;
        emit(strokesRef.current);
        schedulePaint();
      }
    };

    const onPointerCancel = (event: PointerEvent) => {
      if (activePointer !== event.pointerId) return;
      activePointer = null;
      live = null;
      erasing = false;
      eraseBase = [];
      didErase = false;
      paint();
    };

    canvas.addEventListener("pointerdown", onPointerDown);
    canvas.addEventListener("pointermove", onPointerMove);
    canvas.addEventListener("pointerup", finish);
    canvas.addEventListener("pointercancel", onPointerCancel);

    const observer = new ResizeObserver(resize);
    observer.observe(wrap);
    resize();

    controllerRef.current = {
      undo: () => {
        const previous = pastRef.current.pop();
        if (!previous) return;
        futureRef.current.push(strokesRef.current);
        strokesRef.current = previous;
        emit(previous);
        schedulePaint();
        setHistoryTick((t) => t + 1);
      },
      redo: () => {
        const next = futureRef.current.pop();
        if (!next) return;
        pastRef.current.push(strokesRef.current);
        strokesRef.current = next;
        emit(next);
        schedulePaint();
        setHistoryTick((t) => t + 1);
      },
      clear: () => {
        if (strokesRef.current.length === 0) return;
        pushHistory(strokesRef.current);
        strokesRef.current = [];
        emit([]);
        schedulePaint();
      },
    };

    return () => {
      cancelAnimationFrame(raf);
      observer.disconnect();
      canvas.removeEventListener("pointerdown", onPointerDown);
      canvas.removeEventListener("pointermove", onPointerMove);
      canvas.removeEventListener("pointerup", finish);
      canvas.removeEventListener("pointercancel", onPointerCancel);
      controllerRef.current = null;
    };
  }, []);

  // Reset when the parent loads a different snapshot (server version, restored draft)
  const lastSync = useRef(syncVersion);
  useEffect(() => {
    if (syncVersion === lastSync.current) return;
    lastSync.current = syncVersion;
    strokesRef.current = initialDrawing?.strokes ?? [];
    pastRef.current = [];
    futureRef.current = [];
    setStrokeCount(strokesRef.current.length);
    setHistoryTick((t) => t + 1);
    const canvas = canvasRef.current;
    const wrap = wrapRef.current;
    if (!canvas || !wrap) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    const width = wrap.clientWidth;
    const height = wrap.clientHeight;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    ctx.clearRect(0, 0, width, height);
    for (const stroke of strokesRef.current) {
      drawStroke(ctx, stroke, stroke.points, width, height);
    }
  }, [syncVersion, initialDrawing]);

  // Undo / redo while drawing
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const mod = e.metaKey || e.ctrlKey;
      if (!mod || e.key.toLowerCase() !== "z") return;
      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.isContentEditable)
      ) {
        return;
      }
      e.preventDefault();
      if (e.shiftKey) controllerRef.current?.redo();
      else controllerRef.current?.undo();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const canUndo = pastRef.current.length > 0;
  const canRedo = futureRef.current.length > 0;
  // historyTick keeps the two flags above fresh after ref-only mutations
  void historyTick;

  return (
    <div className="overflow-hidden rounded-xl border border-line bg-canvas">
      <div className="flex flex-wrap items-center gap-1 border-b border-line bg-surface-2/40 px-2 py-1.5">
        {TOOLS.map((t) => (
          <button
            key={t.id}
            type="button"
            onClick={() => setTool(t.id)}
            aria-pressed={tool === t.id}
            title={t.label}
            className={cn(
              "inline-flex h-8 items-center gap-1.5 rounded-lg px-2.5 text-[12px] font-medium transition-colors",
              tool === t.id
                ? "bg-accent text-accent-fg"
                : "text-ink-2 hover:bg-surface hover:text-ink",
            )}
          >
            {t.icon}
            <span className="hidden sm:inline">{t.label}</span>
          </button>
        ))}
        <button
          type="button"
          onClick={() => setTool("eraser")}
          aria-pressed={tool === "eraser"}
          title="Eraser"
          className={cn(
            "inline-flex h-8 items-center gap-1.5 rounded-lg px-2.5 text-[12px] font-medium transition-colors",
            tool === "eraser"
              ? "bg-accent text-accent-fg"
              : "text-ink-2 hover:bg-surface hover:text-ink",
          )}
        >
          <Eraser size={14} />
          <span className="hidden sm:inline">Eraser</span>
        </button>

        <span className="mx-1 h-5 w-px flex-none bg-line" aria-hidden />

        <span className="flex items-center gap-1">
          {DRAW_COLORS.map((preset) => (
            <button
              key={preset}
              type="button"
              onClick={() => {
                setColor(preset);
                setTool((current) => (current === "eraser" ? "pen" : current));
              }}
              aria-label={`Use colour ${preset}`}
              aria-pressed={color === preset}
              className={cn(
                "h-[17px] w-[17px] flex-none rounded-full border border-black/10 transition-transform hover:scale-110",
                color === preset && "ring-2 ring-accent ring-offset-2 ring-offset-surface-2",
              )}
              style={{ background: preset }}
            />
          ))}
          <label
            className={cn(
              "relative h-[17px] w-[17px] flex-none cursor-pointer overflow-hidden rounded-full border border-dashed border-line-2",
              !DRAW_COLORS.includes(color as (typeof DRAW_COLORS)[number]) &&
                "ring-2 ring-accent ring-offset-2 ring-offset-surface-2",
            )}
            title="Custom colour"
          >
            <input
              type="color"
              value={customColor}
              aria-label="Custom colour"
              className="absolute inset-0 h-full w-full cursor-pointer opacity-0"
              onChange={(e) => {
                setCustomColor(e.target.value);
                setColor(e.target.value.toUpperCase());
                setTool((current) => (current === "eraser" ? "pen" : current));
              }}
            />
            <span
              className="pointer-events-none absolute inset-0"
              style={{
                background: `conic-gradient(#C2671A, #2F6B4F, #1F4B99, #B3382C, #C2671A)`,
              }}
            />
          </label>
        </span>

        <span className="mx-1 h-5 w-px flex-none bg-line" aria-hidden />

        <span className="flex items-center gap-2">
          <span
            className="h-2 w-2 flex-none rounded-full bg-ink"
            style={{ transform: `scale(${0.6 + size * 0.09})` }}
            aria-hidden
          />
          <input
            type="range"
            min={1}
            max={12}
            step={1}
            value={size}
            onChange={(e) => setSize(Number(e.target.value))}
            className="nv-range w-[72px]"
            aria-label="Brush size"
          />
        </span>

        <span className="ml-auto flex items-center gap-0.5">
          <button
            type="button"
            title="Undo"
            aria-label="Undo"
            disabled={!canUndo}
            onClick={() => controllerRef.current?.undo()}
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg text-ink-2 transition-colors hover:bg-surface hover:text-ink disabled:opacity-30"
          >
            <Undo2 size={14} />
          </button>
          <button
            type="button"
            title="Redo"
            aria-label="Redo"
            disabled={!canRedo}
            onClick={() => controllerRef.current?.redo()}
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg text-ink-2 transition-colors hover:bg-surface hover:text-ink disabled:opacity-30"
          >
            <Redo2 size={14} />
          </button>
          <button
            type="button"
            title="Clear drawing"
            aria-label="Clear drawing"
            onClick={() => controllerRef.current?.clear()}
            className="inline-flex h-8 w-8 items-center justify-center rounded-lg text-ink-2 transition-colors hover:bg-danger-soft hover:text-danger"
          >
            <Trash2 size={14} />
          </button>
        </span>
      </div>

      <div ref={wrapRef} className="relative h-[min(54svh,520px)] min-h-[300px] w-full">
        <canvas
          ref={canvasRef}
          className={cn(
            "absolute inset-0 block h-full w-full touch-none",
            tool === "eraser" ? "cursor-cell" : "cursor-crosshair",
          )}
          aria-label="Drawing canvas"
        />
        {strokeCount === 0 && (
          <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
            <p className="text-[13px] text-ink-3/70">Pick a tool and draw inside the note.</p>
          </div>
        )}
      </div>
    </div>
  );
}
