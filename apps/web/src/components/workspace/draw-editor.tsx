"use client";

import type { Drawing, DrawingPoint, DrawingStroke, DrawingTool } from "@notesvault/shared";
import { DRAW_COLORS } from "@notesvault/shared";
import {
  Download,
  Eraser,
  Highlighter,
  LoaderCircle,
  Pencil,
  PenLine,
  Redo2,
  Shapes,
  Trash2,
  Undo2,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import {
  adaptInkColor,
  type DrawViewport,
  drawStroke,
  type EraserMode,
  eraseAreaAt,
  eraseStrokesAt,
  fitViewport,
} from "@/lib/drawing";
import {
  recognizeShape,
  SHAPE_RECOGNITION,
  type StrokeLike,
  tryCombineArrow,
} from "@/lib/shape-recognizer";
import { useTheme } from "@/lib/theme";
import { cn } from "@/lib/utils";

interface DrawEditorProps {
  initialDrawing: Drawing | null;
  syncVersion: number;
  onChange: (drawing: Drawing | null) => void;
  onDownloadDrawing: () => void;
  downloadingDrawing?: boolean;
}

type ActiveTool = DrawingTool | "eraser";
type ToolOption = { tool: ActiveTool; color: string; size: number; eraserMode: EraserMode };
type HistoryEntry = { strokes: DrawingStroke[]; aspect: number | null };

const TOOLS: Array<{ id: DrawingTool; label: string; icon: React.ReactNode }> = [
  { id: "pen", label: "Pen", icon: <PenLine size={14} /> },
  { id: "pencil", label: "Pencil", icon: <Pencil size={14} /> },
  { id: "marker", label: "Marker", icon: <Highlighter size={14} /> },
];

/** Turns recognizer output (readonly points) into stored strokes. */
function toDrawingStrokes(strokes: readonly StrokeLike[]): DrawingStroke[] {
  return strokes.map((stroke) => ({
    tool: stroke.tool,
    color: stroke.color,
    size: stroke.size,
    points: stroke.points.map((p) => [p[0], p[1]] as DrawingPoint),
  }));
}

export function DrawEditor({
  initialDrawing,
  syncVersion,
  onChange,
  onDownloadDrawing,
  downloadingDrawing = false,
}: DrawEditorProps) {
  const { resolvedTheme } = useTheme();
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const wrapRef = useRef<HTMLDivElement | null>(null);
  const eraserCursorRef = useRef<HTMLDivElement | null>(null);
  const strokesRef = useRef<DrawingStroke[]>(initialDrawing?.strokes ?? []);
  const aspectRef = useRef<number | null>(initialDrawing?.aspect ?? null);
  const pastRef = useRef<HistoryEntry[]>([]);
  const futureRef = useRef<HistoryEntry[]>([]);
  const optionsRef = useRef<ToolOption>({
    tool: "pen",
    color: DRAW_COLORS[0],
    size: 4,
    eraserMode: "area",
  });
  const themeRef = useRef<"light" | "dark">(resolvedTheme);
  const onChangeRef = useRef(onChange);
  const controllerRef = useRef<{
    undo: () => void;
    redo: () => void;
    clear: () => void;
    repaint: () => void;
  } | null>(null);

  const [tool, setTool] = useState<ActiveTool>("pen");
  const [color, setColor] = useState<string>(DRAW_COLORS[0]);
  const [size, setSize] = useState(4);
  const [strokeCount, setStrokeCount] = useState(strokesRef.current.length);
  const [historyTick, setHistoryTick] = useState(0);
  const [customColor, setCustomColor] = useState("#7A4B2A");
  const [eraserMode, setEraserMode] = useState<EraserMode>(() => {
    try {
      return window.localStorage.getItem("nv-eraser-mode") === "stroke" ? "stroke" : "area";
    } catch {
      return "area";
    }
  });
  const [snapEnabled, setSnapEnabled] = useState(() => {
    try {
      return window.localStorage.getItem("nv-snap-shapes") !== "0";
    } catch {
      return true;
    }
  });
  const snapEnabledRef = useRef(snapEnabled);

  useEffect(() => {
    try {
      window.localStorage.setItem("nv-eraser-mode", eraserMode);
    } catch {
      // ignore storage errors
    }
  }, [eraserMode]);

  useEffect(() => {
    snapEnabledRef.current = snapEnabled;
    try {
      window.localStorage.setItem("nv-snap-shapes", snapEnabled ? "1" : "0");
    } catch {
      // ignore storage errors
    }
  }, [snapEnabled]);

  useEffect(() => {
    onChangeRef.current = onChange;
  }, [onChange]);

  useEffect(() => {
    optionsRef.current = { tool, color, size, eraserMode };
  }, [tool, color, size, eraserMode]);

  themeRef.current = resolvedTheme;
  // biome-ignore lint/correctness/useExhaustiveDependencies: repaint when the theme flips so ink colours adapt
  useEffect(() => {
    controllerRef.current?.repaint();
  }, [resolvedTheme]);

  useEffect(() => {
    const canvas = canvasRef.current;
    const wrap = wrapRef.current;
    if (!canvas || !wrap) return;

    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    let width = 0;
    let height = 0;
    let dpr = 1;
    let viewport: DrawViewport = fitViewport(1, 1, 1.5);
    let raf = 0;
    let activePointer: number | null = null;
    let live: DrawingStroke | null = null;
    let liveSnap: DrawingStroke[] | null = null;
    let holdTimer = 0;
    let erasing = false;
    let eraseBase: DrawingStroke[] = [];
    let didErase = false;
    let lastErasePoint: [number, number] | null = null;

    const computeViewport = () => {
      const aspect = aspectRef.current ?? width / Math.max(height, 1);
      viewport = fitViewport(width, height, aspect);
    };

    const paint = () => {
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, width, height);
      const theme = themeRef.current;
      for (const stroke of strokesRef.current) {
        drawStroke(ctx, stroke, stroke.points, viewport, theme);
      }
      if (liveSnap) {
        for (const stroke of liveSnap) drawStroke(ctx, stroke, stroke.points, viewport, theme);
      } else if (live) {
        drawStroke(ctx, live, live.points, viewport, theme);
      }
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
      computeViewport();
      paint();
    };

    const normalize = (event: PointerEvent) => {
      const rect = canvas.getBoundingClientRect();
      const cssX = event.clientX - rect.left;
      const cssY = event.clientY - rect.top;
      const x = Math.min(1, Math.max(0, (cssX - viewport.ox) / viewport.dw));
      const y = Math.min(1, Math.max(0, (cssY - viewport.oy) / viewport.dh));
      const pressure = event.pointerType === "mouse" ? 0.5 : event.pressure || 0.5;
      return [x, y, pressure] as [number, number, number];
    };

    const emit = (strokes: DrawingStroke[]) => {
      setStrokeCount(strokes.length);
      onChangeRef.current(
        strokes.length ? { version: 1, aspect: aspectRef.current ?? undefined, strokes } : null,
      );
    };

    const pushHistory = (snapshot: DrawingStroke[]) => {
      pastRef.current.push({ strokes: snapshot, aspect: aspectRef.current });
      if (pastRef.current.length > 60) pastRef.current.shift();
      futureRef.current = [];
      setHistoryTick((t) => t + 1);
    };

    const positionEraserCursor = (event: PointerEvent | null, hide = false) => {
      const ring = eraserCursorRef.current;
      if (!ring) return;
      if (hide || !event || optionsRef.current.tool !== "eraser" || event.pointerType === "touch") {
        ring.style.opacity = "0";
        return;
      }
      const rect = canvas.getBoundingClientRect();
      const diameter = (7 + optionsRef.current.size * 2.1) * 2;
      ring.style.width = `${diameter}px`;
      ring.style.height = `${diameter}px`;
      ring.style.transform = `translate(${event.clientX - rect.left - diameter / 2}px, ${
        event.clientY - rect.top - diameter / 2
      }px)`;
      ring.style.opacity = "1";
    };

    const eraseAt = (point: [number, number, number]) => {
      const { size: brushSize, eraserMode: mode } = optionsRef.current;
      const radius = (7 + brushSize * 2.1) / Math.max(viewport.dw, 1);
      const aspect = viewport.dh / viewport.dw;

      if (mode === "stroke") {
        // Whole-stroke eraser: removes every line the eraser touches.
        const result = eraseStrokesAt(strokesRef.current, point[0], point[1], radius, aspect);
        if (!result.changed) return;
        strokesRef.current = result.strokes;
        didErase = true;
        setStrokeCount(result.strokes.length);
        schedulePaint();
        return;
      }

      // Area eraser: erase only the ink under the eraser, sweeping from the last pointer
      // position so fast drags leave no gaps.
      const from = lastErasePoint ?? [point[0], point[1]];
      const dx = point[0] - from[0];
      const dy = point[1] - from[1];
      const distance = Math.hypot(dx, dy * aspect);
      const steps = Math.min(48, Math.max(1, Math.ceil(distance / Math.max(radius * 0.5, 0.0005))));
      let strokes = strokesRef.current;
      let changed = false;
      for (let i = 1; i <= steps; i++) {
        const t = steps === 1 ? 1 : i / steps;
        const result = eraseAreaAt(
          strokes,
          from[0] + dx * t,
          from[1] + dy * t,
          radius,
          aspect,
          viewport.dw,
        );
        if (result.changed) {
          strokes = result.strokes;
          changed = true;
        }
      }
      lastErasePoint = [point[0], point[1]];
      if (!changed) return;
      strokesRef.current = strokes;
      didErase = true;
      setStrokeCount(strokes.length);
      schedulePaint();
    };

    const clearHold = () => {
      if (holdTimer) {
        window.clearTimeout(holdTimer);
        holdTimer = 0;
      }
    };

    // After the pointer stops moving for a beat, try to read the live stroke as a geometric shape
    const scheduleHold = () => {
      clearHold();
      if (!snapEnabledRef.current) return;
      holdTimer = window.setTimeout(() => {
        holdTimer = 0;
        if (!live || erasing || liveSnap || !snapEnabledRef.current) return;
        if (optionsRef.current.tool === "eraser") return;
        const match = recognizeShape(live.points, viewport.dw / viewport.dh, {
          tool: live.tool,
          color: live.color,
          size: live.size,
        });
        if (!match) return;
        liveSnap = toDrawingStrokes(match.strokes);
        schedulePaint();
      }, SHAPE_RECOGNITION.holdMs);
    };

    const onPointerDown = (event: PointerEvent) => {
      if (activePointer !== null) return;
      if (event.button !== 0 && event.pointerType === "mouse") return;
      event.preventDefault();
      positionEraserCursor(event);
      activePointer = event.pointerId;
      try {
        canvas.setPointerCapture(event.pointerId);
      } catch {
        // ignore capture failures
      }
      if (strokesRef.current.length === 0) {
        // Lock the drawing's aspect ratio to the current canvas the moment the first stroke starts
        aspectRef.current = width / Math.max(height, 1);
        computeViewport();
      }
      const point = normalize(event);
      const opts = optionsRef.current;
      if (opts.tool === "eraser") {
        clearHold();
        erasing = true;
        eraseBase = strokesRef.current;
        didErase = false;
        lastErasePoint = null;
        eraseAt(point);
      } else {
        live = {
          tool: opts.tool,
          color: opts.color,
          size: opts.size,
          points: [point],
        };
        liveSnap = null;
        scheduleHold();
        schedulePaint();
      }
    };

    const onPointerMove = (event: PointerEvent) => {
      positionEraserCursor(event);
      if (activePointer !== event.pointerId) return;
      event.preventDefault();
      if (erasing) {
        eraseAt(normalize(event));
        return;
      }
      if (!live) return;
      if (liveSnap) return; // a snapped preview stays locked until the pointer lifts
      const coalesced = event.getCoalescedEvents?.() ?? [event];
      let added = false;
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
        added = true;
      }
      if (added) scheduleHold();
      schedulePaint();
    };

    const finish = (event: PointerEvent) => {
      if (activePointer !== event.pointerId) return;
      activePointer = null;
      clearHold();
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
        lastErasePoint = null;
        positionEraserCursor(event);
        return;
      }
      if (live) {
        if (liveSnap) {
          // Two-step undo: the first undo brings back the freehand stroke, the second removes it
          const original = live;
          pushHistory(strokesRef.current);
          pushHistory([...strokesRef.current, original]);
          strokesRef.current = [...strokesRef.current, ...liveSnap];
          live = null;
          liveSnap = null;
          emit(strokesRef.current);
          schedulePaint();
          return;
        }
        const previousStroke = strokesRef.current[strokesRef.current.length - 1];
        const committed = live;
        pushHistory(strokesRef.current);
        strokesRef.current = [...strokesRef.current, committed];
        live = null;
        emit(strokesRef.current);
        // Two-stroke arrows: a V head drawn at the end of a straight line becomes a clean arrow
        if (snapEnabledRef.current && previousStroke) {
          const arrow = tryCombineArrow(previousStroke, committed, viewport.dw / viewport.dh);
          if (arrow) {
            pushHistory(strokesRef.current);
            strokesRef.current = [
              ...strokesRef.current.slice(0, -2),
              ...toDrawingStrokes(arrow.strokes),
            ];
            emit(strokesRef.current);
          }
        }
        schedulePaint();
      }
    };

    const onPointerCancel = (event: PointerEvent) => {
      if (activePointer !== event.pointerId) return;
      activePointer = null;
      clearHold();
      live = null;
      liveSnap = null;
      erasing = false;
      eraseBase = [];
      didErase = false;
      lastErasePoint = null;
      positionEraserCursor(null, true);
      paint();
    };

    const onPointerLeave = () => {
      if (activePointer === null) positionEraserCursor(null, true);
    };

    const onContextMenu = (event: Event) => {
      event.preventDefault();
    };

    canvas.addEventListener("pointerdown", onPointerDown);
    canvas.addEventListener("pointermove", onPointerMove);
    canvas.addEventListener("pointerup", finish);
    canvas.addEventListener("pointercancel", onPointerCancel);
    canvas.addEventListener("pointerleave", onPointerLeave);
    canvas.addEventListener("contextmenu", onContextMenu);

    const onSelectStart = (event: Event) => event.preventDefault();
    wrap.addEventListener("selectstart", onSelectStart);

    const observer = new ResizeObserver(resize);
    observer.observe(wrap);
    resize();

    controllerRef.current = {
      undo: () => {
        const previous = pastRef.current.pop();
        if (!previous) return;
        futureRef.current.push({ strokes: strokesRef.current, aspect: aspectRef.current });
        strokesRef.current = previous.strokes;
        aspectRef.current = previous.aspect;
        computeViewport();
        emit(previous.strokes);
        schedulePaint();
        setHistoryTick((t) => t + 1);
      },
      redo: () => {
        const next = futureRef.current.pop();
        if (!next) return;
        pastRef.current.push({ strokes: strokesRef.current, aspect: aspectRef.current });
        strokesRef.current = next.strokes;
        aspectRef.current = next.aspect;
        computeViewport();
        emit(next.strokes);
        schedulePaint();
        setHistoryTick((t) => t + 1);
      },
      clear: () => {
        if (strokesRef.current.length === 0) return;
        pushHistory(strokesRef.current);
        strokesRef.current = [];
        aspectRef.current = null;
        computeViewport();
        emit([]);
        schedulePaint();
      },
      repaint: () => {
        computeViewport();
        paint();
      },
    };

    return () => {
      cancelAnimationFrame(raf);
      observer.disconnect();
      canvas.removeEventListener("pointerdown", onPointerDown);
      canvas.removeEventListener("pointermove", onPointerMove);
      canvas.removeEventListener("pointerup", finish);
      canvas.removeEventListener("pointercancel", onPointerCancel);
      canvas.removeEventListener("pointerleave", onPointerLeave);
      canvas.removeEventListener("contextmenu", onContextMenu);
      wrap.removeEventListener("selectstart", onSelectStart);
      controllerRef.current = null;
    };
  }, []);

  // Reset when the parent loads a different snapshot (server version, restored draft)
  const lastSync = useRef(syncVersion);
  useEffect(() => {
    if (syncVersion === lastSync.current) return;
    lastSync.current = syncVersion;
    strokesRef.current = initialDrawing?.strokes ?? [];
    aspectRef.current = initialDrawing?.aspect ?? null;
    pastRef.current = [];
    futureRef.current = [];
    setStrokeCount(strokesRef.current.length);
    setHistoryTick((t) => t + 1);
    controllerRef.current?.repaint();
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
    <div
      className="nv-canvas overflow-hidden rounded-xl border border-line bg-canvas"
      onContextMenu={(event) => event.preventDefault()}
    >
      <div className="flex flex-wrap items-center gap-1 border-b border-line bg-surface-2/40 px-2 py-1.5">
        {TOOLS.map((item) => (
          <button
            key={item.id}
            type="button"
            onClick={() => setTool(item.id)}
            aria-pressed={tool === item.id}
            title={item.label}
            className={cn(
              "inline-flex h-9 items-center gap-1.5 rounded-lg px-2.5 text-[12px] font-medium transition-colors sm:h-8",
              tool === item.id
                ? "bg-accent text-accent-fg"
                : "text-ink-2 hover:bg-surface hover:text-ink",
            )}
          >
            {item.icon}
            <span className="hidden sm:inline">{item.label}</span>
          </button>
        ))}
        <button
          type="button"
          onClick={() => setTool("eraser")}
          aria-pressed={tool === "eraser"}
          title="Eraser"
          className={cn(
            "inline-flex h-9 items-center gap-1.5 rounded-lg px-2.5 text-[12px] font-medium transition-colors sm:h-8",
            tool === "eraser"
              ? "bg-accent text-accent-fg"
              : "text-ink-2 hover:bg-surface hover:text-ink",
          )}
        >
          <Eraser size={14} />
          <span className="hidden sm:inline">Eraser</span>
        </button>
        {tool === "eraser" && (
          <div
            role="group"
            aria-label="Eraser mode"
            className="flex flex-none items-center rounded-lg border border-line bg-surface p-0.5"
          >
            <button
              type="button"
              onClick={() => setEraserMode("area")}
              aria-pressed={eraserMode === "area"}
              title="Area eraser — erase only the ink where the eraser passes"
              className={cn(
                "inline-flex h-9 items-center rounded-md px-2.5 text-[11.5px] font-medium transition-colors sm:h-7",
                eraserMode === "area"
                  ? "bg-accent text-accent-fg"
                  : "text-ink-2 hover:bg-surface-2 hover:text-ink",
              )}
            >
              Area
            </button>
            <button
              type="button"
              onClick={() => setEraserMode("stroke")}
              aria-pressed={eraserMode === "stroke"}
              title="Stroke eraser — remove the whole line you touch"
              className={cn(
                "inline-flex h-9 items-center rounded-md px-2.5 text-[11.5px] font-medium transition-colors sm:h-7",
                eraserMode === "stroke"
                  ? "bg-accent text-accent-fg"
                  : "text-ink-2 hover:bg-surface-2 hover:text-ink",
              )}
            >
              Whole line
            </button>
          </div>
        )}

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
                "h-[18px] w-[18px] flex-none rounded-full border border-black/10 transition-transform hover:scale-110",
                color === preset && "ring-2 ring-accent ring-offset-2 ring-offset-surface-2",
              )}
              // Swatches show the ink as it will appear on the current canvas (adapted for dark mode)
              style={{ background: adaptInkColor(preset, resolvedTheme) }}
            />
          ))}
          <label
            className={cn(
              "relative h-[18px] w-[18px] flex-none cursor-pointer overflow-hidden rounded-full border border-dashed border-line-2",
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

        <button
          type="button"
          onClick={() => setSnapEnabled((value) => !value)}
          aria-pressed={snapEnabled}
          title="Snap shapes — hold still after drawing a circle, square, triangle or arrow"
          className={cn(
            "inline-flex h-9 flex-none items-center gap-1.5 rounded-lg px-2.5 text-[12px] font-medium transition-colors sm:h-8",
            snapEnabled
              ? "bg-accent-soft text-accent"
              : "text-ink-3 hover:bg-surface hover:text-ink",
          )}
        >
          <Shapes size={14} />
          <span className="hidden sm:inline">Snap shapes</span>
        </button>

        <span className="ml-auto flex items-center gap-0.5">
          <button
            type="button"
            title="Download drawing as PNG"
            aria-label="Download drawing as PNG"
            disabled={strokeCount === 0 || downloadingDrawing}
            onClick={onDownloadDrawing}
            className="inline-flex h-9 w-9 items-center justify-center rounded-lg text-ink-2 transition-colors hover:bg-surface hover:text-ink disabled:opacity-30 sm:h-8 sm:w-8"
          >
            {downloadingDrawing ? (
              <LoaderCircle size={14} className="nv-spin" />
            ) : (
              <Download size={14} />
            )}
          </button>
          <button
            type="button"
            title="Undo"
            aria-label="Undo"
            disabled={!canUndo}
            onClick={() => controllerRef.current?.undo()}
            className="inline-flex h-9 w-9 items-center justify-center rounded-lg text-ink-2 transition-colors hover:bg-surface hover:text-ink disabled:opacity-30 sm:h-8 sm:w-8"
          >
            <Undo2 size={14} />
          </button>
          <button
            type="button"
            title="Redo"
            aria-label="Redo"
            disabled={!canRedo}
            onClick={() => controllerRef.current?.redo()}
            className="inline-flex h-9 w-9 items-center justify-center rounded-lg text-ink-2 transition-colors hover:bg-surface hover:text-ink disabled:opacity-30 sm:h-8 sm:w-8"
          >
            <Redo2 size={14} />
          </button>
          <button
            type="button"
            title="Clear drawing"
            aria-label="Clear drawing"
            onClick={() => controllerRef.current?.clear()}
            className="inline-flex h-9 w-9 items-center justify-center rounded-lg text-ink-2 transition-colors hover:bg-danger-soft hover:text-danger sm:h-8 sm:w-8"
          >
            <Trash2 size={14} />
          </button>
        </span>
      </div>

      <div
        ref={wrapRef}
        className="relative h-[min(54svh,520px)] min-h-[300px] w-full touch-none select-none"
      >
        <canvas
          ref={canvasRef}
          className={cn(
            "absolute inset-0 block h-full w-full touch-none select-none",
            tool === "eraser" ? "cursor-none" : "cursor-crosshair",
          )}
          aria-label="Drawing canvas"
        />
        {tool === "eraser" && (
          <div
            ref={eraserCursorRef}
            aria-hidden
            className="pointer-events-none absolute top-0 left-0 rounded-full border border-ink-2/80 bg-ink/5"
            style={{ opacity: 0 }}
          />
        )}
        {strokeCount === 0 && (
          <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
            <p className="max-w-[30ch] text-center text-[13px] text-ink-3/70">
              {snapEnabled
                ? "Draw inside the note. Hold still at the end of a shape to snap it."
                : "Pick a tool and draw inside the note."}
            </p>
          </div>
        )}
      </div>
    </div>
  );
}
