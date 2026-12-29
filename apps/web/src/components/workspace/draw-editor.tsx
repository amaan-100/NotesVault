"use client";

import {
  DRAW_COLORS,
  DRAWING_BACKGROUNDS,
  type Drawing,
  type DrawingBackground,
  type DrawingPoint,
  type DrawingStroke,
  type DrawingTool,
} from "@notesvault/shared";
import {
  BringToFront,
  ChevronDown,
  CopyPlus,
  Download,
  Eraser,
  Highlighter,
  LayoutGrid,
  LoaderCircle,
  MousePointer2,
  Palette,
  Pencil,
  PenLine,
  Redo2,
  SendToBack,
  Shapes,
  Trash2,
  Undo2,
  ZoomIn,
  ZoomOut,
} from "lucide-react";
import { useEffect, useRef, useState } from "react";
import {
  adaptInkColor,
  type DrawViewport,
  drawDrawingBackground,
  drawStroke,
  duplicateSelection,
  type EraserMode,
  eraseAreaAt,
  eraseStrokesAt,
  fitViewport,
  hitTestStrokes,
  reorderSelection,
  resizeSelection,
  type SelectionHandle,
  type StrokeBounds,
  selectionBounds,
  selectionIndicesForStroke,
  translateSelection,
} from "@/lib/drawing";
import {
  buildShapeStrokes,
  recognizeShape,
  SHAPE_LABELS,
  SHAPE_RECOGNITION,
  SHAPE_TOOL_OPTIONS,
  type ShapeKind,
  type StrokeLike,
  tryCombineArrow,
} from "@/lib/shape-recognizer";
import { useTheme } from "@/lib/theme";
import { cn } from "@/lib/utils";

interface DrawEditorProps {
  initialDrawing: Drawing | null;
  syncVersion: number;
  userId?: string;
  expanded?: boolean;
  onChange: (drawing: Drawing | null) => void;
  onDownloadDrawing: () => void;
  downloadingDrawing?: boolean;
}

type ActiveTool = DrawingTool | "eraser" | "select" | "shape";
type ToolOption = {
  tool: ActiveTool;
  inkTool: DrawingTool;
  color: string;
  size: number;
  eraserMode: EraserMode;
};
type HistoryEntry = {
  strokes: DrawingStroke[];
  aspect: number | null;
  background: DrawingBackground;
};

const TOOLS: Array<{ id: ActiveTool; label: string; icon: React.ReactNode }> = [
  { id: "select", label: "Select", icon: <MousePointer2 size={14} /> },
  { id: "pen", label: "Pen", icon: <PenLine size={14} /> },
  { id: "pencil", label: "Pencil", icon: <Pencil size={14} /> },
  { id: "marker", label: "Marker", icon: <Highlighter size={14} /> },
  { id: "eraser", label: "Eraser", icon: <Eraser size={14} /> },
];

/** A short row of favourites; the rest of the palette lives in the colour picker. */
const QUICK_COLORS = ["#191714", "#B3382C", "#2F6B4F", "#1F4B99"] as const;

const COLOR_NAMES: Record<string, string> = {
  "#191714": "Ink black",
  "#5F5A52": "Graphite",
  "#B3382C": "Brick red",
  "#C2671A": "Terracotta",
  "#A88A1F": "Mustard",
  "#2F6B4F": "Forest green",
  "#1F4B99": "Cobalt blue",
  "#2B5F75": "Teal",
  "#7A3E65": "Plum",
  "#8A5A3B": "Cocoa",
};

const BACKGROUND_LABELS: Record<DrawingBackground, string> = {
  blank: "Blank",
  dots: "Dot grid",
  ruled: "Ruled",
  squared: "Squared",
};

const RESIZE_CURSORS: Record<SelectionHandle, string> = {
  nw: "nwse-resize",
  se: "nwse-resize",
  ne: "nesw-resize",
  sw: "nesw-resize",
  n: "ns-resize",
  s: "ns-resize",
  e: "ew-resize",
  w: "ew-resize",
};

let groupCounter = 0;
function newGroupId(): string {
  groupCounter += 1;
  return `g${Date.now().toString(36)}-${groupCounter.toString(36)}-${Math.random()
    .toString(36)
    .slice(2, 7)}`;
}

/** Turns recognizer output (readonly points) into stored strokes, optionally grouped. */
function toDrawingStrokes(strokes: readonly StrokeLike[], groupId?: string): DrawingStroke[] {
  return strokes.map((stroke) => ({
    tool: stroke.tool,
    color: stroke.color,
    size: stroke.size,
    points: stroke.points.map((p) => [p[0], p[1]] as DrawingPoint),
    ...(groupId ? { groupId } : {}),
  }));
}

function backgroundPreviewStyle(background: DrawingBackground): React.CSSProperties {
  switch (background) {
    case "dots":
      return {
        backgroundImage: "radial-gradient(currentColor 1.1px, transparent 1.1px)",
        backgroundSize: "8px 8px",
        color: "var(--ink-3)",
      };
    case "ruled":
      return {
        backgroundImage:
          "repeating-linear-gradient(to bottom, transparent 0 5px, var(--ink-3) 5px 6px)",
        backgroundSize: "100% 8px",
      };
    case "squared":
      return {
        backgroundImage:
          "repeating-linear-gradient(to bottom, transparent 0 5px, var(--ink-3) 5px 6px), repeating-linear-gradient(to right, transparent 0 5px, var(--ink-3) 5px 6px)",
        backgroundSize: "8px 8px",
      };
    default:
      return {};
  }
}

export function DrawEditor({
  initialDrawing,
  syncVersion,
  userId,
  expanded = false,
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
  const bgRef = useRef<DrawingBackground>(initialDrawing?.background ?? "blank");
  const viewRef = useRef({ zoom: 1, panX: 0, panY: 0 });
  const selectedRef = useRef<number[]>([]);
  const pastRef = useRef<HistoryEntry[]>([]);
  const futureRef = useRef<HistoryEntry[]>([]);
  const optionsRef = useRef<ToolOption>({
    tool: "pen",
    inkTool: "pen",
    color: DRAW_COLORS[0],
    size: 4,
    eraserMode: "area",
  });
  const shapeKindRef = useRef<ShapeKind>("rectangle");
  const themeRef = useRef<"light" | "dark">(resolvedTheme);
  const onChangeRef = useRef(onChange);
  const snapTimerRef = useRef(0);
  const controllerRef = useRef<{
    undo: () => void;
    redo: () => void;
    clear: () => void;
    repaint: () => void;
    zoomIn: () => void;
    zoomOut: () => void;
    resetView: () => void;
    deleteSelection: () => void;
    duplicateSelection: () => void;
    reorderSelection: (to: "front" | "back") => void;
    clearSelection: () => void;
    setBackground: (background: DrawingBackground) => void;
  } | null>(null);

  const [tool, setTool] = useState<ActiveTool>("pen");
  const [inkTool, setInkTool] = useState<DrawingTool>("pen");
  const [shapeKind, setShapeKind] = useState<ShapeKind>("rectangle");
  const [color, setColor] = useState<string>(DRAW_COLORS[0]);
  const [size, setSize] = useState(4);
  const [background, setBackgroundState] = useState<DrawingBackground>(
    initialDrawing?.background ?? "blank",
  );
  const [strokeCount, setStrokeCount] = useState(strokesRef.current.length);
  const [selectedCount, setSelectedCount] = useState(0);
  const [historyTick, setHistoryTick] = useState(0);
  const [zoom, setZoom] = useState(1);
  const [customColor, setCustomColor] = useState("#7A4B2A");
  const [colorMenuOpen, setColorMenuOpen] = useState(false);
  const [shapeMenuOpen, setShapeMenuOpen] = useState(false);
  const [paperMenuOpen, setPaperMenuOpen] = useState(false);
  const [snapNotice, setSnapNotice] = useState<{ label: string; id: number } | null>(null);
  const [eraserMode, setEraserMode] = useState<EraserMode>(() => {
    try {
      return window.localStorage.getItem("nv-eraser-mode") === "stroke" ? "stroke" : "area";
    } catch {
      return "area";
    }
  });
  const [snapEnabled, setSnapEnabled] = useState(() => {
    try {
      const key = `nv-snap-shapes:${userId ?? "guest"}`;
      const stored =
        window.localStorage.getItem(key) ?? window.localStorage.getItem("nv-snap-shapes");
      return stored !== "0";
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
      window.localStorage.setItem(`nv-snap-shapes:${userId ?? "guest"}`, snapEnabled ? "1" : "0");
    } catch {
      // ignore storage errors
    }
  }, [snapEnabled, userId]);

  useEffect(() => {
    if (!colorMenuOpen && !shapeMenuOpen && !paperMenuOpen) return;
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.stopPropagation();
        setColorMenuOpen(false);
        setShapeMenuOpen(false);
        setPaperMenuOpen(false);
      }
    };
    window.addEventListener("keydown", onKey, true);
    return () => window.removeEventListener("keydown", onKey, true);
  }, [colorMenuOpen, shapeMenuOpen, paperMenuOpen]);

  useEffect(() => {
    onChangeRef.current = onChange;
  }, [onChange]);

  optionsRef.current = { tool, inkTool, color, size, eraserMode };
  shapeKindRef.current = shapeKind;
  bgRef.current = background;
  themeRef.current = resolvedTheme;

  // biome-ignore lint/correctness/useExhaustiveDependencies: repaint when the theme flips so ink colours adapt
  useEffect(() => {
    controllerRef.current?.repaint();
  }, [resolvedTheme]);

  useEffect(() => {
    if (tool === "select") return;
    selectedRef.current = [];
    setSelectedCount(0);
    controllerRef.current?.repaint();
  }, [tool]);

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
    let liveSnapLabel = "";
    let liveShape: DrawingStroke[] | null = null;
    let shapeStart: [number, number] | null = null;
    let holdTimer = 0;
    let erasing = false;
    let eraseBase: DrawingStroke[] = [];
    let didErase = false;
    let lastErasePoint: [number, number] | null = null;
    let lastPenAt = 0;
    let spaceHeld = false;
    let dragMoved = false;
    let drag:
      | {
          kind: "move";
          indices: number[];
          startStrokes: DrawingStroke[];
          startPoint: [number, number];
        }
      | {
          kind: "resize";
          handle: SelectionHandle;
          indices: number[];
          startStrokes: DrawingStroke[];
          startPoint: [number, number];
          bounds: StrokeBounds;
        }
      | { kind: "pan"; startX: number; startY: number; startPanX: number; startPanY: number }
      | null = null;
    const pointers = new Map<number, { x: number; y: number }>();
    let pinch: {
      startDist: number;
      startZoom: number;
      docX: number;
      docY: number;
    } | null = null;

    const computeViewport = () => {
      const base = fitViewport(width, height, aspectRef.current ?? width / Math.max(height, 1));
      const z = viewRef.current.zoom;
      const dw = base.dw * z;
      const dh = base.dh * z;
      viewport = {
        dw,
        dh,
        ox: width / 2 - dw / 2 + viewRef.current.panX,
        oy: height / 2 - dh / 2 + viewRef.current.panY,
        aspect: base.aspect,
      };
    };

    const setZoomState = (next: number) => {
      viewRef.current.zoom = next;
      setZoom(next);
    };

    const clampPan = () => {
      const base = fitViewport(width, height, aspectRef.current ?? width / Math.max(height, 1));
      const z = viewRef.current.zoom;
      const dw = base.dw * z;
      const dh = base.dh * z;
      const maxX = Math.max(0, (dw - width) / 2 + dw * 0.3);
      const maxY = Math.max(0, (dh - height) / 2 + dh * 0.3);
      viewRef.current.panX = Math.max(-maxX, Math.min(maxX, viewRef.current.panX));
      viewRef.current.panY = Math.max(-maxY, Math.min(maxY, viewRef.current.panY));
    };

    const applyZoom = (nextZoom: number, anchorX = width / 2, anchorY = height / 2) => {
      const z0 = viewRef.current.zoom;
      const z1 = Math.min(4, Math.max(1, nextZoom));
      if (Math.abs(z1 - z0) < 0.0001) return;
      const nx = (anchorX - viewport.ox) / viewport.dw;
      const ny = (anchorY - viewport.oy) / viewport.dh;
      const base = fitViewport(width, height, aspectRef.current ?? width / Math.max(height, 1));
      const dw1 = base.dw * z1;
      const dh1 = base.dh * z1;
      viewRef.current.zoom = z1;
      if (z1 === 1) {
        viewRef.current.panX = 0;
        viewRef.current.panY = 0;
      } else {
        const ox1 = anchorX - nx * dw1;
        const oy1 = anchorY - ny * dh1;
        viewRef.current.panX = ox1 - (width / 2 - dw1 / 2);
        viewRef.current.panY = oy1 - (height / 2 - dh1 / 2);
        clampPan();
      }
      computeViewport();
      setZoomState(z1);
      schedulePaint();
    };

    const setBackgroundInternal = (next: DrawingBackground) => {
      if (bgRef.current === next) return;
      if (strokesRef.current.length > 0) pushHistory(strokesRef.current);
      bgRef.current = next;
      setBackgroundState(next);
      if (strokesRef.current.length > 0) emit(strokesRef.current);
      schedulePaint();
    };

    const selectionHandles = (bounds: StrokeBounds) => {
      const toCss = (nx: number, ny: number): [number, number] => [
        viewport.ox + nx * viewport.dw,
        viewport.oy + ny * viewport.dh,
      ];
      const { minX, minY, maxX, maxY } = bounds;
      const midX = (minX + maxX) / 2;
      const midY = (minY + maxY) / 2;
      return (
        [
          ["nw", minX, minY],
          ["n", midX, minY],
          ["ne", maxX, minY],
          ["e", maxX, midY],
          ["se", maxX, maxY],
          ["s", midX, maxY],
          ["sw", minX, maxY],
          ["w", minX, midY],
        ] as Array<[SelectionHandle, number, number]>
      ).map(([handle, nx, ny]) => ({ handle, ...toCssPair(toCss(nx, ny)) }));
    };

    const toCssPair = (pair: [number, number]) => ({ x: pair[0], y: pair[1] });

    const handleAt = (cssX: number, cssY: number): SelectionHandle | null => {
      const bounds = selectionBounds(strokesRef.current, selectedRef.current);
      if (!bounds) return null;
      for (const item of selectionHandles(bounds)) {
        if (Math.hypot(cssX - item.x, cssY - item.y) <= 13) return item.handle;
      }
      return null;
    };

    const drawSelectionOverlay = () => {
      const bounds = selectionBounds(strokesRef.current, selectedRef.current);
      if (!bounds) return;
      const [x0, y0] = [
        viewport.ox + bounds.minX * viewport.dw,
        viewport.oy + bounds.minY * viewport.dh,
      ];
      const [x1, y1] = [
        viewport.ox + bounds.maxX * viewport.dw,
        viewport.oy + bounds.maxY * viewport.dh,
      ];
      const accent = themeRef.current === "dark" ? "#8FB2FF" : "#1F4B99";
      ctx.save();
      ctx.strokeStyle = accent;
      ctx.lineWidth = 1.5;
      ctx.setLineDash([5, 4]);
      ctx.strokeRect(x0 - 3, y0 - 3, x1 - x0 + 6, y1 - y0 + 6);
      ctx.setLineDash([]);
      for (const item of selectionHandles(bounds)) {
        ctx.fillStyle = "#FFFFFF";
        ctx.strokeStyle = accent;
        ctx.lineWidth = 1.8;
        ctx.beginPath();
        ctx.rect(item.x - 4.5, item.y - 4.5, 9, 9);
        ctx.fill();
        ctx.stroke();
      }
      ctx.restore();
    };

    const paint = () => {
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, width, height);
      const theme = themeRef.current;
      drawDrawingBackground(ctx, bgRef.current, width, height, theme);
      for (const stroke of strokesRef.current) {
        drawStroke(ctx, stroke, stroke.points, viewport, theme);
      }
      if (liveShape) {
        for (const stroke of liveShape) drawStroke(ctx, stroke, stroke.points, viewport, theme);
      } else if (liveSnap) {
        for (const stroke of liveSnap) drawStroke(ctx, stroke, stroke.points, viewport, theme);
      } else if (live) {
        drawStroke(ctx, live, live.points, viewport, theme);
      }
      drawSelectionOverlay();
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

    const cssPoint = (event: { clientX: number; clientY: number }): [number, number] => {
      const rect = canvas.getBoundingClientRect();
      return [event.clientX - rect.left, event.clientY - rect.top];
    };

    const normUnclamped = (cssX: number, cssY: number): [number, number] => [
      (cssX - viewport.ox) / viewport.dw,
      (cssY - viewport.oy) / viewport.dh,
    ];

    const normClamped = (cssX: number, cssY: number): [number, number] => {
      const [nx, ny] = normUnclamped(cssX, cssY);
      return [Math.min(1, Math.max(0, nx)), Math.min(1, Math.max(0, ny))];
    };

    const normalize = (event: PointerEvent): [number, number, number] => {
      const [cssX, cssY] = cssPoint(event);
      const [x, y] = normClamped(cssX, cssY);
      const pressure = event.pointerType === "mouse" ? 0.5 : event.pressure || 0.5;
      return [x, y, pressure];
    };

    const recognizerAspect = () => viewport.dw / Math.max(viewport.dh, 1);
    const widthUnitsAspect = () => viewport.dh / Math.max(viewport.dw, 1);

    const emit = (strokes: DrawingStroke[]) => {
      setStrokeCount(strokes.length);
      onChangeRef.current(
        strokes.length
          ? {
              version: 1,
              aspect: aspectRef.current ?? undefined,
              background: bgRef.current !== "blank" ? bgRef.current : undefined,
              strokes,
            }
          : null,
      );
    };

    const pushHistory = (snapshot: DrawingStroke[]) => {
      pastRef.current.push({
        strokes: snapshot,
        aspect: aspectRef.current,
        background: bgRef.current,
      });
      if (pastRef.current.length > 60) pastRef.current.shift();
      futureRef.current = [];
      setHistoryTick((t) => t + 1);
    };

    const showSnapNotice = (label: string) => {
      setSnapNotice({ label, id: Date.now() });
      if (snapTimerRef.current) window.clearTimeout(snapTimerRef.current);
      snapTimerRef.current = window.setTimeout(() => setSnapNotice(null), 1400);
    };

    const positionEraserCursor = (event: PointerEvent | null, hide = false) => {
      const ring = eraserCursorRef.current;
      if (!ring) return;
      if (hide || !event || optionsRef.current.tool !== "eraser" || event.pointerType === "touch") {
        ring.style.opacity = "0";
        return;
      }
      const [cssX, cssY] = cssPoint(event);
      const diameter = (7 + optionsRef.current.size * 2.1) * 2;
      ring.style.width = `${diameter}px`;
      ring.style.height = `${diameter}px`;
      ring.style.transform = `translate(${cssX - diameter / 2}px, ${cssY - diameter / 2}px)`;
      ring.style.opacity = "1";
    };

    const updateCursor = (cssX?: number, cssY?: number) => {
      const current = optionsRef.current.tool;
      if (current === "eraser") {
        canvas.style.cursor = "none";
        return;
      }
      if (drag?.kind === "pan") {
        canvas.style.cursor = "grabbing";
        return;
      }
      if (spaceHeld) {
        canvas.style.cursor = "grab";
        return;
      }
      if (current === "select") {
        if (drag?.kind === "move") {
          canvas.style.cursor = "grabbing";
          return;
        }
        if (drag?.kind === "resize") {
          canvas.style.cursor = RESIZE_CURSORS[drag.handle];
          return;
        }
        if (cssX !== undefined && cssY !== undefined) {
          const handle = handleAt(cssX, cssY);
          if (handle) {
            canvas.style.cursor = RESIZE_CURSORS[handle];
            return;
          }
          const [nx, ny] = normUnclamped(cssX, cssY);
          const bounds = selectionBounds(strokesRef.current, selectedRef.current);
          if (
            bounds &&
            nx >= bounds.minX &&
            nx <= bounds.maxX &&
            ny >= bounds.minY &&
            ny <= bounds.maxY
          ) {
            canvas.style.cursor = "move";
            return;
          }
          const hit = hitTestStrokes(
            strokesRef.current,
            nx,
            ny,
            9 / Math.max(viewport.dw, 1),
            widthUnitsAspect(),
            viewport.dw,
          );
          if (hit >= 0) {
            canvas.style.cursor = "pointer";
            return;
          }
        }
        canvas.style.cursor = "default";
        return;
      }
      canvas.style.cursor = "crosshair";
    };

    const eraseAt = (point: [number, number, number]) => {
      const { size: brushSize, eraserMode: mode } = optionsRef.current;
      const radius = (7 + brushSize * 2.1) / Math.max(viewport.dw, 1);
      const aspect = widthUnitsAspect();

      if (mode === "stroke") {
        const result = eraseStrokesAt(strokesRef.current, point[0], point[1], radius, aspect);
        if (!result.changed) return;
        strokesRef.current = result.strokes;
        didErase = true;
        setStrokeCount(result.strokes.length);
        schedulePaint();
        return;
      }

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

    const scheduleHold = () => {
      clearHold();
      if (!snapEnabledRef.current) return;
      holdTimer = window.setTimeout(() => {
        holdTimer = 0;
        if (!live || erasing || liveSnap || !snapEnabledRef.current) return;
        if (optionsRef.current.tool === "eraser") return;
        const match = recognizeShape(live.points, recognizerAspect(), {
          tool: live.tool,
          color: live.color,
          size: live.size,
        });
        if (!match) return;
        liveSnap = toDrawingStrokes(match.strokes);
        liveSnapLabel = SHAPE_LABELS[match.kind];
        showSnapNotice(liveSnapLabel);
        schedulePaint();
      }, SHAPE_RECOGNITION.holdMs);
    };

    const buildShapePreview = (start: [number, number], end: [number, number]) => {
      const aspect = recognizerAspect();
      const opts = optionsRef.current;
      return buildShapeStrokes(
        shapeKindRef.current,
        { x: start[0] * aspect, y: start[1] },
        { x: end[0] * aspect, y: end[1] },
        aspect,
        { tool: opts.inkTool, color: opts.color, size: opts.size },
      );
    };

    const startPinch = () => {
      const pts = [...pointers.values()];
      if (pts.length < 2) return;
      const [a, b] = pts as [{ x: number; y: number }, { x: number; y: number }];
      const dist = Math.max(1, Math.hypot(a.x - b.x, a.y - b.y));
      const midX = (a.x + b.x) / 2;
      const midY = (a.y + b.y) / 2;
      const [docX, docY] = normUnclamped(midX, midY);
      pinch = { startDist: dist, startZoom: viewRef.current.zoom, docX, docY };
    };

    const updatePinch = () => {
      if (!pinch) return;
      const pts = [...pointers.values()];
      if (pts.length < 2) return;
      const [a, b] = pts as [{ x: number; y: number }, { x: number; y: number }];
      const dist = Math.hypot(a.x - b.x, a.y - b.y);
      const midX = (a.x + b.x) / 2;
      const midY = (a.y + b.y) / 2;
      const nextZoom = Math.min(4, Math.max(1, (pinch.startZoom * dist) / pinch.startDist));
      if (Math.abs(nextZoom - viewRef.current.zoom) < 0.0005) return;
      const base = fitViewport(width, height, aspectRef.current ?? width / Math.max(height, 1));
      const dw = base.dw * nextZoom;
      const dh = base.dh * nextZoom;
      viewRef.current.zoom = nextZoom;
      viewRef.current.panX = nextZoom === 1 ? 0 : midX - pinch.docX * dw - (width / 2 - dw / 2);
      viewRef.current.panY = nextZoom === 1 ? 0 : midY - pinch.docY * dh - (height / 2 - dh / 2);
      clampPan();
      computeViewport();
      setZoom(nextZoom);
      schedulePaint();
    };

    const beginPan = (pointerId: number, cssX: number, cssY: number) => {
      activePointer = pointerId;
      drag = {
        kind: "pan",
        startX: cssX,
        startY: cssY,
        startPanX: viewRef.current.panX,
        startPanY: viewRef.current.panY,
      };
      updateCursor();
    };

    const onPointerDown = (event: PointerEvent) => {
      if (event.pointerType === "pen") lastPenAt = performance.now();
      // Palm rejection: ignore stray touches right after pen input.
      if (event.pointerType === "touch" && performance.now() - lastPenAt < 1200) return;
      const [cssX, cssY] = cssPoint(event);

      if (event.pointerType === "mouse" && event.button === 1) {
        event.preventDefault();
        try {
          canvas.setPointerCapture(event.pointerId);
        } catch {
          // ignore
        }
        beginPan(event.pointerId, cssX, cssY);
        return;
      }
      if (event.button !== 0 && event.pointerType === "mouse") return;
      event.preventDefault();

      if (event.pointerType === "touch") {
        pointers.set(event.pointerId, { x: cssX, y: cssY });
        try {
          canvas.setPointerCapture(event.pointerId);
        } catch {
          // ignore
        }
        if (pointers.size === 2) {
          if (activePointer !== null) {
            if (erasing) {
              strokesRef.current = eraseBase;
              erasing = false;
              didErase = false;
            }
            live = null;
            liveSnap = null;
            liveShape = null;
            shapeStart = null;
            drag = null;
            clearHold();
            try {
              canvas.releasePointerCapture(activePointer);
            } catch {
              // ignore
            }
            activePointer = null;
            schedulePaint();
          }
          startPinch();
          return;
        }
        if (pointers.size > 2 || pinch) return;
      }

      if (activePointer !== null) return;
      activePointer = event.pointerId;
      try {
        canvas.setPointerCapture(event.pointerId);
      } catch {
        // ignore capture failures
      }

      if (strokesRef.current.length === 0) {
        aspectRef.current = width / Math.max(height, 1);
        computeViewport();
      }
      const opts = optionsRef.current;

      if (spaceHeld) {
        beginPan(event.pointerId, cssX, cssY);
        return;
      }

      if (opts.tool === "select") {
        const handle = handleAt(cssX, cssY);
        if (handle && selectedRef.current.length > 0) {
          const bounds = selectionBounds(strokesRef.current, selectedRef.current);
          if (bounds) {
            drag = {
              kind: "resize",
              handle,
              indices: [...selectedRef.current],
              startStrokes: strokesRef.current,
              startPoint: normUnclamped(cssX, cssY),
              bounds,
            };
            dragMoved = false;
            updateCursor();
            return;
          }
        }
        const [nx, ny] = normUnclamped(cssX, cssY);
        const hit = hitTestStrokes(
          strokesRef.current,
          nx,
          ny,
          9 / Math.max(viewport.dw, 1),
          widthUnitsAspect(),
          viewport.dw,
        );
        if (hit >= 0) {
          const indices = selectionIndicesForStroke(strokesRef.current, hit);
          selectedRef.current = indices;
          setSelectedCount(indices.length);
          drag = {
            kind: "move",
            indices,
            startStrokes: strokesRef.current,
            startPoint: [nx, ny],
          };
          dragMoved = false;
          schedulePaint();
          updateCursor(cssX, cssY);
        } else {
          selectedRef.current = [];
          setSelectedCount(0);
          schedulePaint();
          updateCursor(cssX, cssY);
        }
        return;
      }

      if (opts.tool === "shape") {
        const [nx, ny] = normClamped(cssX, cssY);
        shapeStart = [nx, ny];
        liveShape = null;
        return;
      }

      if (opts.tool === "eraser") {
        clearHold();
        erasing = true;
        eraseBase = strokesRef.current;
        didErase = false;
        lastErasePoint = null;
        eraseAt(normalize(event));
      } else {
        live = {
          tool: opts.tool,
          color: opts.color,
          size: opts.size,
          points: [normalize(event)],
        };
        liveSnap = null;
        liveSnapLabel = "";
        scheduleHold();
        schedulePaint();
      }
    };

    const onPointerMove = (event: PointerEvent) => {
      const [cssX, cssY] = cssPoint(event);
      if (pointers.has(event.pointerId)) pointers.set(event.pointerId, { x: cssX, y: cssY });
      if (pinch) {
        updatePinch();
        return;
      }
      positionEraserCursor(event);
      if (activePointer !== event.pointerId) {
        updateCursor(cssX, cssY);
        return;
      }
      event.preventDefault();
      if (drag?.kind === "pan") {
        viewRef.current.panX = drag.startPanX + (cssX - drag.startX);
        viewRef.current.panY = drag.startPanY + (cssY - drag.startY);
        clampPan();
        computeViewport();
        schedulePaint();
        return;
      }
      if (drag && (drag.kind === "move" || drag.kind === "resize")) {
        const [nx, ny] = normUnclamped(cssX, cssY);
        const dx = nx - drag.startPoint[0];
        const dy = ny - drag.startPoint[1];
        if (Math.abs(dx) > 1e-5 || Math.abs(dy) > 1e-5) dragMoved = true;
        strokesRef.current =
          drag.kind === "move"
            ? translateSelection(drag.startStrokes, drag.indices, dx, dy)
            : resizeSelection(drag.startStrokes, drag.indices, drag.handle, drag.bounds, dx, dy);
        schedulePaint();
        return;
      }
      if (erasing) {
        eraseAt(normalize(event));
        return;
      }
      if (optionsRef.current.tool === "shape" && shapeStart) {
        const [nx, ny] = normClamped(cssX, cssY);
        liveShape = toDrawingStrokes(buildShapePreview(shapeStart, [nx, ny]));
        schedulePaint();
        return;
      }
      if (!live) return;
      if (liveSnap) return;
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
      if (event.pointerType === "pen") lastPenAt = performance.now();
      pointers.delete(event.pointerId);
      if (pinch) {
        if (pointers.size < 2) pinch = null;
        return;
      }
      if (activePointer !== event.pointerId) return;
      activePointer = null;
      clearHold();
      try {
        canvas.releasePointerCapture(event.pointerId);
      } catch {
        // pointer may already be released
      }
      if (drag) {
        if (drag.kind === "pan") {
          drag = null;
          updateCursor();
          return;
        }
        const moved = dragMoved;
        const start = drag.startStrokes;
        drag = null;
        dragMoved = false;
        if (moved) {
          pushHistory(start);
          emit(strokesRef.current);
        }
        schedulePaint();
        updateCursor();
        return;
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
      if (optionsRef.current.tool === "shape" && shapeStart) {
        const addedRaw = liveShape;
        liveShape = null;
        shapeStart = null;
        if (addedRaw && addedRaw.length > 0) {
          const groupId = addedRaw.length > 1 ? newGroupId() : undefined;
          const added = toDrawingStrokes(addedRaw, groupId);
          pushHistory(strokesRef.current);
          strokesRef.current = [...strokesRef.current, ...added];
          emit(strokesRef.current);
          schedulePaint();
        }
        return;
      }
      if (live) {
        if (liveSnap) {
          const original = live;
          const groupId = liveSnap.length > 1 ? newGroupId() : undefined;
          const snapped = toDrawingStrokes(liveSnap, groupId);
          pushHistory(strokesRef.current);
          pushHistory([...strokesRef.current, original]);
          strokesRef.current = [...strokesRef.current, ...snapped];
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
        if (snapEnabledRef.current && previousStroke) {
          const arrow = tryCombineArrow(previousStroke, committed, recognizerAspect());
          if (arrow) {
            pushHistory(strokesRef.current);
            strokesRef.current = [
              ...strokesRef.current.slice(0, -2),
              ...toDrawingStrokes(arrow.strokes),
            ];
            emit(strokesRef.current);
            showSnapNotice(SHAPE_LABELS.arrow);
          }
        }
        schedulePaint();
      }
    };

    const onPointerCancel = (event: PointerEvent) => {
      pointers.delete(event.pointerId);
      if (pinch) {
        if (pointers.size < 2) pinch = null;
        return;
      }
      if (activePointer !== event.pointerId) return;
      activePointer = null;
      clearHold();
      live = null;
      liveSnap = null;
      liveShape = null;
      shapeStart = null;
      drag = null;
      erasing = false;
      eraseBase = [];
      didErase = false;
      lastErasePoint = null;
      positionEraserCursor(null, true);
      paint();
    };

    const onWheel = (event: WheelEvent) => {
      const [cssX, cssY] = cssPoint(event);
      if (event.ctrlKey || event.metaKey) {
        event.preventDefault();
        applyZoom(viewRef.current.zoom * Math.exp(-event.deltaY * 0.002), cssX, cssY);
        return;
      }
      if (viewRef.current.zoom > 1.001) {
        event.preventDefault();
        viewRef.current.panX -= event.deltaX;
        viewRef.current.panY -= event.deltaY;
        clampPan();
        computeViewport();
        schedulePaint();
      }
    };

    const isTypingTarget = (target: EventTarget | null) => {
      const el = target as HTMLElement | null;
      return (
        !!el &&
        (el.tagName === "INPUT" ||
          el.tagName === "TEXTAREA" ||
          el.tagName === "SELECT" ||
          el.isContentEditable)
      );
    };

    const onKeyDown = (event: KeyboardEvent) => {
      if (event.code !== "Space" || isTypingTarget(event.target)) return;
      if (!spaceHeld) {
        spaceHeld = true;
        updateCursor();
      }
      if ((event.target as HTMLElement | null)?.tagName === "BODY") event.preventDefault();
    };
    const onKeyUp = (event: KeyboardEvent) => {
      if (event.code === "Space" && spaceHeld) {
        spaceHeld = false;
        updateCursor();
      }
    };
    const onBlur = () => {
      spaceHeld = false;
      updateCursor();
    };

    const onPointerLeave = () => {
      if (activePointer === null) positionEraserCursor(null, true);
    };

    const onContextMenu = (event: Event) => event.preventDefault();

    canvas.addEventListener("pointerdown", onPointerDown);
    canvas.addEventListener("pointermove", onPointerMove);
    canvas.addEventListener("pointerup", finish);
    canvas.addEventListener("pointercancel", onPointerCancel);
    canvas.addEventListener("pointerleave", onPointerLeave);
    canvas.addEventListener("contextmenu", onContextMenu);
    canvas.addEventListener("wheel", onWheel, { passive: false });
    window.addEventListener("keydown", onKeyDown);
    window.addEventListener("keyup", onKeyUp);
    window.addEventListener("blur", onBlur);

    const onSelectStart = (event: Event) => event.preventDefault();
    wrap.addEventListener("selectstart", onSelectStart);

    const observer = new ResizeObserver(resize);
    observer.observe(wrap);
    resize();

    controllerRef.current = {
      undo: () => {
        const previous = pastRef.current.pop();
        if (!previous) return;
        futureRef.current.push({
          strokes: strokesRef.current,
          aspect: aspectRef.current,
          background: bgRef.current,
        });
        strokesRef.current = previous.strokes;
        aspectRef.current = previous.aspect;
        bgRef.current = previous.background;
        setBackgroundState(previous.background);
        selectedRef.current = [];
        setSelectedCount(0);
        computeViewport();
        emit(previous.strokes);
        schedulePaint();
        setHistoryTick((t) => t + 1);
      },
      redo: () => {
        const next = futureRef.current.pop();
        if (!next) return;
        pastRef.current.push({
          strokes: strokesRef.current,
          aspect: aspectRef.current,
          background: bgRef.current,
        });
        strokesRef.current = next.strokes;
        aspectRef.current = next.aspect;
        bgRef.current = next.background;
        setBackgroundState(next.background);
        selectedRef.current = [];
        setSelectedCount(0);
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
        bgRef.current = "blank";
        setBackgroundState("blank");
        selectedRef.current = [];
        setSelectedCount(0);
        viewRef.current = { zoom: 1, panX: 0, panY: 0 };
        setZoomState(1);
        computeViewport();
        emit([]);
        schedulePaint();
      },
      repaint: () => {
        computeViewport();
        paint();
      },
      zoomIn: () => applyZoom(viewRef.current.zoom * 1.3),
      zoomOut: () => applyZoom(viewRef.current.zoom / 1.3),
      resetView: () => {
        viewRef.current = { zoom: 1, panX: 0, panY: 0 };
        setZoomState(1);
        computeViewport();
        schedulePaint();
      },
      deleteSelection: () => {
        if (selectedRef.current.length === 0) return;
        const selected = new Set(selectedRef.current);
        pushHistory(strokesRef.current);
        strokesRef.current = strokesRef.current.filter((_, i) => !selected.has(i));
        selectedRef.current = [];
        setSelectedCount(0);
        emit(strokesRef.current);
        schedulePaint();
      },
      duplicateSelection: () => {
        if (selectedRef.current.length === 0) return;
        const result = duplicateSelection(strokesRef.current, selectedRef.current, newGroupId);
        pushHistory(strokesRef.current);
        strokesRef.current = result.strokes;
        selectedRef.current = result.indices;
        setSelectedCount(result.indices.length);
        emit(result.strokes);
        schedulePaint();
      },
      reorderSelection: (to) => {
        if (selectedRef.current.length === 0) return;
        const result = reorderSelection(strokesRef.current, selectedRef.current, to);
        pushHistory(strokesRef.current);
        strokesRef.current = result.strokes;
        selectedRef.current = result.indices;
        setSelectedCount(result.indices.length);
        emit(result.strokes);
        schedulePaint();
      },
      clearSelection: () => {
        if (selectedRef.current.length === 0) return;
        selectedRef.current = [];
        setSelectedCount(0);
        schedulePaint();
      },
      setBackground: setBackgroundInternal,
    };

    return () => {
      cancelAnimationFrame(raf);
      if (holdTimer) window.clearTimeout(holdTimer);
      observer.disconnect();
      canvas.removeEventListener("pointerdown", onPointerDown);
      canvas.removeEventListener("pointermove", onPointerMove);
      canvas.removeEventListener("pointerup", finish);
      canvas.removeEventListener("pointercancel", onPointerCancel);
      canvas.removeEventListener("pointerleave", onPointerLeave);
      canvas.removeEventListener("contextmenu", onContextMenu);
      canvas.removeEventListener("wheel", onWheel);
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("keyup", onKeyUp);
      window.removeEventListener("blur", onBlur);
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
    bgRef.current = initialDrawing?.background ?? "blank";
    setBackgroundState(bgRef.current);
    viewRef.current = { zoom: 1, panX: 0, panY: 0 };
    setZoom(1);
    selectedRef.current = [];
    setSelectedCount(0);
    pastRef.current = [];
    futureRef.current = [];
    setStrokeCount(strokesRef.current.length);
    setHistoryTick((t) => t + 1);
    controllerRef.current?.repaint();
  }, [syncVersion, initialDrawing]);

  // Undo / redo and selection shortcuts while drawing
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const target = e.target as HTMLElement | null;
      if (
        target &&
        (target.tagName === "INPUT" || target.tagName === "TEXTAREA" || target.isContentEditable)
      ) {
        return;
      }
      const mod = e.metaKey || e.ctrlKey;
      const key = e.key.toLowerCase();
      if (mod && key === "z") {
        e.preventDefault();
        if (e.shiftKey) controllerRef.current?.redo();
        else controllerRef.current?.undo();
        return;
      }
      if (mod && key === "d" && selectedCount > 0) {
        e.preventDefault();
        controllerRef.current?.duplicateSelection();
        return;
      }
      if ((e.key === "Delete" || e.key === "Backspace") && selectedCount > 0) {
        e.preventDefault();
        controllerRef.current?.deleteSelection();
        return;
      }
      if (e.key === "Escape" && selectedCount > 0) {
        controllerRef.current?.clearSelection();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [selectedCount]);

  useEffect(
    () => () => {
      if (snapTimerRef.current) window.clearTimeout(snapTimerRef.current);
    },
    [],
  );

  const canUndo = pastRef.current.length > 0;
  const canRedo = futureRef.current.length > 0;
  // historyTick keeps the two flags above fresh after ref-only mutations
  void historyTick;

  const sizePreview = Math.min(18, Math.max(4, 3 + size * 1.25));
  const sizeControl = (
    <span className="flex items-center gap-2">
      <span className="flex h-5 w-5 flex-none items-center justify-center" aria-hidden>
        <span
          className={cn("rounded-full", tool === "eraser" && "border-[1.5px] border-ink-2")}
          style={{
            width: sizePreview,
            height: sizePreview,
            background: tool === "eraser" ? "transparent" : adaptInkColor(color, resolvedTheme),
          }}
        />
      </span>
      <input
        type="range"
        min={1}
        max={12}
        step={1}
        value={size}
        onChange={(event) => setSize(Number(event.target.value))}
        className="nv-range w-12 @xl:w-[76px]"
        aria-label="Brush size"
      />
    </span>
  );

  const isInkTool = tool === "pen" || tool === "pencil" || tool === "marker";
  const currentShapeLabel =
    SHAPE_TOOL_OPTIONS.find((option) => option.id === shapeKind)?.label ?? "Shape";

  return (
    <div
      className="nv-canvas @container relative overflow-hidden rounded-xl border border-line bg-canvas"
      onContextMenu={(event) => event.preventDefault()}
    >
      <div className="border-b border-line bg-surface-2/40">
        <div className="flex items-center gap-1 px-1 py-1.5 sm:px-2">
          <div
            role="group"
            aria-label="Drawing tools"
            className="flex items-center gap-0.5 rounded-lg bg-surface-2 p-0.5"
          >
            {TOOLS.map((item) => (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  setTool(item.id);
                  if (item.id === "pen" || item.id === "pencil" || item.id === "marker") {
                    setInkTool(item.id);
                  }
                  setShapeMenuOpen(false);
                }}
                aria-pressed={tool === item.id}
                aria-label={item.label}
                title={item.label}
                className={cn(
                  "inline-flex h-9 items-center gap-1.5 rounded-md px-1.5 text-[12px] font-medium transition-colors sm:h-8 sm:px-2 @xl:px-2.5",
                  tool === item.id ? "bg-surface text-ink shadow-sm" : "text-ink-3 hover:text-ink",
                )}
              >
                {item.icon}
                <span className="hidden @xl:inline">{item.label}</span>
              </button>
            ))}
            <button
              type="button"
              onClick={() => {
                setTool("shape");
                setShapeMenuOpen((open) => (tool === "shape" ? !open : true));
              }}
              aria-pressed={tool === "shape"}
              aria-label="Shapes"
              title={`Shapes — ${currentShapeLabel}`}
              aria-haspopup="dialog"
              aria-expanded={shapeMenuOpen}
              className={cn(
                "inline-flex h-9 items-center gap-1.5 rounded-md px-1.5 text-[12px] font-medium transition-colors sm:h-8 sm:px-2 @xl:px-2.5",
                tool === "shape" ? "bg-surface text-ink shadow-sm" : "text-ink-3 hover:text-ink",
              )}
            >
              <Shapes size={14} />
              <span className="hidden @xl:inline">Shapes</span>
            </button>
          </div>

          <span className="ml-auto flex items-center gap-0.5">
            <button
              type="button"
              title="Download drawing as PNG"
              aria-label="Download drawing as PNG"
              disabled={strokeCount === 0 || downloadingDrawing}
              onClick={onDownloadDrawing}
              className="inline-flex h-9 w-8 items-center justify-center rounded-lg text-ink-2 transition-colors hover:bg-surface hover:text-ink disabled:opacity-30 sm:h-8 sm:w-8"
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
              className="inline-flex h-9 w-8 items-center justify-center rounded-lg text-ink-2 transition-colors hover:bg-surface hover:text-ink disabled:opacity-30 sm:h-8 sm:w-8"
            >
              <Undo2 size={14} />
            </button>
            <button
              type="button"
              title="Redo"
              aria-label="Redo"
              disabled={!canRedo}
              onClick={() => controllerRef.current?.redo()}
              className="inline-flex h-9 w-8 items-center justify-center rounded-lg text-ink-2 transition-colors hover:bg-surface hover:text-ink disabled:opacity-30 sm:h-8 sm:w-8"
            >
              <Redo2 size={14} />
            </button>
            <button
              type="button"
              title="Clear drawing"
              aria-label="Clear drawing"
              onClick={() => controllerRef.current?.clear()}
              className="inline-flex h-9 w-8 items-center justify-center rounded-lg text-ink-2 transition-colors hover:bg-danger-soft hover:text-danger sm:h-8 sm:w-8"
            >
              <Trash2 size={14} />
            </button>
          </span>
        </div>

        {shapeMenuOpen && (
          <>
            <button
              type="button"
              aria-label="Close shape picker"
              tabIndex={-1}
              className="fixed inset-0 z-20 cursor-default"
              onClick={() => setShapeMenuOpen(false)}
            />
            <div
              role="dialog"
              aria-label="Shape picker"
              className="nv-pop absolute inset-x-2 top-[52px] z-30 max-h-[260px] overflow-y-auto rounded-xl border border-line bg-surface p-2.5 shadow-[var(--shadow-float)] sm:right-auto sm:w-[320px]"
            >
              <p className="px-1 pb-2 text-[10.5px] font-semibold tracking-[0.12em] text-ink-3 uppercase">
                Shapes — drag on the canvas
              </p>
              <div className="grid grid-cols-3 gap-1">
                {SHAPE_TOOL_OPTIONS.map((shape) => (
                  <button
                    key={shape.id}
                    type="button"
                    onClick={() => {
                      setShapeKind(shape.id);
                      setTool("shape");
                      setShapeMenuOpen(false);
                    }}
                    aria-label={shape.label}
                    aria-pressed={shapeKind === shape.id}
                    className={cn(
                      "h-8 rounded-lg px-2 text-left text-[12px] font-medium transition-colors",
                      shapeKind === shape.id
                        ? "bg-accent-soft text-accent"
                        : "text-ink-2 hover:bg-surface-2 hover:text-ink",
                    )}
                  >
                    {shape.label}
                  </button>
                ))}
              </div>
            </div>
          </>
        )}

        <div className="flex flex-wrap items-center gap-x-2 gap-y-1.5 border-t border-line/60 px-2 py-1.5">
          {tool === "eraser" ? (
            <>
              <div
                role="group"
                aria-label="Eraser mode"
                className="flex flex-none items-center gap-0.5 rounded-lg bg-surface-2 p-0.5"
              >
                <button
                  type="button"
                  onClick={() => setEraserMode("area")}
                  aria-pressed={eraserMode === "area"}
                  title="Area eraser — erase only the ink where the eraser passes"
                  className={cn(
                    "inline-flex h-9 items-center rounded-md px-2.5 text-[11.5px] font-medium transition-colors sm:h-7",
                    eraserMode === "area"
                      ? "bg-surface text-ink shadow-sm"
                      : "text-ink-3 hover:text-ink",
                  )}
                >
                  Area
                </button>
                <button
                  type="button"
                  onClick={() => setEraserMode("stroke")}
                  aria-pressed={eraserMode === "stroke"}
                  title="Stroke eraser — remove the whole line or snapped shape you touch"
                  className={cn(
                    "inline-flex h-9 items-center rounded-md px-2.5 text-[11.5px] font-medium transition-colors sm:h-7",
                    eraserMode === "stroke"
                      ? "bg-surface text-ink shadow-sm"
                      : "text-ink-3 hover:text-ink",
                  )}
                >
                  Whole line
                </button>
              </div>
              <span className="h-5 w-px flex-none bg-line" aria-hidden />
              {sizeControl}
              <span className="ml-auto hidden text-[11.5px] text-ink-3 @2xl:inline">
                Area erases where you rub · Whole line removes the stroke or shape
              </span>
            </>
          ) : tool === "select" ? (
            <>
              <div
                role="group"
                aria-label="Selection actions"
                className="flex flex-none items-center gap-0.5 rounded-lg bg-surface-2 p-0.5"
              >
                <button
                  type="button"
                  onClick={() => controllerRef.current?.duplicateSelection()}
                  disabled={selectedCount === 0}
                  aria-label="Duplicate selection"
                  title="Duplicate (Ctrl/⌘ D)"
                  className="inline-flex h-9 items-center gap-1.5 rounded-md px-2 text-[11.5px] font-medium text-ink-2 transition-colors hover:bg-surface hover:text-ink disabled:opacity-35 sm:h-7 @2xl:px-2.5"
                >
                  <CopyPlus size={14} />
                  <span className="hidden @2xl:inline">Duplicate</span>
                </button>
                <button
                  type="button"
                  onClick={() => controllerRef.current?.reorderSelection("front")}
                  disabled={selectedCount === 0}
                  aria-label="Bring to front"
                  title="Bring to front"
                  className="inline-flex h-9 items-center gap-1.5 rounded-md px-2 text-[11.5px] font-medium text-ink-2 transition-colors hover:bg-surface hover:text-ink disabled:opacity-35 sm:h-7 @2xl:px-2.5"
                >
                  <BringToFront size={14} />
                  <span className="hidden @2xl:inline">Front</span>
                </button>
                <button
                  type="button"
                  onClick={() => controllerRef.current?.reorderSelection("back")}
                  disabled={selectedCount === 0}
                  aria-label="Send to back"
                  title="Send to back"
                  className="inline-flex h-9 items-center gap-1.5 rounded-md px-2 text-[11.5px] font-medium text-ink-2 transition-colors hover:bg-surface hover:text-ink disabled:opacity-35 sm:h-7 @2xl:px-2.5"
                >
                  <SendToBack size={14} />
                  <span className="hidden @2xl:inline">Back</span>
                </button>
                <button
                  type="button"
                  onClick={() => controllerRef.current?.deleteSelection()}
                  disabled={selectedCount === 0}
                  aria-label="Delete selection"
                  title="Delete selection (Del)"
                  className="inline-flex h-9 items-center gap-1.5 rounded-md px-2 text-[11.5px] font-medium text-danger transition-colors hover:bg-danger-soft disabled:opacity-35 sm:h-7 @2xl:px-2.5"
                >
                  <Trash2 size={14} />
                  <span className="hidden @2xl:inline">Delete</span>
                </button>
              </div>
              <span className="ml-auto hidden text-[11.5px] text-ink-3 @2xl:inline">
                {selectedCount > 0
                  ? "Drag to move · drag a handle to resize"
                  : "Tap a line or shape to select it"}
              </span>
            </>
          ) : (
            <>
              <div className="relative flex items-center gap-1.5">
                {QUICK_COLORS.map((preset, index) => (
                  <button
                    key={preset}
                    type="button"
                    onClick={() => setColor(preset)}
                    aria-label={`Use colour ${COLOR_NAMES[preset] ?? preset}`}
                    aria-pressed={color === preset}
                    title={COLOR_NAMES[preset] ?? preset}
                    className={cn(
                      "h-5 w-5 flex-none rounded-full border border-black/10 transition-transform hover:scale-110",
                      index === 3 && "hidden @sm:inline-block",
                      color === preset && "ring-2 ring-accent ring-offset-2 ring-offset-surface-2",
                    )}
                    style={{ background: adaptInkColor(preset, resolvedTheme) }}
                  />
                ))}
                <button
                  type="button"
                  onClick={() => setColorMenuOpen((value) => !value)}
                  aria-label="Choose colour"
                  title="Choose colour"
                  aria-haspopup="dialog"
                  aria-expanded={colorMenuOpen}
                  className={cn(
                    "inline-flex h-9 items-center gap-0.5 rounded-lg border border-line bg-surface px-1.5 transition-colors hover:border-line-2 sm:h-8",
                    colorMenuOpen && "border-accent ring-2 ring-accent/20",
                  )}
                >
                  <span
                    className="h-5 w-5 rounded-full border border-black/10"
                    style={{ background: adaptInkColor(color, resolvedTheme) }}
                  />
                  <ChevronDown size={12} className="text-ink-3" />
                </button>

                {colorMenuOpen && (
                  <>
                    <button
                      type="button"
                      aria-label="Close colour picker"
                      tabIndex={-1}
                      className="fixed inset-0 z-20 cursor-default"
                      onClick={() => setColorMenuOpen(false)}
                    />
                    <div
                      role="dialog"
                      aria-label="Colour picker"
                      className="nv-pop absolute top-full left-0 z-30 mt-1.5 w-[min(272px,calc(100vw-2rem))] origin-top-left rounded-xl border border-line bg-surface p-3 shadow-[var(--shadow-float)]"
                    >
                      <div className="flex items-center justify-between gap-2 px-0.5 pb-2">
                        <p className="text-[10.5px] font-semibold tracking-[0.12em] text-ink-3 uppercase">
                          Ink colours
                        </p>
                        <span className="font-mono text-[10.5px] text-ink-3 uppercase">
                          {color}
                        </span>
                      </div>
                      <div className="grid grid-cols-5 gap-1.5">
                        {DRAW_COLORS.map((preset) => (
                          <button
                            key={preset}
                            type="button"
                            onClick={() => {
                              setColor(preset);
                              setColorMenuOpen(false);
                            }}
                            aria-label={`Use colour ${COLOR_NAMES[preset] ?? preset}`}
                            aria-pressed={color === preset}
                            title={COLOR_NAMES[preset] ?? preset}
                            className={cn(
                              "flex h-9 w-9 items-center justify-center rounded-full transition-transform hover:scale-105",
                              color === preset &&
                                "ring-2 ring-accent ring-offset-2 ring-offset-surface",
                            )}
                          >
                            <span
                              className="h-6 w-6 rounded-full border border-black/10"
                              style={{ background: adaptInkColor(preset, resolvedTheme) }}
                            />
                          </button>
                        ))}
                      </div>
                      <div className="mt-3 border-t border-line pt-2.5">
                        <label className="flex cursor-pointer items-center gap-2.5 rounded-lg px-1 py-1 transition-colors hover:bg-surface-2/60">
                          <span
                            className={cn(
                              "relative h-8 w-8 flex-none overflow-hidden rounded-full border border-line-2",
                              !DRAW_COLORS.includes(color as (typeof DRAW_COLORS)[number]) &&
                                "ring-2 ring-accent ring-offset-2 ring-offset-surface",
                            )}
                            style={{
                              background:
                                "conic-gradient(#C2671A, #2F6B4F, #1F4B99, #B3382C, #C2671A)",
                            }}
                          >
                            <input
                              type="color"
                              value={customColor}
                              aria-label="Custom colour"
                              className="absolute inset-0 h-full w-full cursor-pointer opacity-0"
                              onChange={(event) => {
                                setCustomColor(event.target.value);
                                setColor(event.target.value.toUpperCase());
                              }}
                            />
                          </span>
                          <span className="min-w-0 flex-1">
                            <span className="block text-[12.5px] font-medium text-ink">
                              Custom colour
                            </span>
                            <span className="block text-[11px] text-ink-3">
                              Open the colour wheel
                            </span>
                          </span>
                          <Palette size={13} className="flex-none text-ink-3" />
                        </label>
                      </div>
                    </div>
                  </>
                )}
              </div>
              <span className="h-5 w-px flex-none bg-line" aria-hidden />
              {sizeControl}
              {isInkTool && (
                <>
                  <span className="h-5 w-px flex-none bg-line" aria-hidden />
                  <div className="relative flex items-center">
                    <button
                      type="button"
                      onClick={() => setPaperMenuOpen((value) => !value)}
                      aria-label="Paper background"
                      title={`Paper — ${BACKGROUND_LABELS[background]}`}
                      aria-haspopup="dialog"
                      aria-expanded={paperMenuOpen}
                      className={cn(
                        "inline-flex h-9 items-center gap-1.5 rounded-lg px-2 text-[12px] font-medium transition-colors sm:h-8 @xl:px-2.5",
                        background !== "blank"
                          ? "bg-accent-soft text-accent"
                          : "text-ink-3 hover:bg-surface hover:text-ink",
                      )}
                    >
                      <LayoutGrid size={14} />
                      <span className="hidden @xl:inline">Paper</span>
                    </button>
                    {paperMenuOpen && (
                      <>
                        <button
                          type="button"
                          aria-label="Close paper picker"
                          tabIndex={-1}
                          className="fixed inset-0 z-20 cursor-default"
                          onClick={() => setPaperMenuOpen(false)}
                        />
                        <div
                          role="dialog"
                          aria-label="Paper background"
                          className="nv-pop absolute top-full right-0 z-30 mt-1.5 w-[190px] origin-top-right rounded-xl border border-line bg-surface p-2.5 shadow-[var(--shadow-float)]"
                        >
                          <p className="px-1 pb-2 text-[10.5px] font-semibold tracking-[0.12em] text-ink-3 uppercase">
                            Paper
                          </p>
                          <div className="grid grid-cols-2 gap-1.5">
                            {DRAWING_BACKGROUNDS.map((option) => (
                              <button
                                key={option}
                                type="button"
                                onClick={() => {
                                  controllerRef.current?.setBackground(option);
                                  setPaperMenuOpen(false);
                                }}
                                aria-label={`Paper: ${BACKGROUND_LABELS[option]}`}
                                aria-pressed={background === option}
                                className={cn(
                                  "flex flex-col items-center gap-1.5 rounded-lg p-1.5 text-[11.5px] font-medium transition-colors",
                                  background === option
                                    ? "bg-accent-soft text-accent"
                                    : "text-ink-2 hover:bg-surface-2",
                                )}
                              >
                                <span
                                  className="h-10 w-full rounded-md border border-line bg-canvas"
                                  style={backgroundPreviewStyle(option)}
                                />
                                {BACKGROUND_LABELS[option]}
                              </button>
                            ))}
                          </div>
                        </div>
                      </>
                    )}
                  </div>
                  <button
                    type="button"
                    onClick={() => setSnapEnabled((value) => !value)}
                    aria-pressed={snapEnabled}
                    aria-label="Snap shapes"
                    title="Snap shapes — hold still after drawing a shape to tidy it"
                    className={cn(
                      "inline-flex h-9 flex-none items-center gap-1.5 rounded-lg px-2 text-[12px] font-medium transition-colors sm:h-8 @xl:px-2.5",
                      snapEnabled
                        ? "bg-accent-soft text-accent"
                        : "text-ink-3 hover:bg-surface hover:text-ink",
                    )}
                  >
                    <Shapes size={14} />
                    <span className="hidden @xl:inline">Snap</span>
                  </button>
                </>
              )}
              {tool === "shape" && (
                <span className="ml-auto hidden text-[11.5px] text-ink-3 @2xl:inline">
                  Drag to draw a {SHAPE_LABELS[shapeKind]}
                </span>
              )}
            </>
          )}
        </div>
      </div>

      <div
        ref={wrapRef}
        className={cn(
          "relative w-full touch-none select-none",
          expanded ? "h-[min(68svh,680px)] min-h-[340px]" : "h-[min(54svh,520px)] min-h-[300px]",
        )}
      >
        <canvas
          ref={canvasRef}
          className={cn(
            "absolute inset-0 block h-full w-full touch-none select-none",
            tool === "eraser" && "cursor-none",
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
        {snapNotice && (
          <div
            key={snapNotice.id}
            role="status"
            className="nv-pop pointer-events-none absolute top-3 left-1/2 z-10 -translate-x-1/2 rounded-full border border-line bg-surface/95 px-3 py-1 text-[12px] font-medium text-ink shadow-[var(--shadow-soft)]"
          >
            Snapped to {snapNotice.label}
          </div>
        )}
        <div className="absolute right-2 bottom-2 z-10 flex items-center gap-0.5 rounded-lg border border-line bg-surface/90 p-0.5 shadow-[var(--shadow-soft)] backdrop-blur">
          <button
            type="button"
            onClick={() => controllerRef.current?.zoomOut()}
            disabled={zoom <= 1}
            aria-label="Zoom out"
            title="Zoom out"
            className="inline-flex h-8 w-8 items-center justify-center rounded-md text-ink-2 transition-colors hover:bg-surface-2 hover:text-ink disabled:opacity-30"
          >
            <ZoomOut size={14} />
          </button>
          <button
            type="button"
            onClick={() => controllerRef.current?.resetView()}
            aria-label="Reset zoom"
            title="Reset zoom"
            className="h-8 min-w-[46px] rounded-md px-1 text-[11.5px] font-medium text-ink-2 tabular-nums transition-colors hover:bg-surface-2 hover:text-ink"
          >
            {Math.round(zoom * 100)}%
          </button>
          <button
            type="button"
            onClick={() => controllerRef.current?.zoomIn()}
            disabled={zoom >= 4}
            aria-label="Zoom in"
            title="Zoom in"
            className="inline-flex h-8 w-8 items-center justify-center rounded-md text-ink-2 transition-colors hover:bg-surface-2 hover:text-ink disabled:opacity-30"
          >
            <ZoomIn size={14} />
          </button>
        </div>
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
