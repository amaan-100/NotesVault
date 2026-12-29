import type {
  Drawing,
  DrawingBackground,
  DrawingPoint,
  DrawingStroke,
  DrawingTool,
} from "@notesvault/shared";

export type InkTheme = "light" | "dark";

/** Aspect ratio assumed for older drawings saved before the aspect field existed. */
export const DEFAULT_DRAWING_ASPECT = 1.5;

export function toolWidth(stroke: Pick<DrawingStroke, "tool" | "size">, scale: number): number {
  const base = stroke.size * scale;
  switch (stroke.tool) {
    case "pen":
      return base;
    case "pencil":
      return base * 1.65;
    case "marker":
      return base * 4.2;
  }
}

export function toolAlpha(tool: DrawingTool): number {
  switch (tool) {
    case "pen":
      return 1;
    case "pencil":
      return 0.55;
    case "marker":
      return 0.22;
  }
}

/**
 * Width multiplier for a pressure reading (0..1). Pen tapers the most; pencil and marker react
 * more gently, like a soft graphite tip and a felt chisel. Mouse input sits at 0.5.
 */
export function pressureWidthFactor(tool: DrawingTool, pressure: number): number {
  const p = Math.min(1, Math.max(0, pressure));
  switch (tool) {
    case "pen":
      return 0.55 + p * 0.95;
    case "pencil":
      return 0.65 + p * 0.85;
    case "marker":
      return 0.8 + p * 0.45;
  }
}

// ── Theme-aware ink ───────────────────────────────────────────────────────
// Like Apple Notes / Freeform, ink colours adapt to the background: dark ink is lightened on a
// dark canvas and very light ink is darkened on a light canvas, so drawings stay readable when
// the app theme changes without changing the stored strokes.

function hexToRgb(hex: string): [number, number, number] {
  const value = hex.replace("#", "");
  const r = Number.parseInt(value.slice(0, 2), 16);
  const g = Number.parseInt(value.slice(2, 4), 16);
  const b = Number.parseInt(value.slice(4, 6), 16);
  return [r, g, b];
}

function rgbToHsl(r: number, g: number, b: number): [number, number, number] {
  const rn = r / 255;
  const gn = g / 255;
  const bn = b / 255;
  const max = Math.max(rn, gn, bn);
  const min = Math.min(rn, gn, bn);
  const l = (max + min) / 2;
  if (max === min) return [0, 0, l];
  const d = max - min;
  const s = l > 0.5 ? d / (2 - max - min) : d / (max + min);
  let h: number;
  switch (max) {
    case rn:
      h = (gn - bn) / d + (gn < bn ? 6 : 0);
      break;
    case gn:
      h = (bn - rn) / d + 2;
      break;
    default:
      h = (rn - gn) / d + 4;
  }
  return [h / 6, s, l];
}

function hslToHex(h: number, s: number, l: number): string {
  const hue = ((h % 1) + 1) % 1;
  const sat = Math.min(1, Math.max(0, s));
  const light = Math.min(1, Math.max(0, l));
  const channel = (n: number) => {
    const k = (n + hue * 12) % 12;
    const a = sat * Math.min(light, 1 - light);
    const value = light - a * Math.max(-1, Math.min(k - 3, Math.min(9 - k, 1)));
    return Math.round(value * 255)
      .toString(16)
      .padStart(2, "0");
  };
  return `#${channel(0)}${channel(8)}${channel(4)}`.toUpperCase();
}

/**
 * Returns the colour a stroke should be drawn in for the current theme. Mid-tone and already
 * appropriate colours pass through unchanged; near-black ink becomes light on dark and near-white
 * ink becomes dark on light. Hue is preserved so blue inks stay blue.
 */
export function adaptInkColor(hex: string, theme: InkTheme): string {
  if (!/^#[0-9a-fA-F]{6}$/.test(hex)) return hex;
  const [r, g, b] = hexToRgb(hex);
  const [h, s, l] = rgbToHsl(r, g, b);

  if (theme === "dark") {
    // Anything darker than a mid tone is lifted into a light, readable version of itself.
    if (l >= 0.56) return hex.toUpperCase();
    const lifted = 0.9 - l * 0.62;
    return hslToHex(h, s, Math.min(0.9, Math.max(0.6, lifted)));
  }

  // Light theme: knock back very light inks (e.g. strokes drawn with light ink in dark mode).
  if (l <= 0.62) return hex.toUpperCase();
  const lowered = Math.max(0.16, 1 - l * 0.78);
  return hslToHex(h, Math.min(s, 0.72), lowered);
}

// ── Viewport fitting ──────────────────────────────────────────────────────

export interface DrawViewport {
  /** Width, height and offset (CSS px) of the drawing area inside the target canvas */
  dw: number;
  dh: number;
  ox: number;
  oy: number;
  aspect: number;
}

/** Fits a drawing's aspect ratio inside a box without stretching it (letterboxed). */
export function fitViewport(width: number, height: number, aspect: number): DrawViewport {
  const a = Math.min(8, Math.max(0.2, aspect || DEFAULT_DRAWING_ASPECT));
  const scale = Math.min(width, height * a);
  const dw = Math.max(1, scale);
  const dh = Math.max(1, scale / a);
  return { dw, dh, ox: (width - dw) / 2, oy: (height - dh) / 2, aspect: a };
}

/**
 * Draws one stroke into a 2D context. Points are normalised (0..1) inside the viewport.
 */
export function drawStroke(
  ctx: CanvasRenderingContext2D,
  stroke: Pick<DrawingStroke, "tool" | "color" | "size">,
  points: readonly DrawingPoint[],
  viewport: DrawViewport,
  theme: InkTheme = "light",
) {
  if (points.length === 0 || viewport.dw <= 0 || viewport.dh <= 0) return;
  const { dw, dh, ox, oy } = viewport;
  const scale = Math.max(0.16, dw / 720);
  const color = adaptInkColor(stroke.color, theme);
  const px = points.map((p) => [ox + p[0] * dw, oy + p[1] * dh] as const);
  const first = px[0]!;

  ctx.save();
  ctx.strokeStyle = color;
  ctx.fillStyle = color;
  ctx.lineCap = "round";
  ctx.lineJoin = "round";

  // Pressure-aware ink: the smoothed path is drawn in short chunks with interpolated widths, so
  // pen, pencil and marker strokes thicken with pressure and taper at the ends.
  const hasPressure = points.some((p) => p[2] !== undefined);
  if (hasPressure) {
    const baseWidth = Math.max(0.7, toolWidth(stroke, scale));
    const pressures = points.map((p) => Math.min(1, Math.max(0, p[2] ?? 0.5)));
    const widthFor = (values: number[]) => {
      const avg = values.reduce((sum, v) => sum + v, 0) / values.length;
      return baseWidth * pressureWidthFactor(stroke.tool, avg);
    };
    ctx.globalAlpha = toolAlpha(stroke.tool);

    if (px.length === 1) {
      ctx.lineWidth = widthFor([pressures[0]!]);
      ctx.beginPath();
      ctx.arc(first[0], first[1], Math.max(ctx.lineWidth / 2, 0.8), 0, Math.PI * 2);
      ctx.fill();
      ctx.restore();
      return;
    }
    if (px.length === 2) {
      const second = px[1]!;
      ctx.lineWidth = widthFor([pressures[0]!, pressures[1]!]);
      ctx.beginPath();
      ctx.moveTo(first[0], first[1]);
      ctx.lineTo(second[0], second[1]);
      ctx.stroke();
      ctx.restore();
      return;
    }

    const n = px.length;
    const mid = (a: readonly [number, number], b: readonly [number, number]) =>
      [(a[0] + b[0]) / 2, (a[1] + b[1]) / 2] as const;
    const last = px[n - 1]!;

    // First curved chunk: p0 → mid(p1, p2) through p1
    let prevMid = mid(px[1]!, px[2]!);
    ctx.lineWidth = widthFor([pressures[0]!, pressures[1]!, pressures[2]!]);
    ctx.beginPath();
    ctx.moveTo(first[0], first[1]);
    ctx.quadraticCurveTo(px[1]![0], px[1]![1], prevMid[0], prevMid[1]);
    ctx.stroke();

    for (let i = 2; i < n - 1; i++) {
      const nextMid = i === n - 2 ? ([last[0], last[1]] as const) : mid(px[i]!, px[i + 1]!);
      ctx.lineWidth = widthFor([pressures[i - 1]!, pressures[i]!, pressures[i + 1]!]);
      ctx.beginPath();
      ctx.moveTo(prevMid[0], prevMid[1]);
      ctx.quadraticCurveTo(px[i]![0], px[i]![1], nextMid[0], nextMid[1]);
      ctx.stroke();
      prevMid = nextMid;
    }

    if (n > 3) {
      ctx.lineWidth = widthFor([pressures[n - 2]!, pressures[n - 1]!]);
      ctx.beginPath();
      ctx.moveTo(prevMid[0], prevMid[1]);
      ctx.lineTo(last[0], last[1]);
      ctx.stroke();
    }
    ctx.restore();
    return;
  }

  const lineWidth = Math.max(0.7, toolWidth(stroke, scale));
  ctx.globalAlpha = toolAlpha(stroke.tool);
  ctx.lineWidth = lineWidth;

  if (px.length === 1) {
    ctx.beginPath();
    ctx.arc(first[0], first[1], Math.max(lineWidth / 2, 0.8), 0, Math.PI * 2);
    ctx.fill();
    ctx.restore();
    return;
  }

  ctx.beginPath();
  ctx.moveTo(first[0], first[1]);
  if (px.length === 2) {
    const second = px[1]!;
    ctx.lineTo(second[0], second[1]);
  } else {
    for (let i = 1; i < px.length - 1; i++) {
      const current = px[i]!;
      const next = px[i + 1]!;
      ctx.quadraticCurveTo(
        current[0],
        current[1],
        (current[0] + next[0]) / 2,
        (current[1] + next[1]) / 2,
      );
    }
    const last = px[px.length - 1]!;
    ctx.lineTo(last[0], last[1]);
  }
  ctx.stroke();
  ctx.restore();
}

/** Draws the paper pattern (dots, ruled or squared) behind strokes; blank draws nothing. */
export function drawDrawingBackground(
  ctx: CanvasRenderingContext2D,
  background: DrawingBackground | undefined,
  width: number,
  height: number,
  theme: InkTheme = "light",
) {
  if (!background || background === "blank" || width <= 0 || height <= 0) return;
  const dark = theme === "dark";
  const lineColor = dark ? "rgba(226, 232, 240, 0.1)" : "rgba(70, 62, 48, 0.1)";
  const dotColor = dark ? "rgba(226, 232, 240, 0.2)" : "rgba(70, 62, 48, 0.2)";
  const step = Math.max(16, width / 36);
  const lineWidth = Math.max(1, width / 1100);

  ctx.save();
  if (background === "dots") {
    ctx.fillStyle = dotColor;
    const radius = Math.max(0.8, step * 0.055);
    for (let y = step / 2; y < height; y += step) {
      for (let x = step / 2; x < width; x += step) {
        ctx.beginPath();
        ctx.arc(x, y, radius, 0, Math.PI * 2);
        ctx.fill();
      }
    }
    ctx.restore();
    return;
  }

  ctx.strokeStyle = lineColor;
  ctx.lineWidth = lineWidth;
  ctx.beginPath();
  for (let y = step; y < height; y += step) {
    ctx.moveTo(0, Math.round(y) + 0.5);
    ctx.lineTo(width, Math.round(y) + 0.5);
  }
  if (background === "squared") {
    for (let x = step; x < width; x += step) {
      ctx.moveTo(Math.round(x) + 0.5, 0);
      ctx.lineTo(Math.round(x) + 0.5, height);
    }
  }
  ctx.stroke();
  ctx.restore();
}

export function renderDrawing(
  ctx: CanvasRenderingContext2D,
  drawing: Drawing | null | undefined,
  width: number,
  height: number,
  visiblePoints?: number,
  theme: InkTheme = "light",
) {
  ctx.clearRect(0, 0, width, height);
  if (!drawing) return;
  drawDrawingBackground(ctx, drawing.background, width, height, theme);
  if (drawing.strokes.length === 0) return;
  const viewport = fitViewport(width, height, drawing.aspect ?? DEFAULT_DRAWING_ASPECT);
  let remaining = visiblePoints ?? Number.POSITIVE_INFINITY;
  for (const stroke of drawing.strokes) {
    if (remaining <= 0) break;
    const points =
      remaining >= stroke.points.length ? stroke.points : stroke.points.slice(0, remaining);
    remaining -= stroke.points.length;
    drawStroke(ctx, stroke, points, viewport, theme);
  }
}

export function drawingPointCount(drawing: Drawing | null | undefined): number {
  if (!drawing) return 0;
  return drawing.strokes.reduce((sum, s) => sum + s.points.length, 0);
}

function segmentDistanceSq(
  px: number,
  py: number,
  ax: number,
  ay: number,
  bx: number,
  by: number,
): number {
  const dx = bx - ax;
  const dy = by - ay;
  const lenSq = dx * dx + dy * dy;
  if (lenSq === 0) {
    const ex = px - ax;
    const ey = py - ay;
    return ex * ex + ey * ey;
  }
  let t = ((px - ax) * dx + (py - ay) * dy) / lenSq;
  t = Math.max(0, Math.min(1, t));
  const cx = ax + t * dx;
  const cy = ay + t * dy;
  const ex = px - cx;
  const ey = py - cy;
  return ex * ex + ey * ey;
}

/**
 * Object eraser: removes every stroke that passes within `radius` (in normalised width units) of
 * the pointer position. `aspect` is viewport height / width so the hit area stays circular.
 */
export function eraseStrokesAt(
  strokes: readonly DrawingStroke[],
  nx: number,
  ny: number,
  radius: number,
  aspect: number,
): { strokes: DrawingStroke[]; changed: boolean } {
  const radiusSq = radius * radius;
  // Work in "width units": y is multiplied by aspect so the eraser stays circular on screen.
  const circleY = ny * aspect;

  const touched = new Set<number>();
  const touchedGroups = new Set<string>();
  for (let index = 0; index < strokes.length; index++) {
    const stroke = strokes[index]!;
    let hit = false;
    const pts = stroke.points;
    if (pts.length === 1) {
      const p = pts[0]!;
      const dx = p[0] - nx;
      const dy = p[1] * aspect - circleY;
      hit = dx * dx + dy * dy <= radiusSq;
    } else {
      for (let i = 0; i < pts.length - 1; i++) {
        const a = pts[i]!;
        const b = pts[i + 1]!;
        const d = segmentDistanceSq(nx, circleY, a[0], a[1] * aspect, b[0], b[1] * aspect);
        if (d <= radiusSq) {
          hit = true;
          break;
        }
      }
    }
    if (hit) {
      touched.add(index);
      if (stroke.groupId) touchedGroups.add(stroke.groupId);
    }
  }

  if (touched.size === 0 && touchedGroups.size === 0) {
    return { strokes: strokes.slice(), changed: false };
  }
  // A snapped shape is erased as one unit: touching any edge removes every stroke in the group.
  const kept = strokes.filter(
    (stroke, index) =>
      !touched.has(index) && !(stroke.groupId && touchedGroups.has(stroke.groupId)),
  );
  return { strokes: kept, changed: true };
}

// ── Area eraser ───────────────────────────────────────────────────────────
// Like Apple Notes' eraser: only the ink under the eraser disappears. A stroke that is partly
// erased is split into the pieces that remain, with the cut ends interpolated (and pressure kept
// for the pen), so the rest of the line stays exactly where it was.

export type EraserMode = "area" | "stroke";

interface SegmentCircleInterval {
  /** Parameters along the segment (0..1) where it is inside the eraser circle */
  t0: number;
  t1: number;
}

/**
 * Intersects a segment with a circle. Coordinates must already be scaled so the circle is round
 * (i.e. y multiplied by the canvas aspect). Returns null when the segment never enters the circle.
 */
function segmentCircleInterval(
  ax: number,
  ay: number,
  bx: number,
  by: number,
  cx: number,
  cy: number,
  r: number,
): SegmentCircleInterval | null {
  const dx = bx - ax;
  const dy = by - ay;
  const fx = ax - cx;
  const fy = ay - cy;
  const a = dx * dx + dy * dy;
  if (a === 0) {
    return fx * fx + fy * fy <= r * r ? { t0: 0, t1: 1 } : null;
  }
  const b = 2 * (fx * dx + fy * dy);
  const c = fx * fx + fy * fy - r * r;
  const disc = b * b - 4 * a * c;
  if (disc <= 0) return null;
  const root = Math.sqrt(disc);
  let t0 = (-b - root) / (2 * a);
  let t1 = (-b + root) / (2 * a);
  if (t1 <= 0 || t0 >= 1) return null;
  t0 = Math.max(0, t0);
  t1 = Math.min(1, t1);
  return { t0, t1 };
}

function lerpPoint(a: DrawingPoint, b: DrawingPoint, t: number): DrawingPoint {
  const x = a[0] + (b[0] - a[0]) * t;
  const y = a[1] + (b[1] - a[1]) * t;
  if (a[2] === undefined && b[2] === undefined) return [x, y];
  const pressureA = a[2] ?? 0.5;
  const pressureB = b[2] ?? 0.5;
  return [x, y, pressureA + (pressureB - pressureA) * t];
}

/** Half the visible stroke width in normalised width units (so thick ink is fully erased). */
function strokeHalfWidth(stroke: DrawingStroke, viewportWidth: number | undefined): number {
  if (!viewportWidth || viewportWidth <= 0) return 0;
  const scale = Math.max(0.16, viewportWidth / 720);
  return toolWidth(stroke, scale) / viewportWidth / 2;
}

function appendPoint(fragment: DrawingPoint[], point: DrawingPoint) {
  const last = fragment[fragment.length - 1];
  if (last && Math.abs(last[0] - point[0]) < 1e-9 && Math.abs(last[1] - point[1]) < 1e-9) return;
  fragment.push(point);
}

/**
 * Area eraser: removes only the parts of strokes that fall inside the eraser circle (normalised
 * `nx`, `ny`, `radius` in width units; `aspect` = viewport height / width). Touched strokes are
 * split into the fragments that remain. When `viewportWidth` is given, each stroke's own ink width
 * is added to the eraser radius so thick marker strokes are erased where they are visible.
 */
export function eraseAreaAt(
  strokes: readonly DrawingStroke[],
  nx: number,
  ny: number,
  radius: number,
  aspect: number,
  viewportWidth?: number,
): { strokes: DrawingStroke[]; changed: boolean } {
  const kept: DrawingStroke[] = [];
  let changed = false;
  const circleCy = ny * aspect;

  for (const stroke of strokes) {
    const r = radius + strokeHalfWidth(stroke, viewportWidth);
    const rSq = r * r;
    const pts = stroke.points;

    if (pts.length === 1) {
      const p = pts[0]!;
      const dx = p[0] - nx;
      const dy = (p[1] - ny) * aspect;
      if (dx * dx + dy * dy <= rSq) {
        changed = true;
        continue;
      }
      kept.push(stroke);
      continue;
    }

    let touched = false;
    for (let i = 0; i < pts.length - 1; i++) {
      const a = pts[i]!;
      const b = pts[i + 1]!;
      if (segmentCircleInterval(a[0], a[1] * aspect, b[0], b[1] * aspect, nx, circleCy, r)) {
        touched = true;
        break;
      }
    }
    if (!touched) {
      kept.push(stroke);
      continue;
    }

    changed = true;
    const fragments: DrawingPoint[][] = [];
    const first = pts[0]!;
    let current: DrawingPoint[] = [];
    const firstDx = first[0] - nx;
    const firstDy = (first[1] - ny) * aspect;
    if (firstDx * firstDx + firstDy * firstDy > rSq) current.push(first);

    for (let i = 1; i < pts.length; i++) {
      const a = pts[i - 1]!;
      const b = pts[i]!;
      const interval = segmentCircleInterval(
        a[0],
        a[1] * aspect,
        b[0],
        b[1] * aspect,
        nx,
        circleCy,
        r,
      );
      if (!interval) {
        appendPoint(current, a);
        appendPoint(current, b);
        continue;
      }
      const { t0, t1 } = interval;
      if (t0 > 0) {
        appendPoint(current, a);
        appendPoint(current, lerpPoint(a, b, t0));
        if (current.length > 0) fragments.push(current);
        current = [];
      } else if (current.length > 0) {
        fragments.push(current);
        current = [];
      }
      if (t1 < 1) {
        current = [lerpPoint(a, b, t1), b];
      } else {
        current = [];
      }
    }
    if (current.length > 0) fragments.push(current);

    for (const points of fragments) {
      kept.push({
        tool: stroke.tool,
        color: stroke.color,
        size: stroke.size,
        points,
        ...(stroke.groupId ? { groupId: stroke.groupId } : {}),
      });
    }
  }

  return { strokes: kept, changed };
}

// ── Selection, hit testing & transforms ───────────────────────────────────

export interface StrokeBounds {
  minX: number;
  minY: number;
  maxX: number;
  maxY: number;
  width: number;
  height: number;
}

export type SelectionHandle = "nw" | "n" | "ne" | "e" | "se" | "s" | "sw" | "w";

function clampUnit(value: number): number {
  return Math.min(1.05, Math.max(-0.05, value));
}

/** Every stroke index belonging to the same item as `index` (a group, or just the one stroke). */
export function selectionIndicesForStroke(
  strokes: readonly DrawingStroke[],
  index: number,
): number[] {
  const target = strokes[index];
  if (!target) return [];
  if (!target.groupId) return [index];
  const indices: number[] = [];
  for (let i = 0; i < strokes.length; i++) {
    if (strokes[i]?.groupId === target.groupId) indices.push(i);
  }
  return indices;
}

export function selectionBounds(
  strokes: readonly DrawingStroke[],
  indices: readonly number[],
): StrokeBounds | null {
  let minX = Number.POSITIVE_INFINITY;
  let maxX = Number.NEGATIVE_INFINITY;
  let minY = Number.POSITIVE_INFINITY;
  let maxY = Number.NEGATIVE_INFINITY;
  for (const index of indices) {
    const stroke = strokes[index];
    if (!stroke) continue;
    for (const p of stroke.points) {
      if (p[0] < minX) minX = p[0];
      if (p[0] > maxX) maxX = p[0];
      if (p[1] < minY) minY = p[1];
      if (p[1] > maxY) maxY = p[1];
    }
  }
  if (!Number.isFinite(minX)) return null;
  return { minX, minY, maxX, maxY, width: maxX - minX, height: maxY - minY };
}

/** Returns the topmost stroke under the pointer (normalised coordinates), or -1. */
export function hitTestStrokes(
  strokes: readonly DrawingStroke[],
  nx: number,
  ny: number,
  tolerance: number,
  aspect: number,
  viewportWidth?: number,
): number {
  const circleY = ny * aspect;
  for (let index = strokes.length - 1; index >= 0; index--) {
    const stroke = strokes[index]!;
    const r = tolerance + strokeHalfWidth(stroke, viewportWidth);
    const rSq = r * r;
    const pts = stroke.points;
    if (pts.length === 1) {
      const p = pts[0]!;
      const dx = p[0] - nx;
      const dy = p[1] * aspect - circleY;
      if (dx * dx + dy * dy <= rSq) return index;
      continue;
    }
    for (let i = 0; i < pts.length - 1; i++) {
      const a = pts[i]!;
      const b = pts[i + 1]!;
      if (segmentDistanceSq(nx, circleY, a[0], a[1] * aspect, b[0], b[1] * aspect) <= rSq) {
        return index;
      }
    }
  }
  return -1;
}

function transformSelected(
  strokes: readonly DrawingStroke[],
  indices: readonly number[],
  transform: (point: DrawingPoint) => DrawingPoint,
): DrawingStroke[] {
  const selected = new Set(indices);
  return strokes.map((stroke, index) => {
    if (!selected.has(index)) return stroke;
    return { ...stroke, points: stroke.points.map(transform) };
  });
}

export function translateSelection(
  strokes: readonly DrawingStroke[],
  indices: readonly number[],
  dx: number,
  dy: number,
): DrawingStroke[] {
  if (indices.length === 0) return strokes.slice();
  return transformSelected(strokes, indices, (p): DrawingPoint => {
    const x = clampUnit(p[0] + dx);
    const y = clampUnit(p[1] + dy);
    return p[2] === undefined ? [x, y] : [x, y, p[2]];
  });
}

export function resizeSelection(
  strokes: readonly DrawingStroke[],
  indices: readonly number[],
  handle: SelectionHandle,
  start: StrokeBounds,
  dx: number,
  dy: number,
): DrawingStroke[] {
  if (indices.length === 0) return strokes.slice();
  const minSize = 0.02;
  let minX = start.minX;
  let maxX = start.maxX;
  let minY = start.minY;
  let maxY = start.maxY;
  if (handle.includes("w")) minX = Math.min(maxX - minSize, Math.max(-0.05, minX + dx));
  if (handle.includes("e")) maxX = Math.max(minX + minSize, Math.min(1.05, maxX + dx));
  if (handle.includes("n")) minY = Math.min(maxY - minSize, Math.max(-0.05, minY + dy));
  if (handle.includes("s")) maxY = Math.max(minY + minSize, Math.min(1.05, maxY + dy));
  const scaleX = (maxX - minX) / Math.max(start.width, 1e-6);
  const scaleY = (maxY - minY) / Math.max(start.height, 1e-6);
  return transformSelected(strokes, indices, (p): DrawingPoint => {
    const x = clampUnit(minX + (p[0] - start.minX) * scaleX);
    const y = clampUnit(minY + (p[1] - start.minY) * scaleY);
    return p[2] === undefined ? [x, y] : [x, y, p[2]];
  });
}

export function duplicateSelection(
  strokes: readonly DrawingStroke[],
  indices: readonly number[],
  newGroupId: () => string,
): { strokes: DrawingStroke[]; indices: number[] } {
  const selected = new Set(indices);
  const groupMap = new Map<string, string>();
  const copies: DrawingStroke[] = [];
  for (let index = 0; index < strokes.length; index++) {
    if (!selected.has(index)) continue;
    const stroke = strokes[index]!;
    let groupId = stroke.groupId;
    if (groupId) {
      let mapped = groupMap.get(groupId);
      if (!mapped) {
        mapped = newGroupId();
        groupMap.set(groupId, mapped);
      }
      groupId = mapped;
    }
    copies.push({
      ...stroke,
      ...(groupId ? { groupId } : {}),
      points: stroke.points.map((p) => [...p] as DrawingPoint),
    });
  }
  const appended = [...strokes, ...copies];
  const nextIndices = copies.map((_, i) => strokes.length + i);
  return { strokes: appended, indices: nextIndices };
}

export function reorderSelection(
  strokes: readonly DrawingStroke[],
  indices: readonly number[],
  to: "front" | "back",
): { strokes: DrawingStroke[]; indices: number[] } {
  const selected = new Set(indices);
  const picked: DrawingStroke[] = [];
  const rest: DrawingStroke[] = [];
  for (let index = 0; index < strokes.length; index++) {
    const stroke = strokes[index]!;
    if (selected.has(index)) picked.push(stroke);
    else rest.push(stroke);
  }
  if (picked.length === 0) return { strokes: strokes.slice(), indices: [] };
  const ordered = to === "front" ? [...rest, ...picked] : [...picked, ...rest];
  const start = to === "front" ? rest.length : 0;
  return {
    strokes: ordered,
    indices: picked.map((_, i) => start + i),
  };
}
