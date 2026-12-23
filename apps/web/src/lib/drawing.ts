import type { Drawing, DrawingPoint, DrawingStroke, DrawingTool } from "@notesvault/shared";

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

  // Pressure-aware pen: the smoothed path is drawn in short chunks with interpolated widths, so
  // strokes taper like real ink (heavier in the middle, lighter at the ends).
  const hasPressure = stroke.tool === "pen" && points.some((p) => p[2] !== undefined);
  if (hasPressure) {
    const baseWidth = Math.max(0.7, toolWidth(stroke, scale));
    const pressures = points.map((p) => Math.min(1, Math.max(0, p[2] ?? 0.5)));
    const widthFor = (values: number[]) => {
      const avg = values.reduce((sum, v) => sum + v, 0) / values.length;
      return baseWidth * (0.55 + avg * 0.95);
    };
    ctx.globalAlpha = 1;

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

export function renderDrawing(
  ctx: CanvasRenderingContext2D,
  drawing: Drawing | null | undefined,
  width: number,
  height: number,
  visiblePoints?: number,
  theme: InkTheme = "light",
) {
  ctx.clearRect(0, 0, width, height);
  if (!drawing || drawing.strokes.length === 0) return;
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
  const kept: DrawingStroke[] = [];
  let changed = false;

  for (const stroke of strokes) {
    let hit = false;
    const pts = stroke.points;
    if (pts.length === 1) {
      const p = pts[0]!;
      const dx = p[0] - nx;
      const dy = (p[1] - ny) * aspect;
      hit = dx * dx + dy * dy <= radiusSq;
    } else {
      for (let i = 0; i < pts.length - 1; i++) {
        const a = pts[i]!;
        const b = pts[i + 1]!;
        const d = segmentDistanceSq(nx, ny, a[0], a[1] * aspect, b[0], b[1] * aspect);
        if (d <= radiusSq) {
          hit = true;
          break;
        }
      }
    }
    if (hit) changed = true;
    else kept.push(stroke);
  }

  return { strokes: kept, changed };
}
