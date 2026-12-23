import type { Drawing, DrawingPoint, DrawingStroke, DrawingTool } from "@notesvault/shared";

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
 * Draws one stroke into a 2D context. Points are normalised (0..1); the context is expected to
 * be scaled so that (width, height) are CSS pixels.
 */
export function drawStroke(
  ctx: CanvasRenderingContext2D,
  stroke: Pick<DrawingStroke, "tool" | "color" | "size">,
  points: readonly DrawingPoint[],
  width: number,
  height: number,
) {
  if (points.length === 0 || width <= 0 || height <= 0) return;
  const scale = Math.max(0.16, width / 720);
  let lineWidth = Math.max(0.7, toolWidth(stroke, scale));
  if (stroke.tool === "pen" && points.some((p) => p[2] !== undefined)) {
    const pressures = points.map((p) => p[2] ?? 0.5);
    const avg = pressures.reduce((sum, v) => sum + v, 0) / pressures.length;
    lineWidth *= 0.78 + avg * 0.5;
  }
  const px = points.map((p) => [p[0] * width, p[1] * height] as const);
  const first = px[0]!;

  ctx.save();
  ctx.globalAlpha = toolAlpha(stroke.tool);
  ctx.strokeStyle = stroke.color;
  ctx.fillStyle = stroke.color;
  ctx.lineCap = "round";
  ctx.lineJoin = "round";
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
) {
  ctx.clearRect(0, 0, width, height);
  if (!drawing || drawing.strokes.length === 0) return;
  let remaining = visiblePoints ?? Number.POSITIVE_INFINITY;
  for (const stroke of drawing.strokes) {
    if (remaining <= 0) break;
    const points =
      remaining >= stroke.points.length ? stroke.points : stroke.points.slice(0, remaining);
    remaining -= stroke.points.length;
    drawStroke(ctx, stroke, points, width, height);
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
 * the pointer position. `aspect` is canvas height / width so the hit area stays circular.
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
    const extra = false;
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
    if (hit || extra) changed = true;
    else kept.push(stroke);
  }

  return { strokes: kept, changed };
}

export function strokeToSvgPath(stroke: DrawingStroke, width: number, height: number): string {
  const pts = stroke.points.map((p) => [p[0] * width, p[1] * height] as const);
  if (pts.length === 0) return "";
  const first = pts[0]!;
  let d = `M ${first[0].toFixed(1)} ${first[1].toFixed(1)}`;
  if (pts.length === 2) {
    const second = pts[1]!;
    d += ` L ${second[0].toFixed(1)} ${second[1].toFixed(1)}`;
    return d;
  }
  for (let i = 1; i < pts.length - 1; i++) {
    const c = pts[i]!;
    const n = pts[i + 1]!;
    d += ` Q ${c[0].toFixed(1)} ${c[1].toFixed(1)} ${((c[0] + n[0]) / 2).toFixed(1)} ${((c[1] + n[1]) / 2).toFixed(1)}`;
  }
  const last = pts[pts.length - 1]!;
  d += ` L ${last[0].toFixed(1)} ${last[1].toFixed(1)}`;
  return d;
}
