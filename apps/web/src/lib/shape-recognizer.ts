import type { DrawingPoint, DrawingTool } from "@notesvault/shared";

export type ShapeKind =
  | "line"
  | "square"
  | "rectangle"
  | "circle"
  | "ellipse"
  | "triangle"
  | "diamond"
  | "star"
  | "arrow";

export interface StrokeStyle {
  tool: DrawingTool;
  color: string;
  size: number;
}

export interface StrokeLike extends StrokeStyle {
  points: readonly DrawingPoint[];
}

export interface RecognizedShape {
  kind: ShapeKind;
  /** Replacement strokes in normalised (0..1) coordinates — polygons are split into crisp edges. */
  strokes: StrokeLike[];
  score: number;
}

interface P {
  x: number;
  y: number;
}

const RESAMPLE_N = 64;
const MIN_SIZE = 0.07; // minimum bounding diagonal, in units of canvas height
const MAX_DISTANCE = 0.105; // mean distance after normalisation (unit box) accepted as a shape

// ── Basic geometry ────────────────────────────────────────────────────────

function toIso(points: readonly DrawingPoint[], aspect: number): P[] {
  const out: P[] = [];
  for (const p of points) {
    const next = { x: p[0] * aspect, y: p[1] };
    const prev = out[out.length - 1];
    if (prev && Math.abs(prev.x - next.x) < 1e-6 && Math.abs(prev.y - next.y) < 1e-6) continue;
    out.push(next);
  }
  return out;
}

function pathLength(points: readonly P[]): number {
  let total = 0;
  for (let i = 1; i < points.length; i++) {
    total += Math.hypot(points[i]!.x - points[i - 1]!.x, points[i]!.y - points[i - 1]!.y);
  }
  return total;
}

function boundingBox(points: readonly P[]) {
  let minX = Number.POSITIVE_INFINITY;
  let maxX = Number.NEGATIVE_INFINITY;
  let minY = Number.POSITIVE_INFINITY;
  let maxY = Number.NEGATIVE_INFINITY;
  for (const p of points) {
    if (p.x < minX) minX = p.x;
    if (p.x > maxX) maxX = p.x;
    if (p.y < minY) minY = p.y;
    if (p.y > maxY) maxY = p.y;
  }
  const width = maxX - minX;
  const height = maxY - minY;
  return {
    minX,
    maxX,
    minY,
    maxY,
    width,
    height,
    cx: (minX + maxX) / 2,
    cy: (minY + maxY) / 2,
    diag: Math.hypot(width, height),
  };
}

function centroid(points: readonly P[]): P {
  let x = 0;
  let y = 0;
  for (const p of points) {
    x += p.x;
    y += p.y;
  }
  return { x: x / points.length, y: y / points.length };
}

function resample(points: readonly P[], n = RESAMPLE_N): P[] {
  if (points.length === 0) return [];
  if (points.length === 1) return Array.from({ length: n }, () => ({ ...points[0]! }));
  const total = pathLength(points);
  if (total === 0) return Array.from({ length: n }, () => ({ ...points[0]! }));
  const interval = total / (n - 1);
  const out: P[] = [{ ...points[0]! }];
  let acc = 0;
  let prev = points[0]!;
  let i = 1;
  while (i < points.length && out.length < n) {
    const cur = points[i]!;
    const d = Math.hypot(cur.x - prev.x, cur.y - prev.y);
    if (acc + d >= interval) {
      const t = d === 0 ? 0 : (interval - acc) / d;
      const q = { x: prev.x + (cur.x - prev.x) * t, y: prev.y + (cur.y - prev.y) * t };
      out.push(q);
      prev = q;
      acc = 0;
    } else {
      acc += d;
      prev = cur;
      i += 1;
    }
  }
  while (out.length < n) out.push({ ...points[points.length - 1]! });
  return out;
}

/** Resample, centre on the centroid and scale uniformly so the longest bbox side is 1. */
function normalizeForMatch(points: readonly P[]): P[] {
  const resampled = resample(points);
  const c = centroid(resampled);
  const centered = resampled.map((p) => ({ x: p.x - c.x, y: p.y - c.y }));
  let maxExtent = 0;
  for (const p of centered) maxExtent = Math.max(maxExtent, Math.abs(p.x), Math.abs(p.y));
  const scale = maxExtent > 0 ? 0.5 / maxExtent : 1;
  return centered.map((p) => ({ x: p.x * scale, y: p.y * scale }));
}

function rotatePoints(points: readonly P[], radians: number): P[] {
  const cos = Math.cos(radians);
  const sin = Math.sin(radians);
  return points.map((p) => ({ x: p.x * cos - p.y * sin, y: p.x * sin + p.y * cos }));
}

function meanDistance(a: readonly P[], b: readonly P[]): number {
  let sum = 0;
  for (let i = 0; i < a.length; i++) {
    sum += Math.hypot(a[i]!.x - b[i]!.x, a[i]!.y - b[i]!.y);
  }
  return sum / a.length;
}

// ── Templates (rotation-invariant matching, start point does not matter) ──

function polygonTemplate(corners: Array<[number, number]>): P[] {
  const pts: P[] = [];
  for (let i = 0; i < corners.length; i++) {
    const a = corners[i]!;
    const b = corners[(i + 1) % corners.length]!;
    pts.push({ x: a[0], y: a[1] });
    // densify each edge so resampling has enough samples on straight runs
    for (let s = 1; s < 8; s++) {
      const t = s / 8;
      pts.push({ x: a[0] + (b[0] - a[0]) * t, y: a[1] + (b[1] - a[1]) * t });
    }
  }
  pts.push({ x: corners[0]![0], y: corners[0]![1] });
  return pts;
}

function starTemplate(): P[] {
  const pts: P[] = [];
  const outer = 0.5;
  const inner = 0.2;
  for (let i = 0; i <= 10; i++) {
    const k = i % 10;
    const r = k % 2 === 0 ? outer : inner;
    const a = -Math.PI / 2 + (k * Math.PI) / 5;
    pts.push({ x: 0.5 + Math.cos(a) * r, y: 0.5 + Math.sin(a) * r });
  }
  return pts;
}

type TemplateKind = "square" | "rectangle" | "triangle" | "diamond" | "star";

const TEMPLATES: Array<{ kind: TemplateKind; points: P[] }> = (
  [
    {
      kind: "square",
      points: polygonTemplate([
        [0, 0],
        [1, 0],
        [1, 1],
        [0, 1],
      ]),
    },
    {
      // A 2:1 rectangle; rotation-invariant matching also covers tall rectangles rotated 90°
      kind: "rectangle",
      points: polygonTemplate([
        [0, 0.25],
        [1, 0.25],
        [1, 0.75],
        [0, 0.75],
      ]),
    },
    {
      kind: "triangle",
      points: polygonTemplate([
        [0.5, 0],
        [1, 1],
        [0, 1],
      ]),
    },
    {
      kind: "diamond",
      points: polygonTemplate([
        [0.5, 0],
        [1, 0.5],
        [0.5, 1],
        [0, 0.5],
      ]),
    },
    { kind: "star", points: starTemplate() },
  ] as Array<{ kind: TemplateKind; points: P[] }>
).map((t) => ({ kind: t.kind, points: normalizeForMatch(t.points) }));

function bestTemplateMatch(points: readonly P[]): { kind: TemplateKind; distance: number } | null {
  const input = normalizeForMatch(points);
  let best: { kind: TemplateKind; distance: number } | null = null;
  for (const template of TEMPLATES) {
    let minDist = Number.POSITIVE_INFINITY;
    for (let deg = 0; deg < 360; deg += 15) {
      const rotated = rotatePoints(input, (deg * Math.PI) / 180);
      const d = meanDistance(rotated, template.points);
      if (d < minDist) minDist = d;
    }
    if (!best || minDist < best.distance) best = { kind: template.kind, distance: minDist };
  }
  return best;
}

// ── Ramer–Douglas–Peucker simplification (for chevrons / line checks) ─────

function pointSegmentDistance(p: P, a: P, b: P): number {
  const dx = b.x - a.x;
  const dy = b.y - a.y;
  const lenSq = dx * dx + dy * dy;
  if (lenSq === 0) return Math.hypot(p.x - a.x, p.y - a.y);
  const t = Math.max(0, Math.min(1, ((p.x - a.x) * dx + (p.y - a.y) * dy) / lenSq));
  return Math.hypot(p.x - (a.x + t * dx), p.y - (a.y + t * dy));
}

function simplify(points: readonly P[], epsilon: number): P[] {
  if (points.length <= 2) return points.map((p) => ({ ...p }));
  let maxDist = 0;
  let index = 0;
  const first = points[0]!;
  const last = points[points.length - 1]!;
  for (let i = 1; i < points.length - 1; i++) {
    const d = pointSegmentDistance(points[i]!, first, last);
    if (d > maxDist) {
      maxDist = d;
      index = i;
    }
  }
  if (maxDist > epsilon) {
    const left = simplify(points.slice(0, index + 1), epsilon);
    const right = simplify(points.slice(index), epsilon);
    return [...left.slice(0, -1), ...right];
  }
  return [{ ...first }, { ...last }];
}

// ── Stroke builders (normalised coordinates, no pressure for clean shapes) ─

function toNorm(p: P, aspect: number): DrawingPoint {
  const round = (v: number) => Math.round(v * 100000) / 100000;
  return [round(Math.min(1, Math.max(0, p.x / aspect))), round(Math.min(1, Math.max(0, p.y)))];
}

function edgeStroke(style: StrokeStyle, a: P, b: P, aspect: number): StrokeLike {
  return { ...style, points: [toNorm(a, aspect), toNorm(b, aspect)] };
}

function polygonStrokes(style: StrokeStyle, corners: P[], aspect: number): StrokeLike[] {
  const out: StrokeLike[] = [];
  for (let i = 0; i < corners.length; i++) {
    out.push(edgeStroke(style, corners[i]!, corners[(i + 1) % corners.length]!, aspect));
  }
  return out;
}

function ellipseStroke(
  center: P,
  rx: number,
  ry: number,
  aspect: number,
  style: StrokeStyle,
): StrokeLike {
  const points: DrawingPoint[] = [];
  const steps = 48;
  for (let i = 0; i <= steps; i++) {
    const a = (i / steps) * Math.PI * 2;
    points.push(toNorm({ x: center.x + Math.cos(a) * rx, y: center.y + Math.sin(a) * ry }, aspect));
  }
  return { ...style, points };
}

function starStrokes(
  center: P,
  rx: number,
  ry: number,
  aspect: number,
  style: StrokeStyle,
): StrokeLike[] {
  const innerRatio = 0.4;
  const tips: P[] = [];
  for (let k = 0; k < 10; k++) {
    const a = -Math.PI / 2 + (k * Math.PI) / 5;
    const f = k % 2 === 0 ? 1 : innerRatio;
    tips.push({ x: center.x + Math.cos(a) * rx * f, y: center.y + Math.sin(a) * ry * f });
  }
  return polygonStrokes(style, tips, aspect);
}

// ── Single-stroke recognition ─────────────────────────────────────────────

/**
 * Tries to interpret a freehand stroke (normalised points + the viewport aspect ratio, dw/dh) as
 * a geometric shape. Returns clean replacement strokes, or null when nothing matches confidently.
 */
export function recognizeShape(
  points: readonly DrawingPoint[],
  aspect: number,
  style: StrokeStyle,
): RecognizedShape | null {
  const iso = toIso(points, Math.max(0.2, aspect));
  if (iso.length < 3) return null;

  const box = boundingBox(iso);
  if (box.diag < MIN_SIZE) return null;

  const total = pathLength(iso);
  if (total < MIN_SIZE) return null;

  const first = iso[0]!;
  const last = iso[iso.length - 1]!;
  const chord = Math.hypot(last.x - first.x, last.y - first.y);

  // 1. Straight line
  if (chord / total > 0.9 && chord > MIN_SIZE) {
    return {
      kind: "line",
      score: Math.min(1, chord / total),
      strokes: [edgeStroke(style, first, last, aspect)],
    };
  }

  // 2. Closed shapes — the stroke must end near where it started
  const closed = chord / box.diag < 0.35;
  if (!closed) return null;

  const boxAspect = box.width / Math.max(box.height, 1e-6);
  const center: P = { x: box.cx, y: box.cy };
  const rx = box.width / 2;
  const ry = box.height / 2;

  // 2a. Circles and ellipses: every point sits at a consistent radial distance from the centre
  if (rx > 0 && ry > 0) {
    const sampled = resample(iso, 48);
    let errSum = 0;
    let maxErr = 0;
    for (const p of sampled) {
      const r = Math.hypot((p.x - box.cx) / rx, (p.y - box.cy) / ry);
      const err = Math.abs(r - 1);
      errSum += err;
      if (err > maxErr) maxErr = err;
    }
    const meanErr = errSum / sampled.length;
    if (meanErr < 0.11 && maxErr < 0.32) {
      const score = Math.max(0, 1 - meanErr / 0.16);
      if (boxAspect >= 0.8 && boxAspect <= 1.25) {
        const radius = (box.width + box.height) / 4;
        return {
          kind: "circle",
          score,
          strokes: [ellipseStroke(center, radius, radius, aspect, style)],
        };
      }
      return {
        kind: "ellipse",
        score,
        strokes: [ellipseStroke(center, rx, ry, aspect, style)],
      };
    }
  }

  // 2b. Polygons via rotation-invariant template matching
  const match = bestTemplateMatch(iso);
  if (!match || match.distance > MAX_DISTANCE) return null;

  const score = Math.max(0, 1 - match.distance / MAX_DISTANCE);

  switch (match.kind) {
    case "square":
    case "rectangle": {
      if (boxAspect >= 0.82 && boxAspect <= 1.22) {
        const side = (box.width + box.height) / 2;
        const half = side / 2;
        return {
          kind: "square",
          score,
          strokes: polygonStrokes(
            style,
            [
              { x: box.cx - half, y: box.cy - half },
              { x: box.cx + half, y: box.cy - half },
              { x: box.cx + half, y: box.cy + half },
              { x: box.cx - half, y: box.cy + half },
            ],
            aspect,
          ),
        };
      }
      return {
        kind: "rectangle",
        score,
        strokes: polygonStrokes(
          style,
          [
            { x: box.minX, y: box.minY },
            { x: box.maxX, y: box.minY },
            { x: box.maxX, y: box.maxY },
            { x: box.minX, y: box.maxY },
          ],
          aspect,
        ),
      };
    }
    case "triangle": {
      return {
        kind: "triangle",
        score,
        strokes: polygonStrokes(
          style,
          [
            { x: box.cx, y: box.minY },
            { x: box.maxX, y: box.maxY },
            { x: box.minX, y: box.maxY },
          ],
          aspect,
        ),
      };
    }
    case "diamond": {
      return {
        kind: "diamond",
        score,
        strokes: polygonStrokes(
          style,
          [
            { x: box.cx, y: box.minY },
            { x: box.maxX, y: box.cy },
            { x: box.cx, y: box.maxY },
            { x: box.minX, y: box.cy },
          ],
          aspect,
        ),
      };
    }
    case "star": {
      return {
        kind: "star",
        score,
        strokes: starStrokes(center, box.width / 2, box.height / 2, aspect, style),
      };
    }
  }
}

// ── Multi-stroke arrow recognition ────────────────────────────────────────

function isStraightLine(points: readonly P[]): boolean {
  if (points.length < 2) return false;
  const box = boundingBox(points);
  if (box.diag < MIN_SIZE) return false;
  const len = pathLength(points);
  const chord = Math.hypot(
    points[points.length - 1]!.x - points[0]!.x,
    points[points.length - 1]!.y - points[0]!.y,
  );
  return len > 0 && chord / len > 0.88;
}

/**
 * If `current` is a V-shaped arrowhead drawn right at the end of the previous straight stroke,
 * returns a clean arrow (shaft + two barbs) that replaces both strokes.
 */
export function tryCombineArrow(
  previous: StrokeLike | undefined,
  current: StrokeLike,
  aspect: number,
): RecognizedShape | null {
  if (!previous) return null;
  const safeAspect = Math.max(0.2, aspect);
  const prevIso = toIso(previous.points, safeAspect);
  const curIso = toIso(current.points, safeAspect);
  if (prevIso.length < 2 || curIso.length < 3) return null;

  const allBox = boundingBox([...prevIso, ...curIso]);
  if (allBox.diag < MIN_SIZE) return null;

  // Previous stroke must be a straight shaft
  if (!isStraightLine(prevIso)) return null;
  const prevSimple = simplify(prevIso, 0.015);
  if (prevSimple.length !== 2) return null;
  const shaftStart = prevSimple[0]!;
  const shaftEnd = prevSimple[1]!;

  // Current stroke must simplify to a clean V (three points)
  const curBox = boundingBox(curIso);
  if (curBox.diag < MIN_SIZE * 0.7) return null;
  const curSimple = simplify(curIso, Math.max(0.012, curBox.diag * 0.055));
  if (curSimple.length !== 3) return null;
  const a = curSimple[0]!;
  const vertex = curSimple[1]!;
  const b = curSimple[2]!;

  const armA = Math.hypot(a.x - vertex.x, a.y - vertex.y);
  const armB = Math.hypot(b.x - vertex.x, b.y - vertex.y);
  if (armA < 0.05 || armB < 0.05) return null;
  const armRatio = armA / armB;
  if (armRatio < 0.35 || armRatio > 2.8) return null;

  // Arm straightness
  const segLenA = Math.hypot(a.x - vertex.x, a.y - vertex.y);
  const segLenB = Math.hypot(b.x - vertex.x, b.y - vertex.y);
  if (segLenA < 0.04 || segLenB < 0.04) return null;

  // Interior angle at the vertex, between 18° and 105°
  const vax = a.x - vertex.x;
  const vay = a.y - vertex.y;
  const vbx = b.x - vertex.x;
  const vby = b.y - vertex.y;
  const dot = (vax * vbx + vay * vby) / (armA * armB);
  const interiorDeg = (Math.acos(Math.max(-1, Math.min(1, dot))) * 180) / Math.PI;
  if (interiorDeg < 18 || interiorDeg > 105) return null;

  // The vertex must sit at the end of the shaft
  const tipGap = Math.hypot(vertex.x - shaftEnd.x, vertex.y - shaftEnd.y);
  const startGap = Math.hypot(shaftStart.x - vertex.x, shaftStart.y - vertex.y);
  if (tipGap > Math.max(0.075, allBox.diag * 0.22) || tipGap > startGap * 0.5) return null;

  const shaftLen = startGap;
  if (shaftLen < 0.12) return null;

  // Head wings must sit behind the tip (pointing forward along the shaft direction)
  const dirX = (vertex.x - shaftStart.x) / shaftLen;
  const dirY = (vertex.y - shaftStart.y) / shaftLen;
  const midX = (a.x + b.x) / 2;
  const midY = (a.y + b.y) / 2;
  const headLen = Math.hypot(midX - vertex.x, midY - vertex.y);
  if (headLen < 0.02) return null;
  const backwardDot = ((midX - vertex.x) * dirX + (midY - vertex.y) * dirY) / headLen;
  if (backwardDot > -0.25) return null;

  // Clean arrow: shaft from start to a tip near the vertex, barbs swept back at ±32°
  const tip: P = { x: shaftEnd.x, y: shaftEnd.y };
  const barbLen = Math.min(shaftLen * 0.32, Math.max(0.07, (armA + armB) / 2));
  const barbAngle = (32 * Math.PI) / 180;
  const backX = -dirX;
  const backY = -dirY;
  const rotate = (x: number, y: number, angle: number): P => ({
    x: x * Math.cos(angle) - y * Math.sin(angle),
    y: x * Math.sin(angle) + y * Math.cos(angle),
  });
  const b1 = rotate(backX, backY, barbAngle);
  const b2 = rotate(backX, backY, -barbAngle);
  const wing1: P = { x: tip.x + b1.x * barbLen, y: tip.y + b1.y * barbLen };
  const wing2: P = { x: tip.x + b2.x * barbLen, y: tip.y + b2.y * barbLen };

  const shaftStyle: StrokeStyle = {
    tool: previous.tool,
    color: previous.color,
    size: previous.size,
  };
  const headStyle: StrokeStyle = {
    tool: current.tool,
    color: current.color,
    size: current.size,
  };

  return {
    kind: "arrow",
    score: 1,
    strokes: [
      edgeStroke(shaftStyle, shaftStart, tip, safeAspect),
      edgeStroke(headStyle, tip, wing1, safeAspect),
      edgeStroke(headStyle, tip, wing2, safeAspect),
    ],
  };
}

export const SHAPE_RECOGNITION = {
  maxDistance: MAX_DISTANCE,
  minSize: MIN_SIZE,
  holdMs: 480,
} as const;
