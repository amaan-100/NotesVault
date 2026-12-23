import type { DrawingPoint } from "@notesvault/shared";
import { describe, expect, it } from "vitest";
import { recognizeShape, type StrokeLike, tryCombineArrow } from "./shape-recognizer";

const ASPECT = 1.5;
const STYLE = { tool: "pen" as const, color: "#1A1815", size: 4 };

type XY = [number, number];

/** Convert isotropic test coordinates (height = 1) into stored normalised coordinates. */
function normalize(points: XY[]): DrawingPoint[] {
  return points.map(([x, y]) => [x / ASPECT, y]);
}

function rng(seed: number) {
  let s = seed >>> 0;
  return () => {
    s = (Math.imul(s, 1664525) + 1013904223) >>> 0;
    return s / 4294967296;
  };
}

function noisy(points: XY[], amount: number, seed = 1): XY[] {
  const random = rng(seed);
  return points.map(([x, y]) => [x + (random() - 0.5) * amount, y + (random() - 0.5) * amount]);
}

function circle(cx: number, cy: number, rx: number, ry: number, startDeg = 0, wobble = 0): XY[] {
  const random = rng(7);
  const pts: XY[] = [];
  for (let i = 0; i <= 44; i++) {
    const a = ((startDeg + (i / 44) * 362) * Math.PI) / 180;
    const k = 1 + (random() - 0.5) * wobble;
    pts.push([cx + Math.cos(a) * rx * k, cy + Math.sin(a) * ry * k]);
  }
  return pts;
}

function polygon(corners: XY[], perEdge = 8): XY[] {
  const pts: XY[] = [];
  for (let i = 0; i < corners.length; i++) {
    const a = corners[i]!;
    const b = corners[(i + 1) % corners.length]!;
    for (let s = 0; s < perEdge; s++) {
      const t = s / perEdge;
      pts.push([a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t]);
    }
  }
  pts.push([corners[0]![0], corners[0]![1]]);
  return pts;
}

function star(cx: number, cy: number, outer: number, inner: number): XY[] {
  const corners: XY[] = [];
  for (let k = 0; k < 10; k++) {
    const r = k % 2 === 0 ? outer : inner;
    const a = -Math.PI / 2 + (k * Math.PI) / 5;
    corners.push([cx + Math.cos(a) * r, cy + Math.sin(a) * r]);
  }
  return corners;
}

function recognize(points: XY[], seed = 1, wobble = 0.012) {
  return recognizeShape(normalize(noisy(points, wobble, seed)), ASPECT, STYLE);
}

function iso(p: DrawingPoint): [number, number] {
  return [p[0] * ASPECT, p[1]];
}

describe("recognizeShape", () => {
  it("snaps almost-straight strokes to a line", () => {
    const pts: XY[] = [];
    for (let i = 0; i <= 20; i++) {
      const t = i / 20;
      pts.push([0.2 + t * 1.0, 0.25 + t * 0.45 + Math.sin(t * Math.PI) * 0.012]);
    }
    const res = recognize(pts, 3, 0.008);
    expect(res?.kind).toBe("line");
    expect(res?.strokes).toHaveLength(1);
    expect(res?.strokes[0]?.points).toHaveLength(2);
  });

  it("snaps a square and keeps its corners sharp", () => {
    const corners: XY[] = [
      [0.3, 0.2],
      [0.8, 0.21],
      [0.79, 0.7],
      [0.31, 0.69],
    ];
    const res = recognize(polygon(corners), 11, 0.014);
    expect(res?.kind).toBe("square");
    expect(res?.strokes).toHaveLength(4);
    for (const stroke of res!.strokes) expect(stroke.points).toHaveLength(2);
    // axis-aligned corners
    const xs = new Set(res!.strokes.flatMap((s) => s.points.map((p) => Math.round(p[0] * 1000))));
    expect(xs.size).toBe(2);
  });

  it("distinguishes a rectangle from a square", () => {
    const corners: XY[] = [
      [0.2, 0.3],
      [0.95, 0.31],
      [0.94, 0.62],
      [0.21, 0.61],
    ];
    const res = recognize(polygon(corners), 13, 0.012);
    expect(res?.kind).toBe("rectangle");
    expect(res?.strokes).toHaveLength(4);
  });

  it("snaps a circle from any start angle", () => {
    for (const start of [0, 75, 190, 300]) {
      const res = recognize(circle(0.75, 0.5, 0.25, 0.25, start, 0.04), 17, 0.01);
      expect(res?.kind).toBe("circle");
      expect(res?.strokes).toHaveLength(1);
      // every point should sit on a perfect circle of radius ≈ 0.25
      for (const p of res!.strokes[0]!.points) {
        const [x, y] = iso(p);
        expect(Math.hypot(x - 0.75, y - 0.5)).toBeGreaterThan(0.22);
        expect(Math.hypot(x - 0.75, y - 0.5)).toBeLessThan(0.28);
      }
    }
  });

  it("turns a wide oval into a clean ellipse", () => {
    const res = recognize(circle(0.75, 0.5, 0.3, 0.14, 20, 0.04), 19, 0.008);
    expect(res?.kind).toBe("ellipse");
    for (const p of res!.strokes[0]!.points) {
      const [x, y] = iso(p);
      const rx = (x - 0.75) / 0.3;
      const ry = (y - 0.5) / 0.14;
      if (Number.isFinite(rx) && Math.abs(ry) < 1.2) {
        expect(Math.hypot(rx, ry)).toBeGreaterThan(0.9);
        expect(Math.hypot(rx, ry)).toBeLessThan(1.1);
      }
    }
  });

  it("snaps triangles, diamonds and stars", () => {
    const tri = recognize(
      polygon([
        [0.75, 0.2],
        [1.15, 0.72],
        [0.35, 0.71],
      ]),
      23,
      0.012,
    );
    expect(tri?.kind).toBe("triangle");
    expect(tri?.strokes).toHaveLength(3);

    const dia = recognize(
      polygon([
        [0.75, 0.2],
        [1.05, 0.5],
        [0.75, 0.8],
        [0.45, 0.5],
      ]),
      29,
      0.01,
    );
    expect(dia?.kind).toBe("diamond");
    expect(dia?.strokes).toHaveLength(4);

    const st = recognize(polygon(star(0.75, 0.5, 0.3, 0.12), 5), 31, 0.008);
    expect(st?.kind).toBe("star");
    expect(st?.strokes).toHaveLength(10);
  });

  it("ignores tiny marks, open arcs and random scribbles", () => {
    expect(recognize(circle(0.7, 0.5, 0.01, 0.01), 3, 0.002)).toBeNull();

    // Open "C": not closed so it must not become a circle
    const arc: XY[] = [];
    for (let i = 0; i <= 24; i++) {
      const a = ((40 + (i / 24) * 230) * Math.PI) / 180;
      arc.push([0.75 + Math.cos(a) * 0.25, 0.5 + Math.sin(a) * 0.25]);
    }
    expect(recognize(arc, 5, 0.006)).toBeNull();

    const random = rng(99);
    const scribble: XY[] = [];
    let x = 0.4;
    let y = 0.4;
    for (let i = 0; i < 40; i++) {
      x += (random() - 0.3) * 0.12;
      y += (random() - 0.5) * 0.16;
      scribble.push([x, y]);
    }
    expect(recognize(scribble, 1, 0.005)).toBeNull();
  });
});

describe("tryCombineArrow", () => {
  const shaftPts: XY[] = [];
  for (let i = 0; i <= 14; i++) {
    const t = i / 14;
    shaftPts.push([0.2 + t * 0.8, 0.5 - t * 0.1]);
  }
  const shaft: StrokeLike = { ...STYLE, points: normalize(noisy(shaftPts, 0.008, 41)) };

  it("combines a shaft and a V head into a clean arrow", () => {
    const head: StrokeLike = {
      ...STYLE,
      points: normalize(
        noisy(
          [
            [0.86, 0.36],
            [1.0, 0.4],
            [0.87, 0.47],
          ],
          0.008,
          43,
        ),
      ),
    };
    const res = tryCombineArrow(shaft, head, ASPECT);
    expect(res?.kind).toBe("arrow");
    expect(res?.strokes).toHaveLength(3);
    const [shaftOut, barb1, barb2] = res!.strokes;
    expect(shaftOut?.points).toHaveLength(2);
    const tip = iso(shaftOut!.points[1]!);
    const start = iso(shaftOut!.points[0]!);
    expect(tip[0]).toBeGreaterThan(0.97);
    // barbs mirror around the shaft direction and end behind the tip
    const w1 = iso(barb1!.points[1]!);
    const w2 = iso(barb2!.points[1]!);
    const shaftLen = Math.hypot(tip[0] - start[0], tip[1] - start[1]);
    const dir: [number, number] = [(tip[0] - start[0]) / shaftLen, (tip[1] - start[1]) / shaftLen];
    const len1 = Math.hypot(w1[0] - tip[0], w1[1] - tip[1]);
    const len2 = Math.hypot(w2[0] - tip[0], w2[1] - tip[1]);
    expect(Math.abs(len1 - len2)).toBeLessThan(1e-4);
    const u1: [number, number] = [(w1[0] - tip[0]) / len1, (w1[1] - tip[1]) / len1];
    const u2: [number, number] = [(w2[0] - tip[0]) / len2, (w2[1] - tip[1]) / len2];
    // both barbs point backwards along the shaft
    expect(u1[0] * dir[0] + u1[1] * dir[1]).toBeLessThan(-0.5);
    expect(u2[0] * dir[0] + u2[1] * dir[1]).toBeLessThan(-0.5);
    // symmetric around the shaft: the sum of their unit vectors is opposite to the shaft direction
    expect((u1[0] + u2[0]) * dir[0] + (u1[1] + u2[1]) * dir[1]).toBeLessThan(-1.6);
  });

  it("rejects a head that is not at the end of the line or points the wrong way", () => {
    const farHead: StrokeLike = {
      ...STYLE,
      points: normalize([
        [1.15, 0.35],
        [1.3, 0.38],
        [1.16, 0.46],
      ]),
    };
    expect(tryCombineArrow(shaft, farHead, ASPECT)).toBeNull();

    const backwards: StrokeLike = {
      ...STYLE,
      points: normalize([
        [1.06, 0.34],
        [0.97, 0.4],
        [1.06, 0.47],
      ]),
    };
    // wings open in front of the shaft end: the head points backwards, so it must be rejected
    expect(tryCombineArrow(shaft, backwards, ASPECT)).toBeNull();

    const notAV: StrokeLike = {
      ...STYLE,
      points: normalize(circle(0.95, 0.4, 0.1, 0.1)),
    };
    expect(tryCombineArrow(shaft, notAV, ASPECT)).toBeNull();
  });
});
