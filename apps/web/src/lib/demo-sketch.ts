import type { Drawing, DrawingPoint, DrawingStroke } from "@notesvault/shared";

type Pt = [number, number];

function clamp01(value: number): number {
  return Math.min(1, Math.max(0, value));
}

function sampleLine(a: Pt, b: Pt, steps = 12): Pt[] {
  const out: Pt[] = [];
  for (let i = 0; i <= steps; i++) {
    const t = i / steps;
    out.push([a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t]);
  }
  return out;
}

function sampleCubic(p0: Pt, p1: Pt, p2: Pt, p3: Pt, steps = 28): Pt[] {
  const out: Pt[] = [];
  for (let i = 0; i <= steps; i++) {
    const t = i / steps;
    const m = 1 - t;
    const x = m * m * m * p0[0] + 3 * m * m * t * p1[0] + 3 * m * t * t * p2[0] + t * t * t * p3[0];
    const y = m * m * m * p0[1] + 3 * m * m * t * p1[1] + 3 * m * t * t * p2[1] + t * t * t * p3[1];
    out.push([x, y]);
  }
  return out;
}

function sampleQuad(p0: Pt, p1: Pt, p2: Pt, steps = 22): Pt[] {
  const out: Pt[] = [];
  for (let i = 0; i <= steps; i++) {
    const t = i / steps;
    const m = 1 - t;
    out.push([
      m * m * p0[0] + 2 * m * t * p1[0] + t * t * p2[0],
      m * m * p0[1] + 2 * m * t * p1[1] + t * t * p2[1],
    ]);
  }
  return out;
}

const DEMO_ASPECT = 1.6;

/** A hand-drawn coffee cup with steam, a sparkle and a marker underline (landing Draw section). */
export function makeDemoSketch(): Drawing {
  const ink = "#1A1815";
  const blue = "#1F4B99";
  const ochre = "#C2671A";
  const grey = "#5F5A52";

  const steam = (baseX: number, topY: number, bottomY: number): DrawingPoint[] => {
    const pts: DrawingPoint[] = [];
    for (let i = 0; i <= 26; i++) {
      const t = i / 26;
      pts.push([baseX + Math.sin(t * Math.PI * 2.4) * 0.016, bottomY + (topY - bottomY) * t]);
    }
    return pts;
  };

  const cupBody: DrawingPoint[] = [
    ...sampleCubic([0.23, 0.39], [0.245, 0.6], [0.38, 0.7], [0.53, 0.68], 26).map(
      (p) => [p[0], p[1]] as DrawingPoint,
    ),
    ...sampleQuad([0.53, 0.68], [0.615, 0.66], [0.63, 0.405], 20)
      .slice(1)
      .map((p) => [p[0], p[1], 0.62] as DrawingPoint),
  ];

  const handle = sampleCubic([0.625, 0.44], [0.76, 0.41], [0.785, 0.6], [0.6, 0.585], 26).map(
    (p) => [p[0], p[1]] as DrawingPoint,
  );
  const rim = sampleQuad([0.215, 0.375], [0.42, 0.4], [0.64, 0.385], 18).map(
    (p) => [p[0], p[1]] as DrawingPoint,
  );
  const saucer = sampleCubic([0.14, 0.735], [0.3, 0.785], [0.56, 0.785], [0.75, 0.73], 26).map(
    (p) => [p[0], p[1]] as DrawingPoint,
  );

  const underline: DrawingPoint[] = [];
  for (let i = 0; i <= 30; i++) {
    const t = i / 30;
    underline.push([0.17 + t * 0.48, 0.865 + Math.sin(t * Math.PI * 3) * 0.012]);
  }

  const sparkleCenter: Pt = [0.815, 0.215];
  const s = 0.036;
  const diamond: DrawingPoint[] = [
    [sparkleCenter[0], sparkleCenter[1] - s],
    [sparkleCenter[0] + s * 0.62, sparkleCenter[1]],
    [sparkleCenter[0], sparkleCenter[1] + s],
    [sparkleCenter[0] - s * 0.62, sparkleCenter[1]],
    [sparkleCenter[0], sparkleCenter[1] - s],
  ];
  const sparkleRay1 = sampleLine([0.77, 0.155], [0.762, 0.13], 4).map(
    (p) => [p[0], p[1]] as DrawingPoint,
  );
  const sparkleRay2 = sampleLine([0.862, 0.19], [0.888, 0.182], 4).map(
    (p) => [p[0], p[1]] as DrawingPoint,
  );

  return {
    version: 1,
    aspect: DEMO_ASPECT,
    strokes: [
      { tool: "pencil", color: grey, size: 4, points: steam(0.295, 0.155, 0.305) },
      { tool: "pencil", color: grey, size: 4, points: steam(0.38, 0.14, 0.295) },
      { tool: "pen", color: ink, size: 4, points: rim },
      { tool: "pen", color: ink, size: 4, points: cupBody },
      { tool: "pen", color: ink, size: 4, points: handle },
      { tool: "pen", color: ink, size: 3.6, points: saucer },
      { tool: "pen", color: ochre, size: 3.2, points: diamond },
      { tool: "pen", color: ochre, size: 3.2, points: sparkleRay1 },
      { tool: "pen", color: ochre, size: 3.2, points: sparkleRay2 },
      { tool: "marker", color: blue, size: 6, points: underline },
    ],
  };
}

// ── Hero sketch: a sketchy bicycle in the rain for the "Monsoon ride" note ──
// Drawn in a 720×240 pixel space (aspect 3) with a hand-made feel: wobbly lines, pressure taper,
// overshooting corners, overlap passes, pencil construction lines and hatching.

const HERO_W = 720;
const HERO_H = 240;

function makeRng(seed: number) {
  let state = seed >>> 0;
  return () => {
    state = (Math.imul(state, 1664525) + 1013904223) >>> 0;
    return state / 4294967296;
  };
}

function densify(points: Pt[], spacing = 5): Pt[] {
  if (points.length === 0) return [];
  const out: Pt[] = [points[0]!];
  for (let i = 1; i < points.length; i++) {
    const a = points[i - 1]!;
    const b = points[i]!;
    const len = Math.hypot(b[0] - a[0], b[1] - a[1]);
    const steps = Math.max(1, Math.ceil(len / spacing));
    for (let s = 1; s <= steps; s++) {
      const t = s / steps;
      out.push([a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t]);
    }
  }
  return out;
}

function arcPts(
  cx: number,
  cy: number,
  rx: number,
  ry: number,
  startDeg: number,
  sweepDeg: number,
  steps = 36,
): Pt[] {
  const out: Pt[] = [];
  for (let i = 0; i <= steps; i++) {
    const a = ((startDeg + (sweepDeg * i) / steps) * Math.PI) / 180;
    out.push([cx + Math.cos(a) * rx, cy + Math.sin(a) * ry]);
  }
  return out;
}

interface InkOptions {
  amp?: number;
  freq?: number;
  pressure?: number;
  taper?: number;
  overshoot?: number;
}

/** Adds organic wobble, slight end overshoot and a pressure profile to a clean path. */
function hand(points: Pt[], seed: number, opts: InkOptions = {}): DrawingPoint[] {
  const rng = makeRng(seed);
  const amp = opts.amp ?? 1.05;
  const freq = opts.freq ?? 0.055;
  const pressure = opts.pressure ?? 0.66;
  const taper = opts.taper ?? 0.42;
  let pts = densify(points, 5);
  if (pts.length === 0) return [];
  if (pts.length === 1) {
    const p = pts[0]!;
    return [[clamp01(p[0] / HERO_W), clamp01(p[1] / HERO_H), pressure]];
  }

  const overshoot = opts.overshoot ?? 0;
  if (overshoot > 0) {
    const extend = (from: Pt, to: Pt): Pt => {
      const dx = to[0] - from[0];
      const dy = to[1] - from[1];
      const len = Math.hypot(dx, dy) || 1;
      return [to[0] + (dx / len) * overshoot, to[1] + (dy / len) * overshoot];
    };
    const startExt = extend(pts[1]!, pts[0]!);
    const endExt = extend(pts[pts.length - 2]!, pts[pts.length - 1]!);
    pts = densify([startExt, ...pts, endExt], 5);
  }

  const phase = rng() * Math.PI * 2;
  const phase2 = rng() * Math.PI * 2;
  const cum: number[] = [0];
  for (let i = 1; i < pts.length; i++) {
    cum.push(cum[i - 1]! + Math.hypot(pts[i]![0] - pts[i - 1]![0], pts[i]![1] - pts[i - 1]![1]));
  }
  const totalLen = cum[cum.length - 1] || 1;

  const out: DrawingPoint[] = [];
  for (let i = 0; i < pts.length; i++) {
    const p = pts[i]!;
    const prev = pts[Math.max(0, i - 1)]!;
    const next = pts[Math.min(pts.length - 1, i + 1)]!;
    const tx = next[0] - prev[0];
    const ty = next[1] - prev[1];
    const tl = Math.hypot(tx, ty) || 1;
    const nx = -ty / tl;
    const ny = tx / tl;
    const d = cum[i]!;
    const wobble =
      amp * (Math.sin(d * freq + phase) * 0.62 + Math.sin(d * freq * 2.7 + phase2) * 0.38) +
      (rng() - 0.5) * amp * 0.55;
    const t = d / totalLen;
    const taperCurve = 1 - taper * Math.abs(2 * t - 1) ** 1.7;
    const pr = Math.min(0.95, Math.max(0.18, pressure * taperCurve + (rng() - 0.5) * 0.07));
    out.push([clamp01((p[0] + nx * wobble) / HERO_W), clamp01((p[1] + ny * wobble) / HERO_H), pr]);
  }
  return out;
}

/**
 * A hand-drawn bicycle waiting out a rain shower: wobbly ink wheels and frame, pencil spokes,
 * construction lines and hatching, a scribbled rain cloud with drops and a blue marker puddle.
 */
export function makeHeroSketch(): Drawing {
  const ink = "#1A1815";
  const grey = "#5F5A52";
  const blue = "#1F4B99";
  const rust = "#B3382C";
  const strokes: DrawingStroke[] = [];
  let seed = 1337;

  const add = (
    tool: DrawingStroke["tool"],
    color: string,
    size: number,
    pts: Pt[],
    opts: InkOptions = {},
  ) => {
    seed = (seed * 1103515245 + 12345) & 0x7fffffff;
    strokes.push({ tool, color, size, points: hand(pts, seed, opts) });
  };
  const inkLine = (pts: Pt[], size = 4.1, opts: InkOptions = {}) =>
    add("pen", ink, size, pts, { amp: 1.05, overshoot: 2.4, ...opts });
  const pencil = (pts: Pt[], size = 3.2, color = grey, opts: InkOptions = {}) =>
    add("pencil", color, size, pts, { amp: 0.85, overshoot: 0, ...opts });

  // ── Geometry (pixel space) ──────────────────────────────────────────────
  const rear: Pt = [236, 156];
  const front: Pt = [414, 156];
  const bottomBracket: Pt = [316, 161];
  const seatTop: Pt = [288, 101];
  const headTop: Pt = [380, 96];
  const headBottom: Pt = [389, 117];
  const wheelR = 43;

  const wheel = (center: Pt, spin: number) => {
    const [cx, cy] = center;
    // tyre: main pass plus a lighter overlapping second pass
    add("pen", ink, 4.4, arcPts(cx, cy, wheelR, wheelR, spin, 368, 44), {
      amp: 1.15,
      freq: 0.05,
      taper: 0.12,
      pressure: 0.72,
    });
    add("pen", ink, 3.0, arcPts(cx, cy, wheelR - 0.8, wheelR - 0.8, spin + 34, 356, 40), {
      amp: 1.35,
      freq: 0.07,
      taper: 0.1,
      pressure: 0.48,
    });
    // inner rim (pencil construction line)
    pencil(arcPts(cx, cy, wheelR - 6.5, wheelR - 6.5, spin + 12, 352, 34), 2.4, grey, {
      amp: 0.8,
      taper: 0.14,
      pressure: 0.5,
    });
    // spokes, hand drawn, not quite reaching the hub
    for (let k = 0; k < 9; k++) {
      const a = ((k * 40 + spin * 0.3) * Math.PI) / 180;
      const inner: Pt = [cx + Math.cos(a) * 5.5, cy + Math.sin(a) * 5.5];
      const outer: Pt = [cx + Math.cos(a) * (wheelR - 7.5), cy + Math.sin(a) * (wheelR - 7.5)];
      pencil([inner, outer], 2.0, grey, { amp: 0.45, taper: 0.5, pressure: 0.42 });
    }
    // hub
    pencil(arcPts(cx, cy, 4.6, 4.6, 20, 340, 14), 2.6, grey, { amp: 0.4, taper: 0.1 });
  };

  wheel(rear, -84);
  wheel(front, -64);

  // ── Frame ───────────────────────────────────────────────────────────────
  inkLine([rear, bottomBracket], 3.9); // chain stay
  inkLine([rear, seatTop], 3.9); // seat stay
  inkLine([seatTop, bottomBracket], 4.0); // seat tube
  inkLine([seatTop, headTop], 4.2); // top tube
  inkLine([headBottom, bottomBracket], 4.1); // down tube
  inkLine([headTop, headBottom], 4.6); // head tube
  inkLine(sampleQuad(headBottom, [409, 121], front, 16), 3.9, { overshoot: 1.6 }); // fork
  inkLine([seatTop, [284, 87]], 3.6); // seat post

  // Saddle
  inkLine(sampleQuad([262, 87], [286, 80], [310, 88], 14), 4.0, { overshoot: 1.4 });
  pencil(sampleQuad([266, 90], [286, 94], [306, 90], 10), 2.4, grey, { amp: 0.6, taper: 0.3 });

  // Stem and drop handlebars
  inkLine([headTop, [376, 80]], 3.6);
  inkLine(sampleCubic([376, 80], [396, 73], [412, 77], [405, 89], 18), 4.0, { overshoot: 1.4 });
  pencil(sampleCubic([379, 82], [397, 77], [408, 80], [402, 88], 14), 2.2, grey, {
    amp: 0.6,
    taper: 0.25,
  });

  // Crank, chain ring, pedals and chain
  pencil(arcPts(bottomBracket[0], bottomBracket[1], 10.5, 10.5, 30, 330, 22), 2.8, grey, {
    amp: 0.5,
    taper: 0.12,
  });
  inkLine([bottomBracket, [331, 148]], 3.6, { overshoot: 1.2 });
  inkLine([bottomBracket, [301, 173]], 3.6, { overshoot: 1.2 });
  inkLine(
    [
      [322, 145],
      [340, 147],
    ],
    3.4,
    { overshoot: 0.8 },
  );
  inkLine(
    [
      [292, 172],
      [310, 174],
    ],
    3.4,
    { overshoot: 0.8 },
  );
  pencil([bottomBracket, rear], 2.0, grey, { amp: 0.9, taper: 0.3, pressure: 0.42 });

  // Mudguard over the back wheel
  inkLine(arcPts(rear[0], rear[1], wheelR + 8, wheelR + 8, -172, 128, 26), 3.3, {
    amp: 0.9,
    overshoot: 0.5,
    taper: 0.25,
  });
  pencil(
    [
      [rear[0], rear[1]],
      [rear[0] - 44, rear[1] - 22],
    ],
    2.0,
    grey,
    { amp: 0.5, taper: 0.3 },
  );

  // Little red reflector on the saddle bag
  add("pen", rust, 3.6, arcPts(263, 98, 4.2, 4.2, 0, 356, 14), {
    amp: 0.4,
    taper: 0.12,
    overshoot: 0,
  });

  // ── Rain cloud, drops, puddle and ground ────────────────────────────────
  const cloud: Pt[] = [
    ...sampleCubic([548, 66], [544, 48], [562, 36], [576, 48], 12),
    ...sampleCubic([576, 48], [584, 30], [612, 28], [622, 48], 14).slice(1),
    ...sampleCubic([622, 48], [636, 38], [654, 48], [648, 66], 12).slice(1),
    ...sampleLine([648, 66], [548, 66], 14).slice(1),
  ];
  pencil(cloud, 4.0, grey, { amp: 1.25, freq: 0.075, taper: 0.25, pressure: 0.6 });

  // Cloud hatching
  const hatch: Array<[Pt, Pt]> = [
    [
      [574, 61],
      [584, 50],
    ],
    [
      [589, 62],
      [600, 49],
    ],
    [
      [604, 62],
      [615, 50],
    ],
    [
      [619, 62],
      [630, 52],
    ],
    [
      [560, 61],
      [566, 54],
    ],
  ];
  for (const [a, b] of hatch) pencil([a, b], 2.1, grey, { amp: 0.45, taper: 0.35, pressure: 0.45 });

  // Rain drops (blue-grey pencil)
  for (let i = 0; i < 8; i++) {
    const x = 554 + i * 12;
    const y = 76 + (i % 2) * 9;
    pencil(
      [
        [x, y],
        [x - 4.5, y + 12.5],
      ],
      2.9,
      blue,
      { amp: 0.35, taper: 0.4, pressure: 0.5 },
    );
  }

  // Puddle with a marker loop and pencil ripples
  add("marker", blue, 7.5, arcPts(601, 205, 38, 6.2, 12, 356, 34), {
    amp: 0.9,
    taper: 0.18,
    overshoot: 0,
  });
  pencil(arcPts(592, 202, 20, 3.2, 200, 130, 12), 2.2, grey, { amp: 0.4, taper: 0.3 });
  pencil(arcPts(617, 200, 11, 2.1, 180, 140, 10), 2.0, grey, { amp: 0.4, taper: 0.3 });
  // Tiny splash marks
  pencil(
    [
      [584, 190],
      [581, 182],
    ],
    2.2,
    blue,
    { amp: 0.3, taper: 0.3 },
  );
  pencil(
    [
      [600, 186],
      [600, 178],
    ],
    2.2,
    blue,
    { amp: 0.3, taper: 0.3 },
  );
  pencil(
    [
      [616, 190],
      [620, 183],
    ],
    2.2,
    blue,
    { amp: 0.3, taper: 0.3 },
  );

  // Ground line and a few pencil hatch ticks
  inkLine(sampleQuad([92, 206], [360, 201], [662, 205], 26), 3.6, {
    amp: 1.7,
    freq: 0.035,
    overshoot: 7,
    pressure: 0.55,
  });
  pencil(sampleQuad([142, 213], [350, 216], [566, 214], 20), 2.3, grey, {
    amp: 1.1,
    taper: 0.3,
    pressure: 0.45,
  });
  const ticks: Array<[Pt, Pt]> = [
    [
      [198, 211],
      [190, 219],
    ],
    [
      [224, 210],
      [216, 218],
    ],
    [
      [272, 211],
      [265, 218],
    ],
    [
      [348, 210],
      [341, 217],
    ],
    [
      [382, 210],
      [375, 217],
    ],
    [
      [444, 210],
      [437, 218],
    ],
    [
      [476, 211],
      [469, 219],
    ],
    [
      [510, 212],
      [504, 218],
    ],
  ];
  for (const [a, b] of ticks) pencil([a, b], 2.0, grey, { amp: 0.4, taper: 0.4, pressure: 0.42 });

  // Blue marker swipe under the bike (reflection)
  add("marker", blue, 7, sampleQuad([150, 221], [340, 214], [536, 222], 30), {
    amp: 1.6,
    freq: 0.03,
    taper: 0.2,
    overshoot: 0,
    pressure: 0.6,
  });

  // Two small birds in the distance
  pencil(sampleQuad([116, 56], [126, 47], [136, 56], 10), 2.6, grey, { amp: 0.5, taper: 0.3 });
  pencil(sampleQuad([142, 43], [151, 36], [160, 43], 10), 2.4, grey, { amp: 0.5, taper: 0.3 });

  return { version: 1, aspect: HERO_W / HERO_H, strokes };
}
