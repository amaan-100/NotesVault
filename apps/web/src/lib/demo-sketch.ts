import type { Drawing, DrawingPoint } from "@notesvault/shared";

type Pt = [number, number];

function sampleLine(a: Pt, b: Pt, steps = 12): DrawingPoint[] {
  const out: DrawingPoint[] = [];
  for (let i = 0; i <= steps; i++) {
    const t = i / steps;
    out.push([a[0] + (b[0] - a[0]) * t, a[1] + (b[1] - a[1]) * t]);
  }
  return out;
}

function sampleCubic(p0: Pt, p1: Pt, p2: Pt, p3: Pt, steps = 28): DrawingPoint[] {
  const out: DrawingPoint[] = [];
  for (let i = 0; i <= steps; i++) {
    const t = i / steps;
    const m = 1 - t;
    const x = m * m * m * p0[0] + 3 * m * m * t * p1[0] + 3 * m * t * t * p2[0] + t * t * t * p3[0];
    const y = m * m * m * p0[1] + 3 * m * m * t * p1[1] + 3 * m * t * t * p2[1] + t * t * t * p3[1];
    out.push([x, y]);
  }
  return out;
}

function sampleQuad(p0: Pt, p1: Pt, p2: Pt, steps = 22): DrawingPoint[] {
  const out: DrawingPoint[] = [];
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

/** A hand-drawn coffee cup with steam, a sparkle and a marker underline. */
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
    ...sampleCubic([0.23, 0.39], [0.245, 0.6], [0.38, 0.7], [0.53, 0.68], 26),
    ...sampleQuad([0.53, 0.68], [0.615, 0.66], [0.63, 0.405], 20).slice(1),
  ];

  const handle = sampleCubic([0.625, 0.44], [0.76, 0.41], [0.785, 0.6], [0.6, 0.585], 26);

  const rim = sampleQuad([0.215, 0.375], [0.42, 0.4], [0.64, 0.385], 18);
  const saucer = sampleCubic([0.14, 0.735], [0.3, 0.785], [0.56, 0.785], [0.75, 0.73], 26);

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
  const sparkleRay1 = sampleLine([0.77, 0.155], [0.762, 0.13], 4);
  const sparkleRay2 = sampleLine([0.862, 0.19], [0.888, 0.182], 4);

  return {
    version: 1,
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

/** Small abstract sketch used inside the workspace hero frame. */
export function makeHeroSketch(): Drawing {
  const ink = "#1A1815";
  const blue = "#1F4B99";
  const rust = "#B3382C";

  const wave: DrawingPoint[] = [];
  for (let i = 0; i <= 40; i++) {
    const t = i / 40;
    wave.push([0.08 + t * 0.84, 0.52 + Math.sin(t * Math.PI * 3.1) * 0.17]);
  }
  const sun: DrawingPoint[] = [];
  for (let i = 0; i <= 32; i++) {
    const a = (i / 32) * Math.PI * 2;
    sun.push([0.72 + Math.cos(a) * 0.09, 0.33 + Math.sin(a) * 0.14]);
  }
  const hill = sampleQuad([0.1, 0.82], [0.38, 0.56], [0.66, 0.8], 24);
  const hill2 = sampleQuad([0.48, 0.82], [0.68, 0.68], [0.9, 0.8], 20);
  const arrow = [
    ...sampleLine([0.2, 0.26], [0.36, 0.26], 8),
    ...sampleLine([0.31, 0.22], [0.36, 0.26], 4),
    ...sampleLine([0.31, 0.3], [0.36, 0.26], 4),
  ];

  return {
    version: 1,
    strokes: [
      { tool: "pen", color: ink, size: 3.4, points: hill },
      { tool: "pen", color: ink, size: 3.4, points: hill2 },
      { tool: "marker", color: blue, size: 5.5, points: wave },
      { tool: "pen", color: rust, size: 3.2, points: sun },
      { tool: "pencil", color: ink, size: 3, points: arrow },
    ],
  };
}
