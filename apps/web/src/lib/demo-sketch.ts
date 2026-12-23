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

// ── Hero sketch: a wide field-note landscape for the "Monsoon ride" note ──

const HERO_W = 720;
const HERO_H = 180;

function hp(x: number, y: number): DrawingPoint {
  return [x / HERO_W, y / HERO_H];
}

function hLine(a: Pt, b: Pt, steps = 10): DrawingPoint[] {
  return sampleLine(a, b, steps).map((p) => hp(p[0], p[1]));
}

function hCubic(p0: Pt, p1: Pt, p2: Pt, p3: Pt, steps = 28): DrawingPoint[] {
  return sampleCubic(p0, p1, p2, p3, steps).map((p) => hp(p[0], p[1]));
}

function circlePoints(cx: number, cy: number, rx: number, ry: number, steps = 40): DrawingPoint[] {
  const pts: DrawingPoint[] = [];
  for (let i = 0; i <= steps; i++) {
    const a = (i / steps) * Math.PI * 2;
    pts.push(hp(cx + Math.cos(a) * rx, cy + Math.sin(a) * ry));
  }
  return pts;
}

/**
 * A small scene for the "Field notes — Monsoon ride" card: mountains, a trail, a rain cloud,
 * a flag at the end of the road and a sun. Drawn in a 720×180 space (aspect 4) so it stays crisp
 * in previews of any width.
 */
export function makeHeroSketch(): Drawing {
  const ink = "#1A1815";
  const grey = "#5F5A52";
  const blue = "#1F4B99";
  const ochre = "#C2671A";
  const rust = "#B3382C";

  // Mountains (polyline through peaks)
  const mountains: DrawingPoint[] = [
    ...hLine([26, 138], [108, 88], 18),
    ...hLine([108, 88], [152, 114], 12).slice(1),
    ...hLine([152, 114], [232, 62], 20).slice(1),
    ...hLine([232, 62], [298, 120], 18).slice(1),
    ...hLine([298, 120], [346, 96], 12).slice(1),
    ...hLine([346, 96], [404, 140], 16).slice(1),
  ];
  // Snow cap on the taller peak
  const snowCap: DrawingPoint[] = [
    ...hLine([210, 78], [222, 84], 5),
    ...hLine([222, 84], [231, 76], 5).slice(1),
    ...hLine([231, 76], [241, 84], 5).slice(1),
    ...hLine([241, 84], [252, 77], 5).slice(1),
  ];
  // Back ridge, lighter pencil
  const backRidge: DrawingPoint[] = [...hCubic([356, 142], [420, 116], [470, 132], [540, 106], 24)];
  // Trail winding to the flag, blue marker
  const trail: DrawingPoint[] = [
    ...hCubic([66, 170], [160, 150], [228, 176], [332, 154], 22),
    ...hCubic([332, 154], [412, 138], [486, 132], [566, 112], 22).slice(1),
  ];
  // Rain cloud (bumpy top + flat base)
  const cloud: DrawingPoint[] = [
    ...hCubic([418, 62], [414, 46], [434, 36], [448, 48], 12),
    ...hCubic([448, 48], [458, 30], [488, 28], [498, 46], 14).slice(1),
    ...hCubic([498, 46], [516, 36], [538, 48], [532, 64], 12).slice(1),
    ...hLine([532, 64], [418, 64], 14).slice(1),
  ];
  const rainDrops: DrawingPoint[][] = [
    hLine([438, 74], [431, 88], 3),
    hLine([458, 72], [451, 87], 3),
    hLine([480, 74], [473, 90], 3),
    hLine([503, 72], [496, 86], 3),
    hLine([522, 74], [515, 88], 3),
    hLine([466, 96], [461, 108], 3),
    hLine([510, 95], [505, 107], 3),
  ];
  // Sun peeking out top right
  const sun = circlePoints(634, 44, 21, 21, 36);
  const rays: DrawingPoint[][] = [0, 45, 90, 135, 180, 225, 270, 315].map((deg) => {
    const a = (deg * Math.PI) / 180;
    return hLine(
      [634 + Math.cos(a) * 29, 44 + Math.sin(a) * 29],
      [634 + Math.cos(a) * 39, 44 + Math.sin(a) * 39],
      4,
    );
  });
  // Flag at the end of the trail
  const flagPole = hLine([566, 92], [566, 122], 8);
  const flag: DrawingPoint[] = [
    ...hCubic([566, 93], [582, 86], [590, 98], [606, 92], 12),
    ...hCubic([606, 92], [590, 100], [582, 104], [566, 104], 12).slice(1),
  ];
  // A couple of birds
  const bird1 = [
    ...hCubic([352, 52], [358, 46], [363, 46], [368, 52], 8),
    ...hCubic([368, 52], [373, 46], [378, 46], [384, 52], 8).slice(1),
  ];
  const bird2 = [
    ...hCubic([388, 38], [393, 33], [397, 33], [401, 38], 6),
    ...hCubic([401, 38], [405, 33], [409, 33], [414, 38], 6).slice(1),
  ];

  return {
    version: 1,
    aspect: 4,
    strokes: [
      { tool: "pen", color: ink, size: 4.2, points: mountains },
      { tool: "pen", color: ink, size: 3.6, points: snowCap },
      { tool: "pencil", color: grey, size: 3.6, points: backRidge },
      { tool: "pencil", color: grey, size: 3.8, points: cloud },
      ...rainDrops.map((points) => ({ tool: "pencil" as const, color: blue, size: 3.4, points })),
      { tool: "pen", color: ochre, size: 3.8, points: sun },
      ...rays.map((points) => ({ tool: "pen" as const, color: ochre, size: 3.2, points })),
      { tool: "marker", color: blue, size: 6.5, points: trail },
      { tool: "pen", color: ink, size: 3.8, points: flagPole },
      { tool: "pen", color: rust, size: 3.8, points: flag },
      { tool: "pencil", color: grey, size: 3.2, points: bird1 },
      { tool: "pencil", color: grey, size: 3.2, points: bird2 },
    ],
  };
}
