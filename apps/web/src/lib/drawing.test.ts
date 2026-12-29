import type { DrawingStroke } from "@notesvault/shared";
import { describe, expect, it } from "vitest";
import {
  duplicateSelection,
  eraseAreaAt,
  eraseStrokesAt,
  hitTestStrokes,
  pressureWidthFactor,
  reorderSelection,
  resizeSelection,
  selectionBounds,
  selectionIndicesForStroke,
  translateSelection,
} from "./drawing";

function line(
  points: DrawingStroke["points"],
  overrides: Partial<DrawingStroke> = {},
): DrawingStroke {
  return { tool: "pen", color: "#1F4B99", size: 4, points, ...overrides };
}

describe("eraseAreaAt (area eraser)", () => {
  it("splits a stroke where the eraser passes through the middle", () => {
    const stroke = line([
      [0, 0.5],
      [1, 0.5],
    ]);
    const result = eraseAreaAt([stroke], 0.5, 0.5, 0.05, 1);

    expect(result.changed).toBe(true);
    expect(result.strokes).toHaveLength(2);
    const [left, right] = result.strokes;
    expect(left!.points[0]).toEqual([0, 0.5]);
    expect(left!.points.at(-1)![0]).toBeCloseTo(0.45, 5);
    expect(right!.points[0]![0]).toBeCloseTo(0.55, 5);
    expect(right!.points.at(-1)).toEqual([1, 0.5]);
    // Stroke style survives the split
    expect(left!.color).toBe(stroke.color);
    expect(left!.tool).toBe(stroke.tool);
    expect(right!.size).toBe(stroke.size);
  });

  it("trims a stroke when the eraser starts at one end", () => {
    const stroke = line([
      [0, 0.5],
      [1, 0.5],
    ]);
    const result = eraseAreaAt([stroke], 0.02, 0.5, 0.05, 1);

    expect(result.changed).toBe(true);
    expect(result.strokes).toHaveLength(1);
    expect(result.strokes[0]!.points[0]![0]).toBeCloseTo(0.07, 5);
    expect(result.strokes[0]!.points.at(-1)).toEqual([1, 0.5]);
  });

  it("removes a stroke that is completely inside the eraser", () => {
    const stroke = line([
      [0.4, 0.5],
      [0.6, 0.5],
    ]);
    const result = eraseAreaAt([stroke], 0.5, 0.5, 0.2, 1);

    expect(result.changed).toBe(true);
    expect(result.strokes).toHaveLength(0);
  });

  it("leaves strokes outside the eraser untouched", () => {
    const stroke = line([
      [0, 0.5],
      [1, 0.5],
    ]);
    const result = eraseAreaAt([stroke], 0.5, 0.1, 0.05, 1);

    expect(result.changed).toBe(false);
    expect(result.strokes).toHaveLength(1);
    expect(result.strokes[0]).toBe(stroke);
  });

  it("keeps only unrelated strokes when several are present", () => {
    const top = line([
      [0, 0.2],
      [1, 0.2],
    ]);
    const middle = line([
      [0, 0.5],
      [1, 0.5],
    ]);
    const result = eraseAreaAt([top, middle], 0.5, 0.5, 0.05, 1);

    expect(result.changed).toBe(true);
    expect(result.strokes).toContain(top);
    expect(result.strokes).not.toContain(middle);
    expect(result.strokes).toHaveLength(3);
  });

  it("interpolates pen pressure at the new cut ends", () => {
    const stroke = line(
      [
        [0, 0.5, 0.2],
        [1, 0.5, 0.8],
      ],
      { tool: "pen" },
    );
    const result = eraseAreaAt([stroke], 0.5, 0.5, 0.1, 1);

    expect(result.strokes).toHaveLength(2);
    expect(result.strokes[0]!.points.at(-1)![2]).toBeCloseTo(0.44, 5);
    expect(result.strokes[1]!.points[0]![2]).toBeCloseTo(0.56, 5);
  });

  it("treats the eraser as a circle on screen (aspect-scaled y)", () => {
    const stroke = line([
      [0, 0.46],
      [1, 0.46],
    ]);
    // 0.04 in normalised y is 0.08 in width units when the canvas is 2x taller than wide,
    // so a radius of 0.05 does not reach it.
    const stretched = eraseAreaAt([stroke], 0.5, 0.5, 0.05, 2);
    expect(stretched.changed).toBe(false);

    // With a square aspect the same dab reaches it.
    const square = eraseAreaAt([stroke], 0.5, 0.5, 0.05, 1);
    expect(square.changed).toBe(true);
  });

  it("pads the eraser by half the ink width for thick marker strokes", () => {
    const marker = line(
      [
        [0, 0.53],
        [1, 0.53],
      ],
      { tool: "marker", size: 12 },
    );
    // Centreline is 0.03 away from the dab, further than the raw radius.
    expect(eraseAreaAt([marker], 0.5, 0.5, 0.01, 1).changed).toBe(false);
    // With the marker's visible half-width (~0.035 at 800px) it is touched.
    expect(eraseAreaAt([marker], 0.5, 0.5, 0.01, 1, 800).changed).toBe(true);
  });

  it("erases single-point strokes and handles polylines with many points", () => {
    const dot = line([[0.5, 0.5, 0.5]]);
    expect(eraseAreaAt([dot], 0.5, 0.5, 0.01, 1).strokes).toHaveLength(0);

    const zigzag = line([
      [0, 0.5],
      [0.25, 0.5],
      [0.5, 0.5],
      [0.75, 0.5],
      [1, 0.5],
    ]);
    const result = eraseAreaAt([zigzag], 0.5, 0.5, 0.05, 1);
    expect(result.strokes).toHaveLength(2);
    expect(result.strokes[0]!.points.at(-1)![0]).toBeCloseTo(0.45, 5);
    expect(result.strokes[1]!.points[0]![0]).toBeCloseTo(0.55, 5);
  });
});

describe("eraseStrokesAt (whole-stroke eraser)", () => {
  it("removes whole strokes that touch the eraser", () => {
    const touched = line([
      [0, 0.5],
      [1, 0.5],
    ]);
    const other = line([
      [0, 0.1],
      [1, 0.1],
    ]);
    const result = eraseStrokesAt([touched, other], 0.5, 0.5, 0.05, 1);

    expect(result.changed).toBe(true);
    expect(result.strokes).toEqual([other]);
  });

  it("keeps the hit area aligned with the pointer when the canvas is not square", () => {
    const stroke = line([
      [0, 0.5],
      [1, 0.5],
    ]);
    // aspect 0.6 = height/width of a typical wide canvas; the pointer at y=0.5 must hit the
    // stroke drawn at y=0.5 even though y is scaled by the aspect internally.
    const result = eraseStrokesAt([stroke], 0.5, 0.5, 0.02, 0.6);
    expect(result.changed).toBe(true);
    expect(result.strokes).toHaveLength(0);
  });

  it("removes a snapped shape as one group when any edge is touched", () => {
    const edges = [
      line(
        [
          [0.2, 0.2],
          [0.6, 0.2],
        ],
        { groupId: "shape-1" },
      ),
      line(
        [
          [0.6, 0.2],
          [0.6, 0.6],
        ],
        { groupId: "shape-1" },
      ),
      line(
        [
          [0.6, 0.6],
          [0.2, 0.6],
        ],
        { groupId: "shape-1" },
      ),
    ];
    const other = line([
      [0.1, 0.9],
      [0.9, 0.9],
    ]);
    // Touch only the top edge; all three edges of the grouped shape must go
    const result = eraseStrokesAt([...edges, other], 0.4, 0.2, 0.03, 1);
    expect(result.changed).toBe(true);
    expect(result.strokes).toEqual([other]);
  });
});

describe("eraseAreaAt groups", () => {
  it("keeps the group id on fragments cut by the area eraser", () => {
    const grouped = line(
      [
        [0, 0.5],
        [1, 0.5],
      ],
      { groupId: "shape-2" },
    );
    const result = eraseAreaAt([grouped], 0.5, 0.5, 0.05, 1);
    expect(result.changed).toBe(true);
    expect(result.strokes).toHaveLength(2);
    for (const fragment of result.strokes) expect(fragment.groupId).toBe("shape-2");
  });
});

describe("pressure width", () => {
  it("varies width with pressure for pen, pencil and marker", () => {
    for (const tool of ["pen", "pencil", "marker"] as const) {
      const low = pressureWidthFactor(tool, 0.1);
      const mid = pressureWidthFactor(tool, 0.5);
      const high = pressureWidthFactor(tool, 0.9);
      expect(mid).toBeGreaterThan(low);
      expect(high).toBeGreaterThan(mid);
    }
    // Mouse input has fixed pressure 0.5; the stroke stays a sensible width
    expect(pressureWidthFactor("pen", 0.5)).toBeCloseTo(1.025, 3);
    expect(pressureWidthFactor("pencil", 0.5)).toBeCloseTo(1.075, 3);
    expect(pressureWidthFactor("marker", 0.5)).toBeCloseTo(1.025, 3);
    // Clamps out-of-range readings
    expect(pressureWidthFactor("pen", -1)).toBeCloseTo(0.55, 3);
    expect(pressureWidthFactor("pen", 2)).toBeCloseTo(1.5, 3);
  });
});

describe("selection helpers", () => {
  const a = line(
    [
      [0.2, 0.2],
      [0.4, 0.2],
    ],
    { groupId: "g1" },
  );
  const b = line(
    [
      [0.4, 0.2],
      [0.4, 0.4],
    ],
    { groupId: "g1" },
  );
  const c = line([
    [0.6, 0.6],
    [0.8, 0.8],
  ]);
  const strokes = [a, b, c];

  it("selects every stroke in a grouped shape", () => {
    expect(selectionIndicesForStroke(strokes, 0)).toEqual([0, 1]);
    expect(selectionIndicesForStroke(strokes, 2)).toEqual([2]);
  });

  it("computes the bounds of the selected item only", () => {
    const bounds = selectionBounds(strokes, [0, 1]);
    expect(bounds).toEqual({ minX: 0.2, minY: 0.2, maxX: 0.4, maxY: 0.4, width: 0.2, height: 0.2 });
  });

  it("hit-tests the topmost stroke", () => {
    expect(hitTestStrokes(strokes, 0.3, 0.2, 0.01, 1)).toBe(0);
    expect(hitTestStrokes(strokes, 0.4, 0.3, 0.01, 1)).toBe(1);
    expect(hitTestStrokes(strokes, 0.5, 0.5, 0.01, 1)).toBe(-1);
  });

  it("moves all selected strokes together", () => {
    const moved = translateSelection(strokes, [0, 1], 0.1, 0.05);
    expect(moved[0]!.points[0]![0]).toBeCloseTo(0.3, 6);
    expect(moved[0]!.points[0]![1]).toBeCloseTo(0.25, 6);
    expect(moved[1]!.points[1]![0]).toBeCloseTo(0.5, 6);
    expect(moved[1]!.points[1]![1]).toBeCloseTo(0.45, 6);
    expect(moved[2]).toBe(c);
  });

  it("resizes from a corner handle and clamps to the canvas", () => {
    const bounds = selectionBounds(strokes, [0, 1])!;
    const resized = resizeSelection(strokes, [0, 1], "se", bounds, 0.2, 0.1);
    const next = selectionBounds(resized, [0, 1])!;
    expect(next.maxX).toBeCloseTo(0.6, 5);
    expect(next.maxY).toBeCloseTo(0.5, 5);
    expect(next.minX).toBeCloseTo(0.2, 5);
  });

  it("duplicates a group under a new group id", () => {
    let n = 0;
    const result = duplicateSelection(strokes, [0, 1], () => `new-${++n}`);
    expect(result.strokes).toHaveLength(5);
    expect(result.indices).toEqual([3, 4]);
    const copyA = result.strokes[3]!;
    const copyB = result.strokes[4]!;
    expect(copyA.groupId).toBe("new-1");
    expect(copyB.groupId).toBe("new-1");
    expect(copyA.groupId).not.toBe("g1");
    expect(copyA.points).not.toBe(a.points);
  });

  it("reorders a selection to the front or the back", () => {
    const front = reorderSelection(strokes, [2], "front");
    expect(front.strokes[2]).toBe(c);
    expect(front.indices).toEqual([2]);
    const back = reorderSelection(strokes, [2], "back");
    expect(back.strokes[0]).toBe(c);
    expect(back.strokes[2]).toBe(b);
  });
});
