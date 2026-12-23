import { describe, expect, it } from "vitest";
import { drawingSchema, normalizeTags, parseTagInput, registerSchema } from "../src";

describe("tags", () => {
  it("normalises, dedupes case-insensitively and strips leading hashes", () => {
    expect(parseTagInput(" Work, #work,  ideas ,, reading ")).toEqual(["Work", "ideas", "reading"]);
  });

  it("caps the number of tags and their length", () => {
    const many = Array.from({ length: 30 }, (_, i) => `tag-${i}`);
    expect(normalizeTags(many)).toHaveLength(20);
    expect(normalizeTags(["x".repeat(100)])[0]).toHaveLength(30);
  });
});

describe("drawing schema", () => {
  it("accepts a valid drawing and upper-cases colours", () => {
    const parsed = drawingSchema.parse({
      version: 1,
      strokes: [{ tool: "pen", color: "#1f4b99", size: 4, points: [[0.1, 0.2, 0.5]] }],
    });
    expect(parsed.strokes[0]?.color).toBe("#1F4B99");
  });

  it("rejects unknown tools and out-of-range points", () => {
    expect(() =>
      drawingSchema.parse({
        version: 1,
        strokes: [{ tool: "spray", color: "#000000", size: 4, points: [[0.1, 0.2]] }],
      }),
    ).toThrow();
    expect(() =>
      drawingSchema.parse({
        version: 1,
        strokes: [{ tool: "pen", color: "#000000", size: 4, points: [[2, 0.2]] }],
      }),
    ).toThrow();
  });

  it("accepts an optional canvas aspect ratio", () => {
    const ok = drawingSchema.parse({
      version: 1,
      aspect: 1.6,
      strokes: [{ tool: "pen", color: "#000000", size: 4, points: [[0.1, 0.2]] }],
    });
    expect(ok.aspect).toBe(1.6);
    expect(
      drawingSchema.safeParse({
        version: 1,
        aspect: 12,
        strokes: [{ tool: "pen", color: "#000000", size: 4, points: [[0.1, 0.2]] }],
      }).success,
    ).toBe(false);
  });
});

describe("register schema", () => {
  it("requires a valid email and an 8 character password", () => {
    expect(
      registerSchema.safeParse({ name: "Ada", email: "ada@example.com", password: "12345678" })
        .success,
    ).toBe(true);
    expect(
      registerSchema.safeParse({ name: "Ada", email: "nope", password: "12345678" }).success,
    ).toBe(false);
    expect(
      registerSchema.safeParse({ name: "Ada", email: "ada@example.com", password: "short" })
        .success,
    ).toBe(false);
  });
});
