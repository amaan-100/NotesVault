import { describe, expect, it } from "vitest";
import { forgotPasswordSchema, resetPasswordSchema } from "./index";

describe("forgotPasswordSchema", () => {
  it("accepts a valid email", () => {
    expect(forgotPasswordSchema.safeParse({ email: "you@example.com" }).success).toBe(true);
  });

  it("rejects an invalid email", () => {
    const result = forgotPasswordSchema.safeParse({ email: "not-an-email" });
    expect(result.success).toBe(false);
    if (!result.success)
      expect(result.error.issues[0]?.message).toBe("Enter a valid email address");
  });
});

describe("resetPasswordSchema", () => {
  it("accepts a matching password of at least 8 characters", () => {
    expect(
      resetPasswordSchema.safeParse({
        password: "correct-horse-battery",
        confirmPassword: "correct-horse-battery",
      }).success,
    ).toBe(true);
  });

  it("rejects a short password", () => {
    const result = resetPasswordSchema.safeParse({ password: "short", confirmPassword: "short" });
    expect(result.success).toBe(false);
    if (!result.success) expect(result.error.issues[0]?.message).toContain("at least 8");
  });

  it("rejects a confirmation that does not match", () => {
    const result = resetPasswordSchema.safeParse({
      password: "correct-horse-battery",
      confirmPassword: "correct-horse-batteyr",
    });
    expect(result.success).toBe(false);
    if (!result.success) {
      expect(result.error.issues[0]?.message).toBe("Passwords do not match");
      expect(result.error.issues[0]?.path).toEqual(["confirmPassword"]);
    }
  });

  it("rejects an empty confirmation", () => {
    const result = resetPasswordSchema.safeParse({
      password: "correct-horse-battery",
      confirmPassword: "",
    });
    expect(result.success).toBe(false);
  });

  it("rejects a password over the limit", () => {
    const long = "a".repeat(129);
    const result = resetPasswordSchema.safeParse({ password: long, confirmPassword: long });
    expect(result.success).toBe(false);
  });
});
