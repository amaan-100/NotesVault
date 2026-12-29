import { describe, expect, it } from "vitest";
import {
  changePasswordSchema,
  PROFILE_AVATARS,
  profileAvatarSchema,
  profileNameSchema,
} from "./index";

describe("profileAvatarSchema", () => {
  it("accepts initials and every preset avatar", () => {
    for (const avatar of PROFILE_AVATARS) {
      expect(profileAvatarSchema.safeParse({ avatar }).success).toBe(true);
    }
  });

  it("contains the default plus ten presets", () => {
    expect(PROFILE_AVATARS).toHaveLength(11);
    expect(PROFILE_AVATARS[0]).toBe("initials");
  });

  it("rejects an unknown avatar", () => {
    expect(profileAvatarSchema.safeParse({ avatar: "dragon" }).success).toBe(false);
  });
});

describe("profileNameSchema", () => {
  it("trims and accepts a valid name", () => {
    const result = profileNameSchema.safeParse({ name: "  Amaan  " });
    expect(result.success).toBe(true);
    if (result.success) expect(result.data.name).toBe("Amaan");
  });

  it("rejects an empty or whitespace-only name", () => {
    expect(profileNameSchema.safeParse({ name: "   " }).success).toBe(false);
  });

  it("rejects a name over the limit", () => {
    expect(profileNameSchema.safeParse({ name: "a".repeat(81) }).success).toBe(false);
  });
});

describe("changePasswordSchema", () => {
  it("accepts a matching new password of at least 8 characters", () => {
    expect(
      changePasswordSchema.safeParse({
        currentPassword: "old-password-1",
        newPassword: "new-password-2",
        confirmPassword: "new-password-2",
      }).success,
    ).toBe(true);
  });

  it("requires the current password", () => {
    const result = changePasswordSchema.safeParse({
      currentPassword: "",
      newPassword: "new-password-2",
      confirmPassword: "new-password-2",
    });
    expect(result.success).toBe(false);
    if (!result.success)
      expect(result.error.issues[0]?.message).toBe("Enter your current password");
  });

  it("rejects a short new password", () => {
    expect(
      changePasswordSchema.safeParse({
        currentPassword: "old-password-1",
        newPassword: "short",
        confirmPassword: "short",
      }).success,
    ).toBe(false);
  });

  it("rejects a mismatched confirmation", () => {
    const result = changePasswordSchema.safeParse({
      currentPassword: "old-password-1",
      newPassword: "new-password-2",
      confirmPassword: "new-password-3",
    });
    expect(result.success).toBe(false);
    if (!result.success) expect(result.error.issues[0]?.message).toBe("Passwords do not match");
  });
});
