import { z } from "zod";

// ── Limits ────────────────────────────────────────────────────────────────

export const LIMITS = {
  titleMax: 200,
  tagsMax: 20,
  tagMax: 30,
  contentHtmlMax: 400_000,
  drawingBytesMax: 600_000,
  drawingStrokesMax: 1_500,
  drawingPointsPerStrokeMax: 4_000,
  importFilesMax: 10,
  importFileBytesMax: 300_000,
  trashRetentionDays: 30,
  accountDeletionGraceDays: 7,
  passwordMin: 8,
  passwordMax: 128,
  nameMax: 80,
} as const;

export const TRASH_RETENTION_LABEL = `${LIMITS.trashRetentionDays} days`;
export const ACCOUNT_DELETION_GRACE_LABEL = `${LIMITS.accountDeletionGraceDays} days`;

/** Account deletion is scheduled, then processed after the grace period. */
export const accountDeletionRequestSchema = z.object({
  confirm: z.literal("DELETE"),
});

export interface AccountDeletionDTO {
  requestedAt: string;
  executeAfter: string;
}

// ── Auth ──────────────────────────────────────────────────────────────────

export const loginSchema = z.object({
  email: z.email("Enter a valid email address").max(254),
  password: z.string().min(1, "Password is required").max(LIMITS.passwordMax),
});

export const registerSchema = z.object({
  name: z
    .string()
    .trim()
    .min(1, "Name is required")
    .max(LIMITS.nameMax, `Name must be ${LIMITS.nameMax} characters or fewer`),
  email: z.email("Enter a valid email address").max(254),
  password: z
    .string()
    .min(LIMITS.passwordMin, `Password must be at least ${LIMITS.passwordMin} characters`)
    .max(LIMITS.passwordMax, `Password must be ${LIMITS.passwordMax} characters or fewer`),
});

export const forgotPasswordSchema = z.object({
  email: z.email("Enter a valid email address").max(254),
});

export const resetPasswordSchema = z
  .object({
    password: z
      .string()
      .min(LIMITS.passwordMin, `Password must be at least ${LIMITS.passwordMin} characters`)
      .max(LIMITS.passwordMax, `Password must be ${LIMITS.passwordMax} characters or fewer`),
    confirmPassword: z.string().min(1, "Confirm your new password"),
  })
  .refine((data) => data.password === data.confirmPassword, {
    message: "Passwords do not match",
    path: ["confirmPassword"],
  });

export type LoginInput = z.infer<typeof loginSchema>;
export type RegisterInput = z.infer<typeof registerSchema>;
export type ForgotPasswordInput = z.infer<typeof forgotPasswordSchema>;
export type ResetPasswordInput = z.infer<typeof resetPasswordSchema>;

// ── Profile & account settings ──────────────────────────────────────────

export const PROFILE_AVATARS = [
  "initials",
  "quill",
  "ink",
  "notebook",
  "compass",
  "plane",
  "moon",
  "leaf",
  "mountain",
  "coffee",
  "spark",
] as const;
export type ProfileAvatar = (typeof PROFILE_AVATARS)[number];

export const profileAvatarSchema = z.object({
  avatar: z.enum(PROFILE_AVATARS),
});
export type ProfileAvatarInput = z.infer<typeof profileAvatarSchema>;

export const profileNameSchema = z.object({
  name: z
    .string()
    .trim()
    .min(1, "Name is required")
    .max(LIMITS.nameMax, `Name must be ${LIMITS.nameMax} characters or fewer`),
});
export type ProfileNameInput = z.infer<typeof profileNameSchema>;

export const changePasswordSchema = z
  .object({
    currentPassword: z
      .string()
      .min(1, "Enter your current password")
      .max(LIMITS.passwordMax, `Password must be ${LIMITS.passwordMax} characters or fewer`),
    newPassword: z
      .string()
      .min(LIMITS.passwordMin, `Password must be at least ${LIMITS.passwordMin} characters`)
      .max(LIMITS.passwordMax, `Password must be ${LIMITS.passwordMax} characters or fewer`),
    confirmPassword: z.string().min(1, "Confirm your new password"),
  })
  .refine((data) => data.newPassword === data.confirmPassword, {
    message: "Passwords do not match",
    path: ["confirmPassword"],
  });
export type ChangePasswordInput = z.infer<typeof changePasswordSchema>;

// ── Drawing (vector strokes, normalised 0..1 coordinates) ─────────────────

export const DRAWING_TOOLS = ["pen", "pencil", "marker"] as const;
export type DrawingTool = (typeof DRAWING_TOOLS)[number];

// [x, y, pressure?] where x/y are normalised to the canvas (0..1)
export const drawingPointSchema = z.tuple([
  z.number().min(-0.05).max(1.05),
  z.number().min(-0.05).max(1.05),
  z.number().min(0).max(1).optional(),
]);

export const DRAWING_BACKGROUNDS = ["blank", "dots", "ruled", "squared"] as const;
export type DrawingBackground = (typeof DRAWING_BACKGROUNDS)[number];

export const drawingStrokeSchema = z.object({
  tool: z.enum(DRAWING_TOOLS),
  color: z
    .string()
    .regex(/^#[0-9a-fA-F]{6}$/, "Invalid colour")
    .transform((c) => c.toUpperCase()),
  size: z.number().min(0.5).max(64),
  points: z.array(drawingPointSchema).min(1).max(LIMITS.drawingPointsPerStrokeMax),
  /** Strokes of a snapped shape or arrow share a group id so they move, erase and select as one. */
  groupId: z.string().min(1).max(64).optional(),
});

export const drawingSchema = z.object({
  version: z.literal(1),
  /** Width / height ratio of the canvas the strokes were drawn on (keeps proportions when resized) */
  aspect: z.number().min(0.2).max(8).optional(),
  /** Paper style behind the strokes. Omitted means blank. */
  background: z.enum(DRAWING_BACKGROUNDS).optional(),
  strokes: z.array(drawingStrokeSchema).max(LIMITS.drawingStrokesMax),
});

export type DrawingPoint = z.infer<typeof drawingPointSchema>;
export type DrawingStroke = z.infer<typeof drawingStrokeSchema>;
export type Drawing = z.infer<typeof drawingSchema>;

export const DRAW_COLORS = [
  "#191714",
  "#5F5A52",
  "#B3382C",
  "#C2671A",
  "#A88A1F",
  "#2F6B4F",
  "#1F4B99",
  "#2B5F75",
  "#7A3E65",
  "#8A5A3B",
] as const;

// ── Tags ──────────────────────────────────────────────────────────────────

export function normalizeTags(input: readonly string[]): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const raw of input) {
    const tag = raw.trim().replace(/\s+/g, " ").replace(/^#+/, "");
    if (!tag) continue;
    const key = tag.toLowerCase();
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(tag.slice(0, LIMITS.tagMax));
    if (out.length >= LIMITS.tagsMax) break;
  }
  return out;
}

/** Parse a comma-separated tag string (as typed in the editor) into normalised tags. */
export function parseTagInput(value: string): string[] {
  return normalizeTags(value.split(","));
}

// ── Notes ─────────────────────────────────────────────────────────────────

export const NOTE_SORTS = ["newest", "last-edited", "title"] as const;
export type NoteSort = (typeof NOTE_SORTS)[number];

export const NOTE_VIEWS = ["all", "pinned", "trash"] as const;
export type NoteView = (typeof NOTE_VIEWS)[number];

export const noteCreateSchema = z.object({
  title: z.string().max(LIMITS.titleMax).optional(),
  contentHtml: z.string().max(LIMITS.contentHtmlMax).optional(),
  tags: z.array(z.string().max(LIMITS.tagMax)).max(LIMITS.tagsMax).optional(),
  drawing: drawingSchema.nullable().optional(),
});

export const notePatchSchema = z
  .object({
    title: z.string().max(LIMITS.titleMax).optional(),
    contentHtml: z.string().max(LIMITS.contentHtmlMax).optional(),
    tags: z.array(z.string().max(LIMITS.tagMax)).max(LIMITS.tagsMax).optional(),
    drawing: drawingSchema.nullable().optional(),
    pinned: z.boolean().optional(),
    baseVersion: z.number().int().positive().optional(),
  })
  .strict();

export type NoteCreateInput = z.infer<typeof noteCreateSchema>;
export type NotePatchInput = z.infer<typeof notePatchSchema>;

export const noteListQuerySchema = z.object({
  q: z.string().trim().max(200).optional().default(""),
  sort: z.enum(NOTE_SORTS).optional().default("newest"),
  view: z.enum(NOTE_VIEWS).optional().default("all"),
  tag: z.string().trim().max(LIMITS.tagMax).optional(),
});

export type NoteListQuery = z.infer<typeof noteListQuerySchema>;

export const importRequestSchema = z.object({
  files: z
    .array(
      z.object({
        name: z.string().min(1).max(255),
        content: z.string().max(LIMITS.importFileBytesMax),
      }),
    )
    .min(1)
    .max(LIMITS.importFilesMax),
});

export type ImportRequest = z.infer<typeof importRequestSchema>;

// ── API DTOs ──────────────────────────────────────────────────────────────

export interface NoteSummary {
  id: string;
  title: string;
  excerpt: string;
  tags: string[];
  pinned: boolean;
  trashedAt: string | null;
  hasDrawing: boolean;
  hasContent: boolean;
  version: number;
  createdAt: string;
  updatedAt: string;
}

export interface Note extends NoteSummary {
  contentHtml: string;
  drawing: Drawing | null;
}

export interface TagCount {
  tag: string;
  count: number;
}

export interface ApiError {
  error: {
    code: string;
    message: string;
    details?: unknown;
  };
}

export interface UserDTO {
  id: string;
  name: string;
  email: string;
  emailVerified: boolean;
  image: string | null;
  createdAt: string;
}

export interface AppConfig {
  providers: {
    github: boolean;
    google: boolean;
  };
}

export const SORT_LABELS: Record<NoteSort, string> = {
  newest: "Newest",
  "last-edited": "Last edited",
  title: "Title A–Z",
};

export const THEMES = ["light", "dark", "system"] as const;
export type Theme = (typeof THEMES)[number];
