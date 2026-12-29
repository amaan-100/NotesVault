import { eq, sql } from "drizzle-orm";
import { afterAll, describe, expect, it } from "vitest";
import { app } from "../src/app";
import { db, pool } from "../src/db/client";
import { notes, userProfiles } from "../src/db/schema";
import { env } from "../src/env";

const AUTH_ORIGIN = env.NEON_AUTH_BASE_URL.replace(/\/$/, "");
const hasDb = Boolean(env.DATABASE_URL);
const email = `test-${Date.now()}-${Math.random().toString(36).slice(2, 8)}@example.com`;
const password = "correct-horse-battery";

let cookie = "";
let authUserId = "";

function request(path: string, init: RequestInit = {}) {
  const headers = new Headers(init.headers);
  if (cookie) headers.set("cookie", cookie);
  if (init.body && !headers.has("content-type")) headers.set("content-type", "application/json");
  return app.request(path, { ...init, headers });
}

function authRequest(path: string, init: RequestInit = {}) {
  const headers = new Headers(init.headers);
  headers.set("origin", env.WEB_ORIGIN);
  if (init.body && !headers.has("content-type")) headers.set("content-type", "application/json");
  return fetch(`${AUTH_ORIGIN}${path}`, { ...init, headers });
}

function captureCookies(res: Response) {
  const cookies =
    typeof res.headers.getSetCookie === "function"
      ? res.headers.getSetCookie()
      : [res.headers.get("set-cookie") ?? ""];
  const jar = new Map<string, string>();
  for (const c of cookies) {
    const first = c.split(";")[0];
    if (!first) continue;
    const idx = first.indexOf("=");
    if (idx > 0) jar.set(first.slice(0, idx), first.slice(idx + 1));
  }
  cookie = [...jar.entries()]
    .filter(([, value]) => value.length > 0)
    .map(([k, v]) => `${k}=${v}`)
    .join("; ");
}

describe.skipIf(!hasDb)("notes API (integration, real database + Neon Auth)", () => {
  afterAll(async () => {
    if (authUserId) {
      await db.delete(notes).where(eq(notes.userId, authUserId));
      await db.delete(userProfiles).where(eq(userProfiles.userId, authUserId));
      await db.execute(sql`delete from neon_auth.session where "userId" = ${authUserId}::uuid`);
      await db.execute(sql`delete from neon_auth.account where "userId" = ${authUserId}::uuid`);
      await db.execute(sql`delete from neon_auth."user" where id = ${authUserId}::uuid`);
    }
    await pool.end();
  });

  it("reports health", async () => {
    const res = await request("/api/health");
    expect(res.status).toBe(200);
    const body = await res.json();
    expect(body.ok).toBe(true);
  });

  it("rejects unauthenticated access", async () => {
    const res = await app.request("/api/notes");
    expect(res.status).toBe(401);
  });

  it("signs up with Neon Auth and accepts the forwarded session cookie", async () => {
    const res = await authRequest("/sign-up/email", {
      method: "POST",
      body: JSON.stringify({ name: "Test User", email, password }),
    });
    expect(res.status).toBe(200);
    const body = await res.json();
    authUserId = body.user.id;
    captureCookies(res);
    expect(cookie).toContain("session_token");

    const list = await request("/api/notes");
    expect(list.status).toBe(200);
  });

  it("rejects a tampered session cookie", async () => {
    const real = cookie;
    cookie = `${real.split("=")[0]}=not-a-real-token`;
    const res = await request("/api/notes");
    expect(res.status).toBe(401);
    cookie = real;
  });

  let noteId = "";

  it("creates a note", async () => {
    const res = await request("/api/notes", {
      method: "POST",
      body: JSON.stringify({
        title: "  First note  ",
        contentHtml: "<h2>Morning</h2><p>Buy oat milk for the <strong>weekend</strong></p>",
        tags: ["Personal", "#personal", "Errands"],
      }),
    });
    expect(res.status).toBe(201);
    const { note } = await res.json();
    noteId = note.id;
    expect(note.title).toBe("First note");
    expect(note.tags).toEqual(["Personal", "Errands"]);
    expect(note.version).toBe(1);
    expect(note.excerpt).toContain("oat milk");
  });

  it("lists and searches notes", async () => {
    const list = await (await request("/api/notes")).json();
    expect(list.notes.map((n: { id: string }) => n.id)).toContain(noteId);

    const found = await (await request("/api/notes?q=oat%20milk")).json();
    expect(found.notes).toHaveLength(1);

    const missing = await (await request("/api/notes?q=zucchini")).json();
    expect(missing.notes).toHaveLength(0);

    const byTag = await (await request("/api/notes?tag=Errands")).json();
    expect(byTag.notes).toHaveLength(1);

    const tags = await (await request("/api/tags")).json();
    expect(tags.tags).toEqual(
      expect.arrayContaining([
        { tag: "Personal", count: 1 },
        { tag: "Errands", count: 1 },
      ]),
    );
  });

  it("autosaves with version increments and detects conflicts", async () => {
    const first = await request(`/api/notes/${noteId}`, {
      method: "PATCH",
      body: JSON.stringify({
        title: "First note (edited)",
        contentHtml: "<p>Updated body</p>",
        tags: ["Errands"],
        baseVersion: 1,
      }),
    });
    expect(first.status).toBe(200);
    const { note } = await first.json();
    expect(note.version).toBe(2);
    expect(note.title).toBe("First note (edited)");

    const stale = await request(`/api/notes/${noteId}`, {
      method: "PATCH",
      body: JSON.stringify({ title: "Stale write", baseVersion: 1 }),
    });
    expect(stale.status).toBe(409);
    const conflict = await stale.json();
    expect(conflict.error.code).toBe("CONFLICT");
    expect(conflict.error.details.note.version).toBe(2);

    const pin = await request(`/api/notes/${noteId}`, {
      method: "PATCH",
      body: JSON.stringify({ pinned: true }),
    });
    expect(pin.status).toBe(200);
    const pinned = await pin.json();
    expect(pinned.note.pinned).toBe(true);
    expect(pinned.note.version).toBe(2);
  });

  it("saves drawings and rejects invalid ones", async () => {
    const drawing = {
      version: 1,
      strokes: [
        {
          tool: "pen",
          color: "#1f4b99",
          size: 4,
          points: [
            [0.1, 0.1, 0.5],
            [0.2, 0.3],
          ],
        },
      ],
    };
    const res = await request(`/api/notes/${noteId}`, {
      method: "PATCH",
      body: JSON.stringify({ drawing, baseVersion: 2 }),
    });
    expect(res.status).toBe(200);
    const { note } = await res.json();
    expect(note.hasDrawing).toBe(true);
    expect(note.drawing.strokes[0].color).toBe("#1F4B99");
    expect(note.version).toBe(3);

    const bad = await request(`/api/notes/${noteId}`, {
      method: "PATCH",
      body: JSON.stringify({ drawing: { version: 1, strokes: [{ tool: "spray" }] } }),
    });
    expect(bad.status).toBe(400);
  });

  it("exports and imports Markdown", async () => {
    const exp = await request(`/api/notes/${noteId}/export`);
    expect(exp.status).toBe(200);
    const md = await exp.text();
    expect(md).toContain("# First note (edited)");
    expect(md).toContain("Updated body");

    const imp = await request("/api/notes/import", {
      method: "POST",
      body: JSON.stringify({
        files: [
          { name: "reading.md", content: "# Reading list\n\n- [x] Dune\n- [ ] Foundation\n" },
        ],
      }),
    });
    expect(imp.status).toBe(201);
    const { notes } = await imp.json();
    expect(notes[0].title).toBe("Reading list");
    expect(notes[0].excerpt).toContain("Dune");

    const importedNote = await (await request(`/api/notes/${notes[0].id}`)).json();
    expect(importedNote.note.contentHtml).toContain('data-type="taskItem"');
    await request(`/api/notes/${notes[0].id}?permanent=1`, { method: "DELETE" });
  });

  it("soft deletes to trash, restores, and purges permanently", async () => {
    const del = await request(`/api/notes/${noteId}`, { method: "DELETE" });
    expect(del.status).toBe(200);

    const all = await (await request("/api/notes")).json();
    expect(all.notes).toHaveLength(0);
    const trash = await (await request("/api/notes?view=trash")).json();
    expect(trash.notes).toHaveLength(1);

    // Search works inside Trash and stays scoped to deleted notes
    const trashMatch = await (await request("/api/notes?view=trash&q=First")).json();
    expect(trashMatch.notes).toHaveLength(1);
    const trashMiss = await (await request("/api/notes?view=trash&q=zzzznotfound")).json();
    expect(trashMiss.notes).toHaveLength(0);

    const restored = await request(`/api/notes/${noteId}/restore`, { method: "POST" });
    expect(restored.status).toBe(200);
    const back = await (await request("/api/notes")).json();
    expect(back.notes).toHaveLength(1);

    await request(`/api/notes/${noteId}`, { method: "DELETE" });
    const purge = await request(`/api/notes/${noteId}?permanent=1`, { method: "DELETE" });
    expect(purge.status).toBe(200);
    const gone = await request(`/api/notes/${noteId}`);
    expect(gone.status).toBe(404);
  });

  it("reads and updates the preset avatar profile", async () => {
    const initial = await (await request("/api/profile")).json();
    expect(initial.profile.avatar).toBe("initials");

    const updated = await request("/api/profile", {
      method: "PATCH",
      body: JSON.stringify({ avatar: "quill" }),
    });
    expect(updated.status).toBe(200);
    expect((await updated.json()).profile.avatar).toBe("quill");

    const fetched = await (await request("/api/profile")).json();
    expect(fetched.profile.avatar).toBe("quill");

    const bad = await request("/api/profile", {
      method: "PATCH",
      body: JSON.stringify({ avatar: "dragon" }),
    });
    expect(bad.status).toBe(400);

    const unauth = await app.request("/api/profile");
    expect(unauth.status).toBe(401);
  });

  it("schedules, shows and cancels account deletion", async () => {
    const schedule = await request("/api/account/deletion", {
      method: "POST",
      body: JSON.stringify({ confirm: "DELETE" }),
    });
    expect(schedule.status).toBe(200);
    const scheduled = await schedule.json();
    expect(new Date(scheduled.deletion.executeAfter).getTime()).toBeGreaterThan(
      Date.now() + 6 * 24 * 60 * 60 * 1000,
    );

    const status = await (await request("/api/account/deletion")).json();
    expect(status.deletion.executeAfter).toBe(scheduled.deletion.executeAfter);

    // The account keeps working during the grace period
    expect((await request("/api/notes")).status).toBe(200);

    const cancelled = await request("/api/account/deletion", { method: "DELETE" });
    expect(cancelled.status).toBe(200);
    expect((await cancelled.json()).cancelled).toBe(true);
    expect((await (await request("/api/account/deletion")).json()).deletion).toBeNull();
  });

  it("rejects scheduling deletion without the confirmation phrase", async () => {
    const res = await request("/api/account/deletion", {
      method: "POST",
      body: JSON.stringify({ confirm: "yes" }),
    });
    expect(res.status).toBe(400);
  });

  it("logs out", async () => {
    const res = await authRequest("/sign-out", { method: "POST" });
    expect(res.status).toBe(200);
    captureCookies(res);

    const afterLogout = await request("/api/notes");
    expect(afterLogout.status).toBe(401);
  });

  it("purges notes, drawings and the auth user after the grace period", async () => {
    const signIn = await authRequest("/sign-in/email", {
      method: "POST",
      body: JSON.stringify({ email, password }),
    });
    expect(signIn.status).toBe(200);
    captureCookies(signIn);
    expect(cookie).toContain("session_token");

    const created = await request("/api/notes", {
      method: "POST",
      body: JSON.stringify({
        title: "To be purged",
        drawing: {
          version: 1,
          strokes: [{ tool: "pen", color: "#1F4B99", size: 4, points: [[0.2, 0.2, 0.5]] }],
        },
      }),
    });
    expect(created.status).toBe(201);

    const schedule = await request("/api/account/deletion", {
      method: "POST",
      body: JSON.stringify({ confirm: "DELETE" }),
    });
    expect(schedule.status).toBe(200);
    expect((await (await request("/api/profile")).json()).profile.avatar).toBe("quill");

    // Move the deadline into the past to simulate the grace period ending
    await db.execute(
      sql`update account_deletions set execute_after = now() - interval '1 minute' where user_id = ${authUserId}`,
    );

    const afterGrace = await request("/api/notes");
    expect(afterGrace.status).toBe(401);
    expect((await afterGrace.json()).error.code).toBe("ACCOUNT_DELETED");

    const remainingNotes = await db
      .select({ id: notes.id })
      .from(notes)
      .where(eq(notes.userId, authUserId));
    expect(remainingNotes).toHaveLength(0);

    const remainingProfiles = await db
      .select({ userId: userProfiles.userId })
      .from(userProfiles)
      .where(eq(userProfiles.userId, authUserId));
    expect(remainingProfiles).toHaveLength(0);

    const remainingUsers = await db.execute(
      sql`select id from neon_auth."user" where id::text = ${authUserId}`,
    );
    expect(remainingUsers.rows).toHaveLength(0);
    authUserId = "";
  });
});
