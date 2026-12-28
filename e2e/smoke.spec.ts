import { expect, test } from "@playwright/test";

const email = `e2e-${Date.now()}-${Math.random().toString(36).slice(2, 8)}@example.com`;
const password = "correct-horse-battery";

test("register, write a note, autosave, draw and persist across reload", async ({ page }) => {
  await page.goto("/register");
  await page.getByLabel("Name").fill("E2E Tester");
  await page.getByLabel("Email").fill(email);
  await page.getByLabel("Password", { exact: true }).fill(password);
  await page.getByRole("button", { name: "Create account" }).click();
  await page.waitForURL("**/app**");

  await page.getByRole("button", { name: "New note" }).first().click();
  await page.getByLabel("Note title").waitFor();
  await page.getByLabel("Note title").fill("Field notes — E2E");
  await page.locator(".nv-editor .tiptap").click();
  await page.keyboard.type("A note written by the smoke test.");

  await expect(page.getByText(/Saved/)).toBeVisible({ timeout: 10_000 });
  await page.getByRole("button", { name: "Add tags" }).click();
  await page.getByLabel("Tags").fill("Testing, Smoke");
  await page.getByLabel("Tags").blur();
  await page.waitForTimeout(1200);

  await page.getByRole("button", { name: "Draw", exact: true }).click();
  const canvas = page.getByLabel("Drawing canvas");
  const box = await canvas.boundingBox();
  if (!box) throw new Error("canvas missing");
  await page.mouse.move(box.x + box.width * 0.2, box.y + box.height * 0.3);
  await page.mouse.down();
  await page.mouse.move(box.x + box.width * 0.6, box.y + box.height * 0.5, { steps: 6 });
  await page.mouse.up();
  await page.waitForTimeout(1200);
  await page.getByRole("button", { name: "Text", exact: true }).click();

  await page.reload();
  await expect(page.getByLabel("Note title")).toHaveValue("Field notes — E2E");
  await expect(page.locator(".nv-editor .tiptap")).toContainText(
    "A note written by the smoke test.",
  );
  await expect(page.getByRole("button", { name: "Unpin note" })).toHaveCount(0);
  await expect(page.getByText("Testing", { exact: true }).first()).toBeVisible();

  // Search finds it, nonsense search does not
  const search = page.getByLabel("Search notes");
  const noteRow = page
    .locator('section[aria-label="Notes"] li')
    .filter({ hasText: "Field notes — E2E" })
    .first();
  await search.fill("smoke test");
  await expect(noteRow).toBeVisible();
  await search.fill("zzzz-no-match");
  await expect(page.getByText(/No notes match/)).toBeVisible();

  // Trash and restore
  await search.fill("");
  await page
    .getByRole("button", { name: /Move Field notes — E2E to Trash/ })
    .click({ force: true });
  await page.getByRole("button", { name: "Move to Trash" }).last().click();
  await page.getByRole("button", { name: "Trash", exact: true }).click();
  await expect(noteRow).toBeVisible();
});
