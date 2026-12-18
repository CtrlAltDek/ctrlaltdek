import { test, expect, openApp, ask, column, selectWorkspace } from "./helpers.mjs";

test.describe("agent edits views through typed, revisioned patches", () => {
  test("create a temporary view, then undo it", async ({ page }) => {
    await openApp(page);
    await page.getByRole("button", { name: "Create a temporary view of failing checks" }).click();
    const card = page.locator(".agent-card");
    await expect(card).toContainText("Created a temporary view of failing checks");
    await expect(card.locator(".badge-sim")).toHaveText("SIMULATED");
    await expect(card).toContainText("✓");
    await expect(page.locator("#view-title")).toHaveText("Failing checks");
    await expect(page.locator("#view-meta")).toContainText(/temporary, expires in 2[34]h/);
    await expect(page.getByRole("button", { name: /Failing checks/ }).locator(".temp")).toBeVisible();
    await expect(column(page, "Failing checks").locator(".st-failing").first()).toBeVisible();
    await expect(column(page, "Failing checks").locator(".st-passing")).toHaveCount(0);
    await card.getByRole("button", { name: "Undo" }).click();
    await expect(page.locator("#toast")).toContainText("Removed the view the agent created");
    await expect(page.locator("#view-tabs")).not.toContainText("Failing checks");
    await expect(page.locator("#view-title")).toHaveText("Release watch");
  });

  test("add a column, undo restores the previous revision", async ({ page }) => {
    await openApp(page);
    const card = await ask(page, "Add a security threat watch column");
    await expect(card).toContainText("Added a threat watch column");
    await expect(page.locator("section.column .column-title").first()).toHaveText("Threat watch");
    const tw = column(page, "Threat watch");
    await expect(tw.locator(".sev-critical, .sev-high").first()).toBeVisible();
    await card.getByRole("button", { name: "Undo" }).click();
    await expect(page.locator("#toast")).toContainText(/Restored revision \d+ as revision \d+/);
    await expect(column(page, "Threat watch")).toHaveCount(0);
  });

  test("remove a column, restore it from history", async ({ page }) => {
    await openApp(page);
    await ask(page, "Remove the social column");
    await expect(column(page, "Social")).toHaveCount(0);
    await page.getByRole("button", { name: "History" }).click();
    const dlg = page.locator("#history-dialog");
    const row = dlg.locator("li", { hasText: "Remove social column" });
    await expect(row).toContainText("agent:fake");
    await dlg.locator("li").nth(1).getByRole("button", { name: "Restore" }).click();
    await expect(column(page, "Social")).toBeVisible();
  });

  test("schema-violating agent output is rejected and nothing is rendered from it", async ({ page }) => {
    await openApp(page);
    const rev = await page.locator("#view-meta").textContent();
    const card = await ask(page, "Inject a script into the view");
    await expect(card.locator(".rejected")).toBeVisible();
    await expect(card.locator(".rejected")).toContainText(/html|unknown field|not permitted/i);
    await expect(page.locator("#view-title")).toHaveText("Release watch");
    await expect(page.locator("#view-meta")).toHaveText(rev);
    await expect(page.locator("img[src='x']")).toHaveCount(0);
    expect(await page.evaluate(() => document.scripts.length)).toBe(1);
  });

  test("restricted data is withheld from the agent", async ({ page }) => {
    await openApp(page);
    await selectWorkspace(page, "release-team");
    const card = await ask(page, "Add a service status column");
    await expect(card.locator(".meta")).toContainText(/withheld [1-9]\d* restricted/);
    await card.getByRole("button", { name: "Undo" }).click();
    await expect(page.locator("#toast")).toContainText("Restored revision");
    await selectWorkspace(page, "personal");
  });
});
