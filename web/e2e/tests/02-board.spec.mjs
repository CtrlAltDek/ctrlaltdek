import { test, expect, openApp, selectWorkspace, column, labRow } from "./helpers.mjs";

test.describe("board", () => {
  test("fixture mode is always labelled and columns render with freshness cues", async ({ page }) => {
    await openApp(page);
    await expect(page.locator("#mode-badge")).toHaveText("FIXTURE");
    await expect(page.locator("#fixture-banner")).toContainText("Fixture mode.");
    await expect(page.locator("#fixture-banner")).toContainText("simulated");
    for (const t of ["Projects", "CI checks", "Security news", "Social", "Commits"]) {
      const c = column(page, t);
      await expect(c).toBeVisible();
      await expect(c.locator(".column-sub .fresh")).toHaveText(/Live|Cached/);
      await expect(c.locator(".column-sub .badge-sim")).toHaveText("SIM");
    }
    await expect(column(page, "Projects")).toContainText("fixture-org/carl#42");
    await expect(column(page, "CI checks").locator(".st-failing").first()).toBeVisible();
    await expect(page.getByRole("heading", { name: "Needs you" })).toBeVisible();
    await expect(page.locator(".trusted-note")).toContainText("Agents and views cannot change this panel");
    await expect(page.locator("#vault-line")).toContainText("Provider credential custody: fixture-simulated · available (simulated)");
    await expect(page.locator("#vault-line")).toContainText("Storage encryption: fixture-simulated available · memory");
    await expect(page.locator("#vault-line")).toContainText("Live operations: disabled");
    await expect(page.locator("#sources")).toContainText("Threat model");
    await expect(page.locator("#stat-sources")).toContainText("sources live");
  });

  test("other workspace shows chart, summary, table and a disabled source", async ({ page }) => {
    await openApp(page);
    await selectWorkspace(page, "release-team");
    await expect(page.locator("#view-title")).toHaveText("Ops overview");
    await expect(column(page, "Latency").getByRole("img", { name: /bar chart/ })).toBeVisible();
    await expect(column(page, "Check summary").locator(".summary-total")).toContainText("items");
    await expect(column(page, "X timeline")).toContainText("Source disabled");
    await expect(column(page, "X timeline").locator(".fresh")).toHaveText(/Disabled/);
    await expect(column(page, "Threat model").locator("table tbody tr").first()).toBeVisible();
    await expect(column(page, "Threat model").locator(".badge-restricted").first()).toHaveText("restricted");
    await selectWorkspace(page, "personal");
    await expect(page.locator("#view-title")).toHaveText("Release watch");
  });

  test("live updates arrive over SSE: stalled source turns to error, then recovers", async ({ page }) => {
    await openApp(page);
    const commits = column(page, "Commits");
    await page.locator("#lab-src").selectOption("git-commits");
    await labRow(page, "lab-src").getByRole("button", { name: "Stall" }).click();
    await expect(commits.locator(".column-sub .fresh")).toHaveText(/Error|Stale/, { timeout: 15_000 });
    await labRow(page, "lab-src").getByRole("button", { name: "Resume" }).click();
    await expect(commits.locator(".column-sub .fresh")).toHaveText(/Live/, { timeout: 15_000 });
  });

  test("keyboard: columns, items, help, inbox and views", async ({ page }) => {
    await openApp(page);
    await page.locator("body").press("c");
    const cols = page.locator("section.column");
    await expect(cols.nth(0)).toBeFocused();
    await page.keyboard.press("ArrowRight");
    await expect(cols.nth(1)).toBeFocused();
    await page.keyboard.press("j");
    await expect(cols.nth(1).locator(".column-body [data-key]").first()).toBeFocused();
    await page.keyboard.press("j");
    await expect(cols.nth(1).locator(".column-body [data-key]").nth(1)).toBeFocused();
    await page.keyboard.press("k");
    await expect(cols.nth(1).locator(".column-body [data-key]").first()).toBeFocused();
    await page.keyboard.press("?");
    await expect(page.locator("#help-dialog")).toBeVisible();
    await page.keyboard.press("Escape");
    await expect(page.locator("#help-dialog")).toBeHidden();
    await page.keyboard.press("i");
    await expect(page.getByRole("tab", { name: /^Inbox/ })).toBeFocused();
    await page.keyboard.press("ArrowRight");
    await expect(page.getByRole("tab", { name: "Grants" })).toBeFocused();
    await expect(page.locator("#panel-grants")).toBeVisible();
    await page.keyboard.press("ArrowLeft");
    await page.locator("body").press("/");
    await expect(page.locator("#prompt")).toBeFocused();
    await page.keyboard.press("Escape");
    await expect(page.locator("#prompt")).not.toBeFocused();
  });

  test("theme toggle persists only the theme preference", async ({ page }) => {
    await openApp(page);
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
    await page.getByRole("button", { name: "Switch to light theme" }).click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
    await page.reload();
    await expect(page.locator("#app")).toBeVisible();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "light");
    const keys = await page.evaluate(() => Object.keys(localStorage));
    expect(keys).toEqual(["cad-theme"]);
    await page.getByRole("button", { name: "Switch to dark theme" }).click();
    await expect(page.locator("html")).toHaveAttribute("data-theme", "dark");
  });

  test("operator column edits are revisioned and restorable", async ({ page }) => {
    await openApp(page);
    const commits = column(page, "Commits");
    await expect(commits).toHaveClass(/w-narrow/);
    const rev0 = Number((await page.locator("#view-meta").textContent()).match(/rev (\d+)/)[1]);
    await commits.getByRole("button", { name: "Column settings for Commits" }).click();
    await commits.getByLabel("Width").selectOption("wide");
    await expect(commits).toHaveClass(/w-wide/);
    await expect(page.locator("#view-meta")).toContainText(`rev ${rev0 + 1}`);
    await column(page, "Commits").getByRole("button", { name: "← Move" }).click();
    await expect(page.locator("#view-meta")).toContainText(`rev ${rev0 + 2}`);
    const titles = await page.locator("section.column .column-title").allTextContents();
    expect(titles.indexOf("Commits")).toBe(titles.indexOf("Social") - 1);

    await page.getByRole("button", { name: "History" }).click();
    const dlg = page.locator("#history-dialog");
    await expect(dlg).toBeVisible();
    await expect(dlg).toContainText("Move Commits left");
    await dlg.locator("li", { hasText: `rev ${rev0} ` }).getByRole("button", { name: "Restore" }).click();
    await expect(dlg).toBeHidden();
    await expect(page.locator("#view-meta")).toContainText(`rev ${rev0 + 3}`);
    await expect(column(page, "Commits")).toHaveClass(/w-narrow/);
    const after = await page.locator("section.column .column-title").allTextContents();
    expect(after.at(-1)).toBe("Commits");
  });

  test("duplicate and delete a view", async ({ page, guard }) => {
    guard.acceptDialogs.push(/^Delete “Release watch \(copy\)”/);
    await openApp(page);
    await page.getByRole("button", { name: "Duplicate" }).click();
    await expect(page.locator("#view-title")).toHaveText("Release watch (copy)");
    await expect(page.locator("#view-tabs button")).toHaveCount(2);
    await page.getByRole("button", { name: "Delete" }).click();
    await expect(page.locator("#view-tabs button")).toHaveCount(1);
    await expect(page.locator("#view-title")).toHaveText("Release watch");
    await expect(page.locator("#views .deleted")).toContainText("Release watch (copy)");
  });
});
