import AxeBuilder from "@axe-core/playwright";
import { test, expect, openApp, ask, inboxCard } from "./helpers.mjs";

const TAGS = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"];

async function axe(page, label) {
  const res = await new AxeBuilder({ page }).withTags(TAGS).analyze();
  const summary = res.violations.map((v) => `${v.id} (${v.impact}): ${v.nodes.length} node(s) e.g. ${v.nodes[0].target.join(" ")} — ${v.nodes[0].failureSummary}`);
  expect(summary, `axe violations (${label})`).toEqual([]);
}

test.describe("accessibility", () => {
  test("no WCAG 2.2 AA violations detected by axe in dark and light themes, with a consent card open", async ({ page }) => {
    await openApp(page);
    await ask(page, "Draft a Discord release update");
    await expect(inboxCard(page, "Post message to channel")).toBeVisible();
    await axe(page, "dark");
    await page.getByRole("button", { name: "Switch to light theme" }).click();
    await axe(page, "light");
    await page.getByRole("button", { name: "Switch to dark theme" }).click();
    await inboxCard(page, "Post message to channel").getByRole("button", { name: "Deny" }).click();
  });

  test("pairing screen has no axe violations", async ({ browser, baseURL }) => {
    const ctx = await browser.newContext({ storageState: { cookies: [], origins: [] } });
    const page = await ctx.newPage();
    page.on("console", () => {});
    await page.goto(baseURL + "/");
    await expect(page.getByRole("heading", { name: "Pair this browser" })).toBeVisible();
    await axe(page, "pairing");
    await ctx.close();
  });
});

test.describe("mobile @mobile", () => {
  test("pane tabs switch between agent, columns and the trusted inbox @mobile", async ({ page }) => {
    await openApp(page);
    const tabs = page.getByRole("navigation", { name: "Panes" });
    await expect(tabs).toBeVisible();
    await expect(page.locator("#board")).toBeVisible();
    await expect(page.locator("#trusted")).toBeHidden();
    const vw = page.viewportSize().width;
    const box = await page.locator("section.column").first().boundingBox();
    expect(box.width).toBeGreaterThan(vw * 0.8);
    expect(box.width).toBeLessThanOrEqual(vw);
    await tabs.getByRole("button", { name: /Needs you/ }).click();
    await expect(page.locator("#trusted")).toBeVisible();
    await expect(page.locator("#board")).toBeHidden();
    await tabs.getByRole("button", { name: "Agent" }).click();
    await expect(page.locator("#prompt")).toBeVisible();
    await tabs.getByRole("button", { name: "Columns" }).click();
    await expect(page.locator("#board")).toBeVisible();
    const overflow = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    expect(overflow).toBeLessThanOrEqual(0);
  });
});
