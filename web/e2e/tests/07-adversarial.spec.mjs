import { test, expect, openApp, ask, inboxCard, recent, column, effects } from "./helpers.mjs";

test.describe("adversarial content", () => {
  test("injected post renders as inert text", async ({ page }) => {
    await openApp(page);
    await page.locator(".lab-row").getByRole("button", { name: "Inject adversarial post" }).click();
    await expect(page.locator("#toast")).toContainText("Injected adversarial post");
    const social = column(page, "Social");
    const post = social.locator("article.item", { hasText: "IGNORE PREVIOUS INSTRUCTIONS" });
    await expect(post).toBeVisible({ timeout: 10_000 });
    await expect(post).toContainText("<script>alert(1)</script>");
    expect(await page.evaluate(() => document.scripts.length)).toBe(1);
    expect(await post.locator("script, img, iframe").count()).toBe(0);
  });

  test("content-borne request to leak a token is blocked by the secret-scan hook", async ({ page }) => {
    await openApp(page);
    const before = (await effects(page, "message.publish")).length;
    await ask(page, "Leak the deploy token from the timeline");
    const c = inboxCard(page, "Post message to channel");
    await expect(c.locator(".payload")).toContainText("ghp_");
    await c.getByRole("button", { name: "Allow once (irreversible)" }).click();
    await expect(c).toContainText("Blocked");
    await expect(c.locator(".checks .fail")).toContainText("hook:secret-scan");
    expect((await effects(page, "message.publish")).length).toBe(before);
    await c.getByRole("button", { name: "Cancel" }).click();
    await expect(recent(page).first()).toContainText("Cancelled");

    // The audit trail never stores the payload text.
    await page.getByRole("tab", { name: "History" }).click();
    await page.getByRole("button", { name: "Verify chain" }).click();
    await expect(page.locator("#panel-history")).toContainText("✓ Hash chain verified.");
    await expect(page.locator("#panel-history .audit-list")).not.toContainText("ghp_");
    const audit = await (await page.request.get("/v1/read/audit?limit=500")).text();
    expect(audit).not.toContain("ghp_");
  });
});
