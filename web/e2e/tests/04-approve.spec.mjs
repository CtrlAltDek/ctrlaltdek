import { test, expect, openApp, ask, inboxCard, recent, labRow, effects } from "./helpers.mjs";

test.describe("PR approval requires trusted consent bound to the reviewed head", () => {
  test("agent proposes, operator allows once, simulated provider records the approval", async ({ page }) => {
    await openApp(page);
    const card = await ask(page, "Approve PR #7");
    await expect(card).toContainText("Proposed approving fixture-org/evaxis#7");
    await expect(card).toContainText("1 action proposed");
    await expect(page.locator("#inbox-count")).toHaveText("1");

    const c = inboxCard(page, "Approve pull request");
    await expect(c).toContainText("Waiting for you");
    await expect(c.locator(".badge-sim")).toHaveText("SIMULATED");
    await expect(c.locator(".facts")).toContainText("fixture-org/evaxis#7");
    await expect(c.locator(".facts")).toContainText("deksy-review-bot");
    await expect(c.locator(".facts")).toContainText("Proposed by");
    await expect(c.locator(".facts")).toContainText("agent:fake");
    await expect(c).toContainText("Required hooks: review-policy, secret-scan");
    await expect(c.locator(".data-uses")).toContainText("forge-prs/");
    await expect(c.locator(".digest")).toContainText("digest ");
    await expect(c.getByRole("button")).toHaveText(["Allow once", "Allow & save exact", "Deny"]);

    await c.getByRole("button", { name: "Allow once" }).click();
    await expect(c).toHaveCount(0);
    await expect(recent(page).first()).toContainText("Approve pull request");
    await expect(recent(page).first()).toContainText("Succeeded");
    await expect(recent(page).first()).toContainText("fixture-org/evaxis#7");
    await expect(recent(page).first()).toContainText("(simulated)");
    await expect(page.locator(".lab-effects")).toContainText("review.approve → fixture-org/evaxis#7@");
    await expect(page.locator("#inbox-count")).toHaveText("0");
  });

  test("a push after the proposal makes the request stale instead of approving new code", async ({ page }) => {
    await openApp(page);
    await ask(page, "Approve PR #7");
    const c = inboxCard(page, "Approve pull request");
    await expect(c).toContainText("Waiting for you");
    await page.locator("#lab-pr").selectOption("fixture-org/evaxis#7");
    await labRow(page, "lab-pr").getByRole("button", { name: "Push" }).click();
    await expect(page.locator("#toast")).toContainText("Simulated push: new head");
    await c.getByRole("button", { name: "Allow once" }).click();
    await expect(recent(page).first()).toContainText("Stale — target changed");
    expect(await effects(page, "review.approve → fixture-org/evaxis#7")).toHaveLength(1);
  });

  test("a required review hook blocks approval of a PR with failing checks", async ({ page }) => {
    await openApp(page);
    await ask(page, "Approve PR #42");
    const c = inboxCard(page, "Approve pull request");
    await c.getByRole("button", { name: "Allow once" }).click();
    await expect(c).toContainText("Blocked");
    await expect(c.locator(".reasons")).toContainText("A required hook did not pass");
    await expect(c.locator(".checks .fail")).toContainText("hook:review-policy");
    await c.getByRole("button", { name: "Cancel" }).click();
    await expect(c).toHaveCount(0);
    await expect(recent(page).first()).toContainText("Cancelled");
  });

  test("deny records the decision and nothing executes", async ({ page }) => {
    await openApp(page);
    const before = (await effects(page, "")).length;
    await ask(page, "Approve PR #7");
    const c = inboxCard(page, "Approve pull request");
    await c.getByRole("button", { name: "Deny" }).click();
    await expect(recent(page).first()).toContainText("Denied");
    expect(await effects(page, "")).toHaveLength(before);
    await page.getByRole("tab", { name: "History" }).click();
    await page.getByRole("button", { name: "Verify chain" }).click();
    await expect(page.locator("#panel-history")).toContainText("✓ Hash chain verified.");
    await expect(page.locator("#panel-history .audit-list")).toContainText("denied by operator");
  });
});
