import { test, expect, openApp, ask, inboxCard, recent, openTab, labSet, effects, revokeAll, apiCsrf } from "./helpers.mjs";

async function operatorPost(page, text) {
  const response = await page.request.post("/v1/publish/discord/message", {
    headers: { Origin: new URL(page.url()).origin, "X-CAD-CSRF": await apiCsrf(page) },
    data: { connectionId: "discord-fixture", channelId: "fx-releases", text },
  });
  expect(response.status()).toBe(202);
}

test.describe("publishing: exact text, audience, saved grants and revocation", () => {
  test("scoped grant covers repeats until revoked", async ({ page }) => {
    await openApp(page);
    const posts = () => effects(page, "message.publish → fx-releases").then((e) => e.length);
    const before = await posts();

    await operatorPost(page, "Operator release update");
    const c = inboxCard(page, "Post message to channel");
    await expect(c.locator(".warn-box")).toContainText("Irreversible");
    await expect(c.locator(".payload")).toContainText("Operator release update");
    await expect(c.locator(".facts")).toContainText("#releases");
    await expect(c.locator(".facts")).toContainText("1,248 people");
    await expect(c.locator(".facts")).toContainText("deksy-bot");
    await expect(c.getByRole("button")).toHaveText(["Allow once (irreversible)", "Allow & save exact", "Allow & save scoped", "Deny"]);
    await c.getByLabel("Maximum uses for a saved grant").selectOption("3");
    await c.getByLabel("Saved grant lifetime").selectOption("1h");
    await c.getByRole("button", { name: "Allow & save scoped" }).click();
    await expect(c).toHaveCount(0);
    await expect(recent(page).first()).toContainText("Succeeded");
    await expect.poll(posts).toBe(before + 1);

    await openTab(page, "Grants");
    const g = page.locator("#panel-grants .card", { hasText: "Scoped · discord.message.publish" }).first();
    await expect(g).toContainText("active");
    await expect(g).toContainText("1/3 uses");
    await expect(g).toContainText(/expires in (59m|1h 0m)/);

    await operatorPost(page, "Second operator release update");
    await expect.poll(posts).toBe(before + 2);
    await expect(g).toContainText("2/3 uses");
    await openTab(page, "Inbox");
    await expect(page.locator("#inbox-count")).toHaveText("0");
    await expect(recent(page).first()).toContainText("(saved grant)");

    await ask(page, "Draft a Discord release update");
    await expect(c.locator(".payload")).toContainText("Release update (fixture):");
    await expect(c.getByRole("button")).toHaveText(["Allow once (irreversible)", "Deny"]);
    await expect(c).toContainText("Saved grants do not apply");
    await c.getByRole("button", { name: "Deny" }).click();
    await expect(c).toHaveCount(0);
    await expect.poll(posts).toBe(before + 2);

    // Revoke, and the next request needs consent again.
    await openTab(page, "Grants");
    await g.getByRole("button", { name: "Revoke" }).click();
    await expect(g).toContainText("revoked");
    await operatorPost(page, "After revocation");
    await expect(page.locator("#inbox-count")).toHaveText("1");
    await openTab(page, "Inbox");
    const again = inboxCard(page, "Post message to channel");
    await again.getByRole("button", { name: "Deny" }).click();
    await expect(recent(page).first()).toContainText("Denied");
    await expect.poll(posts).toBe(before + 2);
  });

  test("organisation audience limit denies large channels before consent", async ({ page }) => {
    await openApp(page);
    await ask(page, "Announce the release in #announcements");
    await expect(page.locator("#inbox-count")).toHaveText("0");
    await expect(recent(page).first()).toContainText("Denied");
    await expect(recent(page).first()).toContainText("Audience of 25000 exceeds the organisation publish limit of 5000.");
  });

  test("a grown audience is not covered by an earlier saved grant", async ({ page }) => {
    await openApp(page);
    await operatorPost(page, "Before growth");
    const c = inboxCard(page, "Post message to channel");
    await c.getByLabel("Maximum uses for a saved grant").selectOption("5");
    await c.getByRole("button", { name: "Allow & save scoped" }).click();
    await expect(recent(page).first()).toContainText("Succeeded");

    await page.locator("#lab-aud").fill("2000");
    await labSet(page, "lab-chan", "fx-releases");
    await expect(page.locator("#toast")).toContainText("fx-releases now 2000 members");
    await operatorPost(page, "After growth");
    const grown = inboxCard(page, "Post message to channel");
    await expect(grown).toContainText("Waiting for you");
    await expect(grown.locator(".facts")).toContainText("2,000 people");
    await grown.getByRole("button", { name: "Deny" }).click();

    await page.locator("#lab-aud").fill("1248");
    await labSet(page, "lab-chan", "fx-releases");
    await openTab(page, "Grants");
    await revokeAll(page);
  });
});
