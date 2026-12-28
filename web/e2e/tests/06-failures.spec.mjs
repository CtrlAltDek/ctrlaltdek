import { test, expect, openApp, ask, inboxCard, recent, labSet, effects, apiCsrf } from "./helpers.mjs";

const posts = (page) => effects(page, "message.publish → fx-releases").then((e) => e.length);

test.describe("failure modes fail closed and are explained", () => {
  test("missing credential blocks execution; recheck succeeds once restored", async ({ page }) => {
    await openApp(page);
    await labSet(page, "lab-vault", "missing");
    await expect(page.locator("#vault-line .warn")).toContainText("Provider credential custody: fixture-simulated · missing (simulated)");
    const before = await posts(page);
    await ask(page, "Draft a Discord release update");
    const c = inboxCard(page, "Post message to channel");
    await c.getByRole("button", { name: "Allow once (irreversible)" }).click();
    await expect(c).toContainText("Blocked");
    await expect(c.locator(".reasons")).toContainText("Credential unavailable from fixture-simulated (missing); failing closed.");
    await expect(c.locator(".checks .fail")).toContainText("credential");
    expect(await posts(page)).toBe(before);

    await labSet(page, "lab-vault", "available");
    await c.getByRole("button", { name: "Recheck now" }).click();
    await expect(c).toHaveCount(0);
    await expect(recent(page).first()).toContainText("Succeeded");
    await expect.poll(() => posts(page)).toBe(before + 1);
  });

  for (const mode of ["deny", "timeout", "unavailable"]) {
    test(`required hook ${mode} blocks publishing`, async ({ page }) => {
      await openApp(page);
      await labSet(page, "lab-hook-secret-scan", mode, null);
      const before = await posts(page);
      await ask(page, "Draft a Discord release update");
      const c = inboxCard(page, "Post message to channel");
      await c.getByRole("button", { name: "Allow once (irreversible)" }).click();
      await expect(c).toContainText("Blocked");
      await expect(c.locator(".checks .fail")).toContainText("hook:secret-scan");
      await expect(c.locator(".checks .fail")).toContainText(mode);
      expect(await posts(page)).toBe(before);
      await labSet(page, "lab-hook-secret-scan", "pass", null);
      await c.getByRole("button", { name: "Cancel" }).click();
      await expect(recent(page).first()).toContainText("Cancelled");
    });
  }

  test("ambiguous provider outcome is reported as unknown and never retried", async ({ page }) => {
    await openApp(page);
    await labSet(page, "lab-out", "ambiguous");
    await ask(page, "Draft a Discord release update");
    const c = inboxCard(page, "Post message to channel");
    await c.getByRole("button", { name: "Allow once (irreversible)" }).click();
    await expect(c).toHaveCount(0);
    const r = recent(page).first();
    await expect(r).toContainText("Outcome unknown — not retried");
    await expect(r.getByRole("button")).toHaveCount(0);
    await expect(page.locator("#panel-inbox").getByRole("button", { name: "Recheck now" })).toHaveCount(0);
  });

  test("provider failure is reported as failed", async ({ page }) => {
    await openApp(page);
    await labSet(page, "lab-out", "fail");
    await ask(page, "Draft a Discord release update");
    await inboxCard(page, "Post message to channel").getByRole("button", { name: "Allow once (irreversible)" }).click();
    await expect(recent(page).first()).toContainText("Failed");
  });

  test("write-only Discord exposes only supported modes and disabled cannot publish", async ({ page, baseURL }) => {
    await openApp(page);
    const conn = page.locator("#panel-connections .card", { hasText: "Discord (fixture)" });
    await page.getByRole("tab", { name: "Connections" }).click();
    const capability = conn.getByLabel("Capability");
    await expect(capability.locator("option")).toHaveText(["disabled", "write-only"]);
    await expect(capability).toHaveValue("write-only");

    // A direct authenticated request cannot expand the registered capabilities.
    const rejected = await page.request.post("/v1/admin/connections/discord-fixture/mode", {
      data: { mode: "read-only" },
      headers: { Origin: baseURL, "X-CAD-CSRF": await apiCsrf(page) },
    });
    expect(rejected.status()).toBe(422);
    const snapshot = await (await page.request.get("/v1/read/snapshot?workspace=personal")).json();
    expect(snapshot.connections.find((c) => c.id === "discord-fixture").mode).toBe("write-only");

    const before = await posts(page);
    await capability.selectOption("disabled");
    await expect(page.locator("#toast")).toContainText("Discord (fixture): disabled");
    await ask(page, "Draft a Discord release update");
    await page.getByRole("tab", { name: /^Inbox/ }).click();
    await expect(page.locator("#inbox-count")).toHaveText("0");
    await expect(recent(page).first()).toContainText("Denied");
    await expect(recent(page).first()).toContainText("Connection Discord (fixture) is disabled.");
    expect(await posts(page)).toBe(before);

    await page.getByRole("tab", { name: "Connections" }).click();
    await capability.selectOption("write-only");
    await expect(page.locator("#toast")).toContainText("Discord (fixture): write-only");
  });

  test("read-only GitHub cannot approve a pull request", async ({ page }) => {
    await openApp(page);
    const conn = page.locator("#panel-connections .card", { hasText: "GitHub (fixture)" });
    const capability = conn.getByLabel("Capability");
    const before = (await effects(page, "review.approve")).length;
    await page.getByRole("tab", { name: "Connections" }).click();
    await capability.selectOption("read-only");
    await expect(page.locator("#toast")).toContainText("GitHub (fixture): read-only");
    await ask(page, "Approve PR #7");
    await page.getByRole("tab", { name: /^Inbox/ }).click();
    await expect(page.locator("#inbox-count")).toHaveText("0");
    await expect(recent(page).first()).toContainText("Denied");
    await expect(recent(page).first()).toContainText("Connection GitHub (fixture) is read-only; it cannot perform write operations.");
    expect(await effects(page, "review.approve")).toHaveLength(before);

    await page.getByRole("tab", { name: "Connections" }).click();
    await capability.selectOption("read-write");
    await expect(page.locator("#toast")).toContainText("GitHub (fixture): read-write");
  });
});
