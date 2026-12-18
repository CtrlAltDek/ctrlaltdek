import { test, expect, STATE } from "./helpers.mjs";

test.describe("pairing", () => {
  test.use({ storageState: { cookies: [], origins: [] } });

  test("unpaired browsers must pair with a valid single-use token", async ({ page, guard, playwright, baseURL }) => {
    guard.allowConsole.push(/status of 401/);
    await page.goto("/");
    await expect(page.getByRole("heading", { name: "Pair this browser" })).toBeVisible();
    await expect(page.locator("#app")).toBeHidden();

    await page.getByLabel("Pairing code").fill("0".repeat(64));
    await page.getByRole("button", { name: "Pair" }).click();
    await expect(page.locator("#pair-error")).toContainText("invalid or expired pairing token");

    // An already-paired operator issues a fresh token for this browser.
    const api = await playwright.request.newContext({ baseURL, storageState: STATE });
    const csrf = (await (await api.get("/v1/session")).json()).csrf;
    const issued = await api.post("/v1/admin/pairing", { data: {}, headers: { Origin: baseURL, "X-CAD-CSRF": csrf } });
    expect(issued.ok()).toBeTruthy();
    const { token } = await issued.json();
    await api.dispose();

    await page.goto("/#pair=" + token);
    await expect(page.locator("#app")).toBeVisible();
    await expect(page.locator("#mode-badge")).toHaveText("FIXTURE");
    expect(new URL(page.url()).hash, "pairing token is removed from the URL").toBe("");

    // The token is single use.
    const other = await page.context().browser().newContext();
    const p2 = await other.newPage();
    await p2.goto(baseURL + "/#pair=" + token);
    await expect(p2.locator("#pair-error")).toContainText("invalid or expired");
    await other.close();
  });

  test("mutating API calls need the session, CSRF token and same origin", async ({ playwright, baseURL }) => {
    const api = await playwright.request.newContext({ baseURL, storageState: STATE });
    const csrf = (await (await api.get("/v1/session")).json()).csrf;
    const body = { data: { mode: "disabled" } };
    const path = "/v1/admin/connections/gh-fixture/mode";
    expect((await api.post(path, { ...body, headers: { Origin: baseURL } })).status()).toBe(403);
    expect((await api.post(path, { ...body, headers: { Origin: "https://evil.example", "X-CAD-CSRF": csrf } })).status()).toBe(403);
    expect((await api.post(path, { ...body, headers: { Origin: baseURL, "X-CAD-CSRF": csrf, "Sec-Fetch-Site": "cross-site" } })).status()).toBe(403);
    expect((await api.get("/v1/read/snapshot", { headers: { Host: "attacker.example:7317" } })).status()).toBe(421);
    await api.dispose();
    const anon = await playwright.request.newContext({ baseURL });
    expect((await anon.get("/v1/read/snapshot")).status()).toBe(401);
    await anon.dispose();
  });
});
