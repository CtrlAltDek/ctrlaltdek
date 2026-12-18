import { test as base, expect } from "@playwright/test";
import { readFile } from "node:fs/promises";

export { expect };
export const OUT = process.env.CAD_E2E_OUT || "./out";
export const STATE = `${OUT}/state.json`;

// Every test gets a guard that fails on off-origin requests, uncaught errors,
// CSP violations, console errors and unexpected dialogs.
export const test = base.extend({
  guard: [
    async ({ page, baseURL }, use) => {
      const origin = new URL(baseURL).origin;
      const g = { offOrigin: [], pageErrors: [], consoleErrors: [], dialogs: [], allowConsole: [], acceptDialogs: [] };
      await page.route("**/*", (route) => {
        const u = route.request().url();
        if (!u.startsWith("data:") && new URL(u).origin !== origin) {
          g.offOrigin.push(u);
          return route.abort("blockedbyclient");
        }
        return route.continue();
      });
      page.on("pageerror", (e) => g.pageErrors.push(String(e)));
      page.on("console", (m) => {
        if (m.type() === "error") g.consoleErrors.push(m.text());
      });
      page.on("dialog", async (d) => {
        if (g.acceptDialogs.some((re) => re.test(d.message()))) return d.accept();
        g.dialogs.push(`${d.type()}: ${d.message()}`);
        return d.dismiss();
      });
      await page.addInitScript(() => {
        window.__csp = [];
        document.addEventListener("securitypolicyviolation", (e) => window.__csp.push(`${e.violatedDirective} ${e.blockedURI}`));
      });
      await use(g);
      const csp = await page.evaluate(() => window.__csp || []).catch(() => []);
      expect(g.offOrigin, "requests to other origins").toEqual([]);
      expect(g.pageErrors, "uncaught page errors").toEqual([]);
      expect(csp, "CSP violations").toEqual([]);
      expect(g.consoleErrors.filter((t) => !g.allowConsole.some((re) => re.test(t))), "console errors").toEqual([]);
      expect(g.dialogs, "unexpected dialogs").toEqual([]);
    },
    { auto: true },
  ],
  // Every test starts from the same trusted state: no open consent requests or saved grants,
  // hooks passing, the simulated vault available and the seeded audiences and connection modes.
  reset: [
    async ({ playwright, baseURL }, use) => {
      const api = await playwright.request.newContext({ baseURL, storageState: STATE });
      await resetBroker(api, baseURL);
      await api.dispose();
      await use();
    },
    { auto: true },
  ],
});

// Only channels the tests change; the audience control also sets visibility to "guild members",
// which matches the seeded #releases channel.
const DEFAULT_AUDIENCES = { "fx-releases": 1248 };

export async function resetBroker(api, baseURL) {
  const baseline = JSON.parse(await readFile(`${OUT}/baseline.json`, "utf8"));
  const session = await api.get("/v1/session");
  expect(session.ok(), "reset needs the paired session").toBeTruthy();
  const headers = { Origin: baseURL, "X-CAD-CSRF": (await session.json()).csrf };
  const post = async (path, data) => {
    const r = await api.post(path, { data, headers });
    expect(r.ok(), `${path}: ${r.status()} ${await r.text()}`).toBeTruthy();
  };
  const snap = await (await api.get("/v1/read/snapshot?workspace=personal")).json();
  for (const a of snap.actions || []) {
    if (a.state === "pending") await post(`/v1/admin/actions/${a.id}/decide`, { choice: "deny", effectiveDigest: a.effective.digest });
    else if (a.state === "blocked") await post(`/v1/admin/actions/${a.id}/cancel`, {});
  }
  for (const g of snap.grants || []) if (!g.revoked) await post(`/v1/admin/grants/${g.id}/revoke`, {});
  for (const c of snap.connections || []) {
    const want = baseline.connections[c.id];
    if (want && c.mode !== want) await post(`/v1/admin/connections/${c.id}/mode`, { mode: want });
  }
  for (const [id, mode] of Object.entries(snap.fixture.hookModes || {})) {
    if (mode !== "pass") await post("/v1/fixture/control", { control: "hook-mode", hookId: id, mode: "pass" });
  }
  if (snap.fixture.vault !== "available") await post("/v1/fixture/control", { control: "vault", state: "available" });
  await post("/v1/fixture/control", { control: "outcome", outcome: "" });
  for (const [channelId, audience] of Object.entries(DEFAULT_AUDIENCES)) await post("/v1/fixture/control", { control: "audience", channelId, audience });
}

export async function openApp(page) {
  await page.goto("/");
  await expect(page.locator("#app")).toBeVisible();
  await expect(page.locator("#live")).toContainText("Live");
  await expect(page.locator(".column").first()).toBeVisible();
}

export async function selectWorkspace(page, ws) {
  await page.locator("#workspace").selectOption(ws);
  await expect(page.locator("#workspace")).toHaveValue(ws);
  await expect(page.locator(".column").first()).toBeVisible();
}

// Identical prompts produce identical (deterministic) agent cards, so wait for the request itself.
export async function ask(page, prompt) {
  const card = page.locator(".agent-card");
  await page.locator("#prompt").fill(prompt);
  const done = page.waitForResponse((r) => r.url().endsWith("/v1/inference/agent") && r.request().method() === "POST");
  await page.locator("#prompt-send").click();
  await done;
  await expect(page.locator("#prompt-send")).toHaveText("Send");
  await expect(card).toBeVisible();
  return card;
}

export function column(page, title) {
  return page.locator("section.column", { has: page.getByRole("heading", { name: title, exact: true }) });
}

export function labRow(page, controlId) {
  return page.locator(".lab-row", { has: page.locator("#" + controlId) });
}

// Lab controls apply either on a button press or, for hook modes, on change (button = null).
export async function labSet(page, controlId, value, button = "Set") {
  await page.locator("#" + controlId).selectOption(value);
  if (button) await labRow(page, controlId).getByRole("button", { name: button, exact: true }).click();
  await expect(page.locator("#toast")).toHaveClass(/show/);
}

export function inboxCard(page, title) {
  return page.locator("#panel-inbox article.consent", { hasText: title });
}

export async function openTab(page, name) {
  await page.getByRole("tab", { name: new RegExp("^" + name) }).click();
  await expect(page.getByRole("tab", { name: new RegExp("^" + name) })).toHaveAttribute("aria-selected", "true");
}

export function recent(page) {
  return page.locator("#panel-inbox .closed-list li");
}

export async function apiCsrf(page) {
  const r = await page.request.get("/v1/session");
  return (await r.json()).csrf;
}

// Simulated provider effects, read from the trusted snapshot (the lab list shows only the latest few).
export async function effects(page, match) {
  const r = await page.request.get("/v1/read/snapshot?workspace=personal");
  const s = await r.json();
  return (s.fixture.effects || []).filter((e) => `${e.kind} → ${e.target}`.includes(match));
}

export async function revokeAll(page) {
  const btns = page.locator("#panel-grants").getByRole("button", { name: "Revoke" });
  while ((await btns.count()) > 0) {
    const n = await btns.count();
    await btns.first().click();
    await expect(btns).toHaveCount(n - 1);
  }
}
