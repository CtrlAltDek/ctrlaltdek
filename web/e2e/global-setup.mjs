import { request } from "@playwright/test";
import { readFile, writeFile, mkdir } from "node:fs/promises";
import { setTimeout as sleep } from "node:timers/promises";

// Pair once with the token the app wrote to the shared volume and save the session cookie.
export default async function globalSetup(config) {
  const base = config.projects[0].use.baseURL;
  const out = process.env.CAD_E2E_OUT || "./out";
  const tokenFile = process.env.CAD_TOKEN_FILE || "/shared/token";
  await mkdir(out, { recursive: true });
  let token = "";
  for (let i = 0; i < 100 && !token; i++) {
    token = (await readFile(tokenFile, "utf8").catch(() => "")).trim();
    if (!token) await sleep(200);
  }
  if (!token) throw new Error("pairing token not found at " + tokenFile);
  const ctx = await request.newContext({ baseURL: base });
  for (let i = 0; i < 50; i++) {
    const r = await ctx.get("/healthz").catch(() => null);
    if (r && r.ok()) break;
    await sleep(200);
  }
  const res = await ctx.post("/v1/session/pair", { data: { token }, headers: { Origin: base } });
  if (!res.ok()) throw new Error(`pairing failed: ${res.status()} ${await res.text()}`);
  await ctx.storageState({ path: `${out}/state.json` });
  // Record the seeded connection modes so each test can start from the same trusted state.
  const snap = await (await ctx.get("/v1/read/snapshot?workspace=personal")).json();
  const baseline = { connections: Object.fromEntries(snap.connections.map((c) => [c.id, c.mode])) };
  await writeFile(`${out}/baseline.json`, JSON.stringify(baseline));
  await ctx.dispose();
}
