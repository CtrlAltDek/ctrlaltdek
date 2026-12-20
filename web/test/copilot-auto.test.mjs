import { test } from "node:test";
import assert from "node:assert/strict";
import * as C from "../static/assets/copilot-auto.js";

const view = { id: "board", title: "My board", revision: 4 };
const h = (tag, attrs, ...children) => ({ tag, attrs: attrs || {}, children: children.flat(Infinity) });
const elements = (node) => typeof node !== "object" || node === null ? [] : [node, ...node.children.flatMap(elements)];

test("availability is explicit and fails closed for errors or malformed responses", async () => {
  const calls = [];
  assert.deepEqual(await C.availability(async (...args) => {
    calls.push(args);
    return { available: true };
  }), { available: true });
  assert.deepEqual(calls, [["GET", "/v1/agent/copilot-auto"]]);
  assert.deepEqual(await C.availability(async () => ({ available: false, reason: "Disabled" })), { available: false, reason: "Disabled" });
  for (const api of [async () => { throw new Error("offline"); }, async () => ({ available: "true" }), async () => null]) {
    assert.deepEqual(await C.availability(api), { available: false, reason: "Availability could not be verified." });
  }
});

test("send requires availability, a selected valid revision and no in-flight request", () => {
  assert.equal(C.readiness(null, view, false).enabled, false);
  assert.match(C.readiness({ available: false, reason: "Disabled" }, view, false).message, /Disabled/);
  assert.match(C.readiness({ available: true }, null, false).message, /Select a view/);
  assert.equal(C.readiness({ available: true }, { ...view, revision: 0 }, false).enabled, false);
  assert.equal(C.readiness({ available: true }, view, true).enabled, false);
  assert.match(C.readiness({ available: true }, view, false).message, /My board.*revision 4/);
  assert.equal(C.readiness({ available: true }, view, false).enabled, true);
});

test("live request sends only selected-view context and never decides the returned proposal", async () => {
  const calls = [];
  const result = await C.send(async (...args) => {
    calls.push(args);
    return { message: "<script>untrusted</script>", proposal: { ID: "proposal" } };
  }, "Make a change", "personal", view);
  assert.deepEqual(calls, [["POST", "/v1/agent/copilot-auto", {
    prompt: "Make a change", workspace: "personal", viewId: "board", revision: 4,
  }]]);
  assert.deepEqual(result, { outcome: "received", message: "<script>untrusted</script>", hasProposal: true });
  let opened = false;
  const card = C.resultCard(h, result, view, () => { opened = true; });
  const all = elements(card);
  assert.equal(all.some((n) => n.tag === "script"), false);
  assert.ok(all.some((n) => n.children.includes("<script>untrusted</script>")));
  assert.match(JSON.stringify(card), /not been approved or applied/);
  const buttons = all.filter((n) => n.tag === "button");
  assert.equal(buttons.length, 1);
  assert.equal(buttons[0].children[0], "Review in Needs you");
  buttons[0].attrs.onclick();
  assert.equal(opened, true);
});

test("lost, failed and malformed responses remain unconfirmed without retry", async () => {
  for (const response of [new Error("lost"), null, {}, { message: "ok" }, { message: "ok", proposal: [] }]) {
    let calls = 0;
    const result = await C.send(async () => {
      calls++;
      if (response instanceof Error) throw response;
      return response;
    }, "Change", "personal", view);
    assert.equal(calls, 1);
    assert.equal(result.outcome, "unconfirmed");
    assert.match(result.message, /Do not retry automatically/);
    assert.equal(elements(C.resultCard(h, result, view, () => {})).find((n) => n.tag === "button").children[0], "Check Needs you");
  }
  let calls = 0;
  assert.equal((await C.send(async () => { calls++; }, "Change", "personal", null)).outcome, "unconfirmed");
  assert.equal(calls, 0);
});

test("a response without a proposal does not claim a pending change", async () => {
  const result = await C.send(async () => ({ message: "No change", proposal: null }), "Explain", "personal", view);
  assert.deepEqual(result, { outcome: "received", message: "No change", hasProposal: false });
  assert.equal(elements(C.resultCard(h, result, view, () => {})).some((n) => n.tag === "button"), false);
});
