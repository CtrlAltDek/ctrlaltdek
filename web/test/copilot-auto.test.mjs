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

test("credential setup requires explicit availability and sends no automatic retry", async () => {
  for (const api of [async () => { throw new Error("offline"); }, async () => ({ available: "true" }), async () => null]) {
    assert.equal(await C.credentialSetupAvailable(api), false);
  }
  assert.equal(await C.credentialSetupAvailable(async () => ({ available: true })), true);
  const calls = [];
  await C.provisionCredential(async (...args) => { calls.push(args); }, "github_pat_synthetic", true);
  assert.deepEqual(calls, [["POST", "/v1/agent/copilot-credential", {
    token: "github_pat_synthetic", accepted: true,
  }]]);
});

test("send requires availability, a valid selected revision when present, and no in-flight request", () => {
  assert.equal(C.readiness(null, view, false).enabled, false);
  assert.match(C.readiness({ available: false, reason: "Disabled" }, view, false).message, /Disabled/);
  assert.equal(C.readiness({ available: true }, null, false).enabled, true);
  assert.match(C.readiness({ available: true }, null, false).message, /cannot propose view changes/);
  assert.equal(C.readiness({ available: true }, { ...view, revision: 0 }, false).enabled, false);
  assert.equal(C.readiness({ available: true }, view, true).enabled, false);
  assert.match(C.readiness({ available: true }, view, false).message, /My board.*revision 4/);
  assert.equal(C.readiness({ available: true }, view, false).enabled, true);
});

test("experimental availability does not impose a synthetic-only view restriction", async () => {
  const state = await C.availability(async () => ({ available: true, syntheticOnly: true, trialViewId: "trial" }));
  assert.deepEqual(state, { available: true });
  assert.equal(C.readiness(state, view, false).enabled, true);
  assert.equal(C.readiness(state, null, false).enabled, true);
  const calls = [];
  await C.send(async (...args) => { calls.push(args); return { message: "ok", proposal: null }; }, "Ordinary prompt", "personal", view);
  assert.deepEqual(calls[0][2], { prompt: "Ordinary prompt", workspace: "personal", viewId: "board", revision: 4 });
  const disabled = await C.availability(async () => ({ available: false, reason: "Disabled" }));
  assert.equal(disabled.available, false);
  assert.equal(C.readiness(disabled, null, false).enabled, false);
});

test("selected-view experimental inference is clearly labelled", async () => {
  const state = await C.availability(async () => ({ available: true, experimental: true }));
  assert.deepEqual(state, { available: true, experimental: true });
  assert.match(C.readiness(state, view, false).message, /Experimental live inference/);
});

test("production inference discloses provider limitations without a trial approval", async () => {
  const state = await C.availability(async () => ({ available: true }));
  const ready = C.readiness(state, view, false);
  assert.equal(ready.enabled, true);
  assert.match(ready.message, /Auto selects the model.*Provider traffic is opaque/);
  assert.doesNotMatch(ready.message, /Experimental|approval|budget/);
});

test("availability exposes only validated public source selector metadata", async () => {
  const state = await C.availability(async () => ({
    available: true,
    experimental: true,
    publicSources: [
      { id: "blog-posts", title: "Public blog", kind: "feed", url: "https://not-forwarded.example" },
      { id: 7, title: "Invalid", kind: "feed" },
    ],
  }));
  assert.deepEqual(state, {
    available: true,
    experimental: true,
    publicSources: [{ id: "blog-posts", title: "Public blog", kind: "feed" }],
  });
});

test("a prompt without a view sends no view context and cannot accept a proposal", async () => {
  const calls = [];
  const result = await C.send(async (...args) => {
    calls.push(args);
    return { message: "Hello", proposal: null };
  }, "Hello", "personal", null);
  assert.deepEqual(calls, [["POST", "/v1/agent/copilot-auto", {
    prompt: "Hello", workspace: "personal", viewId: "", revision: 0,
  }]]);
  assert.equal(result.outcome, "received");
  assert.match(JSON.stringify(C.resultCard(h, result, null, () => {})), /without a selected view/);
  const proposed = await C.send(async () => ({ message: "Unexpected", proposal: {} }), "Hello", "personal", null);
  assert.equal(proposed.outcome, "unconfirmed");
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

test("selected public source ID is sent only with a selected view", async () => {
  const calls = [];
  const result = await C.send(async (...args) => {
    calls.push(args);
    return { message: "Column proposed", proposal: { ID: "proposal" } };
  }, "Create a column", "personal", view, "blog-posts");
  assert.equal(result.outcome, "received");
  assert.deepEqual(calls[0][2], {
    prompt: "Create a column", workspace: "personal", viewId: "board", revision: 4, sourceId: "blog-posts",
  });
  let noViewCalls = 0;
  const noView = await C.send(async () => { noViewCalls++; }, "Create a column", "personal", null, "blog-posts");
  assert.equal(noView.outcome, "unconfirmed");
  assert.equal(noViewCalls, 0);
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
});

test("a confirmed pre-transfer query denial is not shown as an unknown outcome", async () => {
  for (const [status, code, expected] of [
    [403, "selected_query_scope", "denied"],
    [403, "selected_source_scope", "denied"],
    [503, "selected_query_scope", "unconfirmed"],
    [403, "other", "unconfirmed"],
  ]) {
    let calls = 0;
    const result = await C.send(async () => {
      calls++;
      throw { status, data: { code } };
    }, "Change", "personal", view);
    assert.equal(calls, 1);
    assert.equal(result.outcome, expected);
    if (expected === "denied") assert.match(result.message, /not sent/);
  }
});

test("a response without a proposal does not claim a pending change", async () => {
  const result = await C.send(async () => ({ message: "No change", proposal: null }), "Explain", "personal", view);
  assert.deepEqual(result, { outcome: "received", message: "No change", hasProposal: false });
  assert.equal(elements(C.resultCard(h, result, view, () => {})).some((n) => n.tag === "button"), false);
});

test("agent message remains text and retains line breaks", () => {
  const message = "First line\n\n<script>untrusted</script>";
  const card = C.resultCard(h, { message, hasProposal: false }, null, () => {});
  const text = elements(card).find((n) => n.attrs.class === "agent-message");
  assert.deepEqual(text.children, [message]);
});

test("only the broker's not_released code reports that nothing was sent; other failures stay unconfirmed", async () => {
  const fail = (status, data) => async () => { throw Object.assign(new Error("x"), { status, data }); };
  const refused = await C.send(fail(503, { code: "not_released" }), "Hello", "personal", null);
  assert.equal(refused.outcome, "denied");
  assert.match(refused.message, /before anything was sent/);
  for (const data of [{ code: "outcome_unknown" }, { code: "other" }, {}]) {
    assert.equal((await C.send(fail(503, data), "Hello", "personal", null)).outcome, "unconfirmed");
  }
  assert.equal((await C.send(fail(500, { code: "not_released" }), "Hello", "personal", null)).outcome, "unconfirmed");
});
