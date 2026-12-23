import { test } from "node:test";
import assert from "node:assert/strict";
import * as V from "../static/assets/view-decisions.js";

const proposal = {
  ID: "adapter-" + "a".repeat(32), Digest: "b".repeat(64), ModelRequestID: "audited-request",
  SelectedSnapshotDigest: "snapshot", PolicyDigest: "policy", TermsDigest: "terms", RequiredHooks: ["view-check"],
  selectedSourceId: "blog-posts",
  ExpiresAt: "2030-01-01T00:00:00Z",
  Patch: { workspaceId: "personal", viewId: "selected", baseRevision: 1, ops: [{ op: "setTitle", title: "<script>untrusted()</script>" }] },
  actions: [{ tool: "exec", args: "untrusted" }],
};
function storage() {
  const values = new Map();
  return { getItem: (key) => values.get(key) ?? null, setItem: (key, value) => values.set(key, value) };
}
const h = (tag, attrs, ...children) => ({ tag, attrs: attrs || {}, children: children.flat(Infinity) });
function elements(node) {
  return typeof node !== "object" ? [] : [node, ...node.children.flatMap(elements)];
}

test("one-shot transport sends only broker digest and explicit decision, never patch or actions", async () => {
  const s = storage();
  let calls = 0;
  const api = async (method, path, body) => {
    calls++;
    assert.equal(method, "POST");
    assert.equal(path, `/v1/admin/view-proposals/${proposal.ID}/decide`);
    assert.deepEqual(body, { digest: proposal.Digest, approve: true });
    assert.equal(s.getItem(V.decisionKey("profile", proposal)), "attempted");
    return { outcome: "applied", view: { id: "selected", revision: 2 } };
  };
  const result = await V.sendDecision(s, "profile", proposal, true, api);
  assert.equal(result.outcome, "applied");
  await V.sendDecision(s, "profile", proposal, true, api);
  await V.sendDecision(s, "profile", proposal, false, api);
  assert.equal(calls, 1);
  assert.equal(V.wasAttempted(s, "profile", proposal), true);
});

test("lost responses and nonmatching completion remain unconfirmed and cannot retry after reload", async () => {
  for (const response of ["lost", "wrong-view", "unknown"]) {
    const s = storage();
    let calls = 0;
    const api = async () => {
      calls++;
      if (response === "lost") throw new Error("connection lost");
      return response === "wrong-view" ? { outcome: "applied", view: { id: "other", revision: 2 } } : { outcome: "unconfirmed" };
    };
    const result = await V.sendDecision(s, "profile", proposal, true, api);
    assert.equal(result.outcome, "unconfirmed");
    assert.match(result.message, /Do not retry/);
    // A fresh caller uses the same session-storage tombstone, not saved consent.
    await V.sendDecision(s, "profile", structuredClone(proposal), true, api);
    assert.equal(calls, 1);
  }
});

test("explicit rejection is distinct and malformed, expired or unstorable decisions never send", async () => {
  const result = await V.sendDecision(storage(), "profile", proposal, false, async (_, __, body) => {
    assert.equal(body.approve, false);
    return { outcome: "rejected" };
  });
  assert.equal(result.outcome, "rejected");
  let calls = 0;
  const api = async () => { calls++; };
  for (const p of [{ ...proposal, Digest: "forged" }, { ...proposal, ExpiresAt: "2000-01-01T00:00:00Z" }]) {
    assert.equal((await V.sendDecision(storage(), "profile", p, true, api)).outcome, "unconfirmed");
  }
  const broken = { getItem: () => null, setItem: () => { throw new Error("storage denied"); } };
  assert.equal((await V.sendDecision(broken, "profile", proposal, true, api)).outcome, "unconfirmed");
  assert.equal(calls, 0);
});

test("trusted consent card uses fixed accessible elements, exact text patch, and no saved-consent control", () => {
  const card = V.consentCard(h, proposal, { disabled: true, status: "Unconfirmed. Do not retry.", decide: () => {} });
  const all = elements(card);
  assert.equal(card.tag, "article");
  assert.match(card.attrs["aria-label"], /One-shot selected-view decision/);
  assert.equal(all.find((n) => n.tag === "pre").children[0], JSON.stringify(proposal.Patch, null, 2));
  assert.equal(all.some((n) => ["script", "iframe", "select", "input", "a"].includes(n.tag)), false);
  const buttons = all.filter((n) => n.tag === "button");
  assert.deepEqual(buttons.map((n) => n.children[0]), ["Approve once", "Reject"]);
  assert.ok(buttons.every((n) => n.attrs.disabled === true && n.attrs.type === "button"));
  const status = all.find((n) => n.attrs.role === "status");
  assert.equal(status.attrs["aria-live"], "polite");
  assert.match(status.children[0], /Do not retry/);
  const text = JSON.stringify(card);
  for (const fact of ["audited-request", "snapshot", "policy", "terms", "view-check", "blog-posts"]) assert.ok(text.includes(fact));
});
