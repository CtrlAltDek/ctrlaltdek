import { test } from "node:test";
import assert from "node:assert/strict";
import * as R from "../static/assets/render.js";

const NOW = Date.parse("2026-12-18T12:00:00Z");
const ago = (s) => new Date(NOW - s * 1000).toISOString();

const items = [
  { id: "a", sourceId: "s1", kind: "check", title: "unit tests", status: "failing", severity: "high", updatedAt: ago(60) },
  { id: "b", sourceId: "s1", kind: "check", title: "lint", status: "passing", severity: "info", updatedAt: ago(30) },
  { id: "c", sourceId: "s2", kind: "pr", title: "Fix release", status: "open", author: "deksy", updatedAt: ago(3 * 86400) },
  { id: "d", sourceId: "s2", kind: "advisory", title: "CVE in parser", severity: "critical", updatedAt: ago(7200) },
];
const bySource = { s1: items.slice(0, 2), s2: items.slice(2) };

test("columnItems merges only the column's sources and sorts newest first", () => {
  const out = R.columnItems({ sourceIds: ["s1"], query: {} }, bySource, NOW);
  assert.deepEqual(out.map((i) => i.id), ["b", "a"]);
  const all = R.columnItems({ sourceIds: ["s1", "s2", "missing"], query: {} }, bySource, NOW);
  assert.deepEqual(all.map((i) => i.id), ["b", "a", "d", "c"]);
});

test("applyQuery filters kinds, status, severity, text and since", () => {
  assert.deepEqual(R.applyQuery(items, { kinds: ["check"], status: ["failing"] }, NOW).map((i) => i.id), ["a"]);
  assert.deepEqual(R.applyQuery(items, { severity: ["critical", "high"] }, NOW).map((i) => i.id), ["a", "d"]);
  assert.deepEqual(R.applyQuery(items, { text: "DEKSY" }, NOW).map((i) => i.id), ["c"]);
  assert.deepEqual(R.applyQuery(items, { since: "1h" }, NOW).map((i) => i.id), ["b", "a"]);
  assert.deepEqual(R.applyQuery(items, { since: "24h", sort: "oldest" }, NOW).map((i) => i.id), ["d", "a", "b"]);
});

test("applyQuery severity sort and limit", () => {
  assert.deepEqual(R.applyQuery(items, { sort: "severity", limit: 2 }, NOW).map((i) => i.id), ["d", "a"]);
  const many = Array.from({ length: 80 }, (_, i) => ({ id: "x" + i, sourceId: "s", updatedAt: ago(i) }));
  assert.equal(R.applyQuery(many, {}, NOW).length, R.DEFAULT_LIMIT);
});

test("eventCursor resumes only the snapshot's own stream", () => {
  const s = "0123456789abcdef";
  assert.equal(R.eventCursor(s + ":42", s), 42);
  assert.equal(R.eventCursor("fedcba9876543210:42", s), null);
  for (const bad of ["42", "", null, s + ":", s + ":x", s + ":-1", s.toUpperCase() + ":1", s + ":1:2"]) assert.equal(R.eventCursor(bad, s), null);
  assert.equal(R.eventCursor(s + ":1", ""), null);
});

test("applyDelta is idempotent and handles removals", () => {
  const d = { upserts: [{ id: "a", title: "new" }, { id: "z", title: "z" }], removed: ["b"] };
  const once = R.applyDelta(bySource.s1, d);
  const twice = R.applyDelta(once, d);
  assert.deepEqual(once, twice);
  assert.deepEqual(once.map((i) => i.id).sort(), ["a", "z"]);
  assert.equal(once.find((i) => i.id === "a").title, "new");
  assert.deepEqual(R.applyDelta(undefined, { upserts: [{ id: "q" }] }), [{ id: "q" }]);
});

test("relTime and untilTime", () => {
  assert.equal(R.relTime(ago(2), NOW), "just now");
  assert.equal(R.relTime(ago(42), NOW), "42s ago");
  assert.equal(R.relTime(ago(600), NOW), "10m ago");
  assert.equal(R.relTime(ago(5 * 3600), NOW), "5h ago");
  assert.equal(R.relTime(ago(5 * 86400), NOW), "5d ago");
  assert.equal(R.relTime("", NOW), "never");
  assert.equal(R.untilTime(NOW + 90 * 60 * 1000, NOW), "in 1h 30m");
  assert.equal(R.untilTime(NOW - 1000, NOW), "expired");
});

test("connectionModes expose only directions with registered operations", () => {
  assert.deepEqual(R.connectionModes({ readOps: ["http.get"], writeOps: [] }), ["disabled", "read-only"]);
  assert.deepEqual(R.connectionModes({ readOps: [], writeOps: ["publish"] }), ["disabled", "write-only"]);
  assert.deepEqual(R.connectionModes({ readOps: ["read"], writeOps: ["write"] }), ["disabled", "read-only", "write-only", "read-write"]);
  assert.deepEqual(R.connectionModes({}), ["disabled"]);
});

test("diagnosticText bounds and neutralizes control and bidi characters", () => {
  assert.equal(R.diagnosticText("network\u202etext\nnext"), "network text next");
  assert.equal(R.diagnosticText("x".repeat(300)).length, 240);
  assert.equal(R.diagnosticText(null), "");
});

test("sourceHealth reports refresh, success and bounded error details", () => {
  const state = { freshness: "error", lastAttempt: ago(60), lastSuccess: ago(300), error: "timeout\u202e\nretry" };
  const health = R.sourceHealth(state, NOW);
  assert.equal(health.freshness, "error");
  assert.match(health.lastAttempt, /^1m ago \(.+\)$/);
  assert.match(health.lastSuccess, /^5m ago \(.+\)$/);
  assert.equal(health.error, "timeout retry");
  assert.equal(R.sourceHealth(undefined, NOW).lastAttempt, "never");
});

test("freshness always pairs an icon with a word", () => {
  for (const f of ["live", "cached", "stale", "error", "disabled", "pending", "bogus"]) {
    const c = R.freshness({ freshness: f }, NOW);
    assert.ok(c.icon && c.word, f);
  }
  assert.equal(R.freshness({ freshness: "error", error: "timeout" }, NOW).detail, "timeout");
  assert.equal(R.freshness(undefined, NOW).word, "Pending");
});

test("worstFreshness prefers the most degraded state", () => {
  const w = R.worstFreshness([{ freshness: "live" }, { freshness: "stale" }, undefined, { freshness: "cached" }]);
  assert.equal(w.freshness, "stale");
  assert.equal(R.worstFreshness([]), null);
});

test("summarise and chartBars", () => {
  const sm = R.summarise(items);
  assert.equal(sm.total, 4);
  assert.deepEqual(sm.severities[0], ["critical", 1]);
  const bars = R.chartBars([
    { id: "1", title: "a", metric: 50, status: "up" },
    { id: "2", title: "b", metric: 100, status: "degraded" },
    { id: "3", title: "c" },
    { id: "4", title: "d", metric: Number.NaN },
  ]);
  assert.deepEqual(bars.map((b) => b.frac), [0.5, 1]);
});

test("inbox ordering shows pending before blocked and excludes closed", () => {
  const acts = [
    { id: "1", state: "blocked", createdAt: ago(10), updatedAt: ago(1) },
    { id: "2", state: "pending", createdAt: ago(5), updatedAt: ago(5) },
    { id: "3", state: "succeeded", createdAt: ago(50), updatedAt: ago(2) },
    { id: "4", state: "pending", createdAt: ago(20), updatedAt: ago(20) },
  ];
  assert.deepEqual(R.inboxOrder(acts).map((a) => a.id), ["4", "2", "1"]);
  assert.deepEqual(R.recentClosed(acts).map((a) => a.id), ["3"]);
  assert.match(R.actionCue("unknown").word, /not retried/);
});

test("grantDescription reflects revocation, expiry and exhaustion", () => {
  const base = { kind: "scoped", uses: 0, maxUses: 2, expiresAt: new Date(NOW + 3600e3).toISOString(), revoked: false };
  assert.equal(R.grantDescription(base, NOW).status, "active");
  assert.equal(R.grantDescription({ ...base, revoked: true }, NOW).status, "revoked");
  assert.equal(R.grantDescription({ ...base, uses: 2 }, NOW).status, "used up");
  assert.equal(R.grantDescription({ ...base, expiresAt: ago(1) }, NOW).status, "expired");
});

test("pairTokenFromHash accepts only well-formed tokens", () => {
  const tok = "a".repeat(64);
  assert.equal(R.pairTokenFromHash("#pair=" + tok), tok);
  assert.equal(R.pairTokenFromHash("#x=1&pair=" + tok), tok);
  assert.equal(R.pairTokenFromHash("#pair=short"), null);
  assert.equal(R.pairTokenFromHash("#pair=" + tok + "<script>"), null);
  assert.equal(R.pairTokenFromHash(""), null);
});

test("choiceLabel flags irreversible single use", () => {
  assert.equal(R.choiceLabel("once", true), "Allow once (irreversible)");
  assert.equal(R.choiceLabel("deny", false), "Deny");
});

test("nextIndex wraps", () => {
  assert.equal(R.nextIndex(0, -1, 3), 2);
  assert.equal(R.nextIndex(2, 1, 3), 0);
  assert.equal(R.nextIndex(0, 1, 0), -1);
});
