// Pure, DOM-free helpers for the CtrlAltDek client. Unit-tested with `node --test web/test`.
// Nothing in this module touches the network, storage or the DOM.

export const SEVERITIES = ["info", "low", "medium", "high", "critical"];
export const SINCE_SECONDS = { "1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400 };
export const DEFAULT_LIMIT = 50;

export function connectionModes(connection) {
  const modes = ["disabled"];
  const canRead = Array.isArray(connection?.readOps) && connection.readOps.length > 0;
  const canWrite = Array.isArray(connection?.writeOps) && connection.writeOps.length > 0;
  if (canRead) modes.push("read-only");
  if (canWrite) modes.push("write-only");
  if (canRead && canWrite) modes.push("read-write");
  return modes;
}

export function diagnosticText(value) {
  if (typeof value !== "string") return "";
  const text = value.replace(/[\u0000-\u001f\u007f-\u009f\u202a-\u202e\u2066-\u2069]/g, " ").replace(/\s+/g, " ").trim();
  return text.length > 240 ? text.slice(0, 237) + "..." : text;
}

function timestampLabel(value, now) {
  if (!value) return "never";
  const time = Date.parse(value);
  if (!Number.isFinite(time)) return "unavailable";
  return `${relTime(value, now)} (${new Date(time).toLocaleString()})`;
}

export function sourceHealth(state, now = Date.now()) {
  return {
    freshness: state?.freshness || "unknown",
    lastAttempt: timestampLabel(state?.lastAttempt, now),
    lastSuccess: timestampLabel(state?.lastSuccess, now),
    error: state?.error ? diagnosticText(state.error) || "unspecified error" : "",
  };
}

export function severityRank(s) {
  return SEVERITIES.indexOf(s);
}

function ts(v) {
  const t = typeof v === "number" ? v : Date.parse(v);
  return Number.isFinite(t) ? t : 0;
}

// Merge items from the column's sources and apply its bounded query.
export function columnItems(column, itemsBySource, now = Date.now()) {
  const merged = [];
  for (const id of column.sourceIds || []) {
    for (const it of itemsBySource[id] || []) merged.push(it);
  }
  return applyQuery(merged, column.query || {}, now);
}

export function applyQuery(items, q, now = Date.now()) {
  const kinds = q.kinds && q.kinds.length ? new Set(q.kinds) : null;
  const status = q.status && q.status.length ? new Set(q.status) : null;
  const sev = q.severity && q.severity.length ? new Set(q.severity) : null;
  const text = (q.text || "").toLowerCase();
  const since = q.since && SINCE_SECONDS[q.since] ? now - SINCE_SECONDS[q.since] * 1000 : null;
  let out = items.filter((it) => {
    if (kinds && !kinds.has(it.kind)) return false;
    if (status && !status.has(it.status)) return false;
    if (sev && !sev.has(it.severity)) return false;
    if (since !== null && ts(it.updatedAt) < since) return false;
    if (text) {
      const hay = [it.title, it.summary, it.author, it.repo, it.ref].filter(Boolean).join(" ").toLowerCase();
      if (!hay.includes(text)) return false;
    }
    return true;
  });
  const sort = q.sort || "newest";
  const key = (it) => `${it.sourceId}/${it.id}`;
  out.sort((a, b) => {
    let d = 0;
    if (sort === "severity") d = severityRank(b.severity) - severityRank(a.severity);
    if (d === 0) d = sort === "oldest" ? ts(a.updatedAt) - ts(b.updatedAt) : ts(b.updatedAt) - ts(a.updatedAt);
    if (d === 0) d = key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0;
    return d;
  });
  const limit = q.limit > 0 ? q.limit : DEFAULT_LIMIT;
  return out.slice(0, limit);
}

// Apply a collector delta idempotently. Returns a new array for the source.
export function applyDelta(current, delta) {
  const byId = new Map((current || []).map((it) => [it.id, it]));
  for (const id of delta.removed || []) byId.delete(id);
  for (const it of delta.upserts || []) byId.set(it.id, it);
  return [...byId.values()];
}

export function relTime(v, now = Date.now()) {
  const t = ts(v);
  if (!t) return "never";
  const s = Math.round((now - t) / 1000);
  if (s < -5) return "in " + relTime(now - (t - now), now).replace(/ ago$/, "");
  if (s < 5) return "just now";
  if (s < 60) return `${s}s ago`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m}m ago`;
  const h = Math.floor(m / 60);
  if (h < 48) return `${h}h ago`;
  return `${Math.floor(h / 24)}d ago`;
}

export function untilTime(v, now = Date.now()) {
  const t = ts(v);
  if (!t) return "";
  const s = Math.round((t - now) / 1000);
  if (s <= 0) return "expired";
  if (s < 60) return `in ${s}s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `in ${m}m`;
  const h = Math.floor(m / 60);
  if (h < 48) return `in ${h}h ${m % 60}m`;
  return `in ${Math.floor(h / 24)}d`;
}

// Freshness is conveyed with an icon and a word, never colour alone.
const FRESH = {
  live: { icon: "●", word: "Live" },
  cached: { icon: "◐", word: "Cached" },
  stale: { icon: "◌", word: "Stale" },
  error: { icon: "✕", word: "Error" },
  disabled: { icon: "⊘", word: "Disabled" },
  pending: { icon: "…", word: "Pending" },
};

export function freshness(state, now = Date.now()) {
  const f = (state && state.freshness) || "pending";
  const base = FRESH[f] || { icon: "?", word: "Unknown" };
  let detail = "";
  if (state && state.lastSuccess) detail = "updated " + relTime(state.lastSuccess, now);
  if (f === "error" && state.error) detail = diagnosticText(state.error);
  if (f === "disabled") detail = diagnosticText((state && state.error) || "connection disabled");
  return { cls: "fresh-" + (FRESH[f] ? f : "unknown"), icon: base.icon, word: base.word, detail, simulated: !!(state && state.simulated) };
}

const ORDER = ["error", "stale", "disabled", "pending", "cached", "live"];
export function worstFreshness(states) {
  let best = null;
  for (const s of states) {
    if (!s) continue;
    if (best === null || ORDER.indexOf(s.freshness) < ORDER.indexOf(best.freshness)) best = s;
  }
  return best;
}

const STATUS_ICON = {
  passing: "✓", failing: "✕", pending: "…", open: "○", merged: "⇢", closed: "⊘",
  up: "▲", degraded: "◆", down: "▼", new: "✦",
};
export function statusCue(status) {
  if (!status) return null;
  return { icon: STATUS_ICON[status] || "•", word: status, cls: "st-" + status };
}

export function summarise(items) {
  const byStatus = {};
  const bySeverity = {};
  for (const it of items) {
    if (it.status) byStatus[it.status] = (byStatus[it.status] || 0) + 1;
    if (it.severity) bySeverity[it.severity] = (bySeverity[it.severity] || 0) + 1;
  }
  const severities = SEVERITIES.slice().reverse().filter((s) => bySeverity[s]).map((s) => [s, bySeverity[s]]);
  const statuses = Object.keys(byStatus).sort().map((s) => [s, byStatus[s]]);
  return { total: items.length, statuses, severities };
}

// Bars for the chart renderer: current metric per item, scaled to the max.
export function chartBars(items, maxBars = 24) {
  const pts = items.filter((it) => typeof it.metric === "number" && Number.isFinite(it.metric)).slice(0, maxBars);
  const max = pts.reduce((m, it) => Math.max(m, it.metric), 0) || 1;
  return pts.map((it) => ({ id: it.id, label: it.title, value: it.metric, frac: Math.max(0, Math.min(1, it.metric / max)), status: it.status || "" }));
}

export function tableColumns(items) {
  const cols = [["title", "Title"]];
  const has = (k) => items.some((it) => it[k] !== undefined && it[k] !== "" && it[k] !== null);
  if (has("repo")) cols.push(["repo", "Repo"]);
  if (has("status")) cols.push(["status", "Status"]);
  if (has("severity")) cols.push(["severity", "Severity"]);
  if (has("author")) cols.push(["author", "Author"]);
  cols.push(["updatedAt", "Updated"]);
  return cols;
}

export function shortDigest(d, n = 12) {
  return typeof d === "string" ? d.slice(0, n) : "";
}

export function actionIsOpen(a) {
  return a.state === "pending" || a.state === "blocked";
}

// Inbox ordering: pending first (oldest first so nothing is starved), then blocked.
export function inboxOrder(actions) {
  const open = actions.filter(actionIsOpen);
  const rank = (a) => (a.state === "pending" ? 0 : 1);
  return open.sort((a, b) => rank(a) - rank(b) || ts(a.createdAt) - ts(b.createdAt));
}

export function recentClosed(actions, n = 8) {
  return actions
    .filter((a) => !actionIsOpen(a))
    .sort((a, b) => ts(b.updatedAt) - ts(a.updatedAt))
    .slice(0, n);
}

const STATE_CUE = {
  pending: { icon: "⏳", word: "Waiting for you" },
  executing: { icon: "⟳", word: "Executing" },
  succeeded: { icon: "✓", word: "Succeeded" },
  failed: { icon: "✕", word: "Failed" },
  unknown: { icon: "?", word: "Outcome unknown — not retried" },
  denied: { icon: "⊘", word: "Denied" },
  blocked: { icon: "⛔", word: "Blocked" },
  stale: { icon: "◌", word: "Stale — target changed" },
  cancelled: { icon: "⊘", word: "Cancelled" },
};
export function actionCue(state) {
  return STATE_CUE[state] || { icon: "•", word: state };
}

export function grantDescription(g, now = Date.now()) {
  const kind = { once: "Single use", exact: "Exact payload", scoped: "Scoped" }[g.kind] || g.kind;
  let status = "active";
  if (g.revoked) status = "revoked";
  else if (ts(g.expiresAt) <= now) status = "expired";
  else if (g.uses >= g.maxUses) status = "used up";
  return { kind, status, active: status === "active", uses: `${g.uses}/${g.maxUses} uses`, expires: status === "active" ? "expires " + untilTime(g.expiresAt, now) : "" };
}

export function choiceLabel(choice, irreversible) {
  switch (choice) {
    case "once": return irreversible ? "Allow once (irreversible)" : "Allow once";
    case "exact": return "Allow & save exact";
    case "scoped": return "Allow & save scoped";
    case "deny": return "Deny";
  }
  return choice;
}

// Parse the URL fragment for a pairing token without logging or persisting it.
export function pairTokenFromHash(hash) {
  const h = (hash || "").replace(/^#/, "");
  for (const part of h.split("&")) {
    const [k, v] = part.split("=");
    if (k === "pair" && v && /^[A-Za-z0-9_-]{16,128}$/.test(v)) return v;
  }
  return null;
}

export function viewMeta(v, now = Date.now()) {
  const parts = [`rev ${v.revision}`];
  if (v.lifetime === "temporary" && v.expiresAt) parts.push("temporary, expires " + untilTime(v.expiresAt * 1000, now));
  return parts.join(" · ");
}

export function nextIndex(i, delta, n) {
  if (n <= 0) return -1;
  return (((i + delta) % n) + n) % n;
}

// Event IDs are "<stream>:<n>". Returns n only for the stream this client's
// snapshot came from; an ID from any other stream (another process or profile)
// returns null and the client must reload its snapshot.
export function eventCursor(id, stream) {
  const m = /^([0-9a-f]{16}):(\d{1,15})$/.exec(String(id || ""));
  if (!m || !stream || m[1] !== stream) return null;
  return Number(m[2]);
}
