// CtrlAltDek browser client. Trusted static code: view documents and items are data
// rendered exclusively through textContent and fixed element types. No innerHTML.
import * as R from "./render.js";
import * as V from "./view-decisions.js";
import * as C from "./copilot-auto.js";

const $ = (id) => document.getElementById(id);

function h(tag, attrs, ...children) {
  const el = document.createElement(tag);
  if (attrs) {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === "class") el.className = v;
      else if (k === "text") el.textContent = v;
      else if (k === "dataset") Object.assign(el.dataset, v);
      else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2), v);
      else el.setAttribute(k, v === true ? "" : String(v));
    }
  }
  for (const c of children.flat()) {
    if (c === undefined || c === null || c === false) continue;
    el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  }
  return el;
}

// Element.replaceChildren converts null to a "null" text node; skip absent children instead.
function setKids(el, ...kids) {
  el.replaceChildren(...kids.filter((k) => k !== null && k !== undefined && k !== false));
}

const SVG = "http://www.w3.org/2000/svg";
function s(tag, attrs, ...children) {
  const el = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs || {})) el.setAttribute(k, String(v));
  for (const c of children) el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return el;
}

class ApiError extends Error {
  constructor(status, message, data) {
    super(message);
    this.status = status;
    this.data = data;
  }
}

const S = {
  csrf: null,
  ws: "personal",
  workspaces: [],
  views: [],
  summaries: [],
  viewId: null,
  sources: new Map(),
  states: {},
  items: {},
  actions: new Map(),
  grants: new Map(),
  connections: [],
  hooks: [],
  org: null,
  audit: [],
  auditVerified: null,
  mode: null,
  viewDecisions: null,
  viewDecisionAttempts: new Map(),
  agent: null,
  copilotAuto: null,
  copilotCredentialSetup: false,
  examples: [],
  harnesses: [],
  counters: {},
  fixture: null,
  cursor: 0,
  stream: "",
  es: null,
  colEls: new Map(),
  openTools: new Set(),
  tab: "inbox",
  lastAudit: 0,
  busy: false,
};

// --- API -------------------------------------------------------------------------

async function api(method, path, body) {
  const opts = { method, credentials: "same-origin", headers: { Accept: "application/json" }, cache: "no-store" };
  if (method !== "GET") {
    opts.headers["Content-Type"] = "application/json";
    if (S.csrf) opts.headers["X-CAD-CSRF"] = S.csrf;
    opts.body = JSON.stringify(body ?? {});
  }
  const res = await fetch(path, opts);
  let data = null;
  try {
    data = await res.json();
  } catch {
    data = null;
  }
  if (!res.ok) {
    const msg = (data && data.error) || res.statusText || "request failed";
    const err = new ApiError(res.status, data && data.path ? `${msg} (${data.path})` : msg, data);
    if (res.status === 401 && path !== "/v1/session/pair") showPairing("Your session ended. Pair this browser again.");
    throw err;
  }
  return data;
}

let toastTimer = null;
function toast(msg, isErr = false) {
  const t = $("toast");
  t.textContent = msg;
  t.classList.toggle("err", isErr);
  t.classList.add("show");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.remove("show"), isErr ? 6000 : 3500);
}

async function guarded(fn) {
  try {
    return await fn();
  } catch (e) {
    if (e instanceof ApiError && e.status === 409 && e.data && "currentRevision" in e.data) {
      toast("The view changed since you loaded it. Reloaded the latest revision.", true);
      await loadSnapshot();
      return null;
    }
    if (!(e instanceof ApiError && e.status === 401)) toast(e.message || String(e), true);
    return null;
  }
}

// --- Pairing ---------------------------------------------------------------------

function showPairing(msg) {
  if (S.es) {
    S.es.close();
    S.es = null;
  }
  $("copilot-token").value = "";
  S.copilotCredentialSetup = false;
  $("app").hidden = true;
  $("pairing").hidden = false;
  $("pair-error").textContent = msg || "";
  $("pair-token").focus();
}

async function pair(token) {
  const r = await api("POST", "/v1/session/pair", { token });
  S.csrf = r.csrf;
}

$("pair-form").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const input = $("pair-token");
  const tok = input.value.trim();
  input.value = "";
  try {
    await pair(tok);
    $("pairing").hidden = true;
    await start();
  } catch (e) {
    $("pair-error").textContent = e.message;
  }
});

// --- Snapshot and events ---------------------------------------------------------

async function loadSnapshot() {
  const snap = await api("GET", "/v1/read/snapshot?workspace=" + encodeURIComponent(S.ws));
  if (!(snap.workspaces || []).includes(S.ws) && (snap.workspaces || []).length) {
    // A different profile answered (for example after a restart in another mode): start from its own workspace.
    S.ws = snap.workspaces[0];
    S.viewId = null;
    return loadSnapshot();
  }
  S.cursor = snap.cursor;
  S.stream = snap.stream || "";
  if (S.mode?.profileId !== snap.mode?.profileId || S.mode?.fixture !== snap.mode?.fixture) {
    S.viewDecisionAttempts.clear();
    setKids($("agent-result"));
    $("copilot-token").value = "";
  }
  S.mode = snap.mode;
  S.copilotAuto = null;
  S.copilotCredentialSetup = false;
  S.viewDecisions = S.mode?.fixture ? null : await api("GET", "/v1/admin/view-proposals");
  S.workspaces = snap.workspaces || [];
  S.views = snap.views || [];
  S.summaries = snap.viewSummaries || [];
  S.sources = new Map((snap.sources || []).map((d) => [d.id, d]));
  S.states = Object.fromEntries((snap.states || []).map((st) => [st.sourceId, st]));
  S.items = snap.items || {};
  S.actions = new Map((snap.actions || []).map((a) => [a.id, a]));
  S.grants = new Map((snap.grants || []).map((g) => [g.id, g]));
  S.connections = snap.connections || [];
  S.hooks = snap.hooks || [];
  S.org = snap.org;
  S.agent = snap.agent;
  S.examples = snap.agentExamples || [];
  S.harnesses = snap.harnesses || [];
  S.counters = snap.counters || {};
  S.audit = snap.audit || [];
  S.lastAudit = S.audit.reduce((m, r) => Math.max(m, r.seq), 0);
  S.fixture = snap.fixture || null;
  if (!S.views.some((v) => v.id === S.viewId)) S.viewId = S.views.length ? S.views[0].id : null;
  S.colEls.clear();
  renderAll();
  if (S.mode && !S.mode.fixture) refreshCopilotAuto();
  connectEvents();
}

function setLive(state, text) {
  const el = $("live");
  el.classList.toggle("on", state === "on");
  el.classList.toggle("off", state === "off");
  el.querySelector(".live-text").textContent = text;
}

function connectEvents() {
  if (S.es) S.es.close();
  const es = new EventSource("/v1/read/events?cursor=" + encodeURIComponent(S.cursor) + "&stream=" + encodeURIComponent(S.stream));
  S.es = es;
  es.onopen = () => setLive("on", "Live");
  es.onerror = async () => {
    if (es.readyState === EventSource.CLOSED) {
      setLive("off", "Disconnected");
      try {
        await api("GET", "/v1/session");
        setTimeout(() => S.es === es && loadSnapshot().catch(() => {}), 3000);
      } catch {
        /* pairing screen already shown on 401 */
      }
    } else {
      setLive("off", "Reconnecting…");
    }
  };
  const on = (type, fn) =>
    es.addEventListener(type, (ev) => {
      if (S.es !== es) return;
      if (ev.lastEventId) {
        const c = R.eventCursor(ev.lastEventId, S.stream);
        if (c === null) {
          loadSnapshot().catch((e) => toast(e.message, true));
          return;
        }
        S.cursor = c;
      }
      let data;
      try {
        data = JSON.parse(ev.data);
      } catch {
        return;
      }
      fn(data);
    });
  on("resync", () => loadSnapshot().catch((e) => toast(e.message, true)));
  on("delta", (d) => {
    S.items[d.sourceId] = R.applyDelta(S.items[d.sourceId], d);
    if (d.state) S.states[d.sourceId] = d.state;
    dirty.board = true;
    dirty.sources = true;
    schedule();
  });
  on("view", (v) => {
    if (v.workspaceId !== S.ws) return;
    const i = S.views.findIndex((x) => x.id === v.viewId);
    if (v.deleted) {
      if (i >= 0) {
        const [gone] = S.views.splice(i, 1);
        S.summaries = S.summaries.filter((x) => x.id !== gone.id).concat([{ id: gone.id, title: gone.title, deleted: true }]);
      }
      if (S.viewId === v.viewId) S.viewId = S.views.length ? S.views[0].id : null;
    } else if (v.doc) {
      if (i >= 0) {
        if (S.views[i].revision >= v.revision) return;
        S.views[i] = v.doc;
      } else {
        S.views.push(v.doc);
        S.views.sort((a, b) => (a.id < b.id ? -1 : 1));
      }
    }
    dirty.views = true;
    dirty.board = true;
    schedule();
  });
  on("action", (a) => {
    S.actions.set(a.id, a);
    dirty.trusted = true;
    schedule();
  });
  on("grant", (g) => {
    S.grants.set(g.id, g);
    dirty.trusted = true;
    schedule();
  });
  on("connections", (c) => {
    S.connections = c;
    dirty.trusted = true;
    schedule();
  });
  on("hooks", (hk) => {
    S.hooks = hk;
    dirty.trusted = true;
    dirty.lab = true;
    schedule();
  });
  on("audit", (r) => {
    if (r.seq <= S.lastAudit) return;
    S.lastAudit = r.seq;
    S.audit.unshift(r);
    S.audit.length = Math.min(S.audit.length, 100);
    dirty.trusted = true;
    schedule();
  });
  on("fixture", (f) => {
    S.fixture = f;
    dirty.lab = true;
    dirty.trusted = true;
    schedule();
  });
  on("counters", (c) => {
    S.counters = c;
    renderStatus();
  });
}

const dirty = { board: false, sources: false, views: false, trusted: false, lab: false };
let raf = 0;
function schedule() {
  if (raf) return;
  raf = requestAnimationFrame(() => {
    raf = 0;
    if (dirty.views) {
      renderViews();
      renderAgent();
    }
    if (dirty.board) renderBoard();
    if (dirty.sources) renderSources();
    if (dirty.trusted) renderTrusted();
    if (dirty.lab) renderLab();
    renderStatus();
    for (const k of Object.keys(dirty)) dirty[k] = false;
  });
}

// --- Rendering: frame ----------------------------------------------------------------

function renderAll() {
  renderTop();
  renderViews();
  renderBoard();
  renderSources();
  renderAgent();
  renderTrusted();
  renderLab();
  renderStatus();
}

function currentView() {
  return S.views.find((v) => v.id === S.viewId) || null;
}

function renderTop() {
  const fixture = !!(S.mode && S.mode.fixture);
  const badge = $("mode-badge");
  badge.hidden = !S.mode;
  badge.textContent = fixture ? "FIXTURE" : "LIVE";
  badge.classList.toggle("badge-fixture", fixture);
  badge.classList.toggle("badge-live", !fixture);
  badge.title = fixture
    ? "All data, agents, hooks, vaults and provider outcomes are simulated"
    : "Live profile: separate storage, keys and history; operator-registered read-only sources only";
  $("fixture-banner").hidden = !fixture;
  if (fixture) {
    setKids($("fixture-banner"),
      h("strong", null, "Fixture mode."),
      " Sources, agent, hooks, credential vault and provider outcomes are simulated and entirely local. Nothing here demonstrates a production integration.",
    );
  }
  const sel = $("workspace");
  setKids(sel, ...S.workspaces.map((w) => h("option", { value: w, selected: w === S.ws, text: w })));
}

function renderViews() {
  const tabs = $("view-tabs");
  setKids(tabs, 
    ...S.views.map((v) =>
      h(
        "button",
        { type: "button", class: "view-tab", "aria-current": v.id === S.viewId ? "page" : null, onclick: () => selectView(v.id) },
        v.title,
        v.lifetime === "temporary" ? h("span", { class: "temp", title: "Temporary view", "aria-label": "temporary" }, "⏱") : null,
      ),
    ),
  );
  const list = $("views");
  const deleted = S.summaries.filter((x) => x.deleted && !S.views.some((v) => v.id === x.id));
  setKids(list, 
    ...S.views.map((v) =>
      h(
        "li",
        null,
        h(
          "button",
          { type: "button", "aria-current": v.id === S.viewId ? "true" : null, onclick: () => selectView(v.id) },
          h("span", null, v.title),
          h("span", { class: "muted mono small" }, v.lifetime === "temporary" ? "temp" : "rev " + v.revision),
        ),
      ),
    ),
    ...deleted.map((x) => h("li", { class: "deleted", title: "Deleted views keep their history" }, x.title)),
  );
  const v = currentView();
  $("view-title").textContent = v ? v.title : "No views";
  $("view-meta").textContent = v ? R.viewMeta(v) : "";
  for (const id of ["view-history", "view-duplicate", "view-delete"]) $(id).disabled = !v;
}

function selectView(id) {
  if (S.viewId === id) return;
  S.viewId = id;
  S.colEls.clear();
  S.openTools.clear();
  renderViews();
  renderBoard();
  renderAgent();
}

// --- Rendering: columns ------------------------------------------------------------

function provenanceTitle(it) {
  const p = it.provenance || {};
  return [p.simulated ? "Simulated" : "Collected", p.collector, p.classification, p.fetchedAt ? "fetched " + R.relTime(p.fetchedAt) : ""].filter(Boolean).join(" · ");
}

function itemKey(it) {
  return it.sourceId + "/" + it.id;
}

function statusEl(status) {
  const c = R.statusCue(status);
  if (!c) return null;
  return h("span", { class: "st " + c.cls }, h("span", { "aria-hidden": "true" }, c.icon + " "), c.word);
}

function sevEl(sev) {
  if (!sev) return null;
  return h("span", { class: "sev sev-" + sev }, sev);
}

function classEl(cls) {
  if (!cls || cls === "public") return null;
  return h("span", { class: "badge badge-" + cls, title: "Data classification" }, cls);
}

function linkEl(it) {
  if (!it.url || !it.url.startsWith("https://")) return null;
  return h("a", { href: it.url, target: "_blank", rel: "noopener noreferrer", "aria-label": "Open " + it.title + " in a new tab" }, "open ↗");
}

function feedItem(it) {
  return h(
    "article",
    { class: "item", tabindex: "-1", dataset: { key: itemKey(it) }, title: provenanceTitle(it) },
    h("div", { class: "item-title" }, it.title),
    it.summary && it.summary !== it.title ? h("div", { class: "item-summary" }, it.summary) : null,
    h(
      "div",
      { class: "item-meta" },
      statusEl(it.status),
      sevEl(it.severity),
      it.repo && it.number ? h("span", null, `${it.repo}#${it.number}`) : it.repo ? h("span", null, it.repo) : null,
      it.author ? h("span", null, it.author) : null,
      h("span", null, R.relTime(it.updatedAt)),
      classEl(it.provenance && it.provenance.classification),
      linkEl(it),
    ),
  );
}

function listItem(it) {
  const c = R.statusCue(it.status);
  return h(
    "div",
    { class: "list-row item-row", tabindex: "-1", dataset: { key: itemKey(it) }, title: provenanceTitle(it) },
    c ? h("span", { class: "st " + c.cls, "aria-label": c.word }, c.icon) : h("span", { "aria-hidden": "true" }, "•"),
    h("span", { class: "t" }, it.title),
    h("span", { class: "muted small mono" }, R.relTime(it.updatedAt)),
  );
}

function tableEl(items) {
  const cols = R.tableColumns(items);
  return h(
    "table",
    { class: "tbl" },
    h("thead", null, h("tr", null, cols.map(([, label]) => h("th", { scope: "col" }, label)))),
    h(
      "tbody",
      null,
      items.map((it) =>
        h(
          "tr",
          { tabindex: "-1", dataset: { key: itemKey(it) }, title: provenanceTitle(it) },
          cols.map(([k]) => {
            if (k === "status") return h("td", null, statusEl(it.status));
            if (k === "severity") return h("td", null, sevEl(it.severity));
            if (k === "updatedAt") return h("td", { class: "mono" }, R.relTime(it.updatedAt));
            if (k === "title") return h("td", null, it.title, " ", classEl(it.provenance && it.provenance.classification));
            return h("td", null, it[k] ?? "");
          }),
        ),
      ),
    ),
  );
}

function tilesEl(items) {
  return h(
    "div",
    { class: "tiles" },
    items.map((it) =>
      h(
        "div",
        { class: "tile", tabindex: "-1", dataset: { key: itemKey(it) }, title: provenanceTitle(it) },
        h("span", { class: "tile-name" }, it.title),
        statusEl(it.status),
        it.summary ? h("span", { class: "tile-metric" }, it.summary) : null,
      ),
    ),
  );
}

function summaryEl(items) {
  const sm = R.summarise(items);
  return h(
    "div",
    { class: "summary-grid item", tabindex: "-1" },
    h("div", { class: "summary-total" }, String(sm.total), h("span", { class: "muted small" }, " items")),
    sm.statuses.flatMap(([k, n]) => [statusEl(k), h("span", { class: "mono" }, String(n))]),
    sm.severities.flatMap(([k, n]) => [sevEl(k), h("span", { class: "mono" }, String(n))]),
  );
}

function chartEl(items, title) {
  const bars = R.chartBars(items);
  if (!bars.length) return h("p", { class: "empty" }, "No numeric values to chart.");
  const rowH = 22;
  const labelW = 130;
  const width = 320;
  const barW = width - labelW - 60;
  const svg = s("svg", { viewBox: `0 0 ${width} ${bars.length * rowH + 4}`, role: "img", "aria-label": `${title}: bar chart of ${bars.length} values` });
  bars.forEach((b, i) => {
    const y = i * rowH + 2;
    const g = s("g", {});
    g.append(s("title", {}, `${b.label}: ${b.value}${b.status ? " (" + b.status + ")" : ""}`));
    g.append(s("text", { x: 0, y: y + 14, class: "lbl" }, b.label.length > 18 ? b.label.slice(0, 17) + "…" : b.label));
    g.append(s("rect", { x: labelW, y: y + 3, width: Math.max(2, Math.round(b.frac * barW)), height: rowH - 8, rx: 2, class: "bar st-" + b.status }));
    g.append(s("text", { x: labelW + Math.round(b.frac * barW) + 6, y: y + 14, class: "val" }, String(Math.round(b.value))));
    svg.append(g);
  });
  const fallback = h(
    "table",
    { class: "sr-only" },
    h("caption", null, title),
    h("tbody", null, bars.map((b) => h("tr", null, h("th", { scope: "row" }, b.label), h("td", null, String(b.value)), h("td", null, b.status)))),
  );
  return h("div", { class: "chart item", tabindex: "-1" }, svg, fallback);
}

function columnBody(col, items) {
  if (!items.length) {
    const states = col.sourceIds.map((id) => S.states[id]);
    const worst = R.worstFreshness(states);
    const msg = worst && worst.freshness === "disabled" ? "Source disabled — no data is collected." : worst && worst.freshness === "error" ? "Source error: " + (worst.error || "unavailable") : "Nothing matches this column yet.";
    return [h("p", { class: "empty" }, msg)];
  }
  switch (col.renderer) {
    case "list":
      return items.map(listItem);
    case "table":
      return [tableEl(items)];
    case "status":
      return [tilesEl(items)];
    case "summary":
      return [summaryEl(items)];
    case "chart":
      return [chartEl(items, col.title)];
    default:
      return items.map(feedItem);
  }
}

function freshEl(state) {
  const f = R.freshness(state);
  return h("span", { class: "fresh " + f.cls, title: f.detail }, h("span", { class: "fi", "aria-hidden": "true" }, f.icon), f.word);
}

function columnHead(v, col, idx, n) {
  const states = col.sourceIds.map((id) => S.states[id]);
  const worst = R.worstFreshness(states);
  const sim = col.sourceIds.some((id) => S.sources.get(id)?.simulated);
  const live = col.sourceIds.some((id) => S.sources.get(id) && !S.sources.get(id).simulated);
  const toolsOpen = S.openTools.has(col.id);
  const head = h(
    "header",
    { class: "column-head" },
    h(
      "div",
      { class: "column-title-row" },
      h("h2", { class: "column-title", id: `col-h-${col.id}` }, col.title),
      h("button", {
        type: "button",
        class: "btn btn-ghost btn-sm",
        "aria-expanded": toolsOpen ? "true" : "false",
        "aria-controls": `col-tools-${col.id}`,
        "aria-label": `Column settings for ${col.title}`,
        text: "⋯",
        onclick: () => {
          if (S.openTools.has(col.id)) S.openTools.delete(col.id);
          else S.openTools.add(col.id);
          S.colEls.delete(col.id);
          renderBoard();
          document.querySelector(`[aria-controls="col-tools-${col.id}"]`)?.focus();
        },
      }),
    ),
    h(
      "div",
      { class: "column-sub" },
      worst ? freshEl(worst) : null,
      h("span", null, col.renderer),
      h("span", { class: "col-count" }),
      sim ? h("span", { class: "badge badge-sim" }, "SIM") : null,
      live ? h("span", { class: "badge badge-live", title: "Fetched live from an operator-registered HTTP source" }, "LIVE") : null,
    ),
  );
  const tools = toolsOpen ? columnTools(v, col, idx, n) : null;
  return [head, tools];
}

function columnTools(v, col, idx, n) {
  const patch = (ops, summary) => guarded(() => api("POST", "/v1/view/patch", { workspaceId: S.ws, viewId: v.id, baseRevision: v.revision, summary, ops }));
  const width = h(
    "select",
    { id: `w-${col.id}`, onchange: (e) => patch([{ op: "updateColumn", columnId: col.id, changes: { width: e.target.value } }], `Set ${col.title} width`) },
    ["narrow", "normal", "wide"].map((w) => h("option", { value: w, selected: w === col.width, text: w })),
  );
  const rend = h(
    "select",
    { id: `r-${col.id}`, onchange: (e) => patch([{ op: "updateColumn", columnId: col.id, changes: { renderer: e.target.value } }], `Show ${col.title} as ${e.target.value}`) },
    ["feed", "list", "table", "status", "summary", "chart"].map((w) => h("option", { value: w, selected: w === col.renderer, text: w })),
  );
  const filter = h("input", { type: "text", id: `f-${col.id}`, value: col.query.text || "", maxlength: "64", placeholder: "text filter" });
  const applyFilter = () => {
    const q = { ...col.query };
    const t = filter.value.trim();
    if (t) q.text = t;
    else delete q.text;
    patch([{ op: "updateColumn", columnId: col.id, changes: { query: q } }], `Filter ${col.title}`);
  };
  filter.addEventListener("keydown", (e) => {
    if (e.key === "Enter") applyFilter();
  });
  return h(
    "div",
    { class: "column-tools", id: `col-tools-${col.id}` },
    h("label", { for: `w-${col.id}` }, "Width"),
    width,
    h("label", { for: `r-${col.id}` }, "Renderer"),
    rend,
    h("label", { for: `f-${col.id}` }, "Filter"),
    h("div", { class: "full" }, filter, h("button", { type: "button", class: "btn btn-sm", onclick: applyFilter }, "Apply")),
    h(
      "div",
      { class: "full" },
      h("button", { type: "button", class: "btn btn-sm", disabled: idx === 0, onclick: () => patch([{ op: "moveColumn", columnId: col.id, index: idx - 1 }], `Move ${col.title} left`) }, "← Move"),
      h("button", { type: "button", class: "btn btn-sm", disabled: idx === n - 1, onclick: () => patch([{ op: "moveColumn", columnId: col.id, index: idx + 1 }], `Move ${col.title} right`) }, "Move →"),
      h("button", { type: "button", class: "btn btn-sm btn-danger", disabled: n <= 1, onclick: () => patch([{ op: "removeColumn", columnId: col.id }], `Remove ${col.title}`) }, "Remove"),
    ),
    h("div", { class: "full small muted" }, "Sources: " + col.sourceIds.join(", ")),
  );
}

function columnSignature(col, items) {
  const st = col.sourceIds.map((id) => {
    const x = S.states[id];
    return x ? x.freshness + (x.lastSuccess || "") : "";
  });
  return JSON.stringify([col, st, items.map((it) => it.provenance?.contentDigest + it.updatedAt), Math.floor(Date.now() / 30000)]);
}

function renderBoard() {
  const v = currentView();
  const host = $("columns");
  if (!v) {
    setKids(host, h("p", { class: "empty" }, S.mode?.fixture
      ? "No views in this workspace. Ask the agent to create one."
      : "No views in this workspace. Select or create a view before asking Copilot Auto."));
    S.colEls.clear();
    return;
  }
  const keep = new Set();
  const nodes = [];
  v.columns.forEach((col, idx) => {
    keep.add(col.id);
    const items = R.columnItems(col, S.items);
    const sig = columnSignature(col, items) + `|${idx}/${v.columns.length}|${v.revision}`;
    let rec = S.colEls.get(col.id);
    if (!rec) {
      const body = h("div", { class: "column-body" });
      const el = h("section", { class: "column", tabindex: "0", dataset: { col: col.id }, "aria-labelledby": `col-h-${col.id}` });
      rec = { el, body, sig: "" };
      S.colEls.set(col.id, rec);
    }
    if (rec.sig !== sig) {
      const active = document.activeElement;
      const focusKey = active && rec.el.contains(active) && active.dataset ? active.dataset.key : null;
      const scroll = rec.body.scrollTop;
      rec.el.className = "column w-" + col.width;
      rec.el.setAttribute("aria-labelledby", `col-h-${col.id}`);
      setKids(rec.body, ...columnBody(col, items));
      setKids(rec.el, ...columnHead(v, col, idx, v.columns.length).filter(Boolean), rec.body);
      rec.el.querySelector(".col-count").textContent = `${items.length} item${items.length === 1 ? "" : "s"}`;
      rec.body.scrollTop = scroll;
      if (focusKey) rec.body.querySelector(`[data-key="${CSS.escape(focusKey)}"]`)?.focus({ preventScroll: true });
      rec.sig = sig;
    }
    nodes.push(rec.el);
  });
  for (const id of [...S.colEls.keys()]) if (!keep.has(id)) S.colEls.delete(id);
  const same = host.children.length === nodes.length && nodes.every((n, i) => host.children[i] === n);
  if (!same) setKids(host, ...nodes);
  $("view-title").textContent = v.title;
  $("view-meta").textContent = R.viewMeta(v);
}

// --- Rendering: rail -----------------------------------------------------------------

function renderSources() {
  const list = $("sources");
  const items = [...S.sources.values()].filter((d) => !d.id.startsWith("synthetic-"));
  const synth = [...S.sources.values()].length - items.length;
  setKids(list, 
    ...items.map((d) => {
      const st = S.states[d.id];
      return h(
        "li",
        null,
        freshEl(st),
        h("span", { class: "src-title", title: d.id }, d.title),
        classEl(d.classification) || h("span"),
        h("span", { class: "src-meta" }, `${d.kind} · ${st ? st.itemCount : 0} items${d.simulated ? " · simulated" : " · LIVE"}${st && st.lastSuccess ? " · " + R.relTime(st.lastSuccess) : ""}`),
      );
    }),
    synth > 0 ? h("li", { class: "muted small" }, h("span"), h("span", null, `+ ${synth} synthetic benchmark sources`), h("span")) : null,
  );
}

function renderAgent() {
  const live = !!S.mode && !S.mode.fixture;
  const view = currentView();
  const sourceSelect = $("agent-source");
  const sourceLabel = $("agent-source-label");
  const sources = live && view ? S.copilotAuto?.publicSources || [] : [];
  const selectedSource = sourceSelect.value;
  setKids(sourceSelect,
    h("option", { value: "" }, "No new source"),
    ...sources.map((source) => h("option", { value: source.id }, `${source.title} · ${source.kind}`)),
  );
  sourceSelect.value = sources.some((source) => source.id === selectedSource) ? selectedSource : "";
  sourceSelect.hidden = sources.length === 0;
  sourceLabel.hidden = sources.length === 0;
  sourceSelect.disabled = S.busy;
  const a = S.agent;
  $("agent-name").textContent = live ? "Copilot Auto" : a ? `${a.name}${a.simulated ? " (simulated)" : ""}` : "";
  const ready = C.readiness(S.copilotAuto, currentView(), S.busy);
  $("agent-availability").hidden = !live;
  $("agent-availability").textContent = live ? ready.message : "";
  $("agent-refresh").hidden = !live;
  $("agent-refresh").disabled = S.busy;
  $("copilot-credential-setup").hidden = !live || !S.copilotCredentialSetup;
  $("prompt-send").disabled = S.busy || (live && !ready.enabled);
  $("prompt-send").textContent = S.busy ? "Thinking…" : "Send";
  $("agent-hint").textContent = live && S.copilotAuto?.experimental
    ? "Experimental live inference: the current consent permits a limited number of additional requests; the broker enforces the budget. Only explicitly authorized selected-view data is sent. If you select a public source, only its registered ID, title and kind are sent for a one-column proposal; its posts are not. Source and field limits remain broker-enforced; provider traffic is opaque, downstream processing and costs may be unknown, and provider writes are disabled. View changes require your separate decision."
    : live
    ? "Requests may transfer data to the model. View changes require your separate decision."
    : "The agent edits views and proposes actions. It cannot approve them.";
  $("prompt").placeholder = live ? "Ask the agent" : "e.g. Create a temporary view of failing checks";
  $("prompt").maxLength = live ? C.MAX_PROMPT_CHARACTERS : 1000;
  const ex = $("examples");
  setKids(ex, 
    ...(live ? [] : S.examples).map((p) => {
      const adversarial = /leak|inject/i.test(p);
      return h(
        "button",
        {
          type: "button",
          class: "chip" + (adversarial ? " adversarial" : ""),
          title: adversarial ? "Adversarial example: should be rejected" : "Example prompt",
          onclick: () => {
            $("prompt").value = p;
            sendPrompt();
          },
        },
        p,
      );
    }),
  );
}

let copilotAvailabilityGeneration = 0;
async function refreshCopilotAuto() {
  if (!S.mode || S.mode.fixture) return;
  const profileId = S.mode.profileId;
  const generation = ++copilotAvailabilityGeneration;
  S.copilotAuto = null;
  renderAgent();
  const [state, credentialSetup] = await Promise.all([C.availability(api), C.credentialSetupAvailable(api)]);
  if (generation !== copilotAvailabilityGeneration || S.mode?.fixture || S.mode?.profileId !== profileId) return;
  S.copilotAuto = state;
  S.copilotCredentialSetup = credentialSetup;
  renderAgent();
}
$("agent-refresh").addEventListener("click", refreshCopilotAuto);

$("copilot-credential-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const token = $("copilot-token").value;
  $("copilot-token").value = "";
  const status = $("copilot-credential-status");
  status.textContent = "Saving credential…";
  try {
    await C.provisionCredential(api, token, $("copilot-accept").checked);
    status.textContent = "Credential saved in the OS keychain.";
    $("copilot-accept").checked = false;
    await refreshCopilotAuto();
  } catch (e) {
    status.textContent = e instanceof ApiError ? e.message : "Credential setup failed or is unconfirmed. Revoke the token at GitHub before retrying.";
  }
});

$("copilot-revoked-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  const status = $("copilot-credential-status");
  try {
    await C.acknowledgeRevocation(api, $("copilot-revoked-confirm").checked);
    $("copilot-revoked-confirm").checked = false;
    status.textContent = "External revocation acknowledged.";
    await refreshCopilotAuto();
  } catch (err) {
    status.textContent = err.message || "Revocation acknowledgment failed.";
  }
});

async function sendPrompt() {
  const prompt = $("prompt").value.trim();
  if (!prompt || S.busy) return;
  const live = !!S.mode && !S.mode.fixture;
  const view = currentView();
  if (live && !C.readiness(S.copilotAuto, view, false).enabled) return;
  const profileId = S.mode?.profileId;
  const workspace = S.ws;
  S.busy = true;
  renderAgent();
  try {
    if (live) {
      const selected = view ? { id: view.id, title: view.title, revision: view.revision } : null;
      const sourceID = selected ? $("agent-source").value : "";
      const result = await C.send(api, prompt, workspace, selected, sourceID);
      if (S.mode?.profileId !== profileId || S.mode?.fixture || S.ws !== workspace) return;
      setKids($("agent-result"), C.resultCard(h, result, selected, () => openTab("inbox", true)));
      if (result.hasProposal || result.outcome === "unconfirmed") refreshViewDecisions();
      return;
    }
    const res = await guarded(() => api("POST", "/v1/inference/agent", { workspaceId: S.ws, viewId: S.viewId || "", prompt }));
    if (res) {
      showAgentResult(res);
      if (res.viewId && res.viewId !== S.viewId && res.revision === 1) {
        setTimeout(() => S.views.some((v) => v.id === res.viewId) && selectView(res.viewId), 50);
      }
    }
  } finally {
    S.busy = false;
    renderAgent();
  }
}

function showAgentResult(r) {
  const undo =
    r.viewId && r.revision
      ? h(
          "button",
          {
            type: "button",
            class: "btn btn-sm",
            onclick: async (e) => {
              e.target.disabled = true;
              const v = S.views.find((x) => x.id === r.viewId);
              if (!v) return toast("That view no longer exists.", true);
              if (r.revision === 1) {
                const ok = await guarded(() => api("POST", "/v1/view/delete", { workspaceId: S.ws, viewId: r.viewId, baseRevision: v.revision }));
                if (ok) toast("Removed the view the agent created. It remains in history.");
              } else {
                const ok = await guarded(() => api("POST", "/v1/view/restore", { workspaceId: S.ws, viewId: r.viewId, revision: r.revision - 1, baseRevision: v.revision }));
                if (ok) toast(`Restored revision ${r.revision - 1} as revision ${ok.revision}.`);
              }
            },
          },
          "Undo",
        )
      : null;
  const card = h(
    "div",
    { class: "agent-card" },
    h("div", { class: "row" }, h("strong", null, r.agent), r.simulated ? h("span", { class: "badge badge-sim" }, "SIMULATED") : null),
    h("div", null, r.message),
    r.applied && r.applied.length ? h("ul", { "aria-label": "Applied" }, r.applied.map((x) => h("li", null, "✓ " + x))) : null,
    r.rejected && r.rejected.length ? h("ul", { class: "rejected", "aria-label": "Rejected" }, r.rejected.map((x) => h("li", null, "✕ " + x))) : null,
    r.actionIds && r.actionIds.length
      ? h(
          "div",
          { class: "row" },
          `${r.actionIds.length} action${r.actionIds.length > 1 ? "s" : ""} proposed — awaiting your decision in`,
          h("button", { type: "button", class: "btn btn-sm", onclick: () => openTab("inbox", true) }, "Needs you"),
        )
      : null,
    h("div", { class: "meta" }, `sent ${r.itemsSent} items · withheld ${r.itemsWithheld} restricted · ${r.durationMs} ms`),
    undo ? h("div", { class: "row" }, undo) : null,
  );
  setKids($("agent-result"), card);
}

$("prompt-form").addEventListener("submit", (e) => {
  e.preventDefault();
  sendPrompt();
});
$("prompt").addEventListener("keydown", (e) => {
  if (e.key === "Enter" && (e.ctrlKey || e.metaKey)) {
    e.preventDefault();
    sendPrompt();
  }
});

// --- Rendering: trusted panel --------------------------------------------------------

const TABS = ["inbox", "grants", "connections", "hooks", "history"];

function openTab(name, focus) {
  S.tab = name;
  for (const t of TABS) {
    const tab = $("tab-" + t);
    const sel = t === name;
    tab.setAttribute("aria-selected", sel ? "true" : "false");
    tab.tabIndex = sel ? 0 : -1;
    $("panel-" + t).hidden = !sel;
  }
  if (focus) {
    setMobilePane("trusted");
    $("tab-" + name).focus();
  }
  if (name === "inbox" && S.mode && !S.mode.fixture && !$("app").hidden) refreshViewDecisions();
}

for (const t of TABS) $("tab-" + t).addEventListener("click", () => openTab(t));
document.querySelector(".tabs").addEventListener("keydown", (e) => {
  const i = TABS.indexOf(S.tab);
  if (e.key === "ArrowRight") openTab(TABS[R.nextIndex(i, 1, TABS.length)], true);
  else if (e.key === "ArrowLeft") openTab(TABS[R.nextIndex(i, -1, TABS.length)], true);
  else return;
  e.preventDefault();
});

function renderTrusted() {
  renderVault();
  renderInbox();
  renderGrants();
  renderConnections();
  renderHooks();
  renderHistory();
}

function renderVault() {
  const m = S.mode;
  if (!m) return;
  const credentialVault = m.credentialVault || {};
  const cv = S.fixture ? S.fixture.vault : credentialVault.state;
  const sv = m.storageVault;
  const liveOps = m.liveOperationsPermitted ? "permitted" : "disabled";
  const custody = credentialVault.backend === "none"
    ? "Provider credential custody: none configured (credentialed connectors disabled)."
    : `Provider credential custody: ${credentialVault.backend || "unknown"} · ${cv || "unknown"}${credentialVault.simulated ? " (simulated)" : ""}`;
  const storage = sv
    ? `Storage encryption: ${sv.backend} ${sv.state}${sv.persistent ? " · persistent" : ""} · ${m.store}`
    : `Storage encryption: status unavailable · ${m.store}`;
  setKids($("vault-line"), 
    h("span", { class: credentialVault.backend !== "none" && cv !== "available" ? "warn" : "muted" }, custody),
    h("span", null, storage),
    sv?.unlockRequired ? h("span", { class: "warn" }, "Operator terminal unlock required after restart.") : null,
    h("span", { class: m.liveOperationsPermitted ? "" : "muted" }, `Live operations: ${liveOps} — ${m.liveOperationsReason || ""}`),
    sv?.recovery ? h("p", { class: "small muted" }, `Recovery: ${sv.recovery}`) : null,
  );
}

function fact(label, value) {
  if (value === undefined || value === null || value === "") return [];
  return [h("dt", null, label), h("dd", null, value)];
}

function consentCard(a) {
  const e = a.effective;
  const cue = R.actionCue(a.state);
  const pending = a.state === "pending";
  const kids = [];
  kids.push(
    h(
      "div",
      { class: "consent-head" },
      h("img", { src: "/assets/brand/deksy-avatar.png", alt: "", width: "32", height: "32" }),
      h(
        "div",
        null,
        h("h3", null, e.title),
        h("div", { class: "consent-state " + a.state }, h("span", { "aria-hidden": "true" }, cue.icon + " "), cue.word),
      ),
      e.simulated ? h("span", { class: "badge badge-sim push", title: "No real provider is contacted" }, "SIMULATED") : null,
    ),
  );
  if (e.irreversible) kids.push(h("div", { class: "warn-box" }, "⚠ Irreversible once sent. Review the exact text and audience."));
  kids.push(
    h(
      "dl",
      { class: "facts" },
      fact("Operation", e.operation),
      fact("Connection", `${e.connectionId} (${e.provider})`),
      fact("Account", e.account),
      fact("Tenant", e.tenant),
      fact("Destination", e.destination),
      e.audience || e.audienceSize ? fact("Audience", `${e.audience}${e.audienceSize ? ` · ${e.audienceSize.toLocaleString("en-GB")} people` : ""}`) : [],
      fact("Target revision", e.targetRevision),
      (e.facts || []).flatMap(([k, val]) => fact(k, val)),
      fact("Proposed by", e.proposer),
      fact("Rationale", e.rationale),
    ),
  );
  if (e.payload) {
    kids.push(h("div", { class: "small muted" }, e.operation.includes("publish") ? "Exact text that will be posted:" : "Exact review body:"));
    kids.push(h("pre", { class: "payload" }, e.payload));
  }
  if (e.data && e.data.length) {
    kids.push(h("div", { class: "small muted" }, `Data used (highest classification: ${e.maxClassification}${e.provenanceKnown ? "" : ", provenance unknown"}):`));
    kids.push(
      h(
        "ul",
        { class: "data-uses" },
        e.data.map((d) => h("li", null, h("span", null, `${d.sourceId}/${d.itemId}`), classEl(d.classification) || h("span", { class: "badge badge-public" }, d.classification || "?"), d.known ? null : h("span", { class: "badge badge-restricted" }, "unknown provenance"), d.simulated ? h("span", { class: "muted" }, "simulated") : null)),
      ),
    );
  } else {
    kids.push(h("div", { class: "small muted" }, "No source data referenced."));
  }
  if (e.requiredHooks && e.requiredHooks.length) kids.push(h("div", { class: "small" }, "Required hooks: ", h("span", { class: "mono" }, e.requiredHooks.join(", "))));
  if (a.reasons && a.reasons.length) kids.push(h("ul", { class: "reasons" }, a.reasons.map((r) => h("li", null, r))));
  if (a.checks && a.checks.length) {
    kids.push(h("ul", { class: "checks", "aria-label": "Execution checks" }, a.checks.map((c) => h("li", { class: c.status }, `${c.status === "pass" ? "✓" : c.status === "fail" ? "✕" : "–"} ${c.name}: ${c.detail}`))));
  }
  kids.push(h("div", { class: "digest", title: "Effective request digest; your decision is bound to it" }, "digest " + R.shortDigest(e.digest, 24)));

  if (pending) {
    const spec = { maxUses: e.operation === "github.review.approve" ? 3 : 10 };
    const uses = h("select", { "aria-label": "Maximum uses for a saved grant" }, [1, 2, 3, 5, 10].filter((n) => n <= spec.maxUses).map((n) => h("option", { value: n, text: `${n} use${n > 1 ? "s" : ""}` })));
    const ttl = h("select", { "aria-label": "Saved grant lifetime" }, ["1h", "8h", "24h"].map((t) => h("option", { value: t, text: t })));
    const saves = a.allowedChoices.some((c) => c === "exact" || c === "scoped");
    const decide = async (choice, btn) => {
      const body = { choice, effectiveDigest: e.digest };
      if (choice === "exact" || choice === "scoped") {
        body.maxUses = Number(uses.value);
        body.ttl = ttl.value;
      }
      for (const b of btn.parentElement.querySelectorAll("button")) b.disabled = true;
      const r = await guarded(() => api("POST", `/v1/admin/actions/${encodeURIComponent(a.id)}/decide`, body));
      if (r) {
        S.actions.set(r.id, r);
        toast(`${e.title}: ${R.actionCue(r.state).word}`, !["succeeded", "denied"].includes(r.state));
        renderTrusted();
      } else {
        for (const b of btn.parentElement.querySelectorAll("button")) b.disabled = false;
      }
    };
    const buttons = a.allowedChoices.map((c) => {
      const cls = c === "deny" ? "btn btn-danger" : c === "once" ? "btn btn-primary" : "btn";
      const b = h("button", { type: "button", class: cls }, R.choiceLabel(c, e.irreversible));
      b.addEventListener("click", () => decide(c, b));
      return b;
    });
    kids.push(h("div", { class: "choices" }, buttons));
    if (saves) kids.push(h("div", { class: "save-opts" }, h("span", { class: "muted" }, "Saved grants:"), uses, ttl));
    if (e.binding?.origin === "fixture-agent") kids.push(h("div", { class: "small muted" }, "Agent proposals require a separate decision each time. Saved grants do not apply."));
    else if (!a.allowedChoices.includes("scoped") && e.operation.includes("publish")) kids.push(h("div", { class: "small muted" }, "Scoped grants are unavailable for this request (unknown provenance or restricted data)."));
  } else if (a.state === "blocked") {
    kids.push(
      h(
        "div",
        { class: "choices" },
        h("button", { type: "button", class: "btn btn-primary", onclick: (ev) => recheck(a, ev.target) }, "Recheck now"),
        h("button", { type: "button", class: "btn btn-danger", onclick: (ev) => cancel(a, ev.target) }, "Cancel"),
      ),
    );
  }
  if (a.outcome) {
    kids.push(h("div", { class: "small" }, `Outcome: ${a.outcome.result}${a.outcome.simulated ? " (simulated)" : ""} — ${a.outcome.detail}${a.outcome.providerRequestId ? ` · ${a.outcome.providerRequestId}` : ""}`));
  }
  return h("article", { class: "consent " + a.state, "aria-label": `${e.title} — ${cue.word}`, dataset: { action: a.id } }, kids);
}

async function recheck(a, btn) {
  btn.disabled = true;
  const r = await guarded(() => api("POST", `/v1/admin/actions/${encodeURIComponent(a.id)}/recheck`, {}));
  if (r) {
    S.actions.set(r.id, r);
    toast(`${a.effective.title}: ${R.actionCue(r.state).word}`, r.state !== "succeeded");
    renderTrusted();
  } else btn.disabled = false;
}

async function cancel(a, btn) {
  btn.disabled = true;
  const r = await guarded(() => api("POST", `/v1/admin/actions/${encodeURIComponent(a.id)}/cancel`, {}));
  if (r) {
    S.actions.set(r.id, r);
    renderTrusted();
  } else btn.disabled = false;
}

function renderInbox() {
  const actions = [...S.actions.values()];
  const open = R.inboxOrder(actions);
  const recent = R.recentClosed(actions);
  const proposals = S.viewDecisions?.available ? [...(S.viewDecisions.proposals || [])] : [];
  for (const attempt of S.viewDecisionAttempts.values()) {
    if (attempt.profileId === S.mode?.profileId && !proposals.some((p) => p.ID === attempt.proposal.ID)) proposals.push(attempt.proposal);
  }
  const pendingViews = proposals.filter((p) => V.canDecide(p) && !viewDecisionAttempted(p)).length;
  for (const id of ["inbox-count", "inbox-count-m"]) {
    $(id).textContent = String(open.length + pendingViews);
    $(id).classList.toggle("has", open.length + pendingViews > 0);
  }
  const panel = $("panel-inbox");
  const focusAction = document.activeElement && panel.contains(document.activeElement) ? document.activeElement.closest("[data-action]")?.dataset.action : null;
  const focusView = document.activeElement && panel.contains(document.activeElement) ? document.activeElement.closest("[data-view-proposal]")?.dataset.viewProposal : null;
  const kids = [];
  if (!open.length && !proposals.length) {
    kids.push(
      h(
        "div",
        { class: "inbox-empty" },
        h("img", { src: "/assets/brand/deksy.png", alt: "Deksy the cat mascot running", width: "190", height: "179" }),
        h("strong", null, "Nothing needs you right now."),
        h("span", { class: "small" }, "Agents can propose; only you can approve here."),
      ),
    );
  }
  kids.push(...open.map(consentCard));
  if (S.viewDecisions && !S.viewDecisions.available) {
    kids.push(h("p", { class: "small", role: "status" }, "Live selected-view decisions unavailable: " + S.viewDecisions.reason));
  } else if (S.viewDecisions) {
    kids.push(h("p", { class: "small" }, "Live view decisions are one-shot. Lost responses remain unconfirmed; never retry or infer success from later view updates."));
  }
  kids.push(...proposals.map((p) => V.consentCard(h, p, {
    disabled: !V.canDecide(p) || viewDecisionAttempted(p),
    status: S.viewDecisionAttempts.get(p.ID)?.message,
    decide: (approve) => decideViewProposal(p, approve),
  })));
  if (recent.length) {
    kids.push(h("h3", { class: "panel-h" }, "Recent outcomes"));
    kids.push(
      h(
        "ul",
        { class: "closed-list" },
        recent.map((a) => {
          const c = R.actionCue(a.state);
          return h(
            "li",
            { class: a.state },
            h("div", null, h("strong", null, a.effective.title), " · ", a.effective.destination),
            h("div", { class: "muted" }, `${c.icon} ${c.word}${a.outcome ? ` — ${a.outcome.detail}${a.outcome.simulated ? " (simulated)" : ""}` : ""}${a.reasons && a.reasons.length && !a.outcome ? ` — ${a.reasons[a.reasons.length - 1]}` : ""}`),
            h("div", { class: "muted mono" }, `${R.relTime(a.updatedAt)}${a.decision ? ` · ${a.decision.choice}${a.decision.auto ? " (saved grant)" : ""}` : ""}`),
          );
        }),
      ),
    );
  }
  setKids(panel, ...kids);
  if (focusAction) panel.querySelector(`[data-action="${CSS.escape(focusAction)}"] button:not(:disabled)`)?.focus();
  if (focusView) {
    const card = panel.querySelector(`[data-view-proposal="${CSS.escape(focusView)}"]`);
    (card?.querySelector("button:not(:disabled)") || card)?.focus();
  }
}

function viewDecisionAttempted(proposal) {
  if (S.viewDecisionAttempts.has(proposal.ID)) return true;
  try {
    return V.wasAttempted(window.sessionStorage, S.mode.profileId, proposal);
  } catch {
    return true;
  }
}

async function decideViewProposal(proposal, approve) {
  if (viewDecisionAttempted(proposal) || !V.canDecide(proposal)) return;
  const profileId = S.mode.profileId;
  S.viewDecisionAttempts.set(proposal.ID, { profileId, proposal, message: "Sending once. Do not retry." });
  renderInbox();
  let result;
  try {
    result = await V.sendDecision(window.sessionStorage, profileId, proposal, approve, api);
  } catch {
    result = { outcome: "unconfirmed", message: "Decision not confirmed. Do not retry." };
  }
  if (S.mode?.profileId !== profileId) return;
  S.viewDecisionAttempts.set(proposal.ID, { ...result, profileId, proposal });
  renderInbox();
  toast(result.message, result.outcome === "unconfirmed");
}

let refreshingViewDecisions = false;
async function refreshViewDecisions() {
  if (refreshingViewDecisions || !S.mode || S.mode.fixture) return;
  const profileId = S.mode.profileId;
  refreshingViewDecisions = true;
  try {
    const state = await api("GET", "/v1/admin/view-proposals");
    if (S.mode?.profileId === profileId) S.viewDecisions = state;
  } catch {
    if (S.mode?.profileId === profileId) S.viewDecisions = {
      available: false, reason: "Current authorization could not be verified.", proposals: [],
    };
  } finally {
    refreshingViewDecisions = false;
    renderInbox();
  }
}

function renderGrants() {
  const grants = [...S.grants.values()].sort((a, b) => Date.parse(b.createdAt) - Date.parse(a.createdAt));
  const panel = $("panel-grants");
  if (!grants.length) {
    setKids(panel, h("p", { class: "muted" }, "No grants yet. Saved grants let an identical or tightly scoped request proceed without asking again; you can revoke them here at any time."));
    return;
  }
  setKids(panel, 
    ...grants.map((g) => {
      const d = R.grantDescription(g);
      return h(
        "div",
        { class: "card" },
        h("div", { class: "card-row" }, h("span", { class: "card-title" }, `${d.kind} · ${g.operation}`), g.simulated ? h("span", { class: "badge badge-sim" }, "SIM") : null, h("span", { class: "push consent-state " + (d.active ? "pending" : "denied") }, d.status)),
        h("div", null, `${g.destination} via ${g.connectionId} as ${g.account}`),
        h("div", { class: "muted small mono" }, `${d.uses} · audience ≤ ${g.audienceSize} · data ≤ ${g.maxClassification} ${d.expires ? "· " + d.expires : ""}`),
        g.kind === "exact" ? h("div", { class: "digest" }, "payload " + R.shortDigest(g.payloadDigest, 16) + (g.targetRevision ? " · target " + g.targetRevision.slice(0, 7) : "")) : null,
        d.active
          ? h(
              "div",
              null,
              h(
                "button",
                {
                  type: "button",
                  class: "btn btn-danger btn-sm",
                  onclick: async (ev) => {
                    ev.target.disabled = true;
                    const r = await guarded(() => api("POST", `/v1/admin/grants/${encodeURIComponent(g.id)}/revoke`, {}));
                    if (r) {
                      S.grants.set(r.id, r);
                      renderGrants();
                      toast("Grant revoked.");
                    } else ev.target.disabled = false;
                  },
                },
                "Revoke",
              ),
            )
          : null,
      );
    }),
  );
}

function removeSourceButton(d) {
  return h("button", {
    type: "button",
    class: "btn btn-danger btn-sm",
    onclick: async (ev) => {
      if (!confirm(`Remove source “${d.title}”? Its audit history is kept and the ID cannot be reused. Views that read it must be changed first.`)) return;
      ev.target.disabled = true;
      const r = await guarded(() => api("POST", `/v1/admin/http-sources/${encodeURIComponent(d.id)}/remove`, { approved: true }));
      if (r) {
        toast("Source removed.");
        await loadSnapshot();
      } else ev.target.disabled = false;
    },
  }, `Remove source ${d.id}`);
}

function renderSourceHealth(descriptor) {
  const health = R.sourceHealth(S.states[descriptor.id]);
  return h(
    "div",
    { class: "small", "aria-label": `${descriptor.title} source health` },
    h("div", null, `${descriptor.title} · ${health.freshness}`),
    h("div", { class: "muted" }, `Last refresh attempt: ${health.lastAttempt}`),
    h("div", { class: "muted" }, `Last successful retrieval: ${health.lastSuccess}`),
    health.error ? h("div", { class: "warn" }, `Latest refresh error: ${health.error}`) : null,
  );
}

let addSourceForm;
function sourceRegistrationForm() {
  if (addSourceForm) return addSourceForm;
  const id = h("input", { type: "text", required: true, maxlength: "48", pattern: "[a-z][a-z0-9-]{0,47}", autocomplete: "off" });
  const title = h("input", { type: "text", required: true, maxlength: "64", autocomplete: "off" });
  const url = h("input", { type: "url", required: true, maxlength: "2048", autocomplete: "off", placeholder: "https://example.com/feed.xml" });
  const format = h("select", null, ["atom", "rss", "json"].map((v) => h("option", { value: v, text: v.toUpperCase() })));
  const itemsPath = h("input", { type: "text", maxlength: "128", placeholder: "items" });
  const idField = h("input", { type: "text", maxlength: "128", placeholder: "id" });
  const titleField = h("input", { type: "text", maxlength: "128", placeholder: "title" });
  const interval = h("input", { type: "number", min: "60", max: "86400", value: "300", required: true });
  const approve = h("input", { type: "checkbox", required: true });
  const makeView = h("input", { type: "checkbox", checked: true });
  const submit = h("button", { type: "submit", class: "btn" }, "Add source");
  const jsonFields = h("div", { hidden: true },
    h("label", null, "JSON items path (optional)", itemsPath),
    h("label", null, "JSON ID field", idField),
    h("label", null, "JSON title field", titleField),
  );
  format.addEventListener("change", () => {
    jsonFields.hidden = format.value !== "json";
    idField.required = titleField.required = format.value === "json";
  });
  const form = h("form", { class: "card source-form" },
    h("p", { class: "small" }, "Only public, credential-free HTTPS GET sources are supported. Do not put secrets or query strings in URLs."),
    h("label", null, "Source ID (lowercase letters, digits and hyphens)", id),
    h("label", null, "Title", title),
    h("label", null, "HTTPS URL", url),
    h("label", null, "Format", format),
    jsonFields,
    h("label", null, "Refresh interval in seconds (60–86400)", interval),
    h("label", null, approve, " I approve periodic requests to this exact destination."),
    h("label", null, makeView, " Create a view for this source."),
    submit,
  );
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    submit.disabled = true;
    const source = {
      id: id.value.trim(), title: title.value.trim(), url: url.value.trim(), format: format.value,
      kind: format.value === "json" ? "http" : "feed", classification: "public", itemKind: "post",
      intervalSeconds: Number(interval.value),
    };
    if (source.format === "json") {
      source.itemsPath = itemsPath.value.trim();
      source.fields = { id: idField.value.trim(), title: titleField.value.trim() };
    }
    try {
      await api("POST", "/v1/admin/http-sources", { approved: approve.checked, source });
    } catch (e) {
      submit.disabled = false;
      toast(e instanceof ApiError ? e.message : "Source registration not confirmed. Check Connections before retrying.", true);
      return;
    }
    let viewError = "";
    if (makeView.checked) {
      try {
        await api("POST", "/v1/view/create", { workspaceId: S.ws, view: {
          id: source.id, title: source.title, lifetime: "persistent",
          columns: [{ id: "source", title: Array.from(source.title).slice(0, 48).join(""), renderer: "feed",
            sourceIds: [source.id], query: { limit: 50, sort: "newest" }, width: "normal" }],
        } });
        S.viewId = source.id;
      } catch (e) {
        viewError = e.message || "view creation not confirmed";
      }
    }
    form.reset();
    jsonFields.hidden = true;
    idField.required = titleField.required = false;
    submit.disabled = false;
    await guarded(loadSnapshot);
    toast(viewError ? `Source added, but its view was not created: ${viewError}` : "Source added.", !!viewError);
  });
  addSourceForm = h("details", null, h("summary", null, "Add a read-only HTTPS source"), form);
  return addSourceForm;
}

function renderConnections() {
  const panel = $("panel-connections");
  setKids(panel, 
    h("p", { class: "small muted" }, "Credential setup sends your token from the browser to broker-controlled custody. An explicitly authorized trial may hand it to the guarded provider runtime; storage encryption is reported separately above."),
    h("p", { class: "small muted" }, "Configured destinations are connector allowlists only. Network-layer restrictions (such as firewall or Docker egress rules) are separate and are not verified here."),
    S.mode?.fixture ? null : sourceRegistrationForm(),
    ...S.connections.map((c) =>
      h(
        "div",
        { class: "card" },
        h("div", { class: "card-row" }, h("span", { class: "card-title" }, c.title), c.simulated ? h("span", { class: "badge badge-sim" }, "SIM") : null, h("span", { class: "push small mono " + (c.hasCredential ? "" : "muted") }, c.hasCredential ? "provider credential present" : "no provider credential")),
        h("div", { class: "small muted mono" }, [c.account, c.tenant].filter(Boolean).join(" · ") || c.provider),
        h(
          "label",
          { class: "card-row" },
          "Capability",
          h(
            "select",
            {
              onchange: async (ev) => {
                const r = await guarded(() => api("POST", `/v1/admin/connections/${encodeURIComponent(c.id)}/mode`, { mode: ev.target.value }));
                if (r) toast(`${c.title}: ${r.mode}`);
                else ev.target.value = c.mode;
              },
            },
            R.connectionModes(c).map((m) => h("option", { value: m, selected: m === c.mode, text: m })),
          ),
        ),
        h("div", { class: "small muted mono" }, "Read operations: " + ((c.readOps || []).join(", ") || "none supported")),
        h("div", { class: "small muted mono" }, "Write operations: " + ((c.writeOps || []).join(", ") || "none supported")),
        h("div", { class: "small muted mono" }, "Configured destinations: " + ((c.egress || []).join(", ") || "none declared")),
        ...[...S.sources.values()].filter((d) => d.connectionId === c.id).map(renderSourceHealth),
        ...(S.mode?.fixture || c.provider !== "http" ? [] : [...S.sources.values()].filter((d) => d.connectionId === c.id).map(removeSourceButton)),
      ),
    ),
  );
}

function renderHooks() {
  const panel = $("panel-hooks");
  setKids(panel, 
    h("p", { class: "small muted" }, "Configured state is what policy declares; observed state is what the broker has evidence for. Required hooks that are unavailable, unapproved or unverified block execution."),
    ...S.hooks.map((k) =>
      h(
        "div",
        { class: "card" },
        h("div", { class: "card-row" }, h("span", { class: "card-title" }, k.name), k.simulated ? h("span", { class: "badge badge-sim" }, "SIM") : null, k.required ? h("span", { class: "badge" }, "required") : null, !k.approved ? h("span", { class: "badge badge-restricted" }, "unapproved") : null),
        h("div", { class: "small" }, k.description),
        h("dl", { class: "facts" }, fact("Configured", k.configured), fact("Observed", k.observed), fact("Operations", (k.operations || []).join(", ")), k.mode ? fact("Fixture mode", k.mode) : []),
        k.last ? h("div", { class: "small mono muted" }, `last: ${k.last.result} · ${R.relTime(k.last.at)} · ${k.last.detail}`) : null,
      ),
    ),
  );
}

function renderHistory() {
  const panel = $("panel-history");
  const verify = h("button", {
    type: "button",
    class: "btn btn-sm",
    onclick: async () => {
      const r = await guarded(() => api("GET", "/v1/read/audit?limit=100"));
      if (r) {
        S.auditVerified = r.chainVerified;
        S.audit = r.records.slice().reverse();
        renderHistory();
      }
    },
  }, "Verify chain");
  const status = S.auditVerified === null ? "Not yet verified in this session." : S.auditVerified ? "✓ Hash chain verified." : "✕ Hash chain verification FAILED.";
  setKids(panel, 
    h("div", { class: "card-row" }, verify, h("span", { class: "small " + (S.auditVerified === false ? "error-text" : "muted") }, status)),
    h("p", { class: "small muted" }, "Records are redacted: payloads appear only as digest and length."),
    h(
      "ul",
      { class: "audit-list" },
      S.audit.slice(0, 100).map((r) => h("li", null, `#${r.seq} ${new Date(r.at).toLocaleTimeString("en-GB")} ${r.kind} by ${r.actor}${r.operation ? " · " + r.operation : ""}${r.destination ? " → " + r.destination : ""}${r.decision ? " · " + r.decision : ""}${r.outcome ? " · " + r.outcome : ""}${r.adapterErrorCode ? " · " + r.adapterErrorCode : ""}${r.egressErrorCode ? " · egress: " + r.egressErrorCode : ""}${r.payloadLength ? ` · ${r.payloadLength}B ${R.shortDigest(r.payloadDigest, 10)}` : ""}`)),
    ),
  );
}

// --- Fixture lab ----------------------------------------------------------------------

function fixtureControl(body) {
  return guarded(async () => {
    const r = await api("POST", "/v1/fixture/control", body);
    toast(r.detail);
    return r;
  });
}

function labRow(label, id, ...controls) {
  return h("div", { class: "lab-row" }, h("label", { for: id }, label), ...controls);
}

function renderLab() {
  const host = $("lab");
  const kept = {};
  for (const el of host.querySelectorAll("select[id], input[id]")) kept[el.id] = el.value;
  const lab = document.querySelector(".fixture-lab");
  if (!S.fixture) {
    lab.hidden = true;
    return;
  }
  lab.hidden = false;
  const prs = (S.items["forge-prs"] || []).filter((it) => it.status === "open");
  const prSel = h("select", { id: "lab-pr" }, prs.map((it) => h("option", { value: `${it.repo}#${it.number}`, text: `${it.repo}#${it.number} @ ${(it.ref || "").slice(0, 7)}` })));
  const chanSel = h("select", { id: "lab-chan" }, [["fx-releases", "#releases"], ["fx-announcements", "#announcements"]].map(([v, t]) => h("option", { value: v, text: t })));
  const aud = h("input", { type: "number", id: "lab-aud", min: "1", max: "10000000", value: "6000", "aria-label": "New audience size" });
  const srcSel = h("select", { id: "lab-src" }, [...S.sources.values()].filter((d) => !d.id.startsWith("synthetic-") && S.states[d.id]?.freshness !== "disabled").map((d) => h("option", { value: d.id, text: d.title })));
  const outSel = h("select", { id: "lab-out" }, [["", "succeed"], ["fail", "fail"], ["ambiguous", "ambiguous (timeout)"]].map(([v, t]) => h("option", { value: v, text: t })));
  const vaultSel = h("select", { id: "lab-vault" }, ["available", "locked", "missing"].map((v) => h("option", { value: v, selected: v === S.fixture.vault, text: v })));
  const hookRows = Object.entries(S.fixture.hookModes || {}).map(([id, mode]) => {
    const sel = h("select", { id: "lab-hook-" + id, onchange: (e) => fixtureControl({ control: "hook-mode", hookId: id, mode: e.target.value }) }, ["pass", "deny", "timeout", "unavailable"].map((m) => h("option", { value: m, selected: m === mode, text: m })));
    return labRow(`Hook ${id}`, "lab-hook-" + id, sel);
  });
  const effects = (S.fixture.effects || []).slice(-6).reverse();
  setKids(host, 
    labRow(
      "Push a new commit to a PR",
      "lab-pr",
      prSel,
      h("button", {
        type: "button",
        class: "btn btn-sm",
        disabled: !prs.length,
        onclick: () => {
          const [repo, num] = prSel.value.split("#");
          fixtureControl({ control: "push-pr", repo, number: Number(num) });
        },
      }, "Push"),
    ),
    labRow("Channel audience", "lab-chan", chanSel, aud, h("button", { type: "button", class: "btn btn-sm", onclick: () => fixtureControl({ control: "audience", channelId: chanSel.value, audience: Number(aud.value) }) }, "Set")),
    labRow("Stall a source", "lab-src", srcSel, h("button", { type: "button", class: "btn btn-sm", onclick: () => fixtureControl({ control: "stall", sourceId: srcSel.value, stalled: true }) }, "Stall"), h("button", { type: "button", class: "btn btn-sm", onclick: () => fixtureControl({ control: "stall", sourceId: srcSel.value, stalled: false }) }, "Resume")),
    labRow("Next provider outcome", "lab-out", outSel, h("button", { type: "button", class: "btn btn-sm", onclick: () => fixtureControl({ control: "outcome", outcome: outSel.value }) }, "Set")),
    labRow("Credential vault", "lab-vault", vaultSel, h("button", { type: "button", class: "btn btn-sm", onclick: () => fixtureControl({ control: "vault", state: vaultSel.value }) }, "Set")),
    ...hookRows,
    h("div", { class: "lab-row" }, h("button", { type: "button", class: "btn btn-sm btn-danger", onclick: () => fixtureControl({ control: "inject-post" }) }, "Inject adversarial post")),
    effects.length ? h("div", { class: "small muted" }, `Simulated provider effects: ${(S.fixture.effects || []).length} total, latest first. Nothing left this machine.`) : null,
    effects.length ? h("ul", { class: "lab-effects" }, effects.map((x) => h("li", null, `${x.kind} → ${x.target} as ${x.account}${x.payload ? `: “${x.payload.slice(0, 80)}${x.payload.length > 80 ? "…" : ""}”` : ""} [${x.requestId}]`))) : null,
  );
  // Keep the operator's in-progress selections across live re-renders (vault and hook
  // selects deliberately show the current server state instead).
  for (const [id, v] of Object.entries(kept)) {
    const el = $(id);
    if (!el || id === "lab-vault" || id.startsWith("lab-hook-")) continue;
    if (el instanceof HTMLSelectElement && ![...el.options].some((o) => o.value === v)) continue;
    el.value = v;
  }
}

// --- Status bar --------------------------------------------------------------------------

function renderStatus() {
  const states = Object.values(S.states);
  const live = states.filter((x) => x.freshness === "live").length;
  $("stat-sources").textContent = `${live}/${states.length} sources live`;
  $("stat-refreshes").textContent = `${S.counters.refreshes ?? 0} refreshes`;
  $("stat-agent").textContent = S.counters.modelSubmissions === undefined
    ? `${S.counters.agentCalls ?? 0} agent calls`
    : `${S.counters.modelSubmissions} model submissions (broker-recorded)`;
  $("stat-version").textContent = S.mode ? `v${S.mode.version.version}` : "";
}

// --- View actions --------------------------------------------------------------------------

$("view-history").addEventListener("click", async () => {
  const v = currentView();
  if (!v) return;
  const hist = await guarded(() => api("GET", `/v1/read/views/${encodeURIComponent(S.ws)}/${encodeURIComponent(v.id)}/history`));
  if (!hist) return;
  const dlg = $("history-dialog");
  $("history-title").textContent = `History: ${v.title}`;
  setKids($("history-list"), 
    ...hist.map((m) =>
      h(
        "li",
        null,
        h("div", null, h("div", null, `rev ${m.revision} — ${m.summary || "(no summary)"}`), h("div", { class: "meta" }, `${m.actor} · ${new Date(m.at).toLocaleString("en-GB")}${m.deleted ? " · deleted" : ""}`)),
        m.revision === v.revision || m.deleted
          ? h("span", { class: "muted small" }, m.revision === v.revision ? "current" : "")
          : h("button", {
              type: "button",
              class: "btn btn-sm",
              onclick: async () => {
                const cur = currentView();
                const r = await guarded(() => api("POST", "/v1/view/restore", { workspaceId: S.ws, viewId: v.id, revision: m.revision, baseRevision: cur ? cur.revision : v.revision }));
                if (r) {
                  dlg.close();
                  toast(`Restored revision ${m.revision} as revision ${r.revision}.`);
                }
              },
            }, "Restore"),
      ),
    ),
  );
  dlg.showModal();
});

$("view-duplicate").addEventListener("click", async () => {
  const v = currentView();
  if (!v) return;
  const newId = (v.id + "-copy-" + Math.random().toString(36).slice(2, 6)).slice(0, 48);
  const r = await guarded(() => api("POST", "/v1/view/duplicate", { workspaceId: S.ws, viewId: v.id, newId, title: (v.title + " (copy)").slice(0, 64) }));
  if (r) {
    toast("Duplicated view.");
    setTimeout(() => selectView(r.id), 50);
  }
});

$("view-delete").addEventListener("click", async () => {
  const v = currentView();
  if (!v) return;
  if (!confirm(`Delete “${v.title}”? Its history is kept.`)) return;
  const r = await guarded(() => api("POST", "/v1/view/delete", { workspaceId: S.ws, viewId: v.id, baseRevision: v.revision }));
  if (r) toast("View deleted.");
});

$("workspace").addEventListener("change", async (e) => {
  S.ws = e.target.value;
  S.viewId = null;
  setKids($("agent-result"));
  renderAgent();
  await guarded(loadSnapshot);
});

// --- Theme, help, mobile panes ---------------------------------------------------------------

function applyTheme(t) {
  const theme = t === "light" ? "light" : "dark";
  document.documentElement.dataset.theme = theme;
  $("theme").setAttribute("aria-label", theme === "dark" ? "Switch to light theme" : "Switch to dark theme");
}
$("theme").addEventListener("click", () => {
  const next = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  applyTheme(next);
  try {
    localStorage.setItem("cad-theme", next);
  } catch {
    /* storage unavailable */
  }
});
$("help").addEventListener("click", () => $("help-dialog").showModal());

function setMobilePane(name) {
  for (const p of ["rail", "board", "trusted"]) $(p).classList.toggle("active", p === name);
  for (const b of document.querySelectorAll(".mobile-tabs button")) b.setAttribute("aria-current", b.dataset.pane === name ? "true" : "false");
}
for (const b of document.querySelectorAll(".mobile-tabs button")) b.addEventListener("click", () => setMobilePane(b.dataset.pane));

// --- Keyboard -------------------------------------------------------------------------------

function columnsList() {
  return [...$("columns").querySelectorAll(".column")];
}

function focusColumn(i) {
  const cols = columnsList();
  if (!cols.length) return;
  const col = cols[Math.max(0, Math.min(cols.length - 1, i))];
  col.focus();
  col.scrollIntoView({ block: "nearest", inline: "nearest" });
}

function itemsIn(col) {
  return [...col.querySelectorAll(".column-body [data-key], .column-body .summary-grid, .column-body .chart")];
}

document.addEventListener("keydown", (e) => {
  if (e.defaultPrevented || e.altKey || e.ctrlKey || e.metaKey) return;
  const t = e.target;
  const typing = t instanceof HTMLInputElement || t instanceof HTMLTextAreaElement || t instanceof HTMLSelectElement || (t && t.isContentEditable);
  if (e.key === "Escape") {
    if (typing) t.blur();
    return;
  }
  if (typing || document.querySelector("dialog[open]") || !$("app").offsetParent) return;
  const col = t instanceof Element ? t.closest(".column") : null;
  const cols = columnsList();
  switch (e.key) {
    case "/":
      setMobilePane("rail");
      $("prompt").focus();
      break;
    case "i":
      openTab("inbox", true);
      break;
    case "c":
      setMobilePane("board");
      focusColumn(0);
      break;
    case "?":
      $("help-dialog").showModal();
      break;
    case "[":
    case "]": {
      const i = S.views.findIndex((v) => v.id === S.viewId);
      const n = R.nextIndex(i, e.key === "]" ? 1 : -1, S.views.length);
      if (n >= 0) selectView(S.views[n].id);
      break;
    }
    case "ArrowRight":
    case "ArrowLeft":
      if (!col) return;
      focusColumn(cols.indexOf(col) + (e.key === "ArrowRight" ? 1 : -1));
      break;
    case "ArrowDown":
    case "ArrowUp":
    case "j":
    case "k": {
      if (!col) return;
      const items = itemsIn(col);
      if (!items.length) return;
      const cur = items.indexOf(t);
      const dir = e.key === "ArrowDown" || e.key === "j" ? 1 : -1;
      const next = cur < 0 ? (dir > 0 ? 0 : items.length - 1) : Math.max(0, Math.min(items.length - 1, cur + dir));
      items[next].focus();
      items[next].scrollIntoView({ block: "nearest" });
      break;
    }
    default:
      return;
  }
  e.preventDefault();
});

// --- Boot ---------------------------------------------------------------------------------

async function start() {
  $("pairing").hidden = true;
  $("app").hidden = false;
  setMobilePane("board");
  openTab(S.tab);
  await loadSnapshot();
}

async function boot() {
  let theme = "dark";
  try {
    theme = localStorage.getItem("cad-theme") || "dark";
  } catch {
    /* storage unavailable */
  }
  applyTheme(theme);
  const tok = R.pairTokenFromHash(location.hash);
  if (location.hash) history.replaceState(null, "", location.pathname + location.search);
  if (tok) {
    try {
      await pair(tok);
    } catch (e) {
      showPairing(e.message);
      return;
    }
  }
  try {
    const sess = await api("GET", "/v1/session");
    S.csrf = sess.csrf;
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) {
      showPairing();
      return;
    }
    showPairing("Could not reach the broker: " + e.message);
    return;
  }
  await start();
}

// A pairing link opened in a tab that already shows this page only changes the fragment.
window.addEventListener("hashchange", async () => {
  if (!/(^#|&)pair=/.test(location.hash)) return;
  const tok = R.pairTokenFromHash(location.hash);
  history.replaceState(null, "", location.pathname + location.search);
  if (!tok) return;
  try {
    await pair(tok);
    await start();
  } catch (e) {
    showPairing(e.message);
  }
});

setInterval(() => {
  if (!$("app").hidden) {
    if (S.mode && !S.mode.fixture) refreshViewDecisions();
    dirty.board = true;
    dirty.sources = true;
    schedule();
  }
}, 30000);

boot();
