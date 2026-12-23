// teisync sync inspector (#194). Asks GET /v1/admin/inspect about one account and shows, per device, the checklist
// the server worked out, then the raw state behind it. Every value from the server is shown as text, never as markup.
// The admin token lives only in the `token` variable below: never in storage, cookies or the address.
"use strict";

let token = null;

const $ = (id) => document.getElementById(id);
const FIELDS = ["tenant", "account", "subject", "issuer", "device"];

const STEPS = {
  registered: "Device registered",
  not_revoked: "Not removed",
  connected: "Connected now",
  spaces: "Member of its spaces",
  caught_up: "Caught up",
  pushes: "Pushes accepted",
  rate_limit: "Not rate-limited",
  refusals: "No other refusals",
  push_notifications: "Push notifications reach it",
};

// ---- small helpers ----

function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text);
  return e;
}

function add(parent, ...kids) {
  for (const k of kids) if (k !== null && k !== undefined) parent.append(typeof k === "string" ? document.createTextNode(k) : k);
  return parent;
}

function str(v) {
  if (v === null || v === undefined || v === "") return "—";
  if (typeof v === "object") return JSON.stringify(v);
  return String(v);
}

function ago(ms, now) {
  let s = Math.round((now - ms) / 1000);
  const future = s < 0;
  s = Math.abs(s);
  const t = s < 60 ? s + " s" : s < 3600 ? Math.round(s / 60) + " min" : s < 172800 ? Math.round(s / 3600) + " h" : Math.round(s / 86400) + " d";
  return future ? "in " + t : t + " ago";
}

// A Unix-millisecond time as an ISO string plus how long ago, or a dash.
function when(ms, now) {
  if (typeof ms !== "number" || !isFinite(ms)) return "—";
  let iso;
  try {
    iso = new Date(ms).toISOString();
  } catch {
    return String(ms);
  }
  return iso + " (" + ago(ms, now) + ")";
}

function span(ms) {
  if (typeof ms !== "number" || !isFinite(ms)) return "—";
  return ms < 1000 ? ms + " ms" : ms < 120000 ? Math.round(ms / 1000) + " s" : Math.round(ms / 60000) + " min";
}

function yes(b) {
  return b === true ? "yes" : b === false ? "no" : "—";
}

function mono(v) {
  return el("code", null, str(v));
}

function list(v) {
  return Array.isArray(v) ? v : [];
}

// A table from items and [header, cell(item)] columns; a cell returns a string or a node.
function table(items, cols) {
  if (!items.length) return el("p", "muted", "None.");
  const t = el("table");
  const head = add(el("thead"), add(el("tr"), ...cols.map(([h]) => el("th", null, h))));
  const body = el("tbody");
  for (const it of items) {
    const tr = el("tr");
    for (const [, cell] of cols) {
      const v = cell(it);
      add(tr, v instanceof Node ? add(el("td"), v) : el("td", null, str(v)));
    }
    body.append(tr);
  }
  return add(el("div", "scroll"), add(t, head, body));
}

function section(title, count, body, open) {
  const d = el("details");
  if (open) d.open = true;
  add(d, el("summary", null, count === null ? title : title + " (" + count + ")"), body);
  return d;
}

// ---- the address fragment carries the lookup (never the token) so a link can be shared ----

function readFragment() {
  const p = new URLSearchParams(location.hash.slice(1));
  for (const f of SHARED) if (p.has(f)) $(f).value = p.get(f);
}

// Only opaque ids: a subject is often an email, which must not reach the browser's history.
const SHARED = ["tenant", "account", "device"];

function writeFragment(q) {
  const p = new URLSearchParams();
  for (const f of SHARED) if (q[f]) p.set(f, q[f]);
  history.replaceState(null, "", location.pathname + location.search + "#" + p.toString());
}

function showToken() {
  $("token-state").textContent = token ? "Token held in this tab's memory." : "No token held.";
}

// ---- positions: how far each device has read in each space ----

function maxPos(p) {
  const nums = [p.cursor, p.served].filter((n) => typeof n === "number" && isFinite(n));
  return nums.length ? Math.max(...nums) : null;
}

// device -> space -> position, from live connections first, else from the device's last session.
function positions(data) {
  const out = new Map();
  for (const c of list(data.connections)) {
    const m = out.get(c.device) || new Map();
    for (const p of list(c.positions)) {
      const n = maxPos(p);
      if (n !== null && (!m.has(p.space) || m.get(p.space) < n)) m.set(p.space, n);
    }
    out.set(c.device, m);
  }
  for (const d of list(data.devices)) {
    if (out.has(d.device) || !d.last_seen) continue;
    const m = new Map();
    for (const p of list(d.last_seen.positions)) {
      const n = maxPos(p);
      if (n !== null) m.set(p.space, n);
    }
    out.set(d.device, m);
  }
  return out;
}

// ---- rendering ----

function renderHeader(data, now) {
  const box = el("div", "summary");
  const nodes = data.nodes || {};
  const answered = el("p", null, "Answered by " + str(nodes.answered) + " of " + str(nodes.up) + " nodes.");
  if (typeof nodes.answered === "number" && typeof nodes.up === "number" && nodes.answered < nodes.up) {
    answered.className = "warn";
    answered.textContent += " Some nodes didn't answer, so connections or events held there are missing.";
  }
  const dl = el("dl");
  for (const [k, v] of [
    ["Tenant", data.tenant],
    ["Account", data.account],
    ["Asked at", when(data.at_ms, now)],
    ["Node", data.node],
  ]) add(dl, el("dt", null, k), add(el("dd"), k === "Asked at" ? v : mono(v)));
  return add(box, dl, answered);
}

function renderCheck(c, first) {
  const status = ["ok", "warn", "fail"].includes(c.status) ? c.status : "warn";
  const li = el("li", "check " + status);
  add(
    li,
    el("span", "mark", status.toUpperCase()),
    el("strong", null, STEPS[c.step] || str(c.step)),
    first ? el("span", "cause-flag", "Most likely cause") : null,
    el("span", "detail", str(c.detail)),
    el("code", "code", str(c.cause)),
  );
  return li;
}

function renderDevice(d, now) {
  const card = el("article", "device");
  add(card, add(el("h2"), "Device ", mono(d.device)));
  const meta = el("p", "muted");
  meta.textContent =
    "Registered " + when(d.registered_ms, now) +
    (d.revoked_ms ? " · removed " + when(d.revoked_ms, now) : "") +
    " · " + (d.connected ? "connected now" : "not connected");
  card.append(meta);
  const ls = d.last_seen;
  if (ls && !d.connected) {
    card.append(
      el("p", "muted",
        "Last session: opened " + when(ls.connected_ms, now) + ", closed " + when(ls.closed_ms, now) +
        (ls.close_reason ? " (" + ls.close_reason + ")" : "") + ", schema " + str(ls.schema) + "."),
    );
  }
  const checks = list(d.checks);
  const firstFail = checks.findIndex((c) => c.status === "fail");
  if (firstFail < 0) {
    const anyWarn = checks.some((c) => c.status === "warn");
    card.append(el("p", anyWarn ? "verdict warn" : "verdict ok", anyWarn ? "Nothing failing; see the warnings below." : "Every check passed."));
  }
  const ol = el("ol", "checks");
  checks.forEach((c, i) => ol.append(renderCheck(c, i === firstFail)));
  card.append(ol);
  return card;
}

function renderConnections(data, now) {
  const subs = (c) =>
    list(c.subscriptions)
      .map((s) => str(s.stream) + " (" + str(s.kind) + ", " + list(s.buckets).length + " buckets)")
      .join("; ") || "—";
  return table(list(data.connections), [
    ["Device", (c) => mono(c.device)],
    ["Node", (c) => c.node],
    ["Since", (c) => when(c.since_ms, now)],
    ["Last in", (c) => when(c.last_in_ms, now)],
    ["Last out", (c) => when(c.last_out_ms, now)],
    ["Read only", (c) => yes(c.read_only)],
    ["Schema", (c) => c.schema],
    ["Spaces", (c) => list(c.spaces).length],
    ["Subscriptions", subs],
    ["Id", (c) => mono(c.id)],
  ]);
}

function renderSpaces(data, now, pos) {
  const devices = list(data.devices).map((d) => d.device);
  const behind = (s) => {
    const ul = el("ul", "plain");
    for (const dev of devices) {
      const p = pos.has(dev) ? pos.get(dev).get(s.space) : undefined;
      const li = add(el("li"), mono(dev), " ");
      if (p === undefined) li.append(el("span", "muted", "no position"));
      else if (typeof s.head === "number" && s.head > p) li.append(el("span", "warn", "at " + p + ", behind by " + (s.head - p)));
      else li.append(el("span", "ok", "at " + p + ", caught up"));
      ul.append(li);
    }
    return devices.length ? ul : "—";
  };
  const box = el("div");
  if (data.spaces_truncated) box.append(el("p", "warn", "This account has more spaces than shown here."));
  box.append(
    table(list(data.spaces), [
      ["Space", (s) => mono(s.space)],
      ["Kind", (s) => s.kind],
      ["Mode", (s) => s.mode],
      ["Status", (s) => s.status],
      ["Role", (s) => s.role],
      ["State", (s) => s.state],
      ["Head", (s) => s.head],
      ["Floor", (s) => s.floor],
      ["Key head", (s) => s.key_head],
      ["Parent", (s) => (s.parent ? mono(s.parent) : "—")],
      ["Expires", (s) => when(s.expires_ms, now)],
      ["Devices", behind],
    ]),
  );
  return box;
}

function renderEvents(data, now) {
  return table(list(data.events).slice().reverse(), [
    ["Last", (e) => when(e.last_ms, now)],
    ["What", (e) => e.what],
    ["Op", (e) => e.op],
    ["Kind", (e) => e.kind],
    ["Device", (e) => (e.device ? mono(e.device) : "—")],
    ["Space", (e) => (e.space ? mono(e.space) : "—")],
    ["Message", (e) => e.message],
    ["Retry after", (e) => span(e.retry_after_ms)],
    ["Count", (e) => e.count],
    ["First", (e) => when(e.first_ms, now)],
  ]);
}

function renderPushTargets(data, now) {
  const rows = [];
  for (const d of list(data.devices)) for (const t of list(d.push_targets)) rows.push(Object.assign({ device: d.device }, t));
  return table(rows, [
    ["Device", (t) => mono(t.device)],
    ["Platform", (t) => t.platform],
    ["Kind", (t) => t.kind],
    ["Updated", (t) => when(t.updated_ms, now)],
    ["Last sent", (t) => when(t.last_sent_ms, now)],
    ["Last result", (t) => t.last_result],
    ["Result at", (t) => when(t.last_result_ms, now)],
    ["Id", (t) => mono(t.id)],
  ]);
}

function renderLimits(data) {
  const limits = data.limits && typeof data.limits === "object" ? data.limits : {};
  const keys = Object.keys(limits);
  if (!keys.length) return el("p", "muted", "None.");
  const dl = el("dl");
  for (const k of keys) add(dl, el("dt", null, k), add(el("dd"), mono(limits[k])));
  return dl;
}

function renderTimers(data, now) {
  return table(list(data.timers), [
    ["Name", (t) => t.name],
    ["Space", (t) => mono(t.space)],
    ["Due", (t) => when(t.due_ms, now)],
    ["Silence", (t) => span(t.silence_ms)],
    ["Heard", (t) => when(t.heard_ms, now)],
    ["On channel", (t) => t.on_channel],
    ["Created", (t) => when(t.created_ms, now)],
  ]);
}

function renderApiKeys(data, now) {
  return table(list(data.api_keys), [
    ["Name", (k) => k.name],
    ["Device", (k) => mono(k.device)],
    ["Live", (k) => yes(k.live)],
    ["Read only", (k) => yes(k.read_only)],
    ["Created", (k) => when(k.created_ms, now)],
    ["Expires", (k) => when(k.expires_ms, now)],
    ["Ended", (k) => when(k.ended_ms, now)],
    ["Id", (k) => mono(k.id)],
  ]);
}

function renderSupport(data, now) {
  return table(list(data.support), [
    ["State", (s) => s.state],
    ["Operator", (s) => s.operator],
    ["Device", (s) => (s.device ? mono(s.device) : "—")],
    ["Read only", (s) => yes(s.read_only)],
    ["Created", (s) => when(s.created_ms, now)],
    ["Decided", (s) => when(s.decided_ms, now)],
    ["Ends", (s) => when(s.ends_ms, now)],
    ["Expires", (s) => when(s.expires_ms, now)],
    ["Used", (s) => when(s.used_ms, now)],
    ["Id", (s) => mono(s.id)],
  ]);
}

function render(data) {
  const now = typeof data.at_ms === "number" ? data.at_ms : Date.now();
  const out = $("results");
  out.replaceChildren();
  out.append(renderHeader(data, now));
  const devices = list(data.devices);
  if (!devices.length) out.append(el("p", "warn", "No devices found for this account."));
  for (const d of devices) out.append(renderDevice(d, now));
  const pos = positions(data);
  const pushes = devices.reduce((n, d) => n + list(d.push_targets).length, 0);
  out.append(
    section("Connections", list(data.connections).length, renderConnections(data, now)),
    section("Spaces", list(data.spaces).length, renderSpaces(data, now, pos)),
    section("Recent events", list(data.events).length, renderEvents(data, now)),
    section("Push targets", pushes, renderPushTargets(data, now)),
    section("Limits", null, renderLimits(data)),
    section("Timers", list(data.timers).length, renderTimers(data, now)),
    section("API keys", list(data.api_keys).length, renderApiKeys(data, now)),
    section("Support requests", list(data.support).length, renderSupport(data, now)),
  );
}

// ---- asking the server ----

function status(text, cls) {
  const s = $("status");
  s.textContent = text;
  s.className = cls || "";
}

async function inspect(q) {
  const params = new URLSearchParams({ tenant: q.tenant });
  if (q.account) params.set("account", q.account);
  else params.set("subject", q.subject);
  if (q.issuer && !q.account) params.set("issuer", q.issuer);
  if (q.device) params.set("device", q.device);
  const r = await fetch("/v1/admin/inspect?" + params.toString(), {
    headers: { Authorization: "Bearer " + token },
    cache: "no-store",
    credentials: "omit",
    referrerPolicy: "no-referrer",
  });
  if (r.status !== 200) {
    let msg = "The server answered " + r.status + ".";
    try {
      const body = await r.json();
      if (body && typeof body.error === "string") msg += " " + body.error;
    } catch {
      // not JSON: keep the status alone
    }
    throw new Error(msg);
  }
  return r.json();
}

async function onSubmit(ev) {
  ev.preventDefault();
  const typed = $("token").value;
  if (typed) {
    token = typed.trim();
    $("token").value = "";
    showToken();
  }
  const q = {};
  for (const f of FIELDS) q[f] = $(f).value.trim();
  if (!token) return status("Enter the admin token.", "fail");
  if (!q.tenant) return status("Enter a tenant id.", "fail");
  if (!q.account && !q.subject) return status("Enter an account id or a subject.", "fail");
  writeFragment(q);
  $("go").disabled = true;
  status("Asking the server…");
  try {
    const data = await inspect(q);
    render(data);
    status("");
  } catch (e) {
    $("results").replaceChildren();
    status(e && e.message ? e.message : "The request failed.", "fail");
  } finally {
    $("go").disabled = false;
  }
}

readFragment();
showToken();
$("ask").addEventListener("submit", onSubmit);
$("forget").addEventListener("click", () => {
  token = null;
  $("token").value = "";
  showToken();
  status("Token forgotten.");
});
