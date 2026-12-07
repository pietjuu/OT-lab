// OT-Lab SOC dashboard. All values from the network are inserted as text
// (never as HTML): log data is attacker-controlled input.
"use strict";

let state = null;
let activeTab = "alerts";
let openAlert = null;
const rawCache = {};

function el(tag, props, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props || {})) {
    if (key === "dataset") Object.assign(node.dataset, value);
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else node[key] = value;
  }
  for (const child of children.flat()) {
    if (child === null || child === undefined) continue;
    node.append(child instanceof Node ? child : String(child));
  }
  return node;
}

const pad = (n) => String(n).padStart(2, "0");
function fmtTime(ts) {
  if (!ts) return "–";
  const d = new Date(ts * 1000), now = new Date();
  const hms = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
  return d.toDateString() === now.toDateString() ? hms : `${pad(d.getDate())}/${pad(d.getMonth() + 1)} ${hms}`;
}
function ago(ts) {
  if (!ts) return "never";
  const s = Math.max(0, Math.round((state ? state.now : Date.now() / 1000) - ts));
  if (s < 60) return `${s} s ago`;
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  return `${(s / 3600).toFixed(1)} h ago`;
}
const ipCell = (ip, name) => el("td", {}, el("span", { className: "ip" }, ip || "?"), el("span", { className: "sub" }, name || ""));
const num = (v) => el("td", { className: "num" }, v ?? "–");
const sevBadge = (s) => el("span", { className: `sev sev-${Math.min(Math.max(s || 3, 1), 3)}`, title: "Suricata priority (1 = highest)" }, s || 3);
function baselineTag(b) {
  if (b === null || b === undefined) return el("span", { className: "tag notseen", title: "no baseline learned yet" }, "–");
  return b ? el("span", { className: "tag known" }, "known") : el("span", { className: "tag new" }, "NEW");
}
function fill(tbody, rows, cols, emptyText) {
  tbody.replaceChildren(...(rows.length ? rows : [el("tr", {}, el("td", { colSpan: cols, className: "empty" }, emptyText))]));
}

async function post(url, body) {
  const resp = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Requested-With": "otlab-soc" },
    body: JSON.stringify(body || {}),
  });
  if (!resp.ok) throw new Error(`${url}: HTTP ${resp.status}`);
  return resp.json();
}

// ------------------------------------------------------------------ header + KPIs
function renderHeader() {
  const ids = state.ids, fw = state.firewall;
  const idsPill = document.getElementById("feed-ids");
  if (!ids.eve_present) { idsPill.textContent = "IDS: no eve.json (is the ids container running?)"; idsPill.className = "pill bad"; }
  else if (ids.stale) { idsPill.textContent = `IDS: no events since ${ago(ids.last_event)}`; idsPill.className = "pill bad"; }
  else {
    const st = ids.stats || {};
    idsPill.textContent = `IDS: live · ${ids.pkts_per_min ?? "…"} pkts/min · ${st.drops ?? 0} dropped · ${st.rules_loaded ?? "?"} rules`;
    idsPill.className = (st.drops || st.rules_failed) ? "pill warn" : "pill ok";
  }
  const fwPill = document.getElementById("feed-fw");
  fwPill.textContent = fw.log_present ? `Firewall log: ${fw.last_drop ? "last drop " + ago(fw.last_drop) : "no drops yet"}` : "Firewall log: not found";
  fwPill.className = fw.log_present ? "pill ok" : "pill bad";
  const bl = document.getElementById("feed-baseline");
  bl.textContent = state.baseline ? `Baseline: learned ${fmtTime(state.baseline.taken)}` : "Baseline: not learned";
  bl.className = state.baseline ? "pill ok" : "pill warn";

  const k = state.kpi;
  const set = (id, v, cls) => { const n = document.getElementById(id); n.textContent = v; n.parentElement.classList.remove("hot", "warm"); if (cls) n.parentElement.classList.add(cls); };
  set("kpi-alerts", k.alerts_1h, k.alerts_1h_by_severity[1] ? "hot" : (k.alerts_1h ? "warm" : null));
  const sev = k.alerts_1h_by_severity;
  document.getElementById("kpi-alerts-sev").replaceChildren(sevBadge(1), ` ${sev[1]}  `, sevBadge(2), ` ${sev[2]}  `, sevBadge(3), ` ${sev[3]}`);
  set("kpi-unacked", k.unacked, k.unacked ? "warm" : null);
  set("kpi-unknown", k.unknown_devices, k.unknown_devices ? "hot" : null);
  set("kpi-drops", k.fw_drops_1h, k.fw_drops_1h ? "warm" : null);
  set("kpi-deviations", state.baseline ? k.deviations : "–", k.deviations ? "hot" : null);
  set("kpi-silent", state.baseline ? k.silent : "–", k.silent ? "warm" : null);
  const alertsTab = document.querySelector('.tabs button[data-tab="alerts"]');
  alertsTab.replaceChildren("Alerts", k.unacked ? el("span", { className: "count" }, k.unacked) : "");
}

// ------------------------------------------------------------------ tabs
function renderAlerts() {
  const rows = [];
  for (const g of state.alerts) {
    const mitre = g.mitre.map((t) => el("span", { className: "tag", title: t.name }, `${t.id} ${t.name}`));
    rows.push(el("tr", { className: `clickable ${g.new ? "" : "reviewed"}`, onclick: () => toggleAlert(g.id) },
      el("td", {}, sevBadge(g.severity)),
      el("td", {}, fmtTime(g.last), el("span", { className: "sub" }, `first ${fmtTime(g.first)}`)),
      el("td", {}, g.signature, el("span", { className: "sub" }, `sid ${g.sid} · ${g.category}`)),
      ipCell(g.client, g.client_name),
      ipCell(`${g.server}${g.port !== null && g.port !== undefined ? ":" + g.port : ""}`, g.server_name),
      num(g.count),
      el("td", {}, mitre.length ? mitre : "–"),
      el("td", {}, g.ifaces.join(", ")),
      el("td", {}, g.new ? el("button", { className: "btn small", onclick: (e) => { e.stopPropagation(); post("/api/alerts/ack", { id: g.id }).then(refresh); } }, "Reviewed") : "")));
    if (openAlert === g.id) {
      rows.push(el("tr", { className: "detail" }, el("td", { colSpan: 9 },
        el("pre", {}, rawCache[g.id] || "loading…"))));
    }
  }
  fill(document.querySelector("#alerts-table tbody"), rows, 9, "No alerts. In normal operation this plant is quiet - that is the point.");
  const recent = state.recent_alerts.map((a) => el("tr", {},
    el("td", {}, fmtTime(a.ts)), el("td", {}, sevBadge(a.severity)), el("td", {}, a.signature),
    ipCell(a.src, a.src_name), ipCell(`${a.dst}${a.dport !== null && a.dport !== undefined ? ":" + a.dport : ""}`, a.dst_name),
    el("td", {}, a.ifaces.join(", "))));
  fill(document.querySelector("#recent-table tbody"), recent, 6, "–");
}

async function toggleAlert(gid) {
  openAlert = openAlert === gid ? null : gid;
  renderAlerts();
  if (openAlert) {
    const resp = await fetch(`/api/alert/${encodeURIComponent(gid)}`);
    rawCache[gid] = resp.ok ? JSON.stringify(await resp.json(), null, 2) : `HTTP ${resp.status}`;
    renderAlerts();
  }
}

function renderAssets() {
  const statusTag = { seen: ["seen", "seen"], "not seen": ["notseen", "not seen"], unknown: ["unknown", "UNKNOWN"], access: ["access", "access"] };
  const rows = state.assets.map((a) => {
    const [cls, label] = statusTag[a.status] || ["", a.status];
    const macs = a.macs.length ? a.macs.map((m) => el("span", {
      className: a.expected_mac && m !== a.expected_mac ? "ip mac-bad" : "ip",
      title: a.expected_mac && m !== a.expected_mac ? `register says ${a.expected_mac}` : "" }, m, " ")) : (a.expected_mac ? el("span", { className: "sub" }, `expected ${a.expected_mac}`) : "–");
    return el("tr", { className: a.status === "unknown" ? "unknown" : (a.status === "access" ? "access" : "") },
      el("td", {}, el("span", { className: `tag ${cls}` }, label)),
      el("td", { className: "ip" }, a.ip),
      el("td", {}, a.name, el("span", { className: "sub" }, a.mac_only ? "seen by its MAC only (it forwards traffic)" : (a.expected || ""))),
      el("td", {}, a.zone), el("td", {}, a.type || "–"), el("td", {}, macs),
      el("td", {}, a.services.length ? a.services.map((s) => el("span", { className: "tag" }, s)) : "–"),
      num(a.peers), el("td", {}, a.last ? ago(a.last) : "–"), num(a.alerts),
      el("td", {}, a.status === "access" ? "" : baselineTag(a.baseline)));
  });
  fill(document.querySelector("#assets-table tbody"), rows, 11, "Nothing seen yet.");
}

function renderComms() {
  const rows = state.conversations.map((c) => el("tr", { className: c.access ? "access" : "" },
    el("td", {}, c.zones), ipCell(c.client, c.client_name), ipCell(c.server, c.server_name),
    el("td", {}, c.service_label), num(c.count), el("td", {}, fmtTime(c.first)),
    el("td", {}, ago(c.last), c.baseline && c.silent ? el("span", { className: "tag silent" }, "silent") : ""),
    el("td", {}, c.access ? el("span", { className: "tag access", title: "your browser via a published port" }, "access") : baselineTag(c.baseline))));
  fill(document.querySelector("#comms-table tbody"), rows, 8, "No traffic seen yet.");
}

function renderModbus() {
  const cards = state.modbus.map((m) => el("div", { className: "card" },
    el("h4", {}, `${m.client} (${m.client_name}) → ${m.server} (${m.server_name})`),
    el("table", {}, el("tbody", {}, m.functions.map((f) => el("tr", {},
      el("td", {}, el("span", { className: `tag ${f.write ? "write" : "read"}` }, f.write ? "WRITE" : "read")),
      el("td", {}, `FC${f.fc} ${f.name}`),
      el("td", { className: "num" }, f.count),
      el("td", {}, f.exceptions ? el("span", { className: "tag exc" }, `${f.exceptions} exc`) : ""),
      el("td", {}, ago(f.last)),
      el("td", {}, baselineTag(f.baseline))))))));
  document.getElementById("modbus-matrix").replaceChildren(
    cards.length ? el("div", { className: "matrix" }, cards) : el("div", { className: "empty" }, "No Modbus traffic seen yet."));
  const rows = state.modbus_events.map((w) => el("tr", {},
    el("td", {}, fmtTime(w.last)), ipCell(w.client, w.client_name), ipCell(w.server, w.server_name),
    el("td", {}, el("span", { className: `tag ${w.write ? "write" : "read"}` }, w.write ? "WRITE" : "read"), `FC${w.fc} ${w.name}`),
    el("td", { className: "num" }, w.address ?? "–"),
    el("td", {}, [w.quantity !== null && w.quantity !== undefined ? `qty ${w.quantity}` : null,
      w.value !== null && w.value !== undefined ? String(w.value) : null].filter((x) => x !== null).join(" · ") || "–"),
    el("td", {}, w.exception ? el("span", { className: "tag exc" }, w.exception) : "ok"),
    num(w.count)));
  fill(document.querySelector("#writes-table tbody"), rows, 8, "No writes seen yet.");
}

function renderFirewall() {
  const rows = state.firewall_groups.map((g) => el("tr", {},
    el("td", {}, g.rule), ipCell(g.src, g.src_name), ipCell(g.dst, g.dst_name), el("td", {}, g.service),
    num(g.count), el("td", {}, fmtTime(g.first)), el("td", {}, ago(g.last))));
  fill(document.querySelector("#fw-table tbody"), rows, 7, "No drops logged. Every inter-zone packet matched a conduit.");
  const recent = state.firewall_recent.map((d) => el("tr", {},
    el("td", {}, fmtTime(d.ts)), el("td", {}, d.rule), ipCell(d.src, d.src_name), ipCell(d.dst, d.dst_name), el("td", {}, d.service)));
  fill(document.querySelector("#fw-recent-table tbody"), recent, 5, "–");
}

function renderBaseline() {
  const b = state.baseline;
  document.getElementById("baseline-status").textContent = b
    ? `Learned ${fmtTime(b.taken)} (${ago(b.taken)}): ${b.hosts} devices, ${b.conversations} communications, ${b.modbus} Modbus client/function pairs.`
    : "No baseline yet. Let the plant run normally for 10-15 minutes, then click \"Learn baseline now\".";
  const kinds = { host: "new device", mac: "MAC change", conversation: "new communication", modbus: "new Modbus function" };
  const rows = state.deviations.map((d) => el("tr", {},
    el("td", {}, fmtTime(d.first)), el("td", {}, el("span", { className: "tag new" }, kinds[d.kind] || d.kind)),
    el("td", {}, d.text),
    el("td", {}, el("button", { className: "btn small", title: "this is expected: add it to the baseline",
      onclick: () => post("/api/baseline/accept", { id: d.id }).then(refresh) }, "Accept"))));
  fill(document.querySelector("#dev-table tbody"), rows, 4, b ? "No deviations from the baseline." : "–");
  const silent = state.silent.map((c) => el("tr", {},
    ipCell(c.client, c.client_name), ipCell(c.server, c.server_name), el("td", {}, c.service_label),
    el("td", {}, c.last ? ago(c.last) : "not seen since the SOC started")));
  fill(document.querySelector("#silent-table tbody"), silent, 4, b ? "All expected communications are active." : "–");
}

function renderSensor() {
  const st = state.ids.stats || {};
  const rows = [
    ["EVE log", state.ids.eve_present ? "present" : "missing"],
    ["Last IDS event", state.ids.last_event ? `${fmtTime(state.ids.last_event)} (${ago(state.ids.last_event)})` : "–"],
    ["Suricata uptime", st.uptime !== undefined ? `${Math.round(st.uptime / 60)} min` : "–"],
    ["Packets captured (total)", st.packets ?? "–"],
    ["Packets per minute", state.ids.pkts_per_min ?? "–"],
    ["Packets dropped by the sensor", st.drops ?? "–"],
    ["Rules loaded / failed", `${st.rules_loaded ?? "?"} / ${st.rules_failed ?? "?"}`],
    ["Last rule (re)load", st.last_reload || "–"],
    ["Alerts raised (since start)", st.alerts ?? "–"],
    ["Alerts suppressed (threshold.config)", st.suppressed ?? "–"],
    ["Flow memory in use", st.flow_memuse !== undefined ? `${(st.flow_memuse / 1048576).toFixed(1)} MB` : "–"],
    ["Firewall drop log", state.firewall.log_present ? "present" : "missing"],
  ];
  document.querySelector("#sensor-table tbody").replaceChildren(...rows.map(([k, v]) => el("tr", {}, el("td", {}, k), el("td", {}, v))));
}

const renderers = { alerts: renderAlerts, assets: renderAssets, comms: renderComms, modbus: renderModbus,
  firewall: renderFirewall, baseline: renderBaseline, sensor: renderSensor };

function showTab(tab) {
  activeTab = tab;
  document.querySelectorAll(".tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
  document.querySelectorAll(".panel").forEach((p) => p.classList.toggle("hidden", p.id !== `tab-${tab}`));
  if (state) renderers[tab]();
}

async function refresh() {
  try {
    const resp = await fetch("/api/state");
    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
    state = await resp.json();
    renderHeader();
    renderers[activeTab]();
  } catch (err) {
    const pill = document.getElementById("feed-ids");
    pill.textContent = `SOC backend unreachable (${err.message})`;
    pill.className = "pill bad";
  }
}

document.addEventListener("DOMContentLoaded", () => {
  document.querySelectorAll("[data-tab]").forEach((n) => n.addEventListener("click", () => showTab(n.dataset.tab)));
  document.getElementById("ack-all").addEventListener("click", () => post("/api/alerts/ack", {}).then(refresh));
  document.getElementById("baseline-learn").addEventListener("click", () => {
    if (confirm("Learn the baseline from everything seen so far? Existing deviations are cleared.")) post("/api/baseline/learn").then(refresh);
  });
  document.getElementById("baseline-clear").addEventListener("click", () => {
    if (confirm("Delete the baseline?")) post("/api/baseline/clear").then(refresh);
  });
  setInterval(() => { document.getElementById("clock").textContent = fmtTime(Date.now() / 1000); }, 1000);
  refresh();
  setInterval(refresh, 3000);
});
