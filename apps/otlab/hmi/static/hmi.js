"use strict";
// OT-Lab operator HMI - polls /api/state every second and redraws the process graphic.

const $ = (id) => document.getElementById(id);
const TANK_BOTTOM = 360, TANK_H = 300;
let lastState = null;
let spRowsBuilt = false;

const yForPct = (p) => TANK_BOTTOM - Math.max(0, Math.min(100, p)) / 100 * TANK_H;
const fmt = (v, d = 1) => (typeof v === "number" ? v.toFixed(d) : "—");
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

async function post(path, body) {
  const resp = await fetch(path, {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Requested-With": "otlab-hmi" },
    body: JSON.stringify(body || {}),
  });
  let data = {};
  try { data = await resp.json(); } catch (e) { /* empty body */ }
  return Object.assign({ status: resp.status }, data);
}

function setClass(el, cls, on) { el.classList.toggle(cls, !!on); }

function flash(msg, isError) {
  const hint = $("control-hint");
  hint.textContent = msg;
  hint.style.color = isError ? "var(--p1)" : "";
  clearTimeout(flash.timer);
  flash.timer = setTimeout(() => { hint.style.color = ""; render(lastState); }, 4000);
}

function placeMarker(id, pct, label) {
  const y = yForPct(pct);
  const line = $(id), text = $(id + "-t");
  line.setAttribute("y1", y); line.setAttribute("y2", y);
  text.setAttribute("y", y + 4);
  text.textContent = label;
}

function buildSetpointRows(limits) {
  const tbody = $("sp-table").querySelector("tbody");
  tbody.innerHTML = "";
  for (const [name, [lo, hi]] of Object.entries(limits)) {
    const tr = document.createElement("tr");
    tr.innerHTML = `<td>${esc(name)}<div class="range">${lo}–${hi} %</div></td>
      <td class="cur" id="sp-cur-${esc(name)}">—</td>
      <td><input type="number" step="0.5" id="sp-in-${esc(name)}" aria-label="${esc(name)} new value"></td>
      <td><button class="btn small sp-set" data-name="${esc(name)}">Set</button></td>`;
    tbody.appendChild(tr);
  }
  tbody.querySelectorAll(".sp-set").forEach((btn) => btn.addEventListener("click", async () => {
    const name = btn.dataset.name;
    const input = $("sp-in-" + name);
    const fb = $("sp-feedback");
    const r = await post("/api/setpoint", { name, value: input.value });
    fb.className = "feedback " + (r.ok ? "ok" : "err");
    fb.textContent = r.ok ? `${name} written to PLC.` : (r.error || "failed");
    if (r.ok) input.value = "";
    refresh();
  }));
  spRowsBuilt = true;
}

function render(s) {
  if (!s) return;
  const v = s.values || {};
  const has = Object.keys(v).length > 0;

  // header
  const chip = $("comm-chip");
  setClass(chip, "ok", s.ok); setClass(chip, "bad", !s.ok);
  $("comm-text").textContent = s.ok ? "PLC COMM OK" : "PLC COMM LOSS";
  document.body.classList.toggle("bad-quality", !s.ok);
  $("plant-state").textContent = has ? v.PlantStateText : "—";

  const operator = s.role === "operator";
  $("user-text").textContent = s.user ? `${s.user} (${s.role})` : "Viewer (read-only)";
  setClass($("login-toggle"), "hidden", !!s.user);
  setClass($("logout-btn"), "hidden", !s.user);
  if (!flash.timer || $("control-hint").style.color === "") {
    $("control-hint").textContent = operator
      ? "Commands are written to the PLC over Modbus/TCP."
      : "Log in as operator to control the plant.";
  }
  if (!has) return;

  // tank and instruments
  const level = v.Level;
  const fill = $("tank-fill");
  const y = yForPct(level);
  fill.setAttribute("y", y);
  fill.setAttribute("height", Math.max(0, 358 - y));
  $("level-text").textContent = `${fmt(level)} %`;
  $("lt101").textContent = `${fmt(level)} %`;
  $("ft101").textContent = `${fmt(v.Inflow, 0)} L/min`;
  $("ft102").textContent = `${fmt(v.Outflow, 0)} L/min`;
  placeMarker("m-stop", v.PumpStop, `stop ${fmt(v.PumpStop, 0)}`);
  placeMarker("m-start", v.PumpStart, `start ${fmt(v.PumpStart, 0)}`);
  placeMarker("m-hi", v.AlarmHigh, `H ${fmt(v.AlarmHigh, 0)}`);
  placeMarker("m-lo", v.AlarmLow, `L ${fmt(v.AlarmLow, 0)}`);

  const alarms = new Set(s.alarms.map((a) => a.name));
  const pump = $("pump");
  pump.setAttribute("class", "pump " + (alarms.has("PUMP_FAIL") ? "fault" : v.PumpRunning ? "running" : "stopped"));
  $("pump-text").textContent = alarms.has("PUMP_FAIL") ? "FAIL" : v.PumpRunning ? "RUNNING" : "STOPPED";
  $("valve").setAttribute("class", "valve " + (alarms.has("VALVE_FAIL") ? "fault" : v.ValveOpen ? "open" : "closed"));
  $("valve-text").textContent = alarms.has("VALVE_FAIL") ? "FAIL" : v.ValveOpen ? "OPEN" : "CLOSED";
  setClass($("lshh"), "active", v.LSHH);
  setClass($("lsll"), "active", v.LSLL);
  $("sis-box").setAttribute("class", "sis " + (v.SisTrip ? "tripped" : "ok"));
  $("sis-text").textContent = v.SisTrip ? "TRIPPED" : "HEALTHY";
  setClass($("sis-hint"), "hidden", !v.SisTrip);

  // alarm banner + list
  const sorted = [...s.alarms].sort((a, b) => a.priority - b.priority);
  const banner = $("alarm-banner");
  banner.className = "alarm-banner";
  if (sorted.length === 0) {
    banner.textContent = "No active alarms";
  } else {
    const top = sorted[0];
    banner.classList.add("p" + top.priority);
    if (v.AlarmUnacked) banner.classList.add("unack");
    banner.textContent = `${v.AlarmUnacked ? "UNACKNOWLEDGED · " : ""}${top.name}: ${top.text}` +
      (sorted.length > 1 ? `  (+${sorted.length - 1} more)` : "");
  }
  const atb = $("alarm-table").querySelector("tbody");
  atb.innerHTML = sorted.length === 0
    ? `<tr><td colspan="3" class="empty">No active alarms</td></tr>`
    : sorted.map((a) => `<tr><td><span class="pri p${a.priority}">${a.priority}</span></td><td>${esc(a.name)}</td><td>${esc(a.text)}</td></tr>`).join("");

  // buttons
  const canCmd = operator && s.ok;
  document.querySelectorAll(".cmd").forEach((b) => { b.disabled = !canCmd; });
  document.querySelectorAll(".man").forEach((b) => { if (v.AutoMode) b.disabled = true; });
  setClass($("b-start"), "active", v.PlantRun); setClass($("b-stop"), "active", !v.PlantRun);
  setClass($("b-auto"), "active", v.AutoMode); setClass($("b-manual"), "active", !v.AutoMode);
  setClass($("b-pump-on"), "active", !v.AutoMode && v.ManualPump);
  setClass($("b-pump-off"), "active", !v.AutoMode && !v.ManualPump);
  setClass($("b-valve-open"), "active", !v.AutoMode && v.ManualValve);
  setClass($("b-valve-close"), "active", !v.AutoMode && !v.ManualValve);

  // setpoints
  if (!spRowsBuilt && s.setpoint_limits) buildSetpointRows(s.setpoint_limits);
  for (const name of Object.keys(s.setpoint_limits || {})) {
    const cell = $("sp-cur-" + name);
    if (cell) cell.textContent = `${fmt(v[name])} %`;
    const input = $("sp-in-" + name);
    if (input) input.disabled = !canCmd;
  }
  document.querySelectorAll(".sp-set").forEach((b) => { b.disabled = !canCmd; });

  // diagnostics
  $("d-hb").textContent = v.Heartbeat;
  $("d-scan").textContent = `${fmt(v.ScanTime, 1)} ms`;
  $("d-uptime").textContent = `${v.Uptime} min`;
  $("d-crc").textContent = v.ProgramCrc;
  $("d-starts").textContent = v.PumpStarts;
  $("d-runtime").textContent = `${v.PumpRuntime} min`;

  // journal
  const jtb = $("journal").querySelector("tbody");
  jtb.innerHTML = (s.journal || []).length === 0
    ? `<tr><td colspan="4" class="empty">No operator actions yet</td></tr>`
    : s.journal.map((j) => `<tr><td>${new Date(j.ts * 1000).toLocaleTimeString([], { hour12: false })}</td><td>${esc(j.user)}</td><td>${esc(j.action)}</td><td>${esc(j.result)}</td></tr>`).join("");
}

async function refresh() {
  try {
    const resp = await fetch("/api/state", { cache: "no-store" });
    lastState = await resp.json();
  } catch (e) {
    lastState = Object.assign({}, lastState || {}, { ok: false });
  }
  render(lastState);
}

// ---------------------------------------------------------------- trend
function drawTrend(points) {
  const canvas = $("trend");
  const dpr = window.devicePixelRatio || 1;
  const w = canvas.clientWidth, h = 220;
  canvas.width = w * dpr; canvas.height = h * dpr;
  const ctx = canvas.getContext("2d");
  ctx.scale(dpr, dpr);
  ctx.clearRect(0, 0, w, h);
  const L = 46, R = 58, T = 24, B = 24, pw = w - L - R, ph = h - T - B;
  const now = Date.now() / 1000, span = 600;
  const xOf = (t) => L + (t - (now - span)) / span * pw;
  const yPct = (p) => T + ph - p / 100 * ph;
  const yFlow = (f) => T + ph - f / 1000 * ph;

  ctx.font = "11px Segoe UI, Arial, sans-serif";
  ctx.strokeStyle = "#c8c8c8"; ctx.fillStyle = "#5c5c5c"; ctx.lineWidth = 1;
  for (let p = 0; p <= 100; p += 20) {
    const y = yPct(p);
    ctx.beginPath(); ctx.moveTo(L, y); ctx.lineTo(L + pw, y); ctx.stroke();
    ctx.textAlign = "right"; ctx.fillText(`${p} %`, L - 6, y + 4);
    ctx.textAlign = "left"; ctx.fillText(`${p * 10}`, L + pw + 6, y + 4);
  }
  ctx.textAlign = "center";
  for (let m = 10; m >= 0; m -= 2) {
    const x = xOf(now - m * 60);
    ctx.beginPath(); ctx.moveTo(x, T); ctx.lineTo(x, T + ph); ctx.stroke();
    ctx.fillText(m === 0 ? "now" : `-${m} min`, x, h - 6);
  }
  ctx.save(); ctx.translate(w - 8, T + ph / 2); ctx.rotate(Math.PI / 2); ctx.fillText("L/min", 0, 0); ctx.restore();

  const series = [
    { i: 4, color: "#9a9a9a", width: 1, dash: [2, 3], y: yPct },
    { i: 5, color: "#9a9a9a", width: 1, dash: [2, 3], y: yPct },
    { i: 2, color: "#3f3f3f", width: 1.5, dash: [], y: yFlow, name: "Inflow FT-101" },
    { i: 3, color: "#8c8c8c", width: 1.5, dash: [6, 4], y: yFlow, name: "Outflow FT-102" },
    { i: 1, color: "#1f4e79", width: 2.5, dash: [], y: yPct, name: "Level LT-101" },
  ];
  ctx.save();
  ctx.beginPath(); ctx.rect(L, T, pw, ph); ctx.clip();
  for (const s of series) {
    ctx.beginPath(); ctx.strokeStyle = s.color; ctx.lineWidth = s.width; ctx.setLineDash(s.dash);
    points.forEach((p, k) => { const x = xOf(p[0]), y = s.y(p[s.i]); if (k === 0) ctx.moveTo(x, y); else ctx.lineTo(x, y); });
    ctx.stroke();
  }
  ctx.restore();
  ctx.setLineDash([]);
  let lx = L;
  for (const s of series.filter((s) => s.name).reverse()) {
    ctx.strokeStyle = s.color; ctx.lineWidth = s.width; ctx.setLineDash(s.dash);
    ctx.beginPath(); ctx.moveTo(lx, 10); ctx.lineTo(lx + 22, 10); ctx.stroke();
    ctx.setLineDash([]); ctx.fillStyle = "#333"; ctx.textAlign = "left";
    ctx.fillText(s.name, lx + 28, 14);
    lx += ctx.measureText(s.name).width + 52;
  }
  ctx.fillStyle = "#777"; ctx.fillText("dotted: pump start/stop setpoints", lx, 14);
}

async function refreshTrend() {
  try {
    const resp = await fetch("/api/trend", { cache: "no-store" });
    const data = await resp.json();
    drawTrend(data.points || []);
  } catch (e) { /* keep last drawing */ }
}

// ---------------------------------------------------------------- events
document.querySelectorAll(".cmd").forEach((btn) => btn.addEventListener("click", async () => {
  const r = await post("/api/command", { action: btn.dataset.action });
  if (!r.ok) flash(r.error || "command failed", true);
  refresh();
}));
$("login-toggle").addEventListener("click", () => {
  $("login-panel").classList.toggle("hidden");
  $("login-user").focus();
});
$("login-panel").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const r = await post("/login", { username: $("login-user").value, password: $("login-pass").value });
  if (r.ok) {
    $("login-panel").classList.add("hidden");
    $("login-error").textContent = "";
    $("login-pass").value = "";
  } else {
    $("login-error").textContent = r.error || "login failed";
  }
  refresh();
});
$("logout-btn").addEventListener("click", async () => { await post("/logout"); refresh(); });
setInterval(() => { $("clock").textContent = new Date().toLocaleTimeString([], { hour12: false }); }, 1000);
window.addEventListener("resize", refreshTrend);

refresh(); refreshTrend();
setInterval(refresh, 1000);
setInterval(refreshTrend, 2000);
