"use strict";
const $ = (id) => document.getElementById(id);
const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
let minutes = 60;
let category = "";

async function getJSON(url) { const r = await fetch(url, { cache: "no-store" }); return r.json(); }

async function refreshLatest() {
  const d = await getJSON("/api/latest");
  const st = d.status, s = d.sample || {};
  const conn = $("conn-chip");
  conn.className = "chip " + (st.connected ? "good" : "bad");
  conn.textContent = st.connected ? "OPC UA connected" : "OPC UA disconnected";
  conn.title = st.error || st.url;
  const sec = $("sec-chip");
  sec.className = "chip " + (st.security === "encrypt" ? "good" : "warn");
  sec.textContent = st.security === "encrypt" ? "Security: Sign & Encrypt" : "Security: NONE (clear text)";
  if (s.ts) {
    $("t-level").textContent = `${s.level.toFixed(1)} %`;
    $("t-in").textContent = `${s.inflow.toFixed(0)} L/min`;
    $("t-out").textContent = `${s.outflow.toFixed(0)} L/min`;
    $("t-pump").textContent = s.pump ? "RUNNING" : "STOPPED";
    $("t-valve").textContent = s.valve ? "OPEN" : "CLOSED";
    $("t-state").textContent = s.state_text + (s.alarms.length ? ` · ${s.alarms.length} alarm(s)` : "");
    $("t-crc").textContent = s.crc;
  }
  $("t-count").textContent = d.stored.toLocaleString();
}

async function refreshEvents() {
  const d = await getJSON("/api/events?limit=150" + (category ? `&category=${category}` : ""));
  $("events").innerHTML = d.events.length === 0
    ? `<tr><td colspan="3" class="empty">No events yet</td></tr>`
    : d.events.map((e) => `<tr class="${e.category === "security" ? "security" : ""}">
        <td>${new Date(e.ts * 1000).toLocaleString([], { hour12: false })}</td>
        <td><span class="cat ${esc(e.category)}">${esc(e.category)}</span></td><td>${esc(e.message)}</td></tr>`).join("");
}

function drawTrend(points) {
  const canvas = $("trend"), dpr = window.devicePixelRatio || 1;
  const w = canvas.clientWidth, h = 260;
  canvas.width = w * dpr; canvas.height = h * dpr;
  const ctx = canvas.getContext("2d"); ctx.scale(dpr, dpr); ctx.clearRect(0, 0, w, h);
  const L = 48, R = 60, T = 26, B = 26, pw = w - L - R, ph = h - T - B;
  const now = Date.now() / 1000, span = minutes * 60;
  const xOf = (t) => L + (t - (now - span)) / span * pw;
  const yPct = (p) => T + ph - p / 100 * ph, yFlow = (f) => T + ph - f / 1000 * ph;
  ctx.font = "11px Segoe UI, Arial, sans-serif"; ctx.strokeStyle = "#e3e7ee"; ctx.fillStyle = "#66707e"; ctx.lineWidth = 1;
  for (let p = 0; p <= 100; p += 20) {
    const y = yPct(p);
    ctx.beginPath(); ctx.moveTo(L, y); ctx.lineTo(L + pw, y); ctx.stroke();
    ctx.textAlign = "right"; ctx.fillText(`${p} %`, L - 6, y + 4);
    ctx.textAlign = "left"; ctx.fillText(`${p * 10}`, L + pw + 6, y + 4);
  }
  ctx.textAlign = "center";
  for (let k = 0; k <= 6; k++) {
    const t = now - span + k * span / 6, x = xOf(t);
    ctx.beginPath(); ctx.moveTo(x, T); ctx.lineTo(x, T + ph); ctx.stroke();
    ctx.fillText(new Date(t * 1000).toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", hour12: false }), x, h - 6);
  }
  ctx.save(); ctx.translate(w - 8, T + ph / 2); ctx.rotate(Math.PI / 2); ctx.fillText("L/min", 0, 0); ctx.restore();
  // pump running shading
  ctx.fillStyle = "rgba(31,95,168,0.07)";
  for (let i = 0; i < points.length - 1; i++) {
    if (points[i][6]) ctx.fillRect(xOf(points[i][0]), T, Math.max(1, xOf(points[i + 1][0]) - xOf(points[i][0])), ph);
  }
  const series = [
    { i: 4, color: "#9aa3af", width: 1, dash: [2, 3], y: yPct },
    { i: 5, color: "#9aa3af", width: 1, dash: [2, 3], y: yPct },
    { i: 2, color: "#2e7d32", width: 1.4, dash: [], y: yFlow, name: "Inflow (L/min)" },
    { i: 3, color: "#b26a00", width: 1.4, dash: [], y: yFlow, name: "Outflow (L/min)" },
    { i: 1, color: "#1f5fa8", width: 2.4, dash: [], y: yPct, name: "Level (%)" },
  ];
  ctx.save(); ctx.beginPath(); ctx.rect(L, T, pw, ph); ctx.clip();
  for (const s of series) {
    ctx.beginPath(); ctx.strokeStyle = s.color; ctx.lineWidth = s.width; ctx.setLineDash(s.dash);
    let started = false, lastT = null;
    for (const p of points) {
      const x = xOf(p[0]), y = s.y(p[s.i]);
      if (!started || (lastT !== null && p[0] - lastT > Math.max(30, span / 300))) { ctx.moveTo(x, y); started = true; }
      else ctx.lineTo(x, y);
      lastT = p[0];
    }
    ctx.stroke();
  }
  ctx.restore(); ctx.setLineDash([]);
  let lx = L;
  for (const s of series.filter((s) => s.name).reverse()) {
    ctx.strokeStyle = s.color; ctx.lineWidth = s.width; ctx.beginPath(); ctx.moveTo(lx, 11); ctx.lineTo(lx + 20, 11); ctx.stroke();
    ctx.fillStyle = "#3a4554"; ctx.textAlign = "left"; ctx.fillText(s.name, lx + 26, 15);
    lx += ctx.measureText(s.name).width + 48;
  }
  ctx.fillStyle = "#66707e"; ctx.fillText("shaded: pump running · dotted: start/stop setpoints", lx, 15);
}

async function refreshTrend() {
  const d = await getJSON(`/api/trend?minutes=${minutes}`);
  drawTrend(d.points);
}

$("ranges").addEventListener("click", (ev) => {
  const b = ev.target.closest("button"); if (!b) return;
  minutes = Number(b.dataset.min);
  document.querySelectorAll("#ranges button").forEach((x) => x.classList.toggle("on", x === b));
  refreshTrend();
});
$("cats").addEventListener("click", (ev) => {
  const b = ev.target.closest("button"); if (!b) return;
  category = b.dataset.cat;
  document.querySelectorAll("#cats button").forEach((x) => x.classList.toggle("on", x === b));
  refreshEvents();
});
window.addEventListener("resize", refreshTrend);

const tick = () => { refreshLatest().catch(() => {}); refreshEvents().catch(() => {}); };
tick(); refreshTrend().catch(() => {});
setInterval(tick, 3000);
setInterval(() => refreshTrend().catch(() => {}), 5000);
