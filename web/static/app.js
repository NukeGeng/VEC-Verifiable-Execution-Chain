"use strict";

const $ = (sel) => document.querySelector(sel);
const short = (h) => (h ? String(h).slice(0, 8) : "—");

// Hop reasons implicate BOTH end nodes (investigate both ends) — styled as an
// implicated hop, distinct from a single guilty node.
const HOP_REASONS = ["TAMPER_HOP", "CHAIN_BROKEN"];

async function getJSON(url, options = {}) {
  const res = await fetch(url, options);
  const data = await res.json();
  if (!res.ok) throw new Error(data.error || `HTTP ${res.status}`);
  return data;
}

// Exact membership in the verdict's structured culprit_nodes list — never
// substring matching (a hop label like "middle->backend" must not flag a node
// merely because its name appears inside the string).
function culpritState(verdict, role) {
  const implicated =
    !verdict.ok &&
    Array.isArray(verdict.culprit_nodes) &&
    verdict.culprit_nodes.includes(role);
  return {
    implicated,
    isHop: implicated && HOP_REASONS.includes(verdict.reason),
  };
}

function renderVerdict(verdict) {
  const el = $("#verdict");
  el.className = "verdict " + (verdict.ok ? "pass" : "fail");
  el.textContent = verdict.ok
    ? "VERDICT: PASS ✔ — không phát hiện sửa đổi."
    : `VERDICT: FAIL ✘  reason=${verdict.reason}  culprit=${verdict.culprit}`;
}

function renderChain(chain, verdict) {
  const strip = $("#chain");
  strip.innerHTML = "";
  chain.forEach((link, i) => {
    const state = culpritState(verdict, link.role);
    const card = document.createElement("div");
    card.className =
      "node-card" + (state.implicated ? (state.isHop ? " hop" : " bad") : "");
    const sigCls = link.verified ? "ok" : "no";
    const sigCh = link.verified ? "✔" : "✘";
    const label = state.isHop ? `hop: ${verdict.reason}` : verdict.reason;
    card.innerHTML = `
      <div class="role">${link.role}<span class="sig ${sigCls}">${sigCh}</span></div>
      <div class="kv">counter = ${link.counter}</div>
      <div class="kv">in&nbsp;&nbsp;= ${short(link.input_hash)}</div>
      <div class="kv">out = ${short(link.output_hash)}</div>
      ${state.implicated ? `<div class="err">◄ ${label}</div>` : ""}
    `;
    strip.appendChild(card);
    if (i < chain.length - 1) {
      const a = document.createElement("div");
      a.className = "arrow";
      a.textContent = "→";
      strip.appendChild(a);
    }
  });
}

function renderDiff(payload, delivered) {
  const diff = $("#diff");
  const keys = Array.from(
    new Set([...Object.keys(payload || {}), ...Object.keys(delivered || {})])
  );
  let rows = "";
  keys.forEach((k) => {
    const a = JSON.stringify(payload ? payload[k] : undefined);
    const b = JSON.stringify(delivered ? delivered[k] : undefined);
    const changed = a !== b;
    rows += `<tr><td class="k">${k}</td><td>${a}</td>
      <td class="${changed ? "changed" : ""}">${b}${changed ? " ⚠" : ""}</td></tr>`;
  });
  diff.innerHTML = `<table><tr><td class="k"></td><td>gốc (client)</td>
    <td>tới backend</td></tr>${rows}</table>`;
}

function renderEvent(anomaly) {
  const box = $("#events");
  if (!anomaly) return;
  const ev = document.createElement("div");
  ev.className = "event";
  ev.innerHTML = `
    <div><b>${anomaly.reason}</b> · culprit = ${anomaly.culprit}</div>
    <div>request = ${String(anomaly.request_id).slice(0, 12)}…</div>
    <div class="sig">sig ${short(anomaly.signature)} (đã ký bởi Verifier, non-repudiable)</div>
  `;
  box.prepend(ev);
}

async function refreshLog(logDemo) {
  const data = await getJSON("/api/log");
  const rootEl = $("#log-root");
  const tampered = logDemo && logDemo.tampered;
  rootEl.className = "log-root" + (tampered ? " tampered" : "");
  let html = `root = ${data.root}<br/>size = ${data.size}`;
  if (data.published_root) {
    html += `<br/>checkpoint = ${short(data.published_root)} (đã ký` +
      `${data.matches_checkpoint ? ", khớp root" : " — LỆCH ROOT!"})`;
  }
  if (tampered) {
    html += `<br/><b>⚠ LOG_TAMPER (mô phỏng trên log riêng): root ` +
      `${short(logDemo.recomputed_root)} ≠ checkpoint ${short(logDemo.published_root)}</b>`;
  }
  rootEl.innerHTML = html;

  const leaves = $("#log-leaves");
  leaves.innerHTML = "";
  if (!data.leaves.length) {
    leaves.innerHTML = `<div class="empty">Log trống.</div>`;
    return;
  }
  data.leaves.forEach((lf) => {
    const el = document.createElement("div");
    el.className = "leaf" + (lf.reason ? " anomaly" : "");
    el.innerHTML = `<span>#${lf.index} · ${String(lf.request_id).slice(0, 12)}…</span>` +
      (lf.reason ? `<span class="badge">${lf.reason}</span>` : `<span>envelope</span>`);
    leaves.appendChild(el);
  });
}

async function runScenario(n) {
  const data = await getJSON(`/api/scenario/${n}`, { method: "POST" });
  renderVerdict(data.verdict);
  renderChain(data.chain, data.verdict);
  renderDiff(data.payload, data.delivered);
  renderEvent(data.anomaly);
  await refreshLog(data.log_demo);
}

document.querySelectorAll(".scn").forEach((btn) =>
  btn.addEventListener("click", () => runScenario(Number(btn.dataset.n)))
);
$("#reset").addEventListener("click", async () => {
  await getJSON("/api/reset", { method: "POST" });
  $("#events").innerHTML = "";
  $("#verdict").className = "verdict";
  $("#verdict").textContent = "Log đã reset. Chọn một kịch bản.";
  $("#chain").innerHTML = "";
  $("#diff").innerHTML = "";
  await refreshLog(null);
});

// --- AI panel -------------------------------------------------------------- #
function renderAI(data) {
  const src = $("#ai-source");
  src.textContent = data.source === "live-log"
    ? `nguồn: log THẬT của phiên (${data.event_count} sự cố đã chứng minh)`
    : `nguồn: dữ liệu mô phỏng (log thật chưa đủ sự cố)`;
  src.className = "ai-src " + (data.source === "live-log" ? "live" : "synth");

  const nodes = $("#ai-nodes");
  nodes.innerHTML = "";
  data.findings.forEach((f) => {
    const row = document.createElement("div");
    row.className = "ai-node" + (f.flagged ? " flagged" : "");
    row.innerHTML = `
      <span class="n">${f.node}</span>
      <span>total ${f.total}</span>
      <span>susp ${f.suspicion.toFixed(2)}</span>
      <span>z ${f.z_robust.toFixed(2)}</span>
      <span class="dr">${f.dominant_reason}</span>
      ${f.flagged ? `<span class="flag">FLAGGED</span>` : ""}
    `;
    nodes.appendChild(row);
  });

  const camps = $("#ai-campaigns");
  camps.innerHTML = "";
  if (!data.campaigns.length) camps.innerHTML = `<div class="empty">Không có chiến dịch.</div>`;
  data.campaigns.forEach((c) => {
    const el = document.createElement("div");
    el.className = "ai-camp sev-" + c.severity;
    el.innerHTML = `<b>${c.severity.toUpperCase()}</b> · ${c.culprit} ·
      ${c.count}× ${c.dominant_reason}`;
    camps.appendChild(el);
  });

  $("#ai-report").textContent = data.report;
}

$("#ai-run").addEventListener("click", async () => {
  $("#ai-nodes").innerHTML = `<div class="empty">Đang phân tích…</div>`;
  const data = await getJSON("/api/ai/analyze");
  renderAI(data);
});

refreshLog(null);
