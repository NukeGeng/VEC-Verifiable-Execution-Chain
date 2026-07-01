"use strict";

const $ = (sel) => document.querySelector(sel);
const short = (h) => (h ? String(h).slice(0, 8) : "—");

async function getJSON(url) {
  const res = await fetch(url);
  return res.json();
}

// A link is the culprit if its node_id appears in the verdict culprit string
// (covers both "middle" and hop culprits like "middle->backend").
function isCulprit(verdict, role) {
  return !verdict.ok && verdict.culprit && verdict.culprit.includes(role);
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
    const bad = isCulprit(verdict, link.role);
    const card = document.createElement("div");
    card.className = "node-card" + (bad ? " bad" : "");
    const sigCls = link.verified ? "ok" : "no";
    const sigCh = link.verified ? "✔" : "✘";
    card.innerHTML = `
      <div class="role">${link.role}<span class="sig ${sigCls}">${sigCh}</span></div>
      <div class="kv">counter = ${link.counter}</div>
      <div class="kv">in&nbsp;&nbsp;= ${short(link.input_hash)}</div>
      <div class="kv">out = ${short(link.output_hash)}</div>
      ${bad ? `<div class="err">◄ ${verdict.reason}</div>` : ""}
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
    <div>request = ${anomaly.request_id.slice(0, 12)}…</div>
    <div class="sig">sig ${short(anomaly.signature)} (đã ký bởi Verifier, non-repudiable)</div>
  `;
  box.prepend(ev);
}

async function refreshLog(scenarioLog) {
  const data = await getJSON("/api/log");
  const rootEl = $("#log-root");
  const tampered = scenarioLog && scenarioLog.tampered;
  rootEl.className = "log-root" + (tampered ? " tampered" : "");
  rootEl.innerHTML = `root = ${data.root}<br/>size = ${data.size}` +
    (tampered
      ? `<br/><b>⚠ LOG_TAMPER: root ≠ checkpoint (${short(scenarioLog.published_root)})</b>`
      : "");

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
  const data = await getJSON(`/api/scenario/${n}`);
  renderVerdict(data.verdict);
  renderChain(data.chain, data.verdict);
  renderDiff(data.payload, data.delivered);
  renderEvent(data.anomaly);
  await refreshLog(data.log);
}

document.querySelectorAll(".scn").forEach((btn) =>
  btn.addEventListener("click", () => runScenario(Number(btn.dataset.n)))
);
$("#reset").addEventListener("click", async () => {
  await getJSON("/api/reset");
  $("#events").innerHTML = "";
  $("#verdict").className = "verdict";
  $("#verdict").textContent = "Log đã reset. Chọn một kịch bản.";
  $("#chain").innerHTML = "";
  $("#diff").innerHTML = "";
  await refreshLog(null);
});

// --- AI panel -------------------------------------------------------------- #
function renderAI(data) {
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
