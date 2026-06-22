/**
 * Ocean Guardian AI v3.0 — Dashboard JavaScript
 * 3-Agent MAS: Sensor & Data Integrity | Network Security | Orchestrator & Response
 * XAI: 4-layer explainability (Feature | Rule | Causal | Report)
 */
'use strict';

const API = window.location.origin;
const WS  = `ws://${window.location.host}/ws`;

let ws            = null;
let wsOk          = false;
let reconnectTid  = null;
let pondState     = {};
let incidents     = [];
let lastEdge      = null;
let lastIncident  = null;   // full incident with XAI fields

// ── WebSocket ─────────────────────────────────────────────────────────
function connectWS() {
  try { ws = new WebSocket(WS); }
  catch { setStatus('offline', 'Backend not reachable'); return; }

  ws.onopen = () => {
    wsOk = true;
    clearTimeout(reconnectTid);
    setStatus('online', 'Connected to 3-Agent MAS Backend');
    toast('Ocean Guardian AI v3.0 — 4-Layer XAI Active', 'info');
  };

  ws.onmessage = ev => {
    const msg = JSON.parse(ev.data);
    if (msg.type === 'init') {
      updateStats(msg.stats || {});
      (msg.recent_readings  || []).forEach(r => updatePond(r));
      (msg.recent_incidents || []).forEach(i => addIncident(i));
      if (msg.experiment_results && msg.experiment_results.n_trials > 0)
        renderMetrics(msg.experiment_results);
    }
    else if (msg.type === 'live_update') {
      updateStats(msg.stats || {});
      if (msg.reading)  updatePond(msg.reading);
      if (msg.incident) handleIncident(msg.incident, msg.reading, msg.edge, msg.sensor_event, msg.network_event);
      if (msg.edge)     lastEdge = msg.edge;
    }
    else if (msg.type === 'experiment_complete') {
      onExperimentComplete(msg.report);
    }
  };

  ws.onclose = () => {
    wsOk = false;
    setStatus('offline', 'Disconnected — reconnecting in 4s…');
    reconnectTid = setTimeout(connectWS, 4000);
  };
  ws.onerror = () => setStatus('error', 'Connection error — is server running?');

  setInterval(() => {
    if (wsOk && ws.readyState === WebSocket.OPEN) ws.send(JSON.stringify({type:'ping'}));
  }, 25000);
}

// ── Status ─────────────────────────────────────────────────────────────
function setStatus(state, text) {
  document.getElementById('statusDot').className  = `status-dot ${state}`;
  document.getElementById('statusText').textContent = text;
}

// ── Stats ──────────────────────────────────────────────────────────────
let _statCache = {};
function updateStats(s = {}) {
  _statCache = {..._statCache, ...s};
  const merged = _statCache;
  animNum('sTotalReadings', merged.total_readings  || 0);
  animNum('sAttacks',       merged.attacks_detected || 0);
  animNum('sSensorAnom',    merged.sensor_anomalies || 0);
  animNum('sNetAlerts',     merged.network_alerts   || 0);
  animNum('sXaiReports',    merged.xai_reports      || 0);
  setText('sLatency', merged.avg_latency_ms != null ? `${merged.avg_latency_ms}ms` : '—');
  setText('sT95',     merged.t95_latency_ms != null && merged.t95_latency_ms > 0
                       ? `${merged.t95_latency_ms}ms` : '—');
}

function animNum(id, target) {
  const el = document.getElementById(id);
  if (!el) return;
  const cur = parseInt(el.textContent.replace(/\D/g,'')) || 0;
  if (cur === target) return;
  const diff = target - cur;
  const steps = Math.min(Math.abs(diff), 20);
  const inc = diff / steps;
  let v = cur, n = 0;
  const t = setInterval(() => {
    v += inc; n++;
    el.textContent = Math.round(v).toLocaleString();
    if (n >= steps) { el.textContent = target.toLocaleString(); clearInterval(t); }
  }, 30);
}
function setText(id, val) { const e = document.getElementById(id); if (e) e.textContent = val; }

// ── Tab navigation ─────────────────────────────────────────────────────
function switchTab(name) {
  document.querySelectorAll('.tab-btn').forEach(b => b.classList.toggle('active', b.dataset.tab === name));
  document.querySelectorAll('.tab-content').forEach(c => {
    c.style.display = c.id === `tab-${name}` ? '' : 'none';
    c.classList.toggle('active', c.id === `tab-${name}`);
  });
  // When switching to XAI tab, render last incident if available
  if (name === 'xai' && lastIncident) {
    renderXAIDetail(lastIncident);
  }
}

// ── Pond grid ──────────────────────────────────────────────────────────
function updatePond(r) {
  const key = `${r.pond_id}/${r.node_id}`;
  pondState[key] = r;
  const grid = document.getElementById('pondGrid');
  const ph = grid.querySelector('.pond-empty');
  if (ph) ph.remove();

  const domId = `pond-${key.replace(/[\/]/g, '-')}`;
  let node = document.getElementById(domId);
  if (!node) {
    node = document.createElement('div');
    node.id = domId;
    grid.appendChild(node);
  }
  const isAnom = r.severity && r.severity !== 'INFO';
  node.className = `pond-node${isAnom ? ' anomaly' : ''}`;
  const doA  = (r.do < 4 || r.do > 9);
  const phA  = (r.ph < 6.5 || r.ph > 9);
  const tmpA = r.temperature > 33;
  node.innerHTML = `
    <div class="pond-id">${r.pond_id} · ${r.node_id}</div>
    <div class="pond-row"><span class="pond-lbl">DO</span>
      <span class="pond-val${doA?' alert':''}"> ${typeof r.do==='number'?r.do.toFixed(2):r.do} mg/L</span></div>
    <div class="pond-row"><span class="pond-lbl">pH</span>
      <span class="pond-val${phA?' alert':''}"> ${typeof r.ph==='number'?r.ph.toFixed(2):r.ph}</span></div>
    <div class="pond-row"><span class="pond-lbl">Temp</span>
      <span class="pond-val${tmpA?' alert':''}"> ${typeof r.temperature==='number'?r.temperature.toFixed(1):r.temperature}°C</span></div>
    <div class="pond-row"><span class="pond-lbl">Sal</span>
      <span class="pond-val"> ${typeof r.salinity==='number'?r.salinity.toFixed(1):r.salinity} ppt</span></div>`;
}

// ── 3-Agent Pipeline animation ─────────────────────────────────────────
// Agents: sensor (Agent 1), network (Agent 2), orch (Agent 3)
const AGENT_SEQ = ['sensor', 'network', 'orch'];
function animatePipeline(sev) {
  const isAlert = ['ATTACK_CONFIRMED','CRITICAL'].includes(sev);
  AGENT_SEQ.forEach((ag, i) => {
    setTimeout(() => {
      const n = document.getElementById(`ag-${ag}`);
      const s = document.getElementById(`st-${ag}`);
      if (!n) return;
      n.classList.add(isAlert ? 'alert' : 'active');
      if (s) { s.textContent = 'running'; s.className = 'ag-status run'; }
      setTimeout(() => {
        n.classList.remove('active','alert');
        if (s) {
          s.textContent = isAlert ? 'alert' : 'ok';
          s.className   = `ag-status ${isAlert ? 'err' : 'ok'}`;
          setTimeout(() => { s.textContent='idle'; s.className='ag-status'; }, 4000);
        }
      }, 700);
    }, i * 350);
  });
}

// ── Incident handling ──────────────────────────────────────────────────
function handleIncident(inc, reading, edge, sensorEv, networkEv) {
  // Store full incident with XAI fields
  lastIncident = inc;

  animatePipeline(inc.severity);
  renderLatestIncident(inc);
  addIncident(inc);
  if (edge) renderEdgeDetail(edge);

  // Update XAI tab if active
  const xaiTab = document.getElementById('tab-xai');
  if (xaiTab && xaiTab.style.display !== 'none') {
    renderXAIDetail(inc);
  }

  const sev = inc.severity;
  if (sev === 'ATTACK_CONFIRMED')
    toast(`🚨 ATTACK CONFIRMED: ${inc.attack_category} — ${(inc.summary||'').slice(0,70)}`, 'atk');
  else if (sev === 'CRITICAL')
    toast(`⚠️ CRITICAL: ${(inc.summary||'').slice(0,70)}`, 'warn');
  else if (sev === 'WARNING')
    toast(`⚡ WARNING (${inc.attack_category}): ${(inc.causal_chain||inc.summary||'').slice(0,80)}`, 'warn');
}

function sevIcon(sev) {
  return {ATTACK_CONFIRMED:'🔴',CRITICAL:'🟠',WARNING:'🟡',INFO:'🟢'}[sev]||'⚪';
}
function sevDot(sev) {
  return {ATTACK_CONFIRMED:'d-AC',CRITICAL:'d-CR',WARNING:'d-WA',INFO:'d-IN'}[sev]||'d-IN';
}
function fmtVal(v, decimals=2) {
  return (typeof v === 'number') ? v.toFixed(decimals) : (v ?? '—');
}

// ── Latest incident panel (Live Monitor tab) ───────────────────────────
function renderLatestIncident(inc) {
  const el  = document.getElementById('latestIncident');
  const sev = inc.severity || 'INFO';
  const shap = inc.shap_summary || {};
  const hasShap = Object.keys(shap).length > 0;

  // Sensor evidence summary
  const sen = inc.sensor_evidence || {};
  const raw = sen.raw_values || {};
  const bdelta = sen.baseline_delta || {};
  const zpf = sen.z_per_feature || {};

  el.innerHTML = `
    <div class="inc-report">
      <div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap">
        <span class="sev-badge sev-${sev}">${sevIcon(sev)} ${sev.replace(/_/g,' ')}</span>
        <div class="inc-meta">
          <span>#${inc.incident_id||'—'}</span>
          <span>· cat: <b>${inc.attack_category||'?'}</b></span>
          <span>· conf: <b>${(inc.confidence_pct||0).toFixed(0)}%</b></span>
          <span>· streams: <b>${inc.evidence_streams||0}</b></span>
          <span>· ${new Date(inc.timestamp||Date.now()).toLocaleTimeString()}</span>
        </div>
      </div>

      <div class="inc-summary">${inc.summary||'(no summary)'}</div>

      <!-- XAI L1: Sensor Evidence -->
      ${Object.keys(raw).length ? `
      <div style="padding:10px;background:rgba(30,80,150,.07);border:1px solid rgba(30,144,255,.2);border-radius:8px">
        <div style="font-size:9px;font-weight:800;color:var(--blue-bright);letter-spacing:1px;margin-bottom:6px">
          🔬 L1 — FEATURE EVIDENCE (Sensor & Data Integrity Agent)
        </div>
        <div style="display:flex;flex-wrap:wrap;gap:6px;font-size:11px">
          ${['do','ph','temperature','salinity'].map(f => {
            const v = raw[f];
            const δ = bdelta[f];
            const z = zpf[f];
            const anomFlag = Math.abs(z||0) > 3 || (f==='do'&&v<4) || (f==='ph'&&(v<6.5||v>9));
            return `<span style="background:rgba(255,255,255,.04);border:1px solid var(--border);border-radius:6px;padding:4px 9px">
              <span style="color:var(--text3)">${f.toUpperCase()}: </span>
              <span style="color:${anomFlag?'var(--red)':'var(--text1)'};font-family:var(--mono);font-weight:700">${fmtVal(v)}</span>
              ${δ!=null?`<span style="color:var(--text3);font-size:9px"> Δ${δ>=0?'+':''}${fmtVal(δ)}</span>`:''}
              ${z!=null?`<span style="color:${Math.abs(z)>3?'var(--yellow)':'var(--text3)'};font-size:9px"> z=${fmtVal(z)}</span>`:''}
            </span>`;
          }).join('')}
          ${inc.lstm_error!=null?`<span style="background:rgba(255,255,255,.04);border:1px solid var(--border);border-radius:6px;padding:4px 9px">
            <span style="color:var(--text3)">LSTM ε: </span>
            <span style="color:${inc.lstm_error>0.05?'var(--red)':'var(--green)'};font-family:var(--mono);font-weight:700">${fmtVal(inc.lstm_error,4)}</span>
          </span>`:''}
          ${inc.top_feature?`<span style="background:rgba(255,255,255,.04);border:1px solid var(--border);border-radius:6px;padding:4px 9px">
            <span style="color:var(--text3)">SHAP top: </span>
            <span style="color:var(--yellow);font-family:var(--mono);font-weight:700">${inc.top_feature.toUpperCase()}</span>
          </span>`:''}
        </div>
      </div>` : ''}

      <!-- XAI L2: Network Evidence -->
      <div style="padding:10px;background:rgba(80,20,130,.07);border:1px solid rgba(139,92,246,.2);border-radius:8px">
        <div style="font-size:9px;font-weight:800;color:#c4b5fd;letter-spacing:1px;margin-bottom:6px">
          🛡️ L2 — RULE EVIDENCE (Network Security Agent)
        </div>
        <div style="display:flex;flex-wrap:wrap;gap:6px;font-size:11px">
          <span style="background:rgba(255,255,255,.04);border:1px solid var(--border);border-radius:6px;padding:4px 9px">
            <span style="color:var(--text3)">HMAC: </span>
            <span style="color:${inc.hmac_valid===false?'var(--red)':'var(--green)'};font-family:var(--mono);font-weight:700">
              ${inc.hmac_valid===false?'FAIL ⚠':'VALID ✓'}
            </span>
          </span>
          ${inc.rule_triggered?`<span style="background:rgba(255,45,85,.08);border:1px solid rgba(239,68,68,.3);border-radius:6px;padding:4px 9px">
            <span style="color:var(--text3)">Rule: </span>
            <span style="color:var(--red-bright);font-family:var(--mono);font-weight:700">${inc.rule_triggered}</span>
          </span>`:`<span style="background:rgba(255,255,255,.04);border:1px solid var(--border);border-radius:6px;padding:4px 9px;color:var(--green)">No Suricata alert ✓</span>`}
          ${(inc.network_evidence||{}).abuse_score!=null?`<span style="background:rgba(255,255,255,.04);border:1px solid var(--border);border-radius:6px;padding:4px 9px">
            <span style="color:var(--text3)">AbuseScore: </span>
            <span style="color:${(inc.network_evidence.abuse_score||0)>20?'var(--red)':'var(--green)'};font-family:var(--mono);font-weight:700">${inc.network_evidence.abuse_score}</span>
          </span>`:''}
        </div>
      </div>

      <!-- XAI L3: Causal Chain -->
      ${inc.causal_chain ? `
      <div class="causal-box">
        <div class="causal-label">🔗 L3 — CAUSAL CHAIN (Orchestrator CoT)</div>
        <div class="causal-text">${inc.causal_chain}</div>
      </div>` : ''}

      <!-- XAI CoT Reasoning (4-step) -->
      ${inc.cot_reasoning ? `
        <div class="cot-box">
          <div class="cot-label">⛓ CHAIN-OF-THOUGHT REASONING — Gemini 2.0 Flash</div>
          <div class="cot-text">${inc.cot_reasoning}</div>
        </div>` : ''}

      <!-- XAI L4: Recommendation -->
      <div class="rec-box">
        <div class="rec-label">✅ L4 — RECOMMENDED ACTION</div>
        <div class="rec-text">${inc.recommendation||'No action required.'}</div>
      </div>

      ${hasShap ? `
        <div class="cot-box">
          <div class="cot-label">📊 SHAP FEATURE ATTRIBUTION (Isolation Forest — Agent 1)</div>
          <div id="shapInline"></div>
        </div>` : ''}

      <div class="audit-hash">🔐 Audit hash (SHA-256): ${inc.audit_hash||'—'}</div>
    </div>`;

  if (hasShap) renderShap('shapInline', shap);
}

// ── XAI Detail Tab (full structured view) ────────────────────────────
function renderXAIDetail(inc) {
  const el = document.getElementById('xaiDetailContent');
  const idEl = document.getElementById('xaiIncId');
  if (!el || !inc) return;

  if (idEl) idEl.textContent = inc.incident_id || '—';

  const sev = inc.severity || 'INFO';
  const shap = inc.shap_summary || {};
  const sen = inc.sensor_evidence || {};
  const raw = sen.raw_values || {};
  const bdelta = sen.baseline_delta || {};
  const zpf = sen.z_per_feature || {};
  const netEv = inc.network_evidence || {};
  const hasShap = Object.keys(shap).length > 0;

  el.className = 'xai-full-report';
  el.innerHTML = `

    <!-- Severity header -->
    <div style="display:flex;align-items:center;gap:12px;flex-wrap:wrap">
      <span class="sev-badge sev-${sev}">${sevIcon(sev)} ${sev.replace(/_/g,' ')}</span>
      <div class="inc-meta">
        <span>#${inc.incident_id||'—'}</span>
        <span>· Attack Category: <b>${inc.attack_category||'?'}</b></span>
        <span>· Confidence: <b>${(inc.confidence_pct||0).toFixed(0)}%</b></span>
        <span>· Evidence Streams: <b>${inc.evidence_streams||0}</b></span>
        <span>· ${new Date(inc.timestamp||Date.now()).toLocaleString()}</span>
      </div>
    </div>

    <div class="inc-summary">${inc.summary||'(no summary)'}</div>

    <!-- XAI L1 -->
    <div class="xai-section xai-section-l1">
      <div class="xai-section-header">🔬 Layer 1 — Feature-Level Evidence (Sensor &amp; Data Integrity Agent)</div>
      <div style="display:flex;flex-direction:column;gap:10px">
        <div>
          <div style="font-size:10px;color:var(--text3);margin-bottom:6px">Raw Sensor Values &amp; Baseline Deviation</div>
          <div class="xai-kv">
            ${['do','ph','temperature','salinity'].map(f => {
              const v = raw[f];
              const δ = bdelta[f];
              const z = zpf[f];
              const anomFlag = Math.abs(z||0) > 3;
              return `<div class="xai-kv-item">
                <span class="xai-kv-key">${f.toUpperCase()}</span>
                <span class="xai-kv-value ${anomFlag?'anomaly':''}">${fmtVal(v)}</span>
                ${δ!=null?`<span style="color:var(--text3);font-size:9px;margin-left:4px">Δ${δ>=0?'+':''}${fmtVal(δ,3)}</span>`:''}
                ${z!=null?`<span style="color:${Math.abs(z)>3?'var(--yellow)':'var(--text3)'};font-size:9px;margin-left:4px">z=${fmtVal(z,2)}</span>`:''}
              </div>`;
            }).join('')}
          </div>
        </div>
        <div class="xai-kv">
          ${inc.if_is_anomaly!=null?`<div class="xai-kv-item">
            <span class="xai-kv-key">IsolationForest</span>
            <span class="xai-kv-value ${sen.if_is_anomaly?'anomaly':'ok'}">${sen.if_is_anomaly?'ANOMALY':'normal'}</span>
            ${sen.if_score!=null?`<span style="font-size:9px;color:var(--text3);margin-left:4px">score=${fmtVal(sen.if_score,4)}</span>`:''}
          </div>`:''}
          ${inc.lstm_error!=null?`<div class="xai-kv-item">
            <span class="xai-kv-key">LSTM ε</span>
            <span class="xai-kv-value ${inc.lstm_error>0.05?'anomaly':'ok'}">${fmtVal(inc.lstm_error,4)}</span>
            <span style="font-size:9px;color:var(--text3);margin-left:4px">threshold=0.05</span>
          </div>`:''}
          ${inc.top_feature?`<div class="xai-kv-item">
            <span class="xai-kv-key">SHAP top</span>
            <span class="xai-kv-value" style="color:var(--yellow)">${inc.top_feature.toUpperCase()}</span>
          </div>`:''}
          ${sen.pearson_r_ph_temp!=null?`<div class="xai-kv-item">
            <span class="xai-kv-key">Pearson r (pH×Temp)</span>
            <span class="xai-kv-value ${sen.pearson_r_ph_temp<0.4?'anomaly':'ok'}">${fmtVal(sen.pearson_r_ph_temp,3)}</span>
          </div>`:''}
        </div>
        ${hasShap ? `
        <div>
          <div style="font-size:10px;color:var(--text3);margin-bottom:6px">SHAP Feature Attribution</div>
          <div id="shapXai" class="shap-chart"></div>
        </div>` : ''}
      </div>
    </div>

    <!-- XAI L2 -->
    <div class="xai-section xai-section-l2">
      <div class="xai-section-header">🛡️ Layer 2 — Rule-Based Evidence (Network Security Agent)</div>
      <div class="xai-kv">
        <div class="xai-kv-item">
          <span class="xai-kv-key">HMAC-SHA256</span>
          <span class="xai-kv-value ${inc.hmac_valid===false?'anomaly':'ok'}">${inc.hmac_valid===false?'FAIL ⚠':'VALID ✓'}</span>
        </div>
        ${netEv.rule_triggered?`<div class="xai-kv-item" style="border-color:rgba(239,68,68,.4)">
          <span class="xai-kv-key">Suricata Rule</span>
          <span class="xai-kv-value anomaly">${netEv.rule_triggered}</span>
        </div>`:`<div class="xai-kv-item"><span class="xai-kv-key">Suricata</span><span class="xai-kv-value ok">No alert ✓</span></div>`}
        ${netEv.rule_msg?`<div class="xai-kv-item"><span class="xai-kv-key">Rule msg</span><span class="xai-kv-value" style="color:var(--text2);font-size:10px">${netEv.rule_msg}</span></div>`:''}
        ${netEv.severity?`<div class="xai-kv-item">
          <span class="xai-kv-key">Network sev</span>
          <span class="xai-kv-value ${['HIGH','CRITICAL'].includes(netEv.severity)?'anomaly':'ok'}">${netEv.severity}</span>
        </div>`:''}
        ${netEv.abuse_score!=null?`<div class="xai-kv-item">
          <span class="xai-kv-key">AbuseIPDB</span>
          <span class="xai-kv-value ${netEv.abuse_score>20?'anomaly':'ok'}">${netEv.abuse_score}/100</span>
        </div>`:''}
      </div>
    </div>

    <!-- XAI L3 -->
    <div class="xai-section xai-section-l3">
      <div class="xai-section-header">🔗 Layer 3 — Causal Reasoning (Orchestrator &amp; Response Agent — Gemini 2.0 Flash)</div>
      ${inc.causal_chain ? `
      <div style="margin-bottom:10px">
        <div style="font-size:10px;color:var(--text3);margin-bottom:6px">Causal Chain</div>
        <div class="causal-chain-box">${inc.causal_chain}</div>
      </div>` : ''}
      ${inc.cot_reasoning ? `
      <div>
        <div style="font-size:10px;color:var(--text3);margin-bottom:6px">4-Step Chain-of-Thought Trace</div>
        <div class="cot-box"><div class="cot-text">${inc.cot_reasoning}</div></div>
      </div>` : ''}
    </div>

    <!-- XAI L4 -->
    <div class="xai-section xai-section-l4">
      <div class="xai-section-header">📋 Layer 4 — Incident Report (Complete)</div>
      <div class="rec-box" style="margin-bottom:10px">
        <div class="rec-label">✅ RECOMMENDED ACTION</div>
        <div class="rec-text">${inc.recommendation||'No action required.'}</div>
      </div>
      <div class="xai-kv">
        <div class="xai-kv-item"><span class="xai-kv-key">Severity</span><span class="xai-kv-value ${sev==='ATTACK_CONFIRMED'?'anomaly':sev==='INFO'?'ok':''}">${sev}</span></div>
        <div class="xai-kv-item"><span class="xai-kv-key">Attack Category</span><span class="xai-kv-value">${inc.attack_category||'NONE'}</span></div>
        <div class="xai-kv-item"><span class="xai-kv-key">Confidence</span><span class="xai-kv-value">${(inc.confidence_pct||0).toFixed(0)}%</span></div>
        <div class="xai-kv-item"><span class="xai-kv-key">Evidence Streams</span><span class="xai-kv-value">${inc.evidence_streams||0}/2</span></div>
      </div>
      <div class="audit-hash" style="margin-top:8px">🔐 SHA-256 Audit Hash: ${inc.audit_hash||'—'}</div>
    </div>
  `;

  if (hasShap) renderShap('shapXai', shap);
}

function renderShap(cid, shap) {
  const el = document.getElementById(cid);
  if (!el) return;
  const maxAbs = Math.max(...Object.values(shap).map(Math.abs), 0.001);
  el.className = 'shap-chart';
  el.innerHTML = Object.entries(shap)
    .sort((a,b) => Math.abs(b[1]) - Math.abs(a[1]))
    .map(([f,v]) => {
      const pct = Math.min(100, (Math.abs(v)/maxAbs)*100);
      return `<div class="shap-row">
        <span class="shap-lbl">${f.toUpperCase()}</span>
        <div class="shap-bg"><div class="shap-bar ${v>=0?'shap-pos':'shap-neg'}" style="width:${pct.toFixed(1)}%"></div></div>
        <span class="shap-val">${v>=0?'+':''}${v.toFixed(4)}</span>
      </div>`;
    }).join('');
}

function renderEdgeDetail(edge) {
  const card = document.getElementById('edgeDetailCard');
  const el   = document.getElementById('edgeDetail');
  card.style.display = '';

  const methods = [
    {name:'HMAC Verifier',    ok: edge.hmac_valid,                 conf: edge.hmac_valid?100:95},
    {name:'Z-score (σ=3)',    ok: !edge.zscore?.max_z || edge.zscore.max_z < 3, conf: (edge.zscore?.max_z||0)*20},
    {name:'Isolation Forest', ok: !edge.isolation_forest?.is_anomaly, conf: edge.isolation_forest?.confidence_pct||5},
    {name:'LSTM Autoencoder', ok: !edge.lstm?.is_anomaly,          conf: edge.lstm?.confidence_pct||5},
    {name:'Suricata 7.0',    ok: !edge.suricata?.severity || !['HIGH','CRITICAL'].includes(edge.suricata?.severity),
                                                                   conf: 90},
  ];

  el.innerHTML = methods.map(m => {
    const anom = !m.ok;
    return `<div class="edge-method-card ${anom?'anomaly':'ok'}">
      <div class="em-name">${m.name}</div>
      <div class="em-status ${anom?'anom':'ok'}">${anom?'⚠ ANOMALY':'✓ NORMAL'}</div>
      <div class="em-conf">conf: ${(m.conf||0).toFixed(0)}%</div>
    </div>`;
  }).join('');
}

// ── Incident history list ──────────────────────────────────────────────
function addIncident(inc) {
  if (!inc?.incident_id) return;
  // Avoid duplicate by incident_id
  if (incidents.some(i => i.incident_id === inc.incident_id)) return;
  incidents.unshift(inc);
  if (incidents.length > 60) incidents.pop();
  renderIncList();
  setText('incCount', incidents.length);
}

function renderIncList() {
  const el = document.getElementById('incidentList');
  if (!incidents.length) { el.innerHTML = '<div class="inc-empty">No incidents recorded.</div>'; return; }
  el.innerHTML = incidents.slice(0,30).map(i => `
    <div class="inc-item" onclick="renderLatestIncident(Object.assign({}, incidents.find(x=>x.incident_id==='${i.incident_id}')||{}))">
      <div class="inc-dot ${sevDot(i.severity)}"></div>
      <div style="flex:1">
        <div style="display:flex;align-items:center;gap:6px">
          <span class="inc-id">${i.incident_id}</span>
          <span class="inc-cat">${i.attack_category||'?'}</span>
        </div>
        <div class="inc-sum">${(i.summary||'').slice(0,65)}…</div>
        ${i.causal_chain?`<div style="font-size:9px;color:var(--teal);margin-top:2px;font-family:var(--mono)">${i.causal_chain.slice(0,80)}…</div>`:''}
      </div>
      <div class="inc-time">${new Date(i.timestamp||Date.now()).toLocaleTimeString()}</div>
    </div>`).join('');
}

// ── Click on history item ──────────────────────────────────────────────
// Override renderLatestIncident to also update XAI tab
const _origRender = renderLatestIncident;

// ── Attack injection ───────────────────────────────────────────────────
async function injectAttack(type) {
  const status = document.getElementById('atkStatus');
  const btn    = document.getElementById(`btn${type}`);
  if (btn) btn.disabled = true;
  status.className   = 'atk-status run';
  status.textContent = `▶ Injecting ${type} (5 payloads)…`;

  try {
    const r = await fetch(`${API}/inject-attack`, {
      method:'POST', headers:{'Content-Type':'application/json'},
      body: JSON.stringify({attack_type:type, pond_id:'pond_A', steps:5}),
    });
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const d = await r.json();
    const sevs = d.results.map(x => x.severity);
    const confirmed = sevs.filter(s => s === 'ATTACK_CONFIRMED').length;
    status.className   = 'atk-status ok';
    status.textContent = `✓ ${type} — ${d.steps} payloads → ${confirmed} CONFIRMED`;
  } catch (e) {
    status.className   = 'atk-status err';
    status.textContent = `✗ Injection failed: ${e.message}`;
    toast('Backend unreachable. Run: python run.py', 'atk');
  }
  if (btn) btn.disabled = false;
  setTimeout(() => { status.textContent=''; status.className='atk-status'; }, 6000);
}

async function simulateNormal() {
  const status = document.getElementById('atkStatus');
  const btn    = document.getElementById('btnNormal');
  if (btn) btn.disabled = true;
  status.className   = 'atk-status run';
  status.textContent = '▶ Simulating 15 normal readings…';
  try {
    const r = await fetch(`${API}/simulate-normal?count=15`, {method:'POST'});
    if (!r.ok) throw new Error(`HTTP ${r.status}`);
    const d = await r.json();
    status.className   = 'atk-status ok';
    status.textContent = `✓ ${d.count} normal readings processed`;
    toast(`Normal mode: ${d.count} readings through 3-agent MAS pipeline`, 'ok');
  } catch(e) {
    status.className = 'atk-status err';
    status.textContent = `✗ ${e.message}`;
  }
  if (btn) btn.disabled = false;
  setTimeout(() => { status.textContent=''; status.className='atk-status'; }, 5000);
}

// ── Experiment runner ──────────────────────────────────────────────────
async function runExperiment() {
  const btn    = document.getElementById('expRunBtn');
  const status = document.getElementById('expStatus');
  const log    = document.getElementById('expLog');

  const reps = parseInt(document.getElementById('expReps').value) || 5;
  const conditions = [...document.querySelectorAll('#expConditions input:checked')].map(x=>x.value);
  const attacks    = [...document.querySelectorAll('#expAttacks input:checked')].map(x=>x.value);

  if (!conditions.length || !attacks.length) {
    status.textContent = '⚠ Select at least one condition and attack.';
    return;
  }

  btn.disabled = true;
  status.textContent = `Running experiment (${conditions.length}×${attacks.length}×${reps} = ${conditions.length*attacks.length*reps} trials)…`;
  log.innerHTML = `<div class="ok">▶ Starting experiment: ${conditions.join(', ')} × ${attacks.join(', ')} × ${reps} reps</div>`;
  log.innerHTML += `<div>  Latin-square random seed=2026, Bonferroni α=0.0167</div>`;

  try {
    const r = await fetch(`${API}/experiment/run`, {
      method: 'POST',
      headers: {'Content-Type': 'application/json'},
      body: JSON.stringify({reps, conditions, attacks}),
    });
    if (!r.ok) {
      const err = await r.text();
      throw new Error(`HTTP ${r.status}: ${err.slice(0,120)}`);
    }
    const report = await r.json();
    log.innerHTML += `<div class="ok">✓ Experiment complete — ${report.n_trials} trials</div>`;
    onExperimentComplete(report);
    status.textContent = `✓ ${report.n_trials} trials complete. See Metrics tab.`;
    toast('Experiment complete! Check Metrics tab.', 'ok');
  } catch(e) {
    log.innerHTML += `<div class="err">✗ ${e.message}</div>`;
    status.textContent = `✗ ${e.message}`;
    toast(`Experiment failed: ${e.message}`, 'atk');
  }
  btn.disabled = false;
}

function onExperimentComplete(report) {
  renderMetrics(report);
  switchTab('metrics');
}

// ── Metrics rendering ──────────────────────────────────────────────────
async function fetchExperimentResults() {
  try {
    const r = await fetch(`${API}/experiment/results`);
    if (!r.ok) return;
    const d = await r.json();
    if (d.n_trials > 0) renderMetrics(d);
  } catch {}
}

const ATK_NAMES = {A1:'MQTT Injection',A2:'Replay Attack',A3:'Sensor Drift',
                   A4:'Unauth Device',A5:'Data Poisoning'};
const COND_NAMES = {C1:'Z-score Only',C2:'Suricata Only',C3:'LSTM Only',C4:'Full MAS + XAI (proposed)'};

function renderMetrics(report) {
  document.getElementById('metricsEmpty').style.display   = 'none';
  document.getElementById('metricsContent').style.display = '';

  const conditions = report.conditions || {};
  const t95        = report.t95_ms     || {};
  const tbody      = document.getElementById('metricsTableBody');

  const drs = Object.values(conditions).map(c => c.DR_pct || 0);
  const maxDR = Math.max(...drs);

  tbody.innerHTML = Object.entries(conditions).map(([cid, row]) => {
    const isBest = row.DR_pct === maxDR && cid === 'C4';
    const drCls  = row.DR_pct >= 92 ? 'td-good' : row.DR_pct >= 70 ? 'td-ok' : 'td-bad';
    const fprCls = row.FPR_pct <= 5  ? 'td-good' : row.FPR_pct <= 10 ? 'td-ok' : 'td-bad';
    const t95v   = t95[cid] || 0;
    const t95Cls = t95v < 20000 ? 'td-good' : 'td-ok';
    return `<tr class="${isBest?'td-best':''}">
      <td><strong>${cid}</strong> — ${COND_NAMES[cid]||cid}</td>
      <td class="td-mono">${row.n_trials}</td>
      <td class="${drCls} td-mono">${row.DR_pct}%</td>
      <td class="${fprCls} td-mono">${row.FPR_pct}%</td>
      <td class="td-mono">${row.Precision||'—'}</td>
      <td class="td-mono">${row.Recall||'—'}</td>
      <td class="td-mono">${row.F1||'—'}</td>
      <td class="${t95Cls} td-mono">${t95v}ms</td>
    </tr>`;
  }).join('');

  const atbody = document.getElementById('attackTableBody');
  const perAtk = report.per_attack || {};
  atbody.innerHTML = Object.entries(perAtk).map(([atk, row]) => {
    const drCls = row.DR_pct >= 90 ? 'td-good' : row.DR_pct >= 70 ? 'td-ok' : 'td-bad';
    return `<tr>
      <td><strong>${atk}</strong></td>
      <td>${ATK_NAMES[atk]||atk}</td>
      <td class="td-mono">${row.TP||0}</td>
      <td class="td-mono">${row.FN||0}</td>
      <td class="${drCls} td-mono">${row.DR_pct||0}%</td>
      <td class="td-mono">${row.FPR_pct||0}%</td>
      <td class="td-mono">${row.F1||'—'}</td>
    </tr>`;
  }).join('');

  const stDiv = document.getElementById('statTests');
  const tests = [
    {key:'ttest_C4_vs_C1', label:'C4 (Full MAS + XAI) vs C1 (Z-score)'},
    {key:'ttest_C4_vs_C2', label:'C4 (Full MAS + XAI) vs C2 (Suricata)'},
    {key:'ttest_C4_vs_C3', label:'C4 (Full MAS + XAI) vs C3 (LSTM)'},
  ];
  stDiv.innerHTML = tests.map(({key,label}) => {
    const tt = report[key] || {};
    if (tt.error) return `<div class="stat-test-row"><span class="st-comparison">${label}</span>
      <span class="st-val">Insufficient data: ${tt.error}</span></div>`;
    const sigCls = tt.significant ? 'st-sig' : 'st-nosig';
    const sigTxt = tt.significant ? '✓ SIGNIFICANT' : '✗ not significant';
    return `<div class="stat-test-row">
      <span class="st-comparison">${label}</span>
      <span class="st-val">t=${tt.t_statistic}, p=${tt.p_value_one_sided?.toFixed(4)}, d=${tt.cohens_d?.toFixed(3)} (Cohen's d), n=${tt.n_pairs} pairs</span>
      <span class="${sigCls}">${sigTxt}</span>
    </div>`;
  }).join('');

  const barchart = document.getElementById('drBarchart');
  const barColors = {C1:'dr-bar-c1',C2:'dr-bar-c2',C3:'dr-bar-c3',C4:'dr-bar-c4'};
  barchart.innerHTML = Object.entries(conditions).map(([cid,row]) => {
    const dr = row.DR_pct || 0;
    return `<div class="dr-bar-row">
      <span class="dr-bar-label">${cid} — ${COND_NAMES[cid]||cid}</span>
      <div class="dr-bar-bg">
        <div class="dr-bar-fill ${barColors[cid]||'dr-bar-c1'}" style="width:${dr}%"></div>
      </div>
      <span class="dr-bar-pct" style="color:${dr>=92?'var(--green)':dr>=70?'var(--yellow)':'var(--red)'}">${dr}%</span>
    </div>`;
  }).join('');
}

// ── Toast ──────────────────────────────────────────────────────────────
function toast(msg, type='info') {
  const box = document.getElementById('toastBox');
  const el  = document.createElement('div');
  el.className = `toast toast-${type==='atk'?'atk':type==='warn'?'warn':type==='ok'?'ok':'info'}`;
  el.textContent = msg;
  box.appendChild(el);
  setTimeout(() => el.remove(), 4200);
}

// ── Boot ───────────────────────────────────────────────────────────────
document.addEventListener('DOMContentLoaded', () => {
  connectWS();

  fetch(`${API}/health`).then(r=>r.json()).then(d => {
    const b = document.getElementById('geminiModeBadge');
    if (b) b.textContent = d.gemini_mode || 'mock';
  }).catch(() => {});

  setTimeout(fetchExperimentResults, 1500);

  setTimeout(async () => {
    try {
      const [sr, ir] = await Promise.all([
        fetch(`${API}/stats`),
        fetch(`${API}/incidents?limit=20`),
      ]);
      if (sr.ok) updateStats(await sr.json());
      if (ir.ok) { const d = await ir.json(); (d.incidents||[]).forEach(addIncident); }
    } catch {}
  }, 2000);
});
