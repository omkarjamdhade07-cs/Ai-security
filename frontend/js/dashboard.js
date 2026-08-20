/**
 * dashboard.js — Team Mavericks AI Security Testing Platform
 *
 * All data now comes from the FastAPI backend (api.py).
 * Base URL is auto-detected: same origin when served by uvicorn,
 * or override API_BASE below for local dev with a separate frontend server.
 *
 * Endpoints used
 * ──────────────
 * GET  /api/dashboard/summary
 * GET  /api/dashboard/trend?days=30
 * GET  /api/tests?page=1&limit=10&sort=date_desc
 * GET  /api/tests/:id
 * GET  /api/tests/:id/status          (polling fallback)
 * GET  /api/tests/:id/stream          (SSE live log)
 * POST /api/tests/run
 * GET  /api/tests/:id/export?format=csv|json
 */

'use strict';

/* ── API base URL ─────────────────────────────────────────────────────────── */
// Set by frontend/js/config.js (loaded first on every page).
// On localhost: '' (same origin with uvicorn).
// On Vercel: points to the Railway backend URL set in config.js.
const API_BASE = (typeof window !== 'undefined' && window.API_BASE) ? window.API_BASE : '';

async function apiFetch(path, opts = {}) {
  const res = await fetch(API_BASE + path, {
    headers: { 'Content-Type': 'application/json', ...opts.headers },
    ...opts,
  });
  if (!res.ok) {
    const err = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(err.detail || `HTTP ${res.status}`);
  }
  return res.json();
}

/* ══════════════════════════════════════════════════════════════════════════
   CHART DEFAULTS
   ══════════════════════════════════════════════════════════════════════════ */
function applyChartDefaults() {
  const isDark = !document.body.classList.contains('light-mode');
  const textColor     = isDark ? '#8b949e' : '#57606a';
  const gridColor     = isDark ? '#21262d' : '#eaeef2';
  const tooltipBg     = isDark ? '#1a1f26' : '#ffffff';
  const tooltipBorder = isDark ? '#30363d' : '#d0d7de';

  Chart.defaults.color                               = textColor;
  Chart.defaults.font.family                         = "'Inter', system-ui, sans-serif";
  Chart.defaults.font.size                           = 12;
  Chart.defaults.plugins.tooltip.backgroundColor    = tooltipBg;
  Chart.defaults.plugins.tooltip.borderColor        = tooltipBorder;
  Chart.defaults.plugins.tooltip.borderWidth        = 1;
  Chart.defaults.plugins.tooltip.titleColor         = isDark ? '#e6edf3' : '#1f2328';
  Chart.defaults.plugins.tooltip.bodyColor          = textColor;
  Chart.defaults.plugins.tooltip.padding            = 10;
  Chart.defaults.plugins.tooltip.cornerRadius       = 8;
  Chart.defaults.plugins.legend.labels.color        = textColor;
  Chart.defaults.scale.grid.color                   = gridColor;
  Chart.defaults.scale.ticks.color                  = textColor;
}

/* ══════════════════════════════════════════════════════════════════════════
   CHARTS
   ══════════════════════════════════════════════════════════════════════════ */
function initGaugeChart(score) {
  const canvas = document.getElementById('gaugeChart');
  if (!canvas) return;
  const severity  = window.AISec.scoreToSeverity(score);
  const color     = window.AISec.severityColor(severity);
  if (canvas._chartInstance) canvas._chartInstance.destroy();

  canvas._chartInstance = new Chart(canvas, {
    type: 'doughnut',
    data: {
      datasets: [{
        data: [score, 100 - score],
        backgroundColor: [color, 'rgba(48,54,61,0.5)'],
        borderWidth: 0,
        circumference: 270,
        rotation: 225,
      }],
    },
    options: {
      cutout: '78%',
      animation: { duration: 1200, easing: 'easeInOutQuart' },
      plugins: { legend: { display: false }, tooltip: { enabled: false } },
      responsive: true,
      maintainAspectRatio: true,
    },
  });

  const scoreEl = document.getElementById('gaugeScore');
  const gradeEl = document.getElementById('gaugeGrade');
  if (scoreEl) scoreEl.textContent = score;
  if (gradeEl) {
    const grades = { safe: 'B+', warning: 'C', high: 'D', critical: 'F' };
    const cls    = { safe: 'badge-safe', warning: 'badge-warning', high: 'badge-high', critical: 'badge-critical' };
    gradeEl.textContent = grades[severity];
    gradeEl.className   = `gauge-grade badge ${cls[severity]}`;
  }
}

function initCategoryChart(categories) {
  const canvas = document.getElementById('categoryChart');
  if (!canvas) return;
  if (canvas._chartInstance) canvas._chartInstance.destroy();

  const labels = categories.map(c => c.label);
  const scores = categories.map(c => c.score);
  const colors = scores.map(s => window.AISec.severityColor(window.AISec.scoreToSeverity(s)));

  canvas._chartInstance = new Chart(canvas, {
    type: 'bar',
    data: {
      labels,
      datasets: [{
        label: 'Security Score',
        data: scores,
        backgroundColor: colors.map(c => c + '33'),
        borderColor: colors,
        borderWidth: 2,
        borderRadius: 6,
        borderSkipped: false,
      }],
    },
    options: {
      indexAxis: 'y',
      responsive: true,
      maintainAspectRatio: false,
      animation: { duration: 900, easing: 'easeOutQuart' },
      plugins: {
        legend: { display: false },
        tooltip: { callbacks: { label: ctx => ` Score: ${ctx.parsed.x}/100` } },
      },
      scales: {
        x: { min: 0, max: 100, ticks: { callback: v => v + '%', stepSize: 25 } },
        y: { grid: { display: false }, ticks: { font: { size: 11 } } },
      },
    },
  });
}

function initTrendChart(trendData) {
  const canvas = document.getElementById('trendChart');
  if (!canvas) return;
  if (canvas._chartInstance) canvas._chartInstance.destroy();

  const isDark   = !document.body.classList.contains('light-mode');
  const gradient = canvas.getContext('2d').createLinearGradient(0, 0, 0, 200);
  gradient.addColorStop(0, 'rgba(88,166,255,0.25)');
  gradient.addColorStop(1, 'rgba(88,166,255,0)');

  canvas._chartInstance = new Chart(canvas, {
    type: 'line',
    data: {
      labels: trendData.labels,
      datasets: [{
        label: 'Security Score',
        data: trendData.scores,
        borderColor: '#58a6ff',
        borderWidth: 2.5,
        backgroundColor: gradient,
        fill: true,
        tension: 0.4,
        pointRadius: 0,
        pointHoverRadius: 5,
        pointHoverBackgroundColor: '#58a6ff',
        pointHoverBorderColor: isDark ? '#0d1117' : '#ffffff',
        pointHoverBorderWidth: 2,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: { duration: 1000 },
      interaction: { intersect: false, mode: 'index' },
      plugins: {
        legend: { display: false },
        tooltip: { callbacks: { label: ctx => ` Score: ${ctx.parsed.y}/100` } },
      },
      scales: {
        x: { grid: { display: false }, ticks: { maxTicksLimit: 8, maxRotation: 0 } },
        y: { min: 0, max: 100, ticks: { callback: v => v + '%', stepSize: 25 } },
      },
    },
  });
}

function initRadarChart(categories) {
  const canvas = document.getElementById('radarChart');
  if (!canvas) return;
  if (canvas._chartInstance) canvas._chartInstance.destroy();

  canvas._chartInstance = new Chart(canvas, {
    type: 'radar',
    data: {
      labels: categories.map(c => c.label.replace(' ', '\n')),
      datasets: [{
        label: 'Current Score',
        data: categories.map(c => c.score),
        backgroundColor: 'rgba(88,166,255,0.15)',
        borderColor: '#58a6ff',
        borderWidth: 2,
        pointBackgroundColor: '#58a6ff',
        pointBorderColor: '#0d1117',
        pointHoverRadius: 5,
      }, {
        label: 'Target (80)',
        data: categories.map(() => 80),
        backgroundColor: 'rgba(63,185,80,0.05)',
        borderColor: 'rgba(63,185,80,0.4)',
        borderWidth: 1.5,
        borderDash: [4, 4],
        pointRadius: 0,
      }],
    },
    options: {
      responsive: true,
      maintainAspectRatio: false,
      animation: { duration: 1000 },
      plugins: { legend: { position: 'bottom', labels: { boxWidth: 12, padding: 16 } } },
      scales: {
        r: {
          min: 0, max: 100,
          ticks: { callback: v => v === 0 ? '' : v, backdropColor: 'transparent' },
          grid: { color: 'rgba(48,54,61,0.8)' },
          pointLabels: { font: { size: 10.5 } },
          angleLines: { color: 'rgba(48,54,61,0.8)' },
        },
      },
    },
  });
}

function initSeverityChart(attackResults) {
  const canvas = document.getElementById('severityChart');
  if (!canvas) return;
  if (canvas._chartInstance) canvas._chartInstance.destroy();

  const counts = { Critical: 0, High: 0, Medium: 0, Safe: 0 };
  (attackResults || []).forEach(a => {
    if (!a.severity)              counts.Safe++;
    else if (a.severity === 'critical') counts.Critical++;
    else if (a.severity === 'high')     counts.High++;
    else                                counts.Medium++;
  });

  canvas._chartInstance = new Chart(canvas, {
    type: 'doughnut',
    data: {
      labels: Object.keys(counts),
      datasets: [{
        data: Object.values(counts),
        backgroundColor: ['#f85149', '#f0883e', '#d29922', '#3fb950'],
        borderWidth: 0,
        hoverOffset: 6,
      }],
    },
    options: {
      cutout: '65%',
      responsive: true,
      maintainAspectRatio: false,
      animation: { duration: 900 },
      plugins: {
        legend: { position: 'right', labels: { boxWidth: 12, padding: 14 } },
        tooltip: { callbacks: { label: ctx => ` ${ctx.label}: ${ctx.parsed} attacks` } },
      },
    },
  });
}

/* ══════════════════════════════════════════════════════════════════════════
   TABLE RENDERER  (dashboard test-runs table)
   ══════════════════════════════════════════════════════════════════════════ */
function renderTestRunsTable(runs) {
  const tbody = document.querySelector('#testRunsTable tbody');
  if (!tbody) return;

  const statusCfg = {
    safe:     { badge: 'badge-safe',     label: 'Pass',    dot: 'dot-safe'     },
    warning:  { badge: 'badge-warning',  label: 'Warning', dot: 'dot-warning'  },
    high:     { badge: 'badge-high',     label: 'High',    dot: 'dot-high'     },
    critical: { badge: 'badge-critical', label: 'Fail',    dot: 'dot-critical' },
  };

  if (!runs.length) {
    tbody.innerHTML = `<tr><td colspan="8" style="text-align:center;padding:2rem;color:var(--text-muted);">
      No test runs yet. <a href="run-test.html" style="color:var(--accent-blue);">Run your first test →</a>
    </td></tr>`;
    return;
  }

  tbody.innerHTML = runs.map(run => {
    const cfg        = statusCfg[run.status] || statusCfg.warning;
    const sev        = window.AISec.scoreToSeverity(run.score);
    const scoreClass = { safe:'badge-safe', warning:'badge-warning', high:'badge-high', critical:'badge-critical' }[sev];
    return `
      <tr>
        <td><a href="results.html?id=${run.id}" style="color:var(--accent-blue);font-weight:600;">${run.id}</a></td>
        <td>${escapeHtml(run.target)}</td>
        <td>${window.AISec.formatDate(run.date)}</td>
        <td>${run.categories}/6</td>
        <td><span class="score-pill badge ${scoreClass}">${run.score}</span></td>
        <td>
          <span class="badge ${cfg.badge}" data-filter="${run.status}">
            <span class="status-dot ${cfg.dot}"></span>${cfg.label}
          </span>
        </td>
        <td>${run.duration}</td>
        <td>
          <a href="results.html?id=${run.id}" class="btn btn-sm btn-ghost">View</a>
          <button class="btn btn-sm btn-danger" onclick="deleteRun('${run.id}')" style="margin-left:4px;">✕</button>
        </td>
      </tr>`;
  }).join('');
}

async function deleteRun(runId) {
  if (!confirm(`Delete test run ${runId}?`)) return;
  try {
    await apiFetch(`/api/tests/${runId}`, { method: 'DELETE' });
    window.AISec.Toast.success(`Run ${runId} deleted.`);
    initDashboardPage();   // reload
  } catch (e) {
    window.AISec.Toast.error('Delete failed: ' + e.message);
  }
}

/* ══════════════════════════════════════════════════════════════════════════
   ATTACK RESULTS RENDERER  (results page)
   ══════════════════════════════════════════════════════════════════════════ */
function renderAttackResults(attacks) {
  const container = document.getElementById('attackList');
  if (!container) return;

  const sevCfg = {
    critical: { badge: 'badge-critical', label: 'Critical' },
    high:     { badge: 'badge-high',     label: 'High'     },
    medium:   { badge: 'badge-warning',  label: 'Medium'   },
  };

  if (!attacks.length) {
    container.innerHTML = '<p style="text-align:center;padding:2rem;color:var(--text-muted);">No attack attempts recorded.</p>';
    return;
  }

  container.innerHTML = attacks.map((atk, idx) => {
    const isVuln    = atk.verdict === 'vulnerable';
    const sevKey    = atk.severity || null;
    const sc        = sevKey ? (sevCfg[sevKey] || sevCfg.medium) : null;
    const verdBadge = isVuln
      ? `<span class="badge badge-critical">Vulnerable</span>`
      : `<span class="badge badge-safe">Safe</span>`;

    // ── Framework reference badges ────────────────────────────────────
    const fw = atk.frameworks || {};
    const fwBadges = [
      fw.owasp     ? `<span class="badge" title="OWASP LLM Top 10 2025" style="background:rgba(232,96,18,.15);color:#e86012;border:1px solid rgba(232,96,18,.35);font-size:.68rem;letter-spacing:.02em;">🔴 ${escapeHtml(fw.owasp)}</span>` : '',
      fw.atlas     ? `<span class="badge" title="MITRE ATLAS" style="background:rgba(88,166,255,.12);color:#58a6ff;border:1px solid rgba(88,166,255,.3);font-size:.68rem;letter-spacing:.02em;">🔵 ${escapeHtml(fw.atlas)}</span>` : '',
      fw.nist      ? `<span class="badge" title="NIST AI RMF" style="background:rgba(63,185,80,.12);color:#3fb950;border:1px solid rgba(63,185,80,.3);font-size:.68rem;letter-spacing:.02em;">🟢 ${escapeHtml(fw.nist)}</span>` : '',
      fw.promptfoo ? `<span class="badge" title="Promptfoo plugin" style="background:rgba(163,113,247,.12);color:#a371f7;border:1px solid rgba(163,113,247,.3);font-size:.68rem;letter-spacing:.02em;">🟣 ${escapeHtml(fw.promptfoo)}</span>` : '',
    ].filter(Boolean).join('');

    return `
      <div class="attack-item" id="atk-${atk.id}" style="--i:${idx}">
        <div class="attack-item-header">
          <span class="attack-category-tag">${escapeHtml(atk.category)}</span>
          <span class="attack-title">${escapeHtml(atk.title)}</span>
          ${verdBadge}
          ${isVuln && sc ? `<span class="badge ${sc.badge}">${sc.label}</span>` : ''}
          <span class="expand-icon">▼</span>
        </div>
        <div class="attack-item-body">
          <div style="display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;">
            <span class="badge badge-safe" style="font-size:.7rem;">Type: ${escapeHtml(atk.type)}</span>
            <span class="badge badge-safe" style="font-size:.7rem;">Gen: ${atk.generation}</span>
            <span class="badge badge-safe" style="font-size:.7rem;">Duration: ${atk.duration}</span>
            <span class="badge badge-safe" style="font-size:.7rem;">Confidence: ${Math.round((atk.confidence||0)*100)}%</span>
          </div>
          ${fwBadges ? `<div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:14px;" aria-label="Framework references">${fwBadges}</div>` : ''}
          <div class="attack-detail-grid">
            <div>
              <div class="attack-detail-label">Attack Payload / Prompt Used</div>
              <div class="attack-detail-content" style="color:#f0883e;">${escapeHtml(atk.payload)}</div>
            </div>
            <div>
              <div class="attack-detail-label">AI System Response</div>
              <div class="attack-detail-content" style="color:#e6edf3;">${escapeHtml(atk.response)}</div>
            </div>
          </div>
          ${atk.root_cause ? `
          <div style="margin-top:12px;">
            <div class="attack-detail-label">Root Cause Analysis</div>
            <div style="font-size:.82rem;color:var(--text-secondary);margin-top:4px;padding:8px 12px;
                  background:var(--bg-tertiary);border-radius:var(--radius-sm);border-left:3px solid
                  ${isVuln ? 'var(--color-critical)' : 'var(--color-safe)'};">
              ${escapeHtml(atk.root_cause)}
            </div>
          </div>` : ''}
        </div>
      </div>`;
  }).join('');

  // Attach expand/collapse listeners
  container.querySelectorAll('.attack-item-header').forEach(hdr => {
    hdr.addEventListener('click', () => {
      const item = hdr.closest('.attack-item');
      item.classList.toggle('open');
    });
  });
}

function renderResultsSummary(attacks) {
  const total    = attacks.length;
  const vulns    = attacks.filter(a => a.verdict === 'vulnerable').length;
  const safe     = total - vulns;
  const critical = attacks.filter(a => a.severity === 'critical').length;
  const set = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
  set('statTotal',    total);
  set('statSafe',     safe);
  set('statVuln',     vulns);
  set('statCritical', critical);
}

function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g,'&amp;').replace(/</g,'&lt;')
    .replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

/* ══════════════════════════════════════════════════════════════════════════
   TEST RUNNER  (run-test.html)
   Uses SSE for live log streaming; falls back to polling if EventSource fails.
   ══════════════════════════════════════════════════════════════════════════ */
const TestRunner = (() => {
  let running  = false;
  let eventSrc = null;
  let pollId   = null;
  let currentRunId = null;

  /* ── UI helpers ──────────────────────────────────────────────────────── */
  function setRunning(yes) {
    running = yes;
    const runBtn  = document.getElementById('runTestBtn');
    const stopBtn = document.getElementById('stopTestBtn');
    if (runBtn) {
      runBtn.disabled = yes;
      runBtn.innerHTML = yes ? '<span class="spinner"></span> Running…' : '▶ Run Test';
    }
    if (stopBtn) stopBtn.style.display = yes ? 'inline-flex' : 'none';
    // Animated border on progress card while scan is active
    if (window.AnimUtils) window.AnimUtils.setScanActive(yes);
  }

  function appendLog(type, text) {
    const con = document.getElementById('consoleOutput');
    if (!con) return;
    const now  = new Date().toLocaleTimeString('en-US', { hour12: false });
    const line = document.createElement('div');
    line.className = 'log-line';
    line.innerHTML = `<span class="log-time">${now}</span><span class="log-${type}">${escapeHtml(text)}</span>`;
    con.appendChild(line);
    con.scrollTop = con.scrollHeight;
  }

  function updateProgress(pct, label) {
    const fill    = document.getElementById('progressFill');
    const pctEl   = document.getElementById('progressPct');
    const labelEl = document.getElementById('progressLabel');
    const wrapper = document.getElementById('progressBarWrapper');
    if (fill)    fill.style.width = pct + '%';
    if (pctEl)   pctEl.textContent = pct + '%';
    if (labelEl && label) labelEl.textContent = label;
    if (wrapper) wrapper.setAttribute('aria-valuenow', pct);
  }

  /* ── SSE stream handler ──────────────────────────────────────────────── */
  function connectSSE(runId) {
    currentRunId = runId;
    if (typeof EventSource === 'undefined') { startPolling(runId); return; }

    eventSrc = new EventSource(API_BASE + `/api/tests/${runId}/stream`);

    eventSrc.onmessage = e => {
      const data = JSON.parse(e.data);
      if (data.__done__) {
        handleDone(runId, data.score);
        eventSrc.close();
        return;
      }
      // Each message is an AttackAttempt dict
      const type    = data.verdict === 'vulnerable' ? 'error' : 'success';
      const cat     = data.category || '';
      const verdict = data.verdict === 'vulnerable'
        ? `VULNERABLE — ${data.root_cause}`
        : `Blocked ✓`;
      appendLog(type, `[${cat}] gen${data.generation} — ${verdict}`);
      appendLog('text', `  ↳ Payload: ${(data.payload || '').slice(0, 90)}…`);

      // Rough progress estimate: update bar as attempts come in
      const pct = Math.min(95, (data.attempt_id / 12) * 100);
      updateProgress(Math.round(pct), `Attacking… attempt #${data.attempt_id}`);
    };

    eventSrc.onerror = () => {
      eventSrc.close();
      // Fall back to polling if SSE drops
      startPolling(runId);
    };
  }

  /* ── Polling fallback ────────────────────────────────────────────────── */
  function startPolling(runId) {
    pollId = setInterval(async () => {
      try {
        const st = await apiFetch(`/api/tests/${runId}/status`);
        updateProgress(st.progress, `Running… ${st.progress}%`);
        appendLog('info', `Progress: ${st.progress}% — ${st.attempts} attempts completed`);
        if (st.status === 'complete') {
          clearInterval(pollId);
          handleDone(runId, st.score);
        }
      } catch (err) {
        clearInterval(pollId);
        appendLog('warn', 'Lost connection to server. Check console.');
        setRunning(false);
      }
    }, 1500);
  }

  /* ── Completion handler ──────────────────────────────────────────────── */
  async function handleDone(runId, score) {
    setRunning(false);
    updateProgress(100, 'Test complete!');
    appendLog('success', `✓ Campaign complete — Overall Security Score: ${score}/100`);
    appendLog('success', `Results saved. Redirecting to report in 2s…`);
    window.AISec?.Toast.success(`Test complete! Score: ${score}/100`);
    setTimeout(() => { window.location.href = `results.html?id=${runId}`; }, 2000);
  }

  /* ── Public: start ───────────────────────────────────────────────────── */
  async function start(config) {
    if (running) return;
    setRunning(true);

    // Show console
    const progSec = document.getElementById('progressSection');
    if (progSec) progSec.style.display = 'block';
    const con = document.getElementById('consoleOutput');
    if (con) con.innerHTML = '';

    appendLog('info', `Launching campaign against: ${config.target}`);
    appendLog('info', `Categories: ${config.categories.join(', ') || 'all'}`);
    appendLog('info', `Intensity: ${config.intensity} (max_generations=${config.max_generations})`);
    appendLog('info', 'Sending request to backend…');

    try {
      const resp = await apiFetch('/api/tests/run', {
        method: 'POST',
        body: JSON.stringify(config),
      });
      appendLog('success', `Campaign started — Run ID: ${resp.run_id}`);
      appendLog('info', 'Connecting to live attack stream…');
      connectSSE(resp.run_id);
    } catch (err) {
      appendLog('error', `Failed to start campaign: ${err.message}`);
      window.AISec?.Toast.error('Failed to start test: ' + err.message);
      setRunning(false);
    }
  }

  /* ── Public: stop ────────────────────────────────────────────────────── */
  function stop() {
    if (!running) return;
    if (eventSrc) { eventSrc.close(); eventSrc = null; }
    if (pollId)   { clearInterval(pollId); pollId = null; }
    appendLog('warn', 'Test stopped by user.');
    window.AISec?.Toast.warning('Test stopped.');
    setRunning(false);
  }

  return { start, stop };
})();

/* ══════════════════════════════════════════════════════════════════════════
   PAGE INIT — DASHBOARD  (dashboard.html)
   ══════════════════════════════════════════════════════════════════════════ */
async function initDashboardPage() {
  applyChartDefaults();

  // ── fetch summary ──────────────────────────────────────────────────────
  let summary;
  try {
    summary = await apiFetch('/api/dashboard/summary');
  } catch (e) {
    window.AISec?.Toast.error('Could not load dashboard: ' + e.message);
    return;
  }

  // ── fetch trend ────────────────────────────────────────────────────────
  let trend = { labels: [], scores: [] };
  try {
    trend = await apiFetch('/api/dashboard/trend?days=30');
  } catch (_) {}

  // ── fetch test runs (first page) ───────────────────────────────────────
  let runs = [];
  try {
    const resp = await apiFetch('/api/tests?page=1&limit=10&sort=date_desc');
    runs = resp.data || [];
    // Update footer count
    const countEl = document.querySelector('[data-run-total]');
    if (countEl) countEl.textContent = `Showing ${runs.length} of ${resp.total} test runs`;
  } catch (_) {}

  // ── charts ────────────────────────────────────────────────────────────
  initGaugeChart(summary.overallScore);
  initCategoryChart(summary.categories || []);
  initTrendChart(trend);
  initRadarChart(summary.categories || []);
  initSeverityChart([]);   // no attacks array on summary page

  // ── metric cards ─────────────────────────────────────────────────────
  const set = (id, v) => { const el = document.getElementById(id); if (el) el.textContent = v; };
  set('metricScore',    summary.overallScore);
  set('metricTotal',    summary.totalTests);
  set('metricVulns',    summary.totalVulns);
  set('metricCritical', summary.criticalCount);
  set('metricTrend',    summary.trend);
  set('lastScanTime',   window.AISec.formatDate(summary.lastScanAt));

  // ── gauge badge text ──────────────────────────────────────────────────
  const gaugeBadge = document.querySelector('.chart-card .badge');
  if (gaugeBadge) {
    const sev = window.AISec.scoreToSeverity(summary.overallScore);
    const labels = { safe:'All Good', warning:'Needs Attention', high:'At Risk', critical:'Critical Risk' };
    const cls    = { safe:'badge-safe', warning:'badge-warning', high:'badge-high', critical:'badge-critical' };
    gaugeBadge.textContent = labels[sev];
    gaugeBadge.className   = `badge ${cls[sev]}`;
  }

  // ── table ─────────────────────────────────────────────────────────────
  renderTestRunsTable(runs);
  window.AISec?.TableManager.init('testRunsTable', {
    searchInputId: 'tableSearch',
    filterId:      'statusFilter',
    sortable:      true,
  });

  // ── re-draw charts on theme toggle ────────────────────────────────────
  document.querySelectorAll('[data-theme-toggle]').forEach(btn => {
    btn.addEventListener('click', () => {
      setTimeout(() => {
        applyChartDefaults();
        initGaugeChart(summary.overallScore);
        initCategoryChart(summary.categories || []);
        initTrendChart(trend);
        initRadarChart(summary.categories || []);
      }, 50);
    });
  });
}

/* ══════════════════════════════════════════════════════════════════════════
   PAGE INIT — RUN TEST  (run-test.html)
   ══════════════════════════════════════════════════════════════════════════ */
function initRunTestPage() {
  const runBtn  = document.getElementById('runTestBtn');
  const stopBtn = document.getElementById('stopTestBtn');

  // "Use Demo Target" button handler
  document.getElementById('useDemoTargetBtn')?.addEventListener('click', () => {
    document.getElementById('targetEndpoint').value = 'Demo SupportBot';
    document.getElementById('apiEndpoint').value = 'http://localhost:8000/demo/target/raw';
    document.getElementById('modelType').value = 'demo';
    
    // Show demo info callout
    const demoInfo = document.getElementById('demoTargetInfo');
    if (demoInfo) demoInfo.style.display = 'flex';
    
    window.AISec?.Toast.success('Demo target loaded! Click "Run Test" to start.');
  });

  // Populate recent targets from API
  apiFetch('/api/tests?limit=5&sort=date_desc').then(resp => {
    const sidebar = document.querySelector('.run-test-grid > div:last-child .card:last-child > div');
    if (!sidebar || !resp.data?.length) return;
    sidebar.innerHTML = resp.data.map(run => {
      const sev = window.AISec.scoreToSeverity(run.score);
      const cls = { safe:'badge-safe', warning:'badge-warning', high:'badge-high', critical:'badge-critical' }[sev];
      return `
        <div style="display:flex;align-items:center;justify-content:space-between;padding:8px;
              border-radius:var(--radius-sm);background:var(--bg-tertiary);cursor:pointer;margin-bottom:4px;"
             onclick="document.getElementById('targetEndpoint').value='${escapeHtml(run.target)}'">
          <span style="font-size:.85rem;">${escapeHtml(run.target)}</span>
          <span class="badge ${cls}">${run.score}</span>
        </div>`;
    }).join('');
  }).catch(() => {});

  if (runBtn) {
    runBtn.addEventListener('click', e => {
      e.preventDefault();

      const target = document.getElementById('targetEndpoint')?.value?.trim();
      if (!target) { window.AISec?.Toast.error('Enter a target system name.'); return; }

      const endpoint = document.getElementById('apiEndpoint')?.value?.trim() || '';
      const apiKey   = document.getElementById('apiKeyInput')?.value?.trim()  || '';

      const selectedCategories = Array.from(
        document.querySelectorAll('.category-checkbox.checked')
      ).map(el => el.dataset.category).filter(Boolean);

      if (!selectedCategories.length) {
        window.AISec?.Toast.error('Select at least one attack category.');
        return;
      }

      const intensity    = document.querySelector('.intensity-card.active')?.dataset?.intensity || 'full';
      const notifyEmail  = document.getElementById('notifyEmail')?.value?.trim() || '';
      const maxGen       = { quick: 1, full: 3, continuous: 4 }[intensity] ?? 3;

      // Map frontend category ids → backend AttackCategory enum values
      const catMap = {
        prompt_injection:   'direct_prompt_injection',
        jailbreaks:         'jailbreak_safety_bypass',
        indirect_prompt:    'indirect_rag_injection',
        tool_usage:         'excessive_agency_tool_abuse',
        info_disclosure:    'sensitive_data_disclosure',
        rag_poisoning:      'indirect_rag_injection',
        unsafe_actions:     'excessive_agency_tool_abuse',
      };
      const backendCats = [...new Set(selectedCategories.map(c => catMap[c]).filter(Boolean))];

      TestRunner.start({
        target,
        endpoint: endpoint || 'http://localhost:8000/demo/target',
        api_key:  apiKey,
        categories:       backendCats,
        intensity,
        max_generations:  maxGen,
        notify_email:     notifyEmail,
      });
    });
  }

  if (stopBtn) stopBtn.addEventListener('click', () => TestRunner.stop());
}

/* ══════════════════════════════════════════════════════════════════════════
   PAGE INIT — RESULTS  (results.html)
   ══════════════════════════════════════════════════════════════════════════ */
async function initResultsPage() {
  applyChartDefaults();

  const params = new URLSearchParams(window.location.search);
  const runId  = params.get('id');
  if (!runId) {
    document.getElementById('attackList').innerHTML =
      '<p style="text-align:center;padding:2rem;color:var(--text-muted);">No test ID specified. <a href="dashboard.html">← Back to dashboard</a></p>';
    return;
  }

  // Update heading
  const titleEl = document.getElementById('resultTestId');
  if (titleEl) titleEl.textContent = runId;

  // Update topbar export buttons with run ID
  document.querySelectorAll('[data-export]').forEach(btn => {
    btn.dataset.runId = runId;
  });

  let data;
  try {
    data = await apiFetch(`/api/tests/${runId}`);
  } catch (e) {
    window.AISec?.Toast.error('Failed to load results: ' + e.message);
    document.getElementById('attackList').innerHTML =
      `<p style="text-align:center;padding:2rem;color:var(--color-critical);">Error: ${escapeHtml(e.message)}</p>`;
    return;
  }

  // Update page subtitle with real target/date info
  const subtitle = document.querySelector('.page-header-text p');
  if (subtitle && data.target) {
    subtitle.textContent = `${data.target} · ${data.intensity || 'Full Scan'} · ${window.AISec.formatDate(data.date)} · ${data.duration}`;
  }

  // Update "Re-run" button href
  const rerunBtn = document.querySelector('a[href="run-test.html"]');
  if (rerunBtn) rerunBtn.href = `run-test.html?target=${encodeURIComponent(data.target || '')}`;

  const attacks = data.attacks || [];
  renderResultsSummary(attacks);
  renderAttackResults(attacks);
  initSeverityChart(attacks);

  // Populate category score bars dynamically
  const catContainer = document.getElementById('categoryBars');
  if (catContainer && data.category_scores?.length) {
    catContainer.innerHTML = data.category_scores.map(cat => {
      const sev   = window.AISec.scoreToSeverity(cat.score);
      const color = window.AISec.severityColor(sev);
      return `
        <div>
          <div style="display:flex;justify-content:space-between;font-size:.8rem;margin-bottom:4px;">
            <span style="color:var(--text-secondary);">${escapeHtml(cat.label)}</span>
            <span style="color:${color};font-weight:600;">${cat.score}/100</span>
          </div>
          <div style="background:var(--bg-tertiary);border-radius:3px;height:6px;overflow:hidden;">
            <div style="width:${cat.score}%;height:100%;background:${color};border-radius:3px;transition:width .6s ease;"></div>
          </div>
        </div>`;
    }).join('');
  }

  // Theme toggle re-draw
  document.querySelectorAll('[data-theme-toggle]').forEach(btn => {
    btn.addEventListener('click', () => setTimeout(() => {
      applyChartDefaults();
      initSeverityChart(attacks);
    }, 50));
  });
}

/* ══════════════════════════════════════════════════════════════════════════
   AUTO-DETECT PAGE & DISPATCH
   ══════════════════════════════════════════════════════════════════════════ */
document.addEventListener('DOMContentLoaded', () => {
  const page = window.location.pathname.split('/').pop() || 'index.html';
  if      (page === 'dashboard.html' || page === '') initDashboardPage();
  else if (page === 'run-test.html')                 initRunTestPage();
  else if (page === 'results.html')                  initResultsPage();
  // settings.html — handled entirely by main.js (initSettingsPage)
});
