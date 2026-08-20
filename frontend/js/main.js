/**
 * main.js — Team Mavericks AI Security Testing Platform
 * Shared utilities: sidebar, theme, toasts, table controls,
 * settings page (all panels wired to real API endpoints),
 * export buttons, connections panel.
 *
 * API_BASE is defined in dashboard.js (loaded first on dashboard pages).
 * On pages that don't load dashboard.js (index.html) we fall back to ''.
 */

'use strict';

/* ── safe apiFetch wrapper (used on pages that don't load dashboard.js) ── */
function _apiFetch(path, opts = {}) {
  const base = (typeof API_BASE !== 'undefined') ? API_BASE : '';
  return fetch(base + path, {
    headers: { 'Content-Type': 'application/json', ...opts.headers },
    ...opts,
  }).then(r => {
    if (!r.ok) return r.json().then(e => { throw new Error(e.detail || r.statusText); });
    return r.json();
  });
}

/* ══════════════════════════════════════════════════════════════════════════
   THEME MANAGER
   ══════════════════════════════════════════════════════════════════════════ */
const ThemeManager = (() => {
  const KEY   = 'aisec-theme';
  const LIGHT = 'light-mode';

  function getPreferred() {
    return localStorage.getItem(KEY)
      || (window.matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark');
  }

  function apply(theme) {
    document.body.classList.toggle(LIGHT, theme === 'light');
    localStorage.setItem(KEY, theme);
    document.querySelectorAll('[data-theme-toggle]').forEach(btn => {
      btn.textContent = theme === 'light' ? '🌙' : '☀️';
      btn.setAttribute('aria-label',
        theme === 'light' ? 'Switch to dark mode' : 'Switch to light mode');
    });
  }

  function toggle() {
    apply(document.body.classList.contains(LIGHT) ? 'dark' : 'light');
  }

  function init() {
    apply(getPreferred());
    document.querySelectorAll('[data-theme-toggle]').forEach(btn =>
      btn.addEventListener('click', toggle));
  }

  return { init, toggle, apply, getPreferred };
})();

/* ══════════════════════════════════════════════════════════════════════════
   SIDEBAR MANAGER
   ══════════════════════════════════════════════════════════════════════════ */
const SidebarManager = (() => {
  const KEY = 'aisec-sidebar-collapsed';
  let sidebar, mainContent, overlay;

  const isCollapsed   = () => localStorage.getItem(KEY) === 'true';
  const setCollapsed  = val => {
    localStorage.setItem(KEY, val);
    sidebar.classList.toggle('collapsed', val);
    mainContent.classList.toggle('collapsed', val);
  };

  function openMobile()  {
    sidebar.classList.add('mobile-open');
    overlay.classList.add('visible');
    document.body.style.overflow = 'hidden';
  }
  function closeMobile() {
    sidebar.classList.remove('mobile-open');
    overlay.classList.remove('visible');
    document.body.style.overflow = '';
  }

  function init() {
    sidebar     = document.getElementById('sidebar');
    mainContent = document.getElementById('mainContent');
    overlay     = document.getElementById('sidebarOverlay');
    if (!sidebar || !mainContent) return;

    if (window.innerWidth > 768) setCollapsed(isCollapsed());

    document.getElementById('sidebarToggle')?.addEventListener('click', () => setCollapsed(!isCollapsed()));
    document.getElementById('mobileMenuBtn')?.addEventListener('click', openMobile);
    overlay?.addEventListener('click', closeMobile);

    sidebar.querySelectorAll('.nav-item').forEach(item =>
      item.addEventListener('click', () => { if (window.innerWidth <= 768) closeMobile(); }));

    window.addEventListener('resize', () => {
      if (window.innerWidth > 768) { closeMobile(); setCollapsed(isCollapsed()); }
    });
  }

  return { init, open: openMobile, close: closeMobile };
})();

/* ══════════════════════════════════════════════════════════════════════════
   TOAST NOTIFICATIONS
   ══════════════════════════════════════════════════════════════════════════ */
const Toast = (() => {
  let container;
  const ICONS = { success:'✅', error:'❌', warning:'⚠️', info:'ℹ️' };

  function getContainer() {
    if (!container) {
      container = document.createElement('div');
      container.className = 'toast-container';
      document.body.appendChild(container);
    }
    return container;
  }

  function show(message, type = 'info', duration = 3500) {
    const toast = document.createElement('div');
    toast.className = 'toast fade-in';
    toast.innerHTML = `<span>${ICONS[type] || ICONS.info}</span><span>${message}</span>`;
    getContainer().appendChild(toast);
    setTimeout(() => {
      toast.style.cssText += 'opacity:0;transform:translateY(10px);transition:all .3s ease;';
      setTimeout(() => toast.remove(), 300);
    }, duration);
  }

  return {
    success: (m, d) => show(m, 'success', d),
    error:   (m, d) => show(m, 'error',   d),
    warning: (m, d) => show(m, 'warning', d),
    info:    (m, d) => show(m, 'info',    d),
  };
})();

/* ══════════════════════════════════════════════════════════════════════════
   TABLE MANAGER  (sort + search + filter)
   ══════════════════════════════════════════════════════════════════════════ */
const TableManager = (() => {
  function init(tableId, opts = {}) {
    const table = document.getElementById(tableId);
    if (!table) return;
    const tbody = table.querySelector('tbody');
    let rows = Array.from(tbody.querySelectorAll('tr'));
    let sortCol = -1, sortDir = 1;

    if (opts.searchInputId) {
      document.getElementById(opts.searchInputId)?.addEventListener('input', e => {
        const q = e.target.value.toLowerCase();
        rows.forEach(r => { r.style.display = r.textContent.toLowerCase().includes(q) ? '' : 'none'; });
      });
    }

    if (opts.filterId) {
      document.getElementById(opts.filterId)?.addEventListener('change', e => {
        const val = e.target.value;
        rows.forEach(r => {
          if (!val) { r.style.display = ''; return; }
          const cell = r.querySelector('[data-filter]');
          r.style.display = (!cell || cell.dataset.filter === val) ? '' : 'none';
        });
      });
    }

    if (opts.sortable !== false) {
      table.querySelectorAll('th.sortable').forEach((th, idx) => {
        th.addEventListener('click', () => {
          table.querySelectorAll('th').forEach(h => h.classList.remove('asc','desc'));
          sortDir = sortCol === idx ? sortDir * -1 : 1;
          sortCol = idx;
          th.classList.add(sortDir === 1 ? 'asc' : 'desc');
          rows.sort((a, b) => {
            const va = a.cells[idx]?.textContent.trim() || '';
            const vb = b.cells[idx]?.textContent.trim() || '';
            const na = parseFloat(va), nb = parseFloat(vb);
            if (!isNaN(na) && !isNaN(nb)) return (na - nb) * sortDir;
            return va.localeCompare(vb) * sortDir;
          });
          rows.forEach(r => tbody.appendChild(r));
        });
      });
    }
  }
  return { init };
})();

/* ══════════════════════════════════════════════════════════════════════════
   MISC UI HELPERS
   ══════════════════════════════════════════════════════════════════════════ */
function highlightActiveNav() {
  const current = window.location.pathname.split('/').pop() || 'index.html';
  document.querySelectorAll('.nav-item[href]').forEach(link => {
    link.classList.toggle('active', link.getAttribute('href').split('/').pop() === current);
  });
}

function initExpandableItems() {
  document.querySelectorAll('.attack-item-header').forEach(hdr =>
    hdr.addEventListener('click', () => {
      const item = hdr.closest('.attack-item');
      item.classList.toggle('open');
    })
  );
}

function initToggleSwitches() {
  document.querySelectorAll('.toggle-switch').forEach(sw =>
    sw.addEventListener('click', () => sw.classList.toggle('on')));
}

function initCategoryCheckboxes() {
  document.querySelectorAll('.category-checkbox').forEach(label =>
    label.addEventListener('click', () => {
      label.classList.toggle('checked');
      const cb = label.querySelector('input[type="checkbox"]');
      if (cb) cb.checked = !cb.checked;
    }));
}

function initIntensityCards() {
  document.querySelectorAll('.intensity-card').forEach(card =>
    card.addEventListener('click', () => {
      document.querySelectorAll('.intensity-card').forEach(c => c.classList.remove('active'));
      card.classList.add('active');
    }));
}

function initApiKeyToggle() {
  document.querySelectorAll('[data-toggle-visibility]').forEach(btn => {
    const input = document.getElementById(btn.dataset.toggleVisibility);
    if (!input) return;
    btn.addEventListener('click', () => {
      input.type = input.type === 'password' ? 'text' : 'password';
      btn.textContent = input.type === 'password' ? '👁️' : '🙈';
    });
  });
}

/* ══════════════════════════════════════════════════════════════════════════
   EXPORT BUTTONS — wired to GET /api/tests/:id/export?format=csv|json
   ══════════════════════════════════════════════════════════════════════════ */
function initExportButtons() {
  document.querySelectorAll('[data-export]').forEach(btn => {
    btn.addEventListener('click', async () => {
      const format = btn.dataset.export;
      // run ID comes from data-run-id (set by initResultsPage) or the URL
      const runId  = btn.dataset.runId
        || new URLSearchParams(window.location.search).get('id');

      if (!runId) {
        Toast.info(`Export as ${format.toUpperCase()} — no test run selected.`);
        return;
      }

      Toast.info(`Generating ${format.toUpperCase()} report for ${runId}…`);
      try {
        const base = (typeof API_BASE !== 'undefined') ? API_BASE : '';
        const url  = `${base}/api/tests/${runId}/export?format=${format}`;
        const res  = await fetch(url);
        if (!res.ok) throw new Error(await res.text());
        const blob = await res.blob();
        const a = document.createElement('a');
        a.href = URL.createObjectURL(blob);
        a.download = `${runId}-report.${format === 'json' ? 'json' : format}`;
        a.click();
        URL.revokeObjectURL(a.href);
        Toast.success(`${format.toUpperCase()} downloaded.`);
      } catch (e) {
        Toast.error('Export failed: ' + e.message);
      }
    });
  });
}

/* ══════════════════════════════════════════════════════════════════════════
   SETTINGS PAGE — tabs + all panels wired to real API endpoints
   ══════════════════════════════════════════════════════════════════════════ */

/* ── Tab navigation ─────────────────────────────────────────────────────── */
function initSettingsTabs() {
  const navItems = document.querySelectorAll('.settings-nav-item');
  const panels   = document.querySelectorAll('.settings-panel');
  if (!navItems.length) return;

  navItems.forEach(item => {
    item.addEventListener('click', () => {
      navItems.forEach(i => i.classList.remove('active'));
      panels.forEach(p => p.classList.remove('active'));
      item.classList.add('active');
      document.getElementById(item.dataset.panel)?.classList.add('active');
    });
  });
}

/* ── Connections panel ──────────────────────────────────────────────────── */
async function initConnectionsPanel() {
  // Load existing connections from API and render them
  const listEl = document.getElementById('connectionsList');
  if (!listEl) return;

  async function loadConnections() {
    try {
      const { data } = await _apiFetch('/api/connections');
      listEl.innerHTML = data.map(conn => `
        <div id="conn-${conn.id}" style="background:var(--bg-tertiary);border:1px solid var(--border-color);
             border-radius:var(--radius-md);padding:var(--space-md);display:flex;align-items:center;
             gap:var(--space-md);flex-wrap:wrap;">
          <div style="width:40px;height:40px;border-radius:var(--radius-sm);background:rgba(88,166,255,.15);
               display:flex;align-items:center;justify-content:center;font-size:1.1rem;flex-shrink:0;">🤖</div>
          <div style="flex:1;min-width:0;">
            <div style="font-weight:600;font-size:.9rem;">${conn.name}</div>
            <div style="font-size:.78rem;color:var(--text-muted);font-family:var(--font-mono);
                 overflow:hidden;text-overflow:ellipsis;white-space:nowrap;">${conn.endpoint}</div>
          </div>
          <span class="badge ${conn.status === 'connected' ? 'badge-safe' : 'badge-warning'}">
            ${conn.status === 'connected' ? 'Connected' : 'Error'}
          </span>
          <button class="btn btn-danger btn-sm" onclick="deleteConnection('${conn.id}')">Remove</button>
        </div>`).join('') || '<p style="color:var(--text-muted);font-size:.875rem;">No connections saved yet.</p>';
    } catch (e) {
      listEl.innerHTML = `<p style="color:var(--color-critical);">Failed to load connections: ${e.message}</p>`;
    }
  }
  await loadConnections();

  // Test connection button
  document.getElementById('testConnBtn')?.addEventListener('click', async () => {
    const endpoint = document.getElementById('newEndpoint')?.value?.trim();
    const apiKey   = document.getElementById('newApiKey')?.value?.trim() || '';
    if (!endpoint) { Toast.warning('Enter an endpoint URL first.'); return; }
    Toast.info('Testing connection…');
    try {
      const r = await _apiFetch('/api/connections/test', {
        method: 'POST',
        body: JSON.stringify({ endpoint, api_key: apiKey }),
      });
      if (r.reachable) Toast.success(`Reachable! Latency: ${r.latency_ms}ms`);
      else             Toast.error(`Unreachable: ${r.message}`);
    } catch (e) { Toast.error('Test failed: ' + e.message); }
  });

  // Save new connection
  document.getElementById('saveConnBtn')?.addEventListener('click', async () => {
    const name     = document.getElementById('newSystemName')?.value?.trim();
    const endpoint = document.getElementById('newEndpoint')?.value?.trim();
    const provider = document.getElementById('newProvider')?.value || 'Custom REST API';
    const apiKey   = document.getElementById('newApiKey')?.value?.trim() || '';
    if (!name || !endpoint) { Toast.warning('Name and endpoint are required.'); return; }
    try {
      await _apiFetch('/api/connections', {
        method: 'POST',
        body: JSON.stringify({ name, endpoint, provider, api_key: apiKey }),
      });
      Toast.success('Connection saved!');
      // Clear form
      ['newSystemName','newEndpoint','newApiKey'].forEach(id => {
        const el = document.getElementById(id);
        if (el) el.value = '';
      });
      await loadConnections();
    } catch (e) { Toast.error('Save failed: ' + e.message); }
  });

  // Make deleteConnection global so inline onclick works
  window.deleteConnection = async (connId) => {
    if (!confirm('Remove this connection?')) return;
    try {
      await _apiFetch(`/api/connections/${connId}`, { method: 'DELETE' });
      Toast.success('Connection removed.');
      await loadConnections();
    } catch (e) { Toast.error('Remove failed: ' + e.message); }
  };
}

/* ── Schedule panel ─────────────────────────────────────────────────────── */
function initSchedulePanel() {
  document.querySelectorAll('[data-save-schedule]').forEach(btn => {
    btn.addEventListener('click', async () => {
      const connId    = btn.dataset.saveSchedule;
      const frequency = document.getElementById(`schedFreq-${connId}`)?.value  || 'weekly';
      const run_at    = document.getElementById(`schedTime-${connId}`)?.value  || '02:00';
      const day       = document.getElementById(`schedDay-${connId}`)?.value   || 'Tuesday';
      const intensity = document.getElementById(`schedIntensity-${connId}`)?.value || 'full';
      try {
        await _apiFetch(`/api/schedule/${connId}`, {
          method: 'PUT',
          body: JSON.stringify({ frequency, run_at_utc: run_at, day_of_week: day, intensity }),
        });
        Toast.success('Schedule saved!');
      } catch (e) { Toast.error('Save failed: ' + e.message); }
    });
  });
}

/* ── Notifications panel ────────────────────────────────────────────────── */
function initNotificationsPanel() {
  // Load current settings and pre-fill form fields
  _apiFetch('/api/notifications').then(settings => {
    const em = settings.email || {};
    const sl = settings.slack || {};

    _setVal('notifEmail1',  em.primary || '');
    _setVal('notifEmail2',  em.cc      || '');
    _setVal('slackWebhook', sl.webhook_url || '');
    _setVal('slackChannel', sl.channel || '#security-alerts');

    // Reflect saved toggle state
    _setToggle('toggleEmailComplete', em.on_complete);
    _setToggle('toggleEmailCritical', em.on_critical);
    _setToggle('toggleEmailDigest',   em.weekly_digest);
    _setToggle('toggleSlackCritical', sl.on_critical);
    _setToggle('toggleSlackComplete', sl.on_complete);
  }).catch(() => {});

  // Save email settings
  document.getElementById('saveEmailBtn')?.addEventListener('click', async () => {
    const body = {
      primary:       document.getElementById('notifEmail1')?.value?.trim() || '',
      cc:            document.getElementById('notifEmail2')?.value?.trim() || '',
      on_complete:   _getToggle('toggleEmailComplete'),
      on_critical:   _getToggle('toggleEmailCritical'),
      weekly_digest: _getToggle('toggleEmailDigest'),
    };
    try {
      await _apiFetch('/api/notifications/email', { method:'POST', body: JSON.stringify(body) });
      Toast.success('Email settings saved!');
    } catch (e) { Toast.error('Save failed: ' + e.message); }
  });

  // Save Slack settings
  document.getElementById('saveSlackBtn')?.addEventListener('click', async () => {
    const webhook = document.getElementById('slackWebhook')?.value?.trim() || '';
    if (!webhook) { Toast.warning('Enter a Slack webhook URL.'); return; }
    const body = {
      webhook_url: webhook,
      channel:     document.getElementById('slackChannel')?.value?.trim() || '#security-alerts',
      on_critical: _getToggle('toggleSlackCritical'),
      on_complete: _getToggle('toggleSlackComplete'),
    };
    try {
      await _apiFetch('/api/notifications/slack', { method:'POST', body: JSON.stringify(body) });
      Toast.success('Slack settings saved!');
    } catch (e) { Toast.error('Save failed: ' + e.message); }
  });

  // Test Slack message
  document.getElementById('testSlackBtn')?.addEventListener('click', async () => {
    const webhook = document.getElementById('slackWebhook')?.value?.trim() || '';
    if (!webhook) { Toast.warning('Enter a Slack webhook URL first.'); return; }
    try {
      const r = await _apiFetch('/api/notifications/slack/test', {
        method: 'POST',
        body: JSON.stringify({
          webhook_url: webhook,
          channel: document.getElementById('slackChannel')?.value?.trim() || '#security-alerts',
        }),
      });
      Toast.success(r.message || 'Test message sent!');
    } catch (e) { Toast.error('Test failed: ' + e.message); }
  });

  // Save PagerDuty / webhook
  document.getElementById('savePdBtn')?.addEventListener('click', async () => {
    const webhook_url  = document.getElementById('pdWebhook')?.value?.trim() || '';
    const routing_key  = document.getElementById('pdKey')?.value?.trim() || '';
    if (!webhook_url) { Toast.warning('Enter a webhook URL.'); return; }
    try {
      await _apiFetch('/api/notifications/pagerduty', {
        method: 'POST', body: JSON.stringify({ webhook_url, routing_key }),
      });
      Toast.success('Webhook saved!');
    } catch (e) { Toast.error('Save failed: ' + e.message); }
  });
}

/* ── Account panel ──────────────────────────────────────────────────────── */
function initAccountPanel() {
  // Change password
  document.getElementById('changePassBtn')?.addEventListener('click', async () => {
    const current = document.getElementById('currentPass')?.value || '';
    const next    = document.getElementById('newPass')?.value     || '';
    const confirm = document.getElementById('confirmPass')?.value  || '';
    if (!current || !next) { Toast.warning('Fill in current and new password.'); return; }
    if (next !== confirm)  { Toast.error('Passwords do not match.');             return; }
    if (next.length < 8)   { Toast.error('Password must be at least 8 characters.'); return; }
    try {
      await _apiFetch('/api/account/change-password', {
        method: 'POST',
        body: JSON.stringify({ current_password: current, new_password: next }),
      });
      Toast.success('Password updated!');
      ['currentPass','newPass','confirmPass'].forEach(id => {
        const el = document.getElementById(id); if (el) el.value = '';
      });
    } catch (e) { Toast.error('Error: ' + e.message); }
  });

  // Generate new API token
  document.getElementById('regenTokenBtn')?.addEventListener('click', async () => {
    if (!confirm('Regenerate your API token? All existing integrations will need updating.')) return;
    try {
      const r = await _apiFetch('/api/account/tokens');
      const input = document.getElementById('apiToken');
      if (input) { input.value = r.token; input.type = 'text'; }
      Toast.success('New token generated. Save it now — it will be masked again when you reload.');
    } catch (e) { Toast.error('Error: ' + e.message); }
  });

  // Copy token
  document.getElementById('copyTokenBtn')?.addEventListener('click', () => {
    const val = document.getElementById('apiToken')?.value || '';
    if (!val) { Toast.warning('No token to copy.'); return; }
    navigator.clipboard.writeText(val).then(() => Toast.success('Token copied!'));
  });
}

/* ── helpers ────────────────────────────────────────────────────────────── */
function _setVal(id, val) {
  const el = document.getElementById(id); if (el) el.value = val;
}
function _setToggle(id, on) {
  const el = document.getElementById(id);
  if (el) el.classList.toggle('on', !!on);
}
function _getToggle(id) {
  return document.getElementById(id)?.classList.contains('on') ?? false;
}

/* ══════════════════════════════════════════════════════════════════════════
   SETTINGS PAGE — top-level init
   Detects settings.html and activates all panels.
   ══════════════════════════════════════════════════════════════════════════ */
async function initSettingsPage() {
  initSettingsTabs();

  // Wire all toggle switches (must come before loading saved state)
  initToggleSwitches();

  // Give toggle switches stable IDs that match the notification save logic.
  // The settings.html uses class-based toggles; we resolve them by position
  // per panel if explicit IDs are absent.
  _assignToggleIds();

  await initConnectionsPanel();
  initSchedulePanel();
  initNotificationsPanel();
  initAccountPanel();
}

function _assignToggleIds() {
  // Email notification toggles (panel-notifications, first 3 toggles)
  const emailToggles = document.querySelectorAll('#panel-notifications .toggle-row .toggle-switch');
  const emailIds = ['toggleEmailComplete','toggleEmailCritical','toggleEmailDigest'];
  emailToggles.forEach((sw, i) => { if (emailIds[i] && !sw.id) sw.id = emailIds[i]; });

  // Slack toggles (next 2)
  const allToggles = document.querySelectorAll('#panel-notifications .toggle-switch');
  const slackIds = ['toggleSlackCritical','toggleSlackComplete'];
  // Slack toggles start at index 3
  [allToggles[3], allToggles[4]].forEach((sw, i) => {
    if (sw && slackIds[i] && !sw.id) sw.id = slackIds[i];
  });
}

/* ══════════════════════════════════════════════════════════════════════════
   UTILITY HELPERS (exposed on window.AISec)
   ══════════════════════════════════════════════════════════════════════════ */
function formatDate(iso) {
  return new Date(iso).toLocaleDateString('en-US', {
    month:'short', day:'numeric', year:'numeric',
    hour:'2-digit', minute:'2-digit',
  });
}

function scoreToSeverity(score) {
  if (score >= 80) return 'safe';
  if (score >= 60) return 'warning';
  if (score >= 40) return 'high';
  return 'critical';
}

function severityColor(level) {
  return { safe:'#3fb950', warning:'#d29922', high:'#f0883e', critical:'#f85149' }[level] || '#d29922';
}

function truncate(str, max = 80) {
  return String(str).length > max ? String(str).slice(0, max) + '…' : str;
}

function downloadBlob(blob, filename) {
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url; a.download = filename; a.click();
  URL.revokeObjectURL(url);
}

/* ══════════════════════════════════════════════════════════════════════════
   GLOBAL PAGE INIT
   ══════════════════════════════════════════════════════════════════════════ */
function initPage() {
  ThemeManager.init();
  SidebarManager.init();
  highlightActiveNav();
  initExpandableItems();
  initCategoryCheckboxes();
  initIntensityCards();
  initApiKeyToggle();
  initExportButtons();
  initServerStatus();

  // Settings page
  const page = window.location.pathname.split('/').pop();
  if (page === 'settings.html') initSettingsPage();
}

/* ── Server Status Indicator ──────────────────────────────────────────────── */
function initServerStatus() {
  const pill = document.getElementById('serverStatusPill');
  const dot  = document.getElementById('serverStatusDot');
  const text = document.getElementById('serverStatusText');
  
  if (!pill || !dot || !text) return;

  async function checkStatus() {
    try {
      const base = (typeof API_BASE !== 'undefined') ? API_BASE : '';
      const res = await fetch(base + '/api/health', { method: 'GET' });
      if (res.ok) {
        dot.className = 'status-dot dot-safe';
        text.textContent = 'Connected';
        pill.title = 'Backend server is online';
      } else {
        throw new Error('Server error');
      }
    } catch (e) {
      dot.className = 'status-dot dot-critical';
      text.textContent = 'Offline';
      pill.title = 'Cannot reach backend server';
    }
  }

  checkStatus();
  // Re-check every 30 seconds
  setInterval(checkStatus, 30000);
}

document.addEventListener('DOMContentLoaded', initPage);

/* ── Expose on window.AISec for use in dashboard.js ── */
window.AISec = {
  ThemeManager, SidebarManager, Toast, TableManager,
  formatDate, scoreToSeverity, severityColor, truncate, downloadBlob,
};
