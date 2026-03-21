/* Copyright (c) 2026 Prashan Chamara - Tux-Talks */
/**
 * Tux Talks — Frontend Logic
 * Pillars 1–10: SSH · Docker · Services · Logs · Backup · Firewall ·
 *               Monitoring · Deploy · Cron · Maintenance + Auth
 *
 * Gold Rules:
 *  1. No Naked Errors  — friendly messages, never stack traces
 *  2. Visual Feedback  — spinners on every async action
 *  3. Single Pane      — everything in modals, never new tabs
 */

'use strict';

// ─────────────────────────────────────────
// State
// ─────────────────────────────────────────
let allServers    = [];
let activeServerId = null;         // server-detail modal

// Docker
let dockerServerId         = null;
let pendingContainerAction = null;

// Services
let servicesServerId  = null;
let servicesActiveTab = 'services';

// Firewall
let firewallServerId    = null;
let firewallActive      = false;
let pendingFwToggle     = null;    // true=enable, false=disable

// Logs
let syslogServerId   = null;
let syslogSource     = 'syslog';
let syslogInterval   = null;

// Sparklines — rolling 10-sample history per server
const metricsHistory = {};         // { serverId: { cpu: [], ram: [] } }
let sparklineInterval = null;

// Backup Engine
let backupServerId     = null;
let backupActiveType   = 'folder';  // 'folder' | 'database'
let pendingRestoreFile = null;

// Deploy
let deployServerId = null;

// Cronjob Creator
let cronServerId = null;

// Maintenance
let maintenanceServerId  = null;
let maintActiveTab       = 'updates';
let pendingMaintAction   = null;   // { type, payload }

// Last-clicked server (for sidebar nav shortcuts)
let lastActiveServerId   = null;

// CSRF token — fetched once on load, included in all state-changing requests
let _csrfToken = null;

// Sudo password — cached in memory for the session, sent as X-Sudo-Password header
let _sudoPassword = null;

// ─────────────────────────────────────────
// Shared port labels
// ─────────────────────────────────────────
const PORT_LABELS = {
  21: 'FTP', 22: 'SSH ⚠', 23: 'Telnet', 25: 'SMTP', 53: 'DNS',
  80: 'Web Traffic (HTTP)', 110: 'POP3', 143: 'IMAP',
  443: 'Web Traffic (HTTPS)', 587: 'Email (SMTP)',
  3306: 'MySQL Database', 5432: 'PostgreSQL Database',
  6379: 'Redis Cache', 8080: 'HTTP (Alternate)', 8443: 'HTTPS (Alternate)',
  27017: 'MongoDB', 3000: 'Node.js App', 5000: 'Flask / Python App',
};

// ─────────────────────────────────────────
// DOM helpers
// ─────────────────────────────────────────
const $  = (sel, ctx = document) => ctx.querySelector(sel);
const $$ = (sel, ctx = document) => [...ctx.querySelectorAll(sel)];
function showEl(...els) { els.forEach(e => e?.classList.remove('hidden')); }
function hideEl(...els) { els.forEach(e => e?.classList.add('hidden')); }

// ─────────────────────────────────────────
// Toast
// ─────────────────────────────────────────
function toast(msg, type = 'info') {
  const icons = { success: 'check-circle', error: 'alert-circle', info: 'info' };
  const el = document.createElement('div');
  el.className = `toast toast--${type}`;
  el.innerHTML = `<svg xmlns="http://www.w3.org/2000/svg" width="14" height="14" viewBox="0 0 24 24"
    fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"
    class="shrink-0" data-lucide="${icons[type]}"></svg><span>${msg}</span>`;
  $('#toast-container').appendChild(el);
  lucide.createIcons({ nodes: [el] });
  setTimeout(() => el.remove(), 3400);
}

// ─────────────────────────────────────────
// API wrapper
// ─────────────────────────────────────────
async function apiFetch(url, options = {}, _sudoRetried = false) {
  // Catch both network failures (fetch throws) and JSON parse errors
  // (Flask returned an HTML error page instead of JSON).
  // Every caller can safely destructure { ok, data } without its own try/catch,
  // so spinners and disabled states are always restored even when the server is down.
  try {
    // Attach CSRF token to all state-changing requests
    const method = (options.method || 'GET').toUpperCase();
    const extraHeaders = {};
    if (_csrfToken && method !== 'GET') {
      extraHeaders['X-CSRF-Token'] = _csrfToken;
    }
    if (_sudoPassword) {
      extraHeaders['X-Sudo-Password'] = _sudoPassword;
    }
    const res = await fetch(url, {
      headers: { 'Content-Type': 'application/json', ...extraHeaders, ...options.headers },
      ...options,
    });
    let data = {};
    try { data = await res.json(); } catch (_) {
      data = { message: `Server returned an unexpected response (HTTP ${res.status}).` };
    }
    // Auto-handle sudo password prompt — show modal and retry once
    if (data.sudo_required && !_sudoRetried) {
      const pw = await _promptSudo(!!_sudoPassword); // pass true if this is a retry (wrong pw)
      if (pw !== null) {
        _sudoPassword = pw;
        return apiFetch(url, options, true);
      }
    }
    return { ok: res.ok, status: res.status, data };
  } catch (err) {
    return {
      ok: false, status: 0,
      data: { message: 'Network error — check that the Tux Talks server is running.' },
    };
  }
}

// ─────────────────────────────────────────
// Sudo password prompt
// ─────────────────────────────────────────
function _promptSudo(showError = false) {
  return new Promise(resolve => {
    const modal  = $('#sudo-modal');
    const input  = $('#sudo-pw-input');
    const errMsg = $('#sudo-error-msg');
    input.value  = '';
    showError ? errMsg.classList.remove('hidden') : errMsg.classList.add('hidden');
    modal.classList.remove('hidden');
    setTimeout(() => input.focus(), 50);

    function submit() {
      const pw = input.value.trim();
      modal.classList.add('hidden');
      cleanup();
      resolve(pw || null);
    }
    function cancel() {
      modal.classList.add('hidden');
      cleanup();
      resolve(null);
    }
    function onKey(e) {
      if (e.key === 'Enter')  submit();
      if (e.key === 'Escape') cancel();
    }
    function cleanup() {
      $('#sudo-submit-btn').removeEventListener('click', submit);
      $('#sudo-cancel-btn').removeEventListener('click', cancel);
      document.removeEventListener('keydown', onKey);
    }
    $('#sudo-submit-btn').addEventListener('click', submit);
    $('#sudo-cancel-btn').addEventListener('click', cancel);
    document.addEventListener('keydown', onKey);
  });
}

async function _initCsrf() {
  try {
    const res  = await fetch('/api/csrf-token');
    const data = await res.json();
    if (data.token) _csrfToken = data.token;
  } catch (_) { /* non-fatal — requests without CSRF will return 403 */ }
}

// ─────────────────────────────────────────
// Inline SVG shorthand
// ─────────────────────────────────────────
function svg(icon, cls = 'w-3.5 h-3.5') {
  return `<svg xmlns="http://www.w3.org/2000/svg" class="${cls}" viewBox="0 0 24 24"
    fill="none" stroke="currentColor" stroke-width="2"
    stroke-linecap="round" stroke-linejoin="round" data-lucide="${icon}"></svg>`;
}

// ─────────────────────────────────────────
// Sparkline SVG generator
// ─────────────────────────────────────────
function renderSparklineSVG(values, color, width = 116, height = 26) {
  if (!values || values.length < 2) return '';
  const pad = 2;
  const pts = values.map((v, i) => {
    const x = pad + (i / (values.length - 1)) * (width  - 2 * pad);
    const y = height - pad - (Math.min(Math.max(v, 0), 100) / 100) * (height - 2 * pad);
    return [parseFloat(x.toFixed(1)), parseFloat(y.toFixed(1))];
  });
  const linePts = pts.map(p => p.join(',')).join(' ');
  const first = pts[0], last = pts[pts.length - 1];
  const area  = `${linePts} ${last[0]},${height - pad} ${first[0]},${height - pad}`;
  const gid   = `sg${Math.random().toString(36).slice(2, 6)}`;
  return `<svg width="${width}" height="${height}" viewBox="0 0 ${width} ${height}" style="display:block">
    <defs>
      <linearGradient id="${gid}" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0%" stop-color="${color}" stop-opacity="0.35"/>
        <stop offset="100%" stop-color="${color}" stop-opacity="0"/>
      </linearGradient>
    </defs>
    <polygon points="${area}" fill="url(#${gid})"/>
    <polyline points="${linePts}" fill="none" stroke="${color}" stroke-width="1.5"
              stroke-linecap="round" stroke-linejoin="round"/>
    <circle cx="${last[0]}" cy="${last[1]}" r="2" fill="${color}"/>
  </svg>`;
}

// ─────────────────────────────────────────
// Server list
// ─────────────────────────────────────────
async function loadServers() {
  const { ok, data } = await apiFetch('/api/servers');
  if (!ok) { toast('Could not load server list.', 'error'); return; }
  allServers = data;
  renderServers(allServers);
  updateStats(allServers);
  updateGroupList(allServers);
}

function updateStats(servers) {
  const online  = servers.filter(s => s.status === 'online').length;
  const offline = servers.filter(s => s.status === 'offline').length;
  const unknown = servers.filter(s => s.status === 'unknown').length;
  $('#stat-total').textContent   = servers.length;
  $('#stat-online').textContent  = online;
  $('#stat-offline').textContent = offline;
  $('#stat-unknown').textContent = unknown;
  const badge = $('#server-count-badge');
  if (servers.length) { badge.textContent = servers.length; showEl(badge); }
  else hideEl(badge);
}

function updateGroupList(servers) {
  const groups = [...new Set(servers.map(s => s.group || 'Default'))].sort();
  $('#group-list').innerHTML = groups.length
    ? groups.map(g => {
        const n = servers.filter(s => (s.group || 'Default') === g).length;
        return `<div class="flex items-center justify-between px-1 py-0.5 rounded hover:bg-white/5
                      cursor-pointer group-pill" data-group="${g}">
          <span class="truncate">${escHtml(g)}</span>
          <span class="text-[10px] bg-white/5 px-1.5 rounded-full">${n}</span></div>`;
      }).join('')
    : '<p class="text-slate-600 italic">No groups yet</p>';

  const gf = $('#group-filter');
  const cur = gf.value;
  gf.innerHTML = '<option value="">All Groups</option>' +
    groups.map(g => `<option value="${g}" ${g === cur ? 'selected' : ''}>${escHtml(g)}</option>`).join('');
  $$('.group-pill').forEach(p =>
    p.addEventListener('click', () => { gf.value = p.dataset.group; applyFilters(); })
  );
}

function renderServers(servers) {
  const grid = $('#server-grid'), emptyState = $('#empty-state');
  $$('.server-card', grid).forEach(c => c.remove());
  if (!servers.length) { showEl(emptyState); return; }
  hideEl(emptyState);

  servers.forEach(server => {
    const status = server.status || 'unknown';
    const card   = document.createElement('div');
    card.className = `server-card server-card--${status} animate-fade-in`;
    card.dataset.id = server.id;
    const notesHtml = server.notes
      ? `<p class="text-[11px] text-slate-500 mt-1.5 line-clamp-2 leading-relaxed italic">${escHtml(server.notes)}</p>`
      : '';
    card.innerHTML = `
      <div class="flex items-start justify-between gap-2 mb-2">
        <div class="flex items-center gap-2.5 min-w-0">
          <div class="status-dot status-dot--${status}"></div>
          <div class="min-w-0">
            <p class="font-semibold text-sm text-white truncate">${escHtml(server.name)}</p>
            <p class="text-[11px] text-slate-500 truncate">${escHtml(server.host)}:${server.port}</p>
          </div>
        </div>
        <span class="status-badge status-badge--${status} shrink-0">${statusLabel(status)}</span>
      </div>
      ${notesHtml}
      <div class="flex items-center gap-3 text-[11px] text-slate-500 mt-2.5 mb-3">
        <span class="flex items-center gap-1">${svg('user','w-3 h-3')} ${escHtml(server.username)}</span>
        <span class="flex items-center gap-1">${svg('tag','w-3 h-3')} ${escHtml(server.group||'Default')}</span>
        ${server.added_at ? `<span class="flex items-center gap-1 ml-auto">${svg('calendar','w-3 h-3')} ${escHtml(server.added_at.slice(0,10))}</span>` : ''}
      </div>
      <div class="flex gap-1.5 mb-1.5">
        <button class="card-btn card-btn--primary flex-1 test-btn" data-id="${server.id}">
          ${svg('zap','w-3 h-3')} Test
        </button>
        <button class="card-btn card-btn--ghost detail-btn" data-id="${server.id}">
          ${svg('bar-chart-2','w-3 h-3')} Stats
        </button>
      </div>
      <div class="flex gap-1.5 mb-1.5">
        <button class="card-btn card-btn--sky flex-1 docker-btn" data-id="${server.id}">
          ${svg('box','w-3 h-3')} Docker
        </button>
        <button class="card-btn card-btn--emerald flex-1 services-btn" data-id="${server.id}">
          ${svg('activity','w-3 h-3')} Services
        </button>
      </div>
      <div class="flex gap-1.5 mb-1.5">
        <button class="card-btn card-btn--rose flex-1 firewall-btn" data-id="${server.id}">
          ${svg('shield','w-3 h-3')} Firewall
        </button>
        <button class="card-btn card-btn--violet flex-1 syslog-btn" data-id="${server.id}">
          ${svg('scroll-text','w-3 h-3')} Logs
        </button>
      </div>
      <div class="flex gap-1.5 mb-1.5">
        <button class="card-btn card-btn--amber flex-1 backup-btn" data-id="${server.id}">
          ${svg('archive','w-3 h-3')} Backup
        </button>
        <button class="card-btn card-btn--teal flex-1 deploy-btn" data-id="${server.id}">
          ${svg('git-branch','w-3 h-3')} Deploy
        </button>
        <button class="card-btn card-btn--indigo flex-1 cron-btn" data-id="${server.id}">
          ${svg('clock','w-3 h-3')} Cron
        </button>
      </div>
      <div class="flex gap-1.5">
        <button class="card-btn card-btn--orange flex-1 maintenance-btn" data-id="${server.id}">
          ${svg('wrench','w-3 h-3')} Maintenance
        </button>
        <button class="card-btn card-btn--danger delete-btn" data-id="${server.id}">
          ${svg('trash-2','w-3 h-3')}
        </button>
      </div>`;
    grid.appendChild(card);
  });

  injectCardBtnStyles();
  $$('.test-btn').forEach(b        => b.addEventListener('click', e => { e.stopPropagation(); lastActiveServerId = b.dataset.id; testConnection(b.dataset.id); }));
  $$('.detail-btn').forEach(b      => b.addEventListener('click', e => { e.stopPropagation(); lastActiveServerId = b.dataset.id; openDetailModal(b.dataset.id); }));
  $$('.docker-btn').forEach(b      => b.addEventListener('click', e => { e.stopPropagation(); lastActiveServerId = b.dataset.id; openDockerModal(b.dataset.id); }));
  $$('.services-btn').forEach(b    => b.addEventListener('click', e => { e.stopPropagation(); lastActiveServerId = b.dataset.id; openServicesModal(b.dataset.id); }));
  $$('.firewall-btn').forEach(b    => b.addEventListener('click', e => { e.stopPropagation(); lastActiveServerId = b.dataset.id; openFirewallModal(b.dataset.id); }));
  $$('.syslog-btn').forEach(b      => b.addEventListener('click', e => { e.stopPropagation(); lastActiveServerId = b.dataset.id; openSyslogModal(b.dataset.id); }));
  $$('.backup-btn').forEach(b      => b.addEventListener('click', e => { e.stopPropagation(); lastActiveServerId = b.dataset.id; openBackupModal(b.dataset.id); }));
  $$('.deploy-btn').forEach(b      => b.addEventListener('click', e => { e.stopPropagation(); lastActiveServerId = b.dataset.id; openDeployModal(b.dataset.id); }));
  $$('.cron-btn').forEach(b        => b.addEventListener('click', e => { e.stopPropagation(); lastActiveServerId = b.dataset.id; openCronModal(b.dataset.id); }));
  $$('.maintenance-btn').forEach(b => b.addEventListener('click', e => { e.stopPropagation(); lastActiveServerId = b.dataset.id; openMaintenanceModal(b.dataset.id); }));
  $$('.delete-btn').forEach(b      => b.addEventListener('click', e => { e.stopPropagation(); openConfirmDelete(b.dataset.id); }));
  lucide.createIcons({ nodes: $$('.server-card') });
}

function injectCardBtnStyles() {
  if (document.getElementById('card-btn-styles')) return;
  const s = document.createElement('style');
  s.id = 'card-btn-styles';
  s.textContent = `
    .card-btn { display:inline-flex; align-items:center; justify-content:center; gap:0.3rem;
      padding:0.35rem 0.55rem; border-radius:0.5rem; font-size:0.7rem; font-weight:500;
      cursor:pointer; transition:all .15s; border:1px solid transparent; }
    .card-btn--primary { background:rgba(99,102,241,.15); color:#a5b4fc; border-color:rgba(99,102,241,.25); }
    .card-btn--primary:hover { background:rgba(99,102,241,.25); }
    .card-btn--ghost   { background:rgba(255,255,255,.05); color:#94a3b8; border-color:rgba(255,255,255,.08); }
    .card-btn--ghost:hover   { background:rgba(255,255,255,.1); color:#e2e8f0; }
    .card-btn--sky     { background:rgba(14,165,233,.1); color:#7dd3fc; border-color:rgba(14,165,233,.2); }
    .card-btn--sky:hover     { background:rgba(14,165,233,.2); }
    .card-btn--emerald { background:rgba(16,185,129,.1); color:#6ee7b7; border-color:rgba(16,185,129,.2); }
    .card-btn--emerald:hover { background:rgba(16,185,129,.2); }
    .card-btn--rose    { background:rgba(244,63,94,.1); color:#fda4af; border-color:rgba(244,63,94,.2); }
    .card-btn--rose:hover    { background:rgba(244,63,94,.2); }
    .card-btn--violet  { background:rgba(139,92,246,.1); color:#c4b5fd; border-color:rgba(139,92,246,.2); }
    .card-btn--violet:hover  { background:rgba(139,92,246,.2); }
    .card-btn--danger  { background:rgba(239,68,68,.1); color:#f87171; border-color:rgba(239,68,68,.2); }
    .card-btn--danger:hover  { background:rgba(239,68,68,.2); }
    .card-btn--amber   { background:rgba(245,158,11,.1); color:#fcd34d; border-color:rgba(245,158,11,.2); }
    .card-btn--amber:hover   { background:rgba(245,158,11,.2); }
    .card-btn--teal    { background:rgba(20,184,166,.1); color:#5eead4; border-color:rgba(20,184,166,.2); }
    .card-btn--teal:hover    { background:rgba(20,184,166,.2); }
    .card-btn--indigo  { background:rgba(99,102,241,.12); color:#a5b4fc; border-color:rgba(99,102,241,.25); }
    .card-btn--indigo:hover  { background:rgba(99,102,241,.22); }
    .card-btn--orange  { background:rgba(249,115,22,.1); color:#fdba74; border-color:rgba(249,115,22,.2); }
    .card-btn--orange:hover  { background:rgba(249,115,22,.2); }
    .card-btn:disabled { opacity:.45; cursor:not-allowed; }
  `;
  document.head.appendChild(s);
}

// ─────────────────────────────────────────
// Test connection
// ─────────────────────────────────────────
async function testConnection(serverId) {
  const btn = $(`.test-btn[data-id="${serverId}"]`);
  if (!btn) return;
  const orig = btn.innerHTML; btn.disabled = true;
  btn.innerHTML = `${svg('loader-2','w-3 h-3 animate-spin')} Testing…`;
  lucide.createIcons({ nodes: [btn] });
  const { ok, data } = await apiFetch(`/api/servers/${serverId}/test`, { method: 'POST' });
  btn.disabled = false; btn.innerHTML = orig;
  lucide.createIcons({ nodes: [btn] });
  if (!ok || !data.success) toast(data.message || 'Connection failed.', 'error');
  else toast('Connection successful!', 'success');
  await loadServers();
}

// ─────────────────────────────────────────
// Test All Servers
// ─────────────────────────────────────────
async function testAllServers() {
  if (!allServers.length) { toast('No servers to test.', 'info'); return; }
  const btn = $('#test-all-btn');
  if (btn) { btn.disabled = true; btn.innerHTML = `${svg('loader-2','w-3.5 h-3.5 animate-spin')} Testing…`; lucide.createIcons({ nodes: [btn] }); }
  const results = await Promise.allSettled(
    allServers.map(s => apiFetch(`/api/servers/${s.id}/test`, { method: 'POST' }))
  );
  const online  = results.filter(r => r.status === 'fulfilled' && r.value.data?.success).length;
  const offline = results.length - online;
  toast(`Test complete: ${online} online, ${offline} offline.`, online === results.length ? 'success' : 'info');
  if (btn) { btn.disabled = false; btn.innerHTML = `${svg('zap','w-3.5 h-3.5')} Test All`; lucide.createIcons({ nodes: [btn] }); }
  await loadServers();
}

// ─────────────────────────────────────────
// Search & filter
// ─────────────────────────────────────────
function applyFilters() {
  const q  = $('#server-search').value.toLowerCase();
  const gr = $('#group-filter').value;
  renderServers(allServers.filter(s => {
    const mq = !q || s.name.toLowerCase().includes(q) || s.host.toLowerCase().includes(q)
                   || (s.group||'').toLowerCase().includes(q)
                   || (s.notes||'').toLowerCase().includes(q);
    const mg = !gr || (s.group||'Default') === gr;
    return mq && mg;
  }));
}
$('#server-search').addEventListener('input',  applyFilters);
$('#group-filter').addEventListener('change', applyFilters);
$('#test-all-btn').addEventListener('click',  testAllServers);

// ─────────────────────────────────────────
// Add Server modal
// ─────────────────────────────────────────
function openAddModal() {
  $('#add-server-form').reset(); hideEl($('#form-error'));
  activateAuthTab('password'); showEl($('#add-server-modal'));
}
function closeAddModal() { hideEl($('#add-server-modal')); }
$('#open-add-modal-top').addEventListener('click',  openAddModal);
$('#open-add-modal-empty').addEventListener('click', openAddModal);
$('#close-add-modal').addEventListener('click',    closeAddModal);
$('#cancel-add-modal').addEventListener('click',   closeAddModal);
$('#add-server-modal').addEventListener('click',   e => { if (e.target===e.currentTarget) closeAddModal(); });

function activateAuthTab(m) {
  const p = m === 'password';
  $('#auth-tab-password').classList.toggle('auth-tab--active', p);
  $('#auth-tab-key').classList.toggle('auth-tab--active', !p);
  $('#auth-password-panel').classList.toggle('hidden', !p);
  $('#auth-key-panel').classList.toggle('hidden', p);
}
$('#auth-tab-password').addEventListener('click', () => activateAuthTab('password'));
$('#auth-tab-key').addEventListener('click',      () => activateAuthTab('key'));
$('#toggle-password').addEventListener('click', () => {
  const inp = $('#password-input');
  inp.type  = inp.type === 'password' ? 'text' : 'password';
  const ni  = inp.type === 'password' ? 'eye' : 'eye-off';
  $('#toggle-password').innerHTML = `<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"
    viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"
    stroke-linecap="round" stroke-linejoin="round" data-lucide="${ni}"></svg>`;
  lucide.createIcons({ nodes: [$('#toggle-password')] });
});
$('#add-server-form').addEventListener('submit', async e => {
  e.preventDefault(); hideEl($('#form-error'));
  const fd = new FormData(e.currentTarget);
  const p  = { name: fd.get('name')?.trim(), host: fd.get('host')?.trim(),
               port: fd.get('port')||'22', username: fd.get('username')?.trim(),
               group: fd.get('group')?.trim()||'Default',
               notes: fd.get('notes')?.trim()||'',
               password: fd.get('password')?.trim()||'', ssh_key: fd.get('ssh_key')?.trim()||'' };
  if (!p.name||!p.host||!p.username) { showFormError('Please fill in Name, IP Address, and Username.'); return; }
  if (!p.password&&!p.ssh_key) { showFormError('Please enter a password or SSH private key.'); return; }
  setAddBtnLoading(true);
  const { ok, data } = await apiFetch('/api/servers', { method:'POST', body: JSON.stringify(p) });
  setAddBtnLoading(false);
  if (!ok||!data.success) { showFormError(data.message||'Something went wrong.'); return; }
  closeAddModal(); toast(`"${p.name}" added.`, 'success'); await loadServers();
});
function showFormError(msg) {
  $('#form-error-text').textContent = msg; showEl($('#form-error'));
  lucide.createIcons({ nodes: [$('#form-error')] });
}
function setAddBtnLoading(l) {
  $('#submit-add-server').disabled = l;
  l ? hideEl($('#submit-btn-text')) : showEl($('#submit-btn-text'));
  l ? showEl($('#submit-spinner'))  : hideEl($('#submit-spinner'));
  if (l) lucide.createIcons({ nodes: [$('#submit-spinner')] });
}

// ─────────────────────────────────────────
// Server detail / stats modal + sparklines
// ─────────────────────────────────────────
async function openDetailModal(serverId) {
  activeServerId = serverId;
  const server = allServers.find(s => s.id === serverId);
  if (!server) return;
  const status = server.status || 'unknown';
  $('#detail-name').textContent = server.name;
  $('#detail-host').textContent = `${server.host}:${server.port}  ·  ${server.username}`;
  $('#detail-status-dot').className = `w-2.5 h-2.5 rounded-full ${statusColor(status)}`;
  hideEl($('#stats-grid'), $('#stats-error'));
  showEl($('#stats-loading'), $('#server-detail-modal'));

  // Init history bucket
  if (!metricsHistory[serverId]) metricsHistory[serverId] = { cpu: [], ram: [] };

  await fetchAndRenderStats(serverId);

  // Start sparkline polling (every 60 s)
  clearInterval(sparklineInterval);
  sparklineInterval = setInterval(() => {
    if (activeServerId === serverId) pollMetrics(serverId);
  }, 60_000);
}
function closeDetailModal() {
  hideEl($('#server-detail-modal'));
  activeServerId = null;
  clearInterval(sparklineInterval);
  sparklineInterval = null;
}
$('#close-detail-modal').addEventListener('click', closeDetailModal);
$('#server-detail-modal').addEventListener('click', e => { if (e.target===e.currentTarget) closeDetailModal(); });
$('#detail-refresh-btn').addEventListener('click', () => {
  if (!activeServerId) return;
  hideEl($('#stats-grid'), $('#stats-error')); showEl($('#stats-loading'));
  fetchAndRenderStats(activeServerId);
});

async function fetchAndRenderStats(serverId) {
  const { ok, data } = await apiFetch(`/api/servers/${serverId}/stats`);
  hideEl($('#stats-loading'));
  if (!ok||!data.success) {
    $('#stats-error-text').textContent = data.message||'Could not fetch stats.';
    showEl($('#stats-error')); lucide.createIcons({ nodes: [$('#stats-error')] }); return;
  }
  const cpu  = data.cpu?.percent ?? 0;
  const ramU = data.ram?.used_gb  ?? 0;
  const ramT = data.ram?.total_gb ?? 1;
  const dskP = parseFloat(data.disk?.percent ?? 0);

  $('#stat-cpu').textContent    = `${cpu}%`;
  $('#stat-ram').textContent    = `${ramU.toFixed(1)} GB`;
  $('#stat-disk').textContent   = `${data.disk?.used??'–'} / ${data.disk?.total??'–'}`;
  $('#stat-uptime').textContent = data.uptime || '–';
  $('#stat-os').textContent     = data.os || '–';

  requestAnimationFrame(() => {
    const ramPct = (ramU / ramT) * 100;
    $('#cpu-bar').style.width  = `${Math.min(cpu, 100)}%`;
    $('#ram-bar').style.width  = `${Math.min(ramPct, 100)}%`;
    $('#disk-bar').style.width = `${Math.min(dskP, 100)}%`;
    $('#cpu-bar').className    = `h-0.5 rounded-full transition-all duration-700 ${barColor(cpu)}`;
    $('#ram-bar').className    = `h-0.5 rounded-full transition-all duration-700 ${barColor(ramPct)}`;
    $('#disk-bar').className   = `h-0.5 rounded-full transition-all duration-700 ${barColor(dskP)}`;
  });

  // Feed sparkline history
  pushMetric(serverId, 'cpu', cpu);
  pushMetric(serverId, 'ram', (ramU / ramT) * 100);
  renderSparklines(serverId);
  showEl($('#stats-grid'));
}

async function pollMetrics(serverId) {
  const { ok, data } = await apiFetch(`/api/servers/${serverId}/metrics`);
  if (!ok || !data.success) return;
  pushMetric(serverId, 'cpu', data.cpu_pct);
  pushMetric(serverId, 'ram', data.ram_pct);
  if (activeServerId === serverId) renderSparklines(serverId);
}

function pushMetric(serverId, key, value) {
  const h = metricsHistory[serverId] || { cpu: [], ram: [] };
  metricsHistory[serverId] = h;
  h[key].push(value);
  if (h[key].length > 10) h[key].shift();
}

function renderSparklines(serverId) {
  const h = metricsHistory[serverId];
  if (!h) return;
  const cpuEl = $('#sparkline-cpu');
  const ramEl = $('#sparkline-ram');
  if (cpuEl && h.cpu.length >= 2) cpuEl.innerHTML = renderSparklineSVG(h.cpu, '#6366f1');
  if (ramEl && h.ram.length >= 2) ramEl.innerHTML = renderSparklineSVG(h.ram, '#10b981');
}

function barColor(p) {
  if (p >= 85) return 'bg-red-500';
  if (p >= 65) return 'bg-amber-500';
  return 'bg-emerald-500';
}
$('#detail-delete-btn').addEventListener('click', () => {
  if (!activeServerId) return;
  const sid = activeServerId; closeDetailModal(); openConfirmDelete(sid);
});

// ─────────────────────────────────────────
// Delete server
// ─────────────────────────────────────────
function openConfirmDelete(serverId) {
  activeServerId = serverId;
  const s = allServers.find(s => s.id === serverId);
  if (!s) return;
  $('#confirm-text').textContent = `This will permanently remove "${s.name}" and its stored credentials.`;
  showEl($('#confirm-modal'));
}
$('#confirm-cancel').addEventListener('click',  () => { hideEl($('#confirm-modal')); activeServerId = null; });
$('#confirm-modal').addEventListener('click',   e  => { if (e.target===e.currentTarget) { hideEl($('#confirm-modal')); activeServerId=null; } });
$('#confirm-proceed').addEventListener('click', async () => {
  if (!activeServerId) return;
  const sid = activeServerId;
  hideEl($('#confirm-modal'), $('#server-detail-modal')); activeServerId = null;
  const { ok, data } = await apiFetch(`/api/servers/${sid}`, { method: 'DELETE' });
  if (!ok||!data.success) toast(data.message||'Could not remove server.', 'error');
  else { toast('Server removed.', 'info'); await loadServers(); }
});


// ─────────────────────────────────────────────────────────────────────
// DOCKER (Pillar 2)
// ─────────────────────────────────────────────────────────────────────
async function openDockerModal(serverId) {
  dockerServerId = serverId;
  const server = allServers.find(s => s.id === serverId);
  if (!server) return;
  $('#docker-modal-title').textContent    = 'Containers';
  $('#docker-modal-subtitle').textContent = `${server.name} — ${server.host}`;
  hideEl($('#docker-missing-banner'),$('#docker-pull-section'),$('#docker-container-grid'),$('#docker-empty'));
  showEl($('#docker-loading'),$('#docker-modal'));
  await loadDockerContainers(serverId);
}
function closeDockerModal() { hideEl($('#docker-modal')); dockerServerId = null; }
$('#close-docker-modal').addEventListener('click', closeDockerModal);
$('#docker-modal').addEventListener('click', e => { if (e.target===e.currentTarget) closeDockerModal(); });
$('#docker-refresh-btn').addEventListener('click', () => {
  if (!dockerServerId) return;
  hideEl($('#docker-container-grid'),$('#docker-empty')); showEl($('#docker-loading'));
  loadDockerContainers(dockerServerId);
});

async function loadDockerContainers(serverId) {
  const { ok, data } = await apiFetch(`/api/servers/${serverId}/docker/containers`);
  hideEl($('#docker-loading'));
  if (!ok||!data.success) {
    if (data.docker_missing) {
      $('#docker-missing-text').textContent = data.message||'Docker is not available.';
      showEl($('#docker-missing-banner')); lucide.createIcons({ nodes: [$('#docker-missing-banner')] });
    } else toast(data.message||'Could not load containers.', 'error');
    return;
  }
  showEl($('#docker-pull-section')); lucide.createIcons({ nodes: [$('#docker-pull-section')] });
  if (!data.containers.length) { showEl($('#docker-empty')); lucide.createIcons({ nodes: [$('#docker-empty')] }); return; }
  renderContainerCards(data.containers, serverId);
}

function renderContainerCards(containers, serverId) {
  const grid = $('#docker-container-grid');
  grid.innerHTML = ''; showEl(grid);
  containers.forEach(c => {
    const running = c.state === 'running';
    const sc = running ? 'running' : (c.state === 'exited' ? 'exited' : 'stopped');
    const sl = running ? 'Running' : (c.state === 'exited' ? 'Exited' : capitalize(c.state));
    const card = document.createElement('div');
    card.className = `container-card container-card--${sc}`;
    card.dataset.name = c.name;
    card.innerHTML = `
      <div class="flex items-start justify-between gap-2 mb-2">
        <div class="min-w-0">
          <p class="font-semibold text-sm text-white truncate">${escHtml(c.name)}</p>
          <p class="text-[11px] text-slate-500 truncate">${escHtml(c.image)}</p>
          ${c.ports ? `<p class="text-[10px] text-slate-600 mt-0.5 truncate font-mono">${escHtml(c.ports)}</p>` : ''}
        </div>
        <span class="container-badge container-badge--${sc} shrink-0">${sl}</span>
      </div>
      <div class="container-card-loading hidden items-center justify-center py-3 gap-2 text-slate-500 text-xs">
        ${svg('loader-2','w-4 h-4 animate-spin')} Working…
      </div>
      <div class="container-card-actions flex gap-1.5 flex-wrap">
        ${running
          ? `<button class="ctn-btn ctn-btn--amber ctn-action" data-action="stop" data-name="${escHtml(c.name)}" data-server="${serverId}">${svg('square','w-3 h-3')} Stop</button>
             <button class="ctn-btn ctn-btn--ghost ctn-action" data-action="restart" data-name="${escHtml(c.name)}" data-server="${serverId}">${svg('refresh-cw','w-3 h-3')} Restart</button>`
          : `<button class="ctn-btn ctn-btn--emerald ctn-action" data-action="start" data-name="${escHtml(c.name)}" data-server="${serverId}">${svg('play','w-3 h-3')} Start</button>`
        }
        <button class="ctn-btn ctn-btn--sky ctn-logs" data-name="${escHtml(c.name)}" data-server="${serverId}">${svg('scroll-text','w-3 h-3')} Logs</button>
        <button class="ctn-btn ctn-btn--danger ctn-action" data-action="remove" data-name="${escHtml(c.name)}" data-server="${serverId}" title="Permanently remove">${svg('trash-2','w-3 h-3')} Remove</button>
      </div>`;
    grid.appendChild(card);
  });
  $$('.ctn-action', grid).forEach(b => b.addEventListener('click', () => openContainerActionModal(b.dataset.server, b.dataset.name, b.dataset.action)));
  $$('.ctn-logs', grid).forEach(b => b.addEventListener('click', () => openContainerLogsModal(b.dataset.server, b.dataset.name)));
  lucide.createIcons({ nodes: [grid] });
  injectContainerCardStyles();
}

function injectContainerCardStyles() {
  if (document.getElementById('ctn-card-styles')) return;
  const s = document.createElement('style'); s.id = 'ctn-card-styles';
  s.textContent = `
    .container-card { background:rgba(255,255,255,.03); border:1px solid rgba(255,255,255,.07); border-radius:.875rem; padding:.875rem 1rem; transition:all .2s; }
    .container-card--running { border-left:3px solid #10b981; }
    .container-card--exited  { border-left:3px solid #475569; }
    .container-card--stopped { border-left:3px solid #f59e0b; }
    .container-badge { display:inline-flex; align-items:center; gap:.25rem; font-size:.65rem; font-weight:600; padding:.15rem .5rem; border-radius:99px; text-transform:uppercase; letter-spacing:.05em; }
    .container-badge--running { background:rgba(16,185,129,.15); color:#34d399; }
    .container-badge--exited  { background:rgba(71,85,105,.25);  color:#94a3b8; }
    .container-badge--stopped { background:rgba(245,158,11,.15); color:#fbbf24; }
    .ctn-btn { display:inline-flex; align-items:center; justify-content:center; gap:.25rem; padding:.3rem .55rem; border-radius:.45rem; font-size:.68rem; font-weight:500; border:1px solid transparent; cursor:pointer; transition:all .15s; }
    .ctn-btn--emerald { background:rgba(16,185,129,.1); color:#6ee7b7; border-color:rgba(16,185,129,.2); }
    .ctn-btn--emerald:hover { background:rgba(16,185,129,.2); }
    .ctn-btn--amber   { background:rgba(245,158,11,.1); color:#fcd34d; border-color:rgba(245,158,11,.2); }
    .ctn-btn--amber:hover   { background:rgba(245,158,11,.2); }
    .ctn-btn--ghost   { background:rgba(255,255,255,.05); color:#94a3b8; border-color:rgba(255,255,255,.08); }
    .ctn-btn--ghost:hover   { background:rgba(255,255,255,.1); color:#e2e8f0; }
    .ctn-btn--sky     { background:rgba(14,165,233,.1); color:#7dd3fc; border-color:rgba(14,165,233,.2); }
    .ctn-btn--sky:hover     { background:rgba(14,165,233,.2); }
    .ctn-btn--danger  { background:rgba(239,68,68,.1); color:#f87171; border-color:rgba(239,68,68,.2); }
    .ctn-btn--danger:hover  { background:rgba(239,68,68,.2); }
    .ctn-btn:disabled { opacity:.4; cursor:not-allowed; }
  `;
  document.head.appendChild(s);
}

// Container action confirm (2-stage for remove)
function openContainerActionModal(serverId, containerName, action) {
  pendingContainerAction = { serverId, containerName, action };
  const isRemove = action === 'remove';
  const titles   = { stop:'Stop container?', restart:'Restart container?', start:'Start container?', remove:`Remove "${containerName}"?` };
  const bodies   = {
    stop:    'This will stop the container and may take associated services offline temporarily.',
    restart: 'The container will restart — services will be briefly interrupted.',
    start:   'This will start the container and bring its services online.',
    remove:  'Removing a container is permanent. All data inside it will be lost unless saved to a volume.',
  };
  const btn1 = { stop:'Yes, Stop', restart:'Yes, Restart', start:'Yes, Start', remove:'I understand, continue →' };
  $('#container-confirm-icon').className = `w-12 h-12 rounded-2xl ${isRemove?'bg-red-500/15 text-red-400':'bg-amber-500/15 text-amber-400'} flex items-center justify-center mx-auto mb-4`;
  $('#container-confirm-icon').innerHTML = `<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" data-lucide="${isRemove?'alert-triangle':'info'}"></svg>`;
  $('#container-confirm-title').textContent     = titles[action]||`${capitalize(action)} container?`;
  $('#container-confirm-body').textContent      = bodies[action]||`Proceed with ${action}?`;
  $('#container-confirm-proceed-1').textContent = btn1[action]||`Yes, ${capitalize(action)}`;
  $('#container-confirm-name-hint').textContent = `Type "${containerName}" to confirm:`;
  $('#container-confirm-name-input').value      = '';
  $('#container-confirm-proceed-2').disabled    = true;
  showEl($('#container-confirm-stage1')); hideEl($('#container-confirm-stage2'));
  showEl($('#container-action-modal'));
  lucide.createIcons({ nodes: [$('#container-action-modal')] });
}
function closeContainerActionModal() { hideEl($('#container-action-modal')); pendingContainerAction = null; }
$('#container-confirm-cancel-1').addEventListener('click', closeContainerActionModal);
$('#container-confirm-cancel-2').addEventListener('click', closeContainerActionModal);
$('#container-action-modal').addEventListener('click', e => { if (e.target===e.currentTarget) closeContainerActionModal(); });
$('#container-confirm-proceed-1').addEventListener('click', () => {
  if (!pendingContainerAction) return;
  if (pendingContainerAction.action === 'remove') {
    hideEl($('#container-confirm-stage1')); showEl($('#container-confirm-stage2'));
    lucide.createIcons({ nodes: [$('#container-confirm-stage2')] });
    $('#container-confirm-name-input').focus();
  } else executeContainerAction();
});
$('#container-confirm-name-input').addEventListener('input', e => {
  if (!pendingContainerAction) return;
  $('#container-confirm-proceed-2').disabled = e.target.value !== pendingContainerAction.containerName;
});
$('#container-confirm-proceed-2').addEventListener('click', () => {
  if (pendingContainerAction && $('#container-confirm-name-input').value === pendingContainerAction.containerName)
    executeContainerAction();
});
async function executeContainerAction() {
  if (!pendingContainerAction) return;
  const { serverId, containerName, action } = pendingContainerAction;
  closeContainerActionModal();
  const card = $(`.container-card[data-name="${containerName}"]`);
  if (card) {
    $$('.ctn-btn', card).forEach(b => b.disabled=true);
    hideEl($('.container-card-actions', card)); showEl($('.container-card-loading', card));
    lucide.createIcons({ nodes: [card] });
  }
  const { ok, data } = await apiFetch(`/api/servers/${serverId}/docker/containers/${containerName}/action`,
    { method:'POST', body:JSON.stringify({ action }) });
  if (!ok||!data.success) {
    toast(data.message||`Couldn't ${action} container.`, 'error');
    if (card) { showEl($('.container-card-actions',card)); hideEl($('.container-card-loading',card)); $$('.ctn-btn',card).forEach(b=>b.disabled=false); }
  } else { toast(data.message||`Container ${action}ed.`, 'success'); await loadDockerContainers(serverId); }
}
$('#docker-pull-btn').addEventListener('click', async () => {
  const image = $('#docker-pull-input').value.trim();
  if (!image||!dockerServerId) return;
  $('#docker-pull-btn-text').classList.add('hidden'); showEl($('#docker-pull-spinner')); $('#docker-pull-btn').disabled = true;
  lucide.createIcons({ nodes: [$('#docker-pull-btn')] });
  const { ok, data } = await apiFetch(`/api/servers/${dockerServerId}/docker/pull`, { method:'POST', body:JSON.stringify({ image }) });
  $('#docker-pull-btn-text').classList.remove('hidden'); hideEl($('#docker-pull-spinner')); $('#docker-pull-btn').disabled = false;
  if (!ok||!data.success) toast(data.message||'Pull failed.', 'error');
  else { $('#docker-pull-input').value=''; toast(`"${image}" pulled.`, 'success'); await loadDockerContainers(dockerServerId); }
});
$('#docker-pull-input').addEventListener('keydown', e => { if (e.key==='Enter') $('#docker-pull-btn').click(); });

async function openContainerLogsModal(serverId, containerName) {
  $('#logs-container-name').textContent = containerName;
  hideEl($('#logs-output')); showEl($('#logs-loading'),$('#container-logs-modal'));
  lucide.createIcons({ nodes: [$('#logs-loading')] });
  const { ok, data } = await apiFetch(`/api/servers/${serverId}/docker/containers/${containerName}/logs`);
  hideEl($('#logs-loading'));
  $('#logs-output').textContent = (!ok||!data.success) ? `Error: ${data.message||'Could not fetch logs.'}` : data.logs;
  showEl($('#logs-output'));
  const pre = $('#logs-output'); pre.scrollTop = pre.scrollHeight;
}
$('#close-logs-modal').addEventListener('click', () => hideEl($('#container-logs-modal')));
$('#container-logs-modal').addEventListener('click', e => { if (e.target===e.currentTarget) hideEl($('#container-logs-modal')); });


// ─────────────────────────────────────────────────────────────────────
// SERVICES (Pillar 3)
// ─────────────────────────────────────────────────────────────────────
async function openServicesModal(serverId) {
  servicesServerId = serverId; servicesActiveTab = 'services';
  const server = allServers.find(s => s.id === serverId);
  if (!server) return;
  $('#services-modal-title').textContent    = 'Services & Ports';
  $('#services-modal-subtitle').textContent = `${server.name} — ${server.host}`;
  activateServicesTab('services');
  showEl($('#services-modal'));
  await loadServices(serverId);
}
function closeServicesModal() { hideEl($('#services-modal')); servicesServerId = null; }
$('#close-services-modal').addEventListener('click', closeServicesModal);
$('#services-modal').addEventListener('click', e => { if (e.target===e.currentTarget) closeServicesModal(); });
$('#services-refresh-btn').addEventListener('click', () => {
  if (!servicesServerId) return;
  if (servicesActiveTab === 'services') { hideEl($('#services-list'),$('#services-empty')); showEl($('#services-loading')); loadServices(servicesServerId); }
  else { hideEl($('#ports-table-wrap'),$('#ports-empty')); showEl($('#ports-loading')); loadOpenPorts(servicesServerId); }
});
function activateServicesTab(tab) {
  servicesActiveTab = tab;
  const isSvc = tab === 'services';
  $('#services-tab-btn').classList.toggle('services-tab--active', isSvc);
  $('#ports-tab-btn').classList.toggle('services-tab--active', !isSvc);
  isSvc ? showEl($('#services-panel')) : hideEl($('#services-panel'));
  isSvc ? hideEl($('#ports-panel'))   : showEl($('#ports-panel'));
  lucide.createIcons({ nodes: [$('#services-tab-btn'),$('#ports-tab-btn')] });
}
$('#services-tab-btn').addEventListener('click', () => { activateServicesTab('services'); if (!$('#services-list').children.length) loadServices(servicesServerId); });
$('#ports-tab-btn').addEventListener('click',    () => { activateServicesTab('ports');    if (!$('#ports-table-body').children.length) loadOpenPorts(servicesServerId); });

async function loadServices(serverId) {
  showEl($('#services-loading')); hideEl($('#services-list'),$('#services-empty'));
  const { ok, data } = await apiFetch(`/api/servers/${serverId}/services`);
  hideEl($('#services-loading'));
  if (!ok||!data.success) { toast(data.message||'Could not load services.', 'error'); return; }
  if (!data.services.length) { showEl($('#services-empty')); return; }
  renderServicesList(data.services, serverId);
}
function renderServicesList(services, serverId) {
  const list = $('#services-list'); list.innerHTML = ''; showEl(list);
  const sc = { active:'text-emerald-400', failed:'text-red-400', inactive:'text-slate-500', activating:'text-amber-400' };
  services.forEach(svc => {
    const row = document.createElement('div');
    row.className = 'flex items-center justify-between gap-3 px-3 py-2.5 rounded-lg hover:bg-white/5 transition-colors';
    row.dataset.service = svc.name;
    const dot = svc.active ? 'bg-emerald-500' : (svc.state==='failed'?'bg-red-500':'bg-slate-600');
    row.innerHTML = `
      <div class="flex items-center gap-2.5">
        <div class="w-2 h-2 rounded-full ${dot}"></div>
        <div>
          <p class="text-xs font-medium text-slate-200">${escHtml(svc.name)}</p>
          <p class="text-[10px] ${sc[svc.state]||'text-slate-500'} capitalize">${svc.state}</p>
        </div>
      </div>
      <div class="flex items-center gap-2">
        <label class="ios-toggle" title="${svc.active?'Click to stop':'Click to start'}">
          <input type="checkbox" class="service-toggle-input" data-name="${escHtml(svc.name)}" data-server="${serverId}" ${svc.active?'checked':''} />
          <span class="ios-slider"></span>
        </label>
        <button class="service-restart-btn p-1 rounded hover:bg-white/10 text-slate-600 hover:text-slate-300 transition-colors"
          data-name="${escHtml(svc.name)}" data-server="${serverId}" title="Restart">${svg('refresh-cw','w-3.5 h-3.5')}</button>
      </div>`;
    list.appendChild(row);
  });
  $$('.service-toggle-input', list).forEach(input => {
    input.addEventListener('change', async function() {
      const action = this.checked ? 'start' : 'stop'; this.disabled = true;
      const { ok, data } = await apiFetch(`/api/servers/${this.dataset.server}/services/${this.dataset.name}/action`,
        { method:'POST', body:JSON.stringify({ action }) });
      this.disabled = false;
      if (!ok||!data.success) { this.checked=!this.checked; toast(data.message||`Couldn't ${action} ${this.dataset.name}.`, 'error'); }
      else { toast(`${this.dataset.name} ${action}ed.`, 'success'); loadServices(this.dataset.server); }
    });
  });
  $$('.service-restart-btn', list).forEach(btn => {
    btn.addEventListener('click', async () => {
      btn.disabled=true; btn.innerHTML=svg('loader-2','w-3.5 h-3.5 animate-spin');
      lucide.createIcons({ nodes: [btn] });
      const { ok, data } = await apiFetch(`/api/servers/${btn.dataset.server}/services/${btn.dataset.name}/action`,
        { method:'POST', body:JSON.stringify({ action:'restart' }) });
      btn.disabled=false; btn.innerHTML=svg('refresh-cw','w-3.5 h-3.5');
      lucide.createIcons({ nodes: [btn] });
      if (!ok||!data.success) toast(data.message||`Couldn't restart ${btn.dataset.name}.`, 'error');
      else { toast(`${btn.dataset.name} restarted.`, 'success'); loadServices(btn.dataset.server); }
    });
  });
  injectServiceStyles(); lucide.createIcons({ nodes: [list] });
}
function injectServiceStyles() {
  if (document.getElementById('svc-styles')) return;
  const s = document.createElement('style'); s.id = 'svc-styles';
  s.textContent = `
    .ios-toggle { position:relative; display:inline-block; width:38px; height:22px; cursor:pointer; flex-shrink:0; }
    .ios-toggle input { display:none; }
    .ios-slider { position:absolute; inset:0; border-radius:99px; background:rgba(255,255,255,.12); transition:background .25s; }
    .ios-slider::before { content:''; position:absolute; width:16px; height:16px; left:3px; top:3px; border-radius:50%; background:white; box-shadow:0 1px 3px rgba(0,0,0,.4); transition:transform .25s; }
    .ios-toggle input:checked + .ios-slider { background:#10b981; }
    .ios-toggle input:checked + .ios-slider::before { transform:translateX(16px); }
    .ios-toggle input:disabled + .ios-slider { opacity:.4; cursor:not-allowed; }
    .services-tab { display:inline-flex; align-items:center; justify-content:center; gap:.375rem; padding:.4rem .75rem; border-radius:.5rem; font-size:.75rem; font-weight:500; color:rgb(100 116 139); cursor:pointer; transition:all .15s; border:none; background:transparent; }
    .services-tab:hover { background:rgba(255,255,255,.05); color:rgb(226 232 240); }
    .services-tab--active { background:rgba(255,255,255,.08); color:white; }
  `;
  document.head.appendChild(s);
}
async function loadOpenPorts(serverId) {
  showEl($('#ports-loading')); hideEl($('#ports-table-wrap'),$('#ports-empty'));
  const { ok, data } = await apiFetch(`/api/servers/${serverId}/ports`);
  hideEl($('#ports-loading'));
  if (!ok||!data.success) { toast(data.message||'Could not scan ports.', 'error'); return; }
  if (!data.ports.length) { showEl($('#ports-empty')); return; }
  const tb = $('#ports-table-body'); tb.innerHTML = '';
  data.ports.forEach(p => {
    const label = PORT_LABELS[p.port] ? `<span class="text-slate-500 ml-1">(${PORT_LABELS[p.port]})</span>` : '';
    tb.insertAdjacentHTML('beforeend', `<tr>
      <td class="py-2 pr-4 font-mono text-sky-400">${p.port}${label}</td>
      <td class="py-2 pr-4 text-slate-400">${escHtml(p.process)||'—'}</td>
      <td class="py-2 text-slate-600 font-mono text-[10px]">${escHtml(p.address)}</td></tr>`);
  });
  showEl($('#ports-table-wrap'));
}


// ─────────────────────────────────────────────────────────────────────
// FIREWALL (Pillar 6)
// ─────────────────────────────────────────────────────────────────────
async function openFirewallModal(serverId) {
  firewallServerId = serverId;
  const server = allServers.find(s => s.id === serverId);
  if (!server) return;
  $('#firewall-modal-title').textContent    = 'Firewall Manager';
  $('#firewall-modal-subtitle').textContent = `${server.name} — ${server.host}`;
  hideEl($('#firewall-missing-banner'),$('#firewall-status-bar'),$('#firewall-add-section'),
         $('#firewall-rules-list'),$('#firewall-no-rules'),$('#fw-port22-warning'),$('#fw-port-hint'));
  showEl($('#firewall-loading'),$('#firewall-modal'));
  // Reset form
  $('#fw-port').value = ''; $('#fw-protocol').value = 'tcp'; $('#fw-action').value = 'allow';
  await loadFirewallStatus(serverId);
}
function closeFirewallModal() { hideEl($('#firewall-modal')); firewallServerId = null; }
$('#close-firewall-modal').addEventListener('click', closeFirewallModal);
$('#firewall-modal').addEventListener('click', e => { if (e.target===e.currentTarget) closeFirewallModal(); });
$('#firewall-refresh-btn').addEventListener('click', () => {
  if (!firewallServerId) return;
  hideEl($('#firewall-rules-list'),$('#firewall-no-rules')); showEl($('#firewall-loading'));
  loadFirewallStatus(firewallServerId);
});

async function loadFirewallStatus(serverId) {
  const { ok, data } = await apiFetch(`/api/servers/${serverId}/firewall`);
  hideEl($('#firewall-loading'));
  if (!ok||!data.success) {
    if (data.ufw_missing) {
      $('#firewall-missing-text').textContent = data.message||'UFW is not installed.';
      showEl($('#firewall-missing-banner')); lucide.createIcons({ nodes: [$('#firewall-missing-banner')] });
    } else toast(data.message||'Could not load firewall.', 'error');
    return;
  }
  firewallActive = data.active;
  // Status bar
  const dot  = $('#fw-status-dot');
  dot.className = `w-2.5 h-2.5 rounded-full ${firewallActive ? 'bg-emerald-500' : 'bg-red-500'}`;
  $('#fw-status-text').textContent = firewallActive ? 'Active — your server is protected.' : 'Inactive — server is exposed to the internet!';
  const toggle = $('#fw-master-toggle');
  toggle.checked = firewallActive;
  showEl($('#firewall-status-bar'));
  $('#firewall-status-bar').classList.add('flex');
  showEl($('#firewall-add-section'));
  lucide.createIcons({ nodes: [$('#firewall-status-bar')] });

  renderFirewallRules(data.rules, serverId);
}

function renderFirewallRules(rules, serverId) {
  const list = $('#firewall-rules-list');
  list.innerHTML = '';
  if (!rules.length) { showEl($('#firewall-no-rules')); return; }
  showEl(list);
  rules.forEach(rule => {
    const isAllow = rule.action === 'ALLOW';
    const portNum = parseInt(rule.to.split('/')[0]);
    const label   = PORT_LABELS[portNum] || '';
    const row = document.createElement('div');
    row.className = 'fw-rule-row';
    row.innerHTML = `
      <div class="flex items-center gap-2 min-w-0">
        <span class="text-[10px] text-slate-600 font-mono w-6 shrink-0">#${rule.num}</span>
        <div class="min-w-0">
          <span class="font-mono text-xs text-slate-300">${escHtml(rule.to)}</span>
          ${label ? `<span class="text-[10px] text-slate-500 ml-1.5">${label}</span>` : ''}
          <p class="text-[10px] text-slate-600">${rule.direction} from ${escHtml(rule.from)}</p>
        </div>
      </div>
      <div class="flex items-center gap-2 shrink-0">
        <span class="fw-badge fw-badge--${isAllow?'allow':'deny'}">${rule.action}</span>
        <button class="fw-delete-btn p-1 rounded hover:bg-white/10 text-slate-600 hover:text-red-400 transition-colors"
          data-num="${rule.num}" data-server="${serverId}" title="Delete rule">${svg('trash-2','w-3.5 h-3.5')}</button>
      </div>`;
    list.appendChild(row);
  });
  $$('.fw-delete-btn', list).forEach(btn => {
    btn.addEventListener('click', () => deleteFirewallRule(btn.dataset.server, parseInt(btn.dataset.num), btn));
  });
  lucide.createIcons({ nodes: [list] });
  injectFirewallStyles();
}

function injectFirewallStyles() {
  if (document.getElementById('fw-styles')) return;
  const s = document.createElement('style'); s.id = 'fw-styles';
  s.textContent = `
    .fw-rule-row { display:flex; align-items:center; justify-content:space-between; gap:0.75rem;
      padding:0.5rem 0.75rem; border-radius:0.625rem; border:1px solid rgba(255,255,255,0.06);
      background:rgba(255,255,255,0.02); transition:background .15s; }
    .fw-rule-row:hover { background:rgba(255,255,255,0.04); }
    .fw-badge { display:inline-flex; align-items:center; font-size:0.65rem; font-weight:600;
      padding:.15rem .55rem; border-radius:99px; text-transform:uppercase; letter-spacing:.05em; }
    .fw-badge--allow { background:rgba(16,185,129,.15); color:#34d399; }
    .fw-badge--deny  { background:rgba(239,68,68,.15);  color:#f87171; }
    .log-src-tab { display:inline-flex; align-items:center; padding:.35rem .7rem; border-radius:.4rem;
      font-size:.7rem; font-weight:500; color:rgb(100 116 139); cursor:pointer;
      transition:all .15s; border:none; background:transparent; }
    .log-src-tab:hover { background:rgba(255,255,255,.05); color:rgb(226 232 240); }
    .log-src-tab--active { background:rgba(255,255,255,.08); color:white; }
  `;
  document.head.appendChild(s);
}

async function deleteFirewallRule(serverId, ruleNum, btn) {
  btn.disabled = true; btn.innerHTML = svg('loader-2','w-3.5 h-3.5 animate-spin');
  lucide.createIcons({ nodes: [btn] });
  const { ok, data } = await apiFetch(`/api/servers/${serverId}/firewall/rules/${ruleNum}`, { method:'DELETE' });
  if (!ok||!data.success) {
    btn.disabled = false; btn.innerHTML = svg('trash-2','w-3.5 h-3.5');
    lucide.createIcons({ nodes: [btn] });
    toast(data.message||'Could not delete rule.', 'error');
  } else { toast(data.message||`Rule #${ruleNum} deleted.`, 'success'); loadFirewallStatus(serverId); }
}

// Add Rule form
$('#fw-port').addEventListener('input', function() {
  const port    = parseInt(this.value);
  const action  = $('#fw-action').value;
  const hintEl  = $('#fw-port-hint');
  const warnEl  = $('#fw-port22-warning');
  if (port && PORT_LABELS[port]) {
    hintEl.textContent = `This is: ${PORT_LABELS[port]}`; showEl(hintEl);
  } else hideEl(hintEl);
  // Critical port 22 deny warning
  if (port === 22 && action === 'deny') showEl(warnEl);
  else hideEl(warnEl);
});
$('#fw-action').addEventListener('change', () => $('#fw-port').dispatchEvent(new Event('input')));

$('#fw-add-btn').addEventListener('click', async () => {
  const port     = $('#fw-port').value.trim();
  const protocol = $('#fw-protocol').value;
  const action   = $('#fw-action').value;
  if (!port||!firewallServerId) return;

  // Extra confirm for port 22 deny
  if (parseInt(port) === 22 && action === 'deny') {
    const ok = confirm('CRITICAL: Blocking Port 22 (SSH) will permanently lock you out of this server remotely. Are you absolutely sure?');
    if (!ok) return;
  }

  $('#fw-add-btn-text').classList.add('hidden'); showEl($('#fw-add-spinner')); $('#fw-add-btn').disabled = true;
  lucide.createIcons({ nodes: [$('#fw-add-btn')] });
  const { ok, data } = await apiFetch(`/api/servers/${firewallServerId}/firewall/rules`,
    { method:'POST', body:JSON.stringify({ port, protocol, action }) });
  $('#fw-add-btn-text').classList.remove('hidden'); hideEl($('#fw-add-spinner')); $('#fw-add-btn').disabled = false;
  if (!ok||!data.success) toast(data.message||'Could not add rule.', 'error');
  else {
    $('#fw-port').value = ''; hideEl($('#fw-port-hint'),$('#fw-port22-warning'));
    toast(data.message||'Rule added.', 'success'); loadFirewallStatus(firewallServerId);
  }
});
$('#fw-port').addEventListener('keydown', e => { if (e.key==='Enter') $('#fw-add-btn').click(); });

// Master toggle — firewall enable/disable
$('#fw-master-toggle').addEventListener('change', function() {
  const enable = this.checked;
  this.checked = !enable;  // revert until confirmed
  openFwToggleModal(enable);
});
function openFwToggleModal(enable) {
  pendingFwToggle = enable;
  const dis = !enable;
  $('#fw-toggle-icon').className = `w-12 h-12 rounded-2xl ${dis?'bg-red-500/15 text-red-400':'bg-emerald-500/15 text-emerald-400'} flex items-center justify-center mx-auto mb-4`;
  $('#fw-toggle-icon').innerHTML = `<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" data-lucide="${dis?'shield-off':'shield-check'}"></svg>`;
  $('#fw-toggle-title').textContent = dis ? 'Disable Firewall?' : 'Enable Firewall?';
  $('#fw-toggle-body').textContent  = dis
    ? 'Disabling the firewall will expose your server directly to the internet. All traffic will be allowed. Only do this temporarily for maintenance.'
    : 'This will enable UFW and apply all configured rules. Ensure Port 22 (SSH) is allowed before proceeding or you may lose access.';
  const btn = $('#fw-toggle-proceed');
  btn.className = `flex-1 py-2 rounded-xl text-white text-xs font-medium transition-all shadow-md ${dis?'bg-red-500 hover:bg-red-600 shadow-red-500/30':'bg-emerald-500 hover:bg-emerald-600 shadow-emerald-500/30'}`;
  btn.textContent = dis ? 'Yes, Disable Firewall' : 'Yes, Enable Firewall';
  showEl($('#fw-toggle-modal'));
  lucide.createIcons({ nodes: [$('#fw-toggle-modal')] });
}
$('#fw-toggle-cancel').addEventListener('click',  () => { hideEl($('#fw-toggle-modal')); pendingFwToggle = null; });
$('#fw-toggle-modal').addEventListener('click',   e  => { if (e.target===e.currentTarget) { hideEl($('#fw-toggle-modal')); pendingFwToggle = null; } });
$('#fw-toggle-proceed').addEventListener('click', async () => {
  const enable = pendingFwToggle; hideEl($('#fw-toggle-modal')); pendingFwToggle = null;
  const { ok, data } = await apiFetch(`/api/servers/${firewallServerId}/firewall/toggle`,
    { method:'POST', body:JSON.stringify({ enable }) });
  if (!ok||!data.success) toast(data.message||'Could not toggle firewall.', 'error');
  else { toast(data.message||`Firewall ${enable?'enabled':'disabled'}.`, enable?'success':'info'); loadFirewallStatus(firewallServerId); }
});


// ─────────────────────────────────────────────────────────────────────
// SYSTEM LOGS (Pillar 4)
// ─────────────────────────────────────────────────────────────────────
async function openSyslogModal(serverId) {
  syslogServerId = serverId; syslogSource = 'syslog';
  clearInterval(syslogInterval); syslogInterval = null;
  $('#syslog-auto-refresh').checked = false;
  const server = allServers.find(s => s.id === serverId);
  if (!server) return;
  $('#syslog-modal-title').textContent    = 'System Logs';
  $('#syslog-modal-subtitle').textContent = `${server.name} — ${server.host}`;
  // Activate syslog source tab
  $$('.log-src-tab').forEach(t => t.classList.toggle('log-src-tab--active', t.dataset.source==='syslog'));
  hideEl($('#syslog-output'),$('#syslog-error'));
  showEl($('#syslog-loading'),$('#syslog-modal'));
  await loadSyslog(serverId, 'syslog');
}
function closeSyslogModal() {
  hideEl($('#syslog-modal'));
  clearInterval(syslogInterval); syslogInterval = null;
  syslogServerId = null;
}
$('#close-syslog-modal').addEventListener('click', closeSyslogModal);
$('#syslog-modal').addEventListener('click', e => { if (e.target===e.currentTarget) closeSyslogModal(); });
$('#syslog-refresh-btn').addEventListener('click', () => {
  if (!syslogServerId) return;
  hideEl($('#syslog-output'),$('#syslog-error')); showEl($('#syslog-loading'));
  loadSyslog(syslogServerId, syslogSource);
});

// Source tabs
$$('.log-src-tab').forEach(tab => {
  tab.addEventListener('click', () => {
    syslogSource = tab.dataset.source;
    $$('.log-src-tab').forEach(t => t.classList.toggle('log-src-tab--active', t.dataset.source===syslogSource));
    hideEl($('#syslog-output'),$('#syslog-error')); showEl($('#syslog-loading'));
    if (syslogServerId) loadSyslog(syslogServerId, syslogSource);
  });
});

// Auto-refresh toggle
$('#syslog-auto-refresh').addEventListener('change', function() {
  clearInterval(syslogInterval); syslogInterval = null;
  if (this.checked && syslogServerId) {
    syslogInterval = setInterval(() => loadSyslog(syslogServerId, syslogSource), 12_000);
  }
});

async function loadSyslog(serverId, source) {
  const { ok, data } = await apiFetch(`/api/servers/${serverId}/logs/system?source=${source}&lines=100`);
  hideEl($('#syslog-loading'));
  if (!ok||!data.success) {
    $('#syslog-error-text').textContent = data.message||'Could not read logs.';
    showEl($('#syslog-error')); lucide.createIcons({ nodes: [$('#syslog-error')] }); return;
  }
  renderLogLines(data.lines);
}

const LOG_COLORS = {
  error:   { line: 'log-line--error',   bg: 'bg-red-500/5',     text: 'text-red-400',     bold: true  },
  success: { line: 'log-line--success', bg: 'bg-emerald-500/5', text: 'text-emerald-400', bold: false },
  warning: { line: 'log-line--warning', bg: 'bg-amber-500/5',   text: 'text-amber-400',   bold: false },
  default: { line: '',                  bg: '',                  text: 'text-slate-400',   bold: false },
};

function renderLogLines(lines) {
  const out = $('#syslog-output');
  out.innerHTML = '';
  lines.forEach(({ text, severity }) => {
    const cfg = LOG_COLORS[severity] || LOG_COLORS.default;
    const div = document.createElement('div');
    div.className = `log-line ${cfg.line} ${cfg.bg} ${cfg.text} ${cfg.bold?'font-semibold':''} px-1.5 py-0.5 rounded`;
    div.textContent = text;
    out.appendChild(div);
  });
  showEl(out);
  out.scrollTop = out.scrollHeight;
  injectLogStyles();
}

function injectLogStyles() {
  if (document.getElementById('log-styles')) return;
  const s = document.createElement('style'); s.id = 'log-styles';
  s.textContent = `
    .log-line { display:block; transition:background .1s; white-space:pre-wrap; word-break:break-all; }
    .log-line--error:hover   { background:rgba(239,68,68,.1); }
    .log-line--success:hover { background:rgba(16,185,129,.1); }
    .log-line--warning:hover { background:rgba(245,158,11,.1); }
    .log-line:hover          { background:rgba(255,255,255,.03); }
  `;
  document.head.appendChild(s);
}


// ─────────────────────────────────────────────────────────────────
// Pillar 5 — Backup Engine
// ─────────────────────────────────────────────────────────────────
async function openBackupModal(serverId) {
  backupServerId   = serverId;
  backupActiveType = 'folder';
  pendingRestoreFile = null;
  const server = allServers.find(s => s.id === serverId);
  if (!server) return;
  $('#backup-modal-title').textContent    = 'Backup Engine';
  $('#backup-modal-subtitle').textContent = server.name;
  // Reset form
  $('#backup-label').value  = '';
  $('#backup-source').value = '';
  activateBackupType('folder');
  hideEl($('#backup-restore-wrap'));
  showEl($('#backup-modal'));
  lucide.createIcons({ nodes: [$('#backup-modal')] });
  await loadBackups();
}

function activateBackupType(type) {
  backupActiveType = type;
  const isDb = type === 'database';
  $('#backup-type-folder').classList.toggle('auth-tab--active', !isDb);
  $('#backup-type-database').classList.toggle('auth-tab--active', isDb);
  $('#backup-source-label').textContent   = isDb ? 'Database Name' : 'Source Path';
  $('#backup-source').placeholder         = isDb ? 'myapp_db' : '/var/www/html';
}
$('#backup-type-folder').addEventListener('click',   () => activateBackupType('folder'));
$('#backup-type-database').addEventListener('click', () => activateBackupType('database'));

$('#close-backup-modal').addEventListener('click', () => { hideEl($('#backup-modal')); backupServerId = null; });
$('#backup-modal').addEventListener('click', e => { if (e.target === e.currentTarget) { hideEl($('#backup-modal')); backupServerId = null; } });
$('#backup-refresh-btn').addEventListener('click', loadBackups);

async function loadBackups() {
  if (!backupServerId) return;
  showEl($('#backup-list-loading'));
  hideEl($('#backup-list'), $('#backup-list-empty'), $('#backup-restore-wrap'));
  const { ok, data } = await apiFetch(`/api/servers/${backupServerId}/backups`);
  hideEl($('#backup-list-loading'));
  if (!ok || !data.success) { toast(data.message || 'Could not load backups.', 'error'); return; }
  if (!data.backups || !data.backups.length) { showEl($('#backup-list-empty')); return; }
  renderBackupList(data.backups);
}

function renderBackupList(backups) {
  const list = $('#backup-list');
  list.innerHTML = '';
  backups.forEach(b => {
    const isDb = b.type === 'database';
    const row  = document.createElement('div');
    row.className = 'flex items-center gap-3 px-3 py-2.5 rounded-lg bg-white/[.03] border border-white/5 hover:bg-white/[.05] transition-all';
    row.innerHTML = `
      <div class="w-7 h-7 rounded-lg flex items-center justify-center shrink-0 ${isDb ? 'bg-sky-500/15' : 'bg-amber-500/15'}">
        ${svg(isDb ? 'database' : 'folder-archive', 'w-3.5 h-3.5 ' + (isDb ? 'text-sky-400' : 'text-amber-400'))}
      </div>
      <div class="flex-1 min-w-0">
        <p class="text-[11px] font-medium text-slate-300 truncate">${escHtml(b.filename)}</p>
        <p class="text-[10px] text-slate-500">${escHtml(b.date)} &middot; ${escHtml(b.size)}</p>
      </div>
      <span class="text-[9px] px-1.5 py-0.5 rounded-full shrink-0 ${isDb ? 'bg-sky-500/15 text-sky-400' : 'bg-amber-500/15 text-amber-400'}">${isDb ? 'DB' : 'Folder'}</span>
      <button class="backup-restore-btn text-[10px] px-2 py-1 rounded-lg bg-emerald-500/10 text-emerald-400
                     hover:bg-emerald-500/20 transition-all border border-emerald-500/15 shrink-0"
              data-file="${escHtml(b.filename)}" data-type="${b.type}">Restore</button>
      <button class="backup-delete-btn p-1.5 rounded-lg hover:bg-red-500/20 text-slate-500
                     hover:text-red-400 transition-all shrink-0" data-file="${escHtml(b.filename)}">
        ${svg('trash-2','w-3 h-3')}
      </button>`;
    list.appendChild(row);
  });
  $$('.backup-restore-btn', list).forEach(b =>
    b.addEventListener('click', () => promptBackupRestore(b.dataset.file, b.dataset.type))
  );
  $$('.backup-delete-btn', list).forEach(b =>
    b.addEventListener('click', () => deleteBackupFile(b.dataset.file, b))
  );
  lucide.createIcons({ nodes: [list] });
  showEl(list);
}

function promptBackupRestore(filename, type) {
  pendingRestoreFile = { filename, type };
  $('#backup-restore-filename').textContent = `File: ${filename}`;
  if (type === 'database') { showEl($('#backup-restore-db-wrap')); }
  else { hideEl($('#backup-restore-db-wrap')); $('#backup-restore-db').value = ''; }
  showEl($('#backup-restore-wrap'));
  lucide.createIcons({ nodes: [$('#backup-restore-wrap')] });
  $('#backup-restore-wrap').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}

$('#backup-restore-cancel').addEventListener('click', () => {
  hideEl($('#backup-restore-wrap'));
  pendingRestoreFile = null;
});

$('#backup-restore-confirm').addEventListener('click', async () => {
  if (!pendingRestoreFile) return;
  const body = { filename: pendingRestoreFile.filename };
  if (pendingRestoreFile.type === 'database') {
    const db = $('#backup-restore-db').value.trim();
    if (!db) { toast('Please enter the target database name.', 'error'); return; }
    body.db_name = db;
  }
  const btn = $('#backup-restore-confirm');
  btn.disabled = true;
  hideEl($('#backup-restore-btn-text')); showEl($('#backup-restore-spinner'));
  lucide.createIcons({ nodes: [btn] });
  const { ok, data } = await apiFetch(`/api/servers/${backupServerId}/backups/restore`,
    { method: 'POST', body: JSON.stringify(body) });
  btn.disabled = false;
  showEl($('#backup-restore-btn-text')); hideEl($('#backup-restore-spinner'));
  if (ok && data.success) {
    hideEl($('#backup-restore-wrap'));
    toast('Restore complete!', 'success');
    pendingRestoreFile = null;
  } else {
    toast(data.message || 'Restore failed.', 'error');
  }
});

$('#create-backup-btn').addEventListener('click', async () => {
  const label  = $('#backup-label').value.trim() || 'backup';
  const source = $('#backup-source').value.trim();
  if (!source) { toast('Please enter a ' + (backupActiveType === 'database' ? 'database name.' : 'source path.'), 'error'); return; }
  const body = { type: backupActiveType, label };
  if (backupActiveType === 'folder')   body.source  = source;
  if (backupActiveType === 'database') body.db_name = source;

  const btn = $('#create-backup-btn');
  btn.disabled = true;
  hideEl($('#create-backup-btn-text')); showEl($('#create-backup-spinner'));
  lucide.createIcons({ nodes: [btn] });

  const { ok, data } = await apiFetch(`/api/servers/${backupServerId}/backups`,
    { method: 'POST', body: JSON.stringify(body) });
  btn.disabled = false;
  showEl($('#create-backup-btn-text')); hideEl($('#create-backup-spinner'));

  if (ok && data.success) {
    toast(data.message || 'Backup created!', 'success');
    $('#backup-label').value = ''; $('#backup-source').value = '';
    await loadBackups();
  } else {
    toast(data.message || 'Backup failed.', 'error');
  }
});

async function deleteBackupFile(filename, btn) {
  if (!confirm(`Delete backup "${filename}"?\n\nThis cannot be undone.`)) return;
  const orig = btn.innerHTML;
  btn.disabled = true; btn.innerHTML = svg('loader-2', 'w-3 h-3 animate-spin');
  const { ok, data } = await apiFetch(
    `/api/servers/${backupServerId}/backups/${encodeURIComponent(filename)}`,
    { method: 'DELETE' });
  btn.disabled = false; btn.innerHTML = orig;
  lucide.createIcons({ nodes: [btn] });
  if (ok && data.success) { toast('Backup deleted.', 'success'); await loadBackups(); }
  else toast(data.message || 'Delete failed.', 'error');
}


// ─────────────────────────────────────────────────────────────────
// Pillar 8 — One-Click Deploy
// ─────────────────────────────────────────────────────────────────
async function openDeployModal(serverId) {
  deployServerId = serverId;
  const server = allServers.find(s => s.id === serverId);
  if (!server) return;
  $('#deploy-modal-title').textContent    = 'One-Click Deploy';
  $('#deploy-modal-subtitle').textContent = server.name;
  $('#deploy-repo-url').value   = '';
  $('#deploy-target-dir').value = '';
  $('#deploy-post-cmd').value   = '';
  hideEl($('#deploy-output-wrap'));
  showEl($('#deploy-modal'));
  lucide.createIcons({ nodes: [$('#deploy-modal')] });
}

$('#close-deploy-modal').addEventListener('click', () => { hideEl($('#deploy-modal')); deployServerId = null; });
$('#deploy-modal').addEventListener('click', e => { if (e.target === e.currentTarget) { hideEl($('#deploy-modal')); deployServerId = null; } });

$('#deploy-btn').addEventListener('click', async () => {
  const repoUrl   = $('#deploy-repo-url').value.trim();
  const targetDir = $('#deploy-target-dir').value.trim();
  const postCmd   = $('#deploy-post-cmd').value.trim();
  if (!repoUrl || !targetDir) { toast('Please enter a Git URL and target directory.', 'error'); return; }

  const btn = $('#deploy-btn');
  btn.disabled = true;
  hideEl($('#deploy-btn-text')); showEl($('#deploy-spinner'));
  lucide.createIcons({ nodes: [btn] });
  hideEl($('#deploy-output-wrap'));

  const { ok, data } = await apiFetch(`/api/servers/${deployServerId}/deploy`, {
    method: 'POST',
    body: JSON.stringify({ repo_url: repoUrl, target_dir: targetDir, post_cmd: postCmd }),
  });

  btn.disabled = false;
  showEl($('#deploy-btn-text')); hideEl($('#deploy-spinner'));

  const terminal = $('#deploy-terminal');
  const badge    = $('#deploy-status-badge');
  const lines    = data.output || (data.message ? [data.message] : ['No output.']);

  terminal.innerHTML = lines.map(l => {
    const cls = l.startsWith('---') ? 'text-teal-400 font-medium' : 'text-slate-400';
    return `<div class="${cls}">${escHtml(l)}</div>`;
  }).join('');

  if (data.success) {
    badge.textContent = 'Success';
    badge.className   = 'text-[10px] px-2 py-0.5 rounded-full bg-emerald-500/15 text-emerald-400';
    toast('Deployment complete!', 'success');
  } else {
    badge.textContent = 'Failed';
    badge.className   = 'text-[10px] px-2 py-0.5 rounded-full bg-red-500/15 text-red-400';
    toast(data.message || 'Deployment failed — check output.', 'error');
  }
  showEl($('#deploy-output-wrap'));
  terminal.scrollTop = terminal.scrollHeight;
});


// ─────────────────────────────────────────────────────────────────
// Pillar 9 — Cronjob Creator
// ─────────────────────────────────────────────────────────────────
function initCronDropdowns() {
  const hourEl = $('#cron-hour');
  if (!hourEl.options.length) {
    for (let h = 0; h < 24; h++) {
      const o = document.createElement('option');
      o.value = h; o.textContent = String(h).padStart(2, '0') + ':00';
      hourEl.appendChild(o);
    }
  }
  const domEl = $('#cron-dom');
  if (!domEl.options.length) {
    for (let d = 1; d <= 28; d++) {
      const o = document.createElement('option');
      o.value = d; o.textContent = `Day ${d}`;
      domEl.appendChild(o);
    }
  }
}

function buildCronExpression() {
  const freq = $('#cron-freq').value;
  const h    = $('#cron-hour').value    || '0';
  const m    = $('#cron-minute').value  || '0';
  const dow  = $('#cron-dow').value     || '1';
  const dom  = $('#cron-dom').value     || '1';
  switch (freq) {
    case '1min':   return '* * * * *';
    case '5min':   return '*/5 * * * *';
    case '10min':  return '*/10 * * * *';
    case '15min':  return '*/15 * * * *';
    case '30min':  return '*/30 * * * *';
    case 'hourly': return `${m} * * * *`;
    case 'daily':  return `${m} ${h} * * *`;
    case 'weekly': return `${m} ${h} * * ${dow}`;
    case 'monthly':return `${m} ${h} ${dom} * *`;
    default:       return `${m} * * * *`;
  }
}

function buildCronHuman() {
  const freq    = $('#cron-freq').value;
  const h       = String($('#cron-hour').value   || '0').padStart(2, '0');
  const m       = String($('#cron-minute').value || '0').padStart(2, '0');
  const days    = ['Sun','Mon','Tue','Wed','Thu','Fri','Sat'];
  const dowVal  = parseInt($('#cron-dow').value  || '1');
  const domVal  = $('#cron-dom').value || '1';
  const labels  = {
    '1min':   'Every minute',
    '5min':   'Every 5 minutes',
    '10min':  'Every 10 minutes',
    '15min':  'Every 15 minutes',
    '30min':  'Every 30 minutes',
    'hourly': `Every hour at :${m}`,
    'daily':  `Daily at ${h}:${m}`,
    'weekly': `Every ${days[dowVal % 7]} at ${h}:${m}`,
    'monthly':`Monthly on day ${domVal} at ${h}:${m}`,
  };
  return labels[freq] || 'Custom';
}

function updateCronPreview() {
  $('#cron-expr-preview').textContent  = buildCronExpression();
  $('#cron-human-preview').textContent = '— ' + buildCronHuman();
}

function updateCronSelectors() {
  const freq      = $('#cron-freq').value;
  const showHour  = ['daily','weekly','monthly'].includes(freq);
  const showMin   = ['hourly','daily','weekly','monthly'].includes(freq);
  const showDow   = freq === 'weekly';
  const showDom   = freq === 'monthly';
  $('#cron-hour').classList.toggle('hidden', !showHour);
  $('#cron-minute').classList.toggle('hidden', !showMin);
  $('#cron-dow').classList.toggle('hidden', !showDow);
  $('#cron-dom').classList.toggle('hidden', !showDom);
  updateCronPreview();
}

// Wire up cron schedule dropdowns
['cron-freq','cron-hour','cron-minute','cron-dow','cron-dom'].forEach(id =>
  $('#' + id).addEventListener('change', updateCronSelectors)
);

async function openCronModal(serverId) {
  cronServerId = serverId;
  const server = allServers.find(s => s.id === serverId);
  if (!server) return;
  $('#cron-modal-title').textContent    = 'Cronjob Creator';
  $('#cron-modal-subtitle').textContent = server.name;
  $('#cron-cmd').value = '';
  initCronDropdowns();
  updateCronSelectors();
  showEl($('#cron-modal'));
  lucide.createIcons({ nodes: [$('#cron-modal')] });
  await loadCronJobs();
}

$('#close-cron-modal').addEventListener('click', () => { hideEl($('#cron-modal')); cronServerId = null; });
$('#cron-modal').addEventListener('click', e => { if (e.target === e.currentTarget) { hideEl($('#cron-modal')); cronServerId = null; } });
$('#cron-refresh-btn').addEventListener('click', loadCronJobs);

async function loadCronJobs() {
  if (!cronServerId) return;
  showEl($('#cron-list-loading'));
  hideEl($('#cron-list'), $('#cron-list-empty'));
  const { ok, data } = await apiFetch(`/api/servers/${cronServerId}/cron`);
  hideEl($('#cron-list-loading'));
  if (!ok || !data.success) { toast(data.message || 'Could not read crontab.', 'error'); return; }
  if (!data.jobs || !data.jobs.length) { showEl($('#cron-list-empty')); return; }
  renderCronList(data.jobs);
}

function renderCronList(jobs) {
  const list = $('#cron-list');
  list.innerHTML = '';
  jobs.forEach(job => {
    const row = document.createElement('div');
    row.className = 'flex items-start gap-3 px-3 py-2.5 rounded-lg bg-white/[.03] border border-white/5 hover:bg-white/[.05] transition-all';
    row.innerHTML = `
      <div class="w-7 h-7 rounded-lg bg-indigo-500/15 flex items-center justify-center shrink-0 mt-0.5">
        ${svg('clock','w-3.5 h-3.5 text-indigo-400')}
      </div>
      <div class="flex-1 min-w-0">
        <p class="text-[11px] font-medium text-indigo-300">${escHtml(job.human)}</p>
        <p class="text-[10px] text-slate-400 font-mono truncate mt-0.5">${escHtml(job.cmd)}</p>
        <p class="text-[9px] text-slate-600 font-mono mt-0.5">${escHtml(job.expr)}</p>
      </div>
      <button class="cron-delete-btn p-1.5 rounded-lg hover:bg-red-500/20 text-slate-500 hover:text-red-400 transition-all shrink-0"
              data-idx="${job.line_idx}">${svg('trash-2','w-3 h-3')}</button>`;
    list.appendChild(row);
  });
  $$('.cron-delete-btn', list).forEach(b =>
    b.addEventListener('click', () => deleteCronJob(parseInt(b.dataset.idx), b))
  );
  lucide.createIcons({ nodes: [list] });
  showEl(list);
}

async function deleteCronJob(lineIdx, btn) {
  if (!confirm('Remove this scheduled job?\n\nThe current crontab will be backed up first.')) return;
  const orig = btn.innerHTML;
  btn.disabled = true; btn.innerHTML = svg('loader-2','w-3 h-3 animate-spin');
  const { ok, data } = await apiFetch(`/api/servers/${cronServerId}/cron/${lineIdx}`, { method: 'DELETE' });
  btn.disabled = false; btn.innerHTML = orig;
  lucide.createIcons({ nodes: [btn] });
  if (ok && data.success) { toast('Cron job removed.', 'success'); await loadCronJobs(); }
  else toast(data.message || 'Failed to remove job.', 'error');
}

$('#add-cron-btn').addEventListener('click', async () => {
  const expr = buildCronExpression();
  const cmd  = $('#cron-cmd').value.trim();
  if (!cmd) { toast('Please enter a command to run.', 'error'); return; }

  const btn = $('#add-cron-btn');
  btn.disabled = true;
  hideEl($('#add-cron-btn-text')); showEl($('#add-cron-spinner'));
  lucide.createIcons({ nodes: [btn] });

  const { ok, data } = await apiFetch(`/api/servers/${cronServerId}/cron`, {
    method: 'POST',
    body: JSON.stringify({ expr, cmd }),
  });

  btn.disabled = false;
  showEl($('#add-cron-btn-text')); hideEl($('#add-cron-spinner'));

  if (ok && data.success) {
    toast('Cron job scheduled!', 'success');
    $('#cron-cmd').value = '';
    await loadCronJobs();
  } else {
    toast(data.message || 'Failed to add job.', 'error');
  }
});


// ─────────────────────────────────────────
// Mobile sidebar toggle
// ─────────────────────────────────────────
$('#sidebar-toggle').addEventListener('click', () => $('#sidebar').classList.toggle('open'));

// ─────────────────────────────────────────
// Sidebar nav link wiring
// ─────────────────────────────────────────
$$('.nav-item[data-view]').forEach(link => {
  link.addEventListener('click', e => {
    e.preventDefault();
    // Close mobile sidebar
    $('#sidebar').classList.remove('open');

    const view = link.dataset.view;
    if (['dashboard','servers'].includes(view)) return; // already on main page

    if (!lastActiveServerId) {
      toast('Please select a server first by clicking any button on a server card.', 'info');
      return;
    }
    const openFns = {
      docker:      () => openDockerModal(lastActiveServerId),
      services:    () => openServicesModal(lastActiveServerId),
      logs:        () => openSyslogModal(lastActiveServerId),
      backups:     () => openBackupModal(lastActiveServerId),
      firewall:    () => openFirewallModal(lastActiveServerId),
      deploy:      () => openDeployModal(lastActiveServerId),
      cron:        () => openCronModal(lastActiveServerId),
      maintenance: () => openMaintenanceModal(lastActiveServerId),
    };
    if (openFns[view]) openFns[view]();
  });
});

// ─────────────────────────────────────────
// Logout
// ─────────────────────────────────────────
$('#logout-btn').addEventListener('click', async () => {
  const { ok } = await apiFetch('/logout', { method: 'POST' });
  if (ok) window.location.href = '/login';
  else toast('Logout failed — try refreshing the page.', 'error');
});


// ─────────────────────────────────────────
// Helpers
// ─────────────────────────────────────────
function statusLabel(s) { return { online:'Online', offline:'Offline', unknown:'Not Tested' }[s]??'Unknown'; }
function statusColor(s) { return { online:'bg-emerald-500', offline:'bg-red-500', unknown:'bg-slate-600' }[s]??'bg-slate-600'; }
function capitalize(s) { return s ? s.charAt(0).toUpperCase()+s.slice(1) : ''; }
function escHtml(s) {
  return String(s??'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;');
}

// Global Escape
document.addEventListener('keydown', e => {
  if (e.key !== 'Escape') return;
  $$('.modal-backdrop:not(.hidden)').forEach(m => m.classList.add('hidden'));
  activeServerId = dockerServerId = servicesServerId = firewallServerId = syslogServerId = null;
  backupServerId = deployServerId = cronServerId = maintenanceServerId = null;
  pendingContainerAction = pendingFwToggle = pendingRestoreFile = pendingMaintAction = null;
  clearInterval(sparklineInterval); clearInterval(syslogInterval);
  sparklineInterval = syslogInterval = null;
});

// ─────────────────────────────────────────────────────────────────
// Pillar 10 — Maintenance & Security Suite
// ─────────────────────────────────────────────────────────────────

function injectMaintStyles() {
  if (document.getElementById('maint-styles')) return;
  const s = document.createElement('style'); s.id = 'maint-styles';
  s.textContent = `
    .maint-tab { display:inline-flex; align-items:center; justify-content:center;
      padding:.4rem .75rem; border-radius:.5rem; font-size:.72rem; font-weight:500;
      color:rgb(100 116 139); cursor:pointer; transition:all .15s; border:none; background:transparent; white-space:nowrap; }
    .maint-tab:hover { background:rgba(255,255,255,.05); color:rgb(226 232 240); }
    .maint-tab--active { background:rgba(255,255,255,.08); color:white; }
    .maint-panel { animation: fadeIn .2s ease; }
    .ssl-cert-card { background:rgba(255,255,255,.03); border:1px solid rgba(255,255,255,.07);
      border-radius:.75rem; padding:.75rem 1rem; }
    .ssh-key-row { display:flex; align-items:center; gap:.75rem;
      background:rgba(255,255,255,.03); border:1px solid rgba(255,255,255,.07);
      border-radius:.75rem; padding:.65rem .875rem; }
  `;
  document.head.appendChild(s);
}

async function openMaintenanceModal(serverId) {
  maintenanceServerId = serverId;
  const server = allServers.find(s => s.id === serverId);
  if (!server) return;
  $('#maintenance-modal-title').textContent    = 'Maintenance';
  $('#maintenance-modal-subtitle').textContent = `${server.name} — ${server.host}`;
  activateMaintTab('updates');
  showEl($('#maintenance-modal'));
  injectMaintStyles();
  lucide.createIcons({ nodes: [$('#maintenance-modal')] });
  await loadMaintenanceUpdates();
}

function closeMaintenanceModal() {
  hideEl($('#maintenance-modal'));
  maintenanceServerId = null;
}
$('#close-maintenance-modal').addEventListener('click', closeMaintenanceModal);
$('#maintenance-modal').addEventListener('click', e => { if (e.target === e.currentTarget) closeMaintenanceModal(); });

function activateMaintTab(tab) {
  maintActiveTab = tab;
  $$('.maint-tab').forEach(t => t.classList.toggle('maint-tab--active', t.dataset.tab === tab));
  $$('.maint-panel').forEach(p => hideEl(p));
  showEl($(`#maint-panel-${tab}`));
  lucide.createIcons({ nodes: [$(`#maint-panel-${tab}`)] });
}

$$('.maint-tab').forEach(t => t.addEventListener('click', async () => {
  activateMaintTab(t.dataset.tab);
  if (t.dataset.tab === 'ssl')     await loadMaintenanceSSL();
  if (t.dataset.tab === 'sshkeys') await loadMaintenanceSSHKeys();
}));


// ── Feature A: System Updates ──
async function loadMaintenanceUpdates() {
  if (!maintenanceServerId) return;
  hideEl($('#maint-updates-result'));
  showEl($('#maint-updates-loading'));
  const { ok, data } = await apiFetch(`/api/servers/${maintenanceServerId}/maintenance/updates`);
  hideEl($('#maint-updates-loading'));
  if (!ok || !data.success) { toast(data.message || 'Could not check updates.', 'error'); return; }

  if (data.reboot_required) showEl($('#maint-reboot-badge'));
  else hideEl($('#maint-reboot-badge'));

  $('#maint-updates-count').textContent = `${data.count} pending update${data.count !== 1 ? 's' : ''}`;

  const list = $('#maint-pkg-list');
  list.innerHTML = '';
  data.packages.forEach(pkg => {
    const d = document.createElement('div');
    d.className = 'text-[10.5px] font-mono text-slate-400 px-2 py-0.5 rounded hover:bg-white/5';
    d.textContent = pkg;
    list.appendChild(d);
  });
  if (!data.packages.length) {
    list.innerHTML = '<p class="text-xs text-emerald-400 py-2">✓ System is up to date.</p>';
  }
  hideEl($('#maint-updates-output-wrap'));
  showEl($('#maint-updates-result'));
  lucide.createIcons({ nodes: [$('#maint-updates-result')] });
}

$('#maint-check-updates-btn').addEventListener('click', async () => {
  const btn = $('#maint-check-updates-btn');
  btn.disabled = true;
  hideEl($('#maint-check-updates-text')); showEl($('#maint-check-updates-spinner'));
  await loadMaintenanceUpdates();
  btn.disabled = false;
  showEl($('#maint-check-updates-text')); hideEl($('#maint-check-updates-spinner'));
});

$('#maint-run-updates-btn').addEventListener('click', () => {
  openMaintConfirm({
    icon:    'download',
    iconCls: 'bg-emerald-500/15 text-emerald-400',
    title:   'Run Security Updates?',
    body:    'This will run package upgrades on the server. The process may take several minutes and could require a reboot afterwards.',
    btnCls:  'bg-emerald-500 hover:bg-emerald-600 shadow-emerald-500/30',
    btnText: 'Yes, Run Updates',
    action:  'run_updates',
  });
});

async function execRunUpdates() {
  const btn = $('#maint-run-updates-btn');
  btn.disabled = true;
  hideEl($('#maint-run-updates-text')); showEl($('#maint-run-updates-spinner'));
  lucide.createIcons({ nodes: [btn] });

  const { ok, data } = await apiFetch(
    `/api/servers/${maintenanceServerId}/maintenance/updates/run`,
    { method: 'POST' }
  );
  btn.disabled = false;
  showEl($('#maint-run-updates-text')); hideEl($('#maint-run-updates-spinner'));

  const terminal = $('#maint-updates-terminal');
  terminal.innerHTML = (data.output || [data.message || 'No output.']).map(l =>
    `<div class="text-slate-400">${escHtml(l)}</div>`
  ).join('');
  showEl($('#maint-updates-output-wrap'));
  terminal.scrollTop = terminal.scrollHeight;

  if (ok && data.success) {
    toast('Updates applied!', 'success');
    await loadMaintenanceUpdates();
  } else {
    toast(data.message || 'Update failed.', 'error');
  }
}


// ── Feature B: SSL Manager ──
async function loadMaintenanceSSL() {
  if (!maintenanceServerId) return;
  hideEl($('#maint-ssl-empty'), $('#maint-ssl-list'), $('#maint-ssl-output-wrap'));
  showEl($('#maint-ssl-loading'));
  const { ok, data } = await apiFetch(`/api/servers/${maintenanceServerId}/maintenance/ssl`);
  hideEl($('#maint-ssl-loading'));

  if (!ok || !data.success) {
    $('#maint-ssl-empty').textContent = data.message || 'Could not fetch certificates.';
    showEl($('#maint-ssl-empty'));
    return;
  }
  if (!data.certificates || !data.certificates.length) {
    showEl($('#maint-ssl-empty'));
    return;
  }

  const list = $('#maint-ssl-list');
  list.innerHTML = '';
  data.certificates.forEach(cert => {
    const days    = cert.days;
    const expired = days === 0;
    const urgent  = days !== null && days < 10;
    const daysStr = days === null  ? 'Unknown'
                  : expired        ? 'EXPIRED'
                  : `${days} days remaining`;
    const daysColor = expired || urgent ? 'text-red-400 font-semibold' : 'text-emerald-400';

    const card = document.createElement('div');
    card.className = 'ssl-cert-card';
    card.innerHTML = `
      <div class="flex items-start justify-between gap-3">
        <div class="flex items-start gap-2.5">
          <div class="w-7 h-7 rounded-lg bg-sky-500/15 flex items-center justify-center shrink-0 mt-0.5">
            ${svg('shield-check','w-3.5 h-3.5 text-sky-400')}
          </div>
          <div>
            <p class="text-xs font-semibold text-slate-200">${escHtml(cert.name)}</p>
            <p class="text-[10px] text-slate-500 mt-0.5">${cert.domains.map(d => escHtml(d)).join(', ')}</p>
            <p class="text-[10px] ${daysColor} mt-1">${escHtml(daysStr)}</p>
            ${cert.expiry ? `<p class="text-[10px] text-slate-600 mt-0.5">${escHtml(cert.expiry)}</p>` : ''}
          </div>
        </div>
        ${(expired || urgent) ? `<span class="text-[9px] px-1.5 py-0.5 rounded-full bg-red-500/15 text-red-400 shrink-0">⚠ Urgent</span>` : ''}
      </div>`;
    list.appendChild(card);
  });
  lucide.createIcons({ nodes: [list] });
  showEl(list);
}

$('#maint-ssl-renew-btn').addEventListener('click', () => {
  openMaintConfirm({
    icon:    'refresh-cw',
    iconCls: 'bg-sky-500/15 text-sky-400',
    title:   'Renew All Certificates?',
    body:    'Certbot will attempt to renew all certificates. This requires internet access and port 80 to be open.',
    btnCls:  'bg-sky-500 hover:bg-sky-600 shadow-sky-500/30',
    btnText: 'Yes, Renew All',
    action:  'ssl_renew',
  });
});

async function execSSLRenew() {
  const btn = $('#maint-ssl-renew-btn');
  btn.disabled = true;
  hideEl($('#maint-ssl-renew-text')); showEl($('#maint-ssl-renew-spinner'));

  const { ok, data } = await apiFetch(
    `/api/servers/${maintenanceServerId}/maintenance/ssl/renew`,
    { method: 'POST' }
  );
  btn.disabled = false;
  showEl($('#maint-ssl-renew-text')); hideEl($('#maint-ssl-renew-spinner'));

  const terminal = $('#maint-ssl-terminal');
  terminal.innerHTML = (data.output || [data.message || 'No output.']).map(l =>
    `<div class="text-slate-400">${escHtml(l)}</div>`
  ).join('');
  showEl($('#maint-ssl-output-wrap'));
  terminal.scrollTop = terminal.scrollHeight;
  toast(ok && data.success ? 'Certificates renewed!' : (data.message || 'Renewal failed.'),
        ok && data.success ? 'success' : 'error');
  await loadMaintenanceSSL();
}


// ── Feature C: Disk Cleanup ──
$$('.maint-cleanup-btn').forEach(btn => {
  btn.addEventListener('click', () => {
    const action = btn.dataset.action;
    const titles = { docker: 'Clean Docker Junk?', system: 'Clean System Cache?', logs: 'Clean Old Logs?' };
    const bodies = {
      docker: 'This will remove stopped containers, dangling images, unused networks, and build cache. Running containers are unaffected.',
      system: 'This will remove unused packages and clear the apt/dnf package cache. It requires passwordless sudo.',
      logs:   'Journal logs older than 7 days will be permanently deleted. Recent logs are preserved.',
    };
    openMaintConfirm({
      icon:    'trash-2',
      iconCls: 'bg-amber-500/15 text-amber-400',
      title:   titles[action] || 'Run Cleanup?',
      body:    bodies[action] || 'This action cannot be undone.',
      btnCls:  'bg-amber-500 hover:bg-amber-600 shadow-amber-500/30',
      btnText: 'Yes, Clean',
      action:  `cleanup_${action}`,
    });
  });
});

async function execCleanup(action) {
  const { ok, data } = await apiFetch(
    `/api/servers/${maintenanceServerId}/maintenance/cleanup`,
    { method: 'POST', body: JSON.stringify({ action }) }
  );
  const terminal = $('#maint-cleanup-terminal');
  terminal.innerHTML = (data.output || [data.message || 'No output.']).map(l =>
    `<div class="text-slate-400">${escHtml(l)}</div>`
  ).join('');
  showEl($('#maint-cleanup-output-wrap'));
  terminal.scrollTop = terminal.scrollHeight;
  toast(ok && data.success ? 'Cleanup complete!' : (data.message || 'Cleanup failed.'),
        ok && data.success ? 'success' : 'error');
}


// ── Feature D: SSH Access Warden ──
async function loadMaintenanceSSHKeys() {
  if (!maintenanceServerId) return;
  hideEl($('#maint-ssh-empty'), $('#maint-ssh-list'));
  showEl($('#maint-ssh-loading'));
  const { ok, data } = await apiFetch(`/api/servers/${maintenanceServerId}/maintenance/ssh-keys`);
  hideEl($('#maint-ssh-loading'));

  if (!ok || !data.success) {
    toast(data.message || 'Could not read SSH keys.', 'error'); return;
  }
  if (!data.keys || !data.keys.length) { showEl($('#maint-ssh-empty')); return; }

  const list = $('#maint-ssh-list');
  list.innerHTML = '';
  data.keys.forEach(key => {
    const row = document.createElement('div');
    row.className = 'ssh-key-row';
    row.innerHTML = `
      <div class="w-7 h-7 rounded-lg bg-emerald-500/15 flex items-center justify-center shrink-0">
        ${svg('key','w-3.5 h-3.5 text-emerald-400')}
      </div>
      <div class="flex-1 min-w-0">
        <p class="text-xs font-medium text-slate-200 truncate">${escHtml(key.comment)}</p>
        <p class="text-[10px] text-slate-500 font-mono mt-0.5">${escHtml(key.type)} · ${escHtml(key.key_short)}</p>
      </div>
      <button class="maint-revoke-btn flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg
                     bg-red-500/10 hover:bg-red-500/20 text-red-400 text-[10px] font-medium
                     border border-red-500/15 transition-all shrink-0" data-idx="${key.idx}">
        ${svg('trash-2','w-3 h-3')} Revoke
      </button>`;
    list.appendChild(row);
  });

  $$('.maint-revoke-btn', list).forEach(btn => {
    btn.addEventListener('click', () => {
      openMaintConfirm({
        icon:    'alert-triangle',
        iconCls: 'bg-red-500/15 text-red-400',
        title:   'Revoke SSH Key?',
        body:    'This will permanently remove this public key from authorized_keys. Anyone using this key will lose SSH access immediately.',
        btnCls:  'bg-red-500 hover:bg-red-600 shadow-red-500/30',
        btnText: 'Yes, Revoke Access',
        action:  `revoke_key_${btn.dataset.idx}`,
      });
    });
  });

  lucide.createIcons({ nodes: [list] });
  showEl(list);
}

$('#maint-ssh-refresh-btn').addEventListener('click', loadMaintenanceSSHKeys);


// ── Maintenance confirm modal ──
function openMaintConfirm({ icon, iconCls, title, body, btnCls, btnText, action }) {
  pendingMaintAction = action;
  $('#maint-confirm-icon').className = `w-12 h-12 rounded-2xl ${iconCls} flex items-center justify-center mx-auto mb-4`;
  $('#maint-confirm-icon').innerHTML = `<svg xmlns="http://www.w3.org/2000/svg" width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" data-lucide="${icon}"></svg>`;
  $('#maint-confirm-title').textContent = title;
  $('#maint-confirm-body').textContent  = body;
  const proceedBtn = $('#maint-confirm-proceed');
  proceedBtn.className = `flex-1 py-2 rounded-xl text-white text-xs font-medium transition-all shadow-md ${btnCls}`;
  proceedBtn.textContent = btnText;
  showEl($('#maint-confirm-modal'));
  lucide.createIcons({ nodes: [$('#maint-confirm-modal')] });
}

$('#maint-confirm-cancel').addEventListener('click', () => {
  hideEl($('#maint-confirm-modal')); pendingMaintAction = null;
});
$('#maint-confirm-modal').addEventListener('click', e => {
  if (e.target === e.currentTarget) { hideEl($('#maint-confirm-modal')); pendingMaintAction = null; }
});
$('#maint-confirm-proceed').addEventListener('click', async () => {
  const action = pendingMaintAction;
  hideEl($('#maint-confirm-modal')); pendingMaintAction = null;
  if (!action || !maintenanceServerId) return;

  if (action === 'run_updates')      await execRunUpdates();
  else if (action === 'ssl_renew')   await execSSLRenew();
  else if (action.startsWith('cleanup_')) await execCleanup(action.replace('cleanup_', ''));
  else if (action.startsWith('revoke_key_')) {
    const idx = parseInt(action.replace('revoke_key_', ''));
    const { ok, data } = await apiFetch(
      `/api/servers/${maintenanceServerId}/maintenance/ssh-keys/${idx}`,
      { method: 'DELETE' }
    );
    if (ok && data.success) { toast('SSH key revoked.', 'success'); await loadMaintenanceSSHKeys(); }
    else toast(data.message || 'Failed to revoke key.', 'error');
  }
});


// ─────────────────────────────────────────
// Boot
// ─────────────────────────────────────────
document.addEventListener('DOMContentLoaded', async () => {
  await _initCsrf();   // fetch CSRF token before any state-changing requests
  loadServers();
});
