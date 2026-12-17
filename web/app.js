/* ═══════════════════════════════════════════════════════
   NetWatch Dashboard — app.js
   Vanilla JS SPA: routing, API, SSE, all panel logic
   ═══════════════════════════════════════════════════════ */

'use strict';

// ── API Layer (with optional API Token Auth) ─────────────
const TOKEN_KEY = 'specter_api_token';
let _authModalOpen = false;

function getApiToken() {
  return (localStorage.getItem(TOKEN_KEY) || '').trim();
}

function setApiToken(tok) {
  const clean = (tok || '').trim();
  if (clean) localStorage.setItem(TOKEN_KEY, clean);
  else localStorage.removeItem(TOKEN_KEY);
}

function promptApiToken(message = 'This Specter server requires an API token.') {
  if (_authModalOpen) return;
  _authModalOpen = true;
  openModal(`
    <div class="modal-title">🔒 Authentication Required</div>
    <div class="modal-sub">${esc(message)}</div>
    <div class="form-field" style="margin-top:16px">
      <label class="field-label">API Token</label>
      <input type="password" class="field-input" id="api-token-input" placeholder="Enter server token…" autocomplete="off" />
    </div>
    <div class="modal-actions">
      <button class="btn btn--primary" onclick="submitApiToken()">Unlock Dashboard</button>
    </div>`);
  setTimeout(() => {
    const inp = document.getElementById('api-token-input');
    if (inp) {
      inp.focus();
      inp.addEventListener('keydown', e => { if (e.key === 'Enter') window.submitApiToken(); });
    }
  }, 50);
}

window.submitApiToken = async function() {
  const inp = document.getElementById('api-token-input');
  const tok = inp ? inp.value.trim() : '';
  if (!tok) return;
  setApiToken(tok);
  _authModalOpen = false;
  closeModal();
  setupSSE();
  loadDashboard();
  if (state.tab === 'devices')   loadDevices();
  if (state.tab === 'audit')     loadAuditPanel();
  if (state.tab === 'schedules') loadSchedules();
  toast('API token saved', 'success');
};

function _authHeaders(extra = {}) {
  const headers = { ...extra };
  const tok = getApiToken();
  if (tok) headers['X-API-Token'] = tok;
  return headers;
}

async function _handleJson(res) {
  if (res.status === 401) {
    promptApiToken('Invalid or missing API token. Enter the token configured on the server.');
    return { ok: false, error: 'Unauthorized — API token required', auth_required: true };
  }
  if (!res.ok && res.status !== 403 && res.status !== 409 && res.status !== 400) {
    throw new Error(`HTTP ${res.status}`);
  }
  return res.json();
}

const api = {
  async get(path) {
    const res = await fetch(path, { headers: _authHeaders() });
    return _handleJson(res);
  },
  async post(path, body = {}) {
    const res = await fetch(path, {
      method: 'POST',
      headers: _authHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(body),
    });
    return _handleJson(res);
  },
  async del(path) {
    const res = await fetch(path, {
      method: 'DELETE',
      headers: _authHeaders(),
    });
    return _handleJson(res);
  },
  async patch(path, body = {}) {
    const res = await fetch(path, {
      method: 'PATCH',
      headers: _authHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(body),
    });
    return _handleJson(res);
  },
};

// ── App State ────────────────────────────────────────────
const state = {
  tab: 'dashboard',
  status: null,
  devices: [],
  blocks: [],
  blockedMacs: new Set(),
  deviceSort: { col: 'last_seen', dir: 'desc' },
  deviceTypeFilter: '',
  deviceStatusFilter: 'all',
  scanResults: [],
  scanRunning: false,
  monitorRunning: false,
  monitorStats: { joined: 0, left: 0, new: 0, online: 0 },
  evtSource: null,
  portRunning: false,
  traceRunning: false,
  notificationsEnabled: false,
  auditReport: null,
  auditRunning: false,
  auditFilter: 'all',
  bwRunning: false,
  bwEvtSource: null,
  bwData: null,
  dnsRunning: false,
  dnsEvtSource: null,
  dnsEvents: [],
  dnsTopDomains: [],
  dnsCounts: { total: 0, tracker: 0, suspicious: 0, cloud: 0, normal: 0 },
  dnsUnique: 0,
  dnsFilter: 'all',
};

// ── Toast ────────────────────────────────────────────────
function toast(msg, type = 'info', duration = 4000) {
  const container = document.getElementById('toast-container');
  const el = document.createElement('div');
  el.className = `toast toast--${type}`;
  el.innerHTML = `<div class="toast-dot"></div><div class="toast-msg">${esc(msg)}</div>`;
  container.appendChild(el);
  const dismiss = () => {
    el.classList.add('out');
    el.addEventListener('animationend', () => el.remove(), { once: true });
  };
  const t = setTimeout(dismiss, duration);
  el.addEventListener('click', () => { clearTimeout(t); dismiss(); });
}

// ── Modal ────────────────────────────────────────────────
function openModal(html) {
  document.getElementById('modal-content').innerHTML = html;
  document.getElementById('modal-overlay').classList.add('open');
}
function closeModal() {
  document.getElementById('modal-overlay').classList.remove('open');
}

// ── Utilities ────────────────────────────────────────────
function esc(str) {
  return String(str)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

function fmtTime(isoStr) {
  if (!isoStr) return '—';
  try {
    const d = new Date(isoStr);
    return d.toLocaleString(undefined, { month:'short', day:'numeric',
      hour:'2-digit', minute:'2-digit', second:'2-digit' });
  } catch { return isoStr; }
}

function fmtTs(isoStr) {
  if (!isoStr) return '—';
  try {
    return new Date(isoStr).toLocaleTimeString();
  } catch { return isoStr; }
}

function timeSince(isoStr) {
  if (!isoStr) return '—';
  const diff = (Date.now() - new Date(isoStr).getTime()) / 1000;
  if (diff < 60) return `${Math.floor(diff)}s ago`;
  if (diff < 3600) return `${Math.floor(diff/60)}m ago`;
  if (diff < 86400) return `${Math.floor(diff/3600)}h ago`;
  return `${Math.floor(diff/86400)}d ago`;
}

function portRisk(port) {
  const high = [22,23,3389,5900,445,139,21,3306,5432,6379,27017];
  const web  = [80,443,8080,8443,8000,8888,9000,9090];
  if (high.includes(port)) return 'risk-high';
  if (web.includes(port))  return 'risk-web';
  return 'risk-normal';
}

// ── Device type helpers ──────────────────────────────────
const DEVICE_TYPE_LABELS = {
  phone:        '📱 Phone',
  tablet:       '📱 Tablet',
  pc:           '🖥️ PC',
  mac:          '🍎 Mac',
  router:       '🌐 Router',
  tv:           '📺 Smart TV',
  printer:      '🖨️ Printer',
  game_console: '🎮 Console',
  iot:          '🔌 IoT',
  nas:          '💾 NAS',
  unknown:      '❓ Unknown',
};

function deviceTypeIcon(d) {
  if (d.icon) return d.icon;
  const iconMap = {
    phone: '📱', tablet: '📱', pc: '🖥️', mac: '🍎',
    router: '🌐', tv: '📺', printer: '🖨️', game_console: '🎮',
    iot: '🔌', nas: '💾', unknown: '❓',
  };
  return iconMap[d.device_type] || '❓';
}

function deviceTypePill(d) {
  if (!d.device_type || d.device_type === 'unknown') return '';
  const label = DEVICE_TYPE_LABELS[d.device_type] || d.device_type;
  return `<span class="pill" style="font-size:10px;background:rgba(255,255,255,0.06);` +
         `color:var(--text-sec);border:1px solid rgba(255,255,255,0.1);margin-left:4px">${esc(label)}</span>`;
}

function setLoading(id, on) {
  const el = document.getElementById(id);
  if (!el) return;
  if (on) { el.disabled = true; el.dataset.orig = el.innerHTML; el.innerHTML = '<span class="spinner"></span> Loading…'; }
  else    { el.disabled = false; el.innerHTML = el.dataset.orig || el.innerHTML; }
}

// ── Clock ────────────────────────────────────────────────
function startClock() {
  const el = document.getElementById('topbar-time');
  const tick = () => { el.textContent = new Date().toLocaleTimeString(); };
  tick();
  setInterval(tick, 1000);
}

// ── Navigation ───────────────────────────────────────────
const TAB_TITLES = {
  dashboard: 'Dashboard',
  devices:   'Devices',
  scan:      'Network Scan',
  heatmap:   'Wi-Fi Heatmap',
  monitor:   'Live Monitor',
  tools:     'Tools',
  schedules: 'Scheduled Blocking',
  topology:  'Network Topology',
  audit:     'Security Audit',
  bandwidth: 'Live Bandwidth',
  dns:       'DNS Monitor',
};

const TAB_COMMANDS = {
  dashboard: './dashboard --overview',
  devices:   './devices --list',
  scan:      './arp-scan --subnet',
  heatmap:   './wifi-heatmap --signal',
  audit:     './audit --vuln-score',
  monitor:   './monitor --sse-live',
  bandwidth: './bandwidth --top-talkers',
  dns:       './dns-sniffer --port 53',
  tools:     './tools --net-diag',
  schedules: './schedules --enforce',
  topology:  './topology --lan-map',
};

let _cmdTypeTimer = null;
function typeTerminalCommand(cmd) {
  const el = document.getElementById('term-cmd');
  if (!el) return;
  if (_cmdTypeTimer) clearInterval(_cmdTypeTimer);
  el.textContent = '';
  let idx = 0;
  _cmdTypeTimer = setInterval(() => {
    idx += 2;
    el.textContent = cmd.slice(0, idx);
    if (idx >= cmd.length) {
      el.textContent = cmd;
      clearInterval(_cmdTypeTimer);
      _cmdTypeTimer = null;
    }
  }, 14);
}

function navigateTo(tab, force = false) {
  // Allow reload only if switching to a different tab (or forced on initial boot)
  const isSameTab = state.tab === tab;
  if (isSameTab && !force) return;   // clicking same nav item again — do nothing
  state.tab = tab;

  document.querySelectorAll('.nav-item').forEach(el =>
    el.classList.toggle('active', el.dataset.tab === tab)
  );
  document.querySelectorAll('.panel').forEach(el => {
    el.classList.remove('active');
  });
  const panel = document.getElementById(`panel-${tab}`);
  if (panel) panel.classList.add('active');

  document.getElementById('topbar-title').textContent = TAB_TITLES[tab] || tab;
  typeTerminalCommand(TAB_COMMANDS[tab] || `./${tab}`);

  if (tab === 'dashboard') loadDashboard();
  if (tab === 'devices')   loadDevices();
  if (tab === 'heatmap')   initHeatmap();
  if (tab === 'audit')     loadAuditPanel();
  if (tab === 'bandwidth') initBandwidthPanel();
  if (tab === 'dns')       initDnsPanel();
  if (tab === 'monitor')   initMonitorPanel();
  if (tab === 'schedules') loadSchedules();
  if (tab === 'topology')  { loadDashboard().then(() => drawTopology()); }
}

// ── SSE Setup (persistent connection) ───────────────────
function setupSSE() {
  if (state.evtSource) { state.evtSource.close(); }

  const tok = getApiToken();
  const sseUrl = tok ? `/api/monitor/stream?token=${encodeURIComponent(tok)}` : '/api/monitor/stream';
  const es = new EventSource(sseUrl);
  state.evtSource = es;

  es.addEventListener('connected', () => {
    setConnStatus(true);
  });

  es.addEventListener('device_joined', e => {
    const d = JSON.parse(e.data);
    if (d.is_new) {
      state.monitorStats.new++;
      appendLogEntry('new', `NEW: ${d.ip} joined — never seen before`, `${d.mac} · ${d.label}`, d.ts);
      sendNotification('New Device!', `${d.ip} (${d.label || d.mac}) joined — never seen before`);
    } else {
      appendLogEntry('joined', `${d.ip} came online`, `${d.mac} · ${d.label}`, d.ts);
      sendNotification('Device Online', `${d.ip} (${d.label || d.mac}) connected`);
    }
    state.monitorStats.joined++;
    updateMonitorStats();
  });

  es.addEventListener('device_left', e => {
    const d = JSON.parse(e.data);
    appendLogEntry('left', `${d.mac} went offline`, '', d.ts);
    state.monitorStats.left++;
    updateMonitorStats();
  });

  es.addEventListener('heartbeat', e => {
    const d = JSON.parse(e.data);
    state.monitorStats.online = d.online_count;
    updateMonitorStats();
    // Subtle heartbeat log entry (don't spam)
    const log = document.getElementById('monitor-log');
    if (log) {
      const last = log.querySelector('.log-entry.heartbeat');
      if (last) last.remove();  // replace previous heartbeat
    }
    appendLogEntry('heartbeat', `Heartbeat — ${d.online_count} device(s) online`, '', d.ts);
  });

  es.addEventListener('status', e => {
    const d = JSON.parse(e.data);
    state.monitorRunning = d.running;
    updateMonitorUI();
    appendLogEntry('info', d.message, '', new Date().toISOString());
  });

  es.addEventListener('error', e => {
    // Custom application-level error event (has e.data from our server)
    if (e.data) {
      try {
        const d = JSON.parse(e.data);
        appendLogEntry('error', d.message || 'Monitor error', '', new Date().toISOString());
      } catch { /* ignore parse errors */ }
    }
  });

  es.onerror = () => {
    // Network-level disconnect — EventSource will auto-reconnect, just update UI
    setConnStatus(false);
    // Reset monitor orb if we lose connection
    const orb = document.getElementById('monitor-orb');
    if (orb && !orb.classList.contains('running')) {
      orb.className = 'monitor-orb stopped';
    }
    // NOTE: Do NOT call setupSSE() here. EventSource handles reconnection
    // automatically. Calling setupSSE() would create a duplicate connection.
  };
}

function setConnStatus(ok) {
  const dot  = document.getElementById('conn-dot');
  const text = document.getElementById('conn-text');
  if (dot)  dot.className  = `conn-dot ${ok ? 'ok' : 'err'}`;
  if (text) text.textContent = ok ? 'ONLINE' : 'RECONNECT…';

  const sbDot = document.getElementById('sb-link-dot');
  const sbTxt = document.getElementById('sb-link-txt');
  if (sbDot) sbDot.className = `sb-dot ${ok ? 'ok' : 'err'}`;
  if (sbTxt) sbTxt.textContent = ok ? 'SSE:LIVE' : 'SSE:RETRY';
}

// ── Dashboard ────────────────────────────────────────────
async function loadDashboard() {
  // Status
  try {
    const r = await api.get('/api/status');
    if (r.ok) {
      state.status = r.data;
      const online = r.data.online_count ?? r.data.known_count;
      document.getElementById('sc-devices-val').textContent  = `${online} / ${r.data.known_count}`;
      document.getElementById('sc-blocks-val').textContent   = r.data.active_blocks;
      document.getElementById('sc-gateway-val').textContent  = r.data.gateway || '—';
      document.getElementById('sc-subnet-val').textContent   = r.data.subnet  || '—';
      document.getElementById('server-ip-display').textContent = r.data.local_ip || '—';

      const sbHost = document.getElementById('sb-host');
      const sbGw   = document.getElementById('sb-gw');
      const sbNet  = document.getElementById('sb-net');
      if (sbHost) sbHost.textContent = r.data.local_ip || '—';
      if (sbGw)   sbGw.textContent   = r.data.gateway  || '—';
      if (sbNet)  sbNet.textContent  = r.data.subnet   || '—';

      const dot   = document.getElementById('admin-dot');
      const label = document.getElementById('admin-label');
      if (r.data.is_admin) {
        dot.className   = 'admin-dot ok';
        label.textContent = 'Administrator';
      } else {
        dot.className   = 'admin-dot warn';
        label.textContent = 'Not elevated';
      }

      // Update nav badge
      const nb = document.getElementById('nav-devices-count');
      if (r.data.known_count > 0) {
        nb.textContent = online;
        nb.style.display = 'inline';
      }

      // Update Security Audit Score on Dashboard
      if (r.data.security_score !== null && r.data.security_score !== undefined) {
        const scAuditVal = document.getElementById('sc-audit-val');
        if (scAuditVal) scAuditVal.textContent = `${r.data.security_score} / 100`;
        const scAuditLbl = document.getElementById('sc-audit-lbl');
        if (scAuditLbl) scAuditLbl.textContent = `Grade ${r.data.security_grade} · ${r.data.security_status}`;
        const navScore = document.getElementById('nav-audit-score');
        if (navScore) {
          navScore.textContent = `${r.data.security_score}`;
          navScore.style.display = 'inline';
        }
      }
    }
  } catch(e) { /* server might not be up yet */ }

  // Actions log
  try {
    const r = await api.get('/api/actions?limit=20');
    if (r.ok) renderActivityList(r.data);
  } catch { /* ignore */ }

  // Active blocks
  try {
    const r = await api.get('/api/blocks');
    if (r.ok) renderBlocksList(r.data);
  } catch { /* ignore */ }
}

function renderActivityList(actions) {
  const el = document.getElementById('activity-list');
  if (!actions.length) {
    el.innerHTML = '<div class="list-placeholder">No recent activity. Run a scan to get started.</div>';
    return;
  }
  el.innerHTML = actions.map(a => {
    const dotClass = { block:'block', unblock:'unblock', pause:'pause' }[a.action] || 'default';
    return `<div class="activity-item">
      <div class="activity-dot ${dotClass}"></div>
      <div class="activity-main">
        <div class="activity-action">${esc(a.action)}</div>
        <div class="activity-meta mono">${esc(a.ip || a.mac)}</div>
      </div>
      <div class="activity-time">${timeSince(a.ts)}</div>
    </div>`;
  }).join('');
}

function renderBlocksList(blocks) {
  const el  = document.getElementById('blocks-list');
  const pill = document.getElementById('blocks-pill');
  pill.textContent = blocks.length;

  if (!blocks.length) {
    el.innerHTML = '<div class="list-placeholder">No devices are currently blocked.</div>';
    return;
  }
  el.innerHTML = blocks.map(b => {
    const dur = b.duration ? `${Math.round(b.duration/60)}m pause` : 'indefinite';
    return `<div class="block-item">
      <div>
        <div class="block-ip">${esc(b.target_ip)}</div>
        <div class="block-mac">${esc(b.target_mac)}</div>
      </div>
      <div class="block-dur">${esc(dur)}</div>
      <button class="btn btn--ghost" style="font-size:12px;padding:5px 10px"
        onclick="quickUnblock('${esc(b.target_ip)}')">Unblock</button>
    </div>`;
  }).join('');
}

async function quickUnblock(ip) {
  const r = await api.post('/api/unblock', { target: ip });
  if (r.ok) { toast(`Unblocked ${ip}`, 'success'); loadDashboard(); }
  else toast(r.error, 'error');
}

// ── Devices Panel ─────────────────────────────────────────
async function loadDevices() {
  const tbody = document.getElementById('devices-tbody');
  tbody.innerHTML = '<tr><td colspan="7" class="empty-row"><span class="spinner"></span> Loading…</td></tr>';

  const [hostsR, blocksR] = await Promise.all([
    api.get('/api/hosts').catch(() => ({ ok: false, data: [] })),
    api.get('/api/blocks').catch(() => ({ ok: false, data: [] })),
  ]);

  state.devices   = hostsR.ok  ? hostsR.data  : [];
  state.blocks    = blocksR.ok ? blocksR.data : [];
  state.blockedMacs = new Set((state.blocks).map(b => b.target_mac.toLowerCase()));

  renderDeviceTable(state.devices);
}

function renderDeviceTable(devices) {
  const tbody  = document.getElementById('devices-tbody');
  const search = (document.getElementById('device-search')?.value || '').toLowerCase();
  const typeFilter = state.deviceTypeFilter || '';

  let filtered = devices;
  if (search) {
    filtered = devices.filter(d =>
      (d.ip + d.mac + d.hostname + d.vendor).toLowerCase().includes(search)
    );
  }
  if (typeFilter) {
    filtered = filtered.filter(d => (d.device_type || 'unknown') === typeFilter);
  }
  const stFilter = state.deviceStatusFilter || 'all';
  if (stFilter === 'online')  filtered = filtered.filter(d => d.online);
  if (stFilter === 'trusted') filtered = filtered.filter(d => d.trusted);
  if (stFilter === 'unknown') filtered = filtered.filter(d => !d.trusted && !d.is_gateway);
  if (stFilter === 'blocked') filtered = filtered.filter(d => state.blockedMacs.has((d.mac || '').toLowerCase()));

  const { col, dir } = state.deviceSort;
  filtered = [...filtered].sort((a, b) => {
    let av = a[col] || '', bv = b[col] || '';
    if (col === 'ip') {
      av = av.split('.').map(n => n.padStart(3,'0')).join('.');
      bv = bv.split('.').map(n => n.padStart(3,'0')).join('.');
    }
    return dir === 'asc' ? av.localeCompare(bv) : bv.localeCompare(av);
  });

  if (!filtered.length) {
    tbody.innerHTML = '<tr><td colspan="7" class="empty-row">' +
      (search || typeFilter ? 'No devices match your filter.' : 'No devices in history. Run a scan first.') +
      '</td></tr>';
    return;
  }

  tbody.innerHTML = filtered.map(d => {
    const blocked   = state.blockedMacs.has(d.mac.toLowerCase());
    const isOnline  = d.online;
    const isGateway = d.is_gateway;
    const dotClass  = isGateway ? 'gateway' : (blocked ? 'blocked' : (isOnline ? 'online' : 'offline'));

    let statusPill = '';
    if (isGateway)     statusPill = '<span class="pill" style="font-size:10px;background:rgba(0,212,255,0.15);color:#00d4ff;border:1px solid rgba(0,212,255,0.3)">🏠 ROUTER</span>';
    else if (blocked)  statusPill = '<span class="pill pill--red" style="font-size:10px">BLOCKED</span>';
    else if (isOnline) statusPill = '<span class="pill pill--emerald" style="font-size:10px">ONLINE</span>';
    else               statusPill = '<span class="pill pill--muted" style="font-size:10px">OFFLINE</span>';

    // Gateway cannot be blocked — hide block/pause buttons
    let blockBtn = '';
    if (isGateway) {
      blockBtn = '<span class="btn-icon" title="Cannot block router" style="opacity:0.25;cursor:not-allowed">🔒</span>';
    } else if (blocked) {
      blockBtn = '<button class="btn-icon" title="Unblock" onclick="deviceUnblock(\'' + esc(d.ip) + '\',\'' + esc(d.mac) + '\')">🔓</button>';
    } else {
      blockBtn = '<button class="btn-icon" title="Block" onclick="deviceBlock(\'' + esc(d.ip) + '\',\'' + esc(d.mac) + '\')">🔒</button>';
    }

    const pauseBtn = isGateway
      ? '<span class="btn-icon" title="Cannot pause router" style="opacity:0.25;cursor:not-allowed">⏸</span>'
      : '<button class="btn-icon" title="Pause 15m" onclick="devicePause(\'' + esc(d.ip) + '\',\'' + esc(d.mac) + '\')">⏸</button>';

    const icon = deviceTypeIcon(d);
    let nameHtml = '';
    if (d.hostname) {
      nameHtml = '<span style="font-weight:500">' + esc(d.hostname) + '</span>';
      if (d.custom_name) {
        nameHtml += '<span class="pill" style="font-size:9px;background:rgba(0,212,255,0.12);color:#00d4ff;border:1px solid rgba(0,212,255,0.25);margin-left:4px" title="Saved custom alias">SAVED</span>';
      }
    } else if (d.suggested_name) {
      nameHtml = '<span class="text-muted" style="margin-right:2px">—</span>' +
        '<button class="suggest-chip" title="Click to name this device" onclick="renameDevice(\'' + esc(d.mac) + '\',\'' + esc(d.suggested_name) + '\')">' +
        '💡 ' + esc(d.suggested_name) + '</button>';
    } else {
      nameHtml = '<span class="text-muted">—</span>';
    }
    const vend = d.vendor ? esc(d.vendor) : '<span class="text-muted">—</span>';
    const typePill = (!isGateway && d.device_type && d.device_type !== 'unknown')
      ? deviceTypePill(d) : '';

    let latencyPill = '';
    if (isOnline && d.latency_ms !== null && d.latency_ms !== undefined) {
      const ms = Number(d.latency_ms);
      const cls = ms >= 100 ? 'latency-pill latency-pill--high'
                : ms >= 40  ? 'latency-pill latency-pill--warn'
                : 'latency-pill';
      const label = ms < 1 ? '<1 ms' : `${ms.toFixed(ms < 10 ? 1 : 0)} ms`;
      latencyPill = `<span class="${cls}" title="Ping RTT">${label}</span>`;
    }

    const wakeBtn = isGateway
      ? ''
      : '<button class="btn-icon" title="Wake-on-LAN (Magic Packet)" onclick="wakeDevice(\'' + esc(d.mac) + '\',\'' + esc(d.ip) + '\',\'' + esc(d.hostname || d.ip) + '\')">⚡</button>';

    const trustPill = isGateway
      ? ''
      : (d.trusted
          ? '<button class="trust-pill trust-pill--trusted" title="Trusted device — click to mark Unknown" onclick="toggleTrust(\'' + esc(d.mac) + '\',\'' + esc(d.ip) + '\',false)">🛡️ Trusted</button>'
          : '<button class="trust-pill trust-pill--unknown" title="Untrusted — alerts fire when it joins. Click to mark Trusted" onclick="toggleTrust(\'' + esc(d.mac) + '\',\'' + esc(d.ip) + '\',true)">⚠️ Unknown</button>');

    return '<tr' + (isGateway ? ' style="background:rgba(0,212,255,0.03)"' : '') + '>' +
      '<td><span class="dev-dot ' + dotClass + '"></span>' + statusPill + latencyPill + '</td>' +
      '<td class="mono">' + esc(d.ip) + '</td>' +
      '<td class="mono">' + esc(d.mac) + '</td>' +
      '<td><div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap">' +
        '<span style="font-size:16px;line-height:1">' + icon + '</span>' +
        nameHtml + typePill + trustPill +
        '<button class="btn-icon" style="font-size:12px;margin-bottom:0" title="Rename" onclick="renameDevice(\'' + esc(d.mac) + '\',\'' + esc(d.hostname || d.suggested_name || '') + '\')">✏️</button>' +
        '</div></td>' +
      '<td>' + vend + '</td>' +
      '<td class="text-muted" style="font-size:12px">' + timeSince(d.last_seen) + '</td>' +
      '<td><div class="row-actions">' + blockBtn + pauseBtn + wakeBtn +
        '<button class="btn-icon" title="Re-fingerprint" onclick="refingerprintDevice(\'' + esc(d.ip) + '\',\'' + esc(d.mac) + '\',\'' + esc(d.hostname||'') + '\',\'' + esc(d.vendor||'') + '\')">🏷️</button>' +
        '<button class="btn-icon" title="Port scan" onclick="gotoPortScan(\'' + esc(d.ip) + '\')">🔍</button>' +
        '<button class="btn-icon" title="Traceroute" onclick="gotoTrace(\'' + esc(d.ip) + '\')">🌐</button>' +
        '<button class="btn-icon" title="Timeline" onclick="showTimeline(\'' + esc(d.ip) + '\',\'' + esc(d.mac) + '\')">📋</button>' +
      '</div></td>' +
    '</tr>';
  }).join('');
}

// Send Wake-on-LAN magic packet
window.wakeDevice = async function(mac, ip, label) {
  const r = await api.post('/api/wol', { mac, ip });
  if (r.ok) {
    toast(`⚡ Sent Wake-on-LAN magic packet to ${label} (${r.data.mac})`, 'success', 4000);
  } else {
    toast(r.error || 'Wake-on-LAN failed', 'error');
  }
};

// Re-fingerprint a single device on demand
window.refingerprintDevice = async function(ip, mac, hostname, vendor) {
  toast(`Fingerprinting ${ip}…`, 'info', 2000);
  const r = await api.post('/api/fingerprint', { ip, mac, hostname, vendor });
  if (r.ok) {
    toast(`${ip} → ${r.data.icon} ${r.data.label}` + (r.data.os_hint ? ` (${r.data.os_hint})` : ''), 'success', 5000);
    loadDevices();
  } else {
    toast(r.error || 'Fingerprint failed', 'error');
  }
};


// Sorting
function setupDeviceSorting() {
  document.querySelectorAll('#devices-table th.sortable').forEach(th => {
    th.addEventListener('click', () => {
      const col = th.dataset.col;
      if (state.deviceSort.col === col) {
        state.deviceSort.dir = state.deviceSort.dir === 'asc' ? 'desc' : 'asc';
      } else {
        state.deviceSort = { col, dir: 'asc' };
      }
      document.querySelectorAll('.sort-arrow').forEach(a => a.className = 'sort-arrow');
      const arrow = th.querySelector('.sort-arrow');
      if (arrow) arrow.className = `sort-arrow ${state.deviceSort.dir}`;
      renderDeviceTable(state.devices);
    });
  });
}

// Device actions
async function deviceBlock(ip, mac) {
  openModal(`
    <div class="modal-title">🔒 Block Device</div>
    <div class="modal-sub">This will cut internet access for <strong>${esc(ip)}</strong> (${esc(mac)}) via ARP spoofing until manually unblocked.</div>
    <div class="modal-actions">
      <button class="btn btn--ghost" onclick="closeModal()">Cancel</button>
      <button class="btn btn--danger" onclick="confirmBlock('${esc(ip)}')">Block Device</button>
    </div>`);
}

window.confirmBlock = async function(ip) {
  closeModal();
  const r = await api.post('/api/block', { target: ip });
  if (r.ok) { toast(`${ip} is now blocked`, 'success'); loadDevices(); loadDashboard(); }
  else toast(r.error || 'Block failed', 'error');
};

async function devicePause(ip, mac) {
  openModal(`
    <div class="modal-title">⏸ Pause Device</div>
    <div class="modal-sub">Temporarily cut internet for <strong>${esc(ip)}</strong> (${esc(mac)}).</div>
    <div class="form-field" style="margin-top:16px">
      <label class="field-label">Duration (minutes)</label>
      <input type="number" class="field-input" id="pause-minutes" value="15" min="1" max="1440"/>
    </div>
    <div class="modal-actions">
      <button class="btn btn--ghost" onclick="closeModal()">Cancel</button>
      <button class="btn btn--primary" onclick="confirmPause('${esc(ip)}')">Pause</button>
    </div>`);
}

window.confirmPause = async function(ip) {
  const mins = parseFloat(document.getElementById('pause-minutes').value) || 15;
  closeModal();
  const r = await api.post('/api/pause', { target: ip, minutes: mins });
  if (r.ok) { toast(`${ip} paused for ${mins} min`, 'success'); loadDevices(); loadDashboard(); }
  else toast(r.error || 'Pause failed', 'error');
};

window.deviceUnblock = async function(ip, mac) {
  const r = await api.post('/api/unblock', { target: ip });
  if (r.ok) { toast(`${ip} unblocked`, 'success'); loadDevices(); loadDashboard(); }
  else toast(r.error || 'Unblock failed', 'error');
};

window.deviceBlock = deviceBlock;
window.devicePause = devicePause;

async function showTimeline(ip, mac) {
  openModal(`<div class="modal-title">📋 Device Timeline</div>
    <div class="modal-sub mono">${esc(ip)} · ${esc(mac)}</div>
    <div class="timeline-wrap">
      <div class="list-placeholder"><span class="spinner"></span> Loading…</div>
    </div>`);

  try {
    const r = await api.get(`/api/timeline?target=${encodeURIComponent(ip)}&limit=50`);
    if (!r.ok) { document.querySelector('.timeline-wrap').innerHTML = `<div class="list-placeholder">${esc(r.error)}</div>`; return; }

    const rows = r.data;
    if (!rows.length) {
      document.querySelector('.timeline-wrap').innerHTML = '<div class="list-placeholder">No history found.</div>';
      return;
    }
    document.querySelector('.timeline-wrap').innerHTML = `
      <table class="data-table" style="margin-top:8px">
        <thead><tr><th>Time</th><th>IP</th><th>MAC</th><th>Hostname</th></tr></thead>
        <tbody>${rows.map(r => `<tr>
          <td style="font-size:12px;color:var(--text-sec)">${fmtTime(r.ts)}</td>
          <td class="mono">${esc(r.ip)}</td>
          <td class="mono" style="font-size:11px">${esc(r.mac)}</td>
          <td>${r.hostname ? esc(r.hostname) : '<span class="text-muted">—</span>'}</td>
        </tr>`).join('')}</tbody>
      </table>`;
  } catch(e) {
    document.querySelector('.timeline-wrap').innerHTML = `<div class="list-placeholder">Error loading timeline.</div>`;
  }
}

window.showTimeline = showTimeline;

function gotoPortScan(ip) {
  document.getElementById('ports-target').value = ip;
  navigateTo('tools');
  switchTool('ports');
}

function gotoTrace(ip) {
  document.getElementById('trace-target').value = ip;
  navigateTo('tools');
  switchTool('trace');
}

window.gotoPortScan = gotoPortScan;
window.gotoTrace    = gotoTrace;

// ── Scan Panel ───────────────────────────────────────────
function updateScanCmdPreview() {
  const el = document.getElementById('scan-cmd-preview');
  if (!el) return;
  const cidr    = (document.getElementById('scan-cidr')?.value || '').trim();
  const timeout = parseInt(document.getElementById('scan-timeout')?.value) || 3;
  const resolve = Boolean(document.getElementById('scan-resolve')?.checked);
  const vendor  = Boolean(document.getElementById('scan-vendor')?.checked);

  let cmd = `$ specter scan --timeout ${timeout}`;
  if (cidr) cmd += ` --cidr ${cidr}`;
  if (!resolve) cmd += ' --no-resolve';
  if (vendor) cmd += ' --online-vendor';
  el.textContent = cmd;
}

['scan-cidr', 'scan-timeout', 'scan-resolve', 'scan-vendor'].forEach(id => {
  const el = document.getElementById(id);
  if (el) {
    el.addEventListener('input', updateScanCmdPreview);
    el.addEventListener('change', updateScanCmdPreview);
  }
});
updateScanCmdPreview();

async function startScan() {
  if (state.scanRunning) return;
  state.scanRunning = true;

  const btn       = document.getElementById('scan-btn');
  const wrap      = document.getElementById('radar-wrap');
  const lbl       = document.getElementById('scan-btn-label');
  const pill      = document.getElementById('scan-status-pill');
  const coreLbl   = document.getElementById('radar-core-label');
  const coreSub   = document.getElementById('radar-core-sub');
  const startedAt = performance.now();

  btn.disabled = true;
  btn.classList.add('scanning');
  wrap.classList.add('scanning');
  lbl.textContent = 'SWEEPING SUBNET…';
  if (pill)    { pill.textContent = 'SWEEPING…'; pill.className = 'pill pill--cyan'; }
  if (coreLbl) coreLbl.textContent = 'ACTIVE';
  if (coreSub) coreSub.textContent = 'TX ARP';

  const body = {
    cidr:          document.getElementById('scan-cidr').value.trim() || null,
    timeout:       parseInt(document.getElementById('scan-timeout').value) || 3,
    resolve_names: document.getElementById('scan-resolve').checked,
    online_vendor: document.getElementById('scan-vendor').checked,
  };

  try {
    const r = await api.post('/api/scan', body);
    const secs = ((performance.now() - startedAt) / 1000).toFixed(1);
    if (r.ok) {
      state.scanResults = r.data;
      renderScanResults(r.data);
      toast(`Scan complete — ${r.data.length} device(s) found`, 'success');
      if (pill)    { pill.textContent = `${r.data.length} HOSTS · ${secs}s`; pill.className = 'pill pill--emerald'; }
      if (coreLbl) coreLbl.textContent = `${r.data.length} UP`;
      if (coreSub) coreSub.textContent = `${secs}s`;
      loadDashboard();
    } else {
      toast(r.error || 'Scan failed', 'error');
      if (pill)    { pill.textContent = 'FAILED'; pill.className = 'pill pill--red'; }
      if (coreLbl) coreLbl.textContent = 'ERROR';
      if (coreSub) coreSub.textContent = 'ARP L2';
    }
  } catch(e) {
    toast(`Scan error: ${e.message}`, 'error');
    if (pill)    { pill.textContent = 'ERROR'; pill.className = 'pill pill--red'; }
    if (coreLbl) coreLbl.textContent = 'ERROR';
  } finally {
    state.scanRunning = false;
    btn.disabled = false;
    btn.classList.remove('scanning');
    wrap.classList.remove('scanning');
    lbl.textContent = 'EXECUTE ARP SWEEP';
  }
}

function renderScanResults(devices) {
  const wrap  = document.getElementById('scan-results-wrap');
  const tbody = document.getElementById('scan-tbody');
  const pill  = document.getElementById('scan-count-pill');

  if (!devices.length) {
    wrap.style.display = 'none';
    toast('No devices responded. Check subnet or try again.', 'warn');
    return;
  }

  pill.textContent = `${devices.length} device${devices.length !== 1 ? 's' : ''}`;
  wrap.style.display = 'block';

  tbody.innerHTML = '';
  devices.forEach((d, i) => {
    const tr = document.createElement('tr');
    tr.style.animationDelay = `${i * 40}ms`;
    tr.style.animation = 'panel-in 0.2s ease both';
    const icon = deviceTypeIcon(d);
    const typePill = (d.device_type && d.device_type !== 'unknown')
      ? `<span class="pill" style="font-size:10px;background:rgba(255,255,255,0.06);color:var(--text-sec);border:1px solid rgba(255,255,255,0.1);margin-left:4px">${esc(DEVICE_TYPE_LABELS[d.device_type] || d.device_type)}</span>`
      : '';
    let nameHtml = '';
    if (d.hostname) {
      nameHtml = '<span style="font-weight:500">' + esc(d.hostname) + '</span>';
      if (d.custom_name) {
        nameHtml += '<span class="pill" style="font-size:9px;background:rgba(0,212,255,0.12);color:#00d4ff;border:1px solid rgba(0,212,255,0.25);margin-left:4px" title="Saved custom alias">SAVED</span>';
      }
    } else if (d.suggested_name) {
      nameHtml = '<span class="text-muted" style="margin-right:2px">—</span>' +
        '<button class="suggest-chip" title="Click to name this device" onclick="renameDevice(\'' + esc(d.mac) + '\',\'' + esc(d.suggested_name) + '\')">' +
        '💡 ' + esc(d.suggested_name) + '</button>';
    } else {
      nameHtml = '<span class="text-muted">—</span>';
    }

    tr.innerHTML = `
      <td class="mono">${esc(d.ip)}${d.is_gateway ? ' <span class="pill pill--purple" style="font-size:10px">GW</span>' : ''}</td>
      <td class="mono">${esc(d.mac)}</td>
      <td>
        <div style="display:flex;align-items:center;gap:6px">
          <span style="font-size:15px">${icon}</span> ${nameHtml}${typePill}
          <button class="btn-icon" style="font-size:12px;margin-bottom:0" title="Rename" onclick="renameDevice('${esc(d.mac)}','${esc(d.hostname || d.suggested_name || '')}')">✏️</button>
        </div>
      </td>
      <td>${d.vendor   ? esc(d.vendor)   : '<span class="text-muted">—</span>'}</td>
      <td>
        <div class="row-actions">
          <button class="btn-icon" title="Block" onclick="deviceBlock('${esc(d.ip)}','${esc(d.mac)}')">🔒</button>
          <button class="btn-icon" title="Port scan" onclick="gotoPortScan('${esc(d.ip)}')">🔍</button>
          <button class="btn-icon" title="Traceroute" onclick="gotoTrace('${esc(d.ip)}')">🌐</button>
        </div>
      </td>`;
    tbody.appendChild(tr);
  });
}

// ── Monitor Panel ─────────────────────────────────────────
async function initMonitorPanel() {
  try {
    const r = await api.get('/api/monitor/status');
    if (r.ok) {
      state.monitorRunning = r.data.running;
      updateMonitorUI();
    }
  } catch { /* server might not be running */ }
}

function updateMonitorUI() {
  const orb   = document.getElementById('monitor-orb');
  const text  = document.getElementById('monitor-state-text');
  const start = document.getElementById('mon-start-btn');
  const stop  = document.getElementById('mon-stop-btn');
  const badge = document.getElementById('nav-monitor-badge');

  if (state.monitorRunning) {
    orb.className   = 'monitor-orb running';
    text.textContent = 'Monitoring…';
    start.disabled  = true;
    stop.disabled   = false;
    if (badge) badge.style.display = 'inline';
  } else {
    orb.className   = 'monitor-orb stopped';
    text.textContent = 'Stopped';
    start.disabled  = false;
    stop.disabled   = true;
    if (badge) badge.style.display = 'none';
  }
}

function updateMonitorStats() {
  const s = state.monitorStats;
  const setEl = (id, val) => { const e = document.getElementById(id); if (e) e.textContent = val; };
  setEl('mon-stat-joined', s.joined);
  setEl('mon-stat-left',   s.left);
  setEl('mon-stat-new',    s.new);
  setEl('mon-stat-online', s.online || '—');
}

async function startMonitor() {
  const body = {
    interval:      parseInt(document.getElementById('mon-interval').value) || 30,
    cidr:          document.getElementById('mon-cidr').value.trim() || null,
    resolve_names: document.getElementById('mon-resolve').checked,
  };
  setLoading('mon-start-btn', true);
  const r = await api.post('/api/monitor/start', body);
  setLoading('mon-start-btn', false);
  if (r.ok) {
    state.monitorRunning = true;
    updateMonitorUI();
    toast(`Monitor started (every ${body.interval}s)`, 'success');
    // Reset stats
    state.monitorStats = { joined:0, left:0, new:0, online:0 };
    updateMonitorStats();
  } else {
    toast(r.error || 'Could not start monitor', 'error');
  }
}

async function stopMonitor() {
  const r = await api.post('/api/monitor/stop');
  if (r.ok) { state.monitorRunning = false; updateMonitorUI(); toast('Monitor stopped', 'info'); }
  else toast(r.error || 'Could not stop monitor', 'error');
}

function appendLogEntry(type, main, detail, ts) {
  const log = document.getElementById('monitor-log');
  if (!log) return;

  // Remove empty placeholder
  const empty = log.querySelector('.log-empty');
  if (empty) empty.remove();

  const badgeMap = {
    joined:    ['badge-joined',  'JOINED'],
    left:      ['badge-left',    'LEFT'],
    new:       ['badge-new',     'NEW DEVICE'],
    heartbeat: ['badge-hb',      'HB'],
    error:     ['badge-error',   'ERROR'],
    info:      ['badge-info',    'INFO'],
  };

  const [badgeClass, badgeLabel] = badgeMap[type] || ['badge-info', type.toUpperCase()];

  const el = document.createElement('div');
  el.className = `log-entry ${type}`;
  el.innerHTML = `
    <div class="log-time">${fmtTs(ts)}</div>
    <div class="log-badge ${badgeClass}">${badgeLabel}</div>
    <div class="log-body">
      <div class="log-main">${esc(main)}</div>
      ${detail ? `<div class="log-detail">${esc(detail)}</div>` : ''}
    </div>`;

  log.insertBefore(el, log.firstChild);

  // Keep max 200 entries
  const entries = log.querySelectorAll('.log-entry');
  if (entries.length > 200) entries[entries.length - 1].remove();
}

function clearMonitorFeed() {
  const log = document.getElementById('monitor-log');
  if (log) {
    log.innerHTML = '<div class="log-empty">Feed cleared. New events will appear here.</div>';
    state.monitorStats = { joined:0, left:0, new:0, online:0 };
    updateMonitorStats();
  }
}

// ── Tools: Port Scanner ───────────────────────────────────
async function runPortScan() {
  const target  = document.getElementById('ports-target').value.trim();
  const range   = document.getElementById('ports-range').value.trim();
  const timeout = parseFloat(document.getElementById('ports-timeout').value) || 0.5;

  if (!target) { toast('Enter a target IP address', 'warn'); return; }
  if (state.portRunning) return;
  state.portRunning = true;

  const resultsEl = document.getElementById('ports-results');
  resultsEl.innerHTML = `<div class="card" style="text-align:center;padding:32px">
    <span class="spinner"></span> Scanning ports on ${esc(target)}…
    <div style="margin-top:12px;color:var(--text-sec);font-size:12px">This may take a few seconds.</div>
  </div>`;

  setLoading('ports-btn', true);
  try {
    const r = await api.post('/api/ports', { target, ports: range || null, timeout });
    if (!r.ok) { toast(r.error || 'Port scan failed', 'error'); resultsEl.innerHTML = ''; return; }

    const ports = r.data;
    if (!ports.length) {
      resultsEl.innerHTML = `<div class="card" style="text-align:center;padding:32px;color:var(--text-sec)">
        No open ports found in the scanned range on ${esc(target)}.
      </div>`;
      return;
    }

    toast(`Found ${ports.length} open port(s) on ${target}`, 'success');
    const localIp = state.status?.local_ip || '';
    const isSelfScan = Boolean(
      target === '127.0.0.1' || target.toLowerCase() === 'localhost' || (localIp && target === localIp)
    );
    const selfBanner = isSelfScan
      ? `<div class="port-self-banner">
           ⚠️ <strong>Self-scan detected (${esc(target)}):</strong> Scanning this device's own IP routes internally and bypasses inbound OS firewall rules (e.g. Windows Defender Firewall). Rescan from another device on the LAN to confirm ports are truly filtered or closed.
         </div>`
      : '';

    resultsEl.innerHTML = `
      <div class="card">
        <div class="card-header">
          <h2 class="card-title">Open Ports on ${esc(target)}</h2>
          <span class="pill pill--cyan">${ports.length} open · click any port for hardening guide</span>
        </div>
        <div class="port-grid" id="port-grid"></div>
        ${selfBanner}
        <div class="port-guide-box" id="port-guide-box"></div>
      </div>`;

    const grid = document.getElementById('port-grid');
    const riskRank = { critical: 0, high: 1, medium: 2, low: 3 };
    const riskPill = { critical: 'pill--red', high: 'pill--orange', medium: 'pill--yellow', low: 'pill--emerald' };

    const showPortGuide = (p, activeIdx) => {
      grid.querySelectorAll('.port-card').forEach((el, idx) =>
        el.classList.toggle('port-card--active', idx === activeIdx)
      );
      const box = document.getElementById('port-guide-box');
      if (!box) return;
      const risk = (p.risk || 'low').toLowerCase();
      const pillCls = riskPill[risk] || 'pill--muted';
      const stepsHtml = (p.steps || []).map(s => `<li>${esc(s)}</li>`).join('');
      box.innerHTML = `
        <div class="port-guide-head">
          <div class="port-guide-title">Port ${p.port} / TCP · ${esc(p.service || 'unknown').toUpperCase()}</div>
          <span class="pill ${pillCls}" style="font-size:10px;text-transform:uppercase">${esc(risk)} risk</span>
        </div>
        <div class="port-guide-purpose">${esc(p.purpose || '')}</div>
        ${p.note ? `<div class="port-guide-note">ℹ️ ${esc(p.note)}</div>` : ''}
        ${stepsHtml ? `<div class="port-guide-steps-title">🛡️ How to Close / Harden</div><ol class="port-guide-steps">${stepsHtml}</ol>` : ''}
      `;
    };

    let defaultIdx = 0;
    let bestRank = 99;
    ports.forEach((p, i) => {
      const r = riskRank[(p.risk || 'low').toLowerCase()] ?? 3;
      if (r < bestRank) { bestRank = r; defaultIdx = i; }

      const card = document.createElement('div');
      card.className = `port-card ${portRisk(p.port)}`;
      card.style.animationDelay = `${i * 30}ms`;
      card.title = 'Click for purpose & hardening steps';
      card.innerHTML = `<div class="port-num">${p.port}</div><div class="port-svc">${esc(p.service)}</div>`;
      card.addEventListener('click', () => showPortGuide(p, i));
      grid.appendChild(card);
    });

    showPortGuide(ports[defaultIdx], defaultIdx);

  } catch(e) {
    toast(`Error: ${e.message}`, 'error');
    resultsEl.innerHTML = '';
  } finally {
    state.portRunning = false;
    setLoading('ports-btn', false);
  }
}

// ── Tools: Traceroute ─────────────────────────────────────
async function runTraceroute() {
  const target  = document.getElementById('trace-target').value.trim();
  const maxHops = parseInt(document.getElementById('trace-maxhops').value) || 30;

  if (!target) { toast('Enter a target IP or hostname', 'warn'); return; }
  if (state.traceRunning) return;
  state.traceRunning = true;

  const resultsEl = document.getElementById('trace-results');
  resultsEl.innerHTML = `<div class="card" style="text-align:center;padding:32px">
    <span class="spinner"></span> Tracing route to ${esc(target)}…
    <div style="margin-top:12px;color:var(--text-sec);font-size:12px">This can take up to 30 seconds.</div>
  </div>`;

  setLoading('trace-btn', true);
  try {
    const r = await api.post('/api/traceroute', { target, max_hops: maxHops });
    if (!r.ok) { toast(r.error || 'Traceroute failed', 'error'); resultsEl.innerHTML = ''; return; }

    const hops = r.data;
    if (!hops.length) {
      resultsEl.innerHTML = `<div class="card" style="text-align:center;padding:32px;color:var(--text-sec)">
        No hops returned. The target may be unreachable.
      </div>`;
      return;
    }

    toast(`Trace complete — ${hops.length} hop(s) to ${target}`, 'success');
    resultsEl.innerHTML = `
      <div class="card">
        <div class="card-header">
          <h2 class="card-title">Route to ${esc(target)}</h2>
          <span class="pill pill--emerald">${hops.length} hop${hops.length !== 1 ? 's' : ''}</span>
        </div>
        <div class="trace-chain" id="trace-chain"></div>
      </div>`;

    const chain = document.getElementById('trace-chain');
    hops.forEach((h, i) => {
      const isStar = h.ip === '*';
      const wrapper = document.createElement('div');
      wrapper.innerHTML = `
        <div class="trace-hop" style="animation-delay:${i*60}ms">
          <div class="hop-line">
            <div class="hop-node ${isStar ? 'star' : 'active'}">${h.hop}</div>
            ${i < hops.length - 1 ? '<div class="hop-connector"></div>' : ''}
          </div>
          <div class="hop-info">
            <div class="hop-ip ${isStar ? 'star-text' : ''}">${esc(h.ip)}</div>
            ${h.rtt ? `<div class="hop-rtt">${esc(h.rtt)}</div>` : ''}
          </div>
        </div>`;
      chain.appendChild(wrapper.firstElementChild);
    });

  } catch(e) {
    toast(`Error: ${e.message}`, 'error');
    resultsEl.innerHTML = '';
  } finally {
    state.traceRunning = false;
    setLoading('trace-btn', false);
  }
}

// ── Heatmap Panel ─────────────────────────────────────────

let heatmapImg = null;
const heatmapData = [];   // { rx, ry, sig } — rx/ry are 0..1 ratios
const heatmapStrokes = [];
let hmMode = 'measure';
let isDrawing = false;
let lastDrawPt = null;
let mousedownPt = null;   // for click-vs-drag detection

function initHeatmap() {
  const container = document.getElementById('heatmap-container');
  const bgCanvas = document.getElementById('heatmap-bg-layer');
  const dataCanvas = document.getElementById('heatmap-data-layer');
  
  if (!bgCanvas || !dataCanvas) return;
  
  // Resize canvases to match container
  const rect = container.getBoundingClientRect();
  bgCanvas.width = rect.width;
  bgCanvas.height = rect.height;
  dataCanvas.width = rect.width;
  dataCanvas.height = rect.height;
  
  redrawHeatmapBg();
  redrawHeatmapData();
}

function redrawHeatmapBg() {
  const canvas = document.getElementById('heatmap-bg-layer');
  const ctx = canvas.getContext('2d');
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  
  if (heatmapImg) {
    // Draw image centered and scaled to fit
    const scale = Math.min(canvas.width / heatmapImg.width, canvas.height / heatmapImg.height);
    const w = heatmapImg.width * scale;
    const h = heatmapImg.height * scale;
    const x = (canvas.width - w) / 2;
    const y = (canvas.height - h) / 2;
    ctx.globalAlpha = 0.6; // slightly dim background map
    ctx.drawImage(heatmapImg, x, y, w, h);
    ctx.globalAlpha = 1.0;
  }

  // Draw user strokes
  if (heatmapStrokes.length > 0) {
    ctx.strokeStyle = '#3b82f6'; // Bright blue for walls
    ctx.lineWidth = 3;
    ctx.lineCap = 'round';
    ctx.beginPath();
    heatmapStrokes.forEach(s => {
      ctx.moveTo(s.x0, s.y0);
      ctx.lineTo(s.x1, s.y1);
    });
    ctx.stroke();
  }
}

function redrawHeatmapData() {
  const canvas = document.getElementById('heatmap-data-layer');
  const ctx = canvas.getContext('2d');
  ctx.clearRect(0, 0, canvas.width, canvas.height);
  
  const radius = 80;
  
  heatmapData.forEach(pt => {
    // Convert stored ratios back to absolute pixel positions
    const px = pt.rx * canvas.width;
    const py = pt.ry * canvas.height;

    let r = 0, g = 0, b = 0;
    if (pt.sig >= 80)      { r = 16;  g = 185; b = 129; }  // Emerald
    else if (pt.sig >= 50) { r = 245; g = 158; b = 11;  }  // Amber
    else                   { r = 239; g = 68;  b = 68;  }  // Red
    
    const grad = ctx.createRadialGradient(px, py, 0, px, py, radius);
    grad.addColorStop(0,   `rgba(${r}, ${g}, ${b}, 0.8)`);
    grad.addColorStop(0.5, `rgba(${r}, ${g}, ${b}, 0.3)`);
    grad.addColorStop(1,   `rgba(${r}, ${g}, ${b}, 0)`);
    
    ctx.beginPath();
    ctx.arc(px, py, radius, 0, Math.PI * 2);
    ctx.fillStyle = grad;
    ctx.fill();
    
    ctx.fillStyle = '#fff';
    ctx.font = 'bold 12px Inter';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(`${pt.sig}%`, px, py);
  });
}

document.getElementById('heatmap-upload')?.addEventListener('change', (e) => {
  const file = e.target.files[0];
  if (!file) return;
  const reader = new FileReader();
  reader.onload = (evt) => {
    const img = new Image();
    img.onload = () => {
      heatmapImg = img;
      document.getElementById('heatmap-instructions').style.display = 'none';
      initHeatmap();
    };
    img.src = evt.target.result;
  };
  reader.readAsDataURL(file);
});

document.getElementById('heatmap-clear-btn')?.addEventListener('click', () => {
  heatmapData.length = 0; 
  heatmapStrokes.length = 0;
  heatmapImg = null;
  redrawHeatmapBg();
  redrawHeatmapData();
  toast('Map cleared', 'info');
});

document.getElementById('heatmap-finalize-btn')?.addEventListener('click', () => {
  if (heatmapData.length === 0 && heatmapStrokes.length === 0 && !heatmapImg) {
    toast('Add some signal points or draw your floor plan first!', 'error');
    return;
  }

  const bgCanvas = document.getElementById('heatmap-bg-layer');
  const dataCanvas = document.getElementById('heatmap-data-layer');
  if (!bgCanvas || !dataCanvas) return;

  const mergeCanvas = document.createElement('canvas');
  mergeCanvas.width = bgCanvas.width;
  mergeCanvas.height = bgCanvas.height;
  const ctx = mergeCanvas.getContext('2d');

  ctx.fillStyle = '#0f172a';
  ctx.fillRect(0, 0, mergeCanvas.width, mergeCanvas.height);

  if (!heatmapImg) {
    ctx.strokeStyle = 'rgba(255,255,255,0.05)';
    ctx.lineWidth = 1;
    for (let x = 0; x < mergeCanvas.width; x += 40) {
      ctx.beginPath(); ctx.moveTo(x, 0); ctx.lineTo(x, mergeCanvas.height); ctx.stroke();
    }
    for (let y = 0; y < mergeCanvas.height; y += 40) {
      ctx.beginPath(); ctx.moveTo(0, y); ctx.lineTo(mergeCanvas.width, y); ctx.stroke();
    }
  }

  ctx.drawImage(bgCanvas, 0, 0);
  ctx.drawImage(dataCanvas, 0, 0);

  const dataURL = mergeCanvas.toDataURL('image/png');
  document.getElementById('heatmap-result-img').src = dataURL;
  document.getElementById('heatmap-download-link').href = dataURL;
  document.getElementById('heatmap-modal').style.display = 'flex';
});

// Mode Toggles
document.getElementById('hm-mode-measure')?.addEventListener('click', (e) => {
  hmMode = 'measure';
  e.target.classList.add('active');
  document.getElementById('hm-mode-draw').classList.remove('active');
});

document.getElementById('hm-mode-draw')?.addEventListener('click', (e) => {
  hmMode = 'draw';
  e.target.classList.add('active');
  document.getElementById('hm-mode-measure').classList.remove('active');
  document.getElementById('heatmap-instructions').style.display = 'none';
});

// Mouse handlers for Drawing & Measuring
const hmContainer = document.getElementById('heatmap-container');

hmContainer?.addEventListener('mousedown', (e) => {
  if (state.tab !== 'heatmap') return;
  document.getElementById('heatmap-instructions').style.display = 'none';

  const rect = hmContainer.getBoundingClientRect();
  const x = e.clientX - rect.left;
  const y = e.clientY - rect.top;

  if (hmMode === 'draw') {
    isDrawing = true;
    lastDrawPt = { x, y };
    return;
  }

  // Measure mode: record mousedown position to detect real click vs drag
  mousedownPt = { x, y };
});

hmContainer?.addEventListener('mouseup', async (e) => {
  if (state.tab !== 'heatmap' || hmMode !== 'measure') return;
  if (!mousedownPt) return;

  const rect = hmContainer.getBoundingClientRect();
  const x = e.clientX - rect.left;
  const y = e.clientY - rect.top;

  // Only register as a click if mouse didn't move more than 8px
  const dx = x - mousedownPt.x;
  const dy = y - mousedownPt.y;
  mousedownPt = null;
  if (Math.sqrt(dx * dx + dy * dy) > 8) return;

  const status = document.getElementById('heatmap-status');
  status.textContent = 'Measuring...';
  status.className = 'pill pill--amber';

  const canvas = document.getElementById('heatmap-data-layer');

  try {
    const res = await api.get('/api/wifi/signal');
    if (res.ok) {
      // Store as ratio so blobs survive canvas resize
      heatmapData.push({
        rx: x / canvas.width,
        ry: y / canvas.height,
        sig: res.data.signal
      });
      redrawHeatmapData();
      status.textContent = `${res.data.signal}% (${res.data.ssid})`;
      status.className = 'pill pill--cyan';
    } else {
      toast(res.error, 'error');
      status.textContent = 'Error';
      status.className = 'pill pill--red';
    }
  } catch (err) {
    toast('Failed to get Wi-Fi signal', 'error');
    status.textContent = 'Offline';
    status.className = 'pill pill--red';
  }
});

hmContainer?.addEventListener('mousemove', (e) => {
  if (!isDrawing || hmMode !== 'draw') return;
  const rect = hmContainer.getBoundingClientRect();
  const x = e.clientX - rect.left;
  const y = e.clientY - rect.top;

  heatmapStrokes.push({ x0: lastDrawPt.x, y0: lastDrawPt.y, x1: x, y1: y });
  lastDrawPt = { x, y };
  redrawHeatmapBg();
});

window.addEventListener('mouseup', () => {
  if (isDrawing) {
    isDrawing = false;
    lastDrawPt = null;
  }
});

// Handle window resize for heatmap
window.addEventListener('resize', () => {
  if (state.tab === 'heatmap') {
    initHeatmap();
  }
});

// ── Device Rename ─────────────────────────────────────────

window.renameDevice = async (mac, currentName) => {
  const newName = prompt(`Enter a custom name for device (${mac}):\n(Leave blank to reset to default)`, currentName || '');
  if (newName === null) return; // User clicked Cancel
  
  try {
    const res = await api.post('/api/rename', { mac, name: newName });
    if (res.ok) {
      toast('Device renamed successfully', 'info');
      const trimmed = newName.trim();
      if (state.devices) {
        state.devices.forEach(d => {
          if (d.mac.toLowerCase() === mac.toLowerCase()) {
            d.hostname = trimmed;
            d.custom_name = trimmed;
            if (trimmed) d.suggested_name = '';
          }
        });
        renderDeviceTable(state.devices);
      }
      if (state.scanResults) {
        state.scanResults.forEach(d => {
          if (d.mac.toLowerCase() === mac.toLowerCase()) {
            d.hostname = trimmed;
            d.custom_name = trimmed;
            if (trimmed) d.suggested_name = '';
          }
        });
        renderScanResults(state.scanResults);
      }
      if (state.tab === 'devices') loadDevices();
      if (state.tab === 'dashboard') loadDashboard();
    } else {
      toast(res.error || 'Failed to rename device', 'error');
    }
  } catch (err) {
    toast('Failed to rename device', 'error');
  }
};

// ── Tools sub-tabs ────────────────────────────────────────
function switchTool(which) {
  document.querySelectorAll('.tool-tab').forEach(t =>
    t.classList.toggle('active', t.dataset.tool === which)
  );
  document.querySelectorAll('.tool-panel').forEach(p => {
    p.classList.remove('active');
  });
  const panel = document.getElementById(`tool-${which}`);
  if (panel) panel.classList.add('active');
}

// ── Init ──────────────────────────────────────────────────
function init() {
  startClock();

  // Navigation
  document.getElementById('sidebar-nav').addEventListener('click', e => {
    const item = e.target.closest('.nav-item');
    if (item?.dataset.tab) navigateTo(item.dataset.tab);
  });

  // Dashboard refresh
  document.getElementById('dash-refresh-btn').addEventListener('click', loadDashboard);

  // Devices refresh, search & type filter
  document.getElementById('devices-refresh-btn').addEventListener('click', loadDevices);
  document.getElementById('device-search').addEventListener('input', () => renderDeviceTable(state.devices));
  document.getElementById('device-type-filter')?.addEventListener('change', e => {
    state.deviceTypeFilter = e.target.value;
    renderDeviceTable(state.devices);
  });

  // Scan button
  document.getElementById('scan-btn').addEventListener('click', startScan);

  // Monitor buttons
  document.getElementById('mon-start-btn').addEventListener('click', startMonitor);
  document.getElementById('mon-stop-btn').addEventListener('click', stopMonitor);
  document.getElementById('mon-clear-btn').addEventListener('click', clearMonitorFeed);

  // Tools buttons
  document.getElementById('ports-btn').addEventListener('click', runPortScan);
  document.getElementById('trace-btn').addEventListener('click', runTraceroute);

  // Tools tab switching
  document.querySelectorAll('.tool-tab').forEach(t =>
    t.addEventListener('click', () => switchTool(t.dataset.tool))
  );

  // Enter key on tool inputs
  document.getElementById('ports-target').addEventListener('keydown', e => { if (e.key === 'Enter') runPortScan(); });
  document.getElementById('trace-target').addEventListener('keydown', e => { if (e.key === 'Enter') runTraceroute(); });

  // Modal close
  document.getElementById('modal-close-btn').addEventListener('click', closeModal);
  document.getElementById('modal-overlay').addEventListener('click', e => {
    if (e.target === document.getElementById('modal-overlay')) closeModal();
  });

  // Device table sorting
  setupDeviceSorting();

  // Start SSE connection
  setupSSE();

  // Load initial panel (force=true since state.tab defaults to 'dashboard')
  navigateTo('dashboard', true);

  // Periodic dashboard refresh (every 30s)
  setInterval(() => {
    if (state.tab === 'dashboard') loadDashboard();
  }, 30000);

  // Notification toggle button
  document.getElementById('notif-toggle-btn')?.addEventListener('click', toggleNotifications);

  // Schedule button
  document.getElementById('add-schedule-btn')?.addEventListener('click', openAddScheduleModal);

  // Topology refresh
  document.getElementById('topology-refresh-btn')?.addEventListener('click', drawTopology);
}

document.addEventListener('DOMContentLoaded', init);

// ══════════════════════════════════════════════════════════
// 🔔 Push Notifications
// ══════════════════════════════════════════════════════════

function toggleNotifications() {
  if (state.notificationsEnabled) {
    state.notificationsEnabled = false;
    document.getElementById('notif-toggle-btn').textContent = '🔔 Notify';
    document.getElementById('notif-toggle-btn').classList.remove('btn--primary');
    document.getElementById('notif-toggle-btn').classList.add('btn--ghost');
    toast('Desktop notifications disabled', 'info');
    return;
  }

  if (!('Notification' in window)) {
    toast('Your browser does not support notifications', 'error');
    return;
  }

  Notification.requestPermission().then(perm => {
    if (perm === 'granted') {
      state.notificationsEnabled = true;
      document.getElementById('notif-toggle-btn').textContent = '🔔 ON';
      document.getElementById('notif-toggle-btn').classList.remove('btn--ghost');
      document.getElementById('notif-toggle-btn').classList.add('btn--primary');
      toast('Desktop notifications enabled!', 'success');
    } else {
      toast('Notification permission denied', 'error');
    }
  });
}

function sendNotification(title, body, icon = '🛡️') {
  if (!state.notificationsEnabled || Notification.permission !== 'granted') return;
  try {
    new Notification(`Specter: ${title}`, { body, icon: '/favicon.ico' });
  } catch { /* ignore */ }
}

// ══════════════════════════════════════════════════════════
// ⏰ Scheduled Blocking
// ══════════════════════════════════════════════════════════

const DAY_NAMES = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];

async function loadSchedules() {
  const tbody = document.getElementById('schedules-tbody');
  const countPill = document.getElementById('sched-count-pill');
  if (!tbody) return;

  const res = await api.get('/api/schedules');
  if (!res.ok) { tbody.innerHTML = `<tr><td colspan="5" class="empty-row">Failed to load schedules.</td></tr>`; return; }

  const list = res.data || [];
  const activeCount = list.filter(s => s.enabled).length;
  if (countPill) {
    countPill.textContent = list.length ? `${activeCount} ACTIVE · ${list.length} TOTAL` : '0 RULES';
    countPill.className = activeCount > 0 ? 'pill pill--emerald' : 'pill pill--muted';
  }

  if (!list.length) {
    tbody.innerHTML = `<tr>
      <td colspan="5" class="empty-row">
        <div class="sched-empty">
          <div class="sched-empty-title">No scheduled rules configured</div>
          <div class="sched-empty-sub">Create a schedule to automatically block a device during bedtime, study hours, or maintenance windows.</div>
        </div>
      </td>
    </tr>`;
    return;
  }

  tbody.innerHTML = list.map(s => {
    const dayNums = JSON.parse(s.days || '[0,1,2,3,4,5,6]');
    const dayBadges = dayNums.map(d => `<span class="sched-day-badge">${DAY_NAMES[d].toUpperCase()}</span>`).join('');
    const isOvernight = s.start_time > s.end_time;
    const overnightTag = isOvernight ? '<span class="sched-overnight-tag">OVERNIGHT</span>' : '';

    return `<tr>
      <td>
        <div style="font-weight:600;color:var(--text)">${esc(s.label || s.mac)}</div>
        <div class="mono text-muted" style="font-size:11px;margin-top:2px">${esc(s.ip)} · ${esc(s.mac)}</div>
      </td>
      <td><div class="sched-days-wrap">${dayBadges}</div></td>
      <td>
        <div class="sched-window">
          <span>${esc(s.start_time)}</span>
          <span style="color:var(--muted)">→</span>
          <span>${esc(s.end_time)}</span>
          ${overnightTag}
        </div>
      </td>
      <td>
        <label class="tac-switch" style="padding:4px 8px; display:inline-flex; gap:8px;">
          <input type="checkbox" ${s.enabled ? 'checked' : ''} onchange="toggleSchedule(${s.id}, this.checked)" />
          <span class="tac-switch-track"><span class="tac-switch-thumb"></span></span>
          <span class="mono" style="font-size:10.5px;color:${s.enabled ? 'var(--emerald)' : 'var(--muted)'}">${s.enabled ? 'ACTIVE' : 'PAUSED'}</span>
        </label>
      </td>
      <td>
        <div class="row-actions">
          <button class="btn-icon" title="Delete schedule" onclick="deleteSchedule(${s.id})">🗑️</button>
        </div>
      </td>
    </tr>`;
  }).join('');
}

window.applySchedPreset = function(start, end, days, label) {
  const sEl = document.getElementById('sched-start');
  const eEl = document.getElementById('sched-end');
  const lEl = document.getElementById('sched-label');
  if (sEl) sEl.value = start;
  if (eEl) eEl.value = end;
  if (lEl && !lEl.value.trim()) lEl.value = label;
  document.querySelectorAll('.sched-day').forEach(cb => {
    cb.checked = days.includes(parseInt(cb.value));
  });
};

async function openAddScheduleModal() {
  if (!state.devices.length) {
    try {
      const r = await api.get('/api/hosts');
      if (r.ok) state.devices = r.data || [];
    } catch { /* ignore */ }
  }

  const deviceOptions = state.devices
    .filter(d => !d.is_gateway)
    .map(d => `<option value="${esc(d.mac)}|${esc(d.ip)}">${esc(d.hostname || d.vendor || d.ip)} (${esc(d.ip)})</option>`)
    .join('');

  openModal(`
    <div class="modal-title">NEW BLOCK SCHEDULE</div>
    <div class="modal-sub">Automatically enforce an ARP/NDP block window on a recurring schedule (overnight ranges supported).</div>

    <div class="sched-presets">
      <button type="button" class="sched-preset-btn" onclick="applySchedPreset('22:00','07:00',[0,1,2,3,4],'Weeknight Bedtime')">Weeknights 22:00→07:00</button>
      <button type="button" class="sched-preset-btn" onclick="applySchedPreset('23:00','06:00',[0,1,2,3,4,5,6],'Every Night')">Every Night 23:00→06:00</button>
      <button type="button" class="sched-preset-btn" onclick="applySchedPreset('09:00','17:00',[0,1,2,3,4],'Work Focus')">Work Hours 09:00→17:00</button>
    </div>

    <div class="form-field" style="margin-top:14px">
      <label class="field-label">TARGET DEVICE</label>
      <select class="field-input" id="sched-device">${deviceOptions || '<option value="">Run a scan first</option>'}</select>
    </div>
    <div class="form-field">
      <label class="field-label">RULE LABEL (OPTIONAL)</label>
      <input type="text" class="field-input" id="sched-label" placeholder="e.g. Kids' Bedtime" />
    </div>
    <div style="display:flex; gap:12px;">
      <div class="form-field" style="flex:1">
        <label class="field-label">BLOCK FROM</label>
        <input type="time" class="field-input mono" id="sched-start" value="22:00" />
      </div>
      <div class="form-field" style="flex:1">
        <label class="field-label">UNTIL</label>
        <input type="time" class="field-input mono" id="sched-end" value="07:00" />
      </div>
    </div>
    <div class="form-field">
      <label class="field-label">ACTIVE DAYS</label>
      <div class="day-chip-grid">
        ${DAY_NAMES.map((d, i) => `
          <label class="day-chip">
            <input type="checkbox" class="sched-day" value="${i}" checked />
            <span>${d.toUpperCase()}</span>
          </label>`).join('')}
      </div>
    </div>
    <div class="modal-actions">
      <button class="btn btn--ghost" onclick="closeModal()">Cancel</button>
      <button class="btn btn--primary" onclick="confirmAddSchedule()">Save Schedule</button>
    </div>`);
}

window.confirmAddSchedule = async function() {
  const sel = document.getElementById('sched-device').value;
  if (!sel) { toast('Select a device', 'error'); return; }
  const [mac, ip] = sel.split('|');
  const label = document.getElementById('sched-label').value.trim();
  const start = document.getElementById('sched-start').value;
  const end   = document.getElementById('sched-end').value;
  const days  = [...document.querySelectorAll('.sched-day:checked')].map(c => parseInt(c.value));

  if (!days.length) { toast('Select at least one day', 'error'); return; }

  closeModal();
  const res = await api.post('/api/schedules', { mac, ip, label, days, start_time: start, end_time: end });
  if (res.ok) {
    toast('Schedule saved!', 'success');
    loadSchedules();
  } else {
    toast(res.error || 'Failed to save schedule', 'error');
  }
};

window.deleteSchedule = async function(id) {
  const data = await api.del(`/api/schedules/${id}`);
  if (data.ok) { toast('Schedule deleted', 'info'); loadSchedules(); }
  else toast(data.error || 'Failed', 'error');
};

window.toggleSchedule = async function(id, enabled) {
  const data = await api.patch(`/api/schedules/${id}/toggle`, { enabled });
  if (data.ok) loadSchedules();
  else toast(data.error || 'Failed', 'error');
};

// ══════════════════════════════════════════════════════════
// 🗺️ Network Topology Map — Tactical Interactive Engine
// ══════════════════════════════════════════════════════════

let _topoAnimFrame = null;
let _topoNodes = [];
let _topoAllDevices = [];
let _topoBlockedMacs = new Set();
let _topoParticles = [];
let _topoHover = null;
let _topoSelected = null;
let _topoDragging = null;
let _topoDragMoved = false;
let _topoGateway = null;
let _topoGatewayNode = null;
let _topoCx = 0, _topoCy = 0, _topoW = 0, _topoH = 0;
let _topoTime = 0;
let _topoZoom = 1.0;
let _topoPanX = 0, _topoPanY = 0;
let _topoPanning = false;
let _topoPanStartX = 0, _topoPanStartY = 0;
let _topoLayout = 'radial';   // 'radial' | 'cluster'
let _topoFilter = 'all';      // 'all' | 'online' | 'unknown' | 'blocked'
let _topoSearchQuery = '';

function _topoNodeIcon(d) {
  if (d.icon && d.icon !== '❓') return d.icon;
  return _deviceIcon(d.vendor);
}

function _deviceIcon(vendor) {
  const v = (vendor || '').toLowerCase();
  if (v.includes('apple') || v.includes('iphone') || v.includes('ipad')) return '📱';
  if (v.includes('samsung') || v.includes('xiaomi') || v.includes('oneplus') || v.includes('oppo') || v.includes('vivo') || v.includes('huawei')) return '📱';
  if (v.includes('intel') || v.includes('dell') || v.includes('hp') || v.includes('lenovo') || v.includes('asus') || v.includes('acer')) return '💻';
  if (v.includes('tp-link') || v.includes('netgear') || v.includes('dlink') || v.includes('cisco') || v.includes('ubiquiti')) return '📡';
  if (v.includes('amazon') || v.includes('google') || v.includes('sonos') || v.includes('roku')) return '🔊';
  if (v.includes('camera') || v.includes('hikvision') || v.includes('ring')) return '📷';
  if (v.includes('printer') || v.includes('brother') || v.includes('canon') || v.includes('epson')) return '🖨️';
  return '🖥️';
}

function _screenToWorld(sx, sy) {
  return {
    x: (sx - _topoCx - _topoPanX) / _topoZoom + _topoCx,
    y: (sy - _topoCy - _topoPanY) / _topoZoom + _topoCy,
  };
}

function _spawnParticles(nodes) {
  _topoParticles = [];
  nodes.forEach(d => {
    if (d.isOffline) return; // only live/blocked nodes emit active packet trails
    const count = d.isBlocked ? 1 : 2;
    for (let i = 0; i < count; i++) {
      _topoParticles.push({
        node: d,
        t: Math.random(),
        speed: 0.0025 + Math.random() * 0.0035,
        size: 1.6 + Math.random() * 1.4,
        reverse: Math.random() > 0.5,
      });
    }
  });
}

function _computeTopoLayout(devices) {
  const nonGateways = devices.filter(d => d.ip !== _topoGateway);
  const filtered = nonGateways.filter(d => {
    const isBlocked = _topoBlockedMacs.has((d.mac || '').toLowerCase());
    if (_topoFilter === 'online')  return Boolean(d.online);
    if (_topoFilter === 'unknown') return Boolean(d.online) && !d.trusted;
    if (_topoFilter === 'blocked') return isBlocked;
    return true;
  });

  const maxR = Math.max(120, Math.min(_topoCx, _topoCy) - 72);

  if (_topoLayout === 'cluster') {
    const groups = { phone: [], pc: [], media: [], other: [] };
    filtered.forEach(d => {
      const t = (d.device_type || '').toLowerCase();
      if (t === 'phone' || t === 'tablet') groups.phone.push(d);
      else if (t === 'pc' || t === 'mac' || t === 'nas') groups.pc.push(d);
      else if (t === 'tv' || t === 'iot' || t === 'game_console') groups.media.push(d);
      else groups.other.push(d);
    });

    const sectors = [
      { key: 'phone', start: -Math.PI * 0.85, end: -Math.PI * 0.15 },
      { key: 'pc',    start: -Math.PI * 0.05, end:  Math.PI * 0.45 },
      { key: 'media', start:  Math.PI * 0.55, end:  Math.PI * 0.95 },
      { key: 'other', start:  Math.PI * 1.05, end:  Math.PI * 1.15 },
    ];
    const positioned = [];
    sectors.forEach(sec => {
      const list = groups[sec.key];
      const n = list.length;
      list.forEach((d, idx) => {
        const frac = n === 1 ? 0.5 : idx / (n - 1);
        const angle = sec.start + frac * (sec.end - sec.start);
        const r = maxR * (d.online ? 0.72 : 1.0);
        positioned.push({
          ...d,
          x: _topoCx + r * Math.cos(angle),
          y: _topoCy + r * Math.sin(angle),
          isBlocked: _topoBlockedMacs.has((d.mac || '').toLowerCase()),
          isOffline: !d.online,
        });
      });
    });
    return positioned;
  }

  // Radial dual-orbit: Online on inner ring, Offline on outer ring
  const onlineList  = filtered.filter(d => d.online);
  const offlineList = filtered.filter(d => !d.online);
  const positioned = [];

  const placeRing = (list, radius, phaseOffset) => {
    const total = list.length || 1;
    list.forEach((d, i) => {
      const angle = (i / total) * Math.PI * 2 - Math.PI / 2 + phaseOffset;
      positioned.push({
        ...d,
        x: _topoCx + radius * Math.cos(angle),
        y: _topoCy + radius * Math.sin(angle),
        isBlocked: _topoBlockedMacs.has((d.mac || '').toLowerCase()),
        isOffline: !d.online,
      });
    });
  };

  if (onlineList.length && offlineList.length) {
    placeRing(onlineList,  maxR * 0.62, 0);
    placeRing(offlineList, maxR * 1.02, Math.PI / Math.max(offlineList.length, 2));
  } else {
    placeRing(filtered, maxR * 0.82, 0);
  }
  return positioned;
}

function _nodeMatchesSearch(d) {
  if (!_topoSearchQuery) return true;
  const hay = `${d.hostname || ''} ${d.ip || ''} ${d.mac || ''} ${d.vendor || ''} ${d.device_type || ''}`.toLowerCase();
  return hay.includes(_topoSearchQuery);
}

function _drawHexGrid(ctx, w, h, time) {
  const size = 32;
  const dx = size * 1.732;
  const dy = size * 1.5;
  ctx.lineWidth = 0.45;
  for (let row = -1; row < h / dy + 1; row++) {
    for (let col = -1; col < w / dx + 1; col++) {
      const x = col * dx + (row % 2 ? dx / 2 : 0);
      const y = row * dy;
      const dist = Math.sqrt((x - w / 2) ** 2 + (y - h / 2) ** 2);
      const wave = Math.sin(dist * 0.008 - time * 0.8) * 0.5 + 0.5;
      const alpha = 0.015 + wave * 0.022;
      ctx.strokeStyle = `rgba(0, 229, 255, ${alpha})`;
      ctx.beginPath();
      for (let k = 0; k < 6; k++) {
        const angle = Math.PI / 3 * k - Math.PI / 6;
        const px = x + size * 0.6 * Math.cos(angle);
        const py = y + size * 0.6 * Math.sin(angle);
        if (k === 0) ctx.moveTo(px, py); else ctx.lineTo(px, py);
      }
      ctx.closePath();
      ctx.stroke();
    }
  }
}

function _drawConnection(ctx, cx, cy, node, time, dimmed) {
  const mx = (cx + node.x) / 2;
  const my = (cy + node.y) / 2;
  const sway = Math.sin(time * 1.1 + node.x * 0.01) * 10;
  const cpx = mx + sway;
  const cpy = my - sway * 0.4;
  const isUnknownOnline = !node.isOffline && !node.isBlocked && !node.trusted;
  const baseColor = node.isBlocked
    ? [239, 68, 68]
    : (node.isOffline ? [100, 116, 139] : (isUnknownOnline ? [245, 158, 11] : [0, 229, 255]));
  const peakAlpha = dimmed ? 0.06 : (node.isOffline ? 0.14 : 0.34);

  const grad = ctx.createLinearGradient(cx, cy, node.x, node.y);
  grad.addColorStop(0, `rgba(${baseColor.join(',')}, ${peakAlpha * 0.3})`);
  grad.addColorStop(0.5, `rgba(${baseColor.join(',')}, ${peakAlpha})`);
  grad.addColorStop(1, `rgba(${baseColor.join(',')}, ${peakAlpha * 0.4})`);

  ctx.beginPath();
  ctx.moveTo(cx, cy);
  ctx.quadraticCurveTo(cpx, cpy, node.x, node.y);
  ctx.strokeStyle = grad;
  ctx.lineWidth = (_topoSelected && _topoSelected.mac === node.mac) ? 2.4 : (node.isOffline ? 1 : 1.5);
  ctx.setLineDash((node.isBlocked || node.isOffline) ? [4, 6] : []);
  ctx.stroke();
  ctx.setLineDash([]);

  // Latency badge on link midpoint for online nodes
  if (!dimmed && !node.isOffline && node.latency_ms !== null && node.latency_ms !== undefined) {
    const ms = Number(node.latency_ms);
    const label = ms < 1 ? '<1ms' : `${Math.round(ms)}ms`;
    ctx.fillStyle = 'rgba(4, 7, 14, 0.8)';
    ctx.beginPath();
    ctx.roundRect(mx - 18, my - 8, 36, 15, 4);
    ctx.fill();
    ctx.fillStyle = ms >= 100 ? '#f87171' : (ms >= 40 ? '#fbbf24' : '#34d399');
    ctx.font = '9px "JetBrains Mono", monospace';
    ctx.textAlign = 'center';
    ctx.textBaseline = 'middle';
    ctx.fillText(label, mx, my);
  }
}

function _drawParticles(ctx, cx, cy, time) {
  _topoParticles.forEach(p => {
    p.t += p.reverse ? -p.speed : p.speed;
    if (p.t > 1) p.t = 0;
    if (p.t < 0) p.t = 1;
    const n = p.node;
    if (!_nodeMatchesSearch(n)) return;
    const mx = (cx + n.x) / 2, my = (cy + n.y) / 2;
    const sway = Math.sin(time * 1.1 + n.x * 0.01) * 10;
    const cpx = mx + sway, cpy = my - sway * 0.4;
    const t = p.t, mt = 1 - t;
    const x = mt * mt * cx + 2 * mt * t * cpx + t * t * n.x;
    const y = mt * mt * cy + 2 * mt * t * cpy + t * t * n.y;
    const isUnknownOnline = !n.isOffline && !n.isBlocked && !n.trusted;
    const col = n.isBlocked ? '239,68,68' : (isUnknownOnline ? '245,158,11' : '0,229,255');

    ctx.beginPath();
    ctx.arc(x, y, p.size * 3.2, 0, Math.PI * 2);
    ctx.fillStyle = `rgba(${col}, 0.22)`;
    ctx.fill();
    ctx.beginPath();
    ctx.arc(x, y, p.size, 0, Math.PI * 2);
    ctx.fillStyle = `rgba(${col}, 0.95)`;
    ctx.fill();
  });
}

function _drawDeviceNode(ctx, d, time, nodeR, isHovered, isSelected, dimmed) {
  ctx.save();
  if (dimmed) ctx.globalAlpha = 0.22;

  const scale = isHovered || isSelected ? 1.16 : 1;
  const r = nodeR * scale;
  const isUnknownOnline = !d.isOffline && !d.isBlocked && !d.trusted;
  const col = d.isBlocked
    ? [239, 68, 68]
    : (d.isOffline ? [100, 116, 139] : (isUnknownOnline ? [245, 158, 11] : [16, 185, 129]));

  // Selected target reticle
  if (isSelected) {
    ctx.save();
    ctx.translate(d.x, d.y);
    ctx.rotate(time * 0.9);
    ctx.beginPath();
    ctx.arc(0, 0, r + 9, 0, Math.PI * 2);
    ctx.setLineDash([7, 5]);
    ctx.strokeStyle = '#00e5ff';
    ctx.lineWidth = 1.8;
    ctx.stroke();
    ctx.setLineDash([]);
    ctx.restore();
  }

  // Pulse ring for online/unknown nodes
  if (!d.isOffline) {
    const pulse = (Math.sin(time * 2.4 + d.x * 0.04) + 1) / 2;
    ctx.beginPath();
    ctx.arc(d.x, d.y, r + 6 + pulse * 8, 0, Math.PI * 2);
    ctx.strokeStyle = `rgba(${col.join(',')}, ${0.08 + pulse * 0.16})`;
    ctx.lineWidth = 1;
    ctx.stroke();
  }

  // Node disc
  ctx.beginPath();
  ctx.arc(d.x, d.y, r, 0, Math.PI * 2);
  const bgGrad = ctx.createRadialGradient(d.x - r * 0.3, d.y - r * 0.3, 0, d.x, d.y, r);
  bgGrad.addColorStop(0, `rgba(${col.join(',')}, 0.28)`);
  bgGrad.addColorStop(1, 'rgba(9, 14, 26, 0.95)');
  ctx.fillStyle = bgGrad;
  ctx.fill();
  ctx.strokeStyle = `rgba(${col.join(',')}, ${isSelected ? 1 : 0.8})`;
  ctx.lineWidth = isSelected ? 2.4 : 1.8;
  ctx.stroke();

  // Icon
  ctx.font = `${Math.round(r * 0.78)}px sans-serif`;
  ctx.textAlign = 'center';
  ctx.textBaseline = 'middle';
  ctx.fillText(_topoNodeIcon(d), d.x, d.y);

  // Label
  const label = (d.hostname || d.vendor || d.ip).slice(0, 15);
  ctx.fillStyle = '#f1f5f9';
  ctx.font = `600 ${isHovered || isSelected ? 11.5 : 10}px Inter, sans-serif`;
  ctx.textBaseline = 'top';
  ctx.fillText(label, d.x, d.y + r + 6);

  // IP sub-label
  ctx.fillStyle = 'rgba(148, 163, 184, 0.75)';
  ctx.font = '9.5px "JetBrains Mono", monospace';
  ctx.fillText(d.ip, d.x, d.y + r + 20);

  // Corner status indicator (Blocked / Unknown)
  if (d.isBlocked || isUnknownOnline) {
    ctx.fillStyle = '#04070e';
    ctx.beginPath();
    ctx.arc(d.x + r * 0.72, d.y - r * 0.72, 7.5, 0, Math.PI * 2);
    ctx.fill();
    ctx.font = '9px sans-serif';
    ctx.textBaseline = 'middle';
    ctx.fillText(d.isBlocked ? '🔒' : '⚠️', d.x + r * 0.72, d.y - r * 0.72);
  }
  ctx.restore();
}

function _drawGateway(ctx, cx, cy, time, gateway, isSelected) {
  const nodeR = 32;
  for (let i = 0; i < 3; i++) {
    const phase = (time * 0.55 + i * 2.1) % 6.28;
    const ringR = nodeR + 10 + (phase / 6.28) * 48;
    const alpha = 0.25 * (1 - phase / 6.28);
    ctx.beginPath();
    ctx.arc(cx, cy, ringR, 0, Math.PI * 2);
    ctx.strokeStyle = `rgba(0, 229, 255, ${alpha})`;
    ctx.lineWidth = 1.2;
    ctx.stroke();
  }

  ctx.beginPath();
  ctx.arc(cx, cy, nodeR, 0, Math.PI * 2);
  const bgGrad = ctx.createRadialGradient(cx - 8, cy - 8, 0, cx, cy, nodeR);
  bgGrad.addColorStop(0, 'rgba(0, 229, 255, 0.28)');
  bgGrad.addColorStop(1, 'rgba(5, 8, 15, 0.96)');
  ctx.fillStyle = bgGrad;
  ctx.fill();

  ctx.save();
  ctx.translate(cx, cy);
  ctx.rotate(time * 0.35);
  ctx.beginPath();
  ctx.arc(0, 0, nodeR, 0, Math.PI * 2);
  ctx.setLineDash([6, 4]);
  ctx.strokeStyle = isSelected ? '#ffffff' : '#00e5ff';
  ctx.lineWidth = isSelected ? 2.5 : 2;
  ctx.stroke();
  ctx.setLineDash([]);
  ctx.restore();

  ctx.font = '22px sans-serif';
  ctx.textAlign = 'center';
  ctx.textBaseline = 'middle';
  ctx.fillText('🌐', cx, cy);

  ctx.fillStyle = '#00e5ff';
  ctx.font = '700 10.5px "JetBrains Mono", monospace';
  ctx.textBaseline = 'top';
  ctx.fillText('GATEWAY', cx, cy + nodeR + 8);
  ctx.fillStyle = 'rgba(148, 163, 184, 0.75)';
  ctx.font = '9.5px "JetBrains Mono", monospace';
  ctx.fillText(gateway || '', cx, cy + nodeR + 22);
}

function _renderTopoFrame() {
  const canvas = document.getElementById('topology-canvas');
  if (!canvas || state.tab !== 'topology') { _topoAnimFrame = null; return; }
  const ctx = canvas.getContext('2d');
  _topoTime += 0.016;
  ctx.clearRect(0, 0, _topoW, _topoH);

  // Screen-space hex grid
  _drawHexGrid(ctx, _topoW, _topoH, _topoTime);

  // World-space transform (zoom + pan)
  ctx.save();
  ctx.translate(_topoCx + _topoPanX, _topoCy + _topoPanY);
  ctx.scale(_topoZoom, _topoZoom);
  ctx.translate(-_topoCx, -_topoCy);

  // Concentric tactical orbit guides
  const maxR = Math.max(120, Math.min(_topoCx, _topoCy) - 72);
  [0.62, 1.02].forEach(frac => {
    ctx.beginPath();
    ctx.arc(_topoCx, _topoCy, maxR * frac, 0, Math.PI * 2);
    ctx.strokeStyle = 'rgba(0, 229, 255, 0.06)';
    ctx.lineWidth = 1;
    ctx.setLineDash([3, 7]);
    ctx.stroke();
    ctx.setLineDash([]);
  });

  // Connections
  _topoNodes.forEach(d => _drawConnection(ctx, _topoCx, _topoCy, d, _topoTime, !_nodeMatchesSearch(d)));

  // Active packet particles
  _drawParticles(ctx, _topoCx, _topoCy, _topoTime);

  // Device nodes
  const nodeR = 23;
  _topoNodes.forEach(d => {
    const isHov = Boolean(_topoHover && _topoHover.mac === d.mac);
    const isSel = Boolean(_topoSelected && _topoSelected.mac === d.mac);
    _drawDeviceNode(ctx, d, _topoTime, nodeR, isHov, isSel, !_nodeMatchesSearch(d));
  });

  // Gateway center
  const gwSel = Boolean(_topoSelected && _topoSelected.is_gateway);
  _drawGateway(ctx, _topoCx, _topoCy, _topoTime, _topoGateway, gwSel);

  ctx.restore();

  _topoAnimFrame = requestAnimationFrame(_renderTopoFrame);
}

function openTopoInspector(d) {
  _topoSelected = d;
  const drawer = document.getElementById('topo-inspector');
  const body   = document.getElementById('topo-insp-body');
  if (!drawer || !body) return;

  const isGw = Boolean(d.is_gateway);
  const statusBadge = isGw
    ? '<span class="pill pill--cyan" style="font-size:10px">GATEWAY</span>'
    : (d.isBlocked
        ? '<span class="pill pill--red" style="font-size:10px">BLOCKED</span>'
        : (d.isOffline
            ? '<span class="pill pill--muted" style="font-size:10px">OFFLINE</span>'
            : '<span class="pill pill--emerald" style="font-size:10px">ONLINE</span>'));

  const latStr = (d.latency_ms !== null && d.latency_ms !== undefined)
    ? `${Number(d.latency_ms) < 1 ? '<1' : Number(d.latency_ms).toFixed(1)} ms`
    : '—';

  const blockAction = isGw
    ? ''
    : (d.isBlocked
        ? `<button class="finding-action-btn" onclick="deviceUnblock('${esc(d.ip)}','${esc(d.mac)}').then(drawTopology)">🔓 Unblock</button>`
        : `<button class="finding-action-btn finding-action-btn--danger" onclick="deviceBlock('${esc(d.ip)}','${esc(d.mac)}')">🔒 Block</button>`);

  const trustAction = isGw
    ? ''
    : `<button class="finding-action-btn" onclick="toggleTrust('${esc(d.mac)}','${esc(d.ip)}',${!d.trusted}).then(drawTopology)">${d.trusted ? '⚠️ Untrust' : '🛡️ Trust'}</button>`;

  const wakeAction = isGw
    ? ''
    : `<button class="finding-action-btn" onclick="wakeDevice('${esc(d.mac)}','${esc(d.ip)}','${esc(d.hostname || d.ip)}')">⚡ Wake</button>`;

  body.innerHTML = `
    <div class="topo-insp-name">
      <span style="font-size:20px">${isGw ? '🌐' : _topoNodeIcon(d)}</span>
      <span>${esc(d.hostname || (isGw ? 'Router / Gateway' : d.ip))}</span>
    </div>
    <div style="display:flex;gap:6px;flex-wrap:wrap;margin-bottom:12px">
      ${statusBadge}
      ${!isGw ? (d.trusted ? '<span class="pill pill--emerald" style="font-size:10px">🛡️ TRUSTED</span>' : '<span class="pill pill--yellow" style="font-size:10px">⚠️ UNKNOWN</span>') : ''}
      ${d.os_hint ? `<span class="pill pill--muted" style="font-size:10px">${esc(d.os_hint)}</span>` : ''}
    </div>
    <div class="topo-insp-kv">
      <span class="topo-insp-k">IP</span><span class="topo-insp-v">${esc(d.ip)}</span>
      <span class="topo-insp-k">MAC</span><span class="topo-insp-v">${esc(d.mac || '—')}</span>
      <span class="topo-insp-k">VENDOR</span><span class="topo-insp-v">${esc(d.vendor || 'Unknown')}</span>
      <span class="topo-insp-k">RTT</span><span class="topo-insp-v">${esc(latStr)}</span>
      <span class="topo-insp-k">TYPE</span><span class="topo-insp-v">${esc(d.device_type || 'unknown')}</span>
    </div>
    <div class="topo-insp-actions">
      <button class="finding-action-btn" onclick="gotoPortScan('${esc(d.ip)}')">🔍 Port Scan</button>
      <button class="finding-action-btn" onclick="gotoTrace('${esc(d.ip)}')">🌐 Trace</button>
      ${blockAction}
      ${trustAction}
      ${wakeAction}
      <button class="finding-action-btn" onclick="showTimeline('${esc(d.ip)}','${esc(d.mac || '')}')">📋 Timeline</button>
    </div>
  `;
  drawer.classList.add('open');
}

window.closeTopoInspector = function() {
  _topoSelected = null;
  document.getElementById('topo-inspector')?.classList.remove('open');
};

function _rebuildTopoNodes() {
  _topoNodes = _computeTopoLayout(_topoAllDevices);
  _spawnParticles(_topoNodes);
  const pill = document.getElementById('topo-stats-pill');
  if (pill) {
    const on = _topoNodes.filter(n => !n.isOffline).length;
    pill.textContent = `${on} ONLINE · ${_topoNodes.length} SHOWN`;
  }
}

window.setTopoLayout = function(mode) {
  _topoLayout = mode;
  document.querySelectorAll('#topo-layout-seg .topo-seg-btn').forEach(b =>
    b.classList.toggle('active', b.dataset.layout === mode)
  );
  _rebuildTopoNodes();
};

window.setTopoFilter = function(filter) {
  _topoFilter = filter;
  document.querySelectorAll('#topo-filter-seg .topo-seg-btn').forEach(b =>
    b.classList.toggle('active', b.dataset.filter === filter)
  );
  _rebuildTopoNodes();
};

window.zoomTopology = function(factor) {
  _topoZoom = Math.max(0.5, Math.min(2.2, _topoZoom * factor));
  const r = document.getElementById('topo-zoom-readout');
  if (r) r.textContent = `${Math.round(_topoZoom * 100)}%`;
};

window.resetTopologyView = function() {
  _topoZoom = 1.0;
  _topoPanX = 0;
  _topoPanY = 0;
  const r = document.getElementById('topo-zoom-readout');
  if (r) r.textContent = '100%';
  _rebuildTopoNodes();
};

window.exportTopologyPng = function() {
  const canvas = document.getElementById('topology-canvas');
  if (!canvas) return;
  const a = document.createElement('a');
  a.href = canvas.toDataURL('image/png');
  a.download = `specter-topology-${new Date().toISOString().slice(0, 10)}.png`;
  a.click();
  toast('Topology snapshot saved as PNG', 'success');
};

async function drawTopology() {
  if (_topoAnimFrame) { cancelAnimationFrame(_topoAnimFrame); _topoAnimFrame = null; }
  const canvas = document.getElementById('topology-canvas');
  if (!canvas) return;

  _topoW = canvas.offsetWidth || 800;
  _topoH = canvas.offsetHeight || 500;
  canvas.width  = _topoW;
  canvas.height = _topoH;
  _topoCx = _topoW / 2;
  _topoCy = _topoH / 2;

  const [hostsRes, blocksRes] = await Promise.all([
    api.get('/api/hosts'),
    api.get('/api/blocks'),
  ]);
  if (!hostsRes.ok) { toast('Failed to load devices for topology', 'error'); return; }

  _topoAllDevices  = hostsRes.data || [];
  _topoBlockedMacs = new Set((blocksRes.data || []).map(b => (b.target_mac || b.mac || '').toLowerCase()));
  _topoGateway     = state.status?.gateway || (_topoAllDevices.find(d => d.is_gateway)?.ip) || '';
  _topoGatewayNode = _topoAllDevices.find(d => d.ip === _topoGateway) || {
    ip: _topoGateway, mac: '', hostname: 'Router / Gateway', vendor: 'Gateway',
    is_gateway: true, online: true, trusted: true, device_type: 'router',
  };

  _rebuildTopoNodes();
  _topoTime = 0;
  _topoHover = null;
  _renderTopoFrame();
}

// Search highlight listener
document.getElementById('topo-search')?.addEventListener('input', e => {
  _topoSearchQuery = (e.target.value || '').trim().toLowerCase();
});

// Interactive mouse handlers: drag nodes, pan canvas, zoom wheel, click inspector
const _topoCanvasEl = document.getElementById('topology-canvas');

_topoCanvasEl?.addEventListener('mousedown', e => {
  const rect = _topoCanvasEl.getBoundingClientRect();
  const pt = _screenToWorld(e.clientX - rect.left, e.clientY - rect.top);
  _topoDragMoved = false;

  for (const d of _topoNodes) {
    if (Math.hypot(pt.x - d.x, pt.y - d.y) <= 28) {
      _topoDragging = d;
      _topoCanvasEl.style.cursor = 'grabbing';
      return;
    }
  }
  _topoPanning = true;
  _topoPanStartX = e.clientX - _topoPanX;
  _topoPanStartY = e.clientY - _topoPanY;
  _topoCanvasEl.style.cursor = 'grabbing';
});

window.addEventListener('mousemove', e => {
  if (!_topoCanvasEl || state.tab !== 'topology') return;
  const rect = _topoCanvasEl.getBoundingClientRect();
  const sx = e.clientX - rect.left, sy = e.clientY - rect.top;

  if (_topoDragging) {
    const pt = _screenToWorld(sx, sy);
    _topoDragging.x = pt.x;
    _topoDragging.y = pt.y;
    _topoDragMoved = true;
    return;
  }
  if (_topoPanning) {
    _topoPanX = e.clientX - _topoPanStartX;
    _topoPanY = e.clientY - _topoPanStartY;
    _topoDragMoved = true;
    return;
  }

  if (sx < 0 || sy < 0 || sx > rect.width || sy > rect.height) return;
  const pt = _screenToWorld(sx, sy);
  let found = null;
  for (const d of _topoNodes) {
    if (Math.hypot(pt.x - d.x, pt.y - d.y) <= 28) { found = d; break; }
  }
  _topoHover = found;
  const overGw = Math.hypot(pt.x - _topoCx, pt.y - _topoCy) <= 36;
  _topoCanvasEl.style.cursor = (found || overGw) ? 'pointer' : 'grab';
});

window.addEventListener('mouseup', () => {
  if (_topoDragging || _topoPanning) {
    _topoDragging = null;
    _topoPanning = false;
    if (_topoCanvasEl) _topoCanvasEl.style.cursor = 'grab';
  }
});

_topoCanvasEl?.addEventListener('wheel', e => {
  e.preventDefault();
  window.zoomTopology(e.deltaY < 0 ? 1.1 : 0.9);
}, { passive: false });

_topoCanvasEl?.addEventListener('click', e => {
  if (_topoDragMoved) return;
  const rect = _topoCanvasEl.getBoundingClientRect();
  const pt = _screenToWorld(e.clientX - rect.left, e.clientY - rect.top);

  if (Math.hypot(pt.x - _topoCx, pt.y - _topoCy) <= 36 && _topoGatewayNode) {
    openTopoInspector({ ..._topoGatewayNode, is_gateway: true });
    return;
  }
  for (const d of _topoNodes) {
    if (Math.hypot(pt.x - d.x, pt.y - d.y) <= 28) {
      openTopoInspector(d);
      return;
    }
  }
  window.closeTopoInspector();
});

// ── Security Audit Panel Logic ────────────────────────────
async function loadAuditHistory() {
  try {
    const r = await api.get('/api/audit/history?limit=20');
    if (r.ok && Array.isArray(r.data)) {
      state.auditHistory = r.data;
      drawAuditTrendChart(r.data);
    }
  } catch { /* ignore */ }
}

function drawAuditTrendChart(historyDesc) {
  const canvas = document.getElementById('audit-trend-canvas');
  const deltaEl = document.getElementById('audit-trend-delta');
  if (!canvas) return;

  // API returns newest-first; reverse to chronological (oldest -> newest)
  const pts = [...(historyDesc || [])].reverse();

  if (deltaEl) {
    if (pts.length === 0) {
      deltaEl.textContent = 'No history yet';
      deltaEl.className = 'pill pill--muted';
    } else if (pts.length === 1) {
      deltaEl.textContent = `1 audit recorded · Score ${pts[0].score}/100`;
      deltaEl.className = 'pill pill--muted';
    } else {
      const prev = pts[pts.length - 2].score;
      const curr = pts[pts.length - 1].score;
      const diff = curr - prev;
      const sign = diff > 0 ? '+' : '';
      deltaEl.textContent = `${pts.length} audits · ${sign}${diff} pts vs previous`;
      deltaEl.className = diff > 0 ? 'pill pill--emerald' : (diff < 0 ? 'pill pill--red' : 'pill pill--muted');
    }
  }

  const ctx = canvas.getContext('2d');
  const dpr = window.devicePixelRatio || 1;
  const rect = canvas.getBoundingClientRect();
  if (!rect.width || !rect.height) return;

  canvas.width  = Math.round(rect.width * dpr);
  canvas.height = Math.round(rect.height * dpr);
  ctx.scale(dpr, dpr);

  const w = rect.width;
  const h = rect.height;
  const padL = 38, padR = 16, padT = 14, padB = 22;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;

  ctx.clearRect(0, 0, w, h);

  // Horizontal grid lines at 0, 50, 100
  ctx.strokeStyle = 'rgba(255,255,255,0.06)';
  ctx.fillStyle   = 'rgba(148,163,184,0.7)';
  ctx.font        = '10px "JetBrains Mono", monospace';
  ctx.textAlign   = 'right';
  ctx.textBaseline = 'middle';

  [0, 50, 100].forEach(val => {
    const y = padT + plotH * (1 - val / 100);
    ctx.beginPath();
    ctx.moveTo(padL, y);
    ctx.lineTo(w - padR, y);
    ctx.stroke();
    ctx.fillText(String(val), padL - 8, y);
  });

  if (pts.length === 0) {
    ctx.fillStyle = 'rgba(148,163,184,0.55)';
    ctx.textAlign = 'center';
    ctx.fillText('Run an audit to start tracking your network security score over time.', padL + plotW / 2, padT + plotH / 2);
    return;
  }

  const coords = pts.map((p, idx) => {
    const x = pts.length === 1
      ? padL + plotW / 2
      : padL + (idx / (pts.length - 1)) * plotW;
    const clamped = Math.max(0, Math.min(100, Number(p.score) || 0));
    const y = padT + plotH * (1 - clamped / 100);
    return { x, y, score: clamped, grade: p.grade || '', ts: p.timestamp };
  });

  if (coords.length >= 2) {
    ctx.beginPath();
    coords.forEach((c, i) => (i === 0 ? ctx.moveTo(c.x, c.y) : ctx.lineTo(c.x, c.y)));
    ctx.strokeStyle = '#00d4ff';
    ctx.lineWidth   = 2.2;
    ctx.stroke();

    // Gradient fill under sparkline
    const grad = ctx.createLinearGradient(0, padT, 0, padT + plotH);
    grad.addColorStop(0, 'rgba(0, 212, 255, 0.22)');
    grad.addColorStop(1, 'rgba(0, 212, 255, 0.0)');
    ctx.lineTo(coords[coords.length - 1].x, padT + plotH);
    ctx.lineTo(coords[0].x, padT + plotH);
    ctx.closePath();
    ctx.fillStyle = grad;
    ctx.fill();
  }

  // Draw data points + score labels on first & last
  coords.forEach((c, idx) => {
    const color = c.score >= 90 ? '#10b981' : (c.score >= 80 ? '#00d4ff' : (c.score >= 65 ? '#f59e0b' : '#ef4444'));
    ctx.beginPath();
    ctx.arc(c.x, c.y, 4, 0, Math.PI * 2);
    ctx.fillStyle = color;
    ctx.fill();
    ctx.strokeStyle = '#070b14';
    ctx.lineWidth = 1.5;
    ctx.stroke();

    if (idx === coords.length - 1 || coords.length <= 6) {
      ctx.fillStyle = 'rgba(226,232,240,0.85)';
      ctx.textAlign = 'center';
      ctx.fillText(String(c.score), c.x, Math.max(8, c.y - 11));
    }
  });
}

async function loadAuditPanel(force = false) {
  if (state.auditRunning) return;
  const listEl = document.getElementById('audit-findings-list');
  if (!state.auditReport || force) {
    if (listEl) listEl.innerHTML = '<div class="list-placeholder"><span class="spinner"></span> Auditing network vulnerabilities…</div>';
    try {
      const url = force ? '/api/audit?force=1' : '/api/audit';
      const r = await api.get(url);
      if (r.ok) {
        state.auditReport = r.data;
        renderAuditReport(r.data);
      } else {
        if (listEl) listEl.innerHTML = `<div class="list-placeholder error">${esc(r.error || 'Audit failed')}</div>`;
      }
    } catch (e) {
      if (listEl) listEl.innerHTML = `<div class="list-placeholder error">Failed to connect to audit engine.</div>`;
    }
  } else {
    renderAuditReport(state.auditReport);
  }
  loadAuditHistory();
}

async function triggerAudit() {
  if (state.auditRunning) return;
  state.auditRunning = true;
  const btn = document.getElementById('run-audit-btn');
  if (btn) {
    btn.disabled = true;
    btn.innerHTML = '<span class="spinner" style="margin-right:8px"></span> Auditing Network…';
  }
  toast('Running comprehensive security audit…', 'info', 3000);
  try {
    const r = await api.post('/api/audit');
    if (r.ok) {
      state.auditReport = r.data;
      renderAuditReport(r.data);
      loadAuditHistory();
      toast(`Audit complete: Security Score ${r.data.score}/100 (${r.data.grade})`, 'success');
      loadDashboard();
    } else {
      toast(r.error || 'Audit failed', 'error');
    }
  } catch (e) {
    toast(`Audit failed: ${e.message}`, 'error');
  } finally {
    state.auditRunning = false;
    if (btn) {
      btn.disabled = false;
      btn.innerHTML = '🛡️ Run Full Security Audit';
    }
  }
}

function renderAuditReport(report) {
  if (!report) return;

  const scoreNum = document.getElementById('audit-score-num');
  const scoreGrade = document.getElementById('audit-score-grade');
  const gauge = document.getElementById('audit-gauge');
  const statusEl = document.getElementById('audit-hero-status');
  const badgeEl = document.getElementById('audit-hero-badge');

  if (scoreNum) scoreNum.textContent = report.score;
  if (scoreGrade) scoreGrade.textContent = `GRADE ${report.grade}`;

  if (gauge) {
    gauge.className = 'audit-gauge';
    if (report.score >= 90) gauge.classList.add('gauge--emerald');
    else if (report.score >= 80) gauge.classList.add('gauge--cyan');
    else if (report.score >= 65) gauge.classList.add('gauge--amber');
    else gauge.classList.add('gauge--red');
  }

  if (statusEl) statusEl.textContent = `Network Health: ${report.status}`;
  if (badgeEl) {
    badgeEl.textContent = `${report.score}/100`;
    badgeEl.className = `pill ${report.score >= 80 ? 'pill--emerald' : (report.score >= 65 ? 'pill--yellow' : 'pill--red')}`;
  }

  const crit = document.getElementById('pill-crit-count');
  const high = document.getElementById('pill-high-count');
  const med = document.getElementById('pill-med-count');
  const low = document.getElementById('pill-low-count');
  const devs = document.getElementById('pill-devs-count');

  if (crit) crit.textContent = `${report.summary.critical} Critical`;
  if (high) high.textContent = `${report.summary.high} High`;
  if (med) med.textContent = `${report.summary.medium} Medium`;
  if (low) low.textContent = `${report.summary.low} Low`;
  if (devs) devs.textContent = `${report.devices_audited} Devices Audited`;

  const scVal = document.getElementById('sc-audit-val');
  if (scVal) scVal.textContent = `${report.score} / 100`;
  const scLbl = document.getElementById('sc-audit-lbl');
  if (scLbl) scLbl.textContent = `Grade ${report.grade} · ${report.status}`;
  const navBadge = document.getElementById('nav-audit-score');
  if (navBadge) {
    navBadge.textContent = `${report.score}`;
    navBadge.style.display = 'inline';
  }

  renderFindingsList();
}

function filterAuditFindings(filter) {
  state.auditFilter = filter;
  document.querySelectorAll('#audit-filter-pills .filter-btn').forEach(btn => {
    btn.classList.toggle('active', btn.dataset.filter === filter);
  });
  renderFindingsList();
}

function renderFindingsList() {
  const listEl = document.getElementById('audit-findings-list');
  if (!listEl) return;
  const report = state.auditReport;
  if (!report || !report.findings) {
    listEl.innerHTML = '<div class="list-placeholder">No audit data available.</div>';
    return;
  }

  let items = report.findings;
  if (state.auditFilter !== 'all') {
    items = items.filter(f => f.severity === state.auditFilter);
  }

  if (items.length === 0) {
    if (report.findings.length === 0) {
      listEl.innerHTML = `
        <div style="text-align:center; padding:36px 20px;">
          <div style="font-size:36px; margin-bottom:8px">🛡️</div>
          <div style="font-size:16px; font-weight:600; color:var(--emerald); margin-bottom:4px">No Security Vulnerabilities Detected!</div>
          <div style="font-size:13px; color:var(--text-sec)">All scanned devices have safe port profiles and no legacy plaintext protocols were found.</div>
        </div>`;
    } else {
      listEl.innerHTML = `<div class="list-placeholder">No ${esc(state.auditFilter)} findings.</div>`;
    }
    return;
  }

  const sevPillClass = {
    critical: 'pill--red',
    high: 'pill--orange',
    medium: 'pill--yellow',
    low: 'pill--blue',
  };

  const gatewayIp = state.status?.gateway || '';
  listEl.innerHTML = items.map(f => {
    const pClass = sevPillClass[f.severity] || 'pill--muted';
    const portBadge = f.port ? `<span class="pill pill--muted" style="font-size:10px">Port ${f.port}</span>` : '';
    const isGw = Boolean(gatewayIp && f.device_ip === gatewayIp);
    const blockBtn = isGw
      ? `<button class="finding-action-btn" disabled title="Cannot block your router/gateway">🔒 Router</button>`
      : `<button class="finding-action-btn finding-action-btn--danger" title="Block ${esc(f.device_ip)} via ARP spoof" onclick="deviceBlock('${esc(f.device_ip)}','${esc(f.device_mac || f.device_ip)}')">🔒 Block Device</button>`;
    const portBtn = `<button class="finding-action-btn" title="Run full TCP port scan on ${esc(f.device_ip)}" onclick="gotoPortScan('${esc(f.device_ip)}')">🔍 Port Scan</button>`;

    return `
      <div class="finding-card finding--${esc(f.severity)}">
        <div class="finding-top">
          <div class="finding-title-row">
            <span class="pill ${pClass}" style="font-size:10px;text-transform:uppercase">${esc(f.severity)}</span>
            <span class="finding-title">${esc(f.title)}</span>
            ${portBadge}
          </div>
          <span class="finding-device-pill">${esc(f.device_name)} (${esc(f.device_ip)})</span>
        </div>
        <div class="finding-desc">${esc(f.description)}</div>
        <div class="finding-recom">
          <strong>💡 Recommendation:</strong> ${esc(f.recommendation)}
        </div>
        <div class="finding-actions">
          ${portBtn}
          ${blockBtn}
        </div>
      </div>
    `;
  }).join('');
}

function exportAuditReport() {
  const report = state.auditReport;
  if (!report) {
    toast('Run an audit first before exporting.', 'warn');
    return;
  }

  let md = `# NetWatch Security Audit Report\n\n`;
  md += `- **Date:** ${new Date(report.timestamp).toLocaleString()}\n`;
  md += `- **Security Health Score:** ${report.score} / 100 (Grade ${report.grade})\n`;
  md += `- **Status:** ${report.status}\n`;
  md += `- **Devices Audited:** ${report.devices_audited}\n`;
  md += `- **Vulnerabilities Found:** ${report.summary.critical} Critical, ${report.summary.high} High, ${report.summary.medium} Medium, ${report.summary.low} Low\n\n`;
  md += `## Detailed Findings\n\n`;

  if (report.findings.length === 0) {
    md += `No security vulnerabilities found. All devices are properly secured.\n`;
  } else {
    report.findings.forEach((f, idx) => {
      md += `### ${idx + 1}. [${f.severity.toUpperCase()}] ${f.title}\n`;
      md += `- **Target:** ${f.device_name} (${f.device_ip}) ${f.port ? `on Port ${f.port}` : ''}\n`;
      md += `- **Risk Description:** ${f.description}\n`;
      md += `- **Recommendation:** ${f.recommendation}\n\n`;
    });
  }

  const blob = new Blob([md], { type: 'text/markdown' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `netwatch-security-audit-${new Date().toISOString().slice(0,10)}.md`;
  a.click();
  URL.revokeObjectURL(url);
  toast('Audit report downloaded as Markdown!', 'success');
}

window.loadAuditPanel = loadAuditPanel;
window.triggerAudit = triggerAudit;
window.filterAuditFindings = filterAuditFindings;
window.exportAuditReport = exportAuditReport;

// ── Live Bandwidth Monitor ────────────────────────────────
function fmtRate(bps) {
  if (!bps || bps < 1) return '0 B/s';
  if (bps < 1024) return `${Math.round(bps)} B/s`;
  if (bps < 1024 * 1024) return `${(bps / 1024).toFixed(1)} KB/s`;
  return `${(bps / (1024 * 1024)).toFixed(2)} MB/s`;
}

function fmtBytes(bytes) {
  if (!bytes || bytes < 1) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function _setupBandwidthSSE() {
  if (state.bwEvtSource) {
    state.bwEvtSource.close();
    state.bwEvtSource = null;
  }
  const tok = getApiToken();
  const url = tok
    ? `/api/bandwidth/stream?token=${encodeURIComponent(tok)}`
    : '/api/bandwidth/stream';
  const es = new EventSource(url);
  state.bwEvtSource = es;

  es.addEventListener('bandwidth', e => {
    try {
      const snap = JSON.parse(e.data);
      state.bwData = snap;
      state.bwRunning = Boolean(snap.running);
      updateBandwidthControls();
      if (state.tab === 'bandwidth') {
        renderBandwidthSnapshot(snap);
      }
    } catch { /* ignore malformed frame */ }
  });

  es.addEventListener('bw_status', e => {
    try {
      const st = JSON.parse(e.data);
      state.bwRunning = Boolean(st.running);
      updateBandwidthControls();
    } catch { /* ignore */ }
  });
}

function updateBandwidthControls() {
  const startBtn = document.getElementById('bw-start-btn');
  const stopBtn  = document.getElementById('bw-stop-btn');
  const pill     = document.getElementById('bw-state-pill');
  const badge    = document.getElementById('nav-bw-badge');

  if (startBtn) startBtn.disabled = state.bwRunning;
  if (stopBtn)  stopBtn.disabled  = !state.bwRunning;
  if (pill) {
    pill.textContent = state.bwRunning ? 'CAPTURING LIVE' : 'STOPPED';
    pill.className   = state.bwRunning ? 'pill pill--emerald' : 'pill pill--muted';
  }
  if (badge) {
    badge.style.display = state.bwRunning ? 'inline' : 'none';
  }
}

async function initBandwidthPanel() {
  try {
    const r = await api.get('/api/bandwidth/status');
    if (r.ok) {
      state.bwData = r.data;
      state.bwRunning = Boolean(r.data.running);
      updateBandwidthControls();
      renderBandwidthSnapshot(r.data);
    }
  } catch { /* ignore */ }

  if (!state.bwEvtSource || state.bwEvtSource.readyState === EventSource.CLOSED) {
    _setupBandwidthSSE();
  }
}

async function startBandwidth() {
  const promisc = Boolean(document.getElementById('bw-promisc')?.checked);
  const r = await api.post('/api/bandwidth/start', { promisc });
  if (r.ok) {
    state.bwRunning = true;
    updateBandwidthControls();
    toast('Live bandwidth capture started', 'success');
    if (!state.bwEvtSource || state.bwEvtSource.readyState === EventSource.CLOSED) {
      _setupBandwidthSSE();
    }
  } else {
    toast(r.error || 'Could not start bandwidth monitor', 'error', 6000);
  }
}

async function stopBandwidth() {
  const r = await api.post('/api/bandwidth/stop');
  if (r.ok) {
    state.bwRunning = false;
    updateBandwidthControls();
    toast('Bandwidth capture stopped', 'info');
  } else {
    toast(r.error || 'Failed to stop bandwidth monitor', 'error');
  }
}

async function resetBandwidth() {
  const r = await api.post('/api/bandwidth/reset');
  if (r.ok) {
    toast('Bandwidth counters reset', 'info');
    initBandwidthPanel();
  }
}

function renderBandwidthSnapshot(snap) {
  if (!snap) return;

  const rxEl      = document.getElementById('bw-rx-val');
  const txEl      = document.getElementById('bw-tx-val');
  const talkersEl = document.getElementById('bw-talkers-val');
  const topValEl  = document.getElementById('bw-top-val');
  const topLblEl  = document.getElementById('bw-top-lbl');

  if (rxEl)      rxEl.textContent      = fmtRate(snap.total_rx_bps);
  if (txEl)      txEl.textContent      = fmtRate(snap.total_tx_bps);
  if (talkersEl) talkersEl.textContent = snap.device_count || 0;

  const devices = snap.devices || [];
  if (topValEl && topLblEl) {
    if (devices.length > 0 && devices[0].total_bps > 0) {
      topValEl.textContent = devices[0].hostname || devices[0].ip;
      topLblEl.textContent = `Top Consumer · ${fmtRate(devices[0].total_bps)}`;
    } else {
      topValEl.textContent = '—';
      topLblEl.textContent = 'Top Consumer';
    }
  }

  drawBandwidthChart(snap.history || []);

  const tbody = document.getElementById('bw-tbody');
  if (!tbody) return;
  if (!devices.length) {
    tbody.innerHTML = `<tr><td colspan="7" class="empty-row">${
      snap.running
        ? 'Listening for IP traffic… browse or stream on the network to see live speeds.'
        : 'Click "Start Capture" (requires Administrator / sudo) to monitor live bandwidth.'
    }</td></tr>`;
    return;
  }

  const maxBps = Math.max(snap.total_bps || 1, 1);
  tbody.innerHTML = devices.map(d => {
    const sharePct = Math.min(100, Math.round(((d.total_bps || 0) / maxBps) * 100));
    const hogBadge = d.is_top_hog ? '<span class="bw-hog-pill">🔥 TOP HOG</span>' : '';
    const barClass = d.is_top_hog ? 'bw-bar-fill bw-bar-fill--hog' : 'bw-bar-fill';
    const label = d.hostname ? esc(d.hostname) : '<span class="text-muted">Unnamed</span>';
    const blockBtn = d.is_gateway
      ? '<span class="btn-icon" title="Cannot block router" style="opacity:0.25;cursor:not-allowed">🔒</span>'
      : `<button class="btn-icon" title="Block" onclick="deviceBlock('${esc(d.ip)}','${esc(d.mac || d.ip)}')">🔒</button>`;

    return `<tr>
      <td>
        <div style="display:flex;align-items:center;gap:6px">
          <span style="font-size:15px">${d.icon || '❓'}</span>
          <span style="font-weight:500">${label}</span>${hogBadge}
        </div>
      </td>
      <td class="mono">${esc(d.ip)}</td>
      <td class="mono" style="color:var(--cyan)">${fmtRate(d.rx_bps)}</td>
      <td class="mono" style="color:#a78bfa">${fmtRate(d.tx_bps)}</td>
      <td>
        <div class="bw-bar-track"><div class="${barClass}" style="width:${sharePct}%"></div></div>
      </td>
      <td class="mono text-muted" style="font-size:12px">${fmtBytes(d.total_bytes)}</td>
      <td>
        <div class="row-actions">
          ${blockBtn}
          <button class="btn-icon" title="Port scan" onclick="gotoPortScan('${esc(d.ip)}')">🔍</button>
        </div>
      </td>
    </tr>`;
  }).join('');
}

function drawBandwidthChart(history) {
  const canvas = document.getElementById('bw-chart');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const dpr = window.devicePixelRatio || 1;
  const rect = canvas.getBoundingClientRect();
  if (!rect.width || !rect.height) return;

  canvas.width  = Math.round(rect.width * dpr);
  canvas.height = Math.round(rect.height * dpr);
  ctx.scale(dpr, dpr);

  const w = rect.width;
  const h = rect.height;
  const padL = 62, padR = 14, padT = 12, padB = 22;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;

  ctx.clearRect(0, 0, w, h);

  const maxVal = Math.max(
    1024,
    ...history.map(p => Math.max(p.rx_bps || 0, p.tx_bps || 0))
  );

  // Horizontal grid + Y labels
  ctx.strokeStyle = 'rgba(255,255,255,0.06)';
  ctx.fillStyle   = 'rgba(148,163,184,0.7)';
  ctx.font        = '10px "JetBrains Mono", monospace';
  ctx.textAlign   = 'right';
  ctx.textBaseline = 'middle';

  for (let i = 0; i <= 3; i++) {
    const frac = i / 3;
    const y = padT + plotH * (1 - frac);
    ctx.beginPath();
    ctx.moveTo(padL, y);
    ctx.lineTo(w - padR, y);
    ctx.stroke();
    ctx.fillText(fmtRate(maxVal * frac), padL - 8, y);
  }

  if (history.length < 2) {
    ctx.fillStyle = 'rgba(148,163,184,0.5)';
    ctx.textAlign = 'center';
    ctx.fillText('Waiting for live throughput samples…', padL + plotW / 2, padT + plotH / 2);
    return;
  }

  const drawSeries = (key, stroke, fill) => {
    ctx.beginPath();
    history.forEach((pt, idx) => {
      const x = padL + (idx / Math.max(history.length - 1, 1)) * plotW;
      const y = padT + plotH * (1 - Math.min(1, (pt[key] || 0) / maxVal));
      if (idx === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    });
    ctx.strokeStyle = stroke;
    ctx.lineWidth   = 2;
    ctx.stroke();

    // Fill area under curve
    ctx.lineTo(padL + plotW, padT + plotH);
    ctx.lineTo(padL, padT + plotH);
    ctx.closePath();
    ctx.fillStyle = fill;
    ctx.fill();
  };

  drawSeries('rx_bps', '#00d4ff', 'rgba(0, 212, 255, 0.12)');
  drawSeries('tx_bps', '#a78bfa', 'rgba(167, 139, 250, 0.10)');
}

window.initBandwidthPanel = initBandwidthPanel;
window.startBandwidth     = startBandwidth;
window.stopBandwidth      = stopBandwidth;
window.resetBandwidth     = resetBandwidth;

// ── Trusted Devices & Push Alert Settings Modal ───────────
window.toggleTrust = async function(mac, ip, trusted) {
  const r = await api.post('/api/trust', { mac, ip, trusted });
  if (r.ok) {
    if (state.devices) {
      state.devices.forEach(d => {
        if (d.mac.toLowerCase() === mac.toLowerCase()) d.trusted = trusted;
      });
      renderDeviceTable(state.devices);
    }
    toast(trusted ? `🛡️ Marked ${mac} as Trusted` : `⚠️ Marked ${mac} as Unknown (alerts enabled)`, 'info');
  } else {
    toast(r.error || 'Failed to update trust status', 'error');
  }
};

function _readAlertForm() {
  return {
    enabled:            Boolean(document.getElementById('al-enabled')?.checked),
    alert_on_new_only:  Boolean(document.getElementById('al-new-only')?.checked),
    discord_webhook:    (document.getElementById('al-discord')?.value || '').trim(),
    telegram_bot_token: (document.getElementById('al-tg-token')?.value || '').trim(),
    telegram_chat_id:   (document.getElementById('al-tg-chat')?.value || '').trim(),
    ntfy_server:        (document.getElementById('al-ntfy-server')?.value || 'https://ntfy.sh').trim(),
    ntfy_topic:         (document.getElementById('al-ntfy-topic')?.value || '').trim(),
  };
}

window.openAlertsModal = async function() {
  let cfg = {
    enabled: false, alert_on_new_only: false,
    discord_webhook: '', telegram_bot_token: '', telegram_chat_id: '',
    ntfy_server: 'https://ntfy.sh', ntfy_topic: '',
  };
  try {
    const r = await api.get('/api/alerts/settings');
    if (r.ok && r.data) cfg = r.data;
  } catch { /* use defaults */ }

  openModal(`
    <div class="modal-title">🚨 Intruder & New-Device Push Alerts</div>
    <div class="modal-sub">Get notified instantly on your phone when an untrusted or brand-new MAC joins your Wi-Fi during Live Monitor.</div>

    <div style="display:flex; flex-direction:column; gap:8px; margin-top:14px;">
      <label class="bw-promisc-toggle" style="margin-left:0; color:var(--text); font-size:13px;">
        <input type="checkbox" id="al-enabled" ${cfg.enabled ? 'checked' : ''} />
        <span><strong>Enable Push Alerts</strong> (fires during Live Monitor)</span>
      </label>
      <label class="bw-promisc-toggle" style="margin-left:0;">
        <input type="checkbox" id="al-new-only" ${cfg.alert_on_new_only ? 'checked' : ''} />
        <span>Only alert on brand-new MACs (ignore returning untrusted devices)</span>
      </label>
    </div>

    <div class="alert-form-section">
      <div class="alert-form-section-title">💬 Discord Webhook</div>
      <input type="url" class="field-input" id="al-discord" value="${esc(cfg.discord_webhook || '')}" placeholder="https://discord.com/api/webhooks/..." />
    </div>

    <div class="alert-form-section">
      <div class="alert-form-section-title">✈️ Telegram Bot</div>
      <div style="display:grid; grid-template-columns:1fr 1fr; gap:8px;">
        <input type="password" class="field-input" id="al-tg-token" value="${esc(cfg.telegram_bot_token || '')}" placeholder="Bot Token (123456:ABC...)" />
        <input type="text" class="field-input" id="al-tg-chat" value="${esc(cfg.telegram_chat_id || '')}" placeholder="Chat ID (e.g. 987654321)" />
      </div>
    </div>

    <div class="alert-form-section">
      <div class="alert-form-section-title">📱 ntfy.sh (Zero-Account Push)</div>
      <div style="display:grid; grid-template-columns:1fr 1fr; gap:8px;">
        <input type="url" class="field-input" id="al-ntfy-server" value="${esc(cfg.ntfy_server || 'https://ntfy.sh')}" placeholder="https://ntfy.sh" />
        <input type="text" class="field-input" id="al-ntfy-topic" value="${esc(cfg.ntfy_topic || '')}" placeholder="Topic (e.g. my-home-wifi-alerts)" />
      </div>
    </div>

    <div class="modal-actions" style="margin-top:18px;">
      <button class="btn btn--ghost" onclick="testAlertsSettings()">🧪 Send Test Alert</button>
      <button class="btn btn--ghost" onclick="closeModal()">Cancel</button>
      <button class="btn btn--primary" onclick="saveAlertsSettings()">💾 Save Settings</button>
    </div>
  `);
};

window.saveAlertsSettings = async function() {
  const payload = _readAlertForm();
  const r = await api.post('/api/alerts/settings', payload);
  if (r.ok) {
    closeModal();
    toast(payload.enabled ? '🚨 Push alert settings saved & enabled' : 'Alert settings saved (disabled)', 'success');
  } else {
    toast(r.error || 'Failed to save alert settings', 'error');
  }
};

window.testAlertsSettings = async function() {
  const payload = _readAlertForm();
  toast('Sending test alert to configured channels…', 'info', 2500);
  const r = await api.post('/api/alerts/test', payload);
  if (r.ok) {
    const ch = r.data.channels || {};
    const summary = Object.entries(ch)
      .filter(([, v]) => v !== 'not configured')
      .map(([k, v]) => `${k}: ${v}`)
      .join(' · ');
    if (r.data.sent_any) {
      toast(`Test sent! (${summary})`, 'success', 6000);
    } else {
      toast(summary ? `Test failed (${summary})` : 'Configure at least one channel (Discord, Telegram, or ntfy) first.', 'warn', 6000);
    }
  } else {
    toast(r.error || 'Test alert failed', 'error');
  }
};

// ── Terminal Boot Sequence & Keyboard Shortcuts ───────────
window.dismissBootOverlay = function() {
  const ov = document.getElementById('boot-overlay');
  if (ov) ov.classList.add('hidden');
  try { sessionStorage.setItem('specter_booted', '1'); } catch { /* ignore */ }
};

function runBootSequence() {
  const ov  = document.getElementById('boot-overlay');
  const log = document.getElementById('boot-log');
  if (!ov || !log) return;

  try {
    if (sessionStorage.getItem('specter_booted') === '1') {
      ov.classList.add('hidden');
      return;
    }
  } catch { /* ignore */ }

  const lines = [
    { ts: '0.00', msg: 'SPECTER // NETWORK INTELLIGENCE KERNEL v1.0.0' },
    { ts: '0.12', msg: 'MOUNT SQLITE TELEMETRY & ALIAS STORE ........', ok: 'OK' },
    { ts: '0.26', msg: 'ATTACH SSE MONITOR & BANDWIDTH STREAM .......', ok: 'OK' },
    { ts: '0.42', msg: 'HANDOFF TO TACTICAL CONSOLE .................', ok: 'READY' },
  ];

  lines.forEach((line, idx) => {
    setTimeout(() => {
      const row = document.createElement('div');
      row.innerHTML = `<span class="boot-line-ts">[${line.ts}]</span>${esc(line.msg)}${line.ok ? ` <span class="boot-line-ok">${line.ok}</span>` : ''}`;
      log.appendChild(row);
    }, idx * 115);
  });

  setTimeout(() => window.dismissBootOverlay(), 720);
}

const KEY_TAB_ORDER = [
  'dashboard', 'devices', 'scan', 'heatmap', 'audit',
  'monitor', 'bandwidth', 'dns', 'tools', 'schedules', 'topology',
];

document.addEventListener('keydown', e => {
  if (e.key === 'Escape') {
    closeModal();
    window.dismissBootOverlay();
    return;
  }
  const tag = (document.activeElement?.tagName || '').toLowerCase();
  if (tag === 'input' || tag === 'textarea' || tag === 'select' || e.ctrlKey || e.metaKey || e.altKey) {
    return;
  }
  if (e.key === '/') {
    e.preventDefault();
    navigateTo('devices');
    setTimeout(() => document.getElementById('device-search')?.focus(), 40);
    return;
  }
  if (e.key >= '1' && e.key <= '9') {
    const targetTab = KEY_TAB_ORDER[Number(e.key) - 1];
    if (targetTab) navigateTo(targetTab);
  } else if (e.key === '0') {
    const targetTab = KEY_TAB_ORDER[9];
    if (targetTab) navigateTo(targetTab);
  }
});

runBootSequence();

// ── Devices Quick Filter, Bulk Trust & CSV Export ─────────
window.setDeviceStatusFilter = function(status) {
  state.deviceStatusFilter = status;
  document.querySelectorAll('#device-status-seg .topo-seg-btn').forEach(b =>
    b.classList.toggle('active', b.dataset.status === status)
  );
  renderDeviceTable(state.devices);
};

window.trustAllOnlineDevices = async function() {
  const targets = (state.devices || []).filter(d => d.online && !d.is_gateway && !d.trusted);
  if (!targets.length) {
    toast('All online devices are already marked Trusted.', 'info');
    return;
  }
  let okCount = 0;
  for (const d of targets) {
    const r = await api.post('/api/trust', { mac: d.mac, ip: d.ip, trusted: true });
    if (r.ok) okCount++;
  }
  toast(`🛡️ Marked ${okCount} online device(s) as Trusted`, 'success');
  loadDevices();
};

window.exportDevicesCsv = function() {
  const rows = state.devices || [];
  if (!rows.length) { toast('No devices to export.', 'warn'); return; }
  const headers = ['ip', 'mac', 'hostname', 'vendor', 'device_type', 'os_hint', 'online', 'latency_ms', 'trusted', 'last_seen'];
  const csvEsc = v => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const lines = [
    headers.join(','),
    ...rows.map(d => headers.map(h => csvEsc(d[h])).join(',')),
  ];
  const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `specter-devices-${new Date().toISOString().slice(0, 10)}.csv`;
  a.click();
  URL.revokeObjectURL(url);
  toast(`Exported ${rows.length} device(s) to CSV`, 'success');
};

// ── Live DNS Query & Connection Monitor ───────────────────
function _setupDnsSSE() {
  if (state.dnsEvtSource) {
    state.dnsEvtSource.close();
    state.dnsEvtSource = null;
  }
  const tok = getApiToken();
  const url = tok
    ? `/api/dns/stream?token=${encodeURIComponent(tok)}`
    : '/api/dns/stream';
  const es = new EventSource(url);
  state.dnsEvtSource = es;

  es.addEventListener('dns_snapshot', e => {
    try {
      const snap = JSON.parse(e.data);
      state.dnsRunning    = Boolean(snap.running);
      state.dnsEvents     = snap.events || [];
      state.dnsTopDomains = snap.top_domains || [];
      state.dnsCounts     = snap.counts || state.dnsCounts;
      state.dnsUnique     = snap.unique_domains || 0;
      updateDnsControls();
      if (state.tab === 'dns') renderDnsTables();
    } catch { /* ignore */ }
  });

  es.addEventListener('dns_query', e => {
    try {
      const msg = JSON.parse(e.data);
      if (msg.event) {
        state.dnsEvents.unshift(msg.event);
        if (state.dnsEvents.length > 250) state.dnsEvents.pop();
      }
      if (msg.counts)         state.dnsCounts     = msg.counts;
      if (msg.top_domains)    state.dnsTopDomains = msg.top_domains;
      if (msg.unique_domains !== undefined) state.dnsUnique = msg.unique_domains;
      state.dnsRunning = true;
      updateDnsControls();
      if (state.tab === 'dns') renderDnsTables();
    } catch { /* ignore */ }
  });

  es.addEventListener('dns_status', e => {
    try {
      const st = JSON.parse(e.data);
      state.dnsRunning = Boolean(st.running);
      updateDnsControls();
    } catch { /* ignore */ }
  });
}

function updateDnsControls() {
  const startBtn = document.getElementById('dns-start-btn');
  const stopBtn  = document.getElementById('dns-stop-btn');
  const pill     = document.getElementById('dns-state-pill');
  const badge    = document.getElementById('nav-dns-badge');

  if (startBtn) startBtn.disabled = state.dnsRunning;
  if (stopBtn)  stopBtn.disabled  = !state.dnsRunning;
  if (pill) {
    pill.textContent = state.dnsRunning ? 'CAPTURING LIVE' : 'STOPPED';
    pill.className   = state.dnsRunning ? 'pill pill--emerald' : 'pill pill--muted';
  }
  if (badge) badge.style.display = state.dnsRunning ? 'inline' : 'none';
}

async function initDnsPanel() {
  try {
    const r = await api.get('/api/dns/status');
    if (r.ok && r.data) {
      state.dnsRunning    = Boolean(r.data.running);
      state.dnsEvents     = r.data.events || [];
      state.dnsTopDomains = r.data.top_domains || [];
      state.dnsCounts     = r.data.counts || state.dnsCounts;
      state.dnsUnique     = r.data.unique_domains || 0;
      updateDnsControls();
      renderDnsTables();
    }
  } catch { /* ignore */ }

  if (!state.dnsEvtSource || state.dnsEvtSource.readyState === EventSource.CLOSED) {
    _setupDnsSSE();
  }
}

window.startDnsMonitor = async function() {
  const promisc = Boolean(document.getElementById('dns-promisc')?.checked);
  const r = await api.post('/api/dns/start', { promisc });
  if (r.ok) {
    state.dnsRunning = true;
    updateDnsControls();
    toast('Live DNS query capture started', 'success');
    if (!state.dnsEvtSource || state.dnsEvtSource.readyState === EventSource.CLOSED) {
      _setupDnsSSE();
    }
  } else {
    toast(r.error || 'Could not start DNS monitor', 'error', 6000);
  }
};

window.stopDnsMonitor = async function() {
  const r = await api.post('/api/dns/stop');
  if (r.ok) {
    state.dnsRunning = false;
    updateDnsControls();
    toast('DNS capture stopped', 'info');
  } else {
    toast(r.error || 'Failed to stop DNS monitor', 'error');
  }
};

window.resetDnsMonitor = async function() {
  const r = await api.post('/api/dns/reset');
  if (r.ok) {
    state.dnsEvents = [];
    state.dnsTopDomains = [];
    state.dnsCounts = { total: 0, tracker: 0, suspicious: 0, cloud: 0, normal: 0 };
    state.dnsUnique = 0;
    renderDnsTables();
    toast('DNS query log cleared', 'info');
  }
};

window.setDnsFilter = function(cat) {
  state.dnsFilter = cat;
  document.querySelectorAll('#dns-cat-seg .topo-seg-btn').forEach(b =>
    b.classList.toggle('active', b.dataset.cat === cat)
  );
  // Sync active stat card highlight
  const cardMap = {
    all: 'dns-card-total',
    tracker: 'dns-card-tracker',
    suspicious: 'dns-card-suspicious',
  };
  document.querySelectorAll('.dns-stat-btn').forEach(c => c.classList.remove('active'));
  const targetCard = document.getElementById(cardMap[cat]);
  if (targetCard) targetCard.classList.add('active');
  renderDnsTables();
};

window.clickDnsStatCard = function(mode) {
  const searchEl = document.getElementById('dns-search');
  if (searchEl) searchEl.value = '';

  if (mode === 'unique') {
    state.dnsFilter = 'all';
    document.querySelectorAll('#dns-cat-seg .topo-seg-btn').forEach(b =>
      b.classList.toggle('active', b.dataset.cat === 'all')
    );
    document.querySelectorAll('.dns-stat-btn').forEach(c => c.classList.remove('active'));
    document.getElementById('dns-card-unique')?.classList.add('active');
    renderDnsTables();
    const topCard = document.getElementById('dns-top-tbody')?.closest('.card');
    if (topCard) {
      topCard.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      topCard.style.borderColor = 'var(--purple)';
      setTimeout(() => { topCard.style.borderColor = ''; }, 1000);
    }
    return;
  }

  window.setDnsFilter(mode);
  const feedCard = document.getElementById('dns-feed-tbody')?.closest('.card');
  if (feedCard) feedCard.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
};

function _dnsCatPill(cat, reason) {
  const title = reason ? ` title="${esc(reason)}"` : '';
  if (cat === 'suspicious') return `<span class="pill pill--red" style="font-size:9.5px"${title}>SUSPICIOUS</span>`;
  if (cat === 'tracker')    return `<span class="pill pill--yellow" style="font-size:9.5px"${title}>TRACKER</span>`;
  if (cat === 'cloud')      return `<span class="pill pill--cyan" style="font-size:9.5px"${title}>CLOUD</span>`;
  return `<span class="pill pill--muted" style="font-size:9.5px">OK</span>`;
}

window.renderDnsTables = function() {
  const c = state.dnsCounts || {};
  const setTxt = (id, val) => { const el = document.getElementById(id); if (el) el.textContent = String(val ?? 0); };
  setTxt('dns-total-val',   c.total || 0);
  setTxt('dns-unique-val',  state.dnsUnique || 0);
  setTxt('dns-tracker-val', c.tracker || 0);
  setTxt('dns-susp-val',    c.suspicious || 0);

  const q = (document.getElementById('dns-search')?.value || '').trim().toLowerCase();
  const cat = state.dnsFilter || 'all';

  const feedBody = document.getElementById('dns-feed-tbody');
  if (feedBody) {
    let items = state.dnsEvents || [];
    if (cat !== 'all') items = items.filter(ev => ev.category === cat);
    if (q) items = items.filter(ev =>
      `${ev.domain} ${ev.src_ip} ${ev.hostname || ''} ${ev.reason || ''}`.toLowerCase().includes(q)
    );

    if (!items.length) {
      feedBody.innerHTML = `<tr><td colspan="5" class="empty-row">${
        state.dnsRunning
          ? 'Listening on UDP/TCP port 53… browse or open apps to see live DNS queries.'
          : 'Click "START DNS CAPTURE" (Administrator / sudo) to inspect live DNS queries.'
      }</td></tr>`;
    } else {
      feedBody.innerHTML = items.slice(0, 120).map(ev => {
        const tStr = ev.ts ? new Date(ev.ts * 1000).toLocaleTimeString() : '—';
        const client = ev.hostname
          ? `<span style="font-weight:500">${esc(ev.hostname)}</span> <span class="mono text-muted" style="font-size:10.5px">${esc(ev.src_ip)}</span>`
          : `<span class="mono">${esc(ev.src_ip)}</span>`;
        const reasonLine = (ev.reason && (ev.category === 'tracker' || ev.category === 'suspicious'))
          ? `<div class="dns-reason">${esc(ev.reason)}</div>`
          : '';
        return `<tr>
          <td class="mono text-muted" style="font-size:11px;white-space:nowrap">${esc(tStr)}</td>
          <td>${ev.icon || '❓'} ${client}</td>
          <td><span class="dns-qtype">${esc(ev.qtype || 'A')}</span></td>
          <td class="dns-domain-cell">${esc(ev.domain)}${reasonLine}</td>
          <td>${_dnsCatPill(ev.category, ev.reason)}</td>
        </tr>`;
      }).join('');
    }
  }

  const topBody = document.getElementById('dns-top-tbody');
  if (topBody) {
    let tops = state.dnsTopDomains || [];
    if (cat !== 'all') tops = tops.filter(d => d.category === cat);
    if (q) tops = tops.filter(d => d.domain.toLowerCase().includes(q));

    if (!tops.length) {
      topBody.innerHTML = '<tr><td colspan="3" class="empty-row">No matching domains yet.</td></tr>';
    } else {
      topBody.innerHTML = tops.map(d => `
        <tr style="cursor:pointer" onclick="document.getElementById('dns-search').value='${esc(d.domain)}'; renderDnsTables();" title="Click to filter stream by this domain">
          <td class="dns-domain-cell">${esc(d.domain)}</td>
          <td class="mono" style="color:var(--cyan);font-weight:600">${d.count}</td>
          <td>${_dnsCatPill(d.category, d.reason)}</td>
        </tr>
      `).join('');
    }
  }
};

window.exportDnsCsv = function() {
  const rows = state.dnsEvents || [];
  if (!rows.length) { toast('No DNS queries to export.', 'warn'); return; }
  const headers = ['ts', 'src_ip', 'hostname', 'qtype', 'domain', 'category', 'reason'];
  const csvEsc = v => `"${String(v ?? '').replace(/"/g, '""')}"`;
  const lines = [
    headers.join(','),
    ...rows.map(ev => headers.map(h => csvEsc(ev[h])).join(',')),
  ];
  const blob = new Blob([lines.join('\n')], { type: 'text/csv;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `specter-dns-${new Date().toISOString().slice(0, 10)}.csv`;
  a.click();
  URL.revokeObjectURL(url);
  toast(`Exported ${rows.length} DNS query event(s) to CSV`, 'success');
};

// ── Self-Service Router Integration Modal ─────────────────
function _readRouterForm() {
  return {
    enabled:             Boolean(document.getElementById('rt-enabled')?.checked),
    driver:              (document.getElementById('rt-driver')?.value || 'openwrt').trim(),
    host:                (document.getElementById('rt-host')?.value || '').trim(),
    username:            (document.getElementById('rt-user')?.value || '').trim(),
    password:            document.getElementById('rt-pass')?.value || '',
    endpoint:            (document.getElementById('rt-endpoint')?.value || '').trim(),
    verify_ssl:          Boolean(document.getElementById('rt-ssl')?.checked),
    prefer_router_block: Boolean(document.getElementById('rt-block')?.checked),
  };
}

window.onRouterDriverChange = function() {
  const drv = document.getElementById('rt-driver')?.value || 'openwrt';
  const epWrap = document.getElementById('rt-endpoint-wrap');
  if (epWrap) epWrap.style.display = drv === 'generic-json' ? 'block' : 'none';
  const blkWrap = document.getElementById('rt-block-wrap');
  if (blkWrap) blkWrap.style.display = drv === 'generic-json' ? 'none' : 'flex';
};

window.openRouterModal = async function() {
  let cfg = {
    enabled: false, driver: 'openwrt', host: '', username: '', has_password: false,
    endpoint: '/control/dhcp/status', verify_ssl: false, prefer_router_block: false,
    default_gateway: state.status?.gateway || '',
    drivers: [
      { id: 'openwrt',      label: 'OpenWrt (LuCI / ubus)',        supports_block: true },
      { id: 'mikrotik',     label: 'MikroTik (RouterOS v7 REST)',  supports_block: true },
      { id: 'unifi',        label: 'Ubiquiti UniFi / UDM',         supports_block: true },
      { id: 'generic-json', label: 'AdGuard Home / Generic JSON',  supports_block: false },
    ],
  };
  try {
    const r = await api.get('/api/router/settings');
    if (r.ok && r.data) cfg = { ...cfg, ...r.data };
  } catch { /* use defaults */ }

  const hostVal = cfg.host || cfg.default_gateway || '';
  const opts = (cfg.drivers || []).map(d =>
    `<option value="${esc(d.id)}" ${cfg.driver === d.id ? 'selected' : ''}>${esc(d.label)}</option>`
  ).join('');

  openModal(`
    <div class="modal-title">ROUTER INTEGRATION</div>
    <div class="modal-sub">Connect Specter to <strong>your own</strong> router using your admin credentials to pull exact DHCP hostnames for phones/tablets and enable native router-level blocking. Credentials stay local in SQLite.</div>

    <div class="form-field" style="margin-top:14px">
      <label class="field-label">ROUTER FIRMWARE / ADAPTER</label>
      <select class="field-input" id="rt-driver" onchange="onRouterDriverChange()">${opts}</select>
    </div>

    <div class="form-field">
      <label class="field-label">ROUTER IP OR URL</label>
      <input type="text" class="field-input mono" id="rt-host" value="${esc(hostVal)}" placeholder="e.g. 192.168.1.1 or https://192.168.1.1" />
    </div>

    <div style="display:grid; grid-template-columns:1fr 1fr; gap:10px;">
      <div class="form-field">
        <label class="field-label">ADMIN USERNAME</label>
        <input type="text" class="field-input mono" id="rt-user" value="${esc(cfg.username || '')}" placeholder="root / admin" autocomplete="off" />
      </div>
      <div class="form-field">
        <label class="field-label">ADMIN PASSWORD</label>
        <input type="password" class="field-input mono" id="rt-pass" value="" placeholder="${cfg.has_password ? '•••••••• (saved)' : 'Enter password'}" autocomplete="new-password" />
      </div>
    </div>

    <div class="form-field" id="rt-endpoint-wrap" style="display:${cfg.driver === 'generic-json' ? 'block' : 'none'}">
      <label class="field-label">JSON DHCP ENDPOINT PATH</label>
      <input type="text" class="field-input mono" id="rt-endpoint" value="${esc(cfg.endpoint || '/control/dhcp/status')}" placeholder="/control/dhcp/status" />
    </div>

    <div style="display:flex; flex-direction:column; gap:8px; margin-top:8px;">
      <label class="tac-switch" style="padding:7px 10px;">
        <input type="checkbox" id="rt-enabled" ${cfg.enabled ? 'checked' : ''} />
        <span class="tac-switch-track"><span class="tac-switch-thumb"></span></span>
        <span class="tac-switch-text"><strong>Enable Router Integration</strong></span>
      </label>
      <label class="tac-switch" style="padding:7px 10px;">
        <input type="checkbox" id="rt-ssl" ${cfg.verify_ssl ? 'checked' : ''} />
        <span class="tac-switch-track"><span class="tac-switch-thumb"></span></span>
        <span class="tac-switch-text"><strong>Verify TLS Certificate</strong><small>Leave off for self-signed router HTTPS certs</small></span>
      </label>
      <label class="tac-switch" id="rt-block-wrap" style="padding:7px 10px; display:${cfg.driver === 'generic-json' ? 'none' : 'flex'};">
        <input type="checkbox" id="rt-block" ${cfg.prefer_router_block ? 'checked' : ''} />
        <span class="tac-switch-track"><span class="tac-switch-thumb"></span></span>
        <span class="tac-switch-text"><strong>Prefer Router-Level Blocking</strong><small>Enforce indefinite blocks via router firewall/API when supported</small></span>
      </label>
    </div>

    <div class="modal-actions" style="margin-top:16px; flex-wrap:wrap;">
      <button class="btn btn--ghost topbar-btn" onclick="testRouterConnection()">TEST LOGIN</button>
      <button class="btn btn--ghost topbar-btn" onclick="syncRouterDhcp()">SYNC DHCP NAMES</button>
      <button class="btn btn--ghost" onclick="closeModal()">Cancel</button>
      <button class="scan-exec-btn" style="padding:8px 16px;" onclick="saveRouterConfig()">SAVE</button>
    </div>
  `);
};

window.saveRouterConfig = async function() {
  const payload = _readRouterForm();
  const r = await api.post('/api/router/settings', payload);
  if (r.ok) {
    closeModal();
    toast('Router settings saved locally', 'success');
  } else {
    toast(r.error || 'Failed to save router settings', 'error');
  }
};

window.testRouterConnection = async function() {
  const payload = _readRouterForm();
  toast('Testing authenticated connection to router…', 'info', 2500);
  const r = await api.post('/api/router/test', payload);
  if (r.ok) {
    toast(`Connected (${r.data.driver}) — ${r.data.leases_found} DHCP lease(s) readable!`, 'success', 5000);
  } else {
    toast(r.error || 'Router connection failed', 'error', 6000);
  }
};

window.syncRouterDhcp = async function() {
  const payload = _readRouterForm();
  await api.post('/api/router/settings', payload);
  toast('Syncing DHCP hostnames from router…', 'info', 2500);
  const r = await api.post('/api/router/sync');
  if (r.ok) {
    toast(`Synced ${r.data.leases_total} lease(s): ${r.data.updated} updated, ${r.data.added} new`, 'success', 5000);
    if (state.tab === 'devices') loadDevices();
    if (state.tab === 'dashboard') loadDashboard();
  } else {
    toast(r.error || 'DHCP sync failed', 'error', 6000);
  }
};



