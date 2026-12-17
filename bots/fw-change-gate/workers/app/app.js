'use strict';

const tg = window.Telegram && window.Telegram.WebApp;
const inTelegram = Boolean(tg && tg.initData);
const SESSION_KEY = 'workers-lab.session';

const $ = (id) => document.getElementById(id);

function authHeader() {
  if (inTelegram) return `tma ${tg.initData}`;
  const token = sessionStorage.getItem(SESSION_KEY);
  return token ? `Bearer ${token}` : null;
}

function showBanner(msg, kind = 'ok') {
  const el = $('banner');
  el.textContent = msg;
  el.className = `banner ${kind}`;
  el.hidden = !msg;
}

async function apiCall(name, body = {}) {
  const auth = authHeader();
  if (!auth) throw new Error('Open this Mini App from Telegram to sign requests.');
  const res = await fetch(`/tg/api/${encodeURIComponent(name)}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: auth },
    body: JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok || data.ok === false) {
    throw new Error(data.detail || data.title || data.error || `HTTP ${res.status}`);
  }
  return data.result;
}

function el(tag, cls, text) {
  const n = document.createElement(tag);
  if (cls) n.className = cls;
  if (text !== undefined) n.textContent = text;
  return n;
}

function renderLint(res) {
  const box = $('lintOutput');
  box.innerHTML = '';
  const head = el('div');
  const pill = el('span', `pill ${res.severity}`, `${res.severity} (${res.riskScore}/100)`);
  head.append(pill, el('strong', '', `Approvals required: ${res.requiredApprovals}`));
  box.append(head);

  if (res.findings && res.findings.length) {
    const ul = el('ul');
    for (const f of res.findings) {
      ul.append(el('li', '', `${f.code} (+${f.points}): ${f.message}`));
    }
    box.append(ul);
  } else {
    box.append(el('p', '', 'No risk findings detected.'));
  }
  box.hidden = false;
}

function makeRequestCard(req, buttons) {
  const card = el('div', 'card');
  const top = el('div');
  top.append(el('span', `pill ${req.severity}`, `${req.severity} ${req.risk_score}/100`));
  top.append(el('strong', '', `${req.id} [${req.status}]`));
  card.append(top);
  card.append(el('div', '', `${req.action.toUpperCase()} ${req.src_cidr} -> ${req.dst_cidr} (${req.proto}/${req.port_spec})`));
  card.append(el('div', '', `Zones: ${req.zone_in} -> ${req.zone_out} | TTL: ${req.ttl_hours}h | Reason: ${req.reason}`));
  const row = el('div', 'row');
  for (const b of buttons) {
    const btn = el('button', `btn small ${b.cls}`, b.label);
    btn.type = 'button';
    btn.addEventListener('click', b.onClick);
    row.append(btn);
  }
  card.append(row);
  return card;
}

async function loadDashboard() {
  try {
    const data = await apiCall('dashboard', {});
    $('authBadge').textContent = `Admin #${data.adminId}`;

    const pendingEl = $('pendingList');
    pendingEl.innerHTML = '';
    if (!data.pending.length) pendingEl.append(el('p', '', 'No pending requests.'));
    for (const req of data.pending) {
      pendingEl.append(makeRequestCard(req, [
        { cls: 'ok', label: 'Approve', onClick: () => handleAction('decideRule', { id: req.id, decision: 'approve' }) },
        { cls: 'danger', label: 'Reject', onClick: () => handleAction('decideRule', { id: req.id, decision: 'reject' }) },
        { cls: 'secondary', label: 'Report', onClick: () => openReport(req.id) },
      ]));
    }

    const activeEl = $('activeList');
    activeEl.innerHTML = '';
    const merged = [...data.active, ...data.expiring.filter((e) => e.status === 'expired')];
    if (!merged.length) activeEl.append(el('p', '', 'No active rules.'));
    for (const req of merged) {
      activeEl.append(makeRequestCard(req, [
        { cls: 'danger', label: 'Emergency Revoke', onClick: () => handleAction('revokeRule', { id: req.id }) },
        { cls: 'secondary', label: 'Rollback CLI', onClick: () => openReport(req.id) },
      ]));
    }

    const zoneEl = $('zoneList');
    zoneEl.innerHTML = '';
    if (!data.zones.length) zoneEl.append(el('p', '', 'No zones configured (fail-closed).'));
    for (const z of data.zones) {
      const card = el('div', 'card');
      const row = el('div', 'row space');
      row.append(el('span', '', `${z.name} — ${z.cidr} (${z.trust})`));
      const del = el('button', 'btn small danger', 'Delete');
      del.type = 'button';
      del.addEventListener('click', () => handleAction('manageZone', { op: 'delete', name: z.name }));
      row.append(del);
      card.append(row);
      zoneEl.append(card);
    }

    const auditEl = $('auditList');
    auditEl.innerHTML = '';
    if (!data.audit.length) auditEl.append(el('p', '', 'No audit events yet.'));
    for (const a of data.audit) {
      const card = el('div', 'card');
      card.textContent = `[${new Date(a.created_at * 1000).toISOString().slice(11, 19)}] actor=${a.actor_id} ${a.action} ${a.request_id || ''} — ${a.detail}`;
      auditEl.append(card);
    }
  } catch (err) {
    $('authBadge').textContent = 'Restricted / Read-Only';
    showBanner(err.message, 'err');
  }
}

async function handleAction(endpoint, payload) {
  showBanner('');
  try {
    await apiCall(endpoint, payload);
    showBanner(`${endpoint} succeeded.`, 'ok');
    await loadDashboard();
  } catch (err) {
    showBanner(err.message, 'err');
  }
}

async function openReport(id) {
  showBanner('');
  try {
    const res = await apiCall('getReport', { id });
    $('reportTitle').textContent = `Rollback & Report — ${id}${res.cached ? ' (cached)' : ''}`;
    $('reportBody').textContent = res.markdown;
    $('reportCard').hidden = false;
  } catch (err) {
    showBanner(err.message, 'err');
  }
}

for (const btn of document.querySelectorAll('.tab')) {
  btn.addEventListener('click', () => {
    for (const b of document.querySelectorAll('.tab')) b.classList.remove('active');
    btn.classList.add('active');
    const target = btn.dataset.tab;
    for (const p of document.querySelectorAll('.panel')) {
      p.hidden = p.id !== `panel-${target}`;
    }
  });
}

$('btnLint').addEventListener('click', async () => {
  showBanner('');
  try {
    const res = await apiCall('lintRule', { rule: $('ruleInput').value });
    renderLint(res);
  } catch (err) {
    showBanner(err.message, 'err');
  }
});

$('btnPropose').addEventListener('click', async () => {
  showBanner('');
  try {
    const res = await apiCall('proposeRule', { rule: $('ruleInput').value });
    showBanner(`Created ${res.id} (${res.severity}, score ${res.riskScore}/100)`, 'ok');
    await loadDashboard();
  } catch (err) {
    showBanner(err.message, 'err');
  }
});

$('zoneForm').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  await handleAction('manageZone', {
    op: 'add',
    name: $('zoneName').value,
    cidr: $('zoneCidr').value,
    trust: $('zoneTrust').value,
  });
  $('zoneName').value = '';
  $('zoneCidr').value = '';
});

$('btnRefresh').addEventListener('click', loadDashboard);
$('btnCloseReport').addEventListener('click', () => { $('reportCard').hidden = true; });

if (inTelegram) {
  tg.ready();
  tg.expand();
}
loadDashboard();
