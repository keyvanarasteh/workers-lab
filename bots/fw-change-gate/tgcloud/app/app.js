'use strict';

const tg = window.Telegram && window.Telegram.WebApp;
const $ = (id) => document.getElementById(id);

function showBanner(msg, kind = 'ok') {
  const el = $('banner');
  el.textContent = msg;
  el.className = `banner ${kind}`;
  el.hidden = !msg;
}

function tgCall(name, payload = {}) {
  return new Promise((resolve, reject) => {
    if (!tg || !tg.initData || !tg.Serverless) {
      reject(new Error('Open this Mini App from Telegram Serverless bot.'));
      return;
    }
    tg.Serverless.call(name, payload, (err, res) => {
      if (err) reject(new Error(typeof err === 'string' ? err : err.message || 'Endpoint failed'));
      else resolve(res);
    });
  });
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
  head.append(el('span', `pill ${res.severity}`, `${res.severity} (${res.riskScore}/100)`), el('strong', '', `Approvals required: ${res.requiredApprovals}`));
  box.append(head);
  if (res.findings && res.findings.length) {
    const ul = el('ul');
    for (const f of res.findings) ul.append(el('li', '', `${f.code} (+${f.points}): ${f.message}`));
    box.append(ul);
  } else {
    box.append(el('p', '', 'No risk findings detected.'));
  }
  box.hidden = false;
}

function makeCard(req, buttons) {
  const card = el('div', 'card');
  const top = el('div');
  top.append(el('span', `pill ${req.severity}`, `${req.severity} ${req.riskScore}/100`), el('strong', '', `${req.id} [${req.status}]`));
  card.append(top);
  card.append(el('div', '', `${req.action.toUpperCase()} ${req.srcCidr} -> ${req.dstCidr} (${req.proto}/${req.portSpec})`));
  card.append(el('div', '', `Zones: ${req.zoneIn} -> ${req.zoneOut} | TTL: ${req.ttlHours}h | Reason: ${req.reason}`));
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
    const data = await tgCall('dashboard', {});
    $('authBadge').textContent = `Admin #${data.adminId}`;

    const pendingEl = $('pendingList');
    pendingEl.innerHTML = '';
    if (!data.pending.length) pendingEl.append(el('p', '', 'No pending requests.'));
    for (const req of data.pending) {
      pendingEl.append(makeCard(req, [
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
      activeEl.append(makeCard(req, [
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
      card.textContent = `[${new Date(a.createdAt * 1000).toISOString().slice(11, 19)}] actor=${a.actorId} ${a.action} ${a.requestId || ''} — ${a.detail}`;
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
    await tgCall(endpoint, payload);
    showBanner(`${endpoint} succeeded.`, 'ok');
    await loadDashboard();
  } catch (err) {
    showBanner(err.message, 'err');
  }
}

async function openReport(id) {
  showBanner('');
  try {
    const res = await tgCall('getReport', { id });
    $('reportTitle').textContent = `Rollback & Report — ${id}`;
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
    for (const p of document.querySelectorAll('.panel')) p.hidden = p.id !== `panel-${target}`;
  });
}

$('btnLint').addEventListener('click', async () => {
  showBanner('');
  try {
    renderLint(await tgCall('lintRule', { rule: $('ruleInput').value }));
  } catch (err) {
    showBanner(err.message, 'err');
  }
});

$('btnPropose').addEventListener('click', async () => {
  showBanner('');
  try {
    const res = await tgCall('proposeRule', { rule: $('ruleInput').value });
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

if (tg && tg.initData) {
  tg.ready();
  tg.expand();
}
loadDashboard();
