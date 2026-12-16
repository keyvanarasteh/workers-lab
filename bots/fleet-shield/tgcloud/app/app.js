const tg = window.Telegram?.WebApp;
const statusEl = document.getElementById('status');
const statsEl = document.getElementById('stats');
const candidatesEl = document.getElementById('candidates');
const bansEl = document.getElementById('bans');
const serversEl = document.getElementById('servers');

function clear(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
}

function emptyRow(el, text) {
  const li = document.createElement('li');
  li.className = 'muted';
  li.textContent = text;
  el.append(li);
}

function makeBtn(label, cls, onClick) {
  const b = document.createElement('button');
  b.type = 'button';
  if (cls) b.className = cls;
  b.textContent = label;
  b.addEventListener('click', onClick);
  return b;
}

function decide(action, target, extra = {}) {
  tg.Serverless.call('decide', { action, target, ...extra }, (err) => {
    if (err) {
      statusEl.textContent = err.message || 'Action refused.';
      return;
    }
    loadDashboard();
  });
}

function render(data) {
  statsEl.hidden = false;
  document.getElementById('st-servers').textContent = String(data.stats.servers);
  document.getElementById('st-bans').textContent = String(data.stats.activeBans);
  document.getElementById('st-pending').textContent = String(data.stats.pending);
  document.getElementById('st-allow').textContent = String(data.stats.allowlist);
  statusEl.textContent = data.isAdmin ? 'Admin mode enabled' : 'Read-only view';

  clear(candidatesEl);
  if (!data.candidates.length) {
    emptyRow(candidatesEl, 'No pending correlations.');
  } else {
    for (const c of data.candidates) {
      const li = document.createElement('li');
      li.className = 'row';
      const info = document.createElement('span');
      info.textContent = `${c.ip} — ${c.servers.join(', ')} (${c.hits} hits)`;
      li.append(info);
      if (data.isAdmin) {
        const actions = document.createElement('div');
        actions.className = 'actions';
        actions.append(
          makeBtn('Ban 24h', '', () => decide('ban', c.ip, { ttlSec: 86400 })),
          makeBtn('Ignore', 'ghost', () => decide('ignore', c.ip)),
          makeBtn('Allow', 'ghost', () => decide('allow', c.ip)),
        );
        li.append(actions);
      }
      candidatesEl.append(li);
    }
  }

  clear(bansEl);
  if (!data.bans.length) {
    emptyRow(bansEl, 'No active bans.');
  } else {
    for (const b of data.bans) {
      const li = document.createElement('li');
      li.className = 'row';
      const info = document.createElement('span');
      info.textContent = `${b.target} — ${b.reason}`;
      li.append(info);
      if (data.isAdmin) {
        li.append(makeBtn('Unban', 'ghost', () => decide('unban', b.target)));
      }
      bansEl.append(li);
    }
  }

  clear(serversEl);
  if (!data.servers.length) {
    emptyRow(serversEl, 'No servers registered.');
  } else {
    for (const s of data.servers) {
      const li = document.createElement('li');
      li.textContent = `${s.name} — ${s.lastSeenAt ? 'active' : 'awaiting first report'}`;
      serversEl.append(li);
    }
  }
}

function loadDashboard() {
  tg.Serverless.call('dashboard', {}, (err, data) => {
    if (err || !data?.ok) {
      statusEl.textContent = 'Could not load fleet status.';
      return;
    }
    render(data);
  });
}

if (tg?.initData) {
  tg.ready();
  loadDashboard();
}
