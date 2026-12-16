const tg = window.Telegram && window.Telegram.WebApp;

const statusEl = document.getElementById('status');
const scopesEl = document.getElementById('scopes');
const tokensEl = document.getElementById('tokens');
const hitsEl = document.getElementById('hits');

function extractCallbackToken() {
  const q = new URLSearchParams(window.location.search || '');
  const fromQuery = (q.get('oob') || '').trim().toLowerCase();
  if (/^[a-z0-9]{10,32}$/.test(fromQuery)) return fromQuery;
  const startParam = String(tg?.initDataUnsafe?.start_param || '').trim().toLowerCase();
  if (startParam.startsWith('oob_')) {
    const id = startParam.slice(4);
    if (/^[a-z0-9]{10,32}$/.test(id)) return id;
  }
  return null;
}

function renderList(el, items, emptyText, renderItem) {
  el.textContent = '';
  if (!items || !items.length) {
    const p = document.createElement('div');
    p.className = 'muted';
    p.textContent = emptyText;
    el.appendChild(p);
    return;
  }
  for (const item of items) {
    const row = document.createElement('div');
    row.style.marginBottom = '6px';
    row.textContent = renderItem(item);
    el.appendChild(row);
  }
}

function loadDashboard() {
  if (!tg || !tg.Serverless) {
    statusEl.textContent = 'Open this Mini App inside Telegram.';
    return;
  }
  statusEl.textContent = 'Loading...';
  tg.Serverless.call('dashboard', {}, (err, data) => {
    if (err || !data || data.error) {
      statusEl.textContent = (data && data.error) || 'Access denied (admin only).';
      return;
    }
    statusEl.textContent = 'Synced.';
    renderList(scopesEl, data.scopes, 'No scope configured (fail-closed).', (s) => `${s.target} (${s.kind})`);
    renderList(
      tokensEl,
      data.tokens,
      'No tokens minted yet.',
      (t) => `${t.tokenId} [${t.kind}] -> ${t.scopeTarget} (${t.active ? 'active' : 'revoked'}, hits: ${t.hitCount})`,
    );
    renderList(
      hitsEl,
      data.hits,
      'No interactions captured yet.',
      (h) => `${h.method} ${h.tokenId.slice(0, 8)} from ${h.sourceTag}`,
    );
  });
}

if (tg) tg.ready();
const callbackToken = extractCallbackToken();
if (callbackToken && tg && tg.Serverless) {
  statusEl.textContent = 'Callback received.';
  tg.Serverless.call('recordHit', { tokenId: callbackToken, method: 'GET', sourceTag: 'miniapp-callback' }, () => {
    statusEl.textContent = '{"ok":true}';
  });
} else {
  document.getElementById('refreshBtn').addEventListener('click', loadDashboard);
  loadDashboard();
}
