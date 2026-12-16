const tg = window.Telegram && window.Telegram.WebApp;
if (tg) tg.ready();

const statusEl = document.getElementById('status');
const domainsEl = document.getElementById('domains');
const subdomainsEl = document.getElementById('subdomains');
const lookupsEl = document.getElementById('lookups');

function renderList(el, items, emptyText, format) {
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
    row.textContent = format(item);
    el.appendChild(row);
  }
}

async function loadSummary() {
  statusEl.textContent = 'Loading...';
  try {
    const res = await fetch('/endpoints/summary', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Telegram-Init-Data': tg ? tg.initData : '',
      },
      body: JSON.stringify({}),
    });
    const data = await res.json();
    if (!res.ok || data.error) {
      statusEl.textContent = data.error || 'Access denied (admin only).';
      return;
    }
    statusEl.textContent = 'Synced.';
    renderList(domainsEl, data.domains, 'No root domains allow-listed.', (d) => d.rootDomain);
    renderList(subdomainsEl, data.subdomains, 'No subdomains discovered yet.', (s) => `${s.subdomain} [${s.status}]`);
    renderList(lookupsEl, data.lookups, 'No IP lookups recorded.', (l) => `${l.ip} (IPv${l.version}) — ${l.verdict.toUpperCase()} (${l.org}, ${l.country})`);
  } catch {
    statusEl.textContent = 'Failed to load summary.';
  }
}

document.getElementById('refreshBtn').addEventListener('click', loadSummary);
loadSummary();
