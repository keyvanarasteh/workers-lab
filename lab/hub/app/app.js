const tg = window.Telegram?.WebApp;
if (tg) tg.ready();

const statePill = document.getElementById('state-pill');
const progressText = document.getElementById('progress-text');
const catalogList = document.getElementById('catalog-list');
const searchInput = document.getElementById('search');
const filterButtons = Array.from(document.querySelectorAll('.filters button'));

let allItems = [];
let activeCourse = 'ALL';

async function api(name, payload = {}) {
  const res = await fetch(`/tg/api/${name}`, {
    method: 'POST',
    headers: {
      'content-type': 'application/json',
      ...(tg?.initData ? { 'x-telegram-init-data': tg.initData } : {}),
    },
    body: JSON.stringify(payload),
  });
  if (!res.ok) throw new Error(`${name}: ${res.status}`);
  return res.json();
}

function renderCatalog() {
  const q = searchInput.value.trim().toLowerCase();
  const filtered = allItems.filter((item) => {
    if (activeCourse !== 'ALL' && item.course !== activeCourse) return false;
    if (!q) return true;
    return `${item.id} ${item.title} ${item.status}`.toLowerCase().includes(q);
  });

  catalogList.textContent = '';
  if (filtered.length === 0) {
    const empty = document.createElement('li');
    empty.className = 'muted';
    empty.textContent = 'No matching tasks.';
    catalogList.appendChild(empty);
    return;
  }

  for (const item of filtered) {
    const li = document.createElement('li');
    li.className = 'item';

    const left = document.createElement('div');
    const title = document.createElement('div');
    title.className = 'item-title';
    title.textContent = `${item.id} — ${item.title}`;
    const meta = document.createElement('div');
    meta.className = 'item-meta';
    meta.textContent = `${item.course} · ${item.status === 'unknown' ? 'status unavailable' : item.status}${item.github ? ` (@${item.github})` : ''}`;
    left.append(title, meta);
    li.appendChild(left);

    if (item.status === 'available') {
      const a = document.createElement('a');
      a.className = 'reserve-link';
      a.href = `https://github.com/keyvanarasteh/workers-lab/new/master/reservations?filename=${encodeURIComponent(item.id)}.json`;
      a.target = '_blank';
      a.rel = 'noopener noreferrer';
      a.textContent = 'Reserve →';
      li.appendChild(a);
    }

    catalogList.appendChild(li);
  }
}

for (const btn of filterButtons) {
  btn.addEventListener('click', () => {
    for (const b of filterButtons) b.classList.remove('active');
    btn.classList.add('active');
    activeCourse = btn.dataset.course || 'ALL';
    renderCatalog();
  });
}

searchInput.addEventListener('input', renderCatalog);

(async () => {
  try {
    const cat = await api('hubCatalog');
    allItems = Array.isArray(cat.items) ? cat.items : [];
    renderCatalog();
    statePill.textContent = cat.live ? 'Ready' : 'Reservations unavailable';
  } catch (err) {
    statePill.textContent = 'Offline';
    catalogList.textContent = 'Could not load catalog.';
  }

  try {
    const prog = await api('hubMyProgress');
    if (!prog.github) {
      progressText.textContent = 'Send /github <username> to the bot, then reopen this page.';
    } else if (prog.items.length) {
      progressText.textContent = `@${prog.github}: ${prog.items.map((i) => `${i.id} (${i.status})`).join(', ')}`;
    } else {
      progressText.textContent = prog.live
        ? `@${prog.github}: no reservation yet.`
        : `@${prog.github}: reservation data is unavailable right now.`;
    }
  } catch {
    progressText.textContent = 'Sign in via Telegram to view your personal progress.';
  }
})();
