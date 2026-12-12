const tg = window.Telegram?.WebApp;
if (tg) tg.ready();

const statePill = document.getElementById('state-pill');
const progressText = document.getElementById('progress-text');
const catalogList = document.getElementById('catalog-list');
const searchInput = document.getElementById('search');
const filterButtons = Array.from(document.querySelectorAll('.filters button'));

let allItems = [];
let activeCourse = 'ALL';

// Three ways in, and the server decides who you are every time:
//   inside Telegram  Authorization: tma <initData>   (Telegram signed this launch)
//   Login Widget     Authorization: Bearer <token>   (Telegram signed the login; the Worker issued the token)
//   email PIN        Authorization: Bearer <token>   (Cloudflare Access proved the email; /link proved the account)
const inTelegram = Boolean(tg?.initData);
const KEY = 'workers-lab.session';
const meta = (name) => document.querySelector(`meta[name="${name}"]`)?.content || '';
const $ = (id) => document.getElementById(id);

function authorization() {
  if (inTelegram) return `tma ${tg.initData}`;
  const token = sessionStorage.getItem(KEY);
  return token ? `Bearer ${token}` : '';
}

async function post(path, payload, headers = {}) {
  const res = await fetch(path, {
    method: 'POST',
    headers: { 'content-type': 'application/json', ...headers },
    body: JSON.stringify(payload),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(body.title || `Request failed (${res.status})`), { status: res.status });
  return body;
}

/** The engine wraps an endpoint's answer: { ok, result }. */
async function api(name, payload = {}) {
  return (await post(`/tg/api/${name}`, payload, { authorization: authorization() })).result;
}

function fail(message) {
  $('error').textContent = message;
  $('error').hidden = !message;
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
    const names = item.open ? item.takers.map((t) => t.github) : item.github ? [item.github] : [];
    const state = item.status === 'unknown' ? 'status unavailable' : item.open ? 'open to everyone' : item.status;
    meta.textContent = `${item.course} · ${state}${names.length ? ` (${names.map((n) => `@${n}`).join(', ')})` : ''}`;
    left.append(title, meta);
    li.appendChild(left);

    if (item.status === 'available') {
      const a = document.createElement('a');
      a.className = 'reserve-link';
      a.href = `https://github.com/keyvanarasteh/workers-lab/new/master/reservations?filename=${encodeURIComponent(item.id)}${item.open ? '-YOUR-GITHUB-USERNAME' : ''}.json`;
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

async function load() {
  fail('');
  $('login').hidden = true;
  $('link').hidden = true;
  try {
    const cat = await api('hubCatalog');
    allItems = Array.isArray(cat.items) ? cat.items : [];
    renderCatalog();
    statePill.textContent = cat.live ? 'Ready' : 'Reservations unavailable';
  } catch (err) {
    if (!inTelegram && err.status === 401) {
      sessionStorage.removeItem(KEY);
      return showLogin();
    }
    statePill.textContent = 'Offline';
    catalogList.textContent = 'Could not load catalog.';
    return fail(err.message);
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
    $('logout').hidden = inTelegram;
  } catch (err) {
    progressText.textContent = 'Could not load your progress.';
    fail(err.message);
  }
}

function showLogin() {
  statePill.textContent = 'Signed out';
  progressText.textContent = 'Sign in to see your progress.';
  catalogList.textContent = 'Sign in to see the catalog.';
  $('logout').hidden = true;
  $('login').hidden = false;
}

/** telegram-widget.js is loaded only when needed; Telegram.Login.auth opens Telegram's own window. */
function loadWidget() {
  if (window.Telegram?.Login) return Promise.resolve();
  return new Promise((resolve, reject) => {
    const script = document.createElement('script');
    script.src = 'https://telegram.org/js/telegram-widget.js?22';
    script.onload = () => resolve();
    script.onerror = () => reject(new Error('Could not load Telegram sign-in.'));
    document.head.append(script);
  });
}

async function telegramLogin() {
  fail('');
  if (!meta('tg-bot-id')) return fail('Telegram sign-in is not set up.');
  $('tg-login').disabled = true;
  try {
    await loadWidget();
    const user = await new Promise((resolve) => {
      window.Telegram.Login.auth({ bot_id: meta('tg-bot-id'), request_access: 'write' }, resolve);
    });
    if (!user) return;
    sessionStorage.setItem(KEY, (await post('/tg/auth/telegram', user)).token);
    await load();
  } catch (err) {
    fail(err.message);
  } finally {
    $('tg-login').disabled = false;
  }
}

async function linkSubmit(event) {
  event.preventDefault();
  fail('');
  try {
    // Same origin: the browser sends the Access cookie, so the Worker sees the confirmed email.
    sessionStorage.setItem(KEY, (await post('/tg/auth/pin/link', { code: $('link-code').value })).token);
    await load();
  } catch (err) {
    fail(err.message);
  }
}

async function logout() {
  const auth = authorization();
  sessionStorage.removeItem(KEY);
  if (auth) await post('/tg/auth/logout', {}, { authorization: auth }).catch(() => {});
  showLogin();
}

/** Without a Cloudflare Access application the PIN route answers 404: hide the button instead of leaving it dead. */
async function offerPin() {
  try {
    const res = await fetch('/tg/auth/pin', { redirect: 'manual' });
    $('pin-login').hidden = res.status === 404;
  } catch {
    $('pin-login').hidden = true;
  }
}

$('tg-login').addEventListener('click', telegramLogin);
$('link-form').addEventListener('submit', linkSubmit);
$('logout').addEventListener('click', logout);
$('open-bot').href = meta('tg-bot') ? `https://t.me/${encodeURIComponent(meta('tg-bot'))}` : '#';

// A PIN sign-in comes back with the token, or with "link first", in the fragment. Read it, then wipe it.
const fragment = new URLSearchParams(location.hash.slice(1));
if (fragment.get('token')) sessionStorage.setItem(KEY, fragment.get('token'));
if (location.hash && !inTelegram) history.replaceState(null, '', location.pathname + location.search);

if (inTelegram) {
  load();
} else {
  offerPin();
  if (fragment.get('pin') === 'link') {
    showLogin();
    $('login').hidden = true;
    $('link').hidden = false;
  } else if (authorization()) {
    load();
  } else {
    showLogin();
  }
}
