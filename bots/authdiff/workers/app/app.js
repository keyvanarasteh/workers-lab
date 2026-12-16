// AuthDiff Mini App — the same file runs on Cloudflare Workers (fetch /tg/api/<name>) and on Telegram
// Serverless (Telegram.WebApp.Serverless.call). Every value is rendered with textContent, never innerHTML.
const tg = window.Telegram?.WebApp;
const $ = (id) => document.getElementById(id);
const isTgCloud = document.querySelector('meta[name="tg-api"]')?.content === 'tgcloud';

function call(name, payload = {}) {
  if (isTgCloud && tg?.Serverless && typeof tg.Serverless.call === 'function') {
    return new Promise((resolve, reject) => {
      tg.Serverless.call(name, payload, (err, res) => (err ? reject(new Error(err.message || String(err))) : resolve(res)));
    });
  }
  const headers = { 'content-type': 'application/json' };
  if (tg?.initData) headers.authorization = `tma ${tg.initData}`;
  return fetch(`/tg/api/${encodeURIComponent(name)}`, { method: 'POST', headers, body: JSON.stringify(payload) })
    .then(async (r) => {
      const body = await r.json().catch(() => ({}));
      if (!r.ok) throw new Error(body.detail || body.title || `HTTP ${r.status}`);
      return body.result ?? body;
    });
}

const CLASS = {
  BOLA_CONFIRMED: 'red', BFLA: 'red', VERB_BYPASS: 'red',
  BOLA_LIKELY: 'amber', FIELD_LEAK: 'amber',
  ENFORCED: 'green', PUBLIC: 'grey', BASELINE: 'grey', INCONCLUSIVE: 'grey',
};
const RANK = ['BOLA_CONFIRMED', 'BFLA', 'VERB_BYPASS', 'FIELD_LEAK', 'BOLA_LIKELY', 'ENFORCED', 'INCONCLUSIVE', 'BASELINE', 'PUBLIC'];
const SHORT = {
  BOLA_CONFIRMED: 'BOLA', BOLA_LIKELY: 'BOLA?', BFLA: 'BFLA', FIELD_LEAK: 'LEAK', VERB_BYPASS: 'VERB',
  ENFORCED: 'OK', PUBLIC: 'pub', BASELINE: 'base', INCONCLUSIVE: '?',
};

let current = null;
let selectedFinding = null;

function el(tag, text, cls) {
  const e = document.createElement(tag);
  if (text !== undefined) e.textContent = String(text);
  if (cls) e.className = cls;
  return e;
}

function showTab(name) {
  for (const b of document.querySelectorAll('nav button')) b.classList.toggle('active', b.dataset.tab === name);
  for (const s of document.querySelectorAll('section[id^="tab-"]')) s.hidden = s.id !== `tab-${name}`;
  if (name === 'runs') loadRuns();
  if (name === 'scope') loadScope();
}

function setStatus(text, ok = true) {
  const s = $('status');
  s.textContent = text;
  s.className = `pill ${ok ? 'ok' : 'bad'}`;
}

async function loadRuns() {
  const list = $('runs');
  list.textContent = '';
  try {
    const { runs } = await call('ad_runs');
    if (!runs.length) list.append(el('li', 'No runs yet. Run the local agent with --send, or use Upload.', 'muted'));
    for (const r of runs) {
      const c = r.counts || {};
      const red = (c.BOLA_CONFIRMED || 0) + (c.BFLA || 0) + (c.VERB_BYPASS || 0);
      const amber = (c.BOLA_LIKELY || 0) + (c.FIELD_LEAK || 0);
      const li = el('li');
      const b = el('button', `${r.id} · ${r.hosts} · ${new Date(r.created_at * 1000).toLocaleString()}`);
      b.addEventListener('click', () => openRun(r.id));
      li.append(b, el('span', ` red ${red} · amber ${amber} · ok ${c.ENFORCED || 0}`, 'muted'));
      list.append(li);
    }
    setStatus('Admin · connected');
  } catch (e) {
    setStatus(e.message, false);
  }
}

async function openRun(id) {
  showTab('heatmap');
  $('drawer').hidden = true;
  try {
    current = await call('ad_matrix', { run: id });
    renderMatrix();
    setStatus('Admin · connected');
  } catch (e) {
    $('run-title').textContent = e.message;
    setStatus(e.message, false);
  }
}

function renderMatrix() {
  const { run, cells, findings } = current;
  $('run-title').textContent = `Run ${run.id} · ${run.label} · ${run.hosts}`;
  const table = $('matrix');
  table.textContent = '';
  const head = el('tr');
  head.append(el('th', 'Endpoint'));
  for (const role of run.roles) head.append(el('th', role));
  table.append(head);

  const rows = new Map();
  for (const c of cells) {
    const key = `${c.method} ${c.path_template}`;
    if (!rows.has(key)) rows.set(key, new Map());
    const row = rows.get(key);
    const prev = row.get(c.role);
    if (!prev || RANK.indexOf(c.verdict) < RANK.indexOf(prev.verdict)) row.set(c.role, c);
  }
  for (const [key, row] of rows) {
    const tr = el('tr');
    tr.append(el('th', key, 'path'));
    for (const role of run.roles) {
      const cell = row.get(role);
      const td = el('td', cell ? SHORT[cell.verdict] : '', cell ? `v ${CLASS[cell.verdict]}` : '');
      if (cell) {
        td.title = cell.verdict;
        // a template row can hold several objects (basket/1, basket/2): the cell shows the worst one, matched by req
        const finding = findings.find((f) => f.req === cell.req && f.role === role && f.verdict === cell.verdict);
        if (finding) {
          td.tabIndex = 0;
          td.addEventListener('click', () => openFinding(finding));
        }
      }
      tr.append(td);
    }
    table.append(tr);
  }
}

const REPRO = {
  BOLA_CONFIRMED: 'Log in as ROLE and request the object owned by OWNER: the same body comes back.',
  BOLA_LIKELY: 'Log in as ROLE and request the object owned by OWNER: compare the fields.',
  BFLA: 'Log in as ROLE and call the admin-only endpoint: it answers 2xx.',
  FIELD_LEAK: 'Call the endpoint as ROLE: the answer holds sensitive keys.',
  VERB_BYPASS: 'As ROLE, GET is refused but another method succeeds on the same URL.',
};

function openFinding(f) {
  selectedFinding = f;
  $('drawer').hidden = false;
  $('drawer-title').textContent = `#${f.id} ${f.verdict} (${f.severity}, ${f.owasp}) · triage: ${f.triage}`;
  const dl = $('drawer-evidence');
  dl.textContent = '';
  for (const [k, v] of Object.entries(f.evidence || {})) dl.append(el('dt', k), el('dd', v));
  $('drawer-repro').textContent = (REPRO[f.verdict] || '').replace('ROLE', f.role).replace('OWNER', f.owner_role || 'another user');
}

async function triage(state) {
  if (!selectedFinding) return;
  try {
    await call('ad_triage', { id: selectedFinding.id, triage: state });
    selectedFinding.triage = state;
    openFinding(selectedFinding);
  } catch (e) {
    $('drawer-repro').textContent = e.message;
  }
}

async function loadScope() {
  const scope = $('scope');
  const refusals = $('refusals');
  scope.textContent = '';
  refusals.textContent = '';
  try {
    const s = await call('ad_scope');
    if (!s.scope.length) scope.append(el('li', 'EMPTY — every analysis is refused (fail-closed).', 'bad'));
    for (const h of s.scope) scope.append(el('li', h));
    const r = await call('ad_rejections');
    if (!r.rows.length) refusals.append(el('li', 'No refusals.', 'muted'));
    for (const row of r.rows) {
      const at = new Date(row.created_at * 1000).toLocaleString();
      refusals.append(el('li', `${at} · ${row.action} · ${row.target || '-'} · ${row.result}`));
    }
  } catch (e) {
    scope.append(el('li', e.message, 'bad'));
  }
}

async function upload() {
  const out = $('upload-result');
  out.textContent = 'Checking…';
  try {
    let batch;
    try {
      batch = JSON.parse($('batch').value);
    } catch {
      out.textContent = 'This is not valid JSON.';
      return;
    }
    const r = await call('ad_upload', { batch });
    if (r.ok) {
      out.textContent = `Accepted: run ${r.run}`;
      openRun(r.run);
    } else {
      out.textContent = `Refused: ${r.code} — ${r.message}`;
    }
  } catch (e) {
    out.textContent = e.message;
  }
}

for (const b of document.querySelectorAll('nav button')) b.addEventListener('click', () => showTab(b.dataset.tab));
for (const b of document.querySelectorAll('[data-triage]')) b.addEventListener('click', () => triage(b.dataset.triage));
$('send').addEventListener('click', upload);

tg?.ready?.();
const startRun = new URLSearchParams(location.search).get('run') || tg?.initDataUnsafe?.start_param;
if (startRun && /^[a-f0-9]{12}$/.test(startRun)) openRun(startRun);
else loadRuns();
