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
let selectedCell = null;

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

function renderSummary(c) {
  const box = $('summary');
  box.textContent = '';
  const items = [
    ['red', (c.BOLA_CONFIRMED || 0) + (c.BFLA || 0) + (c.VERB_BYPASS || 0), 'Bypass / High'],
    ['amber', (c.BOLA_LIKELY || 0) + (c.FIELD_LEAK || 0), 'Leak / Likely'],
    ['green', c.ENFORCED || 0, 'Enforced'],
  ];
  for (const [cls, num, label] of items) {
    const card = el('div', undefined, `stat ${cls}`);
    card.append(el('span', String(num), 'stat-num'), el('span', label, 'stat-label'));
    box.append(card);
  }
  box.hidden = false;
  $('copy-report').hidden = false;
  $('copy-status').textContent = '';
}

function renderMatrix() {
  const { run, cells, findings } = current;
  selectedCell = null;
  $('run-title').textContent = `Run ${run.id} · ${run.label} · ${run.hosts}`;
  renderSummary(run.counts || {});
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
          td.addEventListener('click', () => {
            if (selectedCell) selectedCell.classList.remove('selected');
            selectedCell = td;
            td.classList.add('selected');
            openFinding(finding);
          });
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

async function copyReport() {
  if (!current) return;
  const { run, findings } = current;
  const c = run.counts || {};
  const high = (c.BOLA_CONFIRMED || 0) + (c.BFLA || 0) + (c.VERB_BYPASS || 0);
  const med = (c.BOLA_LIKELY || 0) + (c.FIELD_LEAK || 0);
  const lines = [
    `# AuthDiff Report — Run \`${run.id}\``,
    '',
    `- **Label:** ${run.label}`,
    `- **Hosts:** ${run.hosts}`,
    `- **Summary:** ${high} bypass/high · ${med} leak/likely · ${c.ENFORCED || 0} enforced`,
    '',
  ];
  if (findings.length) {
    lines.push('| # | Verdict | OWASP | Method & Endpoint | Role | Triage |', '|---|---|---|---|---|---|');
    for (const f of findings) {
      lines.push(`| ${f.id} | ${f.verdict} | ${f.owasp} | ${f.method} ${f.path_template} | ${f.role} | ${f.triage} |`);
    }
  } else {
    lines.push('No authorization findings.');
  }
  const md = lines.join('\n');
  const out = $('copy-status');
  try {
    if (!navigator.clipboard?.writeText) throw new Error('Clipboard unavailable');
    await navigator.clipboard.writeText(md);
    out.textContent = 'Markdown report copied.';
  } catch {
    out.textContent = 'Copy blocked by webview; use /matrix or /finding in chat.';
  }
}

const DEMO_INSCOPE = {
  version: 1,
  agent: 'authdiff-agent/1.0',
  label: 'juice-shop os-lab run',
  roles: ['anon', 'user_a', 'user_b', 'admin'],
  admin_roles: ['admin'],
  created_at: '2026-12-16T00:00:00Z',
  records: [
    { req: 'basket-a', method: 'GET', url: 'http://192.168.56.10:3000/rest/basket/1', path_template: '/rest/basket/{id}', owner: 'user_a', admin_only: false, public: false, self: false, role: 'user_a', status: 200, body_len: 512, json_keys: ['data.id', 'data.UserId', 'data.Products'], body_sha256: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', denied_hint: false, sensitive_keys: [] },
    { req: 'basket-a', method: 'GET', url: 'http://192.168.56.10:3000/rest/basket/1', path_template: '/rest/basket/{id}', owner: 'user_a', admin_only: false, public: false, self: false, role: 'user_b', status: 200, body_len: 512, json_keys: ['data.id', 'data.UserId', 'data.Products'], body_sha256: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', denied_hint: false, sensitive_keys: [] },
    { req: 'basket-a', method: 'GET', url: 'http://192.168.56.10:3000/rest/basket/1', path_template: '/rest/basket/{id}', owner: 'user_a', admin_only: false, public: false, self: false, role: 'anon', status: 401, body_len: 32, json_keys: ['error'], body_sha256: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', denied_hint: true, sensitive_keys: [] },
    { req: 'basket-a', method: 'GET', url: 'http://192.168.56.10:3000/rest/basket/1', path_template: '/rest/basket/{id}', owner: 'user_a', admin_only: false, public: false, self: false, role: 'admin', status: 200, body_len: 512, json_keys: ['data.id', 'data.UserId', 'data.Products'], body_sha256: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', denied_hint: false, sensitive_keys: [] },
    { req: 'users-list', method: 'GET', url: 'http://192.168.56.10:3000/api/Users', path_template: '/api/Users', owner: null, admin_only: true, public: false, self: false, role: 'admin', status: 200, body_len: 1200, json_keys: ['data[].id', 'data[].email'], body_sha256: 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc', denied_hint: false, sensitive_keys: [] },
    { req: 'users-list', method: 'GET', url: 'http://192.168.56.10:3000/api/Users', path_template: '/api/Users', owner: null, admin_only: true, public: false, self: false, role: 'user_b', status: 200, body_len: 1200, json_keys: ['data[].id', 'data[].email', 'data[].passwordHash'], body_sha256: 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc', denied_hint: false, sensitive_keys: ['passwordHash', 'email'] },
    { req: 'users-list', method: 'GET', url: 'http://192.168.56.10:3000/api/Users', path_template: '/api/Users', owner: null, admin_only: true, public: false, self: false, role: 'anon', status: 401, body_len: 32, json_keys: ['error'], body_sha256: 'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd', denied_hint: true, sensitive_keys: [] },
    { req: 'products', method: 'GET', url: 'http://192.168.56.10:3000/api/Products', path_template: '/api/Products', owner: null, admin_only: false, public: true, self: false, role: 'anon', status: 200, body_len: 800, json_keys: ['data[].name', 'data[].price'], body_sha256: 'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee', denied_hint: false, sensitive_keys: [] },
  ],
};

const DEMO_OUTSCOPE = {
  version: 1,
  agent: 'authdiff-agent/1.0',
  label: 'unauthorized host test',
  roles: ['anon', 'admin'],
  admin_roles: ['admin'],
  created_at: '2026-12-16T00:00:00Z',
  records: [
    { req: 'ext-1', method: 'GET', url: 'https://example.com/api/users', path_template: '/api/users', owner: null, admin_only: true, public: false, self: false, role: 'anon', status: 200, body_len: 100, json_keys: ['id'], body_sha256: 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff', denied_hint: false, sensitive_keys: [] },
  ],
};

function loadDemo(sample, hint) {
  $('batch').value = JSON.stringify(sample, null, 2);
  $('upload-result').textContent = hint;
}

for (const b of document.querySelectorAll('nav button')) b.addEventListener('click', () => showTab(b.dataset.tab));
for (const b of document.querySelectorAll('[data-triage]')) b.addEventListener('click', () => triage(b.dataset.triage));
$('send').addEventListener('click', upload);
$('copy-report').addEventListener('click', copyReport);
$('demo-inscope').addEventListener('click', () => loadDemo(DEMO_INSCOPE, 'Loaded Juice Shop lab sample (192.168.56.10:3000). Press Analyse.'));
$('demo-outscope').addEventListener('click', () => loadDemo(DEMO_OUTSCOPE, 'Loaded out-of-scope sample (example.com). Press Analyse to test fail-closed refusal.'));

tg?.ready?.();
const startRun = new URLSearchParams(location.search).get('run') || tg?.initDataUnsafe?.start_param;
if (startRun && /^[a-f0-9]{12}$/.test(startRun)) openRun(startRun);
else loadRuns();
