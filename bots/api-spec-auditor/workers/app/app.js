'use strict';

const tg = window.Telegram && window.Telegram.WebApp;
const inTelegram = Boolean(tg && tg.initData);
const meta = (name) => (document.querySelector(`meta[name="${name}"]`) || {}).content || '';
const IS_TGCLOUD = meta('tg-api') === 'tgcloud';
const SESSION_KEY = 'workers-lab.session';

const $ = (id) => document.getElementById(id);
let state = { scopes: [], specs: [], findings: [], logs: [] };

const DEMO_OPENAPI = JSON.stringify({
  openapi: '3.0.3',
  info: { title: 'Demo Billing API', version: '2.0.0' },
  servers: [{ url: 'http://api.demo.example' }],
  components: {
    securitySchemes: {
      queryKey: { type: 'apiKey', in: 'query', name: 'api_key' },
    },
  },
  paths: {
    '/v1/users': {
      get: {
        deprecated: true,
        responses: {
          '200': {
            content: {
              'application/json': {
                schema: {
                  type: 'array',
                  items: {
                    type: 'object',
                    properties: { id: { type: 'integer' }, email: { type: 'string' }, passwordHash: { type: 'string' } },
                  },
                },
              },
            },
          },
        },
      },
    },
    '/v2/users/{userId}': {
      patch: {
        parameters: [{ name: 'userId', in: 'path', schema: { type: 'integer' } }],
        requestBody: {
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: { displayName: { type: 'string' }, role: { type: 'string' }, isAdmin: { type: 'boolean' } },
              },
            },
          },
        },
        responses: { '200': { description: 'OK' } },
      },
    },
    '/admin/export': {
      post: { responses: { '200': { description: 'Exported' } } },
    },
  },
}, null, 2);

const DEMO_GRAPHQL = `type User {
  id: ID!
  email: String!
  passwordHash: String!
  apiKey: String
}

input UpdateUserInput {
  displayName: String
  role: String
  isAdmin: Boolean
}

type Query {
  users: [User!]!
  legacySearch(q: String): [User!]! @deprecated
}

type Mutation {
  updateUser(input: UpdateUserInput!): User
  deleteAllUsers: Boolean
}`;

function showBanner(msg, isOk = false) {
  const b = $('banner');
  b.textContent = msg;
  b.className = isOk ? 'banner ok' : 'banner';
  b.hidden = !msg;
}

function endpointName(base) {
  if (IS_TGCLOUD) return base;
  return `asa${base[0].toUpperCase()}${base.slice(1)}`;
}

async function apiCall(base, payload = {}) {
  const name = endpointName(base);
  if (IS_TGCLOUD) {
    return new Promise((resolve, reject) => {
      if (!tg || !tg.Serverless) return reject(new Error('Open inside Telegram Mini App.'));
      tg.Serverless.call(name, payload, (err, data) => {
        if (err) return reject(new Error(err.message || 'Endpoint error'));
        resolve(data);
      });
    });
  }
  const auth = inTelegram ? `tma ${tg.initData}` : (sessionStorage.getItem(SESSION_KEY) ? `Bearer ${sessionStorage.getItem(SESSION_KEY)}` : '');
  const res = await fetch(`/tg/api/${encodeURIComponent(name)}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: auth },
    body: JSON.stringify(payload),
  });
  const body = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(body.title || body.detail || `HTTP ${res.status}`);
  return body.result;
}

function renderDashboard() {
  const counts = { critical: 0, high: 0, medium: 0, low: 0 };
  for (const f of state.findings) {
    if (f.status !== 'false_positive' && counts[f.severity] !== undefined) counts[f.severity] += 1;
  }
  $('k-crit').textContent = String(counts.critical);
  $('k-high').textContent = String(counts.high);
  $('k-med').textContent = String(counts.medium);
  $('k-low').textContent = String(counts.low);
  $('k-scope').textContent = String(state.scopes.length);

  const scopeList = $('scope-list');
  scopeList.replaceChildren();
  if (!state.scopes.length) {
    const li = document.createElement('li');
    li.textContent = 'Empty scope allow-list (fail-closed): remote URL fetches are blocked.';
    scopeList.append(li);
  } else {
    for (const s of state.scopes) {
      const li = document.createElement('li');
      const label = document.createElement('span');
      label.textContent = s.note ? `${s.pattern} — ${s.note}` : s.pattern;
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.className = 'btn btn-sm btn-danger';
      btn.textContent = 'Remove';
      btn.addEventListener('click', () => mutateScope('del', s.pattern));
      li.append(label, btn);
      scopeList.append(li);
    }
  }

  renderFindings();

  const sel = $('report-spec');
  const prevVal = sel.value;
  sel.replaceChildren();
  for (const sp of state.specs) {
    const opt = document.createElement('option');
    opt.value = sp.name;
    opt.textContent = `${sp.name} (${sp.spec_kind || sp.specKind || 'spec'})`;
    sel.append(opt);
  }
  if (prevVal) sel.value = prevVal;

  const logList = $('audit-log-list');
  logList.replaceChildren();
  if (!state.logs.length) {
    const li = document.createElement('li');
    li.textContent = 'No audit events recorded yet.';
    logList.append(li);
  } else {
    for (const l of state.logs) {
      const li = document.createElement('li');
      const left = document.createElement('span');
      left.textContent = `[${l.outcome}] ${l.action} → ${l.target}`;
      const right = document.createElement('small');
      right.className = 'muted';
      right.textContent = l.detail || '';
      li.append(left, right);
      logList.append(li);
    }
  }
}

function renderFindings() {
  const filter = $('sev-filter').value;
  const host = $('findings-list');
  host.replaceChildren();
  const rows = state.findings.filter((f) => filter === 'all' || f.severity === filter);
  if (!rows.length) {
    const p = document.createElement('p');
    p.className = 'muted';
    p.textContent = 'No matching findings.';
    host.append(p);
    return;
  }
  for (const f of rows) {
    const card = document.createElement('div');
    card.className = `finding sev-${f.severity}`;

    const head = document.createElement('div');
    head.className = 'finding-head';
    const title = document.createElement('span');
    title.textContent = `[${f.severity.toUpperCase()}] ${f.owasp} · ${f.title}`;
    const st = document.createElement('span');
    st.className = 'pill pill-muted';
    st.textContent = f.status;
    head.append(title, st);

    const ep = document.createElement('div');
    ep.className = 'finding-ep';
    ep.textContent = `${f.spec_name || f.specName || ''} · ${f.endpoint} (${f.rule_id || f.ruleId || ''})`;

    const desc = document.createElement('p');
    desc.className = 'finding-desc';
    desc.textContent = f.detail;

    const rem = document.createElement('p');
    rem.className = 'finding-rem';
    rem.textContent = `Remediation: ${f.remediation}`;

    const actions = document.createElement('div');
    actions.className = 'row';
    for (const [label, status] of [['Confirm', 'confirmed'], ['Accept', 'accepted'], ['False Pos', 'false_positive']]) {
      const b = document.createElement('button');
      b.type = 'button';
      b.className = 'btn btn-sm';
      b.textContent = label;
      b.addEventListener('click', () => triageFinding(f.id, status));
      actions.append(b);
    }
    const del = document.createElement('button');
    del.type = 'button';
    del.className = 'btn btn-sm btn-danger';
    del.textContent = 'Delete';
    del.addEventListener('click', () => triageFinding(f.id, null, 'delete'));
    actions.append(del);

    card.append(head, ep, desc, rem, actions);
    host.append(card);
  }
}

async function refresh() {
  try {
    state = await apiCall('dashboard', {});
    $('auth-pill').textContent = 'Admin Verified';
    $('auth-pill').className = 'pill pill-ok';
    showBanner('');
    renderDashboard();
  } catch (e) {
    $('auth-pill').textContent = 'Access Blocked';
    $('auth-pill').className = 'pill pill-err';
    showBanner(e.message || 'Open this Mini App from Telegram as an authorized admin.');
  }
}

async function mutateScope(action, pattern, note = '') {
  showBanner('');
  try {
    await apiCall('scope', { action, pattern, note });
    showBanner(action === 'del' ? `Removed scope: ${pattern}` : `Added scope: ${pattern}`, true);
    await refresh();
  } catch (e) {
    showBanner(e.message);
  }
}

async function triageFinding(id, status, action = 'status') {
  showBanner('');
  try {
    await apiCall('triage', { id, status, action });
    await refresh();
  } catch (e) {
    showBanner(e.message);
  }
}

async function runAudit() {
  showBanner('');
  const name = $('spec-name').value.trim() || 'pasted-spec';
  const url = $('spec-url').value.trim();
  const specText = $('spec-text').value.trim();
  try {
    const res = await apiCall('audit', { name, url, specText });
    const box = $('audit-result');
    box.replaceChildren();
    const h = document.createElement('h2');
    h.textContent = `Audit Complete: ${res.specName} (${res.summary.specKind})`;
    const p = document.createElement('p');
    p.className = 'muted';
    p.textContent = `SHA-256: ${res.specHash.slice(0, 16)} · Endpoints: ${res.summary.endpoints.length} · Critical: ${res.summary.counts.critical}, High: ${res.summary.counts.high}, Medium: ${res.summary.counts.medium}, Low: ${res.summary.counts.low}`;
    box.append(h, p);
    if (res.diff && res.diff.hasCriticalDrift) {
      const d = document.createElement('p');
      d.textContent = `Spec Drift Detected! +${res.diff.addedUnauthenticated.length} unauthenticated endpoints, ${res.diff.removedAuth.length} auth removed.`;
      box.append(d);
    }
    box.hidden = false;
    showBanner(`Audited "${res.specName}": ${res.findings.length} finding(s) recorded.`, true);
    await refresh();
  } catch (e) {
    showBanner(e.message);
  }
}

async function generateReport() {
  showBanner('');
  const name = $('report-spec').value;
  if (!name) return showBanner('Audit at least one spec first.');
  try {
    const res = await apiCall('report', { name });
    $('report-out').textContent = res.markdown;
  } catch (e) {
    showBanner(e.message);
  }
}

function setupUi() {
  if (inTelegram) {
    tg.ready();
    tg.expand();
  }
  for (const btn of document.querySelectorAll('.tab')) {
    btn.addEventListener('click', () => {
      for (const b of document.querySelectorAll('.tab')) b.classList.toggle('active', b === btn);
      for (const p of document.querySelectorAll('.panel')) p.hidden = p.id !== `panel-${btn.dataset.tab}`;
    });
  }
  $('btn-demo-oa').addEventListener('click', () => {
    $('spec-name').value = 'demo-billing';
    $('spec-url').value = '';
    $('spec-text').value = DEMO_OPENAPI;
  });
  $('btn-demo-gql').addEventListener('click', () => {
    $('spec-name').value = 'demo-graphql';
    $('spec-url').value = '';
    $('spec-text').value = DEMO_GRAPHQL;
  });
  $('btn-audit').addEventListener('click', runAudit);
  $('sev-filter').addEventListener('change', renderFindings);
  $('btn-report').addEventListener('click', generateReport);
  $('btn-copy-report').addEventListener('click', () => {
    navigator.clipboard?.writeText($('report-out').textContent || '').then(() => showBanner('Report copied to clipboard.', true));
  });
  $('scope-form').addEventListener('submit', (ev) => {
    ev.preventDefault();
    const pat = $('scope-pattern').value.trim();
    const note = $('scope-note').value.trim();
    if (!pat) return;
    $('scope-pattern').value = '';
    $('scope-note').value = '';
    mutateScope('add', pat, note);
  });
  refresh();
}

setupUi();
