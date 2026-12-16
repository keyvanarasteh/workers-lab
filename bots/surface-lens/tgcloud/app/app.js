const tg = window.Telegram?.WebApp;
const badge = document.getElementById('badge');

function callApi(name, payload = {}) {
  if (tg?.Serverless && typeof tg.Serverless.call === 'function') {
    return new Promise((resolve, reject) => {
      tg.Serverless.call(name, payload, (err, res) => (err ? reject(new Error(err.message || String(err))) : resolve(res)));
    });
  }
  const headers = { 'content-type': 'application/json' };
  if (tg?.initData) headers.authorization = `tma ${tg.initData}`;
  return fetch(`/tg/api/${encodeURIComponent(name)}`, {
    method: 'POST',
    headers,
    body: JSON.stringify(payload),
  }).then(async (r) => {
    const body = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(body.detail || body.error || `HTTP ${r.status}`);
    return body.result ?? body;
  });
}

function showOut(id, text) {
  const el = document.getElementById(id);
  el.textContent = text;
  el.classList.remove('hidden');
}

function renderList(el, nodes, emptyText) {
  el.textContent = '';
  if (!nodes.length) {
    const div = document.createElement('div');
    div.className = 'item';
    div.textContent = emptyText;
    el.appendChild(div);
    return;
  }
  for (const n of nodes) el.appendChild(n);
}

async function refresh() {
  try {
    const data = await callApi('dashboard', {});
    badge.textContent = tg?.Serverless ? 'tgcloud · Admin' : 'Workers · Admin';
    document.getElementById('m-scope').textContent = String(data.scope.length);
    document.getElementById('m-findings').textContent = String(data.findings.length);
    document.getElementById('m-logs').textContent = String(data.logs.length);

    renderList(
      document.getElementById('scope-list'),
      data.scope.map((s) => {
        const div = document.createElement('div');
        div.className = 'item';
        const span = document.createElement('span');
        span.textContent = `${s.entry} [${s.kind}]`;
        const rm = document.createElement('button');
        rm.textContent = 'Remove';
        rm.addEventListener('click', async () => {
          await callApi('scope', { action: 'remove', entry: s.entry });
          refresh();
        });
        div.append(span, rm);
        return div;
      }),
      'Scope is EMPTY (fail-closed). Zero target operations allowed.',
    );

    renderList(
      document.getElementById('findings-list'),
      data.findings.slice(0, 15).map((f) => {
        const div = document.createElement('div');
        div.className = 'item';
        const span = document.createElement('span');
        span.textContent = `[${f.severity}] ${f.code} (${f.target}) — ${f.title} [${f.status}]`;
        const acts = document.createElement('div');
        acts.className = 'actions';
        for (const [label, st] of [['Confirm', 'confirmed'], ['FP', 'fp'], ['Resolve', 'resolved']]) {
          const b = document.createElement('button');
          b.textContent = label;
          b.addEventListener('click', async () => {
            await callApi('triage', { id: f.id, status: st });
            refresh();
          });
          acts.appendChild(b);
        }
        div.append(span, acts);
        return div;
      }),
      'No confidential findings recorded yet.',
    );

    renderList(
      document.getElementById('log-list'),
      data.logs.slice(0, 12).map((l) => {
        const div = document.createElement('div');
        div.className = 'item';
        div.textContent = `[${l.decision}] ${l.action} → ${l.target} (${l.detail})`;
        return div;
      }),
      'No audit log events yet.',
    );
  } catch (err) {
    badge.textContent = 'Admin-only';
    showOut('inspect-out', `Notice: ${err.message}`);
  }
}

document.getElementById('btn-scope-add').addEventListener('click', async () => {
  const entry = document.getElementById('scope-input').value.trim();
  try {
    await callApi('scope', { action: 'add', entry });
    document.getElementById('scope-input').value = '';
    await refresh();
  } catch (err) {
    showOut('inspect-out', `Error: ${err.message}`);
  }
});

document.getElementById('btn-inspect').addEventListener('click', async () => {
  const url = document.getElementById('inspect-url').value.trim();
  try {
    const res = await callApi('inspect', { url });
    showOut('inspect-out', JSON.stringify(res, null, 2));
    await refresh();
  } catch (err) {
    showOut('inspect-out', `Refused / Error: ${err.message}`);
  }
});

document.getElementById('btn-offline').addEventListener('click', async () => {
  const rawHeaders = document.getElementById('raw-headers').value;
  try {
    const res = await callApi('offlineAnalyze', { rawHeaders });
    const lines = [`Score: ${res.score}/100 (Grade ${res.grade}) · Findings: ${res.findings.length}`, ''];
    for (const f of res.findings) lines.push(`[${f.severity}] ${f.code}: ${f.title}\n  Fix: ${f.remediation}`);
    showOut('offline-out', lines.join('\n'));
  } catch (err) {
    showOut('offline-out', `Error: ${err.message}`);
  }
});

if (tg) tg.ready();
refresh();
