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
  })
    .then(async (r) => {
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

function renderList(el, rows, emptyText) {
  el.textContent = '';
  if (!rows.length) {
    const p = document.createElement('div');
    p.className = 'item';
    p.textContent = emptyText;
    el.appendChild(p);
    return;
  }
  for (const r of rows) el.appendChild(r);
}

async function refresh() {
  try {
    const data = await callApi('dashboard', {});
    badge.textContent = tg?.Serverless ? 'tgcloud · Live' : 'Workers · Live';
    document.getElementById('m-domains').textContent = String(data.domains.length);
    document.getElementById('m-cidrs').textContent = `${data.cidr.ipv4Count} / ${data.cidr.ipv6Count}`;
    document.getElementById('m-sha').textContent = String(data.cidr.sha256 || '').slice(0, 10);

    const domEl = document.getElementById('domain-list');
    renderList(
      domEl,
      data.domains.map((d) => {
        const div = document.createElement('div');
        div.className = 'item';
        const score = d.last_score ?? d.lastScore;
        const grade = d.last_grade ?? d.lastGrade ?? '-';
        const label = document.createElement('span');
        label.textContent = `${d.domain} — ${score != null ? `${score}/100 (${grade})` : 'pending'}`;
        const rm = document.createElement('button');
        rm.textContent = 'Remove';
        rm.addEventListener('click', async () => {
          await callApi('allow', { action: 'remove', domain: d.domain });
          refresh();
        });
        div.append(label, rm);
        return div;
      }),
      'Allow-list is empty (fail-closed). Add an authorized domain above.',
    );

    const logEl = document.getElementById('log-list');
    renderList(
      logEl,
      (data.logs || []).slice(0, 10).map((l) => {
        const div = document.createElement('div');
        div.className = 'item';
        div.textContent = `[${l.decision}] ${l.action} · ${l.target} — ${l.detail}`;
        return div;
      }),
      'No audit activity recorded yet.',
    );
  } catch (err) {
    badge.textContent = 'Admin sign-in needed';
    showOut('audit-out', `Notice: ${err.message}`);
  }
}

document.getElementById('btn-add').addEventListener('click', async () => {
  const domain = document.getElementById('domain-input').value.trim();
  try {
    await callApi('allow', { action: 'add', domain });
    document.getElementById('domain-input').value = '';
    await refresh();
  } catch (err) {
    showOut('audit-out', `Error: ${err.message}`);
  }
});

document.getElementById('btn-audit').addEventListener('click', async () => {
  const domain = document.getElementById('domain-input').value.trim();
  try {
    const res = await callApi('audit', { domain });
    showOut('audit-out', JSON.stringify(res, null, 2));
    await refresh();
  } catch (err) {
    showOut('audit-out', `Error: ${err.message}`);
  }
});

document.getElementById('btn-gen').addEventListener('click', async () => {
  const format = document.getElementById('fw-format').value;
  const domain = document.getElementById('gen-domain').value.trim();
  try {
    const res = await callApi('genfw', { format, domain });
    showOut('gen-out', res.config);
  } catch (err) {
    showOut('gen-out', `Error: ${err.message}`);
  }
});

document.getElementById('btn-lint').addEventListener('click', async () => {
  const rules = document.getElementById('lint-input').value;
  try {
    const res = await callApi('lintfw', { rules });
    const lines = [`Risk: ${res.risk} (Lines: ${res.linesChecked})`, ''];
    for (const f of res.findings) lines.push(`[${f.severity}] ${f.code} L${f.line}: ${f.title}\n  Fix: ${f.fix}`);
    showOut('lint-out', lines.join('\n'));
  } catch (err) {
    showOut('lint-out', `Error: ${err.message}`);
  }
});

if (tg) tg.ready();
refresh();
