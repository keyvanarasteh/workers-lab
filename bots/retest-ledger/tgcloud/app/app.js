const tg = window.Telegram?.WebApp;
const statusEl = document.getElementById('status');
const scopeEl = document.getElementById('scope');
const findingsEl = document.getElementById('findings');
const attestBox = document.getElementById('attest-box');
const attestOut = document.getElementById('attest-out');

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

function act(action, id) {
  tg.Serverless.call('act', { action, id }, (err, data) => {
    if (err) {
      statusEl.textContent = err.message || 'Action refused.';
      return;
    }
    if (action === 'attest' && data?.markdown) {
      attestBox.hidden = false;
      attestOut.textContent = data.markdown;
    }
    load();
  });
}

function render(data) {
  statusEl.textContent = `Scope domains: ${data.scope.length} · Findings: ${data.findings.length}`;
  clear(scopeEl);
  if (!data.scope.length) {
    emptyRow(scopeEl, 'Scope is empty (fail closed).');
  } else {
    for (const s of data.scope) {
      const li = document.createElement('li');
      li.textContent = s.note ? `${s.domain} — ${s.note}` : s.domain;
      scopeEl.append(li);
    }
  }

  clear(findingsEl);
  if (!data.findings.length) {
    emptyRow(findingsEl, 'No confidential findings recorded.');
  } else {
    for (const f of data.findings) {
      const li = document.createElement('li');
      li.className = 'row';
      const info = document.createElement('span');
      info.textContent = `[${f.severity}] ${f.status} — ${f.title} (${f.checkKind})`;
      const actions = document.createElement('div');
      actions.className = 'actions';
      actions.append(
        makeBtn('Retest', '', () => act('retest', f.id)),
        makeBtn('Attest', 'ghost', () => act('attest', f.id)),
      );
      li.append(info, actions);
      findingsEl.append(li);
    }
  }
}

function load() {
  tg.Serverless.call('dashboard', {}, (err, data) => {
    if (err || !data?.ok) {
      statusEl.textContent = err?.message || 'Admins only.';
      return;
    }
    render(data);
  });
}

if (tg?.initData) {
  tg.ready();
  load();
}
