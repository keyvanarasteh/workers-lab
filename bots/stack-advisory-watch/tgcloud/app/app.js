const tg = window.Telegram?.WebApp;
const status = document.getElementById('status');
const list = document.getElementById('list');

// textContent only: advisory text from OSV is never parsed as HTML.
function render(findings) {
  list.replaceChildren();
  for (const f of findings) {
    const li = document.createElement('li');
    const score = document.createElement('span');
    score.className = 'score';
    score.textContent = String(f.score);
    const head = document.createElement('span');
    head.textContent = `${f.vulnId} ${f.severity}${f.kev ? ' · KEV' : ''}${f.poc ? ' · PoC' : ''}`;
    const sub = document.createElement('div');
    const small = document.createElement('small');
    small.textContent = `${f.asset} · ${f.ecosystem}/${f.pkg}@${f.version} — ${f.summary}`;
    sub.append(small);
    li.append(score, head, sub);
    list.append(li);
  }
  status.textContent = findings.length ? `${findings.length} open findings, highest score first.` : 'No open findings.';
}

if (tg?.initData) {
  tg.ready();
  document.getElementById('pick').addEventListener('submit', (e) => {
    e.preventDefault();
    status.textContent = 'Loading…';
    tg.Serverless.call('findings', { engagement: document.getElementById('slug').value.trim() }, (err, data) => {
      if (err) return (status.textContent = 'Could not load findings (admins only, or unknown engagement).');
      render(data.findings);
    });
  });
}
