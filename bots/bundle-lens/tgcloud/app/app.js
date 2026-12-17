const tg = window.Telegram?.WebApp;
const status = document.getElementById('status');
const metrics = document.getElementById('metrics');
const targetsList = document.getElementById('targets');
const findingsList = document.getElementById('findings');

function clearList(el) {
  while (el && el.firstChild) {
    el.removeChild(el.firstChild);
  }
}

if (tg?.initData) {
  tg.ready();
  tg.Serverless.call('summary', {}, (err, data) => {
    if (err || !data) {
      status.textContent = err?.message || 'Access denied or summary unavailable.';
      return;
    }

    status.textContent = 'BundleLens Passive Audit Summary';
    metrics.textContent = `Scope rules: ${data.scopeCount} | Watched targets: ${data.targetCount} | Masked findings: ${data.findingCount}`;

    clearList(targetsList);
    for (const t of data.targets ?? []) {
      const li = document.createElement('li');
      const sha = String(t.lastSha256 ?? '-').slice(0, 12);
      li.textContent = `${t.url} — sha:${sha} | drift:${t.driftCount}`;
      targetsList.append(li);
    }

    clearList(findingsList);
    for (const f of data.recentFindings ?? []) {
      const li = document.createElement('li');
      li.textContent = `[${f.severity}] ${f.ruleId} (L${f.lineNo}): ${f.maskedPreview}`;
      findingsList.append(li);
    }
  });
}
