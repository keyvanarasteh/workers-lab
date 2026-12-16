const tg = window.Telegram?.WebApp;
const statusEl = document.getElementById('status');
const scopeEl = document.getElementById('scope-info');
const listEl = document.getElementById('list');
const btnAll = document.getElementById('btn-all');
const btnHigh = document.getElementById('btn-high');

let highOnly = false;

function renderRuns(data) {
  const scopeList = Array.isArray(data.scope) ? data.scope : [];
  scopeEl.textContent = scopeList.length
    ? `Yetkili Kapsam: ${scopeList.join(', ')}`
    : 'Kapsam Kapalı (Fail-Closed): scope:allowed boş.';

  listEl.replaceChildren();
  const items = Array.isArray(data.runs) ? data.runs : [];
  statusEl.textContent = items.length
    ? `${items.length} kayıt gösteriliyor${highOnly ? ' (Yüksek Riskli)' : ''}.`
    : 'Kayıtlı VM veya MobSF tarama özeti yok.';

  for (const r of items) {
    const li = document.createElement('li');
    const title = document.createElement('div');
    const score = r.securityScore !== null && r.securityScore !== undefined ? ` • Skor: ${r.securityScore}/100` : '';
    title.textContent = `[${r.triageStatus}] ${r.runId} — ${r.vmId} (${r.platform}/${r.eventType}/${r.status})${score} | H:${r.highCount} M:${r.mediumCount} L:${r.lowCount}`;
    li.append(title);

    if (r.summary) {
      const desc = document.createElement('small');
      desc.textContent = r.summary;
      li.append(desc);
    }

    const actions = document.createElement('div');
    for (const [label, action] of [['İncelendi', 'ack'], ['Kritik İşaretle', 'crit'], ['Sil', 'del']]) {
      const btn = document.createElement('button');
      btn.type = 'button';
      btn.textContent = label;
      btn.addEventListener('click', () => {
        tg.Serverless.call('triage', { runId: r.runId, action }, (err) => {
          if (err) {
            statusEl.textContent = 'Triyaj işlemi başarısız oldu.';
            return;
          }
          loadRuns();
        });
      });
      actions.append(btn);
    }
    li.append(actions);
    listEl.append(li);
  }
}

function loadRuns() {
  if (!tg?.initData) return;
  statusEl.textContent = 'Yükleniyor…';
  tg.Serverless.call('runs', { highOnly }, (err, data) => {
    if (err) {
      statusEl.textContent = 'Veriler yüklenemedi (yalnızca yetkili yöneticiler erişebilir).';
      return;
    }
    renderRuns(data);
  });
}

if (tg?.initData) {
  tg.ready();
  btnAll.addEventListener('click', () => {
    highOnly = false;
    loadRuns();
  });
  btnHigh.addEventListener('click', () => {
    highOnly = true;
    loadRuns();
  });
  loadRuns();
}
