const tg = window.Telegram?.WebApp;
const statusEl = document.getElementById('status');
const kpiAllowed = document.getElementById('kpi-allowed');
const kpiBlocked = document.getElementById('kpi-blocked');
const kpiEntropy = document.getElementById('kpi-entropy');
const kpiQuarantine = document.getElementById('kpi-quarantine');
const decisionsList = document.getElementById('decisions-list');
const quarantineList = document.getElementById('quarantine-list');
const rulesList = document.getElementById('rules-list');
const targetInput = document.getElementById('target-input');
const clientInput = document.getElementById('client-input');
const checkBtn = document.getElementById('check-btn');
const refreshBtn = document.getElementById('refresh-btn');
const checkResult = document.getElementById('check-result');

function clearAndEmpty(ul, text) {
  ul.replaceChildren();
  const li = document.createElement('li');
  li.className = 'muted';
  li.textContent = text;
  ul.append(li);
}

function renderDashboard(data) {
  const s = data.stats ?? {};
  kpiAllowed.textContent = String(s.allowed ?? 0);
  kpiBlocked.textContent = String(s.blocked ?? 0);
  kpiEntropy.textContent = String(s.highEntropy ?? 0);
  kpiQuarantine.textContent = String(s.activeQuarantines ?? 0);

  const decisions = data.decisions ?? [];
  if (!decisions.length) {
    clearAndEmpty(decisionsList, 'No egress decisions recorded yet.');
  } else {
    decisionsList.replaceChildren();
    for (const d of decisions) {
      const li = document.createElement('li');
      li.className = 'item';

      const top = document.createElement('div');
      top.className = 'item-top';
      const host = document.createElement('span');
      host.textContent = d.host;
      const badge = document.createElement('span');
      badge.className = d.verdict === 'allow' ? 'ok' : 'danger';
      badge.textContent = `${String(d.verdict).toUpperCase()} · ${d.reason}`;
      top.append(host, badge);

      const meta = document.createElement('div');
      meta.className = 'item-meta';
      meta.textContent = `Client: ${d.clientId} · Entropy: ${Number(d.entropy ?? 0).toFixed(2)} bits · Exfil: ${d.exfilScore}/100 · Cost: +${d.cost}`;

      li.append(top, meta);
      decisionsList.append(li);
    }
  }

  const quarantines = data.quarantines ?? [];
  if (!quarantines.length) {
    clearAndEmpty(quarantineList, 'No quarantined clients.');
  } else {
    quarantineList.replaceChildren();
    for (const q of quarantines) {
      const li = document.createElement('li');
      li.className = 'item';
      const top = document.createElement('div');
      top.className = 'item-top';
      const cid = document.createElement('span');
      cid.textContent = q.clientId;
      const score = document.createElement('span');
      score.className = 'danger';
      score.textContent = `Score ${q.score}`;
      top.append(cid, score);

      const meta = document.createElement('div');
      meta.className = 'item-meta';
      meta.textContent = `Reason: ${q.reason}`;
      li.append(top, meta);
      quarantineList.append(li);
    }
  }

  const rules = data.rules ?? [];
  if (!rules.length) {
    clearAndEmpty(rulesList, 'Allow-list is empty (fail-closed mode).');
  } else {
    rulesList.replaceChildren();
    for (const r of rules) {
      const li = document.createElement('li');
      li.className = 'item';
      const top = document.createElement('div');
      top.className = 'item-top';
      const dom = document.createElement('span');
      dom.textContent = r.domain;
      const act = document.createElement('span');
      act.className = r.action === 'allow' ? 'ok' : 'danger';
      act.textContent = r.expiresAt ? `${r.action.toUpperCase()} (TTL)` : r.action.toUpperCase();
      top.append(dom, act);
      li.append(top);
      rulesList.append(li);
    }
  }
}

function loadDashboard() {
  if (!tg?.initData) return;
  statusEl.textContent = 'Loading egress telemetry...';
  tg.Serverless.call('dashboard', {}, (err, data) => {
    if (err) {
      statusEl.textContent = 'Could not load dashboard telemetry.';
      return;
    }
    statusEl.textContent = 'Fail-closed egress firewall active.';
    renderDashboard(data);
  });
}

if (tg?.initData) {
  tg.ready();
  loadDashboard();

  refreshBtn.addEventListener('click', loadDashboard);
  checkBtn.addEventListener('click', () => {
    const target = targetInput.value.trim();
    if (!target) return;
    checkBtn.disabled = true;
    checkResult.classList.remove('hidden');
    checkResult.textContent = 'Evaluating target...';
    tg.Serverless.call('check', { target, clientId: clientInput.value.trim() || undefined }, (err, res) => {
      checkBtn.disabled = false;
      if (err) {
        checkResult.textContent = 'Evaluation failed.';
        return;
      }
      checkResult.textContent =
        `Verdict: ${String(res.verdict).toUpperCase()} (${res.reason})\n` +
        `Host: ${res.host} · Entropy: ${Number(res.entropy ?? 0).toFixed(2)} bits · Exfil: ${res.exfilScore}/100\n` +
        `Cost: +${res.cost} (15m total: ${res.windowCost}) · Quarantined: ${res.quarantined ? 'YES' : 'NO'}`;
      loadDashboard();
    });
  });
}
