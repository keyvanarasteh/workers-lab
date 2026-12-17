const tg = window.Telegram?.WebApp;

const statusMsg = document.getElementById('statusMsg');
const refreshBtn = document.getElementById('refreshBtn');
const valMode = document.getElementById('valMode');
const valSinkhole = document.getElementById('valSinkhole');
const valRules = document.getElementById('valRules');
const valBlocked = document.getElementById('valBlocked');

const simForm = document.getElementById('simForm');
const domainInput = document.getElementById('domainInput');
const simResult = document.getElementById('simResult');
const resDecision = document.getElementById('resDecision');
const resDomain = document.getElementById('resDomain');
const resRule = document.getElementById('resRule');
const resReason = document.getElementById('resReason');

function loadStatus() {
  if (!tg?.initData || !tg.Serverless) {
    statusMsg.textContent = 'Open this Mini App from the bot inside Telegram.';
    return;
  }
  statusMsg.textContent = 'Refreshing firewall status…';
  tg.Serverless.call('dohStatus', {}, (err, data) => {
    if (err || !data) {
      statusMsg.textContent = 'Could not load firewall status.';
      return;
    }
    valMode.textContent = String(data.mode ?? 'normal');
    valSinkhole.textContent = String(data.sinkhole ?? 'zero_ip');
    const rules = data.rules ?? {};
    valRules.textContent = `${rules.total ?? 0} (${rules.blocked ?? 0} blk / ${rules.allowed ?? 0} allow)`;
    const stats = data.stats24 ?? {};
    const pct = ((stats.blockRatio ?? 0) * 100).toFixed(1);
    valBlocked.textContent = `${stats.blocked ?? 0} / ${stats.total ?? 0} (${pct}%)`;
    statusMsg.textContent = 'Connected via verified Telegram Serverless initData.';
  });
}

function showSimulation(data) {
  simResult.classList.remove('hidden');
  const decision = String(data.decision ?? 'ALLOW');
  resDecision.textContent = decision;
  resDecision.className = 'badge ' + (decision === 'ALLOW' ? 'allow' : decision === 'DENY' ? 'deny' : 'block');
  resDomain.textContent = String(data.domain ?? '—');
  resRule.textContent = String(data.matchedRule ?? 'none');
  resReason.textContent = String(data.reason ?? '');
}

if (tg?.initData) {
  tg.ready();
  tg.expand?.();
  loadStatus();
} else {
  statusMsg.textContent = 'Open this Mini App from the bot inside Telegram.';
}

refreshBtn?.addEventListener('click', loadStatus);

simForm?.addEventListener('submit', (ev) => {
  ev.preventDefault();
  const domain = String(domainInput?.value ?? '').trim();
  if (!domain) return;
  if (!tg?.initData || !tg.Serverless) {
    statusMsg.textContent = 'Open this Mini App inside Telegram to run simulations.';
    return;
  }
  statusMsg.textContent = 'Simulating policy…';
  tg.Serverless.call('dohSimulate', { domain }, (err, data) => {
    if (err || !data) {
      statusMsg.textContent = err?.message ? `Simulation error: ${err.message}` : 'Invalid domain or simulation failed.';
      return;
    }
    statusMsg.textContent = 'Simulation completed.';
    showSimulation(data);
    loadStatus();
  });
});
