const tg = window.Telegram?.WebApp;
const statusEl = document.getElementById('status');
const scopeList = document.getElementById('scope-list');
const chainList = document.getElementById('chain-list');
const tacticFilter = document.getElementById('tactic-filter');

let cachedChains = [];

function renderChains(tactic) {
  chainList.textContent = '';
  const items = tactic
    ? cachedChains.filter((c) => c.edges.some((e) => e.tactic === tactic))
    : cachedChains;
  if (!items.length) {
    const li = document.createElement('li');
    li.textContent = 'No correlated attack chains for this filter.';
    chainList.append(li);
    return;
  }
  for (const ch of items) {
    const li = document.createElement('li');
    const techs = ch.edges.map((e) => `${e.technique} (${e.tactic})`).join(', ');
    li.textContent = `[${ch.maxSeverity.toUpperCase()} | score ${ch.score}] ${ch.nodes.join(' -> ')} | ${techs}`;
    chainList.append(li);
  }
}

tacticFilter?.addEventListener('change', () => renderChains(tacticFilter.value));

if (tg?.initData) {
  tg.ready();
  tg.Serverless.call('graph', {}, (err, data) => {
    if (err) {
      statusEl.textContent = 'Access denied or failed to load attack graph.';
      return;
    }
    statusEl.textContent = `Scope: ${data.scope.length} target(s) | Edges: ${data.edges.length} | Chains: ${data.chains.length}`;
    scopeList.textContent = '';
    if (!data.scope.length) {
      const li = document.createElement('li');
      li.textContent = 'Empty scope (Fail-Closed active).';
      scopeList.append(li);
    } else {
      for (const s of data.scope) {
        const li = document.createElement('li');
        li.textContent = `${s.target} (${s.kind})${s.label ? ` - ${s.label}` : ''}`;
        scopeList.append(li);
      }
    }

    for (const tactic of Object.keys(data.tactics || {}).sort()) {
      const opt = document.createElement('option');
      opt.value = tactic;
      opt.textContent = `${tactic} (${data.tactics[tactic]})`;
      tacticFilter.append(opt);
    }

    cachedChains = data.chains || [];
    renderChains('');
  });
}
