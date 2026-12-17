const tg = window.Telegram?.WebApp;
const status = document.getElementById('status');
const list = document.getElementById('list');
const vendor = document.getElementById('vendor');
let advisories = [];

function render() {
  list.replaceChildren();
  for (const a of advisories.filter((x) => !vendor.value || x.vendor === vendor.value)) {
    const li = document.createElement('li');
    const score = a.cvss === null ? 'KEV' : `CVSS ${a.cvss.toFixed(1)}`;
    // textContent only: feed text never becomes HTML
    li.textContent = `${a.ransomware ? '💀 ' : ''}${a.cveId} · ${a.product} (${score})`;
    const small = document.createElement('small');
    small.textContent = `${a.title}${a.dueDate ? ` — due ${a.dueDate}` : ''}`;
    li.append(small);
    list.append(li);
  }
}

if (tg?.initData) {
  tg.ready();
  tg.Serverless.call('summary', {}, (err, data) => {
    if (err) return (status.textContent = 'Could not load the advisories.');
    advisories = Array.isArray(data.advisories) ? data.advisories : [];
    status.textContent = advisories.length ? 'Actively exploited firewall vulnerabilities' : 'No advisories yet.';
    for (const [key, value] of Object.entries({ open: data.stats.open, ack: data.stats.ack, patched: data.stats.patched, overdue: data.stats.overdue })) {
      document.getElementById(`s-${key}`).textContent = String(value ?? 0);
    }
    document.getElementById('stats').hidden = false;
    for (const v of [...new Set(advisories.map((a) => a.vendor))].sort()) vendor.add(new Option(v, v));
    vendor.hidden = false;
    document.getElementById('vendor-label').hidden = false;
    vendor.addEventListener('change', render);
    render();
  });
}
