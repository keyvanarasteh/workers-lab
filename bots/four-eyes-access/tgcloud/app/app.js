const tg = window.Telegram?.WebApp;
const status = document.getElementById('status');
const utc = (s) => new Date(s * 1000).toISOString().slice(0, 16).replace('T', ' ') + ' UTC';

// textContent only: nothing from the server is ever parsed as HTML.
function fill(id, rows, line) {
  const ul = document.getElementById(id);
  ul.replaceChildren();
  if (!rows.length) {
    const li = document.createElement('li');
    li.className = 'muted';
    li.textContent = 'None';
    ul.append(li);
    return;
  }
  for (const r of rows) {
    const li = document.createElement('li');
    li.textContent = line(r);
    ul.append(li);
  }
}

if (tg?.initData) {
  tg.ready();
  tg.Serverless.call('myAccess', {}, (err, data) => {
    if (err) return (status.textContent = 'Could not load your access.');
    status.textContent = 'Grants need two approvers. Send /panic to the bot to end all of them at once.';
    fill('active', data.active, (r) => `#${r.id} ${r.resource} — until ${utc(r.expiresAt)}`);
    fill('pending', data.pending, (r) => `#${r.id} ${r.resource} — ${r.minutes} min`);
    fill('history', data.history, (r) => `#${r.id} ${r.resource} — ${r.status}`);
  });
}
