const tg = window.Telegram?.WebApp;
const status = document.getElementById('status');
const list = document.getElementById('list');

if (tg?.initData) {
  tg.ready();
  tg.Serverless.call('hubCatalog', {}, (err, data) => {
    if (err) return (status.textContent = 'Could not load the catalog.');
    status.textContent = data.items.length ? `${data.items.length} tasks` : 'Loading the catalog. Open this again in a minute.';
    for (const t of data.items) {
      const li = document.createElement('li');
      const who = t.github ? ` @${t.github}` : '';
      li.textContent = `${t.id} · ${t.title} — ${t.status}${who}`; // textContent: catalog text never becomes HTML
      list.append(li);
    }
  });
}
