const tg = window.Telegram?.WebApp;
const status = document.getElementById('status');
const list = document.getElementById('list');

if (tg?.initData) {
  tg.ready();
  tg.Serverless.call('latest', {}, (err, data) => {
    if (err) return (status.textContent = 'Could not load the advisories.');
    status.textContent = data.advisories.length ? 'Latest RCE advisories' : 'No advisories yet.';
    for (const a of data.advisories) {
      const li = document.createElement('li');
      li.textContent = `${a.id} — ${a.title}`; // textContent: feed text never becomes HTML
      list.append(li);
    }
  });
}
