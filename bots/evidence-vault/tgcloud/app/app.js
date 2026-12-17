const tg = window.Telegram?.WebApp;
const status = document.getElementById('status');
const list = document.getElementById('items');

function row(item) {
  const li = document.createElement('li');
  const code = document.createElement('code');
  code.textContent = item.id;
  li.append(code, ` ${item.code} · ${item.target} · ${item.label} (holder ${item.holder})`);
  return li;
}

if (tg?.initData) {
  tg.ready();
  // Calls tgcloud/endpoints/vault.js; the init data is sent and verified by the platform.
  tg.Serverless.call('vault', {}, (err, data) => {
    if (err || data?.error) {
      status.textContent = 'Admins only.';
      return;
    }
    status.textContent = `${data.items.length} sealed item(s), ${data.pendingTransfers} transfer(s) waiting for you.`;
    list.replaceChildren(...data.items.map(row));
  });
}
