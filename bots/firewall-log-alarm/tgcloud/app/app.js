const tg = window.Telegram?.WebApp;
const $ = (id) => document.getElementById(id);

// textContent only: incident fields come from log lines and are never inserted as HTML
function item(text) {
  const li = document.createElement('li');
  li.textContent = text;
  return li;
}

function call(name, input) {
  return new Promise((resolve, reject) => tg.Serverless.call(name, input, (err, res) => (err ? reject(err) : resolve(res))));
}

async function refresh() {
  const s = await call('summary', {});
  for (const k of ['blocked', 'allowed', 'noise', 'open']) $(k).textContent = String(s[k]);
  $('incidents').replaceChildren(...(s.incidents.length
    ? s.incidents.map((i) => item(`#${i.id} ${i.kind}/${i.severity} ${i.src} → ${i.dport || 'icmp'} (${i.hits})${i.status === 'escalated' ? ' ⏫' : ''}`))
    : [item('None 🎉')]));
  $('sources').replaceChildren(...(s.topSources.length ? s.topSources.map((r) => item(`${r.src} — ${r.hits}`)) : [item('—')]));
}

if (tg?.initData) {
  tg.ready();
  refresh()
    .then(() => {
      $('status').textContent = 'Last 24 hours';
      $('dash').hidden = false;
      $('paste').hidden = false;
    })
    .catch((err) => {
      $('status').textContent = err?.message === 'Admins only.' ? 'This dashboard is for the bot admins only.' : 'Could not load the summary.';
    });

  $('send').addEventListener('click', async () => {
    $('send').disabled = true;
    try {
      const r = await call('ingest', { sensor: $('sensor').value.trim(), text: $('lines').value });
      $('result').textContent = `${r.events} events, ${r.noise} noise, ${r.trusted} trusted, ${r.ignored} ignored → ${r.incidents} new incidents`;
      $('lines').value = '';
      await refresh();
    } catch (err) {
      $('result').textContent = err?.message ?? 'Failed.';
    } finally {
      $('send').disabled = false;
    }
  });
}
