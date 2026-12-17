// Phish Guard Mini App: one file for both halves. The password never leaves this page: it is hashed here with
// SHA-1 (WebCrypto) and only the first 5 hex characters are sent; the matching is done here too.
const tg = window.Telegram?.WebApp;
const TGCLOUD = document.querySelector('meta[name="tg-api"]')?.content === 'tgcloud';
const lang = (tg?.initDataUnsafe?.user?.language_code ?? navigator.language ?? 'tr').startsWith('tr') ? 'tr' : 'en';

const T = {
  tr: {
    tab_link: 'Link', tab_pass: 'Şifre', tab_quiz: 'Quiz', check: 'Kontrol et', phish: '🎣 Oltalama', legit: '✅ Gerçek', next: 'Sonraki soru',
    link_help: 'Şüpheli linki yapıştır. Linki açmıyoruz; yalnızca adresini inceliyoruz.',
    pass_help: 'Şifren bu cihazdan çıkmaz: burada SHA-1 ile özetlenir ve yalnızca özetin ilk 5 karakteri gönderilir (k-anonimlik).',
    danger: '🚨 TEHLİKELİ', suspicious: '⚠️ ŞÜPHELİ', clean: '✅ Bilinen tehlike işareti yok', risk: 'risk',
    found: '🚨 Bu şifre sızıntılarda {n} kez görülmüş. Hemen değiştir!', notfound: '✅ Bilinen sızıntılarda bulunamadı.',
    sent: 'Gönderilen: yalnızca {p}', open: 'Bu sayfayı Telegram içinden bottan aç.', err: 'Hata: ', score: 'Skor',
  },
  en: {
    tab_link: 'Link', tab_pass: 'Password', tab_quiz: 'Quiz', check: 'Check', phish: '🎣 Phishing', legit: '✅ Legit', next: 'Next question',
    link_help: 'Paste a suspicious link. We never open it; we only inspect its address.',
    pass_help: 'Your password never leaves this device: it is hashed here with SHA-1 and only the first 5 characters are sent (k-anonymity).',
    danger: '🚨 DANGEROUS', suspicious: '⚠️ SUSPICIOUS', clean: '✅ No known red flags', risk: 'risk',
    found: '🚨 Seen {n} times in breaches. Change it now!', notfound: '✅ Not found in known breaches.',
    sent: 'Sent: only {p}', open: 'Open this page from the bot in Telegram.', err: 'Error: ', score: 'Score',
  },
}[lang];

const $ = (id) => document.getElementById(id);
for (const el of document.querySelectorAll('[data-i18n]')) el.textContent = T[el.dataset.i18n];

function call(name, input) {
  const body = { ...input, lang };
  if (TGCLOUD) {
    return new Promise((resolve, reject) => tg.Serverless.call(name, body, (err, res) =>
      err ? reject(new Error(err.message || 'error')) : res?.error ? reject(new Error(res.error)) : resolve(res)));
  }
  return fetch(`/tg/api/${name}`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', authorization: `tma ${tg?.initData ?? ''}` },
    body: JSON.stringify(body),
  }).then(async (r) => {
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.title || j.detail || `HTTP ${r.status}`);
    return j.result ?? j;
  });
}

const fail = (out) => (e) => { out.textContent = T.err + e.message; };

for (const b of document.querySelectorAll('nav button')) {
  b.addEventListener('click', () => {
    for (const x of document.querySelectorAll('nav button')) x.classList.toggle('on', x === b);
    for (const s of document.querySelectorAll('section')) s.hidden = s.id !== b.dataset.tab;
    if (b.dataset.tab === 'quiz' && !$('q').textContent) nextQuestion();
  });
}

$('link-form').addEventListener('submit', (ev) => {
  ev.preventDefault();
  const out = $('link-out');
  out.textContent = '…';
  call('check', { url: $('url').value }).then((r) => {
    out.replaceChildren();
    const h = document.createElement('b');
    h.className = r.verdict;
    h.textContent = `${T[r.verdict]} (${T.risk} ${r.score}/100) — ${r.domain}`;
    const ul = document.createElement('ul');
    for (const reason of r.reasons) {
      const li = document.createElement('li');
      li.textContent = reason;
      ul.append(li);
    }
    out.append(h, ul);
  }).catch(fail(out));
});

async function sha1(text) {
  const d = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(text));
  return [...new Uint8Array(d)].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}

$('pass-form').addEventListener('submit', async (ev) => {
  ev.preventDefault();
  const out = $('pass-out');
  const pw = $('pw').value;
  if (!pw) return;
  $('pw').value = '';
  out.textContent = '…';
  const hash = await sha1(pw);
  const prefix = hash.slice(0, 5);
  call('range', { prefix }).then((r) => {
    const suffix = hash.slice(5);
    const hit = String(r.body).split('\n').map((l) => l.trim().split(':')).find(([s]) => s === suffix);
    const n = hit ? Number(hit[1]) || 0 : 0;
    out.textContent = `${n ? T.found.replace('{n}', n.toLocaleString()) : T.notfound}\n${T.sent.replace('{p}', prefix)}`;
    out.className = `out ${n ? 'danger' : 'clean'}`;
  }).catch(fail(out));
});

let current = null;
function nextQuestion() {
  $('q-out').textContent = '';
  call('quiz', {}).then((q) => { current = q; $('q').textContent = q.text; }).catch(fail($('q')));
}
function answer(phish) {
  if (!current) return;
  const id = current.id;
  current = null;
  call('quiz_answer', { id, phish }).then((r) => {
    $('q-out').textContent = `${r.right ? '✅' : '❌'} ${r.why}\n${T.score}: ${r.correct}/${r.total}`;
  }).catch(fail($('q-out')));
}
$('say-phish').addEventListener('click', () => answer(true));
$('say-legit').addEventListener('click', () => answer(false));
$('next').addEventListener('click', nextQuestion);

if (tg?.initData) tg.ready();
else $('status').textContent = T.open;
