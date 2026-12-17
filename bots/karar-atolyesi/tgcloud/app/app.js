'use strict';
const tg = window.Telegram?.WebApp;
const panel = document.querySelector('#panel');
const progress = document.querySelector('#progress');
const score = document.querySelector('#score');
const workers = location.pathname.startsWith('/tg/app/');
let cards = [];
let answers = [];

async function call(input) {
  if (!tg?.initData) throw Error('Telegram');
  if (!workers) {
    return new Promise((resolve, reject) => tg.Serverless.call('workshop', input,
      (error, data) => error ? reject(Error('Serverless')) : resolve(data)));
  }
  const response = await fetch('/tg/api/workshop', {
    method:'POST', headers:{Authorization:'tma ' + tg.initData, 'Content-Type':'application/json'},
    body: JSON.stringify(input),
  });
  if (!response.ok) throw Error('Workers');
  return (await response.json()).result;
}

function add(tag, text, cls='', parent=panel) {
  const el = document.createElement(tag);
  el.textContent = text;
  if (cls) el.className = cls;
  parent.append(el);
  return el;
}

function bar() {
  progress.replaceChildren();
  cards.forEach((_,i) => add('i','',answers[i] ? (answers[i].correct ? 'ok':'miss') :
    i === answers.length ? 'now':'',progress));
  score.textContent = answers.length + ' / ' + cards.length + ' kart';
}

function show() {
  panel.replaceChildren();
  bar();
  window.scrollTo(0,0);
  const n = answers.length;
  if (n === cards.length) {
    const misses = cards.filter((_,i) => !answers[i].correct);
    add('div', 'Oturum tamamlandı', 'label');
    add('h1', 'Kararların');
    add('div', (n-misses.length)+' / '+n, 'summary');
    add('p', 'güvenli karar');
    add('p', misses.length ? 'Tekrar önerisi · ' + misses.map(c => c.topic).join(', ') :
      'Tüm durumlarda güvenli adımı seçtin. Şüphe duyduğunda işlemi durdur ve ayrı bir kanaldan doğrula.', 'story');
    add('button','Yeniden çalış','next').onclick = () => {answers=[];show();};
    return;
  }
  const c = cards[n];
  add('div', 'Vaka ' + String(n+1).padStart(2,'0') + '   /   ' + c.topic, 'label');
  add('h1',c.title);
  const story = add('div','','story');
  add('small',c.team,'',story);
  story.append(document.createTextNode(c.story));
  add('h2','İlk adımın ne olur?');
  const buttons = c.options.map((option,i) => {
    const b = add('button','');
    add('b','ABC'[i],'',b);
    b.append(document.createTextNode(option));
    b.onclick = async () => {
      buttons.forEach(btn => btn.disabled=true);
      panel.querySelector('.error')?.remove();
      let result;
      try { result = await call({action:'answer',id:c.id,choice:i}); }
      catch {
        add('p','Yanıt doğrulanamadı. Bir dakika sonra tekrar dene veya uygulamayı Telegram’dan yeniden aç.','error');
        buttons.forEach(btn => btn.disabled=false);
        return;
      }
      answers.push(result);
      bar();
      buttons[result.best].className='correct';
      if (!result.correct) b.className='wrong';
      const note=add('div','','feedback '+(result.correct?'good':'warn'));
      add('strong',result.correct ? 'Güvenli karar' : 'Bu adım riskli','',note);
      note.append(document.createTextNode(result.why));
      add('small',result.counted ? 'İlk kararın anonim özete eklendi.' : 'Tekrar · Ekip puanı değişmedi.','',note);
      const next=add('button',n+1 === cards.length ? 'Özeti gör' : 'Sonraki vaka  →','next');
      next.onclick=show;
      next.focus({preventScroll:true});
      next.scrollIntoView({block:'nearest'});
    };
    return b;
  });
}

async function start() {
  try {
    tg.ready();
    tg.expand?.();
    const data = await call({action:'deck'});
    cards = data.cards;
    show();
  } catch {
    panel.replaceChildren();
    add('h1','Kartlar yüklenemedi');
    add('p','Oturumunu yenilemek için Telegram’da /app komutunu kullan.');
    add('button','Tekrar dene','next').onclick = start;
  }
}
if (tg?.initData) start();
