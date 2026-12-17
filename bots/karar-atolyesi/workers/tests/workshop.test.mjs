import { test, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';
import { createHmac } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { build } from 'esbuild';
import { day, weekday } from '../../tgcloud/tgcloud/lib/lesson.js';

// Bundle exactly the same entrypoint as Wrangler. Exercise SQL against real SQLite.
const base = new URL('../', import.meta.url);
const bundle = await build({ entryPoints:[fileURLToPath(new URL('worker.ts',base))],
  bundle:true, write:false, format:'esm', platform:'node' });
const {default: worker} = await import('data:text/javascript;base64,'+Buffer.from(bundle.outputFiles[0].contents).toString('base64'));
let sql, env, messages, pending, original;
const ctx = { waitUntil(p){ pending.push(p); } };
const secret = 'fixture-only';
const db = {
  prepare(query) {
    const stmt=sql.prepare(query);
    let values=[];
    return {
      bind(...v){values=v;return this;},
      async first(){return stmt.get(...values)??null;},
      async all(){return {results:stmt.all(...values)};},
      async run(){return {meta:stmt.run(...values)};},
    };
  },
  async batch(q){
    sql.exec('BEGIN');
    try { const results=[]; for(const s of q) results.push(await s.run()); sql.exec('COMMIT');return results; }
    catch (e) {sql.exec('ROLLBACK');throw e;}
  },
};
beforeEach(()=>{
  sql=new DatabaseSync(':memory:');
  const migrations=new URL('migrations/',base);
  for(const f of readdirSync(migrations).filter(f=>f.endsWith('.sql')).sort())
    sql.exec(readFileSync(new URL(f,migrations),'utf8'));
  env={DB:db,TELEGRAM_BOT_TOKEN:secret,TELEGRAM_WEBHOOK_SECRET:secret,
    BOT_USERNAME:'test_bot',PUBLIC_URL:'https://example.invalid',ADMIN_CHAT_IDS:'8'};
  messages=[];pending=[];original=globalThis.fetch;
  globalThis.fetch=async (url,options)=>{
    if (!String(url).startsWith('https://api.telegram.org/')) throw Error('Unexpected fetch');
    if(String(url).endsWith('/sendMessage')) messages.push(JSON.parse(options.body));
    return Response.json({ok:true,result:{message_id:1}});
  };
});
afterEach(()=>{globalThis.fetch=original;sql.close();});
const request = (path, data, headers={}) => worker.fetch(new Request('https://example.invalid'+path,
  {method:'POST',headers:{'content-type':'application/json',...headers},body:JSON.stringify(data)}), env, ctx);
function auth(age=0) {
  const fields={auth_date:String(Math.floor(Date.now()/1000)-age),user:JSON.stringify({id:7,first_name:'Example',is_bot:false})};
  const key=createHmac('sha256','WebAppData').update(secret).digest();
  const hash=createHmac('sha256',key).update('auth_date='+fields.auth_date+'\nuser='+fields.user).digest('hex');
  return 'tma '+new URLSearchParams({...fields,hash});
}
const app=(body,authorization=auth())=>request('/tg/api/workshop',body,{authorization});
const sender = id=>({id,is_bot:false,first_name:'Example',username:'Personal',last_name:'Private'});
const message = (text,id=7)=>({message_id:1,date:1,text,from:sender(id),chat:{id,type:'private'}});
async function deliver(update_id,payload){
  const r=await request('/tg/webhook',{update_id,...payload},{'x-telegram-bot-api-secret-token':secret});
  while(pending.length) await Promise.all(pending.splice(0));
  return r.json();
}
const get=q=>sql.prepare(q).get();
test('WPT-09 | webhook secret, duplicate update, display fields and disabled signup',async()=>{
  assert.equal((await request('/tg/webhook',{update_id:1})).status,401);
  await deliver(1,{message:message('/start signup')});
  assert.equal((await deliver(1,{message:message('/start signup')})).duplicate,true);
  assert.equal(messages.length,1);assert.match(messages[0].text,/Atölyesi/);
  assert.doesNotMatch(JSON.stringify(get('SELECT * FROM users')),/Personal|Private|Example/);
  assert.equal(get('SELECT count(*) AS n FROM profiles').n,0);
});
test('WPT-09 | Mini App requires real HMAC, recent initData and strict schema',async()=>{
  for (const header of ['',auth()+'x',auth(90000)]) assert.equal((await app({action:'deck'},header)).status,401);
  assert.equal((await app({action:'answer',id:'qr.ik',choice:0,userId:8})).status,400);
  const r=await (await app({action:'deck'})).json();
  assert.equal(r.result.cards.length,6);
  assert.doesNotMatch(JSON.stringify(r),/best|why|Example/);
});
test('WPT-09 | bot and app share atomic scoring and protected summary',async()=>{
  const r=await (await app({action:'answer',id:'mfa.genel',choice:1})).json();
  assert.equal(r.result.counted,true);
  await deliver(1,{callback_query:{id:'a',from:sender(7),message:message('card'),data:'pick:mfa.ik:2'}});
  assert.match(messages.at(-1).text,/Tekrar/);
  const row=get('SELECT * FROM ka_totals');assert.equal(row.total,1);assert.equal(row.safe,1);
  await deliver(2,{message:message('/readiness')});
  assert.doesNotMatch(messages.at(-1).text,/Ekip hazırlığı/);
  await deliver(3,{message:message('/readiness',8)});
  assert.match(messages.at(-1).text,/1 \/ 1/);
  // Reproduce a deletion committed between rate limiting and the D1 answer batch.
  sql.exec(`CREATE TEMP TRIGGER rewind AFTER UPDATE ON counters WHEN new.key='app:7'
    BEGIN DELETE FROM counters WHERE key='app:7'; DELETE FROM ka_claims WHERE member=7; END`);
  const stale=await (await app({action:'answer',id:'qr.ik',choice:0})).json();
  assert.equal(stale.result.counted,false);
  assert.equal(get('SELECT * FROM ka_claims'),undefined);
  assert.equal(get('SELECT count(*) AS n FROM ka_totals').n,1);
});
test('WPT-09 | admin builder, no arbitrary recipients and at most once cron',async()=>{
  await deliver(1,{message:message('/build mfa finans')});
  assert.equal(get('SELECT * FROM ka_settings'),undefined);
  await deliver(2,{message:message('/build mfa finans',8)});
  const deck=await (await app({action:'deck'})).json();
  assert.equal(deck.result.cards[0].id,'mfa.finans');
  await deliver(3,{message:message('/remind_team 3 99',8)});
  assert.equal(get("SELECT * FROM ka_settings WHERE name='reminder'"),undefined);
  await deliver(4,{message:message('/remind_team '+weekday(),8)});
  const before=messages.length;
  for(let n=0;n<2;n++){await worker.scheduled({cron:'0 6 * * *'},env,ctx);await Promise.all(pending.splice(0));}
  assert.equal(messages.length,before+1);assert.equal(messages.at(-1).chat_id,8);
  sql.exec(`DELETE FROM ka_dispatch;
    CREATE TEMP TRIGGER revoke AFTER INSERT ON ka_dispatch
    BEGIN DELETE FROM ka_settings WHERE name='reminder'; END`);
  await worker.scheduled({cron:'0 6 * * *'},env,ctx);await Promise.all(pending.splice(0));
  assert.equal(messages.length,before+1);
  await deliver(5,{callback_query:{id:'q',from:sender(8),message:message('forget',8),data:'forget:yes'}});
  assert.equal(get('SELECT count(*) AS n FROM ka_settings').n,0);
});
test('WPT-09 | app rate limit, expiry and aggregate retention',async()=>{
  for(let i=0;i<20;i++) assert.equal((await app({action:'deck'})).status,200);
  assert.equal((await app({action:'deck'})).status,429);
  sql.prepare('INSERT INTO ka_totals VALUES(?,?,?,?)').run(day()-30,'fatura',1,1);
  await worker.scheduled({cron:'15 3 * * *'},env,ctx);await Promise.all(pending.splice(0));
  assert.equal(get('SELECT * FROM ka_totals'),undefined);
});
