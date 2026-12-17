import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { cache, db, kv, reset, sent } from '../../../../workers-engine-tgcloud/testing/register.mjs';
import { day, weekday, card, grade, build, topics, teams } from '../tgcloud/lib/lesson.js';

const { bot } = await import('../tgcloud/lib/config.js');
const { results, settings } = await import('../tgcloud/schema.js');
const { default: endpoint } = await import('../tgcloud/endpoints/workshop.js');
const { default: cleanup } = await import('../tgcloud/tasks/cleanup.js');
const { default: remind } = await import('../tgcloud/tasks/remind.js');
const { default: setup } = await import('../tgcloud/tasks/setup.js');
const from = { id:7, first_name:'<Kişisel>' };
const chat = { id:7, type:'private' };
const ctx = {initData:{user:from}};
const msg = text => bot.message({text, from, chat});
const tap = data => bot.callbackQuery({id:'cb',data,from,message:{chat}});
const last = () => sent().at(-1);
const admin = () => kv.set('admin:ids',[7]);
beforeEach(reset);

test('WPT-09 | 24 combinations, exactly one safe decision per card, no arbitrary inputs', () => {
  for(const t of topics) for(const f of teams) {
    const c = build(t.id+' '+f.id);
    assert.equal(c.options.length,3);
    assert.equal(c.options.filter((_,i)=>grade(c.id,i).correct).length,1);
    assert.ok(!/https?:|@|<|>/.test(JSON.stringify(c)));
  }
  for (const bad of ['__proto__.genel','mfa.ik.extra','mfa.',null,0]) assert.equal(card(bad),null);
  assert.equal(build('mfa finans extra'),null);
});
test('WPT-09 | local message → buttons → feedback, retry has no effect on counters',async()=>{
  await msg('/scenarios');
  await tap(last().reply_markup.inline_keyboard[0][0].callback_data);
  const data=last().reply_markup.inline_keyboard[1][0].callback_data;
  await tap(data); assert.match(last().text,/Güvenli karar/);
  await tap(data); assert.match(last().text,/Tekrar/);
  await tap('pick:mfa.genel:5'); assert.match(last().text,/Geçersiz/);
  assert.equal(await db.$count(results),1);
  const {id,...row}=await db.select().from(results).get();
  assert.ok(Number.isSafeInteger(id));
  assert.deepEqual(row,{day:day(),topic:'mfa',safe:1});
  // The first insert committed, but the reply was lost before its cache flag was updated.
  const key='decision:'+day()+':7:mfa';
  await cache.set(key,id);
  await tap('pick:mfa.genel:0');
  assert.equal(await db.$count(results),1);
  assert.equal((await db.select().from(results).get()).safe,1);
  assert.equal(await cache.get(key),1);
  // A pending insert with no committed row can be resumed by the next request.
  await cache.set('decision:'+day()+':7:qr',77);
  await tap('pick:qr.genel:1');
  assert.equal(await db.$count(results),2);
});
test('WPT-09 | all administrative commands fail closed before setup',async()=>{
  for (const cmd of ['/readiness','/build mfa ik','/remind_team 3']) {
    await msg(cmd); assert.match(last().text,/Admins only/);
  }
  assert.equal(await db.$count(settings),0);
});
test('WPT-09 | Mini App rejects missing identity, extra fields and forged answers',async()=>{
  await assert.rejects(endpoint({action:'deck'},{}),/Telegram/);
  for(const input of [{action:'deck',user:7},{action:'answer',id:'qr.genel',choice:'1'},
    {action:'answer',id:'mfa.ik',choice:1,correct:true},{action:'answer',id:'mfa.ik',choice:-1},null]) {
    await assert.rejects(endpoint(input,ctx),/Geçersiz/);
  }
  assert.equal(await db.$count(results),0);
});
test('WPT-09 | Mini App and chat share focus, scoring and daily deduplication',async()=>{
  await admin();
  await msg('/build qr finans');
  const deck=await endpoint({action:'deck'},ctx);
  assert.equal(deck.cards.length,6);
  assert.equal(deck.cards[0].id,'qr.finans');
  assert.doesNotMatch(JSON.stringify(deck),/best|why|correct|Kişisel/);
  const result=await endpoint({action:'answer',id:'qr.finans',choice:2},ctx);
  assert.equal(result.correct,false);assert.equal(result.counted,true);
  await tap('pick:qr.genel:1');
  await msg('/readiness');assert.match(last().text,/0 \/ 1/);
  assert.match(last().text,/Tekrar önerisi/);
});
test('WPT-09 | Mini App limits requests independently of bot updates',async()=>{
  for(let n=0;n<20;n++) await endpoint({action:'deck'},ctx);
  await assert.rejects(endpoint({action:'deck'},ctx),/dakika/);
});
test('WPT-09 | no unapproved menu URL, one delivery, revoke admin, forget and retention', async()=>{
  await assert.rejects(setup({appUrl:'https://invalid.example'}));
  await setup({adminIds:[7],appUrl:'https://app123.tgcloud.ai/'});
  await msg('/app');assert.equal(last().reply_markup.inline_keyboard[0][0].web_app.url,'https://app123.tgcloud.ai/');
  await msg('/remind_team '+weekday());
  const count=sent().length;
  await kv.set('admin:ids',[]);await remind();assert.equal(sent().length,count);
  await admin();await remind();await remind();assert.equal(sent().length,count+1);
  await msg('/privacy');assert.match(last().text,/30 gün/);
  const group={type:'group',id:-42};
  await bot.message({text:'/forget',from,chat:group});
  assert.equal(last().reply_markup,undefined);
  await msg('/forget');
  assert.equal(last().reply_markup.inline_keyboard[0][0].callback_data,'forget:confirm');
  // The test SDK sendMessage returns {}. Supply the Telegram message ID for this prompt.
  await cache.set('forget:7',88);
  const confirm=(room,num)=>bot.callbackQuery({id:'cb',data:'forget:confirm',from,message:{chat:room,message_id:num}});
  await confirm(group,88);await confirm(chat,89);
  assert.equal(await db.$count(settings),1);
  const keys=['decision:'+(day()-1)+':7:mfa','decision:'+day()+':7:qr','rl:msg:7','rl:cb:7','rl:app:7'];
  for (const key of keys) await cache.set(key,1);
  await confirm(chat,88);
  for (const key of [...keys,'forget:7','writing:7']) assert.equal(await cache.get(key),null);
  assert.equal(await db.$count(settings),0);
  await db.insert(results).values([{day:day()-30,topic:'qr',safe:1},{day:day()-29,topic:'qr',safe:1}]).run();
  await cleanup();assert.equal(await db.$count(results),1);
});
