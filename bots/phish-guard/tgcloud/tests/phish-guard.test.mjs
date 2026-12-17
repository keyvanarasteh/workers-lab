import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { transformSync } from 'esbuild';
import { calls, db, kv, onFetch, queued, reset, sent } from '../../../../workers-engine-tgcloud/testing/register.mjs';

const { bot } = await import('../tgcloud/lib/config.js');
const { checks, feed, lists, quiz, reports, subs } = await import('../tgcloud/schema.js');
const { default: checkEp } = await import('../tgcloud/endpoints/check.js');
const { default: rangeEp } = await import('../tgcloud/endpoints/range.js');
const { default: quizAnswer } = await import('../tgcloud/endpoints/quiz_answer.js');
const { default: reportTask } = await import('../tgcloud/tasks/report.js');
const { default: feedTask, feedHosts } = await import('../tgcloud/tasks/feed.js');
const { default: tipsTask } = await import('../tgcloud/tasks/tips.js');
const { default: cleanup } = await import('../tgcloud/tasks/cleanup.js');

const ADMIN = 42;
const USER = 5;
const sha1 = (s) => createHash('sha1').update(s, 'utf8').digest('hex').toUpperCase();

beforeEach(async () => {
  reset();
  await kv.set('admin:ids', [ADMIN]);
});

const say = (text, id = USER) => bot.message({ message_id: 9, text, from: { id }, chat: { id, type: 'private' } });
const click = (data, id = USER) => bot.callbackQuery({ id: 'q', data, from: { id }, message: { chat: { id } } });
const last = () => sent().at(-1)?.text ?? '';

test('lib/phish.js is the current compiled copy of workers/phish.ts', () => {
  const ts = readFileSync(new URL('../../workers/phish.ts', import.meta.url), 'utf8');
  const js = readFileSync(new URL('../tgcloud/lib/phish.js', import.meta.url), 'utf8');
  const expected = transformSync(ts, { loader: 'ts', format: 'esm', target: 'es2022' }).code;
  assert.equal(js.slice(js.indexOf('\n') + 1), expected);
});

test('/check analyzes without fetching and keeps only the host; report reaches admins', async () => {
  let fetched = 0;
  onFetch(() => { fetched++; return 'x'; });
  await say('/check https://paypa1-secure.com/verify?token=secret');
  assert.equal(fetched, 0);
  assert.match(last(), /paypal/);
  const rows = await db.select().from(checks).all();
  assert.deepEqual(rows.map((r) => r.host), ['paypa1-secure.com']);
  assert.ok(!JSON.stringify(rows).includes('secret'));

  await click(`pg:r:${rows[0].id}`, 999); // not your check
  assert.equal(queued.length, 0);
  await click(`pg:r:${rows[0].id}`);
  assert.equal(queued[0].name, 'report');
  await reportTask(queued[0].input);
  assert.equal(sent().at(-1).chat_id, ADMIN);

  await click(`pg:b:${queued[0].input.id}`, USER); // not an admin
  assert.equal(last(), 'Admins only.');
  await click(`pg:b:${queued[0].input.id}`, ADMIN);
  assert.equal((await db.select().from(lists).all())[0].kind, 'block');
  await say('/check https://paypa1-secure.com/');
  assert.match(last(), /TEHLİKELİ/);
});

test('admin commands refuse users; allow-list wins over heuristics', async () => {
  await say('/block evil.xyz');
  assert.equal(last(), 'Admins only.');
  await say('/allow istinye-login.xyz', ADMIN);
  await say('/check http://istinye-login.xyz/giris');
  assert.match(last(), /Bilinen bir tehlike işareti bulunmadı/);
});

test('/breach_sha1 refuses a plain password, deletes the message and sends only 5 characters', async () => {
  await say('/breach_sha1 hunter2');
  assert.match(last(), /Reddedildi/);
  assert.ok(calls.some(([m]) => m === 'deleteMessage'));
  const h = sha1('hunter2');
  const urls = [];
  onFetch((u) => { urls.push(u); return `${h.slice(5)}:17\n`; });
  await say(`/breach_sha1 ${h}`);
  assert.deepEqual(urls, [`https://api.pwnedpasswords.com/range/${h.slice(0, 5)}`]);
  assert.match(last(), /17/);
});

test('rate limit: the 11th check in 10 minutes is refused', async () => {
  for (let i = 0; i < 11; i++) await say(`/check https://example${i}.com/`);
  assert.equal(await db.$count(checks), 10);
  assert.match(last(), /Çok fazla/);
});

test('quiz, tips, feed and /forget', async () => {
  await click('pg:q:0:p');
  await click('pg:q:1:p');
  const q = await db.select().from(quiz).all();
  assert.deepEqual([q[0].correct, q[0].total], [1, 2]);

  await say('/tips on');
  const n = sent().length;
  await tipsTask();
  assert.equal(sent().length, n + 1);

  assert.deepEqual(feedHosts('https://a.evil.test/x\nnope\nhttp://A.evil.test/y'), ['a.evil.test']);
  onFetch(() => 'https://kargo.evil.test/login\n');
  await feedTask();
  assert.equal(await db.$count(feed), 1);
  await say('/check https://kargo.evil.test/');
  assert.match(last(), /OpenPhish/);

  await click('forget:confirm');
  for (const t of [checks, quiz, subs, reports]) assert.equal(await db.$count(t), 0);
});

test('Mini App endpoints: init data required, prefix only, quiz scored; cleanup keeps fresh rows', async () => {
  assert.deepEqual(await checkEp({ url: 'https://x.test' }, {}), { error: 'unauthorized' });
  const ctx = { initData: { user: { id: USER } } };
  const r = await checkEp({ url: 'http://203.0.113.9/login', lang: 'en' }, ctx);
  assert.notEqual(r.verdict, 'clean');
  assert.match((await rangeEp({ prefix: sha1('x') }, ctx)).error, /prefix/);
  assert.equal((await quizAnswer({ id: 0, phish: true }, ctx)).right, true);

  await db.insert(checks).values({ id: 'old', userId: 1, host: 'a.test', verdict: 'clean', score: 0, at: 0 }).run();
  await cleanup();
  assert.equal((await db.select().from(checks).all()).some((c) => c.id === 'old'), false);
});
