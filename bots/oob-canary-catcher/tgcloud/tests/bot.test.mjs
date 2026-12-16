import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { db, kv, onFetch, queued, reset, sent } from '../../../../workers-engine-tgcloud/testing/register.mjs';

const { bot, recordInteraction } = await import('../tgcloud/lib/config.js');
const { isTargetInScope, sha256Ascii } = await import('../tgcloud/lib/scope.js');
const { oobAudit, oobHits, oobScopes, oobTokens } = await import('../tgcloud/schema.js');
const { default: notifyHit } = await import('../tgcloud/tasks/notifyHit.js');
const { default: cleanup } = await import('../tgcloud/tasks/cleanup.js');
const { default: pollCatcher } = await import('../tgcloud/tasks/pollCatcher.js');
const { default: dashboard } = await import('../tgcloud/endpoints/dashboard.js');

beforeEach(reset);

const msg = (text, id = 42) => ({ text, from: { id }, chat: { id, type: 'private' }, message_id: 101 });

test('scope matcher and pure-JS sha256Ascii match NIST vector', () => {
  assert.equal(isTargetInScope('lab.example', []), false);
  assert.equal(isTargetInScope('sub.lab.example', ['lab.example']), true);
  assert.equal(isTargetInScope('other.example', ['lab.example']), false);
  assert.equal(isTargetInScope('10.20.1.5', ['10.20.0.0/16']), true);
  assert.equal(isTargetInScope('10.20.2.0/24', ['10.20.0.0/16']), true);
  assert.equal(isTargetInScope('10.21.1.5', ['10.20.0.0/16']), false);
  assert.equal(sha256Ascii('abc').length, 64);
  assert.equal(sha256Ascii('abc').slice(0, 16), 'ba7816bf8f01cfea');
});

test('non-admin is refused; empty scope, missing catcher URL, and out-of-scope /mint are refused', async () => {
  await bot.message(msg('/mint lab.example', 42));
  assert.equal(sent()[0].text, 'Admins only.');

  await kv.set('admin:ids', [42]);
  await bot.message(msg('/mint lab.example', 42));
  assert.match(sent()[1].text, /fail-closed|empty/i);

  await bot.message(msg('/scope add lab.example', 42));
  await bot.message(msg('/mint evil.org', 42));
  assert.match(sent()[3].text, /Refused|outside authorized scope/i);

  // Without configured public catcher URL, mint fails closed instead of using .invalid
  await bot.message(msg('/mint app.lab.example', 42));
  assert.match(sent()[4].text, /Configure a reachable public catcher URL/i);
  assert.equal(await db.$count(oobTokens), 0);
});

test('public bridge callback arrival, pollCatcher outbox sweep, concurrent hits, and /forget wipe', async () => {
  await kv.set('admin:ids', [42]);
  await kv.set('oob:catcher_url', 'https://oob.example/m/oob-canary-catcher');
  const remoteHits = [{ id: 91, method: 'GET', path: '/c/tok?x=1', ip_hash: '0000000000000001' }];

  onFetch((url) => {
    if (String(url).endsWith('/bridge/register')) return { ok: true };
    if (String(url).endsWith('/bridge/pull')) return { ok: true, hits: remoteHits.splice(0) };
    return { ok: true };
  });

  await bot.message(msg('/scope add lab.example', 42));
  await bot.message(msg('/mint app.lab.example blind-ssrf', 42));
  assert.equal(await db.$count(oobTokens), 1);

  const [tok] = await db.select().from(oobTokens).all();
  assert.equal(tok.decoyValue, `https://oob.example/m/oob-canary-catcher/c/${tok.tokenId}`);

  // Scheduled pollCatcher drains external public callback hit from the paired Worker catcher route
  await pollCatcher();
  assert.equal(await db.$count(oobHits), 1);
  assert.ok(queued.some((q) => q.name === 'notifyHit'));

  // Duplicate retry without requestId within 15s window is deduplicated; distinct source records a second hit
  await Promise.all([
    recordInteraction({ tokenId: tok.tokenId, method: 'POST', sourceTag: 'os-lab-vm <1>', actorId: 42 }),
    recordInteraction({ tokenId: tok.tokenId, method: 'POST', sourceTag: 'os-lab-vm <1>', actorId: 42 }),
  ]);
  assert.equal(await db.$count(oobHits), 2);

  for (const job of queued) await notifyHit(job.input);
  const alertMsg = sent().find((m) => m.chat_id === 42 && /&lt;1&gt;/.test(m.text));
  assert.ok(alertMsg);

  const dash = await dashboard({}, { initData: { user: { id: 42 } } });
  assert.equal(dash.tokens[0].hitCount, 2);

  // Confirm /forget deletes all user rows across all 4 tables
  await bot.message(msg('/forget', 42));
  const forgetBtn = sent()[sent().length - 1].reply_markup?.inline_keyboard?.[0]?.[0]?.callback_data;
  assert.ok(forgetBtn);
  await bot.callbackQuery({ id: 'cb1', from: { id: 42 }, message: { chat: { id: 42 } }, data: forgetBtn });

  assert.equal(await db.$count(oobScopes), 0);
  assert.equal(await db.$count(oobTokens), 0);
  assert.equal(await db.$count(oobHits), 0);
  assert.equal(await db.$count(oobAudit), 0);
});

test('cleanup deletes scopes, tokens, hits, and audits older than 7-day retention', async () => {
  const old = Math.floor(Date.now() / 1000) - 8 * 86_400;
  const dummyRef = '0000000000000001';
  await db.insert(oobScopes).values({ id: '42:lab.example', chatId: 42, target: 'lab.example', kind: 'domain', createdAt: old }).run();
  await db.insert(oobTokens).values({
    tokenId: 'expiredtoken01', chatId: 42, kind: 'oob_url', label: 'old', scopeTarget: 'lab.example',
    decoyValue: 'https://oob.example/m/oob-canary-catcher/c/expiredtoken01', pullKey: dummyRef,
    active: 1, hitCount: 0, createdAt: old, expiresAt: old + 60,
  }).run();
  await db.insert(oobHits).values({
    id: 'hitold00000001', tokenId: 'expiredtoken01', chatId: 42, method: 'GET', sourceTag: 'lab', note: '', createdAt: old, dedupKey: 'd1', alerted: 1,
  }).run();
  await db.insert(oobAudit).values({ id: 'audold00000001', actorId: 42, action: 'scope_add', target: 'lab.example', detail: 'domain', createdAt: old }).run();

  await cleanup();
  assert.equal(await db.$count(oobScopes), 0);
  assert.equal(await db.$count(oobTokens), 0);
  assert.equal(await db.$count(oobHits), 0);
  assert.equal(await db.$count(oobAudit), 0);
});
