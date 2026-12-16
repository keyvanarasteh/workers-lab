import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { db, kv, queued, reset, sent } from '../../../../workers-engine-tgcloud/testing/register.mjs';

const { bot, recordInteraction } = await import('../tgcloud/lib/config.js');
const { isTargetInScope } = await import('../tgcloud/lib/scope.js');
const { oobAudit, oobHits, oobScopes, oobTokens } = await import('../tgcloud/schema.js');
const { default: notifyHit } = await import('../tgcloud/tasks/notifyHit.js');
const { default: dashboard } = await import('../tgcloud/endpoints/dashboard.js');

beforeEach(reset);

const msg = (text, id = 42) => ({ text, from: { id }, chat: { id, type: 'private' } });

test('scope matcher is fail-closed for empty scope and matches subdomains & CIDRs', () => {
  assert.equal(isTargetInScope('lab.example', []), false);
  assert.equal(isTargetInScope('sub.lab.example', ['lab.example']), true);
  assert.equal(isTargetInScope('other.example', ['lab.example']), false);
  assert.equal(isTargetInScope('10.20.1.5', ['10.20.0.0/16']), true);
  assert.equal(isTargetInScope('10.21.1.5', ['10.20.0.0/16']), false);
});

test('non-admin is refused; empty scope and out-of-scope /mint are refused', async () => {
  await bot.message(msg('/mint lab.example', 42));
  assert.equal(sent()[0].text, 'Admins only.');

  await kv.set('admin:ids', [42]);
  await bot.message(msg('/mint lab.example', 42));
  assert.match(sent()[1].text, /fail-closed|empty/i);

  await bot.message(msg('/scope add lab.example', 42));
  await bot.message(msg('/mint evil.org', 42));
  assert.match(sent()[3].text, /Refused|outside authorized scope/i);
  assert.equal(await db.$count(oobTokens), 0);
});

test('in-scope /mint, interaction capture, queued alert, dashboard, and /forget wipe', async () => {
  await kv.set('admin:ids', [42]);
  await bot.message(msg('/scope add lab.example', 42));
  await bot.message(msg('/mint app.lab.example blind-ssrf', 42));
  assert.equal(await db.$count(oobTokens), 1);

  const [tok] = await db.select().from(oobTokens).all();
  const { hitId } = await recordInteraction({
    tokenId: tok.tokenId,
    method: 'POST',
    sourceTag: 'os-lab-vm <1>',
    note: 'ssrf-marker',
    actorId: 42,
  });
  assert.ok(hitId);
  assert.equal(await db.$count(oobHits), 1);
  assert.equal(queued.length, 1);
  assert.equal(queued[0].name, 'notifyHit');

  await notifyHit(queued[0].input);
  const lastMsg = sent()[sent().length - 1];
  assert.match(lastMsg.text, /&lt;1&gt;/);

  const dash = await dashboard({}, { initData: { user: { id: 42 } } });
  assert.equal(dash.scopes.length, 1);
  assert.equal(dash.tokens.length, 1);
  assert.equal(dash.hits.length, 1);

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
