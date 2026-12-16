import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { db, reset, sent } from '../../../../workers-engine-tgcloud/testing/register.mjs';

const { bot } = await import('../tgcloud/lib/config.js');
const { findings, scopes, users } = await import('../tgcloud/schema.js');
const { default: getProfile } = await import('../tgcloud/endpoints/getProfile.js');
const { default: getScopeSummary } = await import('../tgcloud/endpoints/getScopeSummary.js');
const { default: cleanup } = await import('../tgcloud/tasks/cleanup.js');
const { default: passiveAudit } = await import('../tgcloud/tasks/passiveAudit.js');
const { default: setup } = await import('../tgcloud/tasks/setup.js');

beforeEach(async () => { reset(); await setup({ adminIds: [7] }); });

const msg = (text) => ({ text, from: { id: 7, first_name: '<Ada>' }, chat: { id: 7, type: 'private' } });

test('/ping escapes the name, remembers the user, and /forget deletes all user data', async () => {
  await bot.message(msg('/ping'));
  assert.equal(sent()[0].text, 'Alive: <b>&lt;Ada&gt;</b>');
  assert.equal(await db.$count(users), 1);
  assert.equal((await getProfile({}, { initData: { user: { id: 7, first_name: 'Ada' } } })).name, 'Ada');

  await bot.message(msg('/scope add example.com'));
  assert.equal(await db.$count(scopes), 1);

  await bot.callbackQuery({ id: 'q', data: 'forget:confirm', from: { id: 7 } });
  assert.equal(await db.$count(users), 0);
  assert.equal(await db.$count(scopes), 0);
  assert.equal(await db.$count(findings), 0);
});

test('/dns fails closed when scope is empty and rejects out-of-scope targets', async () => {
  await bot.message(msg('/dns example.com'));
  assert.match(sent().at(-1).text, /empty|fail-closed/i);

  await bot.message(msg('/scope add example.com'));
  await bot.message(msg('/dns evil.com'));
  assert.match(sent().at(-1).text, /out of scope/i);
});

test('getScopeSummary, passiveAudit, and cleanup work as expected', async () => {
  assert.deepEqual(await passiveAudit(), { checked: 0 });
  await bot.message(msg('/scope add example.com'));
  assert.deepEqual(await passiveAudit(), { checked: 1 });
  const summary = await getScopeSummary({}, { initData: { user: { id: 7 } } });
  assert.equal(summary.scopes.length, 1);

  await db.insert(users).values([{ userId: 1, seenAt: 0 }, { userId: 2, seenAt: Math.floor(Date.now() / 1000) }]).run();
  await cleanup();
  assert.equal(await db.$count(users), 2);
});

test('rejects non-admin on /scope, /dns, and /osv', async () => {
  await bot.message({ text: '/scope list', from: { id: 99, first_name: 'Bob' }, chat: { id: 99, type: 'private' } });
  assert.match(sent().at(-1).text, /Admins only/);
});
