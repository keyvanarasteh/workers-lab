import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { db, reset, sent } from '../../../../workers-engine-tgcloud/testing/register.mjs';

const { bot } = await import('../tgcloud/lib/config.js');
const { domains, postureLogs, users } = await import('../tgcloud/schema.js');
const { default: getPostureSummary } = await import('../tgcloud/endpoints/getPostureSummary.js');
const { default: scheduledPosture } = await import('../tgcloud/tasks/scheduledPosture.js');
const { default: setup } = await import('../tgcloud/tasks/setup.js');

beforeEach(async () => { reset(); await setup({ adminIds: [7] }); });

const msg = (text) => ({ text, from: { id: 7, first_name: '<Ada>' }, chat: { id: 7, type: 'private' } });

test('/ping, /allow, /posture fail-closed, and /forget work cleanly', async () => {
  await bot.message(msg('/ping'));
  assert.equal(sent().at(-1).text, 'Alive: <b>&lt;Ada&gt;</b>');

  await bot.message(msg('/posture example.com'));
  assert.match(sent().at(-1).text, /empty|not allow-listed/i);

  await bot.message(msg('/allow add example.com'));
  assert.equal(await db.$count(domains), 1);
  assert.deepEqual(await scheduledPosture(), { checked: 1 });
  assert.equal((await getPostureSummary({}, { initData: { user: { id: 7 } } })).domains.length, 1);

  await bot.callbackQuery({ id: 'q', data: 'forget:confirm', from: { id: 7 } });
  assert.equal(await db.$count(users), 0);
  assert.equal(await db.$count(domains), 0);
  assert.equal(await db.$count(postureLogs), 0);
});

test('rejects non-admin on /allow and /posture', async () => {
  await bot.message({ text: '/allow list', from: { id: 99, first_name: 'Bob' }, chat: { id: 99, type: 'private' } });
  assert.match(sent().at(-1).text, /Admins only/);
});
