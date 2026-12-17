import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { db, reset, sent } from '../../../../workers-engine-tgcloud/testing/register.mjs';

const { bot } = await import('../tgcloud/lib/config.js');
const { alerts, users } = await import('../tgcloud/schema.js');
const { default: getProfile } = await import('../tgcloud/endpoints/getProfile.js');
const { default: cleanup } = await import('../tgcloud/tasks/cleanup.js');

beforeEach(reset);

const msg = (text) => ({ text, from: { id: 7, first_name: '<Ada>' }, chat: { id: 7, type: 'private' } });

const FAKE_AWS_KEY = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');

test('/scan detects secret pattern, masks it, allows callback ack, and /forget cleans all data', async () => {
  await bot.message(msg(`/scan ${FAKE_AWS_KEY}`));
  assert.match(sent()[0].text, /aws-access-key/);
  assert.match(sent()[0].text, /AKIA\.\.\.MPLE/);
  assert.equal(await db.$count(alerts), 1);

  const row = (await db.select().from(alerts).all())[0];
  await bot.callbackQuery({ id: 'q1', data: `sentinel:ack:${row.alertId}`, from: { id: 7 } });
  const updated = (await db.select().from(alerts).all())[0];
  assert.equal(updated.status, 'acknowledged');

  assert.equal((await getProfile({}, { initData: { user: { id: 7, first_name: 'Ada' } } })).name, 'Ada');
  await bot.callbackQuery({ id: 'q2', data: 'forget:confirm', from: { id: 7 } });
  assert.equal(await db.$count(alerts), 0);
  assert.equal(await db.$count(users), 0);
});

test('/scan ignores clean text', async () => {
  await bot.message(msg('/scan hello world safe text'));
  assert.match(sent()[0].text, /No secret pattern matched/);
  assert.equal(await db.$count(alerts), 0);
});

test('cleanup removes stale users', async () => {
  await db.insert(users).values([{ userId: 1, seenAt: 0 }, { userId: 2, seenAt: Math.floor(Date.now() / 1000) }]).run();
  await cleanup();
  assert.equal(await db.$count(users), 1);
});
