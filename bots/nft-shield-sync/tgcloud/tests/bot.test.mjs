import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { db, kv, reset, sent } from '../../../../workers-engine-tgcloud/testing/register.mjs';

const { bot } = await import('../tgcloud/lib/config.js');
const { ADMIN_KEY } = await import('../tgcloud/lib/engine/admin.js');
const { auditLogs, blockedIps, users } = await import('../tgcloud/schema.js');

beforeEach(async () => {
  reset();
  await kv.set(ADMIN_KEY, [7]);
});

const msg = (text, id = 7) => ({ text, from: { id, first_name: 'Erbay' }, chat: { id, type: 'private' } });

test('nft-shield-sync: block, status, unblock and forget lifecycle', async () => {
  await bot.message(msg('/block 203.0.113.45 60 ssh-bruteforce'));
  assert.match(sent().at(-1).text, /203\.0\.113\.45/);
  assert.equal(await db.$count(blockedIps), 1);

  await bot.message(msg('/block 192.168.1.10 30 internal'));
  assert.match(sent().at(-1).text, /Gecersiz veya yerel/);
  assert.equal(await db.$count(blockedIps), 1);

  await bot.message(msg('/status'));
  assert.match(sent().at(-1).text, /Aktif Kural: <b>1<\/b>/);

  await bot.callbackQuery({ id: 'q1', data: 'unblock:203.0.113.45', from: { id: 7 } });
  assert.equal(await db.$count(blockedIps), 0);

  await bot.callbackQuery({ id: 'q2', data: 'forget:confirm', from: { id: 7 } });
  assert.equal(await db.$count(users), 0);
  assert.equal(await db.$count(auditLogs), 0);
});
