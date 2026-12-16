import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { db, kv, queued, reset, sent } from '../../../../workers-engine-tgcloud/testing/register.mjs';

const { bot } = await import('../tgcloud/lib/config.js');
const { allowlist, audit, bans, reports, servers } = await import('../tgcloud/schema.js');
const { default: alertAdmins } = await import('../tgcloud/tasks/alertAdmins.js');
const { default: sweep } = await import('../tgcloud/tasks/sweep.js');
const { default: dashboard } = await import('../tgcloud/endpoints/dashboard.js');
const { default: decide } = await import('../tgcloud/endpoints/decide.js');

beforeEach(reset);

const msg = (text, id = 99) => ({ text, from: { id, first_name: 'Eren' }, chat: { id, type: 'private' } });

test('non-admin is refused on admin commands, callbacks, and Mini App decide endpoint', async () => {
  await bot.message(msg('/agent_add vps-1', 42));
  await bot.message(msg('/ban 203.0.113.10 24h', 42));
  await bot.message(msg('/allow 198.51.100.0/24', 42));
  await bot.callbackQuery({ id: 'q1', data: 'ban24:203.0.113.10', from: { id: 42 }, message: { chat: { id: 42 } } });

  assert.equal(sent().length, 4);
  for (const m of sent()) assert.equal(m.text, 'Admins only.');
  assert.equal(await db.$count(bans), 0);

  await assert.rejects(
    () => decide({ action: 'ban', target: '203.0.113.10' }, { initData: { user: { id: 42 } } }),
    /Admins only/,
  );
});

test('private IP, overly wide CIDR, and allow-listed ranges are rejected', async () => {
  await kv.set('admin:ids', [99]);

  await bot.message(msg('/ban 127.0.0.1 24h'));
  await bot.message(msg('/ban 198.51.100.0/16 24h'));
  await bot.message(msg('/allow 198.51.100.0/24 office'));
  await bot.message(msg('/ban 198.51.100.44 24h'));

  const texts = sent().map((m) => m.text);
  assert.match(texts[0], /protected/);
  assert.match(texts[1], /wider than \/24/);
  assert.match(texts[2], /Protected range added/);
  assert.match(texts[3], /overlaps a protected allow-list/);
  assert.equal(await db.$count(bans), 0);
  assert.equal(await db.$count(allowlist), 1);
});

test('cross-server /report correlates 2 servers, alerts admins, and callback bans everywhere', async () => {
  await kv.set('admin:ids', [99]);

  await bot.message(msg('/agent_add vps-1'));
  await bot.message(msg('/agent_add vps-2'));
  assert.equal(await db.$count(servers), 2);

  await bot.message(msg('/report vps-1 203.0.113.9 sshd'));
  assert.equal(queued.length, 0);

  await bot.message(msg('/report vps-2 203.0.113.9 nginx<script>'));
  assert.match(sent().at(-1).text, /Jail name/);
  assert.equal(queued.length, 0);

  await bot.message(msg('/report vps-2 203.0.113.9 nginx-auth'));
  assert.equal(queued.length, 1);
  assert.equal(queued[0].name, 'alertAdmins');
  assert.deepEqual(queued[0].input.servers, ['vps-1', 'vps-2']);

  await alertAdmins(queued[0].input);
  const alertMsg = sent().at(-1);
  assert.equal(alertMsg.chat_id, 99);
  assert.match(alertMsg.text, /203\.0\.113\.9/);
  assert.ok(alertMsg.reply_markup.inline_keyboard[0][0].callback_data === 'ban24:203.0.113.9');

  await bot.callbackQuery({ id: 'q2', data: 'ban24:203.0.113.9', from: { id: 99 }, message: { chat: { id: 99 } } });
  assert.equal(await db.$count(bans), 1);
  assert.ok((await db.$count(audit)) >= 5);
});

test('Mini App endpoints, sweep expiry, and /forget work cleanly', async () => {
  await kv.set('admin:ids', [99]);
  const res = await decide({ action: 'ban', target: '203.0.113.77', ttlSec: 3600 }, { initData: { user: { id: 99 } } });
  assert.equal(res.ok, true);

  const dash = await dashboard({}, { initData: { user: { id: 99 } } });
  assert.equal(dash.isAdmin, true);
  assert.equal(dash.stats.activeBans, 1);

  // Expired ban gets cleaned up by sweep
  await db.insert(bans).values({ target: '203.0.113.88', reason: 'old', createdBy: 99, createdAt: 100, expiresAt: 200 }).run();
  assert.equal(await db.$count(bans), 2);
  await sweep();
  assert.equal(await db.$count(bans), 1);

  // /forget deletes user reports and anonymizes audit/ban actor references
  await db.insert(servers).values({ name: 'vps-z', createdBy: 99, createdAt: 100, lastSeenAt: 0 }).run();
  await db.insert(reports).values({ id: 'r-1', server: 'vps-z', ip: '203.0.113.5', jail: 'sshd', status: 'pending', reportedBy: 99, createdAt: 100 }).run();
  await bot.callbackQuery({ id: 'qf', data: 'forget:confirm', from: { id: 99 } });

  assert.equal(await db.$count(reports), 0);
  const srvRows = await db.select().from(servers).all();
  assert.equal(srvRows[0].createdBy, 0);
});
