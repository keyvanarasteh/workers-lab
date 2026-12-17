import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { db, kv, queued, reset, sent } from '../../../../workers-engine-tgcloud/testing/register.mjs';

const { bot } = await import('../tgcloud/lib/config.js');
const fe = await import('../tgcloud/lib/fe.js');
const { requests, auditLog, resources } = await import('../tgcloud/schema.js');
const { default: notifyApprovers } = await import('../tgcloud/tasks/notifyApprovers.js');
const { default: expire } = await import('../tgcloud/tasks/expire.js');
const { default: myAccess } = await import('../tgcloud/endpoints/myAccess.js');
const { default: cleanup } = await import('../tgcloud/tasks/cleanup.js');

const msg = (text, id = 42, type = 'private') => ({ text, from: { id }, chat: { id: type === 'private' ? id : -5, type } });
const press = (data, id) => bot.callbackQuery({ id: 'q', data, from: { id }, message: { chat: { id } } });
const status = async (id) => (await db.select().from(requests).limit(100).all()).find((r) => r.id === id)?.status;

beforeEach(async () => {
  reset();
  await kv.set('admin:ids', [100, 200, 300]);
  await db.insert(resources).values({ name: 'prod-ssh', description: 'Production SSH', maxMinutes: 120, createdBy: 100, createdAt: 0 }).run();
});

test('parsing refuses bad input', () => {
  assert.deepEqual(fe.parseRequestArgs('prod-ssh 30 deploy hotfix'), { resource: 'prod-ssh', minutes: 30, reason: 'deploy hotfix' });
  assert.throws(() => fe.parseRequestArgs('prod-ssh 30'), /reason/);
  assert.throws(() => fe.parseRequestArgs('PROD/../x 30 deploy hotfix'), /Resource names/);
  assert.throws(() => fe.parseRequestArgs('prod-ssh 999 deploy hotfix'), /5 to 480/);
});

test('/request queues the approver alert; the requester is not alerted, approvers are, text escaped', async () => {
  await bot.message(msg('/request prod-ssh 30 deploy <b>hotfix</b>'));
  assert.match(sent()[0].text, /went to two approvers/);
  assert.equal(queued[0].name, 'notifyApprovers');
  await notifyApprovers(queued[0].input);
  const toApprovers = sent().slice(1);
  assert.deepEqual(toApprovers.map((m) => m.chat_id), [100, 200, 300]);
  assert.match(toApprovers[0].text, /&lt;b&gt;hotfix/);
});

test('four eyes: self vote refused, double vote refused, two distinct approvals grant once', async () => {
  const now = fe.nowSec();
  const r = await fe.createRequest(now, [100, 200, 300], 300, { resource: 'prod-ssh', minutes: 30, reason: 'deploy hotfix' });
  await press(`fe:ok:${r.id}`, 300);
  assert.match(sent().at(-1).text, /own request/);
  await press(`fe:ok:${r.id}`, 100);
  await press(`fe:ok:${r.id}`, 100);
  assert.match(sent().at(-1).text, /already voted/);
  await press(`fe:ok:${r.id}`, 200);
  assert.equal(await status(r.id), 'approved');
  assert.ok(queued.some((q) => q.name === 'expire' && q.options.delay === 1800));
  const toUser = sent().find((m) => m.chat_id === 300 && /is open/.test(m.text));
  assert.match(JSON.stringify(toUser.reply_markup), new RegExp(`fe:panic:${r.id}`));
  await assert.rejects(fe.vote(now, [100, 200, 300, 400], 400, r.id, 'approve'), /already approved/);
});

test('a non-admin cannot vote; one deny ends it; too few approvers refuses the request', async () => {
  const now = fe.nowSec();
  const r = await fe.createRequest(now, [100, 200, 300], 300, { resource: 'prod-ssh', minutes: 30, reason: 'deploy hotfix' });
  await press(`fe:ok:${r.id}`, 999);
  assert.match(sent().at(-1).text, /Only approvers/);
  await press(`fe:no:${r.id}`, 100);
  assert.equal(await status(r.id), 'denied');

  await kv.set('admin:ids', [42]);
  await bot.message(msg('/request prod-ssh 30 deploy hotfix'));
  assert.match(sent().at(-1).text, /at least two approvers/);
  await bot.message(msg('/request prod-ssh 30 deploy hotfix', 7, 'group'));
  assert.match(sent().at(-1).text, /private chat/);
});

test('admin commands refuse a non-admin', async () => {
  await bot.message(msg('/addresource fw-console 60 Firewall console', 42));
  await bot.message(msg('/audit', 42));
  assert.deepEqual(sent().map((m) => m.text), ['Admins only.', 'Admins only.']);
  assert.equal(await db.$count(resources), 1);
});

test('panic revokes the grant, alerts approvers; expire closes once; the Mini App sees only the caller', async () => {
  const now = fe.nowSec();
  const r = await fe.createRequest(now, [100, 200, 300], 300, { resource: 'prod-ssh', minutes: 30, reason: 'deploy hotfix' });
  await fe.vote(now, [100, 200, 300], 100, r.id, 'approve');
  await fe.vote(now, [100, 200, 300], 200, r.id, 'approve');
  const view = await myAccess({}, { initData: { user: { id: 300 } } });
  assert.deepEqual(view.active.map((x) => x.id), [r.id]);
  assert.deepEqual((await myAccess({}, { initData: { user: { id: 1 } } })).active, []);

  await press(`fe:panic:${r.id}`, 100);
  assert.match(sent().at(-1).text, /Not your grant/);
  await press(`fe:panic:${r.id}`, 300);
  assert.equal(await status(r.id), 'revoked');
  assert.ok(queued.some((q) => q.name === 'alertApprovers'));
  await expire({ requestId: r.id });
  assert.equal(await status(r.id), 'revoked');
});

test('expire re-queues when early and closes when due', async () => {
  const now = fe.nowSec();
  const r = await fe.createRequest(now, [100, 200, 300], 300, { resource: 'prod-ssh', minutes: 30, reason: 'deploy hotfix' });
  await fe.vote(now, [100, 200, 300], 100, r.id, 'approve');
  await fe.vote(now, [100, 200, 300], 200, r.id, 'approve');
  queued.length = 0;
  await expire({ requestId: r.id });
  assert.equal(queued[0].name, 'expire');
  assert.equal(await fe.expireGrant(now + 1800, r.id).then((x) => x.status), 'expired');
});

test('/forget cancels pending, keeps audit rows; cleanup drops rows older than 90 days', async () => {
  const now = fe.nowSec();
  const r = await fe.createRequest(now, [100, 200, 300], 42, { resource: 'prod-ssh', minutes: 30, reason: 'deploy hotfix' });
  await bot.callbackQuery({ id: 'q', data: 'forget:confirm', from: { id: 42 } });
  assert.equal(await status(r.id), 'cancelled');
  const auditRows = await db.$count(auditLog);
  assert.ok(auditRows >= 1);
  await db.insert(auditLog).values({ key: 'old', at: 0, actorId: 1, action: 'x' }).run();
  await cleanup();
  assert.equal(await db.$count(auditLog), auditRows);
});
