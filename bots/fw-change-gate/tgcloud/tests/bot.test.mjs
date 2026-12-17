import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { db, kv, queued, reset, sent } from '../../../../workers-engine-tgcloud/testing/register.mjs';

const { bot } = await import('../tgcloud/lib/config.js');
const { fcgAuditLogs, fcgRequests, fcgZones, users } = await import('../tgcloud/schema.js');
const { default: ttlSweep } = await import('../tgcloud/tasks/ttlSweep.js');
const { default: alertTask } = await import('../tgcloud/tasks/alert.js');
const { default: dashboard } = await import('../tgcloud/endpoints/dashboard.js');
const { default: lintRule } = await import('../tgcloud/endpoints/lintRule.js');
const { default: proposeRule } = await import('../tgcloud/endpoints/proposeRule.js');
const { default: decideRule } = await import('../tgcloud/endpoints/decideRule.js');
const { default: revokeRule } = await import('../tgcloud/endpoints/revokeRule.js');
const { default: getReport } = await import('../tgcloud/endpoints/getReport.js');

beforeEach(reset);

const msg = (text, id = 100) => ({ text, from: { id, first_name: 'Rauf' }, chat: { id, type: 'private' } });

test('tgcloud fw-change-gate: /policy and /lint work publicly while admin routes fail closed', async () => {
  await bot.message(msg('/policy', 999));
  assert.match(sent().at(-1).text, /Four-Eyes/i);

  await bot.message(msg('/lint src=0.0.0.0/0 dst=10.0.2.10/32 proto=tcp port=22 action=allow zone_in=edge zone_out=mgmt reason=temp', 999));
  assert.match(sent().at(-1).text, /CRITICAL/);

  await bot.message(msg('/zone_add edge 0.0.0.0/0 edge', 999));
  assert.match(sent().at(-1).text, /Admins only/);
  assert.equal(await db.$count(fcgZones), 0);

  await assert.rejects(() => dashboard({}, { initData: { user: { id: 999 } } }), /Admins only/);
});

test('tgcloud fw-change-gate: fail-closed zone gate, four-eyes approval, ttlSweep & /forget', async () => {
  await kv.set('admin:ids', [100, 200, 300]);

  // Fail-closed before zones exist
  await bot.message(msg('/propose src=0.0.0.0/0 dst=10.0.2.10/32 proto=tcp port=22 action=allow zone_in=edge zone_out=mgmt ttl=2h reason="Emergency SSH maintenance"', 100));
  assert.match(sent().at(-1).text, /Fail-closed/);
  assert.equal(await db.$count(fcgRequests), 0);

  // Add zones
  await bot.message(msg('/zone_add edge 0.0.0.0/0 edge', 100));
  await bot.message(msg('/zone_add mgmt 10.0.2.0/24 mgmt', 100));
  assert.equal(await db.$count(fcgZones), 2);

  // Propose HIGH/CRITICAL via Mini App endpoint as admin 100
  const proposed = await proposeRule(
    { rule: 'src=0.0.0.0/0 dst=10.0.2.10/32 proto=tcp port=22 action=allow zone_in=edge zone_out=mgmt ttl=2h reason="Emergency SSH maintenance"' },
    { initData: { user: { id: 100 } } },
  );
  assert.equal(proposed.severity, 'CRITICAL');
  assert.equal(proposed.requiredApprovals, 2);
  assert.equal(queued.length, 1);

  // Run alert task and verify all 3 admins receive notification
  const beforeAlerts = sent().length;
  await alertTask(queued[0].input);
  assert.deepEqual(sent().slice(beforeAlerts).map((m) => m.chat_id), [100, 200, 300]);

  // Four-eyes: requester 100 cannot self-approve
  await assert.rejects(
    () => decideRule({ id: proposed.id, decision: 'approve' }, { initData: { user: { id: 100 } } }),
    /Four-eyes/,
  );

  // Admin 200 + Admin 300 approve -> active
  const step1 = await decideRule({ id: proposed.id, decision: 'approve' }, { initData: { user: { id: 200 } } });
  assert.equal(step1.status, 'pending');
  const step2 = await decideRule({ id: proposed.id, decision: 'approve' }, { initData: { user: { id: 300 } } });
  assert.equal(step2.status, 'active');

  // Force expiry and run ttlSweep
  const row = (await db.select().from(fcgRequests).all())[0];
  await db.insert(fcgRequests).values({ ...row, expiresAt: 10 }).onConflictDoUpdate({ target: fcgRequests.id, set: { expiresAt: 10 } }).run();
  await ttlSweep();
  const afterSweep = (await db.select().from(fcgRequests).all())[0];
  assert.equal(afterSweep.status, 'expired');
  assert.ok(queued.some((q) => q.input.type === 'expired'));

  // Report + revoke + lintRule endpoint
  const rep = await getReport({ id: proposed.id }, { initData: { user: { id: 100 } } });
  assert.match(rep.snippets.ufw, /ufw delete allow/);
  const rev = await revokeRule({ id: proposed.id }, { initData: { user: { id: 200 } } });
  assert.equal(rev.id, proposed.id);

  const dry = await lintRule({ rule: 'src=198.51.100.1/32 dst=10.0.1.5/32 proto=tcp port=443 action=allow waf=true ttl=4h reason="Partner HTTPS webhook"' });
  assert.equal(dry.severity, 'LOW');

  // /forget deletes user-owned rows
  await bot.callbackQuery({ id: 'cb1', data: 'forget:confirm', from: { id: 100 } });
  assert.equal(await db.$count(fcgRequests), 0);
  assert.equal(await db.$count(fcgZones), 0);
  assert.equal(await db.$count(users), 0);
  assert.equal(await db.$count(fcgAuditLogs), 0);
});
