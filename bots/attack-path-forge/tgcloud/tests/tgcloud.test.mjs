import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { db, kv, queued, reset, sent } from '../../../../workers-engine-tgcloud/testing/register.mjs';

const { bot } = await import('../tgcloud/lib/config.js');
const { attackEdges, auditLogs, scopeEntries } = await import('../tgcloud/schema.js');
const { default: notify } = await import('../tgcloud/tasks/notify.js');
const { default: cleanup } = await import('../tgcloud/tasks/cleanup.js');
const { default: graphEndpoint } = await import('../tgcloud/endpoints/graph.js');

beforeEach(reset);

const msg = (text, id = 42) => ({ text, from: { id }, chat: { id, type: 'private' } });
const cb = (data, id = 42) => ({ id: 'cb-1', data, from: { id }, message: { chat: { id, type: 'private' } } });

test('non-admin is refused on /scope_add and Mini App graph endpoint', async () => {
  await bot.message(msg('/scope_add 10.10.0.0/24 lab'));
  assert.equal(sent()[0].text, 'Admins only.');
  assert.equal(await db.$count(scopeEntries), 0);

  await assert.rejects(() => graphEndpoint({}, { user: { id: 42 } }), /Admins only/);
});

test('Fail-Closed empty scope blocks targets; in-scope edges correlate into chains and trigger alerts', async () => {
  await kv.set('admin:ids', [42]);

  // Empty scope blocks /scope_check and /edge_add
  await bot.message(msg('/scope_check 10.10.0.5'));
  assert.match(sent().at(-1).text, /BLOCKED/);

  await bot.message(msg('/edge_add 10.10.0.5 10.10.0.10 T1078 medium Test'));
  assert.match(sent().at(-1).text, /Blocked/i);
  assert.equal(await db.$count(attackEdges), 0);

  // Add authorized lab scope
  await bot.message(msg('/scope_add 10.10.0.0/24 os-lab'));
  assert.equal(await db.$count(scopeEntries), 1);

  // Allowed target check
  await bot.message(msg('/scope_check 10.10.0.5'));
  assert.match(sent().at(-1).text, /IN SCOPE/);

  // Out-of-scope edge still blocked
  await bot.message(msg('/edge_add 10.10.0.5 8.8.8.8 T1021.002 high External host'));
  assert.match(sent().at(-1).text, /Blocked/i);

  // Record 2-hop attack chain
  await bot.message(msg('/edge_add 10.10.0.5 10.10.0.10 T1078 medium Lab cred reuse'));
  await bot.message(msg('/edge_add 10.10.0.10 10.10.0.20 T1021.002 critical SMB <pivot>'));
  assert.equal(await db.$count(attackEdges), 2);
  assert.equal(queued.length, 1);
  assert.equal(queued[0].name, 'notify');

  // Run queued notify task and verify HTML escaping
  const res = await notify(queued[0].input);
  assert.equal(res.sent, 1);
  assert.match(sent().at(-1).text, /&lt;pivot&gt;/);

  // /chains correlates 10.10.0.5 -> 10.10.0.10 -> 10.10.0.20
  await bot.message(msg('/chains'));
  assert.match(sent().at(-1).text, /10\.10\.0\.5.*10\.10\.0\.10.*10\.10\.0\.20/);

  // Mini App graph endpoint returns scope, edges, chains, tactics for admin
  const graph = await graphEndpoint({}, { user: { id: 42 } });
  assert.equal(graph.scope.length, 1);
  assert.equal(graph.edges.length, 2);
  assert.equal(graph.chains.length, 1);
  assert.equal(graph.chains[0].nodes.length, 3);
});

test('inline triage callback updates status and /forget wipes all user records', async () => {
  await kv.set('admin:ids', [42]);
  await bot.message(msg('/scope_add 10.10.0.0/24 os-lab'));
  await bot.message(msg('/edge_add 10.10.0.5 10.10.0.10 T1078 medium Initial'));
  const [edge] = await db.select().from(attackEdges).all();

  await bot.callbackQuery(cb(`apf:fp:${edge.id}`));
  const updated = await db.select().from(attackEdges).all();
  assert.equal(updated[0].status, 'false_positive');

  await bot.callbackQuery(cb('forget:confirm'));
  assert.equal(await db.$count(attackEdges), 0);
  assert.equal(await db.$count(scopeEntries), 0);
  assert.equal(await db.$count(auditLogs), 0);
});

test('cleanup task purges records older than 30 days', async () => {
  await db.insert(attackEdges).values({
    id: 'old-1',
    ownerId: 42,
    src: '10.10.0.1',
    dst: '10.10.0.2',
    technique: 'T1078',
    tactic: 'Initial Access',
    severity: 'low',
    status: 'open',
    note: '',
    createdAt: 100,
  }).run();
  await cleanup();
  assert.equal(await db.$count(attackEdges), 0);
});
