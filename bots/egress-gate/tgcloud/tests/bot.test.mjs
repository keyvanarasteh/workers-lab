import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { db, kv, onFetch, queued, reset, sent } from '../../../../workers-engine-tgcloud/testing/register.mjs';

const { bot } = await import('../tgcloud/lib/config.js');
const { evaluateEgress, scoreDnsExfiltration } = await import('../tgcloud/lib/policy.js');
const { egressAlerts, egressDecisions, egressQuarantine, egressRules } = await import('../tgcloud/schema.js');
const { default: dashboard } = await import('../tgcloud/endpoints/dashboard.js');
const { default: checkEndpoint } = await import('../tgcloud/endpoints/check.js');
const { default: notify } = await import('../tgcloud/tasks/notify.js');
const { default: dailyDigest } = await import('../tgcloud/tasks/dailyDigest.js');
const { default: cleanup } = await import('../tgcloud/tasks/cleanup.js');

beforeEach(() => {
  reset();
  onFetch(() => ({ Answer: [{ type: 1, data: '93.184.216.34' }] }));
});

const msg = (text, id = 42) => ({ text, from: { id }, chat: { id, type: 'private' } });
const cb = (data, id = 42) => ({ id: 'cb1', data, from: { id }, message: { chat: { id, type: 'private' } } });

test('tgcloud policy: blocks SSRF, punycode, DNS rebinding, and high-entropy tunneling', async () => {
  const now = 1_700_000_000;
  const rules = [{ domain: '*.example.com', action: 'allow', expiresAt: null }];

  const ssrf = await evaluateEgress('http://127.0.0.1:8080/admin', rules, now);
  assert.equal(ssrf.verdict, 'block');
  assert.equal(ssrf.reason, 'ssrf_private_ip');

  const puny = await evaluateEgress('https://xn--pple-43d.com', rules, now);
  assert.equal(puny.verdict, 'block');
  assert.equal(puny.reason, 'punycode_homograph');

  const tunnel = await evaluateEgress('https://9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a.exfil.example.com', rules, now);
  assert.equal(tunnel.verdict, 'block');
  assert.equal(tunnel.reason, 'dns_tunnel_suspected');
  assert.ok(scoreDnsExfiltration('9f8e7d6c5b4a3f2e1d0c9b8a7f6e5d4c3b2a.exfil.example.com').exfilScore >= 60);

  onFetch(() => ({ Answer: [{ type: 1, data: '10.0.0.5' }] }));
  const rebind = await evaluateEgress('https://rebind.example.com', rules, now);
  assert.equal(rebind.verdict, 'block');
  assert.equal(rebind.reason, 'dns_rebinding');
});

test('tgcloud /allow enforces admin and /check logs decision + weighted auto-quarantine', async () => {
  await bot.message(msg('/allow add api.github.com'));
  assert.equal(sent()[0].text, 'Admins only.');
  assert.equal(await db.$count(egressRules), 0);

  await kv.set('admin:ids', [42]);
  await bot.message(msg('/allow add api.github.com'));
  assert.equal(await db.$count(egressRules), 1);

  await bot.message(msg('/check https://api.github.com/repos svc:ok'));
  assert.match(sent()[2].text, /Egress ALLOW/);

  // 6 un-allowlisted checks (cost 5 each = 30 > 25) trigger auto-quarantine & queue alert
  for (let i = 0; i < 6; i++) {
    await checkEndpoint({ target: 'https://unknown.example.org/hook', clientId: 'svc:burst' }, { user: { id: 42 } });
  }
  assert.equal(await db.$count(egressQuarantine), 1);
  assert.ok(queued.some((q) => q.name === 'notify' && q.input.quarantined === true));

  const dash = await dashboard();
  assert.equal(dash.stats.activeQuarantines, 1);
  assert.ok(dash.decisions.length >= 7);
});

test('tgcloud callbacks, notify, dailyDigest, cleanup, and /forget work end to end', async () => {
  await kv.set('admin:ids', [42]);
  await bot.message(msg('/alerts on'));
  assert.equal(await db.$count(egressAlerts), 1);

  const res = await checkEndpoint({ target: 'https://blocked.example.net', clientId: 'svc:test' }, { user: { id: 42 } });
  assert.equal(res.verdict, 'block');

  // Queue notify sends alert to subscribed admin chat
  await notify(queued[0].input);
  assert.ok(sent().some((m) => m.text.includes('Egress Gate Alert')));

  // Admin callback temp-allows domain
  await bot.callbackQuery(cb(`eg:ta:${res.id}`));
  assert.equal(await db.$count(egressRules), 1);

  // Daily digest sends 24h summary
  await dailyDigest();
  assert.ok(sent().some((m) => m.text.includes('24h Digest')));

  // Cleanup keeps permanent rules and removes expired rules
  await db.insert(egressRules).values({ domain: 'perm.example.com', action: 'allow', expiresAt: null, createdBy: 42, createdAt: 1 }).run();
  await db.insert(egressRules).values({ domain: 'old.example.com', action: 'allow', expiresAt: 1, createdBy: 42, createdAt: 1 }).run();
  await cleanup();
  const remaining = await db.select().from(egressRules).all();
  assert.ok(remaining.some((r) => r.domain === 'perm.example.com'));
  assert.equal(remaining.some((r) => r.domain === 'old.example.com'), false);

  // /forget asks confirmation, then forget:confirm deletes user decisions and alert subscription
  assert.ok((await db.$count(egressDecisions)) > 0);
  await bot.message(msg('/forget'));
  await bot.callbackQuery(cb('forget:confirm'));
  assert.equal(await db.$count(egressDecisions), 0);
  assert.equal(await db.$count(egressAlerts), 0);
});
