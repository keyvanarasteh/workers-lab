import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { db, reset, sent } from '../../../../workers-engine-tgcloud/testing/register.mjs';

const { bot } = await import('../tgcloud/lib/config.js');
const { users, firewallChecks } = await import('../tgcloud/schema.js');
const { default: lintPolicy } = await import('../tgcloud/endpoints/lintPolicy.js');
const { default: findProducts } = await import('../tgcloud/endpoints/findProducts.js');
const { default: cleanup } = await import('../tgcloud/tasks/cleanup.js');

beforeEach(reset);

const msg = (text) => ({ text, from: { id: 7, first_name: '<Ada>' }, chat: { id: 7, type: 'private' } });

test('tgcloud fw-linter: /lint audits UFW rules, stores check, and /forget clears all user data', async () => {
  await bot.message(msg('/lint ufw allow 22/tcp'));
  assert.match(sent()[0].text, /EXPOSED_SSH/);
  assert.equal(await db.$count(users), 1);
  assert.equal(await db.$count(firewallChecks), 1);

  await bot.callbackQuery({ id: 'q', data: 'forget:confirm', from: { id: 7 } });
  assert.equal(await db.$count(users), 0);
  assert.equal(await db.$count(firewallChecks), 0);
});

test('tgcloud fw-linter: Mini App endpoints lintPolicy and findProducts work', async () => {
  const report = await lintPolicy(
    { rules: 'type filter hook input priority 0; policy accept;\ntcp dport 3306 accept' },
    { initData: { user: { id: 9, first_name: 'Admin' } } },
  );
  assert.equal(report.engine, 'nftables');
  assert.equal(report.severity, 'CRITICAL');

  const res = await findProducts({ segment: 'smb', openSourceOnly: true });
  assert.equal(res.products.length, 1);
  assert.equal(res.products[0].id, 'opnsense-dec750');
});

test('tgcloud fw-linter: cleanup removes expired users and checks', async () => {
  const now = Math.floor(Date.now() / 1000);
  await db.insert(users).values([{ userId: 1, seenAt: 0 }, { userId: 2, seenAt: now }]).run();
  await db.insert(firewallChecks).values([
    { userId: 1, engine: 'ufw', riskScore: 45, severity: 'HIGH', summary: 'old', createdAt: 0 },
    { userId: 2, engine: 'ufw', riskScore: 0, severity: 'LOW', summary: 'new', createdAt: now },
  ]).run();
  await cleanup();
  assert.equal(await db.$count(users), 1);
  assert.equal(await db.$count(firewallChecks), 1);
});
