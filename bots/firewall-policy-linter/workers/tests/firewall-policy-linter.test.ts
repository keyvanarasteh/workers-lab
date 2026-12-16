import { test } from 'node:test';
import assert from 'node:assert/strict';
import { basics, createBot, handleMessage } from '@workers-lab/engine';
import { fakeCore, fakeMessage } from '../../../../workers-engine/tests/fixtures/telegram';
import fwModule from '../module';
import { findFirewallProducts, lintFirewallPolicy } from '../linter';

test('fw-linter: detects critical UFW exposures and default allow incoming', () => {
  const report = lintFirewallPolicy('ufw default allow incoming\nufw allow 22/tcp\nufw allow 3389/tcp');
  assert.equal(report.engine, 'ufw');
  assert.equal(report.severity, 'CRITICAL');
  assert.equal(report.riskScore, 100);
  assert.ok(report.findings.some((f) => f.code === 'DEFAULT_ACCEPT_INBOUND'));
  assert.ok(report.findings.some((f) => f.code === 'EXPOSED_SSH'));
  assert.ok(report.findings.some((f) => f.code === 'EXPOSED_RDP'));
});

test('fw-linter: evaluates nftables policy drop + restricted CIDR cleanly', () => {
  const report = lintFirewallPolicy(
    'type filter hook input priority 0; policy drop;\nct state established,related accept\nip saddr 10.10.0.0/24 tcp dport 22 accept',
  );
  assert.equal(report.engine, 'nftables');
  assert.equal(report.riskScore, 0);
  assert.equal(report.severity, 'LOW');
  assert.equal(report.findings.length, 0);
});

test('fw-linter: fails closed on empty or malformed input', () => {
  assert.throws(() => lintFirewallPolicy(''), /Provide UFW or nftables/);
  assert.throws(() => lintFirewallPolicy('DROP TABLE users;'), /Unrecognized rule syntax/);
});

test('fw-linter: product finder filters by segment and throughput', () => {
  const smb = findFirewallProducts({ segment: 'smb', openSourceOnly: true });
  assert.equal(smb.length, 1);
  assert.equal(smb[0]?.id, 'opnsense-dec750');

  const dc = findFirewallProducts({ segment: 'datacenter', minGbps: 40 });
  assert.equal(dc.length, 1);
  assert.equal(dc[0]?.id, 'paloalto-pa3410');
});

test('fw-linter: /lint replies with escaped HTML and /subscribe blocks non-admin', async () => {
  const bot = createBot([basics, fwModule]);
  const { core, api, db } = fakeCore();
  const botCore = { ...core, bot };

  await handleMessage(bot.registry, fakeMessage('/lint ufw allow 22/tcp'), botCore);
  await handleMessage(bot.registry, fakeMessage('/subscribe'), botCore);

  const texts = api.sent().map((p) => String(p.text));
  assert.match(texts[0] ?? '', /EXPOSED_SSH/);
  assert.match(texts[1] ?? '', /admins/i);
  assert.equal(db.statements.some((s) => /INSERT INTO firewall_subscribers/.test(s.sql)), false);
});

test('fw-linter: forget removes user audit logs and subscriptions', async () => {
  const db = fakeCore().db;
  await fwModule.forget?.(db as unknown as D1Database, 99);
  assert.ok(db.statements.some((s) => /DELETE FROM firewall_lint_logs/.test(s.sql) && s.binds[0] === 99));
  assert.ok(db.statements.some((s) => /DELETE FROM firewall_subscribers/.test(s.sql) && s.binds[0] === 99));
});
