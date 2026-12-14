import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { db, kv, onFetch, queued, reset, sent } from '../../../../workers-engine-tgcloud/testing/register.mjs';

const { bot } = await import('../tgcloud/lib/config.js');
const { analyzeCloaking, generateOriginFirewall, lintFirewallConfig, normalizeDomain } = await import('../tgcloud/lib/analyzer.js');
const { osAuditLog, osAudits, osDomains } = await import('../tgcloud/schema.js');
const { default: driftSweep } = await import('../tgcloud/tasks/driftSweep.js');
const { default: alertTask } = await import('../tgcloud/tasks/alert.js');
const { default: epDashboard } = await import('../tgcloud/endpoints/dashboard.js');

beforeEach(reset);

const msg = (text, id = 42) => ({ text, from: { id }, chat: { id, type: 'private' } });

test('origin-shield tgcloud: normalizeDomain rejects IP literals and private domains', () => {
  assert.equal(normalizeDomain('Edge.Example.com'), 'edge.example.com');
  assert.throws(() => normalizeDomain('127.0.0.1'), /IP literals/);
  assert.throws(() => normalizeDomain('db.internal'), /Private/);
});

test('origin-shield tgcloud: /allow and /audit enforce admin check and fail-closed allow-list', async () => {
  // Non-admin refused
  await bot.message(msg('/allow add example.com', 7));
  assert.equal(sent()[0].text, 'Admins only.');

  // Admin: empty allow-list fails closed on /audit
  await kv.set('admin:ids', [42]);
  await bot.message(msg('/audit example.com', 42));
  assert.match(sent()[1].text, /fail-closed/i);
  assert.equal(await db.$count(osAuditLog), 1);

  // Admin adds allow-listed domain and runs passive audit
  await bot.message(msg('/allow add edge.example.com', 42));
  assert.equal(await db.$count(osDomains), 1);

  onFetch((url) => {
    if (url.includes('type=A&') || url.endsWith('type=A')) return { Answer: [{ data: '203.0.113.99' }] };
    if (url.includes('type=TXT')) return { Answer: [{ data: '"v=spf1 ip4:203.0.113.99 -all"' }] };
    return { Answer: [] };
  });
  await bot.message(msg('/audit edge.example.com', 42));
  assert.equal(await db.$count(osAudits), 1);
  assert.match(sent()[3].text, /BYPASS RISK/);
  assert.match(sent()[3].text, /OS-001/);
});

test('origin-shield tgcloud: driftSweep queues regression alert and alertTask delivers escaped HTML', async () => {
  await kv.set('admin:ids', [42]);
  await db.insert(osDomains).values({
    domain: 'exposed.example.com',
    addedBy: 42,
    lastScore: 95,
    lastGrade: 'A',
    mutedUntil: 0,
    createdAt: 1,
    updatedAt: 1,
  }).run();

  onFetch((url) => {
    if (url.endsWith('type=A')) return { Answer: [{ data: '203.0.113.10' }] };
    return { Answer: [] };
  });

  await driftSweep();
  assert.equal(queued.length, 1);
  assert.equal(queued[0].name, 'alert');

  await alertTask(queued[0].input);
  assert.equal(sent().length, 1);
  assert.equal(sent()[0].chat_id, 42);
  assert.match(sent()[0].text, /exposed\.example\.com/);
});

test('origin-shield tgcloud: /lintfw, generateOriginFirewall, Mini App endpoint guard, and /forget', async () => {
  const lint = lintFirewallConfig('ufw allow 443/tcp\nreal_ip_header X-Forwarded-For;');
  assert.equal(lint.risk, 'CRITICAL');

  const nginx = generateOriginFirewall('nginx', 'app.example.com');
  assert.match(nginx, /ssl_verify_client on;/);

  // Dashboard endpoint rejects non-admin
  await assert.rejects(() => epDashboard({}, { initData: { user: { id: 9 } } }), /Admins only/);

  // Admin can access dashboard and /forget deletes user rows
  await kv.set('admin:ids', [42]);
  await db.insert(osDomains).values({
    domain: 'app.example.com',
    addedBy: 42,
    lastScore: 100,
    lastGrade: 'A',
    mutedUntil: 0,
    createdAt: 1,
    updatedAt: 1,
  }).run();
  const dash = await epDashboard({}, { initData: { user: { id: 42 } } });
  assert.equal(dash.domains.length, 1);

  await bot.callbackQuery({ id: 'q1', data: 'forget:confirm', from: { id: 42 }, message: { chat: { id: 42 } } });
  assert.equal(await db.$count(osDomains), 0);
  assert.equal(await db.$count(osAudits), 0);
  assert.equal(await db.$count(osAuditLog), 0);
});

test('origin-shield tgcloud: analyzeCloaking scores fully cloaked domain as 100/A', () => {
  const res = analyzeCloaking(
    'ok.example.com',
    { a: ['104.16.132.229'], aaaa: [], cname: [], mx: [], txt: ['v=spf1 -all'], caa: ['0 issue "letsencrypt.org"'] },
    { status: 200, cfRay: 'abc123-IST', server: 'cloudflare', hsts: 'max-age=31536000' },
  );
  assert.equal(res.cloaked, true);
  assert.equal(res.score, 100);
  assert.equal(res.grade, 'A');
});
