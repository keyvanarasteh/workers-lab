import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { db, kv, onFetch, queued, reset, sent } from '../../../../workers-engine-tgcloud/testing/register.mjs';

const { bot } = await import('../tgcloud/lib/config.js');
const { analyzePassiveSurface, isTargetInScope, normalizeScopeEntry, parsePublicInspectUrl } = await import('../tgcloud/lib/analyzer.js');
const { slAuditLog, slFindings, slScope, slSnapshots } = await import('../tgcloud/schema.js');
const { default: driftWatch } = await import('../tgcloud/tasks/driftWatch.js');
const { default: alertTask } = await import('../tgcloud/tasks/alert.js');
const { default: epDashboard } = await import('../tgcloud/endpoints/dashboard.js');

beforeEach(reset);

const msg = (text, id = 42) => ({ text, from: { id }, chat: { id, type: 'private' } });

test('surface-lens tgcloud: fail-closed scope and SSRF checks reject empty/out-of-scope/private targets', () => {
  assert.equal(isTargetInScope('example.com', []), false);
  assert.deepEqual(normalizeScopeEntry('*.example.com'), { entry: '*.example.com', kind: 'wildcard' });
  assert.deepEqual(normalizeScopeEntry('lab:android-mobsf'), { entry: 'lab:android-mobsf', kind: 'lab' });
  assert.throws(() => parsePublicInspectUrl('http://127.0.0.1/admin'), /private|loopback/i);
  assert.throws(() => parsePublicInspectUrl('http://internal.local/'), /private|loopback/i);
});

test('surface-lens tgcloud: /inspect blocks empty scope, out-of-scope host, and non-admin; allows in-scope passive audit', async () => {
  // Non-admin refused
  await bot.message(msg('/scope add app.example.com', 7));
  assert.equal(sent()[0].text, 'Admins only.');

  await kv.set('admin:ids', [42]);

  // Empty scope refused (fail-closed) and logged as DENY
  await bot.message(msg('/inspect https://app.example.com/', 42));
  assert.match(sent()[1].text, /fail-closed|empty/i);
  assert.equal(await db.$count(slAuditLog), 1);

  // Add scope entry and test out-of-scope refusal
  await bot.message(msg('/scope add app.example.com', 42));
  await bot.message(msg('/inspect https://other.example.org/', 42));
  assert.match(sent()[3].text, /out-of-scope/i);

  // In-scope passive inspection succeeds, detects flaws, and redacts raw cookie value
  const rawSecret = 'top_secret_cookie_999';
  onFetch(() => ({
    headers: {
      'content-security-policy': "script-src 'unsafe-inline' https://cdnjs.cloudflare.com",
      'set-cookie': [`session=${rawSecret}; Path=/`],
    },
  }));
  await bot.message(msg('/inspect https://app.example.com/', 42));
  assert.equal(await db.$count(slSnapshots), 1);
  assert.ok((await db.$count(slFindings)) >= 3);
  const snap = await db.select().from(slSnapshots).get();
  assert.equal(snap.headersJson.includes(rawSecret), false);
});

test('surface-lens tgcloud: driftWatch queues alert on severe finding and alertTask sends to admin', async () => {
  await kv.set('admin:ids', [42]);
  await db.insert(slScope).values({
    entry: 'watch.example.com',
    kind: 'domain',
    addedBy: 42,
    lastScore: 95,
    createdAt: 1,
    updatedAt: 1,
  }).run();

  onFetch(() => ({
    headers: {
      'access-control-allow-origin': 'null',
      'access-control-allow-credentials': 'true',
    },
  }));

  await driftWatch();
  assert.equal(queued.length, 1);
  assert.equal(queued[0].name, 'alert');

  await alertTask(queued[0].input);
  assert.equal(sent().length, 1);
  assert.equal(sent()[0].chat_id, 42);
  assert.match(sent()[0].text, /watch\.example\.com/);
});

test('surface-lens tgcloud: confidential dashboard requires admin and /forget wipes all user data', async () => {
  await assert.rejects(() => epDashboard({}, { initData: { user: { id: 9 } } }), /Admins only/);

  await kv.set('admin:ids', [42]);
  await db.insert(slScope).values({
    entry: 'wipe.example.com',
    kind: 'domain',
    addedBy: 42,
    lastScore: 80,
    createdAt: 1,
    updatedAt: 1,
  }).run();

  const dash = await epDashboard({}, { initData: { user: { id: 42 } } });
  assert.equal(dash.scope.length, 1);

  await bot.callbackQuery({ id: 'q1', data: 'forget:confirm', from: { id: 42 }, message: { chat: { id: 42 } } });
  assert.equal(await db.$count(slScope), 0);
  assert.equal(await db.$count(slSnapshots), 0);
  assert.equal(await db.$count(slFindings), 0);
  assert.equal(await db.$count(slAuditLog), 0);
});

test('surface-lens tgcloud: hardened headers produce 100/A', () => {
  const res = analyzePassiveSurface('clean.example.com', {
    'content-security-policy': "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    'strict-transport-security': 'max-age=31536000',
    'x-content-type-options': 'nosniff',
    'cross-origin-opener-policy': 'same-origin',
  });
  assert.equal(res.score, 100);
  assert.equal(res.grade, 'A');
});
