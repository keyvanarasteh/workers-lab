import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { cache, db, kv, queued, reset, sent } from '../../../../workers-engine-tgcloud/testing/register.mjs';

const { bot, HMAC_SECRET_KEY, LATEST_CACHE_KEY, SCOPE_KEY } = await import('../tgcloud/lib/config.js');
const { signHmac } = await import('../tgcloud/lib/security.js');
const { auditLogs, runs } = await import('../tgcloud/schema.js');
const { default: ingestRun } = await import('../tgcloud/tasks/ingestRun.js');
const { default: notifyRun } = await import('../tgcloud/tasks/notifyRun.js');
const { default: runsEndpoint } = await import('../tgcloud/endpoints/runs.js');
const { default: triageEndpoint } = await import('../tgcloud/endpoints/triage.js');

beforeEach(reset);

const SECRET = 'tgcloud-unit-test-hmac-secret';
const msg = (text, id = 42) => ({ text, from: { id }, chat: { id, type: 'private' } });
const cb = (data, id = 42) => ({ id: 'cb-1', data, from: { id }, message: { chat: { id } } });

const samplePayload = {
  run_id: 'run-mob-01',
  vm_id: 'oslab-android-01',
  platform: 'android',
  event_type: 'mobsf_static',
  status: 'finished',
  app_name: 'banking-lab.apk',
  artifact_sha256: 'b'.repeat(64),
  security_score: 38,
  high_count: 4,
  medium_count: 2,
  low_count: 1,
  summary: 'Hardcoded lab key <b>escaped</b>',
};

async function signedEnvelope(payload, overrides = {}) {
  const rawBody = JSON.stringify(payload);
  const timestamp = overrides.timestamp ?? String(Math.floor(Date.now() / 1000));
  const nonce = overrides.nonce ?? `nonce-${Math.random().toString(36).slice(2, 14)}`;
  const signature = overrides.signature ?? await signHmac(overrides.secret ?? SECRET, timestamp, nonce, rawBody);
  return { rawBody, timestamp, nonce, signature };
}

test('tgcloud: empty scope fails closed with 403', async () => {
  await kv.set(HMAC_SECRET_KEY, SECRET);
  const res = await ingestRun(await signedEnvelope(samplePayload));
  assert.equal(res.ok, false);
  assert.equal(res.status, 403);
  assert.equal(await db.$count(runs), 0);
});

test('tgcloud: invalid HMAC is rejected with 401 and out-of-scope VM with 403', async () => {
  await kv.set(HMAC_SECRET_KEY, SECRET);
  await kv.set(SCOPE_KEY, ['oslab-linux-01']);

  const badSig = await ingestRun(await signedEnvelope(samplePayload, { signature: 'f'.repeat(64) }));
  assert.equal(badSig.status, 401);

  const outOfScope = await ingestRun(await signedEnvelope(samplePayload));
  assert.equal(outOfScope.status, 403);
  assert.equal(await db.$count(runs), 0);
  assert.equal(await db.$count(auditLogs), 1);
});

test('tgcloud: valid in-scope ingest saves run, blocks replay, queues notifyRun, and escapes HTML', async () => {
  await kv.set('admin:ids', [42]);
  await kv.set(HMAC_SECRET_KEY, SECRET);
  await kv.set(SCOPE_KEY, ['oslab-android-01', 'oslab-linux-01']);

  const env = await signedEnvelope(samplePayload, { nonce: 'tgcloud-nonce-9999' });
  const res = await ingestRun(env);
  assert.equal(res.ok, true);
  assert.equal(res.status, 202);
  assert.equal(await db.$count(runs), 1);
  assert.equal(queued.length, 1);
  assert.equal(queued[0].name, 'notifyRun');

  // Replay rejected
  const replay = await ingestRun(env);
  assert.equal(replay.status, 409);

  // Notify sends escaped HTML with inline triage keyboard
  await notifyRun(queued[0].input);
  assert.equal(sent().length, 1);
  assert.match(sent()[0].text, /&lt;b&gt;escaped&lt;\/b&gt;/);
  assert.equal(sent()[0].reply_markup.inline_keyboard[0].length, 3);
});

test('tgcloud: adminOnly commands, high_risk filter, callback triage, Mini App endpoints, and /forget', async () => {
  await kv.set('admin:ids', [42]);
  await kv.set(HMAC_SECRET_KEY, SECRET);
  await kv.set(SCOPE_KEY, ['oslab-android-01', 'oslab-linux-01']);
  await kv.set(LATEST_CACHE_KEY, ['cached']);

  await ingestRun(await signedEnvelope(samplePayload));
  await ingestRun(await signedEnvelope({
    run_id: 'run-linux-low',
    vm_id: 'oslab-linux-01',
    platform: 'linux',
    event_type: 'vm_job',
    status: 'finished',
    security_score: 92,
    high_count: 0,
    medium_count: 0,
    low_count: 1,
    summary: 'Clean baseline check',
  }));

  // Non-admin refused on command and Mini App endpoint
  await bot.message(msg('/high_risk', 999));
  assert.equal(sent()[0].text, 'Admins only.');
  await assert.rejects(() => runsEndpoint({}, { initData: { user: { id: 999 } } }), /Admins only/);

  // Admin /high_risk returns only the high-risk MobSF run
  await bot.message(msg('/high_risk', 42));
  assert.match(sent()[1].text, /run-mob-01/);
  assert.doesNotMatch(sent()[1].text, /run-linux-low/);

  // Mini App endpoints work for admin
  const highData = await runsEndpoint({ highOnly: true }, { initData: { user: { id: 42 } } });
  assert.equal(highData.runs.length, 1);
  assert.equal(highData.runs[0].runId, 'run-mob-01');

  await triageEndpoint({ runId: 'run-mob-01', action: 'crit' }, { initData: { user: { id: 42 } } });
  const afterCrit = await runsEndpoint({ highOnly: true }, { initData: { user: { id: 42 } } });
  assert.equal(afterCrit.runs[0].triageStatus, 'critical');

  // Inline callback triage:ack and triage:del
  await bot.callbackQuery(cb('triage:ack:run-mob-01', 42));
  const afterAck = await runsEndpoint({ highOnly: false }, { initData: { user: { id: 42 } } });
  const mob = afterAck.runs.find((r) => r.runId === 'run-mob-01');
  assert.equal(mob.triageStatus, 'reviewed');

  // /forget confirm deletes all runs, auditLogs, and KV/cache keys
  await bot.callbackQuery(cb('forget:confirm', 42));
  assert.equal(await db.$count(runs), 0);
  assert.equal(await db.$count(auditLogs), 0);
  assert.equal(await kv.get(LATEST_CACHE_KEY), null);
  assert.equal(await cache.get(LATEST_CACHE_KEY), null);
});
