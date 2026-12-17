import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import {
  calls,
  db,
  EndpointError,
  kv,
  onFetch,
  reset,
  sent,
} from '../../../../workers-engine-tgcloud/testing/register.mjs';

const { bot } = await import('../tgcloud/lib/config.js');
const { CURATED_FEEDS, FeedSecurityError, fetchThreatFeed, isAllowedFeedUrl } = await import('../tgcloud/lib/feeds.js');
const { evaluatePolicy, normalizeDomain } = await import('../tgcloud/lib/policy.js');
const {
  createAlert,
  ensureDefaultSettings,
  nowSec,
  upsertRule,
} = await import('../tgcloud/lib/storage.js');
const {
  dohAlerts,
  dohAuditLogs,
  dohQueryLogs,
  dohRules,
  dohSettings,
  users,
} = await import('../tgcloud/schema.js');
const { default: setupTask } = await import('../tgcloud/tasks/setup.js');
const { default: dohAlertTask } = await import('../tgcloud/tasks/doh_alert.js');
const { default: syncFeedsTask } = await import('../tgcloud/tasks/sync_feeds.js');
const { default: cleanupTask } = await import('../tgcloud/tasks/cleanup.js');
const { default: dohStatusEndpoint } = await import('../tgcloud/endpoints/dohStatus.js');
const { default: dohSimulateEndpoint } = await import('../tgcloud/endpoints/dohSimulate.js');

beforeEach(reset);

const msg = (text, id = 42, first_name = 'Ada') => ({
  text,
  from: { id, first_name },
  chat: { id, type: 'private' },
});

test('public commands (/check, /status, /setup, /privacy, /forget) and forget:confirm cleanup', async () => {
  await ensureDefaultSettings();
  await upsertRule({ domain: 'ads.example.com', action: 'block', category: 'ads', createdBy: 42 });

  await bot.message(msg('/check sub.ads.example.com', 42));
  await bot.message(msg('/status', 42));
  await bot.message(msg('/setup', 42));
  await bot.message(msg('/privacy', 42));
  await bot.message(msg('/forget', 42));

  const out = sent();
  assert.match(out[0].text, /SINKHOLE/);
  assert.match(out[0].text, /ads\.example\.com/);
  assert.match(out[1].text, /Firewall mode: <code>normal<\/code>/);
  assert.match(out[2].text, /Mini App Policy Simulator/);
  assert.match(out[3].text, /Anonymized policy simulation telemetry/);
  assert.equal(out[4].reply_markup.inline_keyboard[0][0].callback_data, 'forget:confirm');

  assert.equal(await db.$count(users), 1);
  assert.equal(await db.$count(dohRules), 1);

  await bot.callbackQuery({ id: 'q1', data: 'forget:confirm', from: { id: 42 } });
  assert.equal(await db.$count(users), 0);
  assert.equal(await db.$count(dohRules), 0);
});

test('access control: non-admins refused on admin commands & callbacks; setup enables admin', async () => {
  await ensureDefaultSettings();
  await upsertRule({ domain: 'manual-keep.example', action: 'allow', category: 'allowlist', createdBy: 100 });
  const alertId = await createAlert({ domain: 'suspect.example.org', category: 'custom' });

  for (const cmd of ['/block evil.example', '/allow good.example', '/unblock manual-keep.example', '/mode lockdown', '/sinkhole nxdomain', '/sync', '/rules', '/stats', '/audit']) {
    await bot.message(msg(cmd, 999));
  }
  await bot.callbackQuery({ id: 'q-bad', data: `doh:allow:${alertId}`, from: { id: 999 }, message: { chat: { id: 999 } } });

  const nonAdminReplies = sent();
  assert.equal(nonAdminReplies.every((m) => m.text === 'Admins only.'), true);
  assert.equal(await db.$count(dohRules), 1);
  assert.equal(await db.$count(dohAuditLogs), 0);
  assert.equal((await db.select().from(dohAlerts).all())[0].status, 'open');

  // Seed admin via setup task
  await setupTask({ adminIds: [100], appUrl: 'https://app123.tgcloud.ai/' });
  onFetch(() => '0.0.0.0 feed-bad.example\n0.0.0.0 manual-keep.example\n');

  await bot.message(msg('/block evil.example malware', 100));
  await bot.message(msg('/mode strict', 100));
  await bot.message(msg('/sinkhole nxdomain', 100));
  await bot.message(msg('/sync', 100));
  await bot.message(msg('/rules', 100));
  await bot.message(msg('/audit', 100));

  const rules = await db.select().from(dohRules).all();
  assert.equal(rules.some((r) => r.domain === 'evil.example' && r.action === 'block'), true);
  assert.equal(rules.some((r) => r.domain === 'feed-bad.example' && r.action === 'block'), true);
  // Feed sync must NOT overwrite existing manual allow rule
  assert.equal(rules.find((r) => r.domain === 'manual-keep.example')?.action, 'allow');
  assert.equal(await db.$count(dohAuditLogs), 4);

  // Admin triage callback: allow & lock
  await bot.callbackQuery({ id: 'q-allow', data: `doh:allow:${alertId}`, from: { id: 100 }, message: { chat: { id: 100 } } });
  assert.equal((await db.select().from(dohAlerts).all())[0].status, 'allowed');

  const alert2 = await createAlert({ domain: 'c2.example.net', category: 'malware' });
  await bot.callbackQuery({ id: 'q-lock', data: `doh:lock:${alert2}`, from: { id: 100 }, message: { chat: { id: 100 } } });
  const settings = await db.select().from(dohSettings).all();
  assert.equal(settings.find((s) => s.key === 'firewall_mode')?.value, 'lockdown');
});

test('policy engine: precedence (allow > lockdown > block > strict) and domain validation', () => {
  assert.equal(normalizeDomain('Ads.Example.COM.'), 'ads.example.com');
  assert.equal(normalizeDomain('127.0.0.1'), null);
  assert.equal(normalizeDomain('localhost'), null);

  const snapshot = {
    mode: 'lockdown',
    sinkholeMode: 'nxdomain',
    rules: [
      { domain: 'bad.example', action: 'block', category: 'malware', matchSubdomains: true },
      { domain: 'ok.bad.example', action: 'allow', category: 'allowlist', matchSubdomains: true },
    ],
  };

  assert.equal(evaluatePolicy('https://evil.com', snapshot).decision, 'DENY');
  assert.equal(evaluatePolicy('ok.bad.example', snapshot).decision, 'ALLOW');
  assert.equal(evaluatePolicy('random.example.net', snapshot).decision, 'NXDOMAIN');
  assert.equal(
    evaluatePolicy('telemetry.service.example', { ...snapshot, mode: 'strict', sinkholeMode: 'zero_ip' }).decision,
    'SINKHOLE',
  );
});

test('feeds: regex SSRF & host allowlist guard rejects private/non-allowlisted URLs without fetch', async () => {
  for (const feed of CURATED_FEEDS) {
    assert.equal(isAllowedFeedUrl(feed.url), true);
  }

  for (const bad of [
    'http://urlhaus.abuse.ch/downloads/hostfile/',
    'https://user:pass@urlhaus.abuse.ch/downloads/hostfile/',
    'https://127.0.0.1/hosts',
    'https://10.0.0.1/hosts',
    'https://169.254.169.254/latest/meta-data/',
    'https://[::1]/hosts',
    'https://localhost/hosts',
    'https://internal.corp/hosts',
    'https://evil.example.org/hosts',
  ]) {
    assert.equal(isAllowedFeedUrl(bad), false, bad);
  }

  let fetchCalls = 0;
  onFetch(() => {
    fetchCalls += 1;
    return '0.0.0.0 bad.example';
  });

  await assert.rejects(
    () => fetchThreatFeed({ id: 'ssrf', name: 'SSRF', category: 'test', url: 'https://169.254.169.254/hosts' }),
    (e) => e instanceof FeedSecurityError,
  );
  assert.equal(fetchCalls, 0);
});

test('Mini App endpoints: auth, validation, rate limit via cache.incr(), and zero per-request kv.set()', async () => {
  await ensureDefaultSettings();
  await upsertRule({ domain: 'tracker.example.org', action: 'block', category: 'ads', createdBy: 1 });

  await assert.rejects(() => dohStatusEndpoint({}, {}), (e) => e instanceof EndpointError);
  await assert.rejects(() => dohSimulateEndpoint({ domain: 'example.com' }, {}), (e) => e instanceof EndpointError);

  const authCtx = { initData: { user: { id: 77, first_name: 'Ada' } } };
  await assert.rejects(() => dohSimulateEndpoint({ domain: '127.0.0.1' }, authCtx), (e) => e instanceof EndpointError);

  const kvBefore = kv.map.size;
  const sim = await dohSimulateEndpoint({ domain: 'api.tracker.example.org' }, authCtx);
  assert.equal(sim.decision, 'SINKHOLE');
  assert.equal(sim.matchedRule, 'tracker.example.org');

  const status = await dohStatusEndpoint({}, authCtx);
  assert.equal(status.mode, 'normal');
  assert.equal(status.rules.total, 1);
  assert.equal(status.stats24.blocked, 1);
  assert.equal(kv.map.size, kvBefore);

  const logs = await db.select().from(dohQueryLogs).all();
  assert.equal(logs.length, 1);
  assert.notEqual(logs[0].profileHash, '77');

  // Exhaust 30/min simulator rate limit cleanly via cache.incr() (2 calls already executed above)
  for (let i = 0; i < 28; i++) {
    await dohSimulateEndpoint({ domain: 'example.com' }, authCtx);
  }
  await assert.rejects(
    () => dohSimulateEndpoint({ domain: 'example.com' }, authCtx),
    (e) => e instanceof EndpointError && /Rate limit/.test(e.message),
  );
});

test('tasks: doh_alert escapes HTML + button bytes <= 64, sync_feeds & cleanup work', async () => {
  await setupTask({ adminIds: [100] });
  await dohAlertTask({ alertId: 5, domain: 'evil<img>.example', qtype: 'A', category: 'malware', decision: 'SINKHOLE' });

  const alertMsg = sent()[0];
  assert.equal(alertMsg.chat_id, 100);
  assert.match(alertMsg.text, /evil&lt;img&gt;\.example/);
  assert.deepEqual(
    alertMsg.reply_markup.inline_keyboard[0].map((b) => b.callback_data),
    ['doh:allow:5', 'doh:lock:5', 'doh:ack:5'],
  );

  onFetch(() => '0.0.0.0 sched-bad.example\n');
  await syncFeedsTask();
  assert.equal(await db.$count(dohRules), 1);
  assert.equal(await db.$count(dohAuditLogs), 1);

  const now = nowSec();
  await db
    .insert(dohQueryLogs)
    .values([
      { id: 1, domain: 'old.example', qtype: 'A', decision: 'ALLOW', matchedRule: null, category: null, profileHash: 'aa', createdAt: now - 20 * 86_400 },
      { id: 2, domain: 'new.example', qtype: 'A', decision: 'ALLOW', matchedRule: null, category: null, profileHash: 'bb', createdAt: now - 30 },
    ])
    .run();
  await cleanupTask();
  assert.equal(await db.$count(dohQueryLogs), 1);
  assert.equal((await db.select().from(dohQueryLogs).all())[0].domain, 'new.example');
  assert.ok(calls.length >= 2);
});
