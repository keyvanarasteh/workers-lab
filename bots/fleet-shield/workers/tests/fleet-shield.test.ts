import { test } from 'node:test';
import assert from 'node:assert/strict';
// @ts-expect-error the root typecheck has no Node types; the test runner is Node
import { readFileSync } from 'node:fs';
// @ts-expect-error the root typecheck has no Node types; the test runner is Node
import { DatabaseSync } from 'node:sqlite';
import {
  basics,
  createBot,
  createWorker,
  handleCallbackQuery,
  handleMessage,
  nowSec,
  type BotContext,
  type EndpointContext,
  type Env,
  type TaskContext,
  type TaskMessage,
} from '@workers-lab/engine';
import { fakeCallback, fakeCore, fakeMessage, fakeUser } from '../../../../workers-engine/tests/fixtures/telegram';
import fleetShield, { checkHeartbeats, correlateIp, sendFleetAlert } from '../module';
import { normalizeTarget, parseTtlSec, signAgentMessage } from '../net';
import { expireStaleBans } from '../store';

function sqliteD1(): D1Database {
  const sql = new DatabaseSync(':memory:');
  for (const file of ['0001_engine.sql', '0002_seen_updates.sql', '0100_fleet_shield.sql']) {
    sql.exec(readFileSync(`bots/fleet-shield/workers/migrations/${file}`, 'utf8'));
  }
  const wrap = (query: string, binds: unknown[]) => ({
    async first<T>() {
      return (sql.prepare(query).get(...(binds as never[])) ?? null) as T | null;
    },
    async all<T>() {
      return { results: sql.prepare(query).all(...(binds as never[])) as T[] };
    },
    async run() {
      const res = sql.prepare(query).run(...(binds as never[]));
      return { meta: { changes: Number(res.changes) } };
    },
  });
  return {
    prepare(query: string) {
      let binds: unknown[] = [];
      const st = {
        bind(...values: unknown[]) {
          binds = values;
          return st;
        },
        ...wrap(query, binds),
        first<T>() { return wrap(query, binds).first<T>(); },
        all<T>() { return wrap(query, binds).all<T>(); },
        run() { return wrap(query, binds).run(); },
      };
      return st;
    },
    async batch(stmts: { run?: () => Promise<unknown> }[]) {
      const out = [];
      for (const s of stmts) out.push(s.run ? await s.run() : { meta: { changes: 0 } });
      return out;
    },
  } as unknown as D1Database;
}

function memoryKv(opts: { refusePut?: boolean } = {}) {
  const store = new Map<string, string>();
  let puts = 0;
  const kv = {
    store,
    get puts() { return puts; },
    async get(key: string) { return store.get(key) ?? null; },
    async put(key: string, value: string) {
      puts += 1;
      if (opts.refusePut) throw new Error('KV put() limit exceeded for the day.');
      store.set(key, value);
    },
    async delete(key: string) { store.delete(key); },
  };
  return kv as unknown as KVNamespace & { store: Map<string, string>; puts: number };
}

function setupHarness(opts: { adminIds?: string; refuseKv?: boolean } = {}) {
  const db = sqliteD1();
  const kv = memoryKv({ refusePut: opts.refuseKv });
  const queued: { name: string; input: unknown; delay?: number }[] = [];
  const base = fakeCore({
    ADMIN_CHAT_IDS: opts.adminIds ?? '99',
    TELEGRAM_WEBHOOK_SECRET: 'test-webhook-secret-for-fleet',
    DB: db,
    CACHE: kv,
    TASKS: {
      async send(msg: TaskMessage, options?: { delaySeconds?: number }) {
        queued.push({ name: msg.name, input: msg.input, delay: options?.delaySeconds });
      },
    } as unknown as Queue<TaskMessage>,
  });
  const bot = createBot([basics, fleetShield]);
  const core: BotContext = {
    ...base.core,
    bot,
    enqueue: async (name, input, qOpts) => {
      queued.push({ name, input, delay: qOpts?.delay });
    },
  };
  return { db, kv, queued, core, bot, api: base.api };
}

test('fleet-shield: IP/CIDR/TTL validators enforce public targets and bounded ranges', () => {
  assert.equal(normalizeTarget('203.0.113.55').target, '203.0.113.55');
  assert.equal(normalizeTarget('198.51.100.77/24').target, '198.51.100.0/24');
  assert.equal(normalizeTarget('2001:db8:1::1/48').target, '2001:db8:1:0:0:0:0:0/48');

  assert.throws(() => normalizeTarget('127.0.0.1'), /protected/);
  assert.throws(() => normalizeTarget('10.20.30.40'), /protected/);
  assert.throws(() => normalizeTarget('192.168.1.0/24'), /protected/);
  assert.throws(() => normalizeTarget('::1'), /protected/);
  assert.throws(() => normalizeTarget('198.51.100.0/16'), /wider than \/24/);
  assert.throws(() => normalizeTarget('2001:db8::/32'), /wider than \/48/);

  assert.equal(parseTtlSec(''), 86_400);
  assert.equal(parseTtlSec('7d'), 7 * 86_400);
  assert.throws(() => parseTtlSec('60s'), /between 5m and 30d/);
  assert.throws(() => parseTtlSec('90d'), /between 5m and 30d/);
});

test('fleet-shield: non-admin is blocked on admin commands, callbacks, and Mini App decide endpoint', async () => {
  const { core, bot, api, db } = setupHarness({ adminIds: '99' });

  await handleMessage(bot.registry, fakeMessage('/agent_add vps-1', { from: fakeUser({ id: 42 }), chat: { id: 42, type: 'private' } }), core);
  await handleMessage(bot.registry, fakeMessage('/ban 203.0.113.10 24h', { from: fakeUser({ id: 42 }), chat: { id: 42, type: 'private' } }), core);
  await handleMessage(bot.registry, fakeMessage('/allow 198.51.100.0/24', { from: fakeUser({ id: 42 }), chat: { id: 42, type: 'private' } }), core);

  const sentTexts = api.sent().map((m) => String(m.text));
  assert.equal(sentTexts.length, 3);
  for (const t of sentTexts) assert.match(t, /admins/i);

  const activeBans = await db.prepare('SELECT COUNT(*) AS n FROM fs_bans WHERE active = 1').first<{ n: number }>();
  assert.equal(activeBans?.n, 0);

  await handleCallbackQuery(
    bot.registry,
    fakeCallback('fs:ban24:1', { from: fakeUser({ id: 42 }), message: fakeMessage('alert', { chat: { id: 42, type: 'private' } }) }),
    core,
  );
  const cbAnswers = api.sent('answerCallbackQuery');
  assert.match(String(cbAnswers[0]?.text ?? ''), /admins/i);

  const decide = bot.endpoints.get('fleetDecide');
  assert.ok(decide);
  await assert.rejects(
    () => decide({ action: 'ban', target: '203.0.113.10' }, { ...core, user: fakeUser({ id: 42 }), via: 'miniapp', email: null } as EndpointContext),
    /Admins only/,
  );
});

test('fleet-shield: allow-list prevents banning protected ranges and deactivates overlapping bans', async () => {
  const { core, bot, api, db } = setupHarness({ adminIds: '99' });
  const adminMsg = (text: string) => fakeMessage(text, { from: fakeUser({ id: 99 }), chat: { id: 99, type: 'private' } });

  await handleMessage(bot.registry, adminMsg('/ban 198.51.100.42 24h test'), core);
  await handleMessage(bot.registry, adminMsg('/allow 198.51.100.0/24 office'), core);
  await handleMessage(bot.registry, adminMsg('/ban 198.51.100.99 24h should-fail'), core);

  const texts = api.sent().map((m) => String(m.text));
  assert.match(texts[0] ?? '', /Banned across fleet/);
  assert.match(texts[1] ?? '', /1 overlapping ban\(s\) deactivated/);
  assert.match(texts[2] ?? '', /overlaps a protected allow-list/);

  const stillActive = await db.prepare('SELECT COUNT(*) AS n FROM fs_bans WHERE active = 1').first<{ n: number }>();
  assert.equal(stillActive?.n, 0);
});

test('fleet-shield: HMAC ingest rejects tampering/replay, correlates 2 servers, and publishes signed blocklist', async () => {
  const { core, db, kv, queued, api } = setupHarness({ adminIds: '99' });
  const worker = createWorker([fleetShield]);
  const env = core.env as Env;
  const execCtx = { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext;
  const adminMsg = (text: string) => fakeMessage(text, { from: fakeUser({ id: 99 }), chat: { id: 99, type: 'private' } });

  await handleMessage(worker.bot.registry, adminMsg('/agent_add vps-a'), core);
  await handleMessage(worker.bot.registry, adminMsg('/agent_add vps-b'), core);

  const extractKey = (html: string) => {
    const m = /<code>(fsk_[a-f0-9]+)<\/code>/.exec(html);
    assert.ok(m?.[1], `expected key in ${html}`);
    return m[1];
  };
  const keyA = extractKey(String(api.sent()[0]?.text));
  const keyB = extractKey(String(api.sent()[1]?.text));

  const signedPost = async (agent: string, key: string, bodyObj: unknown, nonce: string, tsOffset = 0, sigOverride?: string) => {
    const body = JSON.stringify(bodyObj);
    const ts = String(nowSec() + tsOffset);
    const sig = sigOverride ?? (await signAgentMessage(key, `${ts}.${nonce}.${body}`));
    return worker.fetch!(
      new Request('https://fleet.example/m/fleet-shield/ingest', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-fleet-agent': agent,
          'x-fleet-timestamp': ts,
          'x-fleet-nonce': nonce,
          'x-fleet-signature': sig,
        },
        body,
      }),
      env,
      execCtx,
    );
  };

  // Rejected cases: bad signature, stale timestamp, private IP, replayed nonce
  const badSigRes = await signedPost('vps-a', keyA, { ip: '203.0.113.55', jail: 'sshd' }, 'nonce_bad_1', 0, '0000');
  assert.equal(badSigRes.status, 401);

  const staleRes = await signedPost('vps-a', keyA, { ip: '203.0.113.55', jail: 'sshd' }, 'nonce_stale_1', -900);
  assert.equal(staleRes.status, 401);

  const privRes = await signedPost('vps-a', keyA, { ip: '10.0.0.5', jail: 'sshd' }, 'nonce_priv_1');
  assert.equal(privRes.status, 400);

  // Valid ingest from server A
  const okA = await signedPost('vps-a', keyA, { ip: '203.0.113.55', jail: 'sshd' }, 'nonce_ok_a1');
  assert.equal(okA.status, 200);

  // Replay of nonce_ok_a1 must fail closed with 401
  const replayRes = await signedPost('vps-a', keyA, { ip: '203.0.113.55', jail: 'sshd' }, 'nonce_ok_a1');
  assert.equal(replayRes.status, 401);

  // Valid ingest from server B
  const okB = await signedPost('vps-b', keyB, { ip: '203.0.113.55', jail: 'nginx-auth' }, 'nonce_ok_b1');
  assert.equal(okB.status, 200);

  // Run correlation tasks
  const taskCtx = { ...core, task: { name: 'correlateIp', enqueuedAt: nowSec(), attempts: 1 } } as TaskContext;
  await correlateIp({ ip: '203.0.113.55' }, taskCtx);
  const alertItem = queued.find((q) => q.name === 'fleetAlert');
  assert.ok(alertItem, 'cross-server correlation should enqueue fleetAlert');

  await sendFleetAlert(alertItem.input, taskCtx);
  const alertMsg = api.sent().at(-1);
  assert.match(String(alertMsg?.text ?? ''), /203\.0\.113\.55/);
  assert.match(String(alertMsg?.text ?? ''), /vps-a, vps-b/);

  // Admin taps "Ban everywhere 24h"
  const cand = await db.prepare('SELECT id FROM fs_candidates WHERE ip = ?').bind('203.0.113.55').first<{ id: number }>();
  assert.ok(cand);
  await handleCallbackQuery(
    worker.bot.registry,
    fakeCallback(`fs:ban24:${cand.id}`, { from: fakeUser({ id: 99 }), message: fakeMessage('alert', { chat: { id: 99, type: 'private' } }) }),
    core,
  );

  // Signed GET /m/fleet-shield/blocklist returns 203.0.113.55 + valid signature, then 304 on ETag match
  const pullBlocklist = async (nonce: string, ifNoneMatch?: string) => {
    const ts = String(nowSec());
    const sig = await signAgentMessage(keyA, `${ts}.${nonce}.GET:/m/fleet-shield/blocklist`);
    return worker.fetch!(
      new Request('https://fleet.example/m/fleet-shield/blocklist', {
        method: 'GET',
        headers: {
          'x-fleet-agent': 'vps-a',
          'x-fleet-timestamp': ts,
          'x-fleet-nonce': nonce,
          'x-fleet-signature': sig,
          ...(ifNoneMatch ? { 'if-none-match': ifNoneMatch } : {}),
        },
      }),
      env,
      execCtx,
    );
  };

  const blRes = await pullBlocklist('nonce_pull_1');
  assert.equal(blRes.status, 200);
  const blBody = await blRes.text();
  assert.equal(blBody, '203.0.113.55');
  const etag = blRes.headers.get('etag');
  const issuedAt = blRes.headers.get('x-fleet-issued-at');
  const blSig = blRes.headers.get('x-fleet-signature');
  assert.ok(etag && issuedAt && blSig);
  const expectedRespSig = await signAgentMessage(keyA, `${issuedAt}.${etag.replace(/"/g, '')}.${blBody}`);
  assert.equal(blSig, expectedRespSig);
  assert.ok(kv.store.has('fs:blocklist'));

  const notModRes = await pullBlocklist('nonce_pull_2', etag);
  assert.equal(notModRes.status, 304);
});

test('fleet-shield: cron expiry skips KV when idle, survives refused KV writes, alerts offline agents, and /forget clears user refs', async () => {
  const { core, db, kv, queued } = setupHarness({ adminIds: '99', refuseKv: true });
  const now = nowSec();

  // No expired bans -> zero KV writes
  assert.equal(await expireStaleBans(db, kv, now), 0);
  assert.equal(kv.puts, 0);

  // Expired ban + refused KV write does not throw
  await db
    .prepare('INSERT INTO fs_bans (target, reason, source, created_by, created_at, expires_at, active) VALUES (?, ?, ?, ?, ?, ?, 1)')
    .bind('203.0.113.88', 'test', 'manual', 99, now - 1000, now - 10)
    .run();
  const expired = await expireStaleBans(db, kv, now);
  assert.equal(expired, 1);
  assert.equal(kv.puts, 1);

  // Silent agent heartbeat check alerts once
  await db
    .prepare('INSERT INTO fs_agents (name, key_salt, key_hash, created_by, created_at, last_seen_at) VALUES (?, ?, ?, ?, ?, ?)')
    .bind('vps-silent', 'salt', 'hash', 99, now - 5000, now - 3600)
    .run();
  const silent1 = await checkHeartbeats(core, now);
  const silent2 = await checkHeartbeats(core, now + 60);
  assert.deepEqual(silent1, ['vps-silent']);
  assert.deepEqual(silent2, []);
  assert.equal(queued.filter((q) => q.name === 'fleetAlert').length, 1);

  // /forget removes subscriber and anonymizes created_by / actor_id
  await db.prepare('INSERT INTO fs_subscribers (chat_id, user_id, created_at) VALUES (?, ?, ?)').bind(99, 99, now).run();
  await db.prepare('INSERT INTO fs_audit_log (actor_id, action, target, detail, created_at) VALUES (?, ?, ?, ?, ?)').bind(99, 'ban', '203.0.113.88', '', now).run();
  await fleetShield.forget?.(db, 99);

  const subRow = await db.prepare('SELECT COUNT(*) AS n FROM fs_subscribers WHERE user_id = 99').first<{ n: number }>();
  const agentRow = await db.prepare('SELECT created_by FROM fs_agents WHERE name = ?').bind('vps-silent').first<{ created_by: number }>();
  const auditRow = await db.prepare('SELECT actor_id FROM fs_audit_log LIMIT 1').first<{ actor_id: number }>();
  assert.equal(subRow?.n, 0);
  assert.equal(agentRow?.created_by, 0);
  assert.equal(auditRow?.actor_id, 0);
});
