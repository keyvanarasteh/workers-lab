import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  basics, createBot, createWorker, handleCallbackQuery, handleMessage, TelegramError,
  type Env, type TaskContext,
} from '@workers-lab/engine';
import { fakeCallback, fakeCore, fakeMessage } from '../../../../workers-engine/tests/fixtures/telegram';
import egressGate, {
  COST_BUDGET, runEgressCheck, sendDailyDigest, sendEgressAlert, type AlertPayload,
} from '../module';
import {
  evaluateEgress, normalizeRuleDomain, scoreDnsExfiltration, shannonEntropy, type EgressRule,
} from '../policy';

const publicDoh = (ips: string[] = ['93.184.216.34']): typeof fetch =>
  (async () => Response.json({ Answer: ips.map((data) => ({ type: 1, data })) })) as unknown as typeof fetch;

test('egress-gate policy: blocks SSRF, IP literals, punycode, DNS rebinding, and DNS tunneling', async () => {
  const now = 1_700_000_000;
  const allowAllExample: EgressRule[] = [{ domain: '*.example.com', action: 'allow', expires_at: null }];

  const ssrf = await evaluateEgress('http://169.254.169.254/latest/meta-data', allowAllExample, now, { fetcher: publicDoh() });
  assert.equal(ssrf.verdict, 'block');
  assert.equal(ssrf.reason, 'ssrf_private_ip');

  const local = await evaluateEgress('https://db.internal/query', allowAllExample, now, { fetcher: publicDoh() });
  assert.equal(local.verdict, 'block');
  assert.equal(local.reason, 'ssrf_private_target');

  const ipLit = await evaluateEgress('https://1.1.1.1/dns-query', allowAllExample, now, { fetcher: publicDoh() });
  assert.equal(ipLit.verdict, 'block');
  assert.equal(ipLit.reason, 'ip_literal_blocked');

  const puny = await evaluateEgress('https://xn--pple-43d.com', allowAllExample, now, { fetcher: publicDoh() });
  assert.equal(puny.verdict, 'block');
  assert.equal(puny.reason, 'punycode_homograph');

  const rebind = await evaluateEgress('https://rebind.example.com', allowAllExample, now, { fetcher: publicDoh(['127.0.0.1']) });
  assert.equal(rebind.verdict, 'block');
  assert.equal(rebind.reason, 'dns_rebinding');

  const tunnelHost = '4a9f2b8c7d1e6f0a3b5c9d2e4f6a8b0c1d3e5f7a.9c8b7a6d5e4f3a2b1c0d.example.com';
  const tunnel = await evaluateEgress(`https://${tunnelHost}`, allowAllExample, now, { fetcher: publicDoh() });
  assert.equal(tunnel.verdict, 'block');
  assert.equal(tunnel.reason, 'dns_tunnel_suspected');
  assert.ok(tunnel.exfilScore >= 60);
  assert.ok(tunnel.entropy >= 3.5);
});

test('egress-gate policy: fail-closed allow-list, TTL expiry, and block precedence', async () => {
  const now = 1_700_000_000;
  const rules: EgressRule[] = [
    { domain: 'api.github.com', action: 'allow', expires_at: null },
    { domain: '*.example.com', action: 'allow', expires_at: null },
    { domain: 'bad.example.com', action: 'block', expires_at: null },
    { domain: 'expired.example.org', action: 'allow', expires_at: now - 10 },
  ];

  const exact = await evaluateEgress('https://api.github.com/repos', rules, now, { fetcher: publicDoh() });
  assert.equal(exact.verdict, 'allow');
  assert.equal(exact.cost, 1);

  const wild = await evaluateEgress('https://hooks.example.com/v1', rules, now, { fetcher: publicDoh() });
  assert.equal(wild.verdict, 'allow');
  assert.equal(wild.cost, 3);

  const blocked = await evaluateEgress('https://bad.example.com/x', rules, now, { fetcher: publicDoh() });
  assert.equal(blocked.verdict, 'block');
  assert.equal(blocked.reason, 'policy_blocked');

  const expired = await evaluateEgress('https://expired.example.org', rules, now, { fetcher: publicDoh() });
  assert.equal(expired.verdict, 'block');
  assert.equal(expired.reason, 'not_allowlisted');

  assert.equal(normalizeRuleDomain('*.Example.COM/'), '*.example.com');
  assert.equal(normalizeRuleDomain('xn--evil.com'), null);
  assert.ok(shannonEntropy('abcdef0123456789') >= 3.9);
  assert.equal(scoreDnsExfiltration('api.github.com').exfilScore, 0);
});

test('egress-gate commands: /allow refuses non-admin and accepts admin', async () => {
  const bot = createBot([basics, egressGate]);
  const { core, api, db } = fakeCore();
  const nonAdminCore = { ...core, bot };

  await handleMessage(bot.registry, fakeMessage('/allow add api.github.com'), nonAdminCore);
  assert.match(String(api.sent()[0]?.text ?? ''), /admins/i);
  assert.equal(db.statements.some((s) => /INSERT INTO egress_rules/.test(s.sql)), false);

  const adminEnv = {
    ...core.env,
    ADMIN_CHAT_IDS: '42',
    CACHE: { async put() {} } as unknown as KVNamespace,
  };
  await handleMessage(bot.registry, fakeMessage('/allow add api.github.com'), { ...nonAdminCore, env: adminEnv });
  assert.match(String(api.sent()[1]?.text ?? ''), /api\.github\.com/);
  assert.ok(db.statements.some((s) => /INSERT INTO egress_rules/.test(s.sql)));
});

test('egress-gate weighted D1 cost quota triggers auto-quarantine and queues alert without KV writes', async () => {
  let cumulativeHits = 0;
  let quarantinedInsert = false;
  const queued: Array<{ task: string; input: unknown }> = [];

  const mockDb = {
    prepare(sql: string) {
      let binds: unknown[] = [];
      const q = {
        bind(...b: unknown[]) { binds = b; return q; },
        async first() {
          if (sql.includes('INSERT INTO counters')) {
            cumulativeHits += Number(binds[2] ?? 1);
            return { hits: cumulativeHits };
          }
          return null;
        },
        async all() { return { results: [] }; },
        async run() {
          if (sql.includes('INSERT INTO egress_quarantine')) quarantinedInsert = true;
          return { meta: { changes: 1 } };
        },
      };
      return q;
    },
  } as unknown as D1Database;

  // Each un-allowlisted check adds cost=5; 6 checks = 30 > COST_BUDGET (25)
  let lastRes;
  for (let i = 0; i < 6; i++) {
    lastRes = await runEgressCheck({
      db: mockDb,
      enqueue: async (task, input) => { queued.push({ task, input }); },
      rawTarget: 'https://unknown.example.net/hook',
      clientId: 'svc:payments',
      userId: 0,
      fetcher: publicDoh(),
    });
  }

  assert.ok(lastRes!.windowCost > COST_BUDGET);
  assert.equal(lastRes!.quarantined, true);
  assert.equal(quarantinedInsert, true);
  assert.equal(queued.length, 6);
  assert.equal(queued[5]!.task, 'egress_alert');
});

test('egress-gate HTTP endpoint POST /m/egress-gate/egress/check is fail-closed on auth', async () => {
  const worker = createWorker([egressGate]);
  const { core } = fakeCore();
  const baseEnv = {
    ...core.env,
    TASKS: { send: async () => {} } as unknown as Queue,
    CACHE: { get: async () => null, put: async () => {} } as unknown as KVNamespace,
  } as unknown as Env;
  const ctx = { waitUntil() {} } as unknown as ExecutionContext;

  // 1. No token configured -> 503 fail-closed
  const r503 = await worker.fetch!(
    new Request('https://worker.test/m/egress-gate/egress/check', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ target: 'https://api.github.com' }),
    }),
    baseEnv,
    ctx,
  );
  assert.equal(r503.status, 503);

  // 2. Wrong Bearer token -> 401
  const authedEnv = { ...baseEnv, EGRESS_API_TOKEN: 'secret-token-123' } as unknown as Env;
  const r401 = await worker.fetch!(
    new Request('https://worker.test/m/egress-gate/egress/check', {
      method: 'POST',
      headers: { 'content-type': 'application/json', authorization: 'Bearer wrong' },
      body: JSON.stringify({ target: 'https://api.github.com' }),
    }),
    authedEnv,
    ctx,
  );
  assert.equal(r401.status, 401);

  // 3. Valid Bearer token with un-allowlisted target -> 403 block JSON
  const realFetch = globalThis.fetch;
  globalThis.fetch = publicDoh();
  try {
    const r403 = await worker.fetch!(
      new Request('https://worker.test/m/egress-gate/egress/check', {
        method: 'POST',
        headers: { 'content-type': 'application/json', authorization: 'Bearer secret-token-123' },
        body: JSON.stringify({ target: 'https://blocked.example.org', client_id: 'worker-a' }),
      }),
      authedEnv,
      ctx,
    );
    assert.equal(r403.status, 403);
    const body = (await r403.json()) as { verdict: string; reason: string };
    assert.equal(body.verdict, 'block');
    assert.equal(body.reason, 'not_allowlisted');
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('egress-gate callbacks require admin and apply Temp Allow / Permanent Block / Quarantine', async () => {
  const bot = createBot([basics, egressGate]);
  const { core, api } = fakeCore({ ADMIN_CHAT_IDS: '42' });
  const writes: string[] = [];
  const db = {
    prepare(sql: string) {
      const q = {
        bind() { return q; },
        async first() {
          if (sql.includes('FROM egress_decisions')) {
            return { id: 'dec1', client_id: 'svc:a', host: 'api.example.com', exfil_score: 40 };
          }
          return null;
        },
        async run() { writes.push(sql); return { meta: { changes: 1 } }; },
        async all() { return { results: [] }; },
      };
      return q;
    },
  } as unknown as D1Database;

  const adminCore = { ...core, bot, env: { ...core.env, ADMIN_CHAT_IDS: '42', DB: db } };
  await handleCallbackQuery(bot.registry, fakeCallback('eg:ta:dec1'), adminCore);
  await handleCallbackQuery(bot.registry, fakeCallback('eg:pb:dec1'), adminCore);
  await handleCallbackQuery(bot.registry, fakeCallback('eg:qc:dec1'), adminCore);

  assert.ok(writes.some((s) => s.includes("'allow'")));
  assert.ok(writes.some((s) => s.includes("'block'")));
  assert.ok(writes.some((s) => s.includes('INSERT INTO egress_quarantine')));
  assert.ok(api.sent().some((m) => String(m.text).includes('Temp-allowed')));
});

test('egress-gate forget deletes user decisions, alerts, and user quarantine', async () => {
  const { db } = fakeCore();
  await egressGate.forget?.(db as unknown as D1Database, 42);
  assert.ok(db.statements.some((s) => /DELETE FROM egress_decisions/.test(s.sql) && s.binds[0] === 42));
  assert.ok(db.statements.some((s) => /DELETE FROM egress_alerts/.test(s.sql) && s.binds[0] === 42));
  assert.ok(db.statements.some((s) => /DELETE FROM egress_quarantine/.test(s.sql) && s.binds[0] === 'tg:42'));
});

test('egress-gate queue alert handles 429 retryAfter and daily digest tolerates refused KV write', async () => {
  let failedOnce = false;
  const sentTo: number[] = [];
  const requeued: Array<{ delay?: number }> = [];
  const payload: AlertPayload = {
    decisionId: 'abc123',
    clientId: 'svc:1',
    host: 'evil.example.com',
    verdict: 'block',
    reason: 'dns_tunnel_suspected',
    entropy: 4.12,
    exfilScore: 85,
    cost: 10,
    windowCost: 30,
    quarantined: true,
  };

  const tc = {
    env: {
      DB: {
        prepare: () => ({
          bind: (_cursor: number) => ({
            all: async () => ({ results: [{ chat_id: 1 }, { chat_id: 2 }] }),
          }),
        }),
      },
    },
    api: {
      sendMessage: async (p: { chat_id: number }) => {
        if (p.chat_id === 2 && !failedOnce) {
          failedOnce = true;
          throw new TelegramError('sendMessage', 429, 'Too Many Requests', 5);
        }
        sentTo.push(p.chat_id);
      },
    },
    enqueue: async (_name: string, _input: unknown, opts?: { delay?: number }) => {
      requeued.push({ delay: opts?.delay });
    },
  } as unknown as TaskContext;

  await sendEgressAlert(payload, tc);
  assert.deepEqual(sentTo, [1]);
  assert.equal(requeued[0]?.delay, 5);

  // Daily digest tolerates KV put failure
  const { core, api } = fakeCore();
  const digestDb = {
    prepare(sql: string) {
      const q = {
        bind() { return q; },
        async first() {
          if (sql.includes('MAX(exfil_score)')) return { total: 10, blocked: 4, max_exfil: 80 };
          return { cnt: 1 };
        },
        async all() {
          if (sql.includes('FROM egress_alerts')) return { results: [{ chat_id: 99 }] };
          return { results: [{ host: 'bad.example.com', hits: 3 }] };
        },
      };
      return q;
    },
  } as unknown as D1Database;

  await sendDailyDigest({
    ...core,
    env: {
      ...core.env,
      DB: digestDb,
      CACHE: { async put() { throw new Error('KV put() limit exceeded'); } } as unknown as KVNamespace,
    },
  });
  assert.equal(api.sent().length, 1);
  assert.match(String(api.sent()[0]?.text ?? ''), /24h Digest/);
});
