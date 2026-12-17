import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  basics,
  createWorker,
  handleCallbackQuery,
  handleMessage,
  nowSec,
  type BotContext,
  type Env,
  type TaskContext,
} from '@workers-lab/engine';
import {
  FakeApi,
  fakeCallback,
  fakeMessage,
  fakeUser,
} from '../../../../workers-engine/tests/fixtures/telegram';
import { DNS_TYPE, encodeDnsQuery, parseDnsQuery, synthesizeSinkholeResponse } from '../dns';
import {
  createDohModule,
  DOH_RATE_LIMIT,
  sendDohAlert,
  type DohAlertPayload,
} from '../module';
import type { AlertStatus, DohAlertRow, DohAuditRow, DohRuleRow } from '../storage';
import type { PolicyDecision } from '../policy';
import { forwardDohJson, UpstreamSecurityError } from '../upstream';

interface MockQueryLogRow {
  id: number;
  domain: string;
  qtype: string;
  decision: PolicyDecision;
  matched_rule: string | null;
  category: string | null;
  profile_hash: string;
  created_at: number;
}

function createStatefulMockDb() {
  const rules = new Map<string, DohRuleRow>();
  const settings = new Map<string, { value: string; updated_by: number | null; updated_at: number }>([
    ['firewall_mode', { value: 'normal', updated_by: null, updated_at: 0 }],
    ['sinkhole_mode', { value: 'zero_ip', updated_by: null, updated_at: 0 }],
  ]);
  const queryLogs: MockQueryLogRow[] = [];
  const auditLogs: DohAuditRow[] = [];
  const alerts: DohAlertRow[] = [];
  const counters = new Map<string, number>();

  let nextLogId = 1;
  let nextAuditId = 1;
  let nextAlertId = 1;

  const execFirst = (sql: string, binds: unknown[]) => {
    if (sql.includes('INSERT INTO counters')) {
      const key = `${String(binds[0])}:${String(binds[1])}`;
      const hits = (counters.get(key) ?? 0) + 1;
      counters.set(key, hits);
      return { hits };
    }
    if (sql.includes('INSERT INTO doh_alerts')) {
      const row: DohAlertRow = {
        id: nextAlertId++,
        domain: String(binds[0]),
        category: String(binds[1]),
        status: 'open',
        created_at: Number(binds[2]),
      };
      alerts.push(row);
      return { id: row.id };
    }
    if (sql.includes('FROM doh_alerts WHERE id = ?')) {
      return alerts.find((a) => a.id === Number(binds[0])) ?? null;
    }
    if (sql.includes('SELECT COUNT(*) AS cnt FROM doh_rules')) {
      return { cnt: rules.size };
    }
    if (sql.includes('FROM doh_rules') && sql.includes('AS blocked')) {
      const list = [...rules.values()];
      return {
        total: list.length,
        blocked: list.filter((r) => r.action === 'block').length,
        allowed: list.filter((r) => r.action === 'allow').length,
      };
    }
    if (sql.includes('FROM doh_query_logs WHERE created_at >= ?')) {
      const since = Number(binds[0]);
      const matching = queryLogs.filter((q) => q.created_at >= since);
      const allowed = matching.filter((q) => q.decision === 'ALLOW').length;
      const blocked = matching.filter((q) => q.decision !== 'ALLOW').length;
      return { total: matching.length, allowed, blocked };
    }
    return null;
  };

  const execAll = (sql: string, binds: unknown[]) => {
    if (sql.includes('FROM doh_settings')) {
      return {
        results: [...settings.entries()].map(([key, v]) => ({ key, value: v.value })),
      };
    }
    if (sql.includes('FROM doh_rules') && sql.includes('LIMIT ? OFFSET ?')) {
      const limit = Number(binds[0]);
      const offset = Number(binds[1]);
      const ordered = [...rules.values()].sort(
        (a, b) => b.created_at - a.created_at || a.domain.localeCompare(b.domain),
      );
      return { results: ordered.slice(offset, offset + limit) };
    }
    if (sql.includes('FROM doh_rules')) {
      return {
        results: [...rules.values()].sort((a, b) => a.domain.localeCompare(b.domain)),
      };
    }
    if (sql.includes('GROUP BY domain')) {
      const since = Number(binds[0]);
      const counts = new Map<string, number>();
      for (const q of queryLogs) {
        if (q.created_at >= since && q.decision !== 'ALLOW') {
          counts.set(q.domain, (counts.get(q.domain) ?? 0) + 1);
        }
      }
      const results = [...counts.entries()]
        .map(([domain, hits]) => ({ domain, hits }))
        .sort((a, b) => b.hits - a.hits || a.domain.localeCompare(b.domain))
        .slice(0, 5);
      return { results };
    }
    if (sql.includes('FROM doh_audit_logs')) {
      const limit = Number(binds[0]);
      return { results: [...auditLogs].reverse().slice(0, limit) };
    }
    if (sql.includes("FROM doh_alerts WHERE status = 'open'")) {
      const limit = Number(binds[0]);
      return {
        results: alerts.filter((a) => a.status === 'open').reverse().slice(0, limit),
      };
    }
    return { results: [] };
  };

  const execRun = (sql: string, binds: unknown[]) => {
    if (sql.includes('INSERT INTO doh_settings')) {
      settings.set(String(binds[0]), {
        value: String(binds[1]),
        updated_by: Number(binds[2]),
        updated_at: Number(binds[3]),
      });
      return { meta: { changes: 1 } };
    }
    if (sql.includes('UPDATE doh_settings SET updated_by = NULL')) {
      let changes = 0;
      const uid = Number(binds[0]);
      for (const v of settings.values()) {
        if (v.updated_by === uid) {
          v.updated_by = null;
          changes += 1;
        }
      }
      return { meta: { changes } };
    }
    if (sql.includes('INSERT INTO doh_rules') && sql.includes('ON CONFLICT(domain) DO NOTHING')) {
      const domain = String(binds[0]);
      if (rules.has(domain)) return { meta: { changes: 0 } };
      rules.set(domain, {
        domain,
        action: 'block',
        category: String(binds[1]),
        match_subdomains: 1,
        created_by: null,
        created_at: Number(binds[2]),
      });
      return { meta: { changes: 1 } };
    }
    if (sql.includes('INSERT INTO doh_rules')) {
      const domain = String(binds[0]);
      rules.set(domain, {
        domain,
        action: binds[1] as 'block' | 'allow',
        category: String(binds[2]),
        match_subdomains: Number(binds[3]),
        created_by: binds[4] === null ? null : Number(binds[4]),
        created_at: Number(binds[5]),
      });
      return { meta: { changes: 1 } };
    }
    if (sql.includes('DELETE FROM doh_rules WHERE domain = ?')) {
      const existed = rules.delete(String(binds[0]));
      return { meta: { changes: existed ? 1 : 0 } };
    }
    if (sql.includes('DELETE FROM doh_rules WHERE created_by = ?')) {
      const uid = Number(binds[0]);
      let changes = 0;
      for (const [k, v] of rules.entries()) {
        if (v.created_by === uid) {
          rules.delete(k);
          changes += 1;
        }
      }
      return { meta: { changes } };
    }
    if (sql.includes('INSERT INTO doh_query_logs')) {
      queryLogs.push({
        id: nextLogId++,
        domain: String(binds[0]),
        qtype: String(binds[1]),
        decision: binds[2] as PolicyDecision,
        matched_rule: binds[3] === null ? null : String(binds[3]),
        category: binds[4] === null ? null : String(binds[4]),
        profile_hash: String(binds[5]),
        created_at: Number(binds[6]),
      });
      return { meta: { changes: 1 } };
    }
    if (sql.includes('DELETE FROM doh_query_logs WHERE created_at < ?')) {
      const cutoff = Number(binds[0]);
      const before = queryLogs.length;
      for (let i = queryLogs.length - 1; i >= 0; i--) {
        if (queryLogs[i]!.created_at < cutoff) queryLogs.splice(i, 1);
      }
      return { meta: { changes: before - queryLogs.length } };
    }
    if (sql.includes('INSERT INTO doh_audit_logs')) {
      auditLogs.push({
        id: nextAuditId++,
        actor_id: Number(binds[0]),
        action: String(binds[1]),
        target: String(binds[2]),
        detail: binds[3] === null ? null : String(binds[3]),
        created_at: Number(binds[4]),
      });
      return { meta: { changes: 1 } };
    }
    if (sql.includes('DELETE FROM doh_audit_logs WHERE actor_id = ?')) {
      const uid = Number(binds[0]);
      const before = auditLogs.length;
      for (let i = auditLogs.length - 1; i >= 0; i--) {
        if (auditLogs[i]!.actor_id === uid) auditLogs.splice(i, 1);
      }
      return { meta: { changes: before - auditLogs.length } };
    }
    if (sql.includes('UPDATE doh_alerts SET status = ? WHERE id = ?')) {
      const row = alerts.find((a) => a.id === Number(binds[1]));
      if (!row) return { meta: { changes: 0 } };
      row.status = String(binds[0]) as AlertStatus;
      return { meta: { changes: 1 } };
    }
    if (sql.includes("DELETE FROM doh_alerts WHERE status != 'open'")) {
      const cutoff = Number(binds[0]);
      const before = alerts.length;
      for (let i = alerts.length - 1; i >= 0; i--) {
        if (alerts[i]!.status !== 'open' && alerts[i]!.created_at < cutoff) alerts.splice(i, 1);
      }
      return { meta: { changes: before - alerts.length } };
    }
    return { meta: { changes: 0 } };
  };

  const db = {
    rules,
    settings,
    queryLogs,
    auditLogs,
    alerts,
    counters,
    prepare(sql: string) {
      const makeBound = (binds: unknown[]) => ({
        bind: (...nextBinds: unknown[]) => makeBound(nextBinds),
        run: async () => execRun(sql, binds),
        first: async () => execFirst(sql, binds),
        all: async () => execAll(sql, binds),
        _execRun: () => execRun(sql, binds),
      });
      return makeBound([]);
    },
    async batch(stmts: { _execRun?: () => { meta: { changes: number } } }[]) {
      return stmts.map((s) => (s._execRun ? s._execRun() : { meta: { changes: 0 } }));
    },
  };

  return db;
}

function createMockKv(opts: { failPut?: boolean } = {}) {
  const store = new Map<string, string>();
  let putCalls = 0;
  let getCalls = 0;
  const kv = {
    store,
    get putCalls() {
      return putCalls;
    },
    get getCalls() {
      return getCalls;
    },
    async get(key: string) {
      getCalls += 1;
      return store.get(key) ?? null;
    },
    async put(key: string, value: string) {
      putCalls += 1;
      if (opts.failPut) throw new Error('KV put() limit exceeded for the day.');
      store.set(key, value);
    },
  };
  return kv;
}

function toBase64Url(bytes: Uint8Array): string {
  let bin = '';
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

const dummyCtx = {
  waitUntil() {},
  passThroughOnException() {},
  props: {},
} as unknown as ExecutionContext;

function makeTestHarness(opts: { adminIds?: string; failKvPut?: boolean; access?: boolean } = {}) {
  const db = createStatefulMockDb();
  const kv = createMockKv({ failPut: opts.failKvPut });
  const enqueuedAlerts: DohAlertPayload[] = [];
  let upstreamCalls = 0;

  const fetcher = (async (input: RequestInfo | URL) => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (url.startsWith('https://cloudflare-dns.com/dns-query')) {
      upstreamCalls += 1;
      if (url.includes('name=')) {
        return Response.json({
          Status: 0,
          Question: [{ name: 'example.com.', type: 1 }],
          Answer: [{ name: 'example.com.', type: 1, TTL: 60, data: '93.184.216.34' }],
        });
      }
      const q = parseDnsQuery(encodeDnsQuery('example.com', DNS_TYPE.A, 0x7777));
      const fakeResp = synthesizeSinkholeResponse(q, 'zero_ip', 60);
      return new Response(fakeResp, { status: 200, headers: { 'content-type': 'application/dns-message' } });
    }
    return new Response('0.0.0.0 feed-bad.example\n0.0.0.0 feed-two.example\n', { status: 200 });
  }) as typeof fetch;

  const mod = createDohModule({
    fetcher,
    enqueueAlert: async (_env, payload) => {
      enqueuedAlerts.push(payload);
    },
  });

  const env = {
    DB: db as unknown as D1Database,
    CACHE: kv as unknown as KVNamespace,
    TASKS: { send: async () => {} } as unknown as Queue<never>,
    PUBLIC_URL: 'https://doh-guard.example.workers.dev',
    BOT_USERNAME: 'doh_guard_test_bot',
    ADMIN_CHAT_IDS: opts.adminIds ?? '100',
    ACCESS_TEAM_DOMAIN: opts.access ? 'demo.cloudflareaccess.com' : '',
    ACCESS_AUD: opts.access ? 'demo-aud-tag' : '',
    TELEGRAM_BOT_TOKEN: 'test-token-not-real',
    TELEGRAM_WEBHOOK_SECRET: 'test-webhook-secret',
  } as unknown as Env;

  const worker = createWorker([mod]);
  const api = new FakeApi();
  const botCore: BotContext = {
    bot: worker.bot,
    env,
    api,
    sessions: {
      async get() { return {}; },
      async set() {},
      async delete() {},
    },
    enqueue: async () => {},
    waitUntil() {},
  };

  return {
    db,
    kv,
    worker,
    mod,
    env,
    api,
    botCore,
    enqueuedAlerts,
    request: (req: Request) => worker.fetch!(req as Parameters<NonNullable<typeof worker.fetch>>[0], env, dummyCtx),
    get upstreamCalls() {
      return upstreamCalls;
    },
  };
}

test('doh routes: /resolve and RFC 8484 /dns-query forward allowed, sinkhole blocked, and reject malformed', async () => {
  const h = makeTestHarness();
  h.db.rules.set('bad.example.com', {
    domain: 'bad.example.com',
    action: 'block',
    category: 'malware',
    match_subdomains: 1,
    created_by: 100,
    created_at: 1,
  });

  // 1. Allowed JSON query forwards to upstream and logs anonymized profile_hash (never raw IP)
  const resAllowJson = await h.request(
    new Request('https://doh-guard.example.workers.dev/m/doh-guard/resolve?name=example.com&type=A', {
      headers: { 'cf-connecting-ip': '203.0.113.55' },
    }),
  );
  assert.equal(resAllowJson.status, 200);
  assert.equal(resAllowJson.headers.get('x-doh-guard-decision'), 'ALLOW');
  assert.equal(h.upstreamCalls, 1);
  assert.equal(h.db.queryLogs.length, 1);
  assert.notEqual(h.db.queryLogs[0]!.profile_hash, '203.0.113.55');
  assert.equal([...h.db.counters.keys()].some((k) => k.includes('203.0.113.55')), false);

  // 2. Blocked RFC 8484 GET query returns binary 0.0.0.0 sinkhole WITHOUT calling upstream
  const blockedWire = encodeDnsQuery('c2.bad.example.com', DNS_TYPE.A, 0x9988);
  const resBlockedGet = await h.request(
    new Request(`https://doh-guard.example.workers.dev/m/doh-guard/dns-query?dns=${toBase64Url(blockedWire)}`, {
      headers: { 'cf-connecting-ip': '203.0.113.55' },
    }),
  );
  assert.equal(resBlockedGet.status, 200);
  assert.equal(resBlockedGet.headers.get('content-type'), 'application/dns-message');
  assert.equal(resBlockedGet.headers.get('x-doh-guard-decision'), 'SINKHOLE');
  assert.equal(h.upstreamCalls, 1); // still 1 (upstream NOT called)
  const bytes = new Uint8Array(await resBlockedGet.arrayBuffer());
  const view = new DataView(bytes.buffer);
  assert.equal(view.getUint16(0, false), 0x9988);
  assert.equal(view.getUint16(6, false), 1); // ANCOUNT=1 (0.0.0.0)
  assert.equal(h.enqueuedAlerts.length, 1);
  assert.equal(h.enqueuedAlerts[0]!.domain, 'c2.bad.example.com');

  // 3. Blocked RFC 8484 POST query for same domain within throttle window does NOT duplicate alert
  const resBlockedPost = await h.request(
    new Request('https://doh-guard.example.workers.dev/m/doh-guard/dns-query', {
      method: 'POST',
      headers: { 'content-type': 'application/dns-message', 'cf-connecting-ip': '203.0.113.55' },
      body: blockedWire,
    }),
  );
  assert.equal(resBlockedPost.status, 200);
  assert.equal(h.enqueuedAlerts.length, 1);

  // 4. Malformed packet -> 400; wrong POST content-type -> 415; invalid /resolve domain -> 400
  const badGet = await h.request(
    new Request('https://doh-guard.example.workers.dev/m/doh-guard/dns-query?dns=AQAB'),
  );
  assert.equal(badGet.status, 400);

  const badType = await h.request(
    new Request('https://doh-guard.example.workers.dev/m/doh-guard/dns-query', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: '{}',
    }),
  );
  assert.equal(badType.status, 415);

  const badResolve = await h.request(
    new Request('https://doh-guard.example.workers.dev/m/doh-guard/resolve?name=127.0.0.1'),
  );
  assert.equal(badResolve.status, 400);

  // 5. Dry-run /api/simulate returns verdict without adding query logs
  const prevLogCount = h.db.queryLogs.length;
  const simRes = await h.request(
    new Request('https://doh-guard.example.workers.dev/m/doh-guard/api/simulate', {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ domain: 'sub.bad.example.com', type: 'AAAA' }),
    }),
  );
  assert.equal(simRes.status, 200);
  const simJson = (await simRes.json()) as { decision: string; matchedRule: string };
  assert.equal(simJson.decision, 'SINKHOLE');
  assert.equal(simJson.matchedRule, 'bad.example.com');
  assert.equal(h.db.queryLogs.length, prevLogCount);
});

test('quota safety: zero KV writes on DNS queries and D1 rate limit rejects bursts cleanly', async () => {
  const realNow = Date.now;
  Date.now = () => 1_700_000_010_000;
  try {
    const h = makeTestHarness();
    for (let i = 0; i < DOH_RATE_LIMIT.limit; i++) {
      const res = await h.request(
        new Request('https://doh-guard.example.workers.dev/m/doh-guard/resolve?name=example.com', {
          headers: { 'cf-connecting-ip': '198.51.100.7' },
        }),
      );
      assert.equal(res.status, 200);
    }
    // Cold cache + 60 requests must perform ZERO KV puts
    assert.equal(h.kv.putCalls, 0);

    const overLimit = await h.request(
      new Request('https://doh-guard.example.workers.dev/m/doh-guard/resolve?name=example.com', {
        headers: { 'cf-connecting-ip': '198.51.100.7' },
      }),
    );
    assert.equal(overLimit.status, 429);
    assert.equal(overLimit.headers.get('retry-after'), '60');
    assert.equal(h.upstreamCalls, DOH_RATE_LIMIT.limit);
  } finally {
    Date.now = realNow;
  }
});

test('access control: non-admins are rejected on admin commands and triage callbacks; admins succeed', async () => {
  const h = makeTestHarness({ adminIds: '100', failKvPut: true });
  h.db.alerts.push({ id: 1, domain: 'suspect.example.org', category: 'custom', status: 'open', created_at: 1 });

  const nonAdmin = fakeUser({ id: 999, first_name: 'Mallory' });
  for (const text of ['/block evil.example', '/allow good.example', '/unblock evil.example', '/mode lockdown', '/sinkhole nxdomain', '/sync', '/rules', '/stats', '/audit']) {
    await handleMessage(h.worker.bot.registry, fakeMessage(text, { from: nonAdmin, chat: { id: 999, type: 'private' } }), h.botCore);
  }
  await handleCallbackQuery(
    h.worker.bot.registry,
    fakeCallback('doh:allow:1', { from: nonAdmin, message: fakeMessage('alert', { chat: { id: 999, type: 'private' } }) }),
    h.botCore,
  );

  assert.equal(h.db.rules.size, 0);
  assert.equal(h.db.auditLogs.length, 0);
  assert.equal(h.db.alerts[0]!.status, 'open');
  assert.equal(h.db.settings.get('firewall_mode')?.value, 'normal');

  // Admin succeeds even when KV quota refuses put()
  const admin = fakeUser({ id: 100, first_name: 'Alice' });
  await handleMessage(h.worker.bot.registry, fakeMessage('/block evil.example malware', { from: admin, chat: { id: 100, type: 'private' } }), h.botCore);
  await handleMessage(h.worker.bot.registry, fakeMessage('/mode strict', { from: admin, chat: { id: 100, type: 'private' } }), h.botCore);
  await handleMessage(h.worker.bot.registry, fakeMessage('/sinkhole nxdomain', { from: admin, chat: { id: 100, type: 'private' } }), h.botCore);
  await handleMessage(h.worker.bot.registry, fakeMessage('/sync', { from: admin, chat: { id: 100, type: 'private' } }), h.botCore);
  await handleMessage(h.worker.bot.registry, fakeMessage('/status', { from: admin, chat: { id: 100, type: 'private' } }), h.botCore);

  assert.equal(h.db.rules.has('evil.example'), true);
  assert.equal(h.db.rules.has('feed-bad.example'), true);
  assert.equal(h.db.settings.get('firewall_mode')?.value, 'strict');
  assert.equal(h.db.settings.get('sinkhole_mode')?.value, 'nxdomain');
  assert.equal(h.db.auditLogs.length, 4);

  // Admin alert triage callbacks: allow, lock
  await handleCallbackQuery(
    h.worker.bot.registry,
    fakeCallback('doh:allow:1', { from: admin, message: fakeMessage('alert', { chat: { id: 100, type: 'private' } }) }),
    h.botCore,
  );
  assert.equal(h.db.alerts[0]!.status, 'allowed');
  assert.equal(h.db.rules.get('suspect.example.org')?.action, 'allow');

  h.db.alerts.push({ id: 2, domain: 'c2.example.net', category: 'malware', status: 'open', created_at: 2 });
  await handleCallbackQuery(
    h.worker.bot.registry,
    fakeCallback('doh:lock:2', { from: admin, message: fakeMessage('alert', { chat: { id: 100, type: 'private' } }) }),
    h.botCore,
  );
  assert.equal(h.db.alerts[1]!.status, 'locked');
  assert.equal(h.db.settings.get('firewall_mode')?.value, 'lockdown');
});

test('cloudflare access: /m/doh-guard/admin fails closed when unconfigured or missing/invalid JWT', async () => {
  const unconfigured = makeTestHarness({ access: false });
  const r403 = await unconfigured.request(
    new Request('https://doh-guard.example.workers.dev/m/doh-guard/admin'),
  );
  assert.equal(r403.status, 403);

  const configured = makeTestHarness({ access: true });
  const rMissing = await configured.request(
    new Request('https://doh-guard.example.workers.dev/m/doh-guard/admin'),
  );
  assert.equal(rMissing.status, 401);

  const rMalformed = await configured.request(
    new Request('https://doh-guard.example.workers.dev/m/doh-guard/admin', {
      headers: { 'cf-access-jwt-assertion': 'bad.jwt' },
    }),
  );
  assert.equal(rMalformed.status, 401);
});

test('privacy, /forget, cleanup, and doh_alert queue task', async () => {
  const h = makeTestHarness({ adminIds: '100' });
  const admin = fakeUser({ id: 100, first_name: 'Alice' });

  await handleMessage(h.worker.bot.registry, fakeMessage('/block user-rule.example', { from: admin, chat: { id: 100, type: 'private' } }), h.botCore);
  await handleMessage(h.worker.bot.registry, fakeMessage('/privacy', { from: admin, chat: { id: 100, type: 'private' } }), h.botCore);
  const privacyMsg = String(h.api.sent().at(-1)?.text ?? '');
  assert.match(privacyMsg, /doh-guard/);
  assert.match(privacyMsg, /anonymized/i);

  // Confirm /forget removes user-owned rules and audit entries
  await handleCallbackQuery(
    h.worker.bot.registry,
    fakeCallback('forget:yes', { from: admin, message: fakeMessage('confirm', { chat: { id: 100, type: 'private' } }) }),
    h.botCore,
  );
  assert.equal(h.db.rules.has('user-rule.example'), false);
  assert.equal(h.db.auditLogs.length, 0);

  // Nightly cleanup deletes >14d query logs while retaining recent ones
  const now = nowSec();
  h.db.queryLogs.push(
    { id: 1, domain: 'old.example', qtype: 'A', decision: 'ALLOW', matched_rule: null, category: null, profile_hash: 'aa', created_at: now - 20 * 86_400 },
    { id: 2, domain: 'new.example', qtype: 'A', decision: 'ALLOW', matched_rule: null, category: null, profile_hash: 'bb', created_at: now - 60 },
  );
  const swept = await h.mod.cleanup?.(h.botCore);
  assert.deepEqual(swept, { deletedLogs: 1, deletedAlerts: 0 });
  assert.equal(h.db.queryLogs.length, 1);
  assert.equal(h.db.queryLogs[0]!.domain, 'new.example');

  // Queue task sends HTML-escaped alert with inline triage buttons to ADMIN_CHAT_IDS
  await sendDohAlert(
    { alertId: 7, domain: 'evil<script>.example', qtype: 'A', category: 'malware', decision: 'SINKHOLE' },
    { ...h.botCore, task: { name: 'doh_alert', enqueuedAt: now, attempts: 1 } } as TaskContext,
  );
  const alertOut = h.api.sent().at(-1)!;
  assert.equal(alertOut.chat_id, '100');
  assert.match(String(alertOut.text), /evil&lt;script&gt;\.example/);
  const markup = alertOut.reply_markup as { inline_keyboard: { callback_data: string }[][] };
  assert.deepEqual(
    markup.inline_keyboard[0]!.map((b) => b.callback_data),
    ['doh:allow:7', 'doh:lock:7', 'doh:ack:7'],
  );
});

test('upstream: uses redirect=manual and rejects 3xx redirect responses with UpstreamSecurityError', async () => {
  await assert.rejects(
    () =>
      forwardDohJson('example.com', DNS_TYPE.A, {
        fetcher: (async (_input: RequestInfo | URL, init?: RequestInit) => {
          assert.equal(init?.redirect, 'manual');
          return new Response(null, { status: 302, headers: { location: 'https://169.254.169.254/' } });
        }) as unknown as typeof fetch,
      }),
    (e: unknown) => e instanceof UpstreamSecurityError,
  );
});
