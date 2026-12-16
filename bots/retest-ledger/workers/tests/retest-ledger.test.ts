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
  hex,
  hmacSha256,
  nowSec,
  type BotContext,
  type EndpointContext,
  type Env,
  type TaskMessage,
} from '@workers-lab/engine';
import { fakeCallback, fakeCore, fakeMessage, fakeUser } from '../../../../workers-engine/tests/fixtures/telegram';
import retestLedger, { watchRegressions } from '../module';

function sqliteD1(): D1Database {
  const sql = new DatabaseSync(':memory:');
  for (const file of ['0001_engine.sql', '0002_seen_updates.sql', '0100_retest_ledger.sql']) {
    sql.exec(readFileSync(`bots/retest-ledger/workers/migrations/${file}`, 'utf8'));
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
  return {
    store,
    async get(key: string) { return store.get(key) ?? null; },
    async put(key: string, value: string) {
      if (opts.refusePut) throw new Error('KV quota reached');
      store.set(key, value);
    },
    async delete(key: string) { store.delete(key); },
  } as unknown as KVNamespace & { store: Map<string, string> };
}

function setupHarness(opts: { adminIds?: string; refuseKv?: boolean } = {}) {
  const db = sqliteD1();
  const kv = memoryKv({ refusePut: opts.refuseKv });
  const queued: { name: string; input: unknown }[] = [];
  const base = fakeCore({
    ADMIN_CHAT_IDS: opts.adminIds ?? '99',
    TELEGRAM_WEBHOOK_SECRET: 'test-webhook-secret-retest',
    DB: db,
    CACHE: kv,
    TASKS: {
      async send(msg: TaskMessage) {
        queued.push({ name: msg.name, input: msg.input });
      },
    } as unknown as Queue<TaskMessage>,
  });
  const bot = createBot([basics, retestLedger]);
  const core: BotContext = {
    ...base.core,
    bot,
    enqueue: async (name, input) => {
      queued.push({ name, input });
    },
  };
  return { db, kv, queued, core, bot, api: base.api };
}

test('retest-ledger: empty scope, out-of-scope, and private URLs fail closed without any fetch', async () => {
  const { core, bot, api, db } = setupHarness({ adminIds: '99' });
  const adminMsg = (text: string) => fakeMessage(text, { from: fakeUser({ id: 99 }), chat: { id: 99, type: 'private' } });

  let fetchCalls = 0;
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async () => {
    fetchCalls += 1;
    return new Response('', { status: 200 });
  }) as typeof fetch;

  try {
    // Empty scope refuses finding_add
    await handleMessage(bot.registry, adminMsg('/finding_add high hsts https://portal.example.com/ Missing HSTS'), core);
    assert.match(String(api.sent().at(-1)?.text ?? ''), /scope is empty/i);

    await handleMessage(bot.registry, adminMsg('/scope_add portal.example.com authorized'), core);

    // Out-of-scope and private targets refused
    await handleMessage(bot.registry, adminMsg('/finding_add high hsts https://evil.example/login Out of scope'), core);
    assert.match(String(api.sent().at(-1)?.text ?? ''), /outside the authorized engagement scope/i);

    await handleMessage(bot.registry, adminMsg('/finding_add high hsts http://127.0.0.1/admin Localhost'), core);
    assert.match(String(api.sent().at(-1)?.text ?? ''), /valid public/i);
  } finally {
    globalThis.fetch = realFetch;
  }

  assert.equal(fetchCalls, 0);
  const refusedCount = await db
    .prepare("SELECT COUNT(*) AS n FROM rl_audit_log WHERE action = 'scope_refused'")
    .first<{ n: number }>();
  assert.equal(refusedCount?.n, 3);
});

test('retest-ledger: non-admins are blocked from confidential findings, callbacks, and Mini App endpoints', async () => {
  const { core, bot, api } = setupHarness({ adminIds: '99' });
  const userMsg = (text: string) => fakeMessage(text, { from: fakeUser({ id: 42 }), chat: { id: 42, type: 'private' } });

  // Public /roe works
  await handleMessage(bot.registry, userMsg('/roe'), core);
  assert.match(String(api.sent()[0]?.text ?? ''), /Rules of Engagement/i);

  // Confidential commands refused
  await handleMessage(bot.registry, userMsg('/scope_list'), core);
  await handleMessage(bot.registry, userMsg('/findings'), core);
  await handleMessage(bot.registry, userMsg('/retest 1'), core);
  await handleMessage(bot.registry, userMsg('/attest 1'), core);
  for (const m of api.sent().slice(1)) assert.match(String(m.text), /admins/i);

  // Callback refused
  await handleCallbackQuery(
    bot.registry,
    fakeCallback('rl:retest:1', { from: fakeUser({ id: 42 }), message: fakeMessage('list', { chat: { id: 42, type: 'private' } }) }),
    core,
  );
  assert.match(String(api.sent('answerCallbackQuery')[0]?.text ?? ''), /admins/i);

  // Mini App endpoints refused with 403
  const dash = bot.endpoints.get('retestDashboard');
  const act = bot.endpoints.get('retestAction');
  assert.ok(dash && act);
  await assert.rejects(
    () => dash({}, { ...core, user: fakeUser({ id: 42 }), via: 'miniapp', email: null } as EndpointContext),
    /Admins only/,
  );
  await assert.rejects(
    () => act({ action: 'retest', id: 1 }, { ...core, user: fakeUser({ id: 42 }), via: 'miniapp', email: null } as EndpointContext),
    /Admins only/,
  );
});

test('retest-ledger: passive retest marks fixed, detects regression on schedule, and generates signed attestation even when KV refuses', async () => {
  const { core, bot, api, kv, queued } = setupHarness({ adminIds: '99', refuseKv: true });
  const adminMsg = (text: string) => fakeMessage(text, { from: fakeUser({ id: 99 }), chat: { id: 99, type: 'private' } });

  await handleMessage(bot.registry, adminMsg('/scope_add portal.example.com'), core);
  await handleMessage(bot.registry, adminMsg('/finding_add high hsts https://portal.example.com/ Missing HSTS'), core);

  let hstsHeader: string | null = 'max-age=31536000; includeSubDomains';
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (_input, init) => {
    assert.equal(init?.method, 'GET');
    assert.equal(init?.redirect, 'manual');
    const headers = new Headers();
    if (hstsHeader) headers.set('strict-transport-security', hstsHeader);
    return new Response('', { status: 200, headers });
  }) as typeof fetch;

  try {
    // Passive retest verifies remediation
    await handleMessage(bot.registry, adminMsg('/retest 1'), core);
    assert.match(String(api.sent().at(-1)?.text ?? ''), /fixed/i);

    // Header disappears -> scheduled regression watch marks regressed and queues alert
    hstsHeader = null;
    const regressed = await watchRegressions(core);
    assert.equal(regressed, 1);
    assert.equal(queued.some((q) => q.name === 'regressionAlert'), true);

    // /attest works even when KV put throws
    await handleMessage(bot.registry, adminMsg('/attest 1'), core);
    assert.match(String(api.sent().at(-1)?.text ?? ''), /Remediation Attestation #1/);
    assert.match(String(api.sent().at(-1)?.text ?? ''), /regressed/);
    assert.equal(kv.store.size, 0);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('retest-ledger: HMAC os-lab ingest enforces auth, replay protection, and scope gate; /forget clears records', async () => {
  const { core, db } = setupHarness({ adminIds: '99' });
  const worker = createWorker([retestLedger]);
  const env = core.env as Env;
  const execCtx = { waitUntil: () => {}, passThroughOnException: () => {} } as unknown as ExecutionContext;
  const adminMsg = (text: string) => fakeMessage(text, { from: fakeUser({ id: 99 }), chat: { id: 99, type: 'private' } });

  await handleMessage(worker.bot.registry, adminMsg('/scope_add lab.example.org os-lab-target'), core);

  const postLab = async (bodyObj: unknown, nonce: string, sigOverride?: string) => {
    const body = JSON.stringify(bodyObj);
    const ts = String(nowSec());
    const sig = sigOverride ?? hex(await hmacSha256('test-webhook-secret-retest', `${ts}.${nonce}.${body}`));
    return worker.fetch!(
      new Request('https://retest.example/m/retest-ledger/lab-finding', {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          'x-lab-timestamp': ts,
          'x-lab-nonce': nonce,
          'x-lab-signature': sig,
        },
        body,
      }),
      env,
      execCtx,
    );
  };

  assert.equal((await postLab({ severity: 'high', checkKind: 'csp', url: 'https://lab.example.org/', title: 'Weak CSP' }, 'lab_nonce_1', 'bad')).status, 401);
  assert.equal((await postLab({ severity: 'high', checkKind: 'csp', url: 'https://other.org/', title: 'Out of scope' }, 'lab_nonce_2')).status, 403);

  const okRes = await postLab({ severity: 'high', checkKind: 'csp', url: 'https://lab.example.org/', title: 'Missing CSP' }, 'lab_nonce_3');
  assert.equal(okRes.status, 200);
  assert.equal((await postLab({ severity: 'high', checkKind: 'csp', url: 'https://lab.example.org/', title: 'Replay' }, 'lab_nonce_3')).status, 401);

  await retestLedger.forget?.(db, 99);
  const scopeCount = await db.prepare('SELECT COUNT(*) AS n FROM rl_scope WHERE added_by = 99').first<{ n: number }>();
  assert.equal(scopeCount?.n, 0);
});
