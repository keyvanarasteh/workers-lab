import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  basics, createBot, handleCallbackQuery, handleMessage, hex, hmacSha256,
  type TaskContext, type TaskMessage,
} from '@workers-lab/engine';
import { fakeCallback, fakeCore, fakeMessage } from '../../../../workers-engine/tests/fixtures/telegram';
import oslabBridge, {
  handleIngest, LATEST_CACHE_KEY, notifyRun, purgeTelemetryData,
  type OslabEnv, type RunRow,
} from '../module';

const TEST_SECRET = 'test-telemetry-hmac-secret-for-unit-tests';

function makeMemoryDb() {
  const runs = new Map<string, RunRow>();
  const audits: { actor: string; action: string; target: string; outcome: string; detail: string | null; created_at: number }[] = [];

  const db = {
    runs,
    audits,
    prepare(sql: string) {
      let binds: unknown[] = [];
      const stmt = {
        bind(...b: unknown[]) {
          binds = b;
          return stmt;
        },
        async run() {
          if (sql.startsWith('INSERT INTO oslab_runs')) {
            const row: RunRow = {
              run_id: String(binds[0]),
              vm_id: String(binds[1]),
              platform: String(binds[2]),
              event_type: String(binds[3]),
              status: String(binds[4]),
              app_name: (binds[5] as string | null) ?? null,
              artifact_sha256: (binds[6] as string | null) ?? null,
              security_score: (binds[7] as number | null) ?? null,
              high_count: Number(binds[8] ?? 0),
              medium_count: Number(binds[9] ?? 0),
              low_count: Number(binds[10] ?? 0),
              summary: (binds[11] as string | null) ?? null,
              triage_status: (binds[12] as RunRow['triage_status']) ?? 'new',
              triaged_by: null,
              triaged_at: null,
              created_at: Number(binds[13] ?? 0),
            };
            runs.set(row.run_id, row);
            return { meta: { changes: 1 } };
          }
          if (sql.startsWith('UPDATE oslab_runs SET triage_status')) {
            const runId = String(binds[3]);
            const existing = runs.get(runId);
            if (existing) {
              existing.triage_status = binds[0] as RunRow['triage_status'];
              existing.triaged_by = Number(binds[1]);
              existing.triaged_at = Number(binds[2]);
            }
            return { meta: { changes: existing ? 1 : 0 } };
          }
          if (sql.startsWith('DELETE FROM oslab_runs WHERE run_id = ?')) {
            const existed = runs.delete(String(binds[0]));
            return { meta: { changes: existed ? 1 : 0 } };
          }
          if (sql === 'DELETE FROM oslab_runs') {
            const n = runs.size;
            runs.clear();
            return { meta: { changes: n } };
          }
          if (sql.startsWith('INSERT INTO oslab_audit_log')) {
            audits.push({
              actor: String(binds[0]),
              action: String(binds[1]),
              target: String(binds[2]),
              outcome: String(binds[3]),
              detail: (binds[4] as string | null) ?? null,
              created_at: Number(binds[5] ?? 0),
            });
            return { meta: { changes: 1 } };
          }
          if (sql === 'DELETE FROM oslab_audit_log') {
            const n = audits.length;
            audits.length = 0;
            return { meta: { changes: n } };
          }
          return { meta: { changes: 0 } };
        },
        async first<T>() {
          if (sql.includes('COUNT(*) AS cnt FROM oslab_audit_log')) {
            const actor = String(binds[0]);
            const action = String(binds[1]);
            const since = Number(binds[2]);
            const cnt = audits.filter((a) => a.actor === actor && a.action === action && a.created_at >= since).length;
            return { cnt } as T;
          }
          if (sql.includes('FROM oslab_runs WHERE run_id = ?')) {
            return (runs.get(String(binds[0])) ?? null) as T;
          }
          return null;
        },
        async all<T>() {
          if (sql.includes('FROM oslab_runs')) {
            const sorted = [...runs.values()].sort((a, b) => b.created_at - a.created_at);
            return { results: sorted as T[] };
          }
          return { results: [] as T[] };
        },
      };
      return stmt;
    },
  };
  return db;
}

function makeMemoryKv() {
  const store = new Map<string, string>();
  return {
    store,
    kv: {
      async get(key: string) { return store.get(key) ?? null; },
      async put(key: string, value: string) { store.set(key, value); },
      async delete(key: string) { store.delete(key); },
    } as unknown as KVNamespace,
  };
}

async function makeSignedRequest(payload: unknown, opts: { secret?: string; timestamp?: string; nonce?: string; signature?: string } = {}) {
  const rawBody = JSON.stringify(payload);
  const timestamp = opts.timestamp ?? String(Math.floor(Date.now() / 1000));
  const nonce = opts.nonce ?? `nonce-${Math.random().toString(36).slice(2, 14)}`;
  const secret = opts.secret ?? TEST_SECRET;
  const signature = opts.signature ?? hex(await hmacSha256(secret, `${timestamp}.${nonce}.${rawBody}`));
  return new Request('https://worker.example/m/oslab-bridge/ingest', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'X-Oslab-Timestamp': timestamp,
      'X-Oslab-Nonce': nonce,
      'X-Oslab-Signature': signature,
    },
    body: rawBody,
  });
}

const samplePayload = {
  run_id: 'run-android-001',
  vm_id: 'oslab-android-01',
  platform: 'android',
  event_type: 'mobsf_static',
  status: 'finished',
  app_name: 'demo-lab.apk',
  artifact_sha256: 'a'.repeat(64),
  security_score: 42,
  high_count: 3,
  medium_count: 4,
  low_count: 2,
  summary: 'Cleartext HTTP & exported activity <script>alert(1)</script>',
};

test('oslab-bridge workers: empty ALLOWED_SCOPE fails closed with 403', async () => {
  const memDb = makeMemoryDb();
  const { kv } = makeMemoryKv();
  const env = {
    DB: memDb as unknown as D1Database,
    CACHE: kv,
    TASKS: { send: async () => {} } as unknown as Queue<TaskMessage>,
    ALLOWED_SCOPE: '',
    TELEMETRY_HMAC_SECRET: TEST_SECRET,
  } as OslabEnv;

  const req = await makeSignedRequest(samplePayload);
  const res = await handleIngest(req, env);
  assert.equal(res.status, 403);
  assert.equal(memDb.runs.size, 0);
});

test('oslab-bridge workers: invalid HMAC signature is rejected with 401', async () => {
  const memDb = makeMemoryDb();
  const { kv } = makeMemoryKv();
  const env = {
    DB: memDb as unknown as D1Database,
    CACHE: kv,
    TASKS: { send: async () => {} } as unknown as Queue<TaskMessage>,
    ALLOWED_SCOPE: 'oslab-android-01,oslab-linux-01',
    TELEMETRY_HMAC_SECRET: TEST_SECRET,
  } as OslabEnv;

  const req = await makeSignedRequest(samplePayload, { signature: '0'.repeat(64) });
  const res = await handleIngest(req, env);
  assert.equal(res.status, 401);
  assert.equal(memDb.runs.size, 0);
});

test('oslab-bridge workers: out-of-scope VM is rejected with 403 and audited', async () => {
  const memDb = makeMemoryDb();
  const { kv } = makeMemoryKv();
  const env = {
    DB: memDb as unknown as D1Database,
    CACHE: kv,
    TASKS: { send: async () => {} } as unknown as Queue<TaskMessage>,
    ALLOWED_SCOPE: 'oslab-linux-01',
    TELEMETRY_HMAC_SECRET: TEST_SECRET,
  } as OslabEnv;

  const req = await makeSignedRequest(samplePayload);
  const res = await handleIngest(req, env);
  assert.equal(res.status, 403);
  assert.equal(memDb.runs.size, 0);
  assert.equal(memDb.audits.some((a) => a.outcome === 'denied_scope'), true);
});

test('oslab-bridge workers: valid in-scope ingest stores in D1, caches in KV, queues alert, and blocks replay', async () => {
  const memDb = makeMemoryDb();
  const { kv, store } = makeMemoryKv();
  const queued: TaskMessage[] = [];
  const env = {
    DB: memDb as unknown as D1Database,
    CACHE: kv,
    TASKS: { send: async (msg: TaskMessage) => { queued.push(msg); } } as unknown as Queue<TaskMessage>,
    ALLOWED_SCOPE: 'oslab-android-01,oslab-linux-01',
    TELEMETRY_HMAC_SECRET: TEST_SECRET,
    ADMIN_CHAT_IDS: '42',
  } as OslabEnv;

  const fixedNonce = 'unique-nonce-123456';
  const req1 = await makeSignedRequest(samplePayload, { nonce: fixedNonce });
  const res1 = await handleIngest(req1, env);
  assert.equal(res1.status, 202);
  assert.equal(memDb.runs.size, 1);
  assert.ok(store.has(LATEST_CACHE_KEY));
  assert.equal(queued.length, 1);
  assert.equal(queued[0]!.name, 'notify_run');

  // Replay with the same nonce must be rejected (409)
  const req2 = await makeSignedRequest(samplePayload, { nonce: fixedNonce });
  const res2 = await handleIngest(req2, env);
  assert.equal(res2.status, 409);

  // Queue notification sends escaped HTML with inline triage buttons
  const { core, api } = fakeCore({ ADMIN_CHAT_IDS: '42' });
  await notifyRun(queued[0]!.input, {
    ...core,
    env: { ...core.env, DB: memDb as unknown as D1Database, ADMIN_CHAT_IDS: '42' },
    task: { name: 'notify_run', enqueuedAt: 0, attempts: 1 },
  } as TaskContext);

  const sent = api.sent();
  assert.equal(sent.length, 1);
  assert.equal(sent[0]!.chat_id, 42);
  assert.match(String(sent[0]!.text), /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
  const markup = sent[0]!.reply_markup as { inline_keyboard: { text: string; callback_data: string }[][] };
  assert.deepEqual(
    markup.inline_keyboard[0]!.map((b) => b.callback_data),
    ['triage:ack:run-android-001', 'triage:crit:run-android-001', 'triage:del:run-android-001'],
  );
});

test('oslab-bridge workers: non-admin denied; admin triage callbacks update and delete runs; /forget clears D1 & KV', async () => {
  const memDb = makeMemoryDb();
  const { kv, store } = makeMemoryKv();
  memDb.runs.set('run-android-001', {
    run_id: 'run-android-001',
    vm_id: 'oslab-android-01',
    platform: 'android',
    event_type: 'mobsf_static',
    status: 'finished',
    app_name: 'demo-lab.apk',
    artifact_sha256: 'a'.repeat(64),
    security_score: 42,
    high_count: 3,
    medium_count: 4,
    low_count: 2,
    summary: 'Findings summary',
    triage_status: 'new',
    triaged_by: null,
    triaged_at: null,
    created_at: 1000,
  });
  store.set(LATEST_CACHE_KEY, JSON.stringify([...memDb.runs.values()]));

  const bot = createBot([basics, oslabBridge]);

  // 1. Non-admin is refused
  const nonAdmin = fakeCore({ ADMIN_CHAT_IDS: '999' });
  const nonAdminCore = {
    ...nonAdmin.core,
    bot,
    env: { ...nonAdmin.core.env, DB: memDb as unknown as D1Database, CACHE: kv, ALLOWED_SCOPE: 'oslab-android-01' },
  };
  await handleMessage(bot.registry, fakeMessage('/runs'), nonAdminCore);
  assert.match(String(nonAdmin.api.sent()[0]?.text ?? ''), /admins/i);

  // 2. Admin can inspect /scope and triage via inline callbacks
  const admin = fakeCore({ ADMIN_CHAT_IDS: '42' });
  const adminCore = {
    ...admin.core,
    bot,
    env: { ...admin.core.env, DB: memDb as unknown as D1Database, CACHE: kv, ALLOWED_SCOPE: 'oslab-android-01' },
  };
  await handleMessage(bot.registry, fakeMessage('/scope'), adminCore);
  assert.match(String(admin.api.sent()[0]?.text ?? ''), /oslab-android-01/);

  await handleCallbackQuery(bot.registry, fakeCallback('triage:crit:run-android-001'), adminCore);
  assert.equal(memDb.runs.get('run-android-001')?.triage_status, 'critical');

  await handleCallbackQuery(bot.registry, fakeCallback('triage:ack:run-android-001'), adminCore);
  assert.equal(memDb.runs.get('run-android-001')?.triage_status, 'reviewed');

  // 3. /forget permanently clears both D1 tables and KV cache
  await purgeTelemetryData(memDb as unknown as D1Database, kv, 42);
  assert.equal(memDb.runs.size, 0);
  assert.equal(memDb.audits.length, 0);
  assert.equal(store.has(LATEST_CACHE_KEY), false);

  // Also test module.forget directly
  memDb.runs.set('run-tmp', { ...samplePayload, triage_status: 'new', triaged_by: null, triaged_at: null, created_at: 1 });
  await oslabBridge.forget?.(memDb as unknown as D1Database, 42);
  assert.equal(memDb.runs.size, 0);
});
