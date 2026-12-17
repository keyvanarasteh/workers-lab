import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  basics, createBot, handleCallbackQuery, handleMessage, HttpError, TelegramError,
  type BotContext, type EndpointContext, type TaskContext,
} from '@workers-lab/engine';
import { fakeCallback, fakeCore, fakeMessage, fakeUser } from '../../../../workers-engine/tests/fixtures/telegram';
import bundleLens, {
  alertDriftTask, dispatchDriftChecks, scanTargetTask, summaryEndpoint,
} from '../module';
import { hashActorId } from '../store';

interface MemDbState {
  scope: { domain: string; added_by: number; created_at: number }[];
  targets: {
    id: number;
    chat_id: number;
    url: string;
    host: string;
    added_by: number;
    last_sha256: string | null;
    last_size: number;
    last_status: number;
    sourcemap_url: string | null;
    sourcemap_exposed: number;
    drift_count: number;
    last_scanned_at: number | null;
    created_at: number;
  }[];
  findings: {
    id: number;
    target_id: number | null;
    chat_id: number;
    url: string;
    category: string;
    rule_id: string;
    severity: string;
    line_no: number;
    masked_preview: string;
    created_at: number;
  }[];
  audit: {
    id: number;
    actor_id: string;
    chat_id: number;
    action: string;
    target: string;
    outcome: string;
    created_at: number;
  }[];
  counters: Map<string, number>;
  nextTargetId: number;
  nextFindingId: number;
  nextAuditId: number;
}

/** Stateful in-memory D1 test double covering engine counters + BundleLens tables. */
function createMemoryDb() {
  const state: MemDbState = {
    scope: [],
    targets: [],
    findings: [],
    audit: [],
    counters: new Map(),
    nextTargetId: 1,
    nextFindingId: 1,
    nextAuditId: 1,
  };

  function execSql(sql: string, binds: unknown[]) {
    const s = sql.replace(/\s+/g, ' ').trim();

    if (s.startsWith('INSERT INTO counters')) {
      const k = `${String(binds[0])}:${Number(binds[1])}`;
      const next = (state.counters.get(k) ?? 0) + 1;
      state.counters.set(k, next);
      return { results: [{ hits: next }], first: { hits: next }, changes: 1 };
    }

    if (s.startsWith('SELECT domain, added_by, created_at FROM bl_scope')) {
      const rows = [...state.scope].sort((a, b) => a.domain.localeCompare(b.domain));
      return { results: rows, first: rows[0] ?? null, changes: 0 };
    }
    if (s.startsWith('SELECT domain FROM bl_scope WHERE domain = ?')) {
      const hit = state.scope.find((r) => r.domain === binds[0]) ?? null;
      return { results: hit ? [hit] : [], first: hit, changes: 0 };
    }
    if (s.startsWith('SELECT COUNT(*) AS n FROM bl_scope')) {
      return { results: [{ n: state.scope.length }], first: { n: state.scope.length }, changes: 0 };
    }
    if (s.startsWith('INSERT INTO bl_scope')) {
      const [domain, added_by, created_at] = binds as [string, number, number];
      const old = state.scope.find((r) => r.domain === domain);
      if (old) old.added_by = added_by;
      else state.scope.push({ domain, added_by, created_at });
      return { results: [], first: null, changes: 1 };
    }
    if (s.startsWith('DELETE FROM bl_scope WHERE domain = ?')) {
      const before = state.scope.length;
      state.scope = state.scope.filter((r) => r.domain !== binds[0]);
      return { results: [], first: null, changes: before - state.scope.length };
    }
    if (s.startsWith('DELETE FROM bl_scope WHERE added_by = ?')) {
      const before = state.scope.length;
      state.scope = state.scope.filter((r) => r.added_by !== binds[0]);
      return { results: [], first: null, changes: before - state.scope.length };
    }

    if (s.startsWith('SELECT * FROM bl_targets WHERE chat_id = ? ORDER BY id ASC')) {
      const rows = state.targets.filter((t) => t.chat_id === binds[0]).sort((a, b) => a.id - b.id);
      return { results: rows, first: rows[0] ?? null, changes: 0 };
    }
    if (s.startsWith('SELECT * FROM bl_targets WHERE id > ? ORDER BY id ASC LIMIT ?')) {
      const rows = state.targets.filter((t) => t.id > Number(binds[0])).sort((a, b) => a.id - b.id).slice(0, Number(binds[1]));
      return { results: rows, first: rows[0] ?? null, changes: 0 };
    }
    if (s.startsWith('SELECT * FROM bl_targets WHERE id = ? AND chat_id = ?')) {
      const hit = state.targets.find((t) => t.id === binds[0] && t.chat_id === binds[1]) ?? null;
      return { results: hit ? [hit] : [], first: hit, changes: 0 };
    }
    if (s.startsWith('SELECT * FROM bl_targets WHERE chat_id = ? AND url = ?')) {
      const hit = state.targets.find((t) => t.chat_id === binds[0] && t.url === binds[1]) ?? null;
      return { results: hit ? [hit] : [], first: hit, changes: 0 };
    }
    if (s.startsWith('SELECT COUNT(*) AS n FROM bl_targets WHERE chat_id = ?')) {
      const n = state.targets.filter((t) => t.chat_id === binds[0]).length;
      return { results: [{ n }], first: { n }, changes: 0 };
    }
    if (s.startsWith('SELECT COUNT(*) AS n FROM bl_targets')) {
      return { results: [{ n: state.targets.length }], first: { n: state.targets.length }, changes: 0 };
    }
    if (s.startsWith('SELECT * FROM bl_targets ORDER BY id DESC LIMIT ?')) {
      const rows = [...state.targets].sort((a, b) => b.id - a.id).slice(0, Number(binds[0]));
      return { results: rows, first: rows[0] ?? null, changes: 0 };
    }
    if (s.startsWith('INSERT INTO bl_targets')) {
      const [chat_id, url, host, added_by, last_sha256, last_size, last_status, sourcemap_url, sourcemap_exposed, last_scanned_at, created_at] =
        binds as [number, string, string, number, string | null, number, number, string | null, number, number, number];
      const old = state.targets.find((t) => t.chat_id === chat_id && t.url === url);
      if (old) {
        Object.assign(old, { last_sha256, last_size, last_status, sourcemap_url, sourcemap_exposed, last_scanned_at });
      } else {
        state.targets.push({
          id: state.nextTargetId++,
          chat_id, url, host, added_by, last_sha256, last_size, last_status,
          sourcemap_url, sourcemap_exposed, drift_count: 0, last_scanned_at, created_at,
        });
      }
      return { results: [], first: null, changes: 1 };
    }
    if (s.startsWith('UPDATE bl_targets SET')) {
      const [last_sha256, last_size, last_status, sourcemap_url, sourcemap_exposed, driftDelta, last_scanned_at, id] =
        binds as [string, number, number, string | null, number, number, number, number];
      const row = state.targets.find((t) => t.id === id);
      if (row) {
        row.last_sha256 = last_sha256;
        row.last_size = last_size;
        row.last_status = last_status;
        row.sourcemap_url = sourcemap_url;
        row.sourcemap_exposed = sourcemap_exposed;
        row.drift_count += driftDelta;
        row.last_scanned_at = last_scanned_at;
      }
      return { results: [], first: null, changes: row ? 1 : 0 };
    }
    if (s.startsWith('DELETE FROM bl_targets WHERE id = ? AND chat_id = ?')) {
      const before = state.targets.length;
      state.targets = state.targets.filter((t) => !(t.id === binds[0] && t.chat_id === binds[1]));
      return { results: [], first: null, changes: before - state.targets.length };
    }
    if (s.startsWith('DELETE FROM bl_targets WHERE chat_id = ? OR added_by = ?')) {
      const before = state.targets.length;
      state.targets = state.targets.filter((t) => t.chat_id !== binds[0] && t.added_by !== binds[1]);
      return { results: [], first: null, changes: before - state.targets.length };
    }

    if (s.startsWith('INSERT INTO bl_findings')) {
      const [target_id, chat_id, url, category, rule_id, severity, line_no, masked_preview, created_at] =
        binds as [number | null, number, string, string, string, string, number, string, number];
      state.findings.push({
        id: state.nextFindingId++,
        target_id, chat_id, url, category, rule_id, severity, line_no, masked_preview, created_at,
      });
      return { results: [], first: null, changes: 1 };
    }
    if (s.startsWith('SELECT * FROM bl_findings WHERE chat_id = ? AND target_id = ?')) {
      const rows = state.findings
        .filter((f) => f.chat_id === binds[0] && f.target_id === binds[1])
        .sort((a, b) => b.id - a.id)
        .slice(Number(binds[3]), Number(binds[3]) + Number(binds[2]));
      return { results: rows, first: rows[0] ?? null, changes: 0 };
    }
    if (s.startsWith('SELECT * FROM bl_findings WHERE chat_id = ?')) {
      const rows = state.findings
        .filter((f) => f.chat_id === binds[0])
        .sort((a, b) => b.id - a.id)
        .slice(Number(binds[2]), Number(binds[2]) + Number(binds[1]));
      return { results: rows, first: rows[0] ?? null, changes: 0 };
    }
    if (s.startsWith('SELECT COUNT(*) AS n FROM bl_findings')) {
      return { results: [{ n: state.findings.length }], first: { n: state.findings.length }, changes: 0 };
    }
    if (s.startsWith('SELECT * FROM bl_findings ORDER BY id DESC LIMIT ?')) {
      const rows = [...state.findings].sort((a, b) => b.id - a.id).slice(0, Number(binds[0]));
      return { results: rows, first: rows[0] ?? null, changes: 0 };
    }
    if (s.startsWith('DELETE FROM bl_findings WHERE target_id = ? AND chat_id = ?')) {
      const before = state.findings.length;
      state.findings = state.findings.filter((f) => !(f.target_id === binds[0] && f.chat_id === binds[1]));
      return { results: [], first: null, changes: before - state.findings.length };
    }
    if (s.startsWith('DELETE FROM bl_findings WHERE created_at < ?')) {
      const before = state.findings.length;
      state.findings = state.findings.filter((f) => f.created_at >= Number(binds[0]));
      return { results: [], first: null, changes: before - state.findings.length };
    }
    if (s.startsWith('DELETE FROM bl_findings WHERE chat_id = ?')) {
      const before = state.findings.length;
      state.findings = state.findings.filter((f) => f.chat_id !== binds[0]);
      return { results: [], first: null, changes: before - state.findings.length };
    }

    if (s.startsWith('INSERT INTO bl_audit_log')) {
      const [actor_id, chat_id, action, target, outcome, created_at] =
        binds as [string, number, string, string, string, number];
      state.audit.push({ id: state.nextAuditId++, actor_id, chat_id, action, target, outcome, created_at });
      return { results: [], first: null, changes: 1 };
    }
    if (s.startsWith('SELECT * FROM bl_audit_log WHERE chat_id = ?')) {
      const rows = state.audit.filter((a) => a.chat_id === binds[0]).sort((a, b) => b.id - a.id).slice(0, Number(binds[1]));
      return { results: rows, first: rows[0] ?? null, changes: 0 };
    }
    if (s.startsWith('DELETE FROM bl_audit_log WHERE created_at < ?')) {
      const before = state.audit.length;
      state.audit = state.audit.filter((a) => a.created_at >= Number(binds[0]));
      return { results: [], first: null, changes: before - state.audit.length };
    }
    if (s.startsWith('DELETE FROM bl_audit_log WHERE chat_id = ? OR actor_id = ?')) {
      const before = state.audit.length;
      state.audit = state.audit.filter((a) => a.chat_id !== binds[0] && a.actor_id !== binds[1] && a.actor_id !== binds[2]);
      return { results: [], first: null, changes: before - state.audit.length };
    }

    return { results: [], first: null, changes: 0 };
  }

  const db = {
    state,
    prepare(sql: string) {
      let binds: unknown[] = [];
      const stmt = {
        bind(...b: unknown[]) {
          binds = b;
          return stmt;
        },
        async run() {
          const r = execSql(sql, binds);
          return { meta: { changes: r.changes } };
        },
        async first<T>() {
          return execSql(sql, binds).first as T | null;
        },
        async all<T>() {
          return { results: execSql(sql, binds).results as T[] };
        },
      };
      return stmt;
    },
    async batch(stmts: { run: () => Promise<unknown> }[]) {
      const out = [];
      for (const s of stmts) out.push(await s.run());
      return out;
    },
  };
  return db;
}

function setupBot(adminIds = '42') {
  const bot = createBot([basics, bundleLens]);
  const db = createMemoryDb();
  const queued: { name: string; input: unknown; opts?: { delay?: number } }[] = [];
  const kvMap = new Map<string, string>();
  const CACHE = {
    async get(k: string) { return kvMap.get(k) ?? null; },
    async put(k: string, v: string) { kvMap.set(k, v); },
  } as unknown as KVNamespace;

  const { core, api } = fakeCore({
    ADMIN_CHAT_IDS: adminIds,
    DB: db as unknown as D1Database,
    CACHE,
  });

  const botCore: BotContext = {
    ...core,
    bot,
    enqueue: async (name, input, opts) => { queued.push({ name, input, opts }); },
  };
  return { bot, db, api, botCore, queued, kvMap };
}

test('bundle-lens: refuses non-admin users on commands and callbacks', async () => {
  const { bot, api, botCore, db } = setupBot('999');

  for (const cmd of ['/scope list', '/scan https://app.example.com/a.js', '/watch https://app.example.com/a.js', '/targets', '/findings', '/audit']) {
    await handleMessage(bot.registry, fakeMessage(cmd), botCore);
  }
  await handleCallbackQuery(bot.registry, fakeCallback('bl:scan:1'), botCore);

  const texts = api.sent().map((m) => String(m.text));
  assert.equal(texts.length, 6);
  for (const t of texts) assert.match(t, /admins/i);

  const cbAnswers = api.sent('answerCallbackQuery');
  assert.match(String(cbAnswers[0]?.text ?? ''), /admins/i);
  assert.equal(db.state.scope.length, 0);
});

test('bundle-lens: fail-closed when scope is empty and logs denied scan', async () => {
  const { bot, api, botCore, db } = setupBot('42');

  await handleMessage(bot.registry, fakeMessage('/scan https://app.example.com/main.js'), botCore);
  await handleMessage(bot.registry, fakeMessage('/watch https://app.example.com/main.js'), botCore);

  const texts = api.sent().map((m) => String(m.text));
  assert.match(texts[0] ?? '', /Scope allow-list is empty/i);
  assert.match(texts[1] ?? '', /Scope allow-list is empty/i);
  assert.equal(db.state.audit.length, 2);
  assert.ok(db.state.audit.every((a) => a.outcome.startsWith('denied:')));
});

test('bundle-lens: full command workflow, masked secret output, D1 rate limit, callbacks, and audit', async () => {
  const { bot, api, botCore, db } = setupBot('42');
  const rawSecret = ['q9Z', '7mK', '4xP', '2vL', '8nR', '5tW', '1yB', '6cF', '3hJ'].join('');
  const realFetch = globalThis.fetch;

  globalThis.fetch = (async (input) => {
    const u = String(input);
    if (u.endsWith('/bundle.js')) {
      return new Response(
        `const cfg = { api_key: "${rawSecret}" };\nel.innerHTML = "<p>" + user;\n//# sourceMappingURL=bundle.js.map`,
        { status: 200 },
      );
    }
    if (u.endsWith('/bundle.js.map')) {
      return new Response(JSON.stringify({ version: 3, sources: ['src/main.ts'], sourcesContent: ['SECRET_MAP_BODY'] }), { status: 200 });
    }
    return new Response('404', { status: 404 });
  }) as typeof fetch;

  try {
    await handleMessage(bot.registry, fakeMessage('/scope add *.example.com'), botCore);
    assert.match(String(api.sent().at(-1)?.text ?? ''), /Added to scope/);

    await handleMessage(bot.registry, fakeMessage('/scan https://app.example.com/bundle.js'), botCore);
    const scanMsg = String(api.sent().at(-1)?.text ?? '');
    assert.match(scanMsg, /BundleLens Passive Scan/);
    assert.match(scanMsg, /secret_high_entropy/);
    assert.match(scanMsg, /xss_inner_html/);
    assert.match(scanMsg, /sourcemap_exposed/);
    assert.equal(scanMsg.includes(rawSecret), false);
    assert.equal(scanMsg.includes('SECRET_MAP_BODY'), false);

    await handleMessage(bot.registry, fakeMessage('/watch https://app.example.com/bundle.js'), botCore);
    assert.match(String(api.sent().at(-1)?.text ?? ''), /Watching target #1/);

    await handleMessage(bot.registry, fakeMessage('/targets'), botCore);
    const targetsCall = api.sent().at(-1);
    assert.match(String(targetsCall?.text ?? ''), /app\.example\.com\/bundle\.js/);
    const kbRows = (targetsCall?.reply_markup as { inline_keyboard: { callback_data?: string }[][] }).inline_keyboard;
    assert.ok((kbRows[0]?.[0]?.callback_data ?? '').length <= 64);

    // Callback: trigger findings & rescan
    await handleCallbackQuery(bot.registry, fakeCallback('bl:find:1:0'), botCore);
    assert.match(String(api.sent().at(-1)?.text ?? ''), /Recorded Findings/);

    await handleCallbackQuery(bot.registry, fakeCallback('bl:scan:1'), botCore);
    assert.match(String(api.sent().at(-1)?.text ?? ''), /Target ID: #1/);

    // /scan + /watch + bl:scan = 3 calls; 4th & 5th succeed, 6th hits D1 rate limit (5/60s)
    await handleMessage(bot.registry, fakeMessage('/scan https://app.example.com/bundle.js'), botCore);
    await handleMessage(bot.registry, fakeMessage('/scan https://app.example.com/bundle.js'), botCore);
    await handleMessage(bot.registry, fakeMessage('/scan https://app.example.com/bundle.js'), botCore);
    assert.match(String(api.sent().at(-1)?.text ?? ''), /rate limit exceeded/i);

    await handleMessage(bot.registry, fakeMessage('/findings 1'), botCore);
    assert.match(String(api.sent().at(-1)?.text ?? ''), /Recorded Findings/);

    await handleMessage(bot.registry, fakeMessage('/audit'), botCore);
    const auditText = String(api.sent().at(-1)?.text ?? '');
    const expectedActor = await hashActorId(42);
    assert.match(auditText, /Recent Audit Log/);
    assert.match(auditText, /u:[a-f0-9]{8}/);
    assert.ok(auditText.includes(expectedActor));
    assert.equal(auditText.includes('u:42'), false);
    assert.ok(db.state.audit.every((a) => /^u:[a-f0-9]{8}$/.test(a.actor_id)));

    await handleCallbackQuery(bot.registry, fakeCallback('bl:rm:1'), botCore);
    assert.match(String(api.sent().at(-1)?.text ?? ''), /Stopped watching target #1/);
    assert.equal(db.state.targets.length, 0);
  } finally {
    globalThis.fetch = realFetch;
  }
});

test('bundle-lens: cron queues scan_target, detects SHA-256 drift, and catches refused KV writes', async () => {
  const { db, api, botCore, queued } = setupBot('42');
  const now = 1_700_000_000;
  db.state.scope.push({ domain: 'app.example.com', added_by: 42, created_at: now });
  db.state.targets.push({
    id: 1,
    chat_id: 42,
    url: 'https://app.example.com/app.js',
    host: 'app.example.com',
    added_by: 42,
    last_sha256: '0000000000000000000000000000000000000000000000000000000000000000',
    last_size: 10,
    last_status: 200,
    sourcemap_url: null,
    sourcemap_exposed: 0,
    drift_count: 0,
    last_scanned_at: now,
    created_at: now,
  });

  await dispatchDriftChecks(botCore);
  assert.deepEqual(queued, [{ name: 'scan_target', input: { targetId: 1, chatId: 42 }, opts: undefined }]);

  const refusedKv = {
    async get() { return null; },
    async put() { throw new Error('KV put() limit exceeded for the day.'); },
  } as unknown as KVNamespace;

  const taskCtx: TaskContext = {
    ...botCore,
    env: { ...botCore.env, CACHE: refusedKv },
    task: { name: 'scan_target', enqueuedAt: now, attempts: 1 },
  };
  const taskQueued: { name: string; input: unknown; opts?: { delay?: number } }[] = [];
  taskCtx.enqueue = async (name, input, opts) => { taskQueued.push({ name, input, opts }); };

  const realFetch = globalThis.fetch;
  globalThis.fetch = (async () => new Response('window.el.innerHTML = "<bad>";', { status: 200 })) as typeof fetch;

  try {
    await scanTargetTask(queued[0]!.input, taskCtx);
  } finally {
    globalThis.fetch = realFetch;
  }

  assert.equal(taskQueued.length, 1);
  assert.equal(taskQueued[0]!.name, 'alert_drift');
  assert.equal(db.state.targets[0]!.drift_count, 1);
  assert.notEqual(db.state.targets[0]!.last_sha256, '0000000000000000000000000000000000000000000000000000000000000000');

  // Test alertDriftTask flood control (429 retryAfter)
  let failedOnce = false;
  const alertQueued: { name: string; delay?: number }[] = [];
  const alertCtx: TaskContext = {
    ...botCore,
    api: {
      sendMessage: async (p: { chat_id: number; text: string }) => {
        if (!failedOnce) {
          failedOnce = true;
          throw new TelegramError('sendMessage', 429, 'Too Many Requests', 9);
        }
        return api.call('sendMessage', p);
      },
    } as unknown as TaskContext['api'],
    enqueue: async (name, _input, opts) => { alertQueued.push({ name, delay: opts?.delay }); },
    task: { name: 'alert_drift', enqueuedAt: now, attempts: 1 },
  };

  await alertDriftTask(taskQueued[0]!.input, alertCtx);
  assert.deepEqual(alertQueued, [{ name: 'alert_drift', delay: 9 }]);

  await alertDriftTask(taskQueued[0]!.input, alertCtx);
  assert.match(String(api.sent().at(-1)?.text ?? ''), /BundleLens SHA-256 Drift Alert/);
});

test('bundle-lens: summary endpoint requires admin, forget deletes user data, and cleanup enforces 30d retention', async () => {
  const { bot, db, api, botCore } = setupBot('42');
  const now = Math.floor(Date.now() / 1000);
  db.state.scope.push({ domain: 'app.example.com', added_by: 42, created_at: now });
  db.state.targets.push({
    id: 1, chat_id: 42, url: 'https://app.example.com/a.js', host: 'app.example.com', added_by: 42,
    last_sha256: 'abc', last_size: 10, last_status: 200, sourcemap_url: null, sourcemap_exposed: 0, drift_count: 0,
    last_scanned_at: now, created_at: now,
  });
  db.state.findings.push(
    { id: 1, target_id: 1, chat_id: 42, url: 'https://app.example.com/a.js', category: 'dom_xss', rule_id: 'xss_eval', severity: 'high', line_no: 1, masked_preview: 'eval(x)', created_at: now - 40 * 86_400 },
    { id: 2, target_id: 1, chat_id: 42, url: 'https://app.example.com/a.js', category: 'dom_xss', rule_id: 'xss_eval', severity: 'high', line_no: 2, masked_preview: 'eval(y)', created_at: now },
  );
  const actorRef = await hashActorId(42);
  assert.match(actorRef, /^u:[a-f0-9]{8}$/);
  assert.equal(await hashActorId(actorRef), actorRef);
  db.state.audit.push(
    { id: 1, actor_id: actorRef, chat_id: 42, action: 'scan', target: 'old', outcome: 'ok', created_at: now - 40 * 86_400 },
    { id: 2, actor_id: '42', chat_id: 42, action: 'scan', target: 'new', outcome: 'ok', created_at: now },
  );
  await handleMessage(bot.registry, fakeMessage('/audit'), botCore);
  const legacyAuditText = String(api.sent().at(-1)?.text ?? '');
  assert.ok(legacyAuditText.includes(actorRef));
  assert.equal(legacyAuditText.includes('u:42'), false);

  const nonAdminEp: EndpointContext = { ...botCore, user: fakeUser({ id: 77 }), via: 'miniapp', email: null };
  await assert.rejects(() => summaryEndpoint({}, nonAdminEp), (e: unknown) => e instanceof HttpError && e.status === 403);

  const adminEp: EndpointContext = { ...botCore, user: fakeUser({ id: 42 }), via: 'miniapp', email: null };
  const summary = await summaryEndpoint({}, adminEp) as { scopeCount: number; targetCount: number; findingCount: number };
  assert.equal(summary.scopeCount, 1);
  assert.equal(summary.targetCount, 1);
  assert.equal(summary.findingCount, 2);

  const swept = await bundleLens.cleanup?.(botCore) as { findings: number; audit: number };
  assert.deepEqual(swept, { findings: 1, audit: 1 });
  assert.equal(db.state.findings.length, 1);
  assert.equal(db.state.audit.length, 1);

  await bundleLens.forget?.(db as unknown as D1Database, 42);
  assert.equal(db.state.scope.length, 0);
  assert.equal(db.state.targets.length, 0);
  assert.equal(db.state.findings.length, 0);
  assert.equal(db.state.audit.length, 0);
});

function assertValidTelegramHtml(text: string) {
  const allowed = new Set(['b', 'strong', 'i', 'em', 'u', 'ins', 's', 'strike', 'del', 'code', 'pre', 'a', 'blockquote', 'tg-spoiler']);
  for (const m of text.matchAll(/<(\/?)([a-zA-Z][a-zA-Z0-9-]*)(?:\s[^>]*)?>/g)) {
    const tag = (m[2] ?? '').toLowerCase();
    assert.ok(allowed.has(tag), `Unsupported Telegram HTML tag <${m[1]}${m[2]}> in: ${text}`);
  }
  const stripped = text.replace(/<\/?(?:b|strong|i|em|u|ins|s|strike|del|code|pre|a|blockquote|tg-spoiler)(?:\s[^>]*)?>/gi, '');
  assert.equal(/[<>]/.test(stripped), false, `Unescaped < or > in Telegram HTML: ${text}`);
}

test('bundle-lens: refused /scan and /watch UserError replies are valid Telegram HTML', async () => {
  const { bot, api, botCore } = setupBot('42');

  const refusedInputs = [
    '/scan',
    '/scan https://example.com/app.js',
    '/scan http://127.0.0.1/internal.js',
    '/watch',
    '/watch https://example.com/app.js',
    '/scope add',
    '/scope add https://example.com',
    '/scope add localhost',
  ];
  for (const cmd of refusedInputs) {
    await handleMessage(bot.registry, fakeMessage(cmd), botCore);
  }

  await handleMessage(bot.registry, fakeMessage('/scope add example.com'), botCore);
  for (const cmd of ['/scan http://127.0.0.1/internal.js', '/scan https://other.org/app.js', '/scan not-a-url']) {
    await handleMessage(bot.registry, fakeMessage(cmd), botCore);
  }

  const replies = api.sent().map((m) => String(m.text));
  assert.equal(replies.length, refusedInputs.length + 4);
  for (const reply of replies) {
    assertValidTelegramHtml(reply);
  }
});
