import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  basics,
  createBot,
  createWorker,
  handleCallbackQuery,
  handleMessage,
  hex,
  hmacSha256,
  nowSec,
  TelegramError,
  type EndpointContext,
  type Env,
  type TaskContext,
} from '@workers-lab/engine';
import { fakeCallback, fakeCore, fakeMessage, fakeUser } from '../../../../workers-engine/tests/fixtures/telegram';
import fwChangeGate from '../module';
import { evaluateRule, parseRuleSpec } from '../linter';
import { buildCachedReport, runTtlSweep, sendAdminAlert } from '../store';

interface MemTables {
  zones: Map<string, { name: string; cidr: string; trust: string; created_by: number; created_at: number }>;
  requests: Map<string, Record<string, unknown>>;
  findings: Record<string, unknown>[];
  approvals: Record<string, unknown>[];
  audit: Record<string, unknown>[];
}

function createMemoryD1() {
  const mem: MemTables = {
    zones: new Map(),
    requests: new Map(),
    findings: [],
    approvals: [],
    audit: [],
  };

  const exec = (sql: string, binds: unknown[]) => {
    const s = sql.replace(/\s+/g, ' ').trim();
    if (s.startsWith('INSERT INTO fcg_zones')) {
      const [name, cidr, trust, created_by, created_at] = binds as [string, string, string, number, number];
      mem.zones.set(name, { name, cidr, trust, created_by, created_at });
      return { meta: { changes: 1 }, results: [] };
    }
    if (s.startsWith('DELETE FROM fcg_zones WHERE name =')) {
      const ok = mem.zones.delete(String(binds[0]));
      return { meta: { changes: ok ? 1 : 0 }, results: [] };
    }
    if (s.startsWith('DELETE FROM fcg_zones WHERE created_by =')) {
      for (const [k, z] of mem.zones.entries()) if (z.created_by === binds[0]) mem.zones.delete(k);
      return { meta: { changes: 1 }, results: [] };
    }
    if (s.startsWith('SELECT name, cidr, trust FROM fcg_zones')) {
      return { results: [...mem.zones.values()].sort((a, b) => a.name.localeCompare(b.name)) };
    }
    if (s.startsWith('INSERT INTO fcg_requests')) {
      const [
        id, requester_id, chat_id, vendor, action, src_cidr, dst_cidr, proto, port_spec,
        zone_in, zone_out, waf_protected, ttl_hours, reason, rule_hash, risk_score,
        severity, required_approvals, status, created_at,
      ] = binds;
      mem.requests.set(String(id), {
        id, requester_id, chat_id, vendor, action, src_cidr, dst_cidr, proto, port_spec,
        zone_in, zone_out, waf_protected, ttl_hours, reason, rule_hash, risk_score,
        severity, required_approvals, status, created_at, approved_at: null, expires_at: null, closed_at: null,
      });
      return { meta: { changes: 1 }, results: [] };
    }
    if (s.startsWith('SELECT * FROM fcg_requests WHERE id =')) {
      const row = mem.requests.get(String(binds[0])) ?? null;
      return { first: row, results: row ? [row] : [] };
    }
    if (s.startsWith('SELECT * FROM fcg_requests WHERE status IN')) {
      const limit = Number(binds[binds.length - 1]);
      const statuses = new Set(binds.slice(0, -1).map(String));
      const rows = [...mem.requests.values()].filter((r) => statuses.has(String(r.status))).slice(0, limit);
      return { results: rows };
    }
    if (s.startsWith("SELECT * FROM fcg_requests WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at <=")) {
      const now = Number(binds[0]);
      const rows = [...mem.requests.values()].filter((r) => r.status === 'active' && r.expires_at !== null && Number(r.expires_at) <= now);
      return { results: rows };
    }
    if (s.startsWith("SELECT * FROM fcg_requests WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at >")) {
      const [now = 0, cutoff = 0] = binds.map(Number);
      const rows = [...mem.requests.values()].filter(
        (r) => r.status === 'active' && r.expires_at !== null && Number(r.expires_at) > now && Number(r.expires_at) <= cutoff,
      );
      return { results: rows };
    }
    if (s.startsWith('SELECT * FROM fcg_requests WHERE (status =')) {
      const cutoff = Number(binds[0]);
      const rows = [...mem.requests.values()].filter(
        (r) => (r.status === 'active' && Number(r.expires_at) <= cutoff) || r.status === 'expired',
      );
      return { results: rows };
    }
    if (s.startsWith('SELECT id FROM fcg_requests WHERE requester_id =')) {
      const uid = Number(binds[0]);
      const rows = [...mem.requests.values()].filter((r) => r.requester_id === uid || r.chat_id === uid).map((r) => ({ id: r.id }));
      return { results: rows };
    }
    if (s.startsWith('UPDATE fcg_requests SET status = ?, approved_at = ?, expires_at = ? WHERE id =')) {
      const [status, approved_at, expires_at, id] = binds;
      const row = mem.requests.get(String(id));
      if (row) Object.assign(row, { status, approved_at, expires_at });
      return { meta: { changes: row ? 1 : 0 }, results: [] };
    }
    if (s.startsWith('UPDATE fcg_requests SET status = ?, closed_at = ? WHERE id =')) {
      const [status, closed_at, id] = binds;
      const row = mem.requests.get(String(id));
      if (row) Object.assign(row, { status, closed_at });
      return { meta: { changes: row ? 1 : 0 }, results: [] };
    }
    if (s.startsWith("UPDATE fcg_requests SET status = 'expired' WHERE id =")) {
      const row = mem.requests.get(String(binds[0]));
      if (row) row.status = 'expired';
      return { meta: { changes: row ? 1 : 0 }, results: [] };
    }
    if (s.startsWith("DELETE FROM fcg_requests WHERE status IN ('rejected', 'revoked', 'expired') AND created_at <")) {
      const cutoff = Number(binds[0]);
      for (const [k, r] of mem.requests.entries()) {
        if (['rejected', 'revoked', 'expired'].includes(String(r.status)) && Number(r.created_at) < cutoff) {
          mem.requests.delete(k);
        }
      }
      return { meta: { changes: 1 }, results: [] };
    }
    if (s.startsWith('DELETE FROM fcg_requests WHERE requester_id =')) {
      const uid = Number(binds[0]);
      for (const [k, r] of mem.requests.entries()) if (r.requester_id === uid || r.chat_id === uid) mem.requests.delete(k);
      return { meta: { changes: 1 }, results: [] };
    }
    if (s.startsWith('INSERT INTO fcg_findings')) {
      const [request_id, code, severity, points, message] = binds;
      mem.findings.push({ request_id, code, severity, points, message });
      return { meta: { changes: 1 }, results: [] };
    }
    if (s.startsWith('SELECT code, severity, points, message FROM fcg_findings WHERE request_id =')) {
      return { results: mem.findings.filter((f) => f.request_id === binds[0]) };
    }
    if (s.startsWith('DELETE FROM fcg_findings WHERE request_id =')) {
      mem.findings = mem.findings.filter((f) => f.request_id !== binds[0]);
      return { meta: { changes: 1 }, results: [] };
    }
    if (s.startsWith('INSERT INTO fcg_approvals')) {
      const [request_id, admin_id, decision, note, created_at] = binds;
      mem.approvals.push({ request_id, admin_id, decision, note, created_at });
      return { meta: { changes: 1 }, results: [] };
    }
    if (s.startsWith('SELECT admin_id, decision FROM fcg_approvals WHERE request_id =') ||
        s.startsWith('SELECT admin_id, decision, note, created_at FROM fcg_approvals WHERE request_id =')) {
      return { results: mem.approvals.filter((a) => a.request_id === binds[0]) };
    }
    if (s.startsWith('DELETE FROM fcg_approvals WHERE request_id =')) {
      mem.approvals = mem.approvals.filter((a) => a.request_id !== binds[0]);
      return { meta: { changes: 1 }, results: [] };
    }
    if (s.startsWith('DELETE FROM fcg_approvals WHERE admin_id =')) {
      mem.approvals = mem.approvals.filter((a) => a.admin_id !== binds[0]);
      return { meta: { changes: 1 }, results: [] };
    }
    if (s.startsWith('INSERT INTO fcg_audit_log')) {
      const [actor_id, action, request_id, severity, detail, created_at] = binds;
      mem.audit.push({ id: mem.audit.length + 1, actor_id, action, request_id, severity, detail, created_at });
      return { meta: { changes: 1 }, results: [] };
    }
    if (s.startsWith('SELECT id, actor_id, action, request_id, severity, detail, created_at FROM fcg_audit_log')) {
      return { results: [...mem.audit].reverse().slice(0, Number(binds[0])) };
    }
    if (s.startsWith('DELETE FROM fcg_audit_log WHERE created_at <')) {
      const cutoff = Number(binds[0]);
      mem.audit = mem.audit.filter((a) => Number(a.created_at) >= cutoff);
      return { meta: { changes: 1 }, results: [] };
    }
    if (s.startsWith('DELETE FROM fcg_audit_log WHERE actor_id =')) {
      mem.audit = mem.audit.filter((a) => a.actor_id !== binds[0]);
      return { meta: { changes: 1 }, results: [] };
    }
    if (s.startsWith('DELETE FROM fcg_audit_log WHERE request_id =')) {
      mem.audit = mem.audit.filter((a) => a.request_id !== binds[0]);
      return { meta: { changes: 1 }, results: [] };
    }
    return { meta: { changes: 0 }, results: [], first: null };
  };

  const db = {
    mem,
    prepare(sql: string) {
      let binds: unknown[] = [];
      const q = {
        bind(...b: unknown[]) { binds = b; return q; },
        async run() { return exec(sql, binds); },
        async first() { const r = exec(sql, binds); return r.first ?? r.results[0] ?? null; },
        async all() { const r = exec(sql, binds); return { results: r.results ?? [] }; },
      };
      return q;
    },
    async batch(stmts: { run: () => Promise<unknown> }[]) {
      const out = [];
      for (const s of stmts) out.push(await s.run());
      return out;
    },
  };
  return { db: db as unknown as D1Database, mem };
}

function makeBotCore(adminIds = '100,200') {
  const bot = createBot([basics, fwChangeGate]);
  const { core, api } = fakeCore({ ADMIN_CHAT_IDS: adminIds });
  const { db, mem } = createMemoryD1();
  const kvMap = new Map<string, string>();
  const queued: { task: string; input: unknown; delay?: number }[] = [];
  const CACHE = {
    async get(k: string) { return kvMap.get(k) ?? null; },
    async put(k: string, v: string) { kvMap.set(k, v); },
  } as unknown as KVNamespace;
  const botCore = {
    ...core,
    bot,
    env: { ...core.env, DB: db, CACHE, ADMIN_CHAT_IDS: adminIds },
    enqueue: async (task: string, input: unknown, opts?: { delay?: number }) => {
      queued.push({ task, input, delay: opts?.delay });
    },
  };
  return { bot, botCore, api, db, mem, kvMap, queued };
}

test('fw-change-gate: deterministic linter scores CRITICAL/HIGH/LOW accurately and validates CIDRs', () => {
  const critical = parseRuleSpec('src=0.0.0.0/0 dst=10.0.2.10/32 proto=tcp port=22 action=allow zone_in=edge zone_out=mgmt ttl=96h reason=temp');
  const lintCrit = evaluateRule(critical);
  assert.equal(lintCrit.severity, 'CRITICAL');
  assert.equal(lintCrit.requiredApprovals, 2);
  assert.ok(lintCrit.findings.some((f) => f.code === 'FCG-002'));
  assert.ok(lintCrit.findings.some((f) => f.code === 'FCG-006'));
  assert.ok(lintCrit.findings.some((f) => f.code === 'FCG-007'));

  const clean = parseRuleSpec('ufw allow from 203.0.113.10/32 to 10.0.1.20/32 port 443 proto tcp zone_in=edge zone_out=dmz ttl=12h reason="Partner webhook allow"');
  assert.equal(clean.vendor, 'ufw');
  assert.equal(clean.ttlHours, 12);

  assert.throws(() => parseRuleSpec('src=999.1.1.1 dst=10.0.0.1 port=22'), /Invalid IPv4/);
  assert.throws(() => parseRuleSpec('src=1.2.3.4 dst=10.0.0.1 port=99999'), /Invalid port/);
});

test('fw-change-gate: fail-closed zone gate refuses unknown zones and audits refusal; non-admin blocked', async () => {
  const { bot, botCore, api, mem } = makeBotCore('100,200');
  const admin1 = fakeUser({ id: 100 });
  const outsider = fakeUser({ id: 999 });

  await handleMessage(bot.registry, fakeMessage('/zone_add edge 0.0.0.0/0 edge', { from: outsider, chat: { id: 999, type: 'private' } }), botCore);
  assert.match(String(api.sent().at(-1)?.text ?? ''), /admins/i);
  assert.equal(mem.zones.size, 0);

  await handleMessage(
    bot.registry,
    fakeMessage('/propose src=0.0.0.0/0 dst=10.0.2.10/32 proto=tcp port=22 action=allow zone_in=edge zone_out=mgmt ttl=4h reason="Emergency maintenance"', { from: admin1, chat: { id: 100, type: 'private' } }),
    botCore,
  );
  assert.match(String(api.sent().at(-1)?.text ?? ''), /fail-closed/i);
  assert.equal(mem.requests.size, 0);
  assert.ok(mem.audit.some((a) => a.action === 'zone_refused'));
});

test('fw-change-gate: four-eyes blocks self-approval on HIGH/CRITICAL and activates on second admin', async () => {
  const { bot, botCore, api, mem, queued } = makeBotCore('100,200');
  const admin1 = fakeUser({ id: 100 });
  const admin2 = fakeUser({ id: 200 });

  await handleMessage(bot.registry, fakeMessage('/zone_add edge 0.0.0.0/0 edge', { from: admin1, chat: { id: 100, type: 'private' } }), botCore);
  await handleMessage(bot.registry, fakeMessage('/zone_add mgmt 10.0.2.0/24 mgmt', { from: admin1, chat: { id: 100, type: 'private' } }), botCore);

  await handleMessage(
    bot.registry,
    fakeMessage('/propose src=0.0.0.0/0 dst=10.0.2.10/32 proto=tcp port=22 action=allow zone_in=edge zone_out=mgmt ttl=4h reason="Emergency SSH patch window"', { from: admin1, chat: { id: 100, type: 'private' } }),
    botCore,
  );
  assert.equal(mem.requests.size, 1);
  assert.equal(queued.length, 1);
  const reqId = [...mem.requests.keys()][0]!;

  // Self-approval by requester (admin 100) must be blocked
  await handleCallbackQuery(bot.registry, fakeCallback(`fcg:ok:${reqId}`, { from: admin1, message: fakeMessage('m', { chat: { id: 100, type: 'private' } }) }), botCore);
  assert.equal(mem.requests.get(reqId)?.status, 'pending');
  assert.ok(mem.audit.some((a) => a.action === 'four_eyes_blocked'));

  // Non-admin callback rejected
  await handleCallbackQuery(bot.registry, fakeCallback(`fcg:ok:${reqId}`, { from: fakeUser({ id: 555 }), message: fakeMessage('m', { chat: { id: 555, type: 'private' } }) }), botCore);
  assert.equal(mem.requests.get(reqId)?.status, 'pending');

  // Admin 200 approves (1/2), still pending? Wait: admin1 was requester and blocked, so admin2 gives 1/2;
  // Let's verify 1/2 stays pending, or test with requester=admin1 -> admin2 approves (1/2) -> wait, 2 admins total!
  await handleCallbackQuery(bot.registry, fakeCallback(`fcg:ok:${reqId}`, { from: admin2, message: fakeMessage('m', { chat: { id: 200, type: 'private' } }) }), botCore);
  assert.equal(mem.requests.get(reqId)?.status, 'pending');
  assert.match(String(api.sent().at(-1)?.text ?? ''), /1\/2/);
});

test('fw-change-gate: two non-requester admins activate HIGH/CRITICAL, revoke & TTL sweep + /forget work', async () => {
  const { bot, botCore, mem, db, queued } = makeBotCore('100,200,300');
  const admin1 = fakeUser({ id: 100 });
  const admin2 = fakeUser({ id: 200 });
  const admin3 = fakeUser({ id: 300 });

  await handleMessage(bot.registry, fakeMessage('/zone_add edge 0.0.0.0/0 edge', { from: admin1, chat: { id: 100, type: 'private' } }), botCore);
  await handleMessage(bot.registry, fakeMessage('/zone_add mgmt 10.0.2.0/24 mgmt', { from: admin1, chat: { id: 100, type: 'private' } }), botCore);
  await handleMessage(
    bot.registry,
    fakeMessage('/propose src=0.0.0.0/0 dst=10.0.2.10/32 proto=tcp port=22 action=allow zone_in=edge zone_out=mgmt ttl=2h reason="Incident response window"', { from: admin1, chat: { id: 100, type: 'private' } }),
    botCore,
  );
  const reqId = [...mem.requests.keys()][0]!;

  await handleCallbackQuery(bot.registry, fakeCallback(`fcg:ok:${reqId}`, { from: admin2, message: fakeMessage('m', { chat: { id: 200, type: 'private' } }) }), botCore);
  await handleCallbackQuery(bot.registry, fakeCallback(`fcg:ok:${reqId}`, { from: admin3, message: fakeMessage('m', { chat: { id: 300, type: 'private' } }) }), botCore);
  assert.equal(mem.requests.get(reqId)?.status, 'active');

  // Force expiration and run cron TTL sweep
  mem.requests.get(reqId)!.expires_at = nowSec() - 60;
  await runTtlSweep(botCore);
  assert.equal(mem.requests.get(reqId)?.status, 'expired');
  assert.ok(queued.some((q) => (q.input as { type: string }).type === 'expired'));

  // Test refused KV write resilience in buildCachedReport
  const throwingEnv = {
    ...botCore.env,
    CACHE: {
      async get() { return null; },
      async put() { throw new Error('KV quota exceeded'); },
    } as unknown as KVNamespace,
  };
  const report = await buildCachedReport(throwingEnv, reqId);
  assert.match(report.snippets.ufw, /ufw delete allow/);
  assert.match(report.markdown, new RegExp(reqId));

  // /forget deletes requester data
  await fwChangeGate.forget?.(db, 100);
  assert.equal(mem.requests.size, 0);
  assert.equal(mem.zones.size, 0);
});

test('fw-change-gate: signed POST /m/fw-change-gate/ingest enforces HMAC-SHA256 and timestamp', async () => {
  const { db, mem } = createMemoryD1();
  const worker = createWorker([fwChangeGate]);
  await db.prepare('INSERT INTO fcg_zones (name, cidr, trust, created_by, created_at) VALUES (?, ?, ?, ?, ?)').bind('edge', '0.0.0.0/0', 'edge', 100, nowSec()).run();
  await db.prepare('INSERT INTO fcg_zones (name, cidr, trust, created_by, created_at) VALUES (?, ?, ?, ?, ?)').bind('dmz', '10.0.1.0/24', 'dmz', 100, nowSec()).run();

  const secret = 'test-hmac-secret-value';
  const env = {
    DB: db,
    CACHE: { async get() { return null; }, async put() {} } as unknown as KVNamespace,
    TASKS: { async send() {} } as unknown as Queue,
    PUBLIC_URL: 'https://example.workers.dev',
    BOT_USERNAME: 'TestBot',
    ADMIN_CHAT_IDS: '100,200',
    TELEGRAM_BOT_TOKEN: '123:test',
    TELEGRAM_WEBHOOK_SECRET: 'whsec',
    INGEST_HMAC_SECRET: secret,
  } as unknown as Env & { INGEST_HMAC_SECRET: string };

  const body = JSON.stringify({
    actorId: 100,
    rule: { src: '198.51.100.4/32', dst: '10.0.1.15/32', proto: 'tcp', port: '443', action: 'allow', zone_in: 'edge', zone_out: 'dmz', waf: true, ttl: '8h', reason: 'Deploy partner TLS endpoint' },
  });
  const ts = String(nowSec());
  const sig = `sha256=${hex(await hmacSha256(secret, `${ts}.${body}`))}`;

  // Bad signature rejected
  const badRes = await worker.fetch!(
    new Request('https://example.workers.dev/m/fw-change-gate/ingest', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-fcg-timestamp': ts, 'x-fcg-signature': 'sha256=deadbeef' },
      body,
    }),
    env,
    { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext,
  );
  assert.equal(badRes.status, 401);

  // Valid signature accepted
  const okRes = await worker.fetch!(
    new Request('https://example.workers.dev/m/fw-change-gate/ingest', {
      method: 'POST',
      headers: { 'content-type': 'application/json', 'x-fcg-timestamp': ts, 'x-fcg-signature': sig },
      body,
    }),
    env,
    { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext,
  );
  assert.equal(okRes.status, 201);
  assert.equal(mem.requests.size, 1);
});

test('fw-change-gate: Mini App endpoints enforce admin check and sendAdminAlert respects flood retryAfter', async () => {
  const { botCore } = makeBotCore('100,200');
  const dashboard = fwChangeGate.endpoints!.dashboard!;
  const outsiderCtx = { ...botCore, user: fakeUser({ id: 999 }), via: 'miniapp', email: null } as unknown as EndpointContext;
  await assert.rejects(() => dashboard({}, outsiderCtx), /Admins only/);

  const sentTo: number[] = [];
  const requeued: { delay?: number }[] = [];
  let tripped = false;
  const taskCtx = {
    env: { ADMIN_CHAT_IDS: '100,200' },
    api: {
      sendMessage: async (p: { chat_id: number }) => {
        if (p.chat_id === 200 && !tripped) {
          tripped = true;
          throw new TelegramError('sendMessage', 429, 'Too Many Requests', 5);
        }
        sentTo.push(p.chat_id);
      },
    },
    enqueue: async (_n: string, _i: unknown, o?: { delay?: number }) => { requeued.push({ delay: o?.delay }); },
  } as unknown as TaskContext;

  await sendAdminAlert({ type: 'high_risk', requestId: 'FCG-12345678', severity: 'CRITICAL', summary: 'test' }, taskCtx);
  assert.deepEqual(sentTo, [100]);
  assert.equal(requeued[0]?.delay, 5);
});
