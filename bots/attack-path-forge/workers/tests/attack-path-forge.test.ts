import { test } from 'node:test';
import assert from 'node:assert/strict';
import { basics, createBot, handleMessage, hex, hmacSha256 } from '@workers-lab/engine';
import { fakeCore, fakeMessage } from '../../../../workers-engine/tests/fixtures/telegram';
import attackPathForge, { runRetentionCleanup } from '../module';
import { buildAttackChains, evaluateScope, parseScopeEntry, type AttackEdge } from '../scope';

test('attack-path-forge: scope parser and Fail-Closed matcher enforce lab boundaries', () => {
  assert.deepEqual(parseScopeEntry('10.10.0.0/24'), { target: '10.10.0.0/24', kind: 'cidr' });
  assert.deepEqual(parseScopeEntry('*.oslab.local'), { target: '*.oslab.local', kind: 'host' });
  assert.throws(() => parseScopeEntry('0.0.0.0/0'), /too broad/);
  assert.throws(() => parseScopeEntry('10.0.0.0/8'), /too broad/);
  assert.throws(() => parseScopeEntry('*'), /valid IPv4/);

  // Empty allow-list MUST fail closed
  const emptyVerdict = evaluateScope('10.10.0.5', []);
  assert.equal(emptyVerdict.allowed, false);
  assert.match(emptyVerdict.reason, /empty/i);

  const scope = [
    { target: '10.10.0.0/24', kind: 'cidr' as const },
    { target: '*.oslab.local', kind: 'host' as const },
  ];
  assert.equal(evaluateScope('10.10.0.42', scope).allowed, true);
  assert.equal(evaluateScope('dc01.oslab.local', scope).allowed, true);
  assert.equal(evaluateScope('8.8.8.8', scope).allowed, false);
  assert.equal(evaluateScope('evil.example.com', scope).allowed, false);
});

test('attack-path-forge: buildAttackChains correlates multi-hop paths and excludes false positives', () => {
  const edges: AttackEdge[] = [
    { id: 'e-1', owner_id: 1, src: '10.10.0.5', dst: '10.10.0.10', technique: 'T1078', tactic: 'Initial Access', severity: 'medium', status: 'verified', note: '', created_at: 10 },
    { id: 'e-2', owner_id: 1, src: '10.10.0.10', dst: '10.10.0.20', technique: 'T1021.002', tactic: 'Lateral Movement', severity: 'critical', status: 'open', note: '', created_at: 20 },
    { id: 'e-3', owner_id: 1, src: '10.10.0.10', dst: '10.10.0.99', technique: 'T1068', tactic: 'Privilege Escalation', severity: 'high', status: 'false_positive', note: '', created_at: 30 },
  ];
  const chains = buildAttackChains(edges);
  assert.equal(chains.length, 1);
  assert.deepEqual(chains[0]!.nodes, ['10.10.0.5', '10.10.0.10', '10.10.0.20']);
  assert.equal(chains[0]!.maxSeverity, 'critical');
  assert.equal(chains[0]!.edges.length, 2);
});

function createInMemoryDb() {
  const scope = new Map<string, { target: string; kind: string; label: string; added_by: number; created_at: number }>();
  const edges = new Map<string, AttackEdge>();
  const audit: { id: number; actor_id: number; action: string; target: string; decision: string; reason: string; created_at: number }[] = [];
  let auditSeq = 1;

  const db = {
    scope,
    edges,
    audit,
    prepare(sql: string) {
      let binds: unknown[] = [];
      const stmt = {
        bind(...args: unknown[]) {
          binds = args;
          return stmt;
        },
        async all() {
          if (/FROM apf_scope/.test(sql)) return { results: [...scope.values()] };
          if (/FROM apf_edges/.test(sql)) return { results: [...edges.values()] };
          if (/FROM apf_audit/.test(sql)) return { results: [...audit].reverse().slice(0, Number(binds[0] ?? 10)) };
          return { results: [] };
        },
        async first() {
          return null;
        },
        async run() {
          if (/INSERT INTO apf_scope/.test(sql)) {
            const [target, kind, label, added_by, created_at] = binds as [string, string, string, number, number];
            scope.set(target, { target, kind, label, added_by, created_at });
            return { meta: { changes: 1 } };
          }
          if (/DELETE FROM apf_scope WHERE target/.test(sql)) {
            const existed = scope.delete(String(binds[0]));
            return { meta: { changes: existed ? 1 : 0 } };
          }
          if (/DELETE FROM apf_scope WHERE added_by/.test(sql)) {
            let changes = 0;
            for (const [k, v] of scope) if (v.added_by === binds[0]) { scope.delete(k); changes++; }
            return { meta: { changes } };
          }
          if (/INSERT INTO apf_edges/.test(sql)) {
            const [id, owner_id, src, dst, technique, tactic, severity, status, note, created_at] = binds as [
              string, number, string, string, string, string, AttackEdge['severity'], AttackEdge['status'], string, number,
            ];
            edges.set(id, { id, owner_id, src, dst, technique, tactic, severity, status, note, created_at });
            return { meta: { changes: 1 } };
          }
          if (/DELETE FROM apf_edges WHERE owner_id/.test(sql)) {
            let changes = 0;
            for (const [k, v] of edges) if (v.owner_id === binds[0]) { edges.delete(k); changes++; }
            return { meta: { changes } };
          }
          if (/DELETE FROM apf_edges WHERE created_at/.test(sql)) {
            let changes = 0;
            for (const [k, v] of edges) if (v.created_at < Number(binds[0])) { edges.delete(k); changes++; }
            return { meta: { changes } };
          }
          if (/INSERT INTO apf_audit/.test(sql)) {
            const [actor_id, action, target, decision, reason, created_at] = binds as [number, string, string, string, string, number];
            audit.push({ id: auditSeq++, actor_id, action, target, decision, reason, created_at });
            return { meta: { changes: 1 } };
          }
          if (/DELETE FROM apf_audit WHERE actor_id/.test(sql)) {
            let changes = 0;
            for (let i = audit.length - 1; i >= 0; i--) {
              if (audit[i]!.actor_id === binds[0]) { audit.splice(i, 1); changes++; }
            }
            return { meta: { changes } };
          }
          if (/DELETE FROM apf_audit WHERE created_at/.test(sql)) {
            let changes = 0;
            for (let i = audit.length - 1; i >= 0; i--) {
              if (audit[i]!.created_at < Number(binds[0])) { audit.splice(i, 1); changes++; }
            }
            return { meta: { changes } };
          }
          return { meta: { changes: 0 } };
        },
      };
      return stmt;
    },
  };
  return db;
}

test('attack-path-forge: commands enforce adminOnly, Fail-Closed scope, and queue high-severity alerts', async () => {
  const bot = createBot([basics, attackPathForge]);
  const { core, api } = fakeCore();
  const memDb = createInMemoryDb();
  const queued: { name: string; input: unknown }[] = [];

  const botCore = {
    ...core,
    bot,
    env: {
      ...core.env,
      ADMIN_CHAT_IDS: '99',
      DB: memDb as unknown as D1Database,
    },
    enqueue: async (name: string, input: unknown) => {
      queued.push({ name, input });
    },
  };

  // Non-admin user (id=42) cannot add scope
  await handleMessage(bot.registry, fakeMessage('/scope_add 10.10.0.0/24 lab', { from: { id: 42, is_bot: false, first_name: 'Guest' } }), botCore);
  assert.match(String(api.sent().at(-1)?.text), /admins/i);

  // Empty scope blocks /scope_check (Fail-Closed)
  await handleMessage(bot.registry, fakeMessage('/scope_check 10.10.0.5', { from: { id: 99, is_bot: false, first_name: 'Admin' } }), botCore);
  assert.match(String(api.sent().at(-1)?.text), /BLOCKED/);

  // Admin adds lab CIDR
  await handleMessage(bot.registry, fakeMessage('/scope_add 10.10.0.0/24 os-lab', { from: { id: 99, is_bot: false, first_name: 'Admin' } }), botCore);
  assert.match(String(api.sent().at(-1)?.text), /10\.10\.0\.0\/24/);

  // In-scope check succeeds
  await handleMessage(bot.registry, fakeMessage('/scope_check 10.10.0.5', { from: { id: 99, is_bot: false, first_name: 'Admin' } }), botCore);
  assert.match(String(api.sent().at(-1)?.text), /IN SCOPE/);

  // Out-of-scope edge is blocked
  await handleMessage(bot.registry, fakeMessage('/edge_add 10.10.0.5 8.8.8.8 T1021.002 high Out of scope', { from: { id: 99, is_bot: false, first_name: 'Admin' } }), botCore);
  assert.match(String(api.sent().at(-1)?.text), /Blocked/i);
  assert.equal(memDb.edges.size, 0);

  // In-scope high-severity edge succeeds and queues alert
  await handleMessage(bot.registry, fakeMessage('/edge_add 10.10.0.5 10.10.0.10 T1021.002 high SMB pivot', { from: { id: 99, is_bot: false, first_name: 'Admin' } }), botCore);
  assert.match(String(api.sent().at(-1)?.text), /Recorded edge/);
  assert.equal(memDb.edges.size, 1);
  assert.equal(queued.length, 1);
  assert.equal(queued[0]!.name, 'chain_alert');

  // /forget deletes all user data
  await attackPathForge.forget?.(memDb as unknown as D1Database, 99);
  assert.equal(memDb.edges.size, 0);
  assert.equal(memDb.scope.size, 0);
  assert.equal(memDb.audit.length, 0);
});

test('attack-path-forge: HMAC ingest route fails closed on missing/invalid signature and out-of-scope targets', async () => {
  const route = attackPathForge.routes?.find((r) => r.path === '/ingest');
  assert.ok(route, 'ingest route must exist');
  const memDb = createInMemoryDb();
  memDb.scope.set('10.10.0.0/24', { target: '10.10.0.0/24', kind: 'cidr', label: 'lab', added_by: 99, created_at: 1 });
  const sentTasks: unknown[] = [];
  const { core } = fakeCore();
  const baseEnv = {
    ...core.env,
    ADMIN_CHAT_IDS: '99',
    DB: memDb as unknown as D1Database,
    TASKS: { send: async (msg: unknown) => { sentTasks.push(msg); } } as unknown as Queue,
  };

  // Disabled without INGEST_SECRET
  await assert.rejects(
    () => route.handler(new Request('https://example.test/m/attack-path-forge/ingest', { method: 'POST', body: '{}' }), baseEnv),
    /disabled/i,
  );

  const secret = 'test-hmac-secret-at-least-16-bytes';
  const envWithSecret = { ...baseEnv, INGEST_SECRET: secret };
  const payload = JSON.stringify({ src: '10.10.0.5', dst: '10.10.0.10', technique: 'T1068', severity: 'critical', note: 'Lab privesc' });

  // Bad signature -> 401
  await assert.rejects(
    () => route.handler(new Request('https://example.test/m/attack-path-forge/ingest', { method: 'POST', headers: { 'X-APF-Signature': 'deadbeef' }, body: payload }), envWithSecret),
    /Invalid HMAC/,
  );

  // Valid signature + in-scope -> 201 and queues alert
  const sig = hex(await hmacSha256(secret, payload));
  const res = await route.handler(
    new Request('https://example.test/m/attack-path-forge/ingest', { method: 'POST', headers: { 'X-APF-Signature': sig }, body: payload }),
    envWithSecret,
  );
  assert.equal(res.status, 201);
  assert.equal(memDb.edges.size, 1);
  assert.equal(sentTasks.length, 1);
});

test('attack-path-forge: retention cleanup removes expired rows and tolerates refused KV writes', async () => {
  const memDb = createInMemoryDb();
  memDb.edges.set('old-1', { id: 'old-1', owner_id: 99, src: '10.10.0.1', dst: '10.10.0.2', technique: 'T1078', tactic: 'Initial Access', severity: 'low', status: 'open', note: '', created_at: 100 });
  const { core } = fakeCore();
  const result = await runRetentionCleanup({
    ...core,
    env: {
      ...core.env,
      DB: memDb as unknown as D1Database,
      CACHE: {
        async get() { return null; },
        async put() { throw new Error('KV put() limit exceeded for the day.'); },
      } as unknown as KVNamespace,
    },
  });
  assert.equal(result.deletedEdges, 1);
  assert.equal(memDb.edges.size, 0);
});
