import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { db, kv, onFetch, queued, reset, sent } from '../../../../workers-engine-tgcloud/testing/register.mjs';

const { sha256Hex } = await import('../tgcloud/lib/sha256.js');
const { auditSpecText, validateInScopeUrl } = await import('../tgcloud/lib/auditor.js');
const { bot } = await import('../tgcloud/lib/config.js');
const { asaAuditLogs, asaFindings, asaScopes, asaSnapshots, asaSpecs } = await import('../tgcloud/schema.js');
const { default: epDashboard } = await import('../tgcloud/endpoints/dashboard.js');
const { default: epAudit } = await import('../tgcloud/endpoints/audit.js');
const { default: epScope } = await import('../tgcloud/endpoints/scope.js');
const { default: epTriage } = await import('../tgcloud/endpoints/triage.js');
const { default: epReport } = await import('../tgcloud/endpoints/report.js');
const { default: driftCheck } = await import('../tgcloud/tasks/driftCheck.js');
const { default: alertTask } = await import('../tgcloud/tasks/alert.js');
const { default: cleanupTask } = await import('../tgcloud/tasks/cleanup.js');

beforeEach(reset);

const msg = (text, id = 42) => ({ text, from: { id }, chat: { id, type: 'private' } });
const cb = (data, id = 42) => ({ id: 'q1', data, from: { id }, message: { chat: { id, type: 'private' } } });

const SPEC_V1 = {
  openapi: '3.0.3',
  info: { title: 'Shop API', version: '1.0' },
  security: [{ bearer: [] }],
  paths: {
    '/v1/orders': {
      get: {
        parameters: [{ name: 'limit', in: 'query', schema: { type: 'integer' } }],
        responses: { '200': { description: 'OK' } },
      },
    },
  },
};

const SPEC_V2 = {
  openapi: '3.0.3',
  info: { title: 'Shop API', version: '2.0' },
  servers: [{ url: 'http://api.shop.example' }],
  security: [{ bearer: [] }],
  paths: {
    '/v1/orders': {
      get: {
        security: [],
        responses: {
          '200': {
            content: {
              'application/json': {
                schema: { type: 'array', items: { type: 'object', properties: { passwordHash: { type: 'string' } } } },
              },
            },
          },
        },
      },
    },
    '/admin/debug': {
      post: { security: [], responses: { '200': { description: 'Debug' } } },
    },
  },
};

test('tgcloud: pure-JS SHA-256 matches FIPS 180-4 vectors', () => {
  assert.equal(sha256Hex(''), 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855');
  assert.equal(sha256Hex('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('tgcloud: fail-closed scope guard blocks empty scope, out-of-scope hosts, and SSRF targets', () => {
  assert.equal(validateInScopeUrl('https://api.shop.example/openapi.json', []).ok, false);
  assert.equal(validateInScopeUrl('https://evil.example/openapi.json', ['api.shop.example']).ok, false);
  assert.equal(validateInScopeUrl('http://127.0.0.1/openapi.json', ['api.shop.example']).ok, false);
  assert.equal(validateInScopeUrl('http://169.254.169.254/latest', ['api.shop.example']).ok, false);
  assert.equal(validateInScopeUrl('https://internal.local/spec.json', ['internal.local']).ok, false);
  assert.equal(validateInScopeUrl('https://api.shop.example/openapi.json', ['*.shop.example']).ok, true);
});

test('tgcloud: /roe is public; commands and Mini App endpoints reject non-admins', async () => {
  await bot.message(msg('/roe', 100));
  assert.match(sent()[0].text, /Rules of Engagement/i);

  await bot.message(msg('/scope_add api.shop.example', 100));
  assert.equal(sent()[1].text, 'Admins only.');
  assert.equal(await db.$count(asaScopes), 0);

  await assert.rejects(() => epDashboard({}, { initData: { user: { id: 100 } } }), /Admins only/i);
  await assert.rejects(() => epScope({ action: 'add', pattern: 'api.shop.example' }, { initData: { user: { id: 100 } } }), /Admins only/i);
  await assert.rejects(() => epAudit({ name: 'demo', specText: JSON.stringify(SPEC_V1) }, { initData: { user: { id: 100 } } }), /Admins only/i);
});

test('tgcloud: end-to-end scope, passive audit, drift check, alert queue, triage, report, and /forget full wipe', async () => {
  await kv.set('admin:ids', [42]);

  // Empty scope -> /spec_add fails closed and writes scope_refused audit log
  await bot.message(msg('/spec_add shop https://api.shop.example/openapi.json', 42));
  assert.match(sent().at(-1).text, /fail-closed|empty/i);
  assert.equal(await db.$count(asaSpecs), 0);
  assert.equal(await db.$count(asaAuditLogs), 1);

  // Add scope and register spec
  await bot.message(msg('/scope_add *.shop.example engagement-1', 42));
  await bot.message(msg('/spec_add shop https://api.shop.example/openapi.json', 42));
  assert.equal(await db.$count(asaScopes), 1);
  assert.equal(await db.$count(asaSpecs), 1);

  // First passive fetch (V1 clean) -> no alert queued
  let currentSpec = SPEC_V1;
  onFetch(() => currentSpec);
  await bot.message(msg('/audit shop', 42));
  assert.equal(await db.$count(asaSnapshots), 1);
  assert.equal(queued.length, 0);

  // Second fetch via scheduled driftCheck (V2 vulnerable) -> drift detected + alert queued
  currentSpec = SPEC_V2;
  const driftRes = await driftCheck();
  assert.equal(driftRes.checked, 1);
  assert.equal(await db.$count(asaSnapshots), 2);
  assert.ok((await db.$count(asaFindings)) >= 4);
  assert.equal(queued.length, 1);
  assert.equal(queued[0].name, 'alert');

  // Execute queued alert task -> admin receives escaped HTML alert
  const beforeSent = sent().length;
  await alertTask(queued[0].input);
  assert.equal(sent().length, beforeSent + 1);
  assert.match(sent().at(-1).text, /API Spec Auditor Alert — shop/);
  assert.match(sent().at(-1).text, /POST \/admin\/debug/);

  // /diff and /report work via bot and Mini App endpoints
  await bot.message(msg('/diff shop', 42));
  assert.match(sent().at(-1).text, /POST \/admin\/debug/);

  const rep = await epReport({ name: 'shop' }, { initData: { user: { id: 42 } } });
  assert.match(rep.markdown, /Passive API Security Audit Report — shop/);

  // Triage via Mini App endpoint
  const dash = await epDashboard({}, { initData: { user: { id: 42 } } });
  assert.ok(dash.findings.length >= 4);
  const firstId = dash.findings[0].id;
  await epTriage({ id: firstId, status: 'confirmed' }, { initData: { user: { id: 42 } } });
  const afterTriage = await epDashboard({}, { initData: { user: { id: 42 } } });
  assert.equal(afterTriage.findings.find((f) => f.id === firstId).status, 'confirmed');

  // Remove scope -> subsequent driftCheck fails closed and skips
  await bot.message(msg('/scope_del *.shop.example', 42));
  const blocked = await driftCheck();
  assert.equal(blocked.checked, 0);
  assert.equal(blocked.skipped, 1);

  // /forget confirmation deletes ALL 5 tables for user 42
  await bot.callbackQuery(cb('forget:confirm', 42));
  assert.equal(await db.$count(asaScopes), 0);
  assert.equal(await db.$count(asaSpecs), 0);
  assert.equal(await db.$count(asaSnapshots), 0);
  assert.equal(await db.$count(asaFindings), 0);
  assert.equal(await db.$count(asaAuditLogs), 0);
});

test('tgcloud: GraphQL SDL audit + scheduled 30-day retention cleanup', async () => {
  const res = auditSpecText(`
    type User { id: ID! passwordHash: String! }
    input UserIn { role: String }
    type Query { allUsers: [User!]! }
    type Mutation { deleteAll: Boolean }
  `);
  assert.equal(res.specKind, 'graphql-sdl');
  const rules = new Set(res.findings.map((f) => f.ruleId));
  assert.ok(rules.has('API5-ADMIN-BFLA'));
  assert.ok(rules.has('API3-MASS-ASSIGN'));
  assert.ok(rules.has('API3-EXCESSIVE-DATA'));
  assert.ok(rules.has('API4-NO-PAGINATION'));

  // Insert expired finding (60 days old) and verify cleanup purges it
  const oldTs = Math.floor(Date.now() / 1000) - 60 * 86_400;
  await db.insert(asaFindings).values({
    id: '42:old:1',
    ownerId: 42,
    specName: 'old',
    ruleId: 'API2-NO-AUTH',
    owasp: 'API2:2023',
    severity: 'high',
    endpoint: 'GET /old',
    title: 'Old',
    detail: 'Old',
    remediation: 'Fix',
    status: 'open',
    fingerprint: 'old',
    createdAt: oldTs,
    updatedAt: oldTs,
  }).run();
  assert.equal(await db.$count(asaFindings), 1);
  await cleanupTask();
  assert.equal(await db.$count(asaFindings), 0);
});
