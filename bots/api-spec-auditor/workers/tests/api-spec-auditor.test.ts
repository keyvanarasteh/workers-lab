import { test } from 'node:test';
import assert from 'node:assert/strict';
import { basics, createBot, handleCallbackQuery, handleMessage, TelegramError, type EndpointContext, type TaskContext } from '@workers-lab/engine';
import { fakeCore, fakeMessage } from '../../../../workers-engine/tests/fixtures/telegram';
import {
  auditSpecText,
  diffSnapshots,
  fetchPassiveSpec,
  isHostInScope,
  normalizeScopePattern,
  renderMarkdownReport,
  validateInScopeUrl,
} from '../auditor';
import apiSpecAuditor, { runDriftWatchAndCleanup, sendDriftAlert } from '../module';

const SAMPLE_VULN_OPENAPI = JSON.stringify({
  openapi: '3.0.3',
  info: { title: 'Vulnerable Shop API', version: '2.0.0' },
  servers: [{ url: 'http://api.shop.example' }],
  components: {
    securitySchemes: {
      basicAuth: { type: 'http', scheme: 'basic' },
      queryKey: { type: 'apiKey', in: 'query', name: 'token' },
    },
  },
  paths: {
    '/v1/users': {
      get: {
        deprecated: true,
        responses: {
          '200': {
            content: {
              'application/json': {
                schema: {
                  type: 'array',
                  items: {
                    type: 'object',
                    properties: {
                      id: { type: 'integer' },
                      email: { type: 'string' },
                      passwordHash: { type: 'string' },
                      apiKey: { type: 'string' },
                    },
                  },
                },
              },
            },
          },
        },
      },
    },
    '/v2/users/{userId}': {
      patch: {
        parameters: [{ name: 'userId', in: 'path', schema: { type: 'integer' } }],
        requestBody: {
          content: {
            'application/json': {
              schema: {
                type: 'object',
                properties: {
                  name: { type: 'string' },
                  bio: { type: 'string' },
                  role: { type: 'string' },
                  isAdmin: { type: 'boolean' },
                },
              },
            },
          },
        },
        responses: { '200': { description: 'Updated' } },
      },
    },
    '/admin/export': {
      post: {
        responses: { '200': { description: 'Exported' } },
      },
    },
  },
});

const SAMPLE_GRAPHQL_SDL = `
type User {
  id: ID!
  email: String!
  passwordHash: String!
  refreshToken: String
}

input ProfileInput {
  displayName: String
  role: String
  isAdmin: Boolean
}

type Query {
  users: [User!]!
  oldList: [User!]! @deprecated
}

type Mutation {
  updateProfile(input: ProfileInput!): User
  deleteAllUsers: Boolean
}
`;

const SAMPLE_GRAPHQL_INTROSPECTION = JSON.stringify({
  data: {
    __schema: {
      queryType: { name: 'Query' },
      mutationType: { name: 'Mutation' },
      types: [
        {
          name: 'Query',
          fields: [
            {
              name: 'allAccounts',
              args: [],
              type: { kind: 'LIST', ofType: { kind: 'OBJECT', name: 'Account' } },
              isDeprecated: false,
            },
          ],
        },
        {
          name: 'Mutation',
          fields: [
            {
              name: 'grantAdmin',
              args: [],
              type: { kind: 'SCALAR', name: 'Boolean' },
              isDeprecated: false,
            },
          ],
        },
        {
          name: 'Account',
          fields: [
            { name: 'id' },
            { name: 'secret' },
          ],
        },
      ],
    },
  },
});

test('api-spec-auditor: scope guard fails closed on empty scope, out-of-scope hosts, and private/SSRF targets', async () => {
  assert.equal(isHostInScope('api.example.com', []), false);
  assert.equal(isHostInScope('api.example.com', ['other.example.com']), false);
  assert.equal(isHostInScope('api.example.com', ['api.example.com']), true);
  assert.equal(isHostInScope('v2.api.example.com', ['*.example.com']), true);

  // Empty scope -> fail-closed
  const emptyCheck = validateInScopeUrl('https://api.example.com/openapi.json', []);
  assert.equal(emptyCheck.ok, false);
  assert.match(emptyCheck.reason ?? '', /empty/i);

  // Out-of-scope host -> refused
  const outCheck = validateInScopeUrl('https://evil.example.org/openapi.json', ['api.example.com']);
  assert.equal(outCheck.ok, false);
  assert.match(outCheck.reason ?? '', /outside/i);

  // Private / loopback / internal SSRF targets -> blocked even before scope
  for (const bad of [
    'http://127.0.0.1/openapi.json',
    'http://169.254.169.254/latest/meta-data/',
    'http://10.0.0.5/api-docs',
    'https://localhost/spec.json',
    'https://internal.local/spec.json',
    'https://user:pass@api.example.com/openapi.json',
  ]) {
    const res = validateInScopeUrl(bad, ['api.example.com']);
    assert.equal(res.ok, false, `expected refusal for ${bad}`);
  }

  // normalizeScopePattern rejects private/local/invalid patterns
  assert.equal(normalizeScopePattern('API.Example.com'), 'api.example.com');
  assert.equal(normalizeScopePattern('*.example.com'), '*.example.com');
  assert.throws(() => normalizeScopePattern('localhost'));
  assert.throws(() => normalizeScopePattern('127.0.0.1'));
  assert.throws(() => normalizeScopePattern('https://api.example.com'));

  // fetchPassiveSpec makes ZERO network calls when scope is empty
  let fetchCalled = false;
  await assert.rejects(
    () =>
      fetchPassiveSpec('https://api.example.com/openapi.json', [], (async () => {
        fetchCalled = true;
        return new Response('{}');
      }) as typeof fetch),
    /empty/i,
  );
  assert.equal(fetchCalled, false);

  // fetchPassiveSpec refuses HTTP 302 redirects (manual redirect policy)
  await assert.rejects(
    () =>
      fetchPassiveSpec('https://api.example.com/openapi.json', ['api.example.com'], (async () =>
        new Response(null, { status: 302, headers: { location: 'http://127.0.0.1/' } })) as typeof fetch),
    /redirect/i,
  );
});

test('api-spec-auditor: OpenAPI 3.x audit detects OWASP API Top 10 findings accurately', async () => {
  const res = await auditSpecText(SAMPLE_VULN_OPENAPI);
  assert.equal(res.specKind, 'openapi');
  assert.equal(res.summary.endpoints.length, 3);
  const rules = new Set(res.findings.map((f) => f.ruleId));

  assert.ok(rules.has('API1-BOLA-PARAM'), 'expected API1 BOLA');
  assert.ok(rules.has('API2-NO-AUTH'), 'expected API2 missing auth');
  assert.ok(rules.has('API2-WEAK-AUTH'), 'expected API2 weak auth (basic + query apiKey)');
  assert.ok(rules.has('API3-MASS-ASSIGN'), 'expected API3 mass assignment');
  assert.ok(rules.has('API3-EXCESSIVE-DATA'), 'expected API3 excessive data exposure');
  assert.ok(rules.has('API4-NO-PAGINATION'), 'expected API4 missing pagination');
  assert.ok(rules.has('API4-UNBOUNDED-INPUT'), 'expected API4 unbounded inputs');
  assert.ok(rules.has('API5-ADMIN-BFLA'), 'expected API5 admin BFLA');
  assert.ok(rules.has('API8-INSECURE-SERVER'), 'expected API8 plaintext HTTP server');
  assert.ok(rules.has('API9-DEPRECATED-ACTIVE'), 'expected API9 deprecated endpoint');
  assert.ok(rules.has('API9-LEGACY-VERSION'), 'expected API9 multiple versions');
  assert.ok(res.summary.counts.critical >= 2);

  const md = renderMarkdownReport(
    'shop-api',
    res.specHash,
    res.summary,
    res.findings.map((f) => ({ ...f, status: 'open' })),
  );
  assert.match(md, /Passive API Security Audit Report — shop-api/);
  assert.match(md, /API5-ADMIN-BFLA/);
});

test('api-spec-auditor: GraphQL SDL and Introspection passive audit work cleanly', async () => {
  const sdlRes = await auditSpecText(SAMPLE_GRAPHQL_SDL);
  assert.equal(sdlRes.specKind, 'graphql-sdl');
  const sdlRules = new Set(sdlRes.findings.map((f) => f.ruleId));
  assert.ok(sdlRules.has('API5-ADMIN-BFLA'));
  assert.ok(sdlRules.has('API2-NO-AUTH'));
  assert.ok(sdlRules.has('API3-MASS-ASSIGN'));
  assert.ok(sdlRules.has('API3-EXCESSIVE-DATA'));
  assert.ok(sdlRules.has('API4-NO-PAGINATION'));
  assert.ok(sdlRules.has('API9-DEPRECATED-ACTIVE'));

  const introRes = await auditSpecText(SAMPLE_GRAPHQL_INTROSPECTION);
  assert.equal(introRes.specKind, 'graphql-introspection');
  const introRules = new Set(introRes.findings.map((f) => f.ruleId));
  assert.ok(introRules.has('API8-GQL-INTROSPECTION'));
  assert.ok(introRules.has('API5-ADMIN-BFLA'));
  assert.ok(introRules.has('API3-EXCESSIVE-DATA'));
  assert.ok(introRules.has('API4-NO-PAGINATION'));
});

test('api-spec-auditor: diffSnapshots surfaces newly added unauthenticated routes, auth regressions, and new sensitive fields', async () => {
  const v1 = await auditSpecText(
    JSON.stringify({
      openapi: '3.0.3',
      info: { title: 'Billing', version: '1.0' },
      security: [{ bearer: [] }],
      paths: {
        '/orders': {
          get: {
            parameters: [{ name: 'limit', in: 'query', schema: { type: 'integer' } }],
            responses: { '200': { description: 'ok' } },
          },
        },
      },
    }),
  );

  const v2 = await auditSpecText(
    JSON.stringify({
      openapi: '3.0.3',
      info: { title: 'Billing', version: '2.0' },
      security: [{ bearer: [] }],
      paths: {
        '/orders': {
          get: {
            security: [],
            responses: {
              '200': {
                content: {
                  'application/json': {
                    schema: { type: 'object', properties: { refreshToken: { type: 'string' } } },
                  },
                },
              },
            },
          },
        },
        '/admin/debug': {
          post: { security: [], responses: { '200': { description: 'ok' } } },
        },
      },
    }),
  );

  const diff = diffSnapshots(v1.summary, v2.summary);
  assert.equal(diff.hasCriticalDrift, true);
  assert.deepEqual(diff.addedUnauthenticated, ['POST /admin/debug']);
  assert.deepEqual(diff.removedAuth, ['GET /orders']);
  assert.deepEqual(diff.newSensitiveFields, [{ endpoint: 'GET /orders', fields: ['refreshToken'] }]);
});

test('api-spec-auditor: /roe is public, admin commands and callbacks refuse non-admins, and /forget wipes all 5 tables', async () => {
  const bot = createBot([basics, apiSpecAuditor]);
  const { core, api, db } = fakeCore();
  const botCore = {
    ...core,
    bot,
    env: { ...core.env, ADMIN_CHAT_IDS: '999' },
  };

  const guest = { from: { id: 100, is_bot: false, first_name: 'Guest' }, chat: { id: 100, type: 'private' as const } };
  // Non-admin user (id 100) can read /roe, but is blocked from /scope_add, /audit, /findings
  await handleMessage(bot.registry, fakeMessage('/roe', guest), botCore);
  await handleMessage(bot.registry, fakeMessage('/scope_add api.example.com', guest), botCore);
  await handleMessage(bot.registry, fakeMessage('/findings', guest), botCore);

  const texts = api.sent().map((m) => String(m.text));
  assert.match(texts[0] ?? '', /Rules of Engagement|Angajman Kuralları/i);
  assert.match(texts[1] ?? '', /admins/i);
  assert.match(texts[2] ?? '', /admins/i);
  assert.equal(db.statements.some((s) => /INSERT INTO asa_scopes/.test(s.sql)), false);

  // Non-admin callback is rejected
  await handleCallbackQuery(
    bot.registry,
    { id: 'cb1', from: { id: 100, is_bot: false, first_name: 'Guest' }, data: 'asa:del:1', message: fakeMessage('/findings', guest) },
    botCore,
  );
  assert.equal(db.statements.some((s) => /DELETE FROM asa_findings/.test(s.sql)), false);

  // Non-admin Mini App endpoint call returns 403
  const ep = apiSpecAuditor.endpoints!.asaDashboard!;
  await assert.rejects(
    () =>
      ep({}, {
        ...botCore,
        user: { id: 100, is_bot: false, first_name: 'Guest' },
        via: 'miniapp',
        email: null,
      } as unknown as EndpointContext),
    /Admins only/i,
  );

  // /forget deletes rows from all 5 tables for that user
  const deletedSql: string[] = [];
  const batchDb = {
    prepare(sql: string) {
      return {
        bind(...args: unknown[]) {
          return { sql, args };
        },
      };
    },
    async batch(stmts: Array<{ sql: string; args: unknown[] }>) {
      for (const s of stmts) {
        assert.equal(s.args[0], 999);
        deletedSql.push(s.sql);
      }
      return [];
    },
  };
  await apiSpecAuditor.forget?.(batchDb as unknown as D1Database, 999);
  for (const tbl of ['asa_scopes', 'asa_specs', 'asa_snapshots', 'asa_findings', 'asa_audit_log']) {
    assert.ok(deletedSql.some((sql) => sql.includes(`DELETE FROM ${tbl}`)), `expected ${tbl} wipe`);
  }
});

test('api-spec-auditor: /spec_add refuses empty scope for admin and records scope_refused in audit log', async () => {
  const bot = createBot([basics, apiSpecAuditor]);
  const { core, api, db } = fakeCore();
  const botCore = {
    ...core,
    bot,
    env: { ...core.env, ADMIN_CHAT_IDS: '42' },
  };

  const adminMsg = { from: { id: 42, is_bot: false, first_name: 'Admin' }, chat: { id: 42, type: 'private' as const } };
  await handleMessage(bot.registry, fakeMessage('/spec_add shop https://api.shop.example/openapi.json', adminMsg), botCore);
  const reply = String(api.sent()[0]?.text ?? '');
  assert.match(reply, /fail-closed|empty/i);
  assert.ok(db.statements.some((s) => /INSERT INTO asa_audit_log/.test(s.sql) && s.binds.includes('scope_refused')));
  assert.equal(db.statements.some((s) => /INSERT INTO asa_specs/.test(s.sql)), false);
});

test('api-spec-auditor: sendDriftAlert handles Telegram 429 flood-control retry cleanly', async () => {
  const sentTo: number[] = [];
  const queued: Array<{ input: Record<string, unknown>; delay?: number }> = [];
  let throttled = false;

  const taskCtx = {
    env: { ADMIN_CHAT_IDS: '10,20,30' },
    api: {
      sendMessage: async (p: { chat_id: number }) => {
        if (p.chat_id === 20 && !throttled) {
          throttled = true;
          throw new TelegramError('sendMessage', 429, 'Too Many Requests', 9);
        }
        sentTo.push(p.chat_id);
      },
    },
    enqueue: async (_name: string, input: Record<string, unknown>, opts?: { delay?: number }) => {
      queued.push({ input, delay: opts?.delay });
    },
  } as unknown as TaskContext;

  await sendDriftAlert(
    {
      ownerId: 10,
      specName: 'billing',
      specHash: 'abcdef1234567890',
      critical: 2,
      high: 1,
      addedUnauthenticated: ['POST /admin/reset'],
      removedAuth: [],
    },
    taskCtx,
  );
  assert.equal(queued.length, 1);
  assert.equal(queued[0]!.delay, 9);
  assert.equal(queued[0]!.input.cursor, 1);

  await sendDriftAlert(queued[0]!.input, taskCtx);
  assert.deepEqual(sentTo, [10, 20, 30]);
});

test('api-spec-auditor: cron drift watcher refuses specs whose host was removed from scope and runs retention cleanup', async () => {
  const auditOutcomes: string[] = [];
  const { core } = fakeCore();
  const fakeDb = {
    prepare(sql: string) {
      return {
        bind(...args: unknown[]) {
          return {
            async run() {
              if (sql.includes('INSERT INTO asa_audit_log')) auditOutcomes.push(String(args[4]));
              return { meta: { changes: sql.startsWith('DELETE') ? 1 : 0 } };
            },
            async all() {
              if (sql.includes('FROM asa_scopes')) return { results: [] }; // empty scope -> fail-closed
              return { results: [] };
            },
            async first() {
              return null;
            },
          };
        },
        async all() {
          if (sql.includes('FROM asa_specs')) {
            return {
              results: [
                {
                  owner_id: 42,
                  name: 'shop',
                  source_url: 'https://api.shop.example/openapi.json',
                  spec_kind: 'openapi',
                  last_hash: 'oldhash',
                  last_run_at: 0,
                },
              ],
            };
          }
          return { results: [] };
        },
      };
    },
  };

  let fetched = false;
  const stats = await runDriftWatchAndCleanup(
    { ...core, env: { ...core.env, DB: fakeDb as unknown as D1Database } },
    (async () => {
      fetched = true;
      return new Response('{}');
    }) as typeof fetch,
  );

  assert.equal(fetched, false);
  assert.equal(stats.checked, 0);
  assert.equal(stats.skipped, 1);
  assert.equal(stats.purged, 3);
  assert.deepEqual(auditOutcomes, ['scope_refused']);
});
