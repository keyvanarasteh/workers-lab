import { test } from 'node:test';
import assert from 'node:assert/strict';
import { basics, createBot, handleMessage, type Env, type TaskContext } from '@workers-lab/engine';
import { fakeCore, fakeMessage } from '../../../../workers-engine/tests/fixtures/telegram';
import oobModule, { handleOobCallback, sendOobAlert } from '../module';
import { isTargetInScope, normalizeScopeEntry, sanitizeForensicHeaders } from '../scope';

test('oob-canary-catcher: scope matcher is fail-closed and supports domains, IPs, and CIDRs', () => {
  assert.equal(isTargetInScope('lab.example', []), false);
  assert.equal(isTargetInScope('app.lab.example', ['lab.example']), true);
  assert.equal(isTargetInScope('evil-lab.example', ['lab.example']), false);
  assert.equal(isTargetInScope('10.10.5.20', ['10.10.0.0/16']), true);
  assert.equal(isTargetInScope('10.10.1.0/24', ['10.10.0.0/16']), true);
  assert.equal(isTargetInScope('10.11.0.1', ['10.10.0.0/16']), false);
  assert.equal(normalizeScopeEntry('HTTPS://Sub.Lab.Example:8443/path').target, 'sub.lab.example');
  assert.throws(() => normalizeScopeEntry('not a valid target!'));
});

test('oob-canary-catcher: sanitizeForensicHeaders strips Authorization and Cookie headers', () => {
  const h = new Headers({
    'User-Agent': 'LabCurl/1.0',
    Authorization: 'DemoAuth placeholder',
    Cookie: 'session=placeholder',
    'CF-IPCountry': 'TR',
  });
  const out = sanitizeForensicHeaders(h);
  assert.equal(out['user-agent'], 'LabCurl/1.0');
  assert.equal(out['cf-ipcountry'], 'TR');
  assert.equal('authorization' in out, false);
  assert.equal('cookie' in out, false);
});

test('oob-canary-catcher: refuses non-admin commands and refuses /mint when scope is empty', async () => {
  const bot = createBot([basics, oobModule]);
  const { core, api } = fakeCore();
  const nonAdminCore = { ...core, bot, env: { ...core.env, ADMIN_CHAT_IDS: '999' } };

  await handleMessage(bot.registry, fakeMessage('/mint lab.example'), nonAdminCore);
  assert.match(String(api.sent()[0]?.text ?? ''), /owner|admin/i);

  const adminCore = { ...core, bot, env: { ...core.env, ADMIN_CHAT_IDS: '42' } };
  await handleMessage(bot.registry, fakeMessage('/mint lab.example'), adminCore);
  assert.match(String(api.sent()[1]?.text ?? ''), /fail-closed|empty/i);
});

test('oob-canary-catcher: rejects out-of-scope /mint and accepts in-scope /mint & /canary', async () => {
  const bot = createBot([basics, oobModule]);
  const { core, api } = fakeCore();
  const scopes = ['lab.example'];
  const inserts: string[] = [];

  const mockDb = {
    prepare(sql: string) {
      return {
        bind(...binds: unknown[]) {
          return {
            async all() {
              if (sql.includes('FROM oob_scopes')) {
                return { results: scopes.map((target) => ({ target })) };
              }
              return { results: [] };
            },
            async first() {
              return null;
            },
            async run() {
              if (sql.includes('INSERT INTO oob_tokens')) inserts.push(String(binds[2]));
              return { meta: { changes: 1, last_row_id: 1 } };
            },
          };
        },
      };
    },
  } as unknown as D1Database;

  const mockCache = {
    async get() { return null; },
    async put() {},
    async delete() {},
  } as unknown as KVNamespace;

  const adminCore = {
    ...core,
    bot,
    env: { ...core.env, DB: mockDb, CACHE: mockCache, ADMIN_CHAT_IDS: '42', PUBLIC_URL: 'https://oob.example' },
  };

  await handleMessage(bot.registry, fakeMessage('/mint evil.org test'), adminCore);
  assert.match(String(api.sent()[0]?.text ?? ''), /Refused|not in the authorized scope/i);
  assert.equal(inserts.length, 0);

  await handleMessage(bot.registry, fakeMessage('/mint api.lab.example ssrf-lab'), adminCore);
  assert.match(String(api.sent()[1]?.text ?? ''), /OOB Callback Minted/i);
  assert.deepEqual(inserts, ['oob_url']);

  await handleMessage(bot.registry, fakeMessage('/canary aws_canary app.lab.example decoy'), adminCore);
  assert.match(String(api.sent()[2]?.text ?? ''), /Canary Honeytoken Minted/i);
  assert.deepEqual(inserts, ['oob_url', 'aws_canary']);
});

const SAMPLE_ID = 'testtoken0001';
const SAMPLE_HASH = '0000000000000001';

test('oob-canary-catcher: HTTP OOB catcher records in-scope hit, hashes IP, and enqueues alert', async () => {
  const queued: unknown[] = [];
  const recordedHits: unknown[][] = [];
  const now = Math.floor(Date.now() / 1000);

  const mockDb = {
    prepare(sql: string) {
      return {
        bind(...binds: unknown[]) {
          return {
            async first() {
              if (sql.includes('FROM oob_tokens')) {
                return {
                  token_id: SAMPLE_ID,
                  chat_id: 42,
                  kind: 'oob_url',
                  label: 'blind-ssrf',
                  scope_target: 'app.lab.example',
                  decoy_value: `https://oob.example/m/oob-canary-catcher/c/${SAMPLE_ID}`,
                  active: 1,
                  hit_count: 0,
                  created_at: now - 10,
                  expires_at: now + 3600,
                };
              }
              return null;
            },
            async all() {
              if (sql.includes('FROM oob_scopes')) {
                return { results: [{ target: 'lab.example' }] };
              }
              return { results: [] };
            },
            async run() {
              if (sql.includes('INSERT INTO oob_hits')) recordedHits.push(binds);
              return { meta: { changes: 1, last_row_id: 7 } };
            },
          };
        },
      };
    },
  } as unknown as D1Database;

  const env = {
    DB: mockDb,
    TASKS: { send: async (msg: unknown) => { queued.push(msg); } },
  } as unknown as Env;

  const req = new Request(`https://oob.example/m/oob-canary-catcher/c/${SAMPLE_ID}?probe=1`, {
    method: 'POST',
    headers: { 'CF-Connecting-IP': '203.0.113.55', 'User-Agent': 'LabAgent/2.0', Authorization: 'DemoAuth placeholder' },
    body: 'blind-ssrf-marker',
  });

  const res = await handleOobCallback(req, env, {} as ExecutionContext, { tokenId: SAMPLE_ID });
  assert.equal(res.status, 200);
  assert.equal(recordedHits.length, 1);
  // Raw IP must not be stored verbatim — only keyed HMAC prefix
  assert.notEqual(recordedHits[0]![4], '203.0.113.55');
  assert.equal(String(recordedHits[0]![4]).length, 16);
  // Stored headers must parse to allowed keys only — never raw client IP, Authorization, or Cookie
  const parsedHeaders = JSON.parse(String(recordedHits[0]![6])) as Record<string, string>;
  const allowedKeys = new Set(['user-agent', 'host', 'cf-ipcountry', 'referer', 'origin', 'content-type', 'accept']);
  for (const key of Object.keys(parsedHeaders)) {
    assert.ok(allowedKeys.has(key), `unexpected forensic header key: ${key}`);
  }
  assert.equal(parsedHeaders['user-agent'], 'LabAgent/2.0');
  assert.equal(queued.length, 1);

  // Unknown/malformed token returns 404
  const badRes = await handleOobCallback(req, env, {} as ExecutionContext, { tokenId: 'bad!' });
  assert.equal(badRes.status, 404);
});

test('oob-canary-catcher: sendOobAlert escapes HTML and forget wipes all user tables', async () => {
  const sent: Record<string, unknown>[] = [];
  const taskCtx = {
    api: { sendMessage: async (p: Record<string, unknown>) => void sent.push(p) },
    enqueue: async () => {},
  } as unknown as TaskContext;

  await sendOobAlert({
    chatId: 42,
    hitId: 7,
    tokenId: SAMPLE_ID,
    kind: 'oob_url',
    label: '<script>xss</script>',
    scopeTarget: 'lab.example',
    method: 'GET',
    path: `/c/${SAMPLE_ID}`,
    ipHash: SAMPLE_HASH,
    userAgent: '<b>UA</b>',
  }, taskCtx);

  assert.equal(sent.length, 1);
  assert.match(String(sent[0]!.text), /&lt;script&gt;xss&lt;\/script&gt;/);
  assert.match(String(sent[0]!.text), /&lt;b&gt;UA&lt;\/b&gt;/);

  const db = fakeCore().db;
  await oobModule.forget?.(db as unknown as D1Database, 42);
  for (const tbl of ['oob_hits', 'oob_tokens', 'oob_scopes', 'oob_audit_log']) {
    assert.ok(db.statements.some((s) => s.sql.includes(`DELETE FROM ${tbl}`) && s.binds[0] === 42), `missing forget for ${tbl}`);
  }
});
