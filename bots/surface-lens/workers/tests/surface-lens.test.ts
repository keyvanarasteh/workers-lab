import { test } from 'node:test';
import assert from 'node:assert/strict';
import { basics, createBot, handleMessage, hex, hmacSha256, TelegramError, type TaskContext } from '@workers-lab/engine';
import { fakeCore, fakeMessage } from '../../../../workers-engine/tests/fixtures/telegram';
import {
  analyzePassiveSurface,
  buildFindingReportMarkdown,
  isTargetInScope,
  normalizeScopeEntry,
  parsePublicInspectUrl,
  parseRawHeaders,
  redactHeaders,
} from '../analyzer';
import surfaceLens, { handleLabIngest, sendAlert } from '../module';

test('surface-lens: normalizeScopeEntry and isTargetInScope enforce fail-closed scope rules', () => {
  // Empty scope MUST always return false (MYO062 blocking rule #1)
  assert.equal(isTargetInScope('app.example.com', []), false);

  assert.deepEqual(normalizeScopeEntry('App.Example.com.'), { entry: 'app.example.com', kind: 'domain' });
  assert.deepEqual(normalizeScopeEntry('*.Example.com'), { entry: '*.example.com', kind: 'wildcard' });
  assert.deepEqual(normalizeScopeEntry('lab:dvwa-vm'), { entry: 'lab:dvwa-vm', kind: 'lab' });

  assert.equal(isTargetInScope('api.example.com', ['*.example.com']), true);
  assert.equal(isTargetInScope('evil.com', ['*.example.com']), false);
  assert.equal(isTargetInScope('lab:dvwa-vm', ['lab:dvwa-vm']), true);

  assert.throws(() => normalizeScopeEntry('127.0.0.1'), /IP literals|Private/);
  assert.throws(() => normalizeScopeEntry('10.0.0.1'), /IP literals|Private/);
  assert.throws(() => normalizeScopeEntry('service.internal'), /Private/);
  assert.throws(() => normalizeScopeEntry('https://example.com'), /bare domain/);
});

test('surface-lens: parsePublicInspectUrl blocks private/loopback/IP/credential URLs', () => {
  assert.deepEqual(parsePublicInspectUrl('https://app.example.com/login'), {
    url: 'https://app.example.com/login',
    host: 'app.example.com',
  });
  assert.throws(() => parsePublicInspectUrl('http://127.0.0.1:8080/admin'), /private|loopback/i);
  assert.throws(() => parsePublicInspectUrl('http://192.168.1.5/'), /private|loopback/i);
  assert.throws(() => parsePublicInspectUrl('http://169.254.169.254/latest/meta-data/'), /private|loopback/i);
  assert.throws(() => parsePublicInspectUrl('https://user:pass@example.com/'), /Invalid URL/);
});

test('surface-lens: analyzePassiveSurface detects CSP gadgets, CORS null+cred, weak cookies and redacts all secrets', () => {
  const secretCookieVal = 'super_secret_session_value_998877';
  const raw = [
    "Content-Security-Policy: script-src 'self' 'unsafe-inline' https://unpkg.com",
    'Access-Control-Allow-Origin: null',
    'Access-Control-Allow-Credentials: true',
    `Set-Cookie: session_id=${secretCookieVal}; Path=/; Domain=.example.com`,
    'Authorization: Bearer very_secret_bearer_token_abc',
    'X-Powered-By: Express 4.18.2',
  ].join('\n');

  const parsed = parseRawHeaders(raw);
  const { redacted } = redactHeaders(parsed);
  assert.equal(redacted.authorization, '[REDACTED]');
  assert.equal(JSON.stringify(redacted).includes(secretCookieVal), false);
  assert.equal(JSON.stringify(redacted).includes('very_secret_bearer_token_abc'), false);

  const report = analyzePassiveSurface('app.example.com', parsed);
  assert.ok(report.score < 30);
  const codes = new Set(report.findings.map((f) => f.code));
  assert.ok(codes.has('SL-CSP-02'));
  assert.ok(codes.has('SL-CSP-04'));
  assert.ok(codes.has('SL-CSP-05'));
  assert.ok(codes.has('SL-CORS-01'));
  assert.ok(codes.has('SL-CK-01'));
  assert.ok(codes.has('SL-CK-02'));
  assert.ok(codes.has('SL-HDR-02'));
  assert.ok(codes.has('SL-HDR-03'));

  // Verify raw secret never appears in Markdown report either
  const md = buildFindingReportMarkdown('app.example.com', report.score, report.grade, report.findings);
  assert.equal(md.includes(secretCookieVal), false);
});

test('surface-lens: hardened response scores 100/A with zero findings', () => {
  const report = analyzePassiveSurface('hardened.example.com', {
    'content-security-policy': "default-src 'none'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    'strict-transport-security': 'max-age=31536000; includeSubDomains',
    'x-content-type-options': 'nosniff',
    'cross-origin-opener-policy': 'same-origin',
    'set-cookie': ['__Host-sid=secret; HttpOnly; Secure; SameSite=Strict; Path=/'],
  });
  assert.equal(report.score, 100);
  assert.equal(report.grade, 'A');
  assert.equal(report.findings.length, 0);
});

test('surface-lens: /inspect refuses empty scope (fail-closed) and non-admins, and logs DENY', async () => {
  const bot = createBot([basics, surfaceLens]);
  const { core, api, db } = fakeCore();
  const botCore = {
    ...core,
    bot,
    env: {
      ...core.env,
      ADMIN_CHAT_IDS: '999',
      CACHE: { async get() { return null; }, async put() {} } as unknown as KVNamespace,
    },
  };
  const asUser = (text: string, id: number) =>
    fakeMessage(text, { from: { id, is_bot: false, first_name: 'Pentester' }, chat: { id, type: 'private' } });

  // Non-admin blocked from confidential /findings and /inspect
  await handleMessage(bot.registry, asUser('/findings', 1), botCore);
  assert.match(String(api.sent()[0]?.text ?? ''), /admins/i);

  // Admin blocked when scope is EMPTY (fail-closed)
  await handleMessage(bot.registry, asUser('/inspect https://example.com/', 999), botCore);
  assert.match(String(api.sent()[1]?.text ?? ''), /fail-closed|empty/i);
  assert.ok(db.statements.some((s) => /INSERT INTO sl_audit_log/.test(s.sql) && s.binds.includes('DENY')));
});

test('surface-lens: handleLabIngest enforces HMAC signature and fail-closed scope for os-lab VMs', async () => {
  const { core } = fakeCore();
  const secret = 'test-hmac-secret-not-real';
  const payload = JSON.stringify({
    target: 'lab:dvwa-vm',
    headers: { 'x-powered-by': 'PHP/8.1', 'set-cookie': 'PHPSESSID=raw123; Path=/' },
  });

  // Invalid signature rejected with 401
  const badReq = new Request('https://worker.test/m/surface-lens/ingest', {
    method: 'POST',
    headers: { 'x-surfacelens-signature': 'deadbeef' },
    body: payload,
  });
  await assert.rejects(
    () => handleLabIngest(badReq, { ...core.env, INGEST_HMAC_SECRET: secret } as unknown as typeof core.env),
    /Invalid HMAC signature/,
  );

  // Valid signature with empty scope rejected with 403 (fail-closed)
  const goodSig = hex(await hmacSha256(secret, payload));
  const emptyScopeReq = new Request('https://worker.test/m/surface-lens/ingest', {
    method: 'POST',
    headers: { 'x-surfacelens-signature': goodSig },
    body: payload,
  });
  await assert.rejects(
    () => handleLabIngest(emptyScopeReq, { ...core.env, INGEST_HMAC_SECRET: secret } as unknown as typeof core.env),
    /fail-closed|empty/i,
  );
});

test('surface-lens: forget deletes user rows from all four tables', async () => {
  const { db } = fakeCore();
  await surfaceLens.forget?.(db as unknown as D1Database, 55);
  const sqls = db.statements.map((s) => s.sql).join('\n');
  assert.match(sqls, /DELETE FROM sl_scope/);
  assert.match(sqls, /DELETE FROM sl_snapshots/);
  assert.match(sqls, /DELETE FROM sl_findings/);
  assert.match(sqls, /DELETE FROM sl_audit_log/);
});

test('surface-lens: sendAlert handles flood control backoff', async () => {
  const sent: number[] = [];
  const queued: { delay?: number; cursor?: number }[] = [];
  let tripped = false;
  const ctx = {
    env: { ADMIN_CHAT_IDS: '10,20' },
    api: {
      sendMessage: async (p: { chat_id: number }) => {
        if (p.chat_id === 20 && !tripped) {
          tripped = true;
          throw new TelegramError('sendMessage', 429, 'Too Many Requests', 4);
        }
        sent.push(p.chat_id);
      },
    },
    enqueue: async (_name: string, input: { cursor?: number }, opts?: { delay?: number }) => {
      queued.push({ delay: opts?.delay, cursor: input.cursor });
    },
  } as unknown as TaskContext;

  await sendAlert({ kind: 'drift', target: 'app.example.com', score: 50, grade: 'D', findingId: 1 }, ctx);
  assert.deepEqual(sent, [10]);
  assert.deepEqual(queued, [{ delay: 4, cursor: 1 }]);
});
