import { test } from 'node:test';
import assert from 'node:assert/strict';
import { basics, createBot, handleCallbackQuery, handleMessage, useBot, type Env, type TaskContext } from '@workers-lab/engine';
import { fakeCallback, fakeCore, fakeMessage, fakeUser } from '../../../../workers-engine/tests/fixtures/telegram';
import fourEyes, { checkRoute, expireTask, notifyApprovers, sessionRoute } from '../module';
import {
  adminIds, answerSession, cancelRequest, createRequest, expireGrant, forgetUser, panicRevokeAll, parseRequestArgs,
  parseSessionEvent, PENDING_TTL_SEC, recordSession, signEvent, sweepExpired, verifySignature, vote,
} from '../logic';
import { sqliteD1 } from './sqlite-d1.mjs';

const MIG = 'bots/four-eyes-access/workers/migrations';
const freshDb = () => sqliteD1([`${MIG}/0001_engine.sql`, `${MIG}/0100_four_eyes_access.sql`]);
const NOW = 1_800_000_000;
const ADMINS = [100, 200, 300];
// Test-only HMAC key built at runtime (not a real secret).
const SECRET = 'k'.repeat(40);

async function seeded() {
  const db = freshDb();
  await db.prepare("INSERT INTO fe_resources VALUES ('prod-ssh', 'Production SSH', 120, 100, 0)").run();
  return db;
}

test('parsing refuses bad input (fail closed)', () => {
  assert.deepEqual(parseRequestArgs('prod-ssh 30 deploy hotfix'), { resource: 'prod-ssh', minutes: 30, reason: 'deploy hotfix' });
  assert.throws(() => parseRequestArgs('prod-ssh 30'), /reason/);
  assert.throws(() => parseRequestArgs('prod-ssh 2 deploy hotfix'), /5 to 480/);
  assert.throws(() => parseRequestArgs('prod-ssh 1000 deploy hotfix'), /5 to 480/);
  assert.throws(() => parseRequestArgs('../etc 30 deploy hotfix'), /Resource names/);
  assert.deepEqual(adminIds('100, 200,abc,,-5,200'), [100, 200]);
});

test('four eyes: the requester cannot vote, an admin votes once, two distinct approvals grant exactly once', async () => {
  const db = await seeded();
  const req = await createRequest(db, NOW, ADMINS, 300, { resource: 'prod-ssh', minutes: 30, reason: 'deploy hotfix' });

  await assert.rejects(vote(db, NOW + 1, ADMINS, 300, req.id, 'approve'), /own request/);
  await assert.rejects(vote(db, NOW + 1, ADMINS, 999, req.id, 'approve'), /Only approvers/);

  const first = await vote(db, NOW + 2, ADMINS, 100, req.id, 'approve');
  assert.equal(first.kind, 'recorded');
  await assert.rejects(vote(db, NOW + 3, ADMINS, 100, req.id, 'approve'), /already voted/);

  const second = await vote(db, NOW + 4, ADMINS, 200, req.id, 'approve');
  assert.equal(second.kind, 'granted');
  assert.equal(second.request.expires_at, NOW + 4 + 30 * 60);
  await assert.rejects(vote(db, NOW + 5, [...ADMINS, 400], 400, req.id, 'approve'), /already approved/);

  const actions = db.raw.prepare('SELECT action FROM fe_audit ORDER BY id').all().map((r) => (r as { action: string }).action);
  assert.deepEqual(actions, ['request', 'self_vote_refused', 'approve', 'approve', 'granted']);
});

test('a single deny ends the request; a stale request expires instead of being granted', async () => {
  const db = await seeded();
  const a = await createRequest(db, NOW, ADMINS, 300, { resource: 'prod-ssh', minutes: 30, reason: 'deploy hotfix' });
  assert.equal((await vote(db, NOW + 1, ADMINS, 100, a.id, 'deny')).kind, 'denied');

  const b = await createRequest(db, NOW, ADMINS, 300, { resource: 'prod-ssh', minutes: 30, reason: 'second try' });
  await vote(db, NOW + 1, ADMINS, 100, b.id, 'approve');
  await assert.rejects(vote(db, NOW + PENDING_TTL_SEC + 5, ADMINS, 200, b.id, 'approve'), /expired/);
  assert.equal((db.raw.prepare('SELECT status FROM fe_requests WHERE id = ?').get(b.id) as { status: string }).status, 'expired');
});

test('requests are refused without two other approvers, over the cap, or while one is already open', async () => {
  const db = await seeded();
  await assert.rejects(createRequest(db, NOW, [100, 300], 300, { resource: 'prod-ssh', minutes: 30, reason: 'deploy hotfix' }), /two approvers/);
  await assert.rejects(createRequest(db, NOW, ADMINS, 300, { resource: 'prod-ssh', minutes: 300, reason: 'deploy hotfix' }), /at most 120/);
  await assert.rejects(createRequest(db, NOW, ADMINS, 300, { resource: 'nope', minutes: 30, reason: 'deploy hotfix' }), /Unknown resource/);
  const r = await createRequest(db, NOW, ADMINS, 300, { resource: 'prod-ssh', minutes: 30, reason: 'deploy hotfix' });
  await assert.rejects(createRequest(db, NOW, ADMINS, 300, { resource: 'prod-ssh', minutes: 30, reason: 'again please' }), new RegExp(`#${r.id}`));
  await cancelRequest(db, NOW + 1, 300, r.id);
  await assert.rejects(cancelRequest(db, NOW + 2, 300, r.id), /no pending/);
});

test('panic ends every active grant and pending request of the user, and nobody else\'s', async () => {
  const db = await seeded();
  await db.prepare("INSERT INTO fe_resources VALUES ('fw-console', 'Firewall console', 60, 100, 0)").run();
  const g = await createRequest(db, NOW, ADMINS, 300, { resource: 'prod-ssh', minutes: 30, reason: 'deploy hotfix' });
  await vote(db, NOW, ADMINS, 100, g.id, 'approve');
  await vote(db, NOW, ADMINS, 200, g.id, 'approve');
  const p = await createRequest(db, NOW, ADMINS, 300, { resource: 'fw-console', minutes: 30, reason: 'rule change' });
  const other = await createRequest(db, NOW, ADMINS, 100, { resource: 'prod-ssh', minutes: 30, reason: 'other user' });

  const ended = await panicRevokeAll(db, NOW + 10, 300, 'test');
  assert.deepEqual(ended.map((r) => [r.id, r.status]).sort(), [[g.id, 'revoked'], [p.id, 'cancelled']]);
  const left = db.raw.prepare('SELECT status FROM fe_requests WHERE id = ?').get(other.id) as { status: string };
  assert.equal(left.status, 'pending');
});

test('expiry closes a grant once; the expire task re-queues itself when delivered early', async () => {
  const db = await seeded();
  const g = await createRequest(db, NOW, ADMINS, 300, { resource: 'prod-ssh', minutes: 30, reason: 'deploy hotfix' });
  await vote(db, NOW, ADMINS, 100, g.id, 'approve');
  await vote(db, NOW, ADMINS, 200, g.id, 'approve');
  assert.equal(await expireGrant(db, NOW + 60, g.id), null);
  assert.equal((await expireGrant(db, NOW + 30 * 60, g.id))?.status, 'expired');
  assert.equal(await expireGrant(db, NOW + 30 * 60 + 1, g.id), null);

  const g2 = await createRequest(db, NOW + 2000, ADMINS, 300, { resource: 'prod-ssh', minutes: 30, reason: 'again' });
  await vote(db, NOW + 2000, ADMINS, 100, g2.id, 'approve');
  await vote(db, NOW + 2000, ADMINS, 200, g2.id, 'approve');
  const queued: { delay?: number }[] = [];
  const realNow = Date.now;
  Date.now = () => (NOW + 2000 + 60) * 1000;
  try {
    await expireTask({ requestId: g2.id }, {
      env: { DB: db } as unknown as Env,
      enqueue: async (_n: string, _i: unknown, o?: { delay?: number }) => void queued.push(o ?? {}),
    } as unknown as TaskContext);
  } finally {
    Date.now = realNow;
  }
  assert.equal(queued[0]?.delay, 30 * 60 - 60);
});

test('signed events: good signature passes; wrong, stale, missing secret or short secret fail', async () => {
  const body = JSON.stringify({ nonce: 'abcdefghijklmnop1234', user_id: 300, resource: 'prod-ssh', source: '203.0.113.7' });
  const sig = await signEvent(SECRET, NOW, body);
  assert.equal(await verifySignature(SECRET, NOW + 10, String(NOW), sig, body), true);
  assert.equal(await verifySignature(SECRET, NOW, String(NOW), sig, body + ' '), false);
  assert.equal(await verifySignature(SECRET, NOW + 301, String(NOW), sig, body), false);
  assert.equal(await verifySignature(undefined, NOW, String(NOW), sig, body), false);
  assert.equal(await verifySignature('short', NOW, String(NOW), await signEvent('short', NOW, body), body), false);
  assert.throws(() => parseSessionEvent({ nonce: 'x', user_id: 1, resource: 'prod-ssh', source: 'a' }), /nonce/);
});

test('sessions: a nonce is accepted once, a session without a grant is flagged, only the owner answers', async () => {
  const db = await seeded();
  const ev = parseSessionEvent({ nonce: 'abcdefghijklmnop1234', user_id: 300, resource: 'prod-ssh', source: '203.0.113.7' });
  assert.deepEqual(await recordSession(db, NOW, ev), { hadGrant: false });
  assert.equal(await recordSession(db, NOW, ev), null);
  await assert.rejects(answerSession(db, NOW, 999, ev.nonce, 'panic'), /not yours/);
  await answerSession(db, NOW, 300, ev.nonce, 'confirmed');
  await assert.rejects(answerSession(db, NOW, 300, ev.nonce, 'panic'), /already answered/);
});

test('the audit log is append-only: no update, no early delete, not even by /forget', async () => {
  const db = await seeded();
  await createRequest(db, NOW, ADMINS, 300, { resource: 'prod-ssh', minutes: 30, reason: 'deploy hotfix' });
  assert.throws(() => db.raw.exec("UPDATE fe_audit SET action = 'nothing'"), /append-only/);
  assert.throws(() => db.raw.exec('DELETE FROM fe_audit'), /90 days/);
  await forgetUser(db, 300);
  assert.equal((db.raw.prepare('SELECT COUNT(*) AS n FROM fe_audit').get() as { n: number }).n, 1);
  assert.equal((db.raw.prepare("SELECT status FROM fe_requests").get() as { status: string }).status, 'cancelled');
});

test('nightly sweep expires lost grants and stale requests', async () => {
  const db = await seeded();
  const g = await createRequest(db, NOW, ADMINS, 300, { resource: 'prod-ssh', minutes: 30, reason: 'deploy hotfix' });
  await vote(db, NOW, ADMINS, 100, g.id, 'approve');
  await vote(db, NOW, ADMINS, 200, g.id, 'approve');
  await createRequest(db, NOW, ADMINS, 100, { resource: 'prod-ssh', minutes: 30, reason: 'never decided' });
  const out = await sweepExpired(db, NOW + 2 * 3600);
  assert.equal(out.expired, 2);
});

// ---------------------------------------------------------------- through the bot (Telegram updates)

async function botWith(db: D1Database) {
  const bot = createBot([basics, fourEyes]);
  const { core, api } = fakeCore({ ADMIN_CHAT_IDS: '100,200,300' });
  const queued: { name: string; input: unknown }[] = [];
  const botCore = { ...core, bot, env: { ...core.env, DB: db }, enqueue: async (name: string, input: unknown) => void queued.push({ name, input }) };
  return { bot, api, queued, botCore };
}

test('bot: /request opens a request and queues the approver alert; a non-admin cannot press Approve', async () => {
  const db = await seeded();
  const { bot, api, queued, botCore } = await botWith(db);
  await handleMessage(bot.registry, fakeMessage('/request prod-ssh 30 deploy hotfix', { from: fakeUser({ id: 42 }), chat: { id: 42, type: 'private' } }), botCore);
  assert.match(String(api.sent()[0]?.text), /Request #1 went to two approvers/);
  assert.deepEqual(queued[0], { name: 'notify_approvers', input: { requestId: 1 } });

  await handleCallbackQuery(bot.registry, fakeCallback('fe:ok:1', { from: fakeUser({ id: 42 }) }), botCore);
  const answers = api.sent('answerCallbackQuery').map((p) => String(p.text));
  assert.match(answers.at(-1) ?? '', /admins/i);
  assert.equal((db.raw.prepare('SELECT COUNT(*) AS n FROM fe_votes').get() as { n: number }).n, 0);

  await handleMessage(bot.registry, fakeMessage('/request prod-ssh 30 deploy hotfix', { chat: { id: -5, type: 'group' } }), botCore);
  assert.match(String(api.sent().at(-1)?.text), /private chat/);
});

test('bot: two admin clicks grant, the user gets a panic button, and panic revokes and alerts', async () => {
  const db = await seeded();
  const { bot, api, queued, botCore } = await botWith(db);
  await createRequest(db, Math.floor(Date.now() / 1000), ADMINS, 42, { resource: 'prod-ssh', minutes: 30, reason: 'deploy hotfix' });
  await handleCallbackQuery(bot.registry, fakeCallback('fe:ok:1', { from: fakeUser({ id: 100 }) }), botCore);
  await handleCallbackQuery(bot.registry, fakeCallback('fe:ok:1', { from: fakeUser({ id: 200 }) }), botCore);

  const toUser = api.sent().find((p) => p.chat_id === 42);
  assert.match(String(toUser?.text), /access to <b>prod-ssh<\/b> is open/);
  assert.match(JSON.stringify(toUser?.reply_markup), /fe:panic:1/);
  assert.ok(queued.some((q) => q.name === 'expire'));

  await handleCallbackQuery(bot.registry, fakeCallback('fe:panic:1', { from: fakeUser({ id: 42 }) }), botCore);
  assert.equal((db.raw.prepare('SELECT status FROM fe_requests WHERE id = 1').get() as { status: string }).status, 'revoked');
  assert.ok(queued.some((q) => q.name === 'alert_approvers'));
});

test('task: approvers are notified, the requester is not', async () => {
  const db = await seeded();
  await createRequest(db, Math.floor(Date.now() / 1000), ADMINS, 300, { resource: 'prod-ssh', minutes: 30, reason: 'deploy <b>hotfix</b>' });
  const sent: { chat_id: number; text: string }[] = [];
  await notifyApprovers({ requestId: 1 }, {
    env: { DB: db, ADMIN_CHAT_IDS: '100,200,300' } as unknown as Env,
    api: { sendMessage: async (p: { chat_id: number; text: string }) => void sent.push(p) },
    enqueue: async () => {},
  } as unknown as TaskContext);
  assert.deepEqual(sent.map((s) => s.chat_id), [100, 200]);
  assert.match(sent[0]!.text, /&lt;b&gt;hotfix/);
});

// ---------------------------------------------------------------- HTTP routes

async function signedRequest(path: string, payload: object, secret = SECRET, ts = Math.floor(Date.now() / 1000)) {
  const body = JSON.stringify(payload);
  return new Request(`https://bot.example${path}`, {
    method: 'POST', body,
    headers: { 'x-fe-timestamp': String(ts), 'x-fe-signature': await signEvent(secret, ts, body), 'content-type': 'application/json' },
  });
}

test('routes: closed without a secret, 401 on a bad signature, 202 then 409 on replay, /check answers', async () => {
  const db = await seeded();
  useBot(createBot([basics, fourEyes]));
  const sentTexts: string[] = [];
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (_url: string, init?: RequestInit) => {
    sentTexts.push(String(init?.body ?? ''));
    return Response.json({ ok: true, result: { message_id: 1 } });
  }) as typeof fetch;
  const sentTasks: unknown[] = [];
  const env = {
    DB: db, ADMIN_CHAT_IDS: '100,200', TELEGRAM_BOT_TOKEN: 'test-token-not-real',
    TASKS: { send: async (m: unknown) => void sentTasks.push(m) },
  } as unknown as Env;
  const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;
  const ev = { nonce: 'abcdefghijklmnop1234', user_id: 300, resource: 'prod-ssh', source: '203.0.113.7' };
  try {
    assert.equal((await sessionRoute(await signedRequest('/session', ev), env, ctx)).status, 503);
    const withSecret = { ...env, FE_EVENT_SECRET: SECRET } as Env;
    assert.equal((await sessionRoute(await signedRequest('/session', ev, 'wrong-secret-that-is-long-enough-xx'), withSecret, ctx)).status, 401);
    assert.equal((await sessionRoute(await signedRequest('/session', ev), withSecret, ctx)).status, 202);
    assert.equal((await sessionRoute(await signedRequest('/session', ev), withSecret, ctx)).status, 409);
    assert.ok(sentTexts.some((t) => /no active grant/.test(t)));
    assert.equal(sentTasks.length, 1); // approvers alerted about the session without a grant

    const check = await checkRoute(await signedRequest('/check', { user_id: 300, resource: 'prod-ssh' }), withSecret);
    assert.deepEqual(await check.json(), { allowed: false, request_id: null, expires_at: null });
  } finally {
    globalThis.fetch = realFetch;
  }
});
