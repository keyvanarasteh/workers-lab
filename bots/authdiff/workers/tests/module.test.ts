import { test } from 'node:test';
import assert from 'node:assert/strict';
import { basics, createBot, handleCallbackQuery, handleMessage, useBot, type Env } from '@workers-lab/engine';
import { fakeCallback, fakeCore, fakeMessage } from '../../../../workers-engine/tests/fixtures/telegram';
import authdiff, { dailyDigest } from '../module';
import { expectedSignature, ingest } from '../ingest';
import { cleanupOld, forgetAdmin } from '../store';
import { memoryD1 } from './d1';

const ADMIN = 42; // fakeUser's id
const KEY = 'test-agent-key-not-real';
const HOST = '192.168.56.10:3000';

const rec = (o: Record<string, unknown>) => ({
  method: 'GET', url: `http://${HOST}/rest/basket/1`, path_template: '/rest/basket/{id}', owner: 'user_a',
  status: 200, body_len: 120, json_keys: ['data.id', 'data.Products[].name'], body_sha256: 'a'.repeat(64),
  denied_hint: false, sensitive_keys: [], ...o,
});

const batchBody = (records = [
  rec({ req: 'b1', role: 'user_a' }),
  rec({ req: 'b1', role: 'user_b' }),
  rec({ req: 'b1', role: 'anon', status: 401, body_len: 20, json_keys: ['error'], body_sha256: 'c'.repeat(64) }),
]) => JSON.stringify({ version: 1, agent: 'authdiff-agent/1.0', label: 'lab', roles: ['anon', 'user_a', 'user_b'], records });

let sent: { chat_id: unknown; text: string }[] = [];
function freshFetch() {
  sent = [];
  // Bot API calls made by notifyRun/digest go nowhere: they are recorded here.
  globalThis.fetch = (async (_url: string, init: RequestInit) => {
    sent.push(JSON.parse(String(init.body)));
    return new Response(JSON.stringify({ ok: true, result: { message_id: 1 } }), { status: 200 });
  }) as typeof fetch;
  useBot(createBot([basics, authdiff]));
}

function setup(scope: string[] = [HOST], env: Partial<Env> & { AUTHDIFF_AGENT_KEY?: string } = {}) {
  freshFetch();
  const d1 = memoryD1();
  for (const h of scope) d1.exec('INSERT INTO ad_scope (host, added_by, added_at) VALUES (?, ?, ?)', h, ADMIN, 1);
  const e = {
    DB: d1.db, ADMIN_CHAT_IDS: String(ADMIN), TELEGRAM_BOT_TOKEN: 'test-token-not-real', AUTHDIFF_AGENT_KEY: KEY,
    PUBLIC_URL: 'https://REPLACE_WITH_WORKER_URL', ...env,
  } as unknown as Env;
  const waits: Promise<unknown>[] = [];
  const ctx = { waitUntil: (p: Promise<unknown>) => waits.push(p), passThroughOnException() {} } as unknown as ExecutionContext;
  return { d1, env: e, ctx, waits };
}

function botCore(env: Env) {
  const bot = createBot([basics, authdiff]);
  useBot(bot);
  const { core, api } = fakeCore();
  return { core: { ...core, bot, env }, api, bot };
}

async function signed(body: string, o: { ts?: number; nonce?: string; admin?: string; key?: string } = {}) {
  const ts = String(o.ts ?? Math.floor(Date.now() / 1000));
  const nonce = o.nonce ?? crypto.randomUUID().replace(/-/g, '');
  const admin = o.admin ?? String(ADMIN);
  const sig = await expectedSignature(o.key ?? KEY, ts, nonce, admin, new TextEncoder().encode(body));
  return new Request('https://w.example/m/authdiff/ingest', {
    method: 'POST', body,
    headers: { 'x-authdiff-admin': admin, 'x-authdiff-timestamp': ts, 'x-authdiff-nonce': nonce, 'x-authdiff-signature': sig },
  });
}

test('ingest: a valid signed batch is analysed, stored, audited and announced once', async () => {
  const { d1, env, ctx, waits } = setup();
  const res = await ingest(await signed(batchBody()), env, ctx, {});
  assert.equal(res.status, 200);
  const body = (await res.json()) as { run_id: string; counts: Record<string, number> };
  assert.equal(body.counts.BOLA_CONFIRMED, 1);
  await Promise.all(waits);
  assert.equal(d1.rows('SELECT * FROM ad_runs').length, 1);
  assert.equal(d1.rows("SELECT * FROM ad_findings WHERE verdict = 'BOLA_CONFIRMED'").length, 1);
  assert.equal(d1.rows("SELECT * FROM ad_audit WHERE result = 'ok'").length, 1);
  assert.equal(sent.length, 1, 'exactly one admin message per batch');
  assert.match(sent[0]!.text, /BOLA_CONFIRMED/);
  const stored = JSON.stringify(d1.rows('SELECT * FROM ad_findings'));
  assert.ok(!stored.includes('Products'), 'evidence holds numbers and booleans only, never key names or values');
});

test('ingest: wrong signature, stale timestamp, unknown admin and missing key are refused (fail closed)', async () => {
  const { env, ctx } = setup();
  assert.equal((await ingest(await signed(batchBody(), { key: 'wrong-key' }), env, ctx, {})).status, 401);
  assert.equal((await ingest(await signed(batchBody(), { ts: Math.floor(Date.now() / 1000) - 3600 }), env, ctx, {})).status, 401);
  assert.equal((await ingest(await signed(batchBody(), { admin: '999' }), env, ctx, {})).status, 401);
  const closed = setup([HOST], { AUTHDIFF_AGENT_KEY: '' });
  assert.equal((await ingest(await signed(batchBody()), closed.env, closed.ctx, {})).status, 503);
  assert.equal(sent.length, 0);
});

test('ingest: a replayed nonce is refused with 409', async () => {
  const { d1, env, ctx } = setup();
  const nonce = 'ab'.repeat(16);
  assert.equal((await ingest(await signed(batchBody(), { nonce }), env, ctx, {})).status, 200);
  assert.equal((await ingest(await signed(batchBody(), { nonce }), env, ctx, {})).status, 409);
  assert.equal(d1.rows('SELECT * FROM ad_runs').length, 1);
  assert.equal(d1.rows("SELECT * FROM ad_audit WHERE result = 'REPLAY'").length, 1);
});

test('ingest: empty scope refuses everything and stores nothing but the audit row', async () => {
  const { d1, env, ctx } = setup([]);
  const res = await ingest(await signed(batchBody()), env, ctx, {});
  assert.equal(res.status, 403);
  assert.equal(((await res.json()) as { title: string }).title, 'SCOPE_EMPTY');
  assert.equal(d1.rows('SELECT * FROM ad_runs').length, 0);
  assert.equal(d1.rows('SELECT * FROM ad_findings').length, 0);
  assert.equal(d1.rows("SELECT * FROM ad_audit WHERE result = 'SCOPE_EMPTY'").length, 1);
});

test('ingest: one out-of-scope host refuses the whole batch', async () => {
  const { d1, env, ctx } = setup();
  const body = batchBody([rec({ req: 'b1', role: 'user_a' }), rec({ req: 'x', role: 'user_a', url: 'http://10.0.0.9/rest/basket/1' })]);
  const res = await ingest(await signed(body), env, ctx, {});
  assert.equal(res.status, 403);
  assert.equal(d1.rows('SELECT * FROM ad_runs').length, 0);
  assert.equal(d1.rows("SELECT target FROM ad_audit WHERE result = 'OUT_OF_SCOPE'")[0]?.target, '10.0.0.9:80');
});

test('ingest: an oversized body is refused before it is read', async () => {
  const { env, ctx } = setup();
  const req = new Request('https://w.example/m/authdiff/ingest', { method: 'POST', body: 'x', headers: { 'content-length': '999999' } });
  assert.equal((await ingest(req, env, ctx, {})).status, 413);
});

test('ingest: at most 10 batches per admin per hour', async () => {
  const { env, ctx } = setup();
  for (let i = 0; i < 10; i++) assert.equal((await ingest(await signed(batchBody()), env, ctx, {})).status, 200);
  assert.equal((await ingest(await signed(batchBody()), env, ctx, {})).status, 429);
});

test('commands: /scope add, list and remove, all audit-logged; non-admins are refused', async () => {
  const { d1, env } = setup([]);
  const { core, api, bot } = botCore(env);
  await handleMessage(bot.registry, fakeMessage('/scope list'), core);
  assert.match(String(api.sent().at(-1)?.text), /EMPTY/);
  await handleMessage(bot.registry, fakeMessage('/scope add 192.168.56.10:3000'), core);
  await handleMessage(bot.registry, fakeMessage('/scope add http://evil'), core);
  assert.deepEqual(d1.rows('SELECT host FROM ad_scope'), [{ host: '192.168.56.10:3000' }]);
  await handleMessage(bot.registry, fakeMessage('/scope remove 192.168.56.10:3000'), core);
  assert.equal(d1.rows('SELECT * FROM ad_scope').length, 0);
  assert.deepEqual(d1.rows('SELECT result FROM ad_audit ORDER BY id').map((r) => r.result), ['ok', 'BAD_SCOPE', 'ok']);

  const stranger = botCore({ ...env, ADMIN_CHAT_IDS: '7' } as Env);
  await handleMessage(stranger.bot.registry, fakeMessage('/scope add 192.168.56.10:3000'), stranger.core);
  assert.equal(d1.rows('SELECT * FROM ad_scope').length, 0);
});

test('callbacks: triage and delete only touch the caller\'s own rows', async () => {
  const { d1, env, ctx } = setup();
  await ingest(await signed(batchBody()), env, ctx, {});
  const run = d1.rows<{ id: string }>('SELECT id FROM ad_runs')[0]!.id;
  const finding = d1.rows<{ id: number }>('SELECT id FROM ad_findings')[0]!.id;
  const { core, bot } = botCore(env);
  await handleCallbackQuery(bot.registry, fakeCallback(`ad:t:${finding}:c`), core);
  assert.equal(d1.rows<{ triage: string }>('SELECT triage FROM ad_findings')[0]!.triage, 'confirmed');
  await handleCallbackQuery(bot.registry, fakeCallback(`ad:dy:${run}`), core);
  assert.equal(d1.rows('SELECT * FROM ad_runs').length, 0);
  assert.equal(d1.rows('SELECT * FROM ad_findings').length, 0);
});

test('/forget deletes every ad_* row of that admin; cleanup removes rows older than 30 days', async () => {
  const { d1, env, ctx } = setup();
  await ingest(await signed(batchBody()), env, ctx, {});
  d1.exec('INSERT INTO ad_nonces (nonce, expires_at) VALUES (?, ?)', 'old', 1);
  await forgetAdmin(env.DB, ADMIN);
  for (const t of ['ad_runs', 'ad_findings', 'ad_scope']) assert.equal(d1.rows(`SELECT * FROM ${t}`).length, 0, t);
  assert.equal(d1.rows('SELECT * FROM ad_audit WHERE actor_id = ?', ADMIN).length, 0);

  const again = setup();
  await ingest(await signed(batchBody()), again.env, again.ctx, {});
  const later = Math.floor(Date.now() / 1000) + 31 * 86_400;
  const removed = await cleanupOld(again.env.DB, later);
  assert.equal(removed.runs, 1);
  assert.equal(removed.findings, 1);
  assert.equal(again.d1.rows('SELECT * FROM ad_runs').length, 0);
});

test('daily digest: one message per admin with new findings, none for others', async () => {
  const { env, ctx } = setup();
  await ingest(await signed(batchBody()), env, ctx, {});
  sent = [];
  const { core, api } = botCore(env);
  await dailyDigest(core);
  const msgs = api.sent() as { text: string }[];
  assert.equal(msgs.length, 1);
  assert.match(String(msgs[0]!.text), /1 high/);
});
