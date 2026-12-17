import { test } from 'node:test';
import assert from 'node:assert/strict';
import { basics, createBot, handleCallbackQuery, handleMessage, useBot, type Env } from '@workers-lab/engine';
import { fakeCallback, fakeCore, fakeMessage } from '../../../../workers-engine/tests/fixtures/telegram';
import authdiff, { dailyDigest } from '../module';
import { agentKeyFor, expectedSignature, ingest } from '../ingest';
import { runButtons } from '../notify';
import { matrixText } from '../format';
import { getRun } from '../store';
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
  const key = o.key ?? (await agentKeyFor(KEY, admin));
  const sig = await expectedSignature(key, ts, nonce, admin, new TextEncoder().encode(body));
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

test('ingest: wrong key, the master key itself, stale or future timestamp and unknown admin all look the same (fail closed)', async () => {
  const { d1, env, ctx } = setup();
  const now = Math.floor(Date.now() / 1000);
  for (const req of [
    await signed(batchBody(), { key: 'wrong-key' }),
    await signed(batchBody(), { key: KEY }),
    await signed(batchBody(), { ts: now - 3600 }),
    await signed(batchBody(), { ts: now + 3600 }),
    await signed(batchBody(), { admin: '999' }),
  ]) {
    const res = await ingest(req, env, ctx, {});
    assert.equal(res.status, 401);
    assert.equal(((await res.json()) as { title: string }).title, 'UNAUTHORIZED');
  }
  assert.equal(d1.rows('SELECT * FROM ad_audit').length, 0, 'unauthenticated refusals write nothing');
  const closed = setup([HOST], { AUTHDIFF_AGENT_KEY: '' });
  assert.equal((await ingest(await signed(batchBody()), closed.env, closed.ctx, {})).status, 503);
  assert.equal(sent.length, 0);
});

test('ingest: one admin\'s derived key cannot submit in another admin\'s name', async () => {
  const { d1, env, ctx } = setup([HOST], { ADMIN_CHAT_IDS: `${ADMIN},7` });
  const keyOf7 = await agentKeyFor(KEY, '7');
  assert.equal((await ingest(await signed(batchBody(), { key: keyOf7, admin: String(ADMIN) }), env, ctx, {})).status, 401);
  assert.equal((await ingest(await signed(batchBody(), { key: keyOf7, admin: '7' }), env, ctx, {})).status, 200);
  assert.deepEqual(d1.rows('SELECT admin_id FROM ad_runs'), [{ admin_id: 7 }]);
});

test('ingest: a schema or token problem is 422 and audited', async () => {
  const { d1, env, ctx } = setup();
  const body = batchBody([rec({ req: 'b1', role: 'user_a', url: `http://${HOST}/api/x?token=1` })]);
  assert.equal((await ingest(await signed(body), env, ctx, {})).status, 422);
  assert.equal(d1.rows("SELECT * FROM ad_audit WHERE result = 'TOKEN_LIKE'").length, 1);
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
  const good = await signed(batchBody());
  const headers = new Headers(good.headers);
  headers.set('content-length', '999999');
  const req = new Request('https://w.example/m/authdiff/ingest', { method: 'POST', body: 'x', headers });
  assert.equal((await ingest(req, env, ctx, {})).status, 413);
  // a streamed body without Content-Length is cut while reading
  const big = new ReadableStream({ start(c) { for (let i = 0; i < 70; i++) c.enqueue(new Uint8Array(4096)); c.close(); } });
  const streamed = new Request('https://w.example/m/authdiff/ingest', { method: 'POST', body: big, headers: good.headers, duplex: 'half' } as RequestInit);
  assert.equal((await ingest(streamed, env, ctx, {})).status, 413);
});

test('ingest: at most 10 batches per admin per hour', async () => {
  const { env, ctx } = setup();
  const nonce = 'cd'.repeat(16);
  assert.equal((await ingest(await signed(batchBody(), { nonce }), env, ctx, {})).status, 200);
  for (let i = 0; i < 5; i++) assert.equal((await ingest(await signed(batchBody(), { nonce }), env, ctx, {})).status, 409);
  for (let i = 0; i < 9; i++) assert.equal((await ingest(await signed(batchBody()), env, ctx, {})).status, 200, 'replays did not spend the quota');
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

test('commands: findings never go to a group chat, even for an admin', async () => {
  const { env, ctx } = setup();
  await ingest(await signed(batchBody()), env, ctx, {});
  const { core, api, bot } = botCore(env);
  const group = { chat: { id: -100, type: 'group' as const } };
  await handleMessage(bot.registry, fakeMessage('/runs', group), core);
  await handleMessage(bot.registry, fakeMessage('/logs', group), core);
  const texts = api.sent().map((m) => String(m.text));
  assert.ok(texts.length >= 2);
  assert.ok(texts.every((t) => /private/i.test(t)), texts.join(' | '));
  assert.ok(!texts.some((t) => /BOLA|run /.test(t)));
});

test('cross-admin: another admin cannot read, triage or delete my run', async () => {
  const { d1, env, ctx } = setup([HOST], { ADMIN_CHAT_IDS: `${ADMIN},7` });
  await ingest(await signed(batchBody()), env, ctx, {});
  const run = d1.rows<{ id: string }>('SELECT id FROM ad_runs')[0]!.id;
  const finding = d1.rows<{ id: number }>('SELECT id FROM ad_findings')[0]!.id;
  const other = { from: { id: 7, is_bot: false, first_name: 'Eve' }, chat: { id: 7, type: 'private' as const } };
  const { core, api, bot } = botCore(env);
  await handleMessage(bot.registry, fakeMessage(`/matrix ${run}`, other), core);
  await handleMessage(bot.registry, fakeMessage(`/finding ${finding}`, other), core);
  await handleCallbackQuery(bot.registry, fakeCallback(`ad:t:${finding}:f`, { from: other.from, message: fakeMessage('x', other) }), core);
  await handleCallbackQuery(bot.registry, fakeCallback(`ad:dy:${run}`, { from: other.from, message: fakeMessage('x', other) }), core);
  assert.ok(!api.sent().some((m) => /BOLA_CONFIRMED/.test(String(m.text))));
  assert.equal(d1.rows<{ triage: string }>('SELECT triage FROM ad_findings')[0]!.triage, 'new');
  assert.equal(d1.rows('SELECT * FROM ad_runs').length, 1);

  const matrix = bot.endpoints.get('ad_matrix')!;
  const epCtx = (id: number) => ({ ...core, user: { id, is_bot: false, first_name: 'x' }, via: 'miniapp', email: null }) as never;
  await assert.rejects(matrix({ run }, epCtx(7)), /Run not found/);
  await assert.rejects(matrix({ run }, epCtx(1234)), /Admins only/);
  const mine = (await matrix({ run }, epCtx(ADMIN))) as { cells: unknown[]; findings: { req: string }[] };
  assert.equal(mine.findings[0]!.req, 'b1');
});

/** Two runs of the same admin: the first leaks user_a's basket to user_b, the retest after the fix refuses it. */
async function twoRuns() {
  const s = setup();
  await ingest(await signed(batchBody()), s.env, s.ctx, {});
  const fixed = batchBody([
    rec({ req: 'b1', role: 'user_a' }),
    rec({ req: 'b1', role: 'user_b', status: 403, body_len: 30, json_keys: ['error'], body_sha256: 'd'.repeat(64) }),
    rec({ req: 'b1', role: 'anon', status: 401, body_len: 20, json_keys: ['error'], body_sha256: 'c'.repeat(64) }),
  ]);
  await ingest(await signed(fixed), s.env, s.ctx, {});
  const ids = s.d1.rows<{ id: string }>('SELECT id FROM ad_runs ORDER BY rowid').map((r) => r.id);
  // both arrive in the same second in a test: make the order explicit
  s.d1.exec('UPDATE ad_runs SET created_at = 100 WHERE id = ?', ids[0]);
  s.d1.exec('UPDATE ad_runs SET created_at = 200 WHERE id = ?', ids[1]);
  return { ...s, first: ids[0]!, second: ids[1]! };
}

test('/compare: the latest two runs, or two given ids, show the fixed BOLA; the retest button does the same', async () => {
  const { d1, env, first, second } = await twoRuns();
  const { core, api, bot } = botCore(env);
  await handleMessage(bot.registry, fakeMessage('/compare'), core);
  const latest = String(api.sent().at(-1)?.text);
  assert.match(latest, new RegExp(`${first}</code> → <code>${second}`));
  assert.match(latest, /fixed 1 · 🆕 new 0 · ⚠️ still open 0/);
  assert.match(latest, /BOLA_CONFIRMED → 🟩 ENFORCED/);

  await handleMessage(bot.registry, fakeMessage(`/compare ${second} ${first}`), core);
  assert.equal(String(api.sent().at(-1)?.text), latest, 'the order comes from the run dates, not the arguments');

  await handleCallbackQuery(bot.registry, fakeCallback(`ad:r:${second}`), core);
  assert.equal(String(api.sent().at(-1)?.text), latest);
  await handleCallbackQuery(bot.registry, fakeCallback(`ad:r:${first}`), core);
  assert.match(String(api.sent().at(-1)?.text), /at least two runs/);

  await handleMessage(bot.registry, fakeMessage('/compare nope'), core);
  assert.match(String(api.sent().at(-1)?.text), /Usage/);
  assert.equal(d1.rows("SELECT * FROM ad_audit WHERE action = 'compare'").length, 3);
});

test('/compare: another admin\'s runs are "not found", and a group chat is refused', async () => {
  const { env, first, second } = await twoRuns();
  const other = { from: { id: 7, is_bot: false, first_name: 'Eve' }, chat: { id: 7, type: 'private' as const } };
  const twoAdmins = botCore({ ...env, ADMIN_CHAT_IDS: `${ADMIN},7` } as Env);
  await handleMessage(twoAdmins.bot.registry, fakeMessage(`/compare ${first} ${second}`, other), twoAdmins.core);
  assert.match(String(twoAdmins.api.sent().at(-1)?.text), /not found/i);
  const { core, api, bot } = botCore(env);
  await handleMessage(bot.registry, fakeMessage('/compare', { chat: { id: -100, type: 'group' as const } }), core);
  assert.match(String(api.sent().at(-1)?.text), /private/i);
});

test('/fix and the fix button: fixed advice always, the Workers AI part only from finding facts', async () => {
  const s = setup();
  await ingest(await signed(batchBody()), s.env, s.ctx, {});
  const id = s.d1.rows<{ id: number }>('SELECT id FROM ad_findings')[0]!.id;

  const noAi = botCore(s.env);
  await handleMessage(noAi.bot.registry, fakeMessage(`/fix ${id}`), noAi.core);
  const plain = String(noAi.api.sent().at(-1)?.text);
  assert.match(plain, /owner_id/);
  assert.match(plain, /API1:2023/);
  assert.ok(!plain.includes('Workers AI'));

  const seen: string[] = [];
  const ai = { run: async (_m: string, input: { messages: { content: string }[] }) => {
    seen.push(input.messages.map((m) => m.content).join('\n'));
    return { response: 'Check that the basket belongs to the session user; answer 404 otherwise.' };
  } };
  const withAi = botCore({ ...s.env, AI: ai } as unknown as Env);
  await handleCallbackQuery(withAi.bot.registry, fakeCallback(`ad:x:${id}`), withAi.core);
  const text = String(withAi.api.sent().at(-1)?.text);
  assert.match(text, /Workers AI/);
  assert.match(text, /belongs to the session user/);
  assert.equal(seen.length, 1);
  assert.match(seen[0]!, /BOLA_CONFIRMED/);
  assert.ok(!seen[0]!.includes('a'.repeat(64)) && !seen[0]!.includes('Products'), 'no hash or key name reaches the model');

  const broken = botCore({ ...s.env, AI: { run: async () => { throw new Error('quota'); } } } as unknown as Env);
  await handleMessage(broken.bot.registry, fakeMessage(`/fix ${id}`), broken.core);
  assert.match(String(broken.api.sent().at(-1)?.text), /owner_id/, 'an AI error falls back to the fixed advice');

  await handleMessage(noAi.bot.registry, fakeMessage('/fix abc'), noAi.core);
  assert.match(String(noAi.api.sent().at(-1)?.text), /Usage/);
});

test('callbacks: a crafted triage code like toString is ignored', async () => {
  const { d1, env, ctx } = setup();
  await ingest(await signed(batchBody()), env, ctx, {});
  const finding = d1.rows<{ id: number }>('SELECT id FROM ad_findings')[0]!.id;
  const { core, bot } = botCore(env);
  await handleCallbackQuery(bot.registry, fakeCallback(`ad:t:${finding}:toString`), core);
  assert.equal(d1.rows<{ triage: string }>('SELECT triage FROM ad_findings')[0]!.triage, 'new');
});

test('Mini App: the button opens /tg/app/ and labels are escaped in Telegram text', async () => {
  const { d1, env, ctx } = setup([HOST], { PUBLIC_URL: 'https://authdiff.example.workers.dev' });
  const body = JSON.stringify({ ...JSON.parse(batchBody()), label: '<script>alert(1)</script>' });
  await ingest(await signed(body), env, ctx, {});
  const run = (await getRun(env.DB, ADMIN, d1.rows<{ id: string }>('SELECT id FROM ad_runs')[0]!.id))!;
  const rows = runButtons(env, run, (k) => k);
  assert.equal(rows[0]![0]!.webApp, `https://authdiff.example.workers.dev/tg/app/?run=${run.id}`);
  const text = matrixText(run);
  assert.ok(!text.includes('<script>'));
  assert.ok(text.includes('&lt;script&gt;'));
});

test('Mini App upload: empty is 400, a parsed object is accepted, scope still applies', async () => {
  const { env } = setup();
  const { core, bot } = botCore(env);
  const upload = bot.endpoints.get('ad_upload')!;
  const epCtx = { ...core, user: { id: ADMIN, is_bot: false, first_name: 'x' }, via: 'miniapp', email: null } as never;
  await assert.rejects(upload({}, epCtx), /Paste a batch/);
  const ok = (await upload({ batch: JSON.parse(batchBody()) }, epCtx)) as { ok: boolean };
  assert.equal(ok.ok, true);
  const empty = setup([]);
  const c2 = botCore(empty.env);
  const refused = (await c2.bot.endpoints.get('ad_upload')!({ batch: JSON.parse(batchBody()) }, { ...c2.core, user: { id: ADMIN, is_bot: false, first_name: 'x' }, via: 'miniapp', email: null } as never)) as { code: string };
  assert.equal(refused.code, 'SCOPE_EMPTY');
});
