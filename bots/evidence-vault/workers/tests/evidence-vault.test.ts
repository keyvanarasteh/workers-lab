import { test } from 'node:test';
import assert from 'node:assert/strict';
// @ts-expect-error -- the repo has no @types/node; the test runs on Node, where these exist
import { readdirSync, readFileSync } from 'node:fs';
// @ts-expect-error -- see above
import { join } from 'node:path';
// @ts-expect-error -- see above: an in-memory SQLite stands in for D1
import { DatabaseSync } from 'node:sqlite';
import { basics, createBot, handleCallbackQuery, handleMessage, sha256Hex, type Env, type Message } from '@workers-lab/engine';
import { fakeCallback, fakeCore, fakeMessage, fakeUser } from '../../../../workers-engine/tests/fixtures/telegram';
import vault, { reviewRoute } from '../module';
import { GENESIS, inScope, nextLink, parseScopeEntry, parseTarget, verifyChain } from '../vault';

declare const process: { cwd(): string };

const ADMIN = 42;
const OTHER_ADMIN = 77;
const STRANGER = 5;
const SECRET = 'test-link-key-not-real';

/** D1 over node:sqlite with the bot's real migrations, so every SQL statement of the module really runs. */
function sqliteD1() {
  const raw = new DatabaseSync(':memory:');
  const dir = join(process.cwd(), 'bots', 'evidence-vault', 'workers', 'migrations');
  for (const f of readdirSync(dir).filter((n: string) => n.endsWith('.sql')).sort()) raw.exec(readFileSync(join(dir, f), 'utf8'));
  const prepare = (sql: string) => {
    let binds: (string | number | null)[] = [];
    const st = {
      bind(...b: unknown[]) { binds = b.map((v) => (v === undefined ? null : v)) as typeof binds; return st; },
      async run() { const r = raw.prepare(sql).run(...binds); return { meta: { changes: Number(r.changes) }, results: [] }; },
      async first<T>() { return (raw.prepare(sql).get(...binds) ?? null) as T | null; },
      async all<T>() { return { results: raw.prepare(sql).all(...binds) as T[] }; },
    };
    return st;
  };
  const db = { prepare, async batch(stmts: { run(): Promise<unknown> }[]) { const out = []; for (const s of stmts) out.push(await s.run()); return out; } };
  return { db: db as unknown as D1Database, raw };
}

function fakeKv() {
  const map = new Map<string, ArrayBuffer | string>();
  const kv = {
    map,
    async get(k: string) { return map.get(k) ?? null; },
    async put(k: string, v: ArrayBuffer | string) { map.set(k, v); },
    async delete(k: string) { map.delete(k); },
  };
  return kv;
}

function setup(extra: Record<string, string> = { VAULT_LINK_SECRET: SECRET }) {
  const { db, raw } = sqliteD1();
  const kv = fakeKv();
  const bot = createBot([basics, vault]);
  const env = {
    DB: db, CACHE: kv as unknown as KVNamespace, ADMIN_CHAT_IDS: `${ADMIN},${OTHER_ADMIN}`, PUBLIC_URL: 'https://vault.example.test', ...extra,
  } as unknown as Partial<Env>;
  const { core, api } = fakeCore(env);
  const queued: { name: string; input: unknown }[] = [];
  const botCore = { ...core, bot, enqueue: async (name: string, input: unknown) => void queued.push({ name, input }) };
  const say = (text: string, from = ADMIN, o: Partial<Message> = {}) =>
    handleMessage(bot.registry, fakeMessage(text, { from: fakeUser({ id: from }), chat: { id: from, type: 'private' }, ...o }), botCore);
  const click = (data: string, from = ADMIN) => handleCallbackQuery(bot.registry, fakeCallback(data, { from: fakeUser({ id: from }) }), botCore);
  const texts = () => api.sent().map((p) => String(p.text));
  const last = () => texts().at(-1) ?? '';
  const rows = <T>(sql: string, ...b: (string | number)[]) => raw.prepare(sql).all(...b) as T[];
  return { env: botCore.env, api, kv, raw, queued, say, click, texts, last, rows };
}

const SHA = 'a'.repeat(64);
const ready = async (s: ReturnType<typeof setup>) => {
  await s.say('/engagement acme ACME internal lab test');
  await s.say('/scope_add acme *.lab.acme.test');
  await s.say('/scope_add acme 10.10.0.0/24');
};

test('evidence-vault: scope entries parse and the scope check fails closed', () => {
  assert.equal(parseScopeEntry('*.Lab.Acme.Test'), '*.lab.acme.test');
  assert.equal(parseScopeEntry('10.10.0.0/24'), '10.10.0.0/24');
  assert.throws(() => parseScopeEntry('0.0.0.0/0'), /too wide/);
  assert.throws(() => parseTarget('http://x'), /host name or an IP/);
  assert.equal(inScope('web.lab.acme.test', []), false);
  assert.equal(inScope('web.lab.acme.test', ['*.lab.acme.test']), true);
  assert.equal(inScope('lab.acme.test', ['*.lab.acme.test']), false);
  assert.equal(inScope('evil-lab.acme.test', ['*.lab.acme.test']), false);
  assert.equal(inScope('10.10.0.7', ['10.10.0.0/24']), true);
  assert.equal(inScope('10.10.1.7', ['10.10.0.0/24']), false);
});

test('evidence-vault: the custody chain detects an edited link', async () => {
  const a = await nextLink(null, 'abc', 'sealed', 1, 1, 100, SHA);
  const b = await nextLink(a, 'abc', 'transferred', 2, 2, 200, SHA);
  assert.equal(a.prev_hash, GENESIS);
  assert.equal(await verifyChain([a, b], SHA), -1);
  assert.equal(await verifyChain([a, { ...b, holder: 9 }], SHA), 1);
  assert.equal(await verifyChain([a, b], 'b'.repeat(64)), 0);
});

test('evidence-vault: a non-admin is refused and the refusal is audited', async () => {
  const s = setup();
  await s.say(`/seal acme web.lab.acme.test ${SHA} report`, STRANGER);
  assert.match(s.last(), /admins/i);
  assert.equal(s.rows('SELECT * FROM ev_items').length, 0);
  assert.deepEqual(s.rows<{ outcome: string }>('SELECT outcome FROM ev_audit').map((r) => r.outcome), ['refused_not_admin']);
});

test('evidence-vault: empty scope refuses everything, out-of-scope is refused, in-scope is sealed', async () => {
  const s = setup();
  await s.say('/engagement acme ACME internal lab test');
  await s.say(`/seal acme web.lab.acme.test ${SHA} nmap summary`);
  assert.match(s.last(), /scope is empty/);

  await s.say('/scope_add acme *.lab.acme.test');
  await s.say(`/seal acme www.google.com ${SHA} nmap summary`);
  assert.match(s.last(), /not in the <b>acme<\/b> scope/);
  assert.equal(s.rows('SELECT * FROM ev_items').length, 0);

  await s.say(`/seal acme web.lab.acme.test ${SHA} nmap summary`);
  assert.match(s.last(), /Sealed/);
  assert.equal(s.rows('SELECT * FROM ev_items').length, 1);
  assert.equal(s.rows('SELECT * FROM ev_custody').length, 1);
  const outcomes = s.rows<{ action: string; outcome: string; target: string | null }>('SELECT action, outcome, target FROM ev_audit WHERE action = ? ORDER BY id', 'seal');
  assert.deepEqual(outcomes.map((r) => `${r.outcome}:${r.target}`), [
    'refused_empty_scope:web.lab.acme.test', 'refused_out_of_scope:www.google.com', 'ok:web.lab.acme.test',
  ]);
});

test('evidence-vault: verify_custody reports intact, tampered digest and an edited chain; tamper alerts admins', async () => {
  const s = setup();
  await ready(s);
  await s.say(`/seal acme 10.10.0.7 ${SHA} memory dump`);
  const id = s.rows<{ id: string }>('SELECT id FROM ev_items')[0]!.id;

  await s.say(`/verify_custody ${id} ${SHA}`);
  assert.match(s.last(), /intact[\s\S]*matches/);
  assert.equal(s.queued.length, 0);

  await s.say(`/verify_custody ${id} ${'b'.repeat(64)}`);
  assert.match(s.last(), /MISMATCH/);
  assert.equal(s.queued[0]?.name, 'evAlert');

  s.raw.prepare('UPDATE ev_custody SET holder = 999 WHERE evidence_id = ?').run(id);
  await s.say(`/verify_custody ${id}`);
  assert.match(s.last(), /broken at link 1/);
});

test('evidence-vault: /upload hashes the file, keeps it, and verification recomputes it', async () => {
  const s = setup();
  await ready(s);
  const bytes = new TextEncoder().encode('Nmap scan report for 10.10.0.7\n22/tcp open ssh\n');
  s.api.getFile = (async () => ({ file_id: 'f1', file_path: 'documents/scan.txt' })) as typeof s.api.getFile;
  s.api.downloadFile = (async () => bytes.buffer) as typeof s.api.downloadFile;

  await s.say('/upload acme 8.8.8.8 scan');
  assert.match(s.last(), /not in the/);
  await s.say('/upload acme 10.10.0.7 nmap scan');
  assert.match(s.last(), /send the file/);
  await s.say('', ADMIN, { text: undefined, document: { file_id: 'f1', file_size: bytes.byteLength } } as Partial<Message>);
  const [item] = s.rows<{ id: string; sha256: string; has_blob: number }>('SELECT id, sha256, has_blob FROM ev_items');
  assert.equal(item!.sha256, await sha256Hex('Nmap scan report for 10.10.0.7\n22/tcp open ssh\n'));
  assert.equal(item!.has_blob, 1);

  await s.say(`/verify_custody ${item!.id}`);
  assert.match(s.last(), /SHA-256 matches/);
  s.kv.map.set(`ev:blob:${item!.id}`, new TextEncoder().encode('edited').buffer);
  await s.say(`/verify_custody ${item!.id}`);
  assert.match(s.last(), /MISMATCH/);
});

test('evidence-vault: custody moves only when the named recipient accepts', async () => {
  const s = setup();
  await ready(s);
  await s.say(`/seal acme web.lab.acme.test ${SHA} creds screenshot`);
  const id = s.rows<{ id: string }>('SELECT id FROM ev_items')[0]!.id;

  await s.say(`/transfer ${id} ${ADMIN}`);
  assert.match(s.last(), /recipient must be an admin/);
  await s.say(`/transfer ${id} ${STRANGER}`);
  assert.match(s.last(), /recipient must be an admin/);
  await s.say(`/transfer ${id} ${OTHER_ADMIN}`);
  assert.match(s.last(), /Transfer request sent/);
  const tid = s.rows<{ id: string }>('SELECT id FROM ev_transfers')[0]!.id;

  await s.click(`ev:ok:${tid}`, ADMIN); // the sender cannot approve their own transfer
  assert.equal(s.rows<{ holder: number }>('SELECT holder FROM ev_items')[0]!.holder, ADMIN);

  await s.click(`ev:ok:${tid}`, OTHER_ADMIN);
  assert.equal(s.rows<{ holder: number }>('SELECT holder FROM ev_items')[0]!.holder, OTHER_ADMIN);
  assert.equal(s.rows('SELECT * FROM ev_custody').length, 2);
  await s.say(`/verify_custody ${id} ${SHA}`, OTHER_ADMIN);
  assert.match(s.last(), /intact/);

  await s.say(`/transfer ${id} ${OTHER_ADMIN}`, ADMIN); // no longer the holder
  assert.match(s.last(), /Only the current holder/);
  const decided = s.rows<{ outcome: string }>('SELECT outcome FROM ev_audit WHERE action = ?', 'transfer_decide').map((r) => r.outcome);
  assert.deepEqual(decided, ['refused_not_recipient', 'accepted']);
});

test('evidence-vault: two accepts of one transfer move custody once (atomic claim)', async () => {
  const s = setup();
  await ready(s);
  await s.say(`/seal acme web.lab.acme.test ${SHA} creds screenshot`);
  const id = s.rows<{ id: string }>('SELECT id FROM ev_items')[0]!.id;
  await s.say(`/transfer ${id} ${OTHER_ADMIN}`);
  const tid = s.rows<{ id: string }>('SELECT id FROM ev_transfers')[0]!.id;
  await Promise.all([s.click(`ev:ok:${tid}`, OTHER_ADMIN), s.click(`ev:ok:${tid}`, OTHER_ADMIN)]);
  assert.equal(s.rows('SELECT * FROM ev_custody').length, 2);
  const decided = s.rows<{ outcome: string }>('SELECT outcome FROM ev_audit WHERE action = ?', 'transfer_decide').map((r) => r.outcome);
  assert.deepEqual(decided.sort(), ['accepted', 'refused_stale']);
});

test('evidence-vault: reviewer links are signed, expire, and are used up after three opens', async () => {
  const s = setup();
  await ready(s);
  await s.say(`/seal acme web.lab.acme.test ${SHA} report`);
  const id = s.rows<{ id: string }>('SELECT id FROM ev_items')[0]!.id;
  await s.say(`/share ${id} 10`);
  const url = s.last().match(/https:\/\/\S+/)![0];
  const [, link, exp, sig] = url.match(/\/r\/([0-9a-f]+)\/(\d+)\/([0-9a-f]+)$/)!;
  const open = (l = link!, e = exp!, g = sig!) => reviewRoute(new Request(`${url}`), s.env, {}, { link: l, exp: e, sig: g });

  const forged = await open(link, String(Number(exp) + 3600), sig);
  assert.equal(forged.status, 403);
  const first = await open();
  assert.equal(first.status, 200);
  assert.equal(first.headers.get('x-content-type-options'), 'nosniff');
  const body = (await first.json()) as { custody: { intact: boolean }; holder?: number };
  assert.equal(body.custody.intact, true);
  assert.equal(body.holder, undefined); // the outside reviewer gets no Telegram ids
  assert.equal((await open()).status, 200);
  assert.equal((await open()).status, 200);
  assert.equal((await open()).status, 410);
  const outcomes = s.rows<{ outcome: string }>('SELECT outcome FROM ev_audit WHERE action = ?', 'review_link').map((r) => r.outcome);
  assert.deepEqual(outcomes, ['refused_bad_signature', 'opened', 'opened', 'opened', 'refused_used_up']);

  // A flood of forged links is refused without per-link rows, and its audit rows are capped.
  for (let i = 0; i < 25; i++) assert.equal((await open(i.toString(16).padStart(18, '0'), exp, sig)).status, 403);
  const forgedRows = s.rows('SELECT * FROM ev_audit WHERE outcome = ?', 'refused_bad_signature').length;
  assert.equal(forgedRows, 10);
  const perLink = s.rows("SELECT * FROM counters WHERE key LIKE 'ev:link:%' AND key NOT IN ('ev:link:badsig', ?)", `ev:link:${link}`);
  assert.equal(perLink.length, 0);
});

test('evidence-vault: without VAULT_LINK_SECRET links are off and the route refuses', async () => {
  const s = setup({});
  await ready(s);
  await s.say(`/seal acme web.lab.acme.test ${SHA} report`);
  const id = s.rows<{ id: string }>('SELECT id FROM ev_items')[0]!.id;
  await s.say(`/share ${id}`);
  assert.match(s.last(), /links are off/);
  const res = await reviewRoute(new Request('https://vault.example.test/'), s.env, {}, { link: 'a'.repeat(18), exp: '9999999999', sig: 'b'.repeat(64) });
  assert.equal(res.status, 403);
});

test('evidence-vault: /forget deletes everything the user stored', async () => {
  const s = setup();
  await ready(s);
  await s.say(`/seal acme web.lab.acme.test ${SHA} report`);
  await vault.forget!(s.env.DB, ADMIN);
  for (const t of ['ev_items', 'ev_custody', 'ev_scope', 'ev_engagements', 'ev_audit']) {
    assert.equal(s.rows(`SELECT * FROM ${t}`).length, 0, t);
  }
});

test('evidence-vault: nightly cleanup drops evidence past retention and expired links', async () => {
  const s = setup({ VAULT_LINK_SECRET: SECRET, RETENTION_DAYS: '30' });
  await ready(s);
  await s.say(`/seal acme web.lab.acme.test ${SHA} old`);
  await s.say(`/seal acme web.lab.acme.test ${SHA} new`);
  s.raw.prepare("UPDATE ev_items SET created_at = 1 WHERE label = 'old'").run();
  const counts = await vault.cleanup!({ env: s.env } as never);
  assert.equal((counts as Record<string, number>).items, 1);
  assert.deepEqual(s.rows<{ label: string }>('SELECT label FROM ev_items').map((r) => r.label), ['new']);
});
