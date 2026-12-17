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
import { GENESIS, inScope, nextLink, parseScopeEntry, parseTarget, verifyChain, type ChainSeal } from '../vault';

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

function setup(extra: Record<string, string> = { VAULT_LINK_SECRET: SECRET }, opts: { queueFails?: boolean } = {}) {
  const { db, raw } = sqliteD1();
  const kv = fakeKv();
  const bot = createBot([basics, vault]);
  const queued: { name: string; input: unknown }[] = [];
  const env = {
    DB: db, CACHE: kv as unknown as KVNamespace, ADMIN_CHAT_IDS: `${ADMIN},${OTHER_ADMIN}`, PUBLIC_URL: 'https://vault.example.test', ...extra,
    TASKS: { send: async (m: { name: string; input: unknown }) => void queued.push(m) },
  } as unknown as Partial<Env>;
  const { core, api } = fakeCore(env);
  const enqueue = async (name: string, input: unknown) => {
    if (opts.queueFails) throw new Error('queue unavailable');
    queued.push({ name, input });
  };
  const botCore = { ...core, bot, enqueue };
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
  const seal: ChainSeal = { v: 3, sha256: SHA, code: 'acme', target: 'web.lab.acme.test', label: 'report', key: SECRET };
  const a = await nextLink(null, 'abc', 'sealed', 1, 1, 100, seal);
  const b = await nextLink(a, 'abc', 'transferred', 2, 2, 200, seal);
  assert.equal(a.prev_hash, GENESIS);
  assert.equal(await verifyChain([a, b], seal), -1);
  assert.equal(await verifyChain([a, { ...b, holder: 9 }], seal), 1);
  assert.equal(await verifyChain([a, b], { ...seal, sha256: 'b'.repeat(64) }), 0);
  // the item's metadata is bound too: an edited target or label breaks the chain
  assert.equal(await verifyChain([a, b], { ...seal, target: 'other.lab.acme.test' }), 0);
  assert.equal(await verifyChain([a, b], { ...seal, label: 'edited' }), 0);
  // keyed: without the secret (or with another one) nobody can recompute or forge the chain
  assert.equal(await verifyChain([a, b], { ...seal, key: 'another-key' }), 0);
  const forged = await nextLink(null, 'abc', 'sealed', 1, 1, 100, { ...seal, v: 2 });
  assert.equal(await verifyChain([forged], seal), 0);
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

// ── review fixes (Sourcery findings on PR #131) ─────────────────────────────────────────────────────────────

const auditOf = (s: ReturnType<typeof setup>, action: string) =>
  s.rows<{ outcome: string }>('SELECT outcome FROM ev_audit WHERE action = ? ORDER BY id', action).map((r) => r.outcome);

test('evidence-vault: edited item metadata or holder breaks the keyed chain; text claims are hashed', async () => {
  const s = setup();
  await ready(s);
  await s.say(`/seal acme web.lab.acme.test ${SHA} report`);
  const id = s.rows<{ id: string; chain_v: number }>('SELECT id, chain_v FROM ev_items')[0]!;
  assert.equal(id.chain_v, 3);
  await s.say(`/verify_custody ${id.id}`);
  assert.match(s.last(), /intact[\s\S]*Chain head: <code>[0-9a-f]{16}<\/code>/);
  assert.equal(/not keyed/.test(s.last()), false);

  s.raw.prepare("UPDATE ev_items SET target = 'other.lab.acme.test' WHERE id = ?").run(id.id);
  await s.say(`/verify_custody ${id.id}`);
  assert.match(s.last(), /broken at link 1/);
  s.raw.prepare("UPDATE ev_items SET target = 'web.lab.acme.test', holder = 999 WHERE id = ?").run(id.id);
  await s.say(`/verify_custody ${id.id}`);
  assert.match(s.last(), /holder does not match the chain/);

  // /verify_custody <id> <text> hashes the text, like tgcloud
  s.raw.prepare('UPDATE ev_items SET holder = ? WHERE id = ?').run(ADMIN, id.id);
  await s.say(`/verify_custody ${id.id} some note text`);
  assert.match(s.last(), /MISMATCH/);
});

test('evidence-vault: legacy (v1) rows still verify and say they are not keyed', async () => {
  const s = setup();
  await ready(s);
  await s.say(`/seal acme web.lab.acme.test ${SHA} report`);
  const id = s.rows<{ id: string }>('SELECT id FROM ev_items')[0]!.id;
  const link = await nextLink(null, id, 'sealed', ADMIN, ADMIN, 100, { v: 1, sha256: SHA, code: '', target: '', label: '' });
  s.raw.prepare('UPDATE ev_items SET chain_v = 1 WHERE id = ?').run(id);
  s.raw.prepare('UPDATE ev_custody SET at = 100, hash = ? WHERE evidence_id = ?').run(link.hash, id);
  await s.say(`/verify_custody ${id}`);
  assert.match(s.last(), /intact[\s\S]*not keyed/);
});

test('evidence-vault: a claimed digest never skips re-hashing the stored file', async () => {
  const s = setup();
  await ready(s);
  const bytes = new TextEncoder().encode('scan');
  s.api.getFile = (async () => ({ file_id: 'f1', file_path: 'documents/scan.txt' })) as typeof s.api.getFile;
  s.api.downloadFile = (async () => bytes.buffer) as typeof s.api.downloadFile;
  await s.say('/upload acme 10.10.0.7 nmap scan');
  await s.say('', ADMIN, { text: undefined, document: { file_id: 'f1', file_size: bytes.byteLength } } as Partial<Message>);
  const item = s.rows<{ id: string; sha256: string }>('SELECT id, sha256 FROM ev_items')[0]!;
  s.kv.map.set(`ev:blob:${item.id}`, new TextEncoder().encode('edited').buffer);
  await s.say(`/verify_custody ${item.id} ${item.sha256}`); // the right digest, but the stored bytes changed
  assert.match(s.last(), /MISMATCH/);
  s.kv.map.delete(`ev:blob:${item.id}`);
  await s.say(`/verify_custody ${item.id} ${item.sha256}`);
  assert.match(s.last(), /stored content missing/);
});

test('evidence-vault: scope removed or /forget during an upload: nothing is sealed and the bytes are deleted', async () => {
  for (const during of ['scope_remove', 'forget'] as const) {
    const s = setup();
    await ready(s);
    s.api.getFile = (async () => ({ file_id: 'f1', file_path: 'documents/scan.txt' })) as typeof s.api.getFile;
    s.api.downloadFile = (async () => {
      if (during === 'scope_remove') await s.say('/scope_remove acme 10.10.0.0/24', OTHER_ADMIN);
      else await vault.forget!(s.env.DB, ADMIN);
      return new TextEncoder().encode('scan').buffer;
    }) as typeof s.api.downloadFile;
    // the engagement and scope belong to another admin, so forget alone does not remove them
    if (during === 'forget') s.raw.prepare('UPDATE ev_engagements SET created_by = ?').run(OTHER_ADMIN);
    if (during === 'forget') s.raw.prepare('UPDATE ev_scope SET added_by = ?').run(OTHER_ADMIN);
    await s.say('/upload acme 10.10.0.7 nmap scan');
    await s.say('', ADMIN, { text: undefined, document: { file_id: 'f1', file_size: 4 } } as Partial<Message>);
    assert.equal(s.rows('SELECT * FROM ev_items').length, 0, during);
    assert.equal(s.rows('SELECT * FROM ev_custody').length, 0, during);
    assert.equal(s.kv.map.size, 0, during);
    assert.match(s.last(), /changed meanwhile/, during);
  }
});

test('evidence-vault: unknown engagements and malformed input are refused and audited', async () => {
  const s = setup();
  await ready(s);
  await s.say(`/seal nope web.lab.acme.test ${SHA} report`);
  assert.match(s.last(), /No such engagement/);
  await s.say('/seal acme web.lab.acme.test not-a-digest report');
  assert.match(s.last(), /64 hex/);
  assert.deepEqual(auditOf(s, 'seal'), ['refused_no_engagement', 'refused_invalid']);
  await s.say(`/seal acme 8.8.8.8 ${SHA} report`);
  assert.deepEqual(auditOf(s, 'seal').at(-1), 'refused_out_of_scope'); // audited once, not twice
  assert.equal(auditOf(s, 'seal').length, 3);
});

test('evidence-vault: an undeliverable transfer prompt cancels the request and tells the sender', async () => {
  const s = setup();
  await ready(s);
  await s.say(`/seal acme web.lab.acme.test ${SHA} report`);
  const id = s.rows<{ id: string }>('SELECT id FROM ev_items')[0]!.id;
  const send = s.api.sendMessage.bind(s.api);
  s.api.sendMessage = (async (p: { chat_id: number }) => {
    if (p.chat_id === OTHER_ADMIN) throw new Error('Forbidden: bot was blocked by the user');
    return send(p as never);
  }) as typeof s.api.sendMessage;
  await s.say(`/transfer ${id} ${OTHER_ADMIN}`);
  assert.match(s.last(), /Could not message/);
  assert.equal(s.rows('SELECT * FROM ev_transfers').length, 0);
  assert.deepEqual(auditOf(s, 'transfer_request'), ['refused_recipient_unreachable']);
});

test('evidence-vault: the tamper alert reaches admins even when the queue fails', async () => {
  const s = setup(undefined, { queueFails: true });
  await ready(s);
  await s.say(`/seal acme web.lab.acme.test ${SHA} report`);
  const id = s.rows<{ id: string }>('SELECT id FROM ev_items')[0]!.id;
  await s.say(`/verify_custody ${id} ${'b'.repeat(64)}`);
  assert.match(s.last(), /MISMATCH/); // the verdict still reaches the caller
  const alerts = s.api.sent().filter((p) => String(p.text).startsWith('🚨'));
  assert.deepEqual(alerts.map((p) => p.chat_id).sort(), [ADMIN, OTHER_ADMIN].sort());
});

test('evidence-vault: reviewer links: tampered files are withheld and alerted, outages refund the open', async () => {
  const s = setup();
  await ready(s);
  const bytes = new TextEncoder().encode('scan');
  s.api.getFile = (async () => ({ file_id: 'f1', file_path: 'documents/scan.txt' })) as typeof s.api.getFile;
  s.api.downloadFile = (async () => bytes.buffer) as typeof s.api.downloadFile;
  await s.say('/upload acme 10.10.0.7 nmap scan');
  await s.say('', ADMIN, { text: undefined, document: { file_id: 'f1', file_size: 4 } } as Partial<Message>);
  const id = s.rows<{ id: string }>('SELECT id FROM ev_items')[0]!.id;
  await s.say(`/share ${id} 10`);
  const url = s.last().match(/https:\/\/\S+/)![0];
  const [, link, exp, sig] = url.match(/\/r\/([0-9a-f]+)\/(\d+)\/([0-9a-f]+)$/)!;
  const open = (q = '') => reviewRoute(new Request(`${url}${q}`), s.env, {}, { link: link!, exp: exp!, sig: sig! });

  assert.equal((await open('?download=1')).status, 200); // intact: the file
  s.raw.prepare('UPDATE ev_custody SET holder = 999 WHERE evidence_id = ?').run(id); // break the chain only
  const res = await open('?download=1');
  assert.equal(res.status, 409);
  assert.equal(((await res.json()) as { custody: { intact: boolean } }).custody.intact, false);
  assert.match(String((s.queued.at(-1)?.input as { text: string }).text), /custody proof FAILED/);

  // a dependency failure is a 503, not "gone", and the open is given back
  const uses = () => s.rows<{ uses: number }>('SELECT uses FROM ev_links')[0]!.uses;
  const before = uses();
  const get = s.kv.get;
  s.kv.get = async () => { throw new Error('KV down'); };
  assert.equal((await open()).status, 503);
  s.kv.get = get;
  assert.equal(uses(), before);
});

test('evidence-vault: /forget clears a whole engagement it owns, keeps a shared one, and purges files at night', async () => {
  const s = setup();
  await ready(s);
  await s.say('/scope_add acme web.other.test', OTHER_ADMIN); // a teammate's scope in ADMIN's engagement
  s.kv.map.set('ev:blob:aaaaaaaaaaaa', 'x');
  await s.say(`/seal acme web.lab.acme.test ${SHA} report`);
  s.raw.prepare("UPDATE ev_items SET has_blob = 1, id = 'aaaaaaaaaaaa'").run();
  await vault.forget!(s.env.DB, ADMIN);
  assert.equal(s.rows('SELECT * FROM ev_scope').length, 0); // re-creating "acme" starts with an empty scope
  assert.equal(s.rows('SELECT * FROM ev_engagements').length, 0);
  await vault.cleanup!({ env: s.env } as never);
  assert.equal(s.kv.map.size, 0);
  assert.equal(s.rows('SELECT * FROM ev_purge').length, 0);

  // shared: a teammate's evidence keeps the engagement for the team, without the creator's id
  const t = setup();
  await ready(t);
  await t.say(`/seal acme web.lab.acme.test ${SHA} teammate`, OTHER_ADMIN);
  await vault.forget!(t.env.DB, ADMIN);
  assert.deepEqual(t.rows<{ created_by: number }>('SELECT created_by FROM ev_engagements').map((r) => r.created_by), [0]);
  assert.equal(t.rows('SELECT * FROM ev_items').length, 1);
});

test('evidence-vault: cleanup sweeps the vault rate-limit counters the engine sweep misses', async () => {
  const s = setup();
  await ready(s);
  s.raw.prepare("INSERT INTO counters (key, win, hits) VALUES ('ev:42', 1, 1), ('ev:link:badsig', 1, 1), ('other:1', 1, 1)").run();
  await vault.cleanup!({ env: s.env } as never);
  const keys = s.rows<{ key: string; win: number }>('SELECT key, win FROM counters WHERE win = 1').map((r) => r.key);
  assert.deepEqual(keys, ['other:1']);
});
