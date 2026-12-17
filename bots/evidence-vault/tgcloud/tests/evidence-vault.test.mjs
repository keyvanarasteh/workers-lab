import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { calls, db, kv, queued, reset, sent } from '../../../../workers-engine-tgcloud/testing/register.mjs';

const { bot } = await import('../tgcloud/lib/config.js');
const { sha256 } = await import('../tgcloud/lib/sha256.js');
const { inScope, nextLink, verifyChain, parseScopeEntry, parseTarget } = await import('../tgcloud/lib/vault.js');
const { audit, custody, engagements, items, scope, transfers } = await import('../tgcloud/schema.js');
const { default: vaultEndpoint } = await import('../tgcloud/endpoints/vault.js');
const { default: alert } = await import('../tgcloud/tasks/alert.js');
const { default: cleanup } = await import('../tgcloud/tasks/cleanup.js');

const ADMIN = 42;
const OTHER = 77;
const STRANGER = 5;
const SHA = 'a'.repeat(64);

beforeEach(reset);

const say = (text, id = ADMIN) => bot.message({ text, from: { id }, chat: { id, type: 'private' } });
const click = (data, id = ADMIN) => bot.callbackQuery({ id: 'q', data, from: { id }, message: { chat: { id } } });
const last = () => sent().at(-1)?.text ?? '';
const outcomes = async (action) =>
  (await db.select().from(audit).all()).filter((r) => r.action === action).sort((a, b) => (a.id < b.id ? -1 : 1)).map((r) => `${r.outcome}:${r.target}`);
const admins = () => kv.set('admin:ids', [ADMIN, OTHER]);
const ready = async () => {
  await admins();
  await say('/engagement acme ACME internal lab test');
  await say('/scope_add acme *.lab.acme.test');
  await say('/scope_add acme 10.10.0.0/24');
};

test('sha256 matches node:crypto, including UTF-8 text', () => {
  for (const s of ['', 'abc', 'Kanıt zinciri — ğüşiöç 🔒', 'x'.repeat(1000)]) {
    assert.equal(sha256(s), createHash('sha256').update(s, 'utf8').digest('hex'));
  }
});

test('scope check fails closed; chain detects an edited link', () => {
  assert.equal(inScope('web.lab.acme.test', []), false);
  assert.equal(inScope('web.lab.acme.test', ['*.lab.acme.test']), true);
  assert.equal(inScope('lab.acme.test', ['*.lab.acme.test']), false);
  assert.equal(inScope('10.10.0.9', ['10.10.0.0/24']), true);
  assert.equal(inScope('10.10.1.9', ['10.10.0.0/24']), false);
  assert.throws(() => parseScopeEntry('0.0.0.0/0'), /too wide/);
  const a = nextLink(null, 'abc', 'sealed', 1, 1, 100, SHA);
  const b = nextLink(a, 'abc', 'transferred', 2, 2, 200, SHA);
  assert.equal(verifyChain([a, b], SHA), -1);
  assert.equal(verifyChain([a, { ...b, holder: 9 }], SHA), 1);
});

test('non-admins are refused (no admin list = closed to everyone) and the refusal is audited', async () => {
  await say(`/seal acme web.lab.acme.test ${SHA} report`, STRANGER);
  assert.equal(last(), 'Admins only.');
  await say('/engagement acme ACME'); // no admin list stored yet: fail closed
  assert.equal(last(), 'Admins only.');
  assert.equal(await db.$count(engagements), 0);
  assert.deepEqual(await outcomes('seal'), ['refused_not_admin:null']);
});

test('empty scope refuses, out-of-scope refuses, in-scope seals with chain link #1', async () => {
  await admins();
  await say('/engagement acme ACME internal lab test');
  await say(`/seal acme web.lab.acme.test ${SHA} nmap summary`);
  assert.match(last(), /scope is empty/);
  await say('/scope_add acme *.lab.acme.test');
  await say(`/seal acme scanme.nmap.org ${SHA} nmap summary`);
  assert.match(last(), /not in the acme scope/);
  assert.equal(await db.$count(items), 0);
  await say(`/seal acme web.lab.acme.test ${SHA} nmap summary`);
  assert.match(last(), /Sealed/);
  assert.equal(await db.$count(items), 1);
  assert.equal(await db.$count(custody), 1);
  assert.deepEqual(await outcomes('seal'), [
    'refused_empty_scope:web.lab.acme.test', 'refused_out_of_scope:scanme.nmap.org', 'ok:web.lab.acme.test',
  ]);
});

test('/note keeps only the digest; verify_custody checks text, digests and the chain, and alerts on tamper', async () => {
  await ready();
  await say('/note acme 10.10.0.7 Found SSH with password auth on 10.10.0.7');
  const [item] = await db.select().from(items).all();
  assert.equal(item.sha256, sha256('Found SSH with password auth on 10.10.0.7'));
  assert.doesNotMatch(JSON.stringify(item), /password auth/);

  await say(`/verify_custody ${item.id} Found SSH with password auth on 10.10.0.7`);
  assert.match(last(), /intact[\s\S]*matches/);
  await say(`/verify_custody ${item.id} Found SSH with key auth`);
  assert.match(last(), /MISMATCH/);
  assert.equal(queued[0].name, 'alert');

  const [link] = await db.select().from(custody).all();
  await db.delete(custody).run();
  await db.insert(custody).values({ ...link, holder: 999 }).run();
  await say(`/verify_custody ${item.id}`);
  assert.match(last(), /broken at link 1/);

  await alert(queued[0].input);
  assert.deepEqual(sent().slice(-2).map((m) => m.chat_id), [ADMIN, OTHER]);
});

test('custody moves only when the recipient accepts', async () => {
  await ready();
  await say(`/seal acme web.lab.acme.test ${SHA} creds screenshot`);
  const [item] = await db.select().from(items).all();
  await say(`/transfer ${item.id} ${ADMIN}`);
  assert.match(last(), /another admin/);
  await say(`/transfer ${item.id} ${STRANGER}`);
  assert.match(last(), /another admin/);
  await say(`/transfer ${item.id} ${OTHER}`);
  assert.match(last(), /Transfer request sent/);
  const [t] = await db.select().from(transfers).all();

  await click(`ev:ok:${t.id}`, ADMIN);
  assert.match(last(), /Only the recipient/);
  await click(`ev:ok:${t.id}`, OTHER);
  assert.equal((await db.select().from(items).all())[0].holder, OTHER);
  assert.equal(await db.$count(custody), 2);
  await say(`/verify_custody ${item.id} ${SHA}`, OTHER);
  assert.match(last(), /intact/);
  await say(`/transfer ${item.id} ${OTHER}`, ADMIN);
  assert.match(last(), /Only the current holder/);
});

test('two accepts of one transfer move custody once', async () => {
  await ready();
  await say(`/seal acme web.lab.acme.test ${SHA} creds screenshot`);
  const [item] = await db.select().from(items).all();
  await say(`/transfer ${item.id} ${OTHER}`);
  const [t] = await db.select().from(transfers).all();
  await Promise.all([click(`ev:ok:${t.id}`, OTHER), click(`ev:ok:${t.id}`, OTHER)]);
  assert.equal(await db.$count(custody), 2);
  assert.equal((await db.select().from(items).all())[0].holder, OTHER);
});

test('Mini App endpoint answers admins only', async () => {
  await ready();
  await say(`/seal acme web.lab.acme.test ${SHA} report`);
  assert.equal((await vaultEndpoint({}, { initData: { user: { id: ADMIN } } })).items.length, 1);
  assert.deepEqual(await vaultEndpoint({}, { initData: { user: { id: STRANGER } } }), { error: 'admins_only' });
});

test('/forget deletes everything the admin stored; cleanup removes old rows', async () => {
  await ready();
  await say(`/seal acme web.lab.acme.test ${SHA} report`);
  await click('forget:confirm');
  for (const t of [items, custody, scope, engagements, audit]) assert.equal(await db.$count(t), 0);

  await db.insert(items).values([
    { id: 'old', code: 'c', target: 't', label: 'l', sha256: SHA, holder: 1, createdBy: 1, createdAt: 0 },
    { id: 'new', code: 'c', target: 't', label: 'l', sha256: SHA, holder: 1, createdBy: 1, createdAt: Math.floor(Date.now() / 1000) },
  ]).run();
  await cleanup();
  assert.deepEqual((await db.select().from(items).all()).map((i) => i.id), ['new']);
});

// ── review fixes (Sourcery findings on PR #131) ─────────────────────────────────────────────────────────────

const actionOutcomes = async (action) => (await outcomes(action)).map((o) => o.split(':')[0]);
const onlyItem = async () => (await db.select().from(items).all())[0];

test('IPv6 targets and CIDRs are accepted and compared in one canonical form', () => {
  assert.equal(parseTarget('2001:0DB8::0001'), '2001:db8::1');
  assert.equal(parseScopeEntry('2001:db8:0:0::/64'), '2001:db8::/64');
  assert.equal(inScope('2001:db8::1', ['2001:db8::/64']), true);
  assert.equal(inScope('2001:db8:0:1::1', ['2001:db8::/64']), false);
  assert.equal(inScope(parseTarget('::ffff:10.10.0.7'), [parseScopeEntry('::ffff:10.10.0.7')]), true);
  assert.throws(() => parseTarget('2001:db8::1::2'), /host name or an IP/);
  assert.throws(() => parseScopeEntry('2001:db8::/4'), /too wide/);
});

test('edited target, label or holder is reported; the chain head is sent as an outside anchor', async () => {
  await ready();
  await say(`/seal acme web.lab.acme.test ${SHA} report`);
  assert.match(last(), /head <code>[0-9a-f]{16}<\/code>/);
  const item = await onlyItem();
  const edit = (set) => db.insert(items).values({ ...item, ...set }).onConflictDoUpdate({ target: items.id, set }).run();

  await edit({ target: 'other.lab.acme.test' });
  await say(`/verify_custody ${item.id}`);
  assert.match(last(), /broken at link 1/);
  await edit({ target: item.target, label: 'edited' });
  await say(`/verify_custody ${item.id}`);
  assert.match(last(), /broken at link 1/);
  await edit({ label: item.label, holder: 999 });
  await say(`/verify_custody ${item.id}`);
  assert.match(last(), /holder does not match the chain/);
  await edit({ holder: ADMIN });
  await say(`/verify_custody ${item.id}`);
  assert.match(last(), /intact[\s\S]*Chain head: <code>[0-9a-f]{16}<\/code>/);
});

test('/note is audited as note; /evidence filters by engagement', async () => {
  await ready();
  await say('/engagement beta Beta lab');
  await say('/scope_add beta *.beta.test');
  await say('/note acme web.lab.acme.test admin panel found');
  await say(`/seal beta www.beta.test ${SHA} beta report`);
  assert.deepEqual(await actionOutcomes('note'), ['ok']);
  assert.deepEqual(await actionOutcomes('seal'), ['ok']);
  await say('/evidence beta');
  assert.match(last(), /beta report/);
  assert.equal(/text note/.test(last()), false);
});

test('unknown engagements and malformed input are refused and audited once', async () => {
  await ready();
  await say(`/seal nope web.lab.acme.test ${SHA} report`);
  assert.match(last(), /No such engagement/);
  await say('/seal acme web.lab.acme.test not-a-digest report');
  await say(`/seal acme 8.8.8.8 ${SHA} report`);
  assert.deepEqual(await actionOutcomes('seal'), ['refused_no_engagement', 'refused_invalid', 'refused_out_of_scope']);
});

test('an undeliverable transfer prompt cancels the request and tells the sender', async () => {
  await ready();
  await say(`/seal acme web.lab.acme.test ${SHA} report`);
  const item = await onlyItem();
  const push = calls.push;
  calls.push = function (entry) {
    if (entry[0] === 'sendMessage' && entry[1].chat_id === OTHER) throw new Error('Forbidden: bot was blocked by the user');
    return push.call(this, entry);
  };
  try {
    await say(`/transfer ${item.id} ${OTHER}`);
  } finally {
    calls.push = push;
  }
  assert.match(last(), /Could not message/);
  assert.equal(await db.$count(transfers), 0);
  assert.deepEqual(await actionOutcomes('transfer_request'), ['refused_recipient_unreachable']);
});

test('/forget clears an engagement it owns with all its scope, but keeps a shared one for the team', async () => {
  await ready();
  await say('/scope_add acme web.other.test', OTHER); // a teammate's entry in ADMIN's engagement
  await click('forget:confirm');
  assert.equal(await db.$count(scope), 0); // re-creating "acme" starts with an empty scope
  assert.equal(await db.$count(engagements), 0);

  await ready();
  await say(`/seal acme web.lab.acme.test ${SHA} teammate`, OTHER);
  await click('forget:confirm');
  assert.deepEqual((await db.select().from(engagements).all()).map((e) => e.createdBy), [0]);
  assert.equal(await db.$count(items), 1);
});

test('cleanup removes an expired item with its whole chain, also links added later', async () => {
  await ready();
  await say(`/seal acme web.lab.acme.test ${SHA} old`);
  const item = await onlyItem();
  const old = Math.floor(Date.now() / 1000) - 100 * 86_400;
  await db.insert(items).values({ ...item, createdAt: old }).onConflictDoUpdate({ target: items.id, set: { createdAt: old } }).run();
  await say(`/transfer ${item.id} ${OTHER}`);
  await click(`ev:ok:${(await db.select().from(transfers).all())[0].id}`, OTHER); // a recent link on an old item
  await cleanup();
  assert.equal(await db.$count(items), 0);
  assert.equal(await db.$count(custody), 0);
});
