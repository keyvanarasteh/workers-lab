import { test } from 'node:test';
import assert from 'node:assert/strict';
// @ts-expect-error -- the repo has no @types/node; the test runs on Node, where these exist
import { readdirSync, readFileSync } from 'node:fs';
// @ts-expect-error -- see above
import { join } from 'node:path';
// @ts-expect-error -- see above: an in-memory SQLite stands in for D1
import { DatabaseSync } from 'node:sqlite';
// @ts-expect-error -- see above
import { createHash } from 'node:crypto';
import { basics, createBot, handleCallbackQuery, handleMessage, type Env, type Message } from '@workers-lab/engine';
import { fakeCallback, fakeCore, fakeMessage, fakeUser } from '../../../../workers-engine/tests/fixtures/telegram';
import guard, { checkEndpoint, feedHosts, rangeEndpoint, refreshFeed, sendTips } from '../module';
import { analyze, extractUrl, hostCandidates, matchRange, parseHost, parseSha1, registrableDomain } from '../phish';

declare const process: { cwd(): string };

const ADMIN = 42;
const USER = 5;

function sqliteD1() {
  const raw = new DatabaseSync(':memory:');
  const dir = join(process.cwd(), 'bots', 'phish-guard', 'workers', 'migrations');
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
  const map = new Map<string, string>();
  return {
    map,
    async get(k: string, type?: string) { const v = map.get(k); return v === undefined ? null : type === 'json' ? JSON.parse(v) : v; },
    async put(k: string, v: string) { map.set(k, v); },
    async delete(k: string) { map.delete(k); },
  };
}

function setup() {
  const { db, raw } = sqliteD1();
  const kv = fakeKv();
  const bot = createBot([basics, guard]);
  const env = { DB: db, CACHE: kv as unknown as KVNamespace, ADMIN_CHAT_IDS: `${ADMIN}`, PUBLIC_URL: 'https://guard.example.test' } as unknown as Partial<Env>;
  const { core, api } = fakeCore(env);
  const queued: { name: string; input: unknown }[] = [];
  const botCore = { ...core, bot, enqueue: async (name: string, input: unknown) => void queued.push({ name, input }) };
  const say = (text: string, from = USER, o: Partial<Message> = {}) =>
    handleMessage(bot.registry, fakeMessage(text, { from: fakeUser({ id: from }), chat: { id: from, type: 'private' }, ...o }), botCore);
  const click = (data: string, from = USER) => handleCallbackQuery(bot.registry, fakeCallback(data, { from: fakeUser({ id: from }) }), botCore);
  const texts = () => api.sent().map((p) => String(p.text ?? ''));
  const last = () => texts().at(-1) ?? '';
  const rows = <T>(sql: string, ...b: (string | number)[]) => raw.prepare(sql).all(...b) as T[];
  const taskCtx = { ...botCore, task: { name: 't', enqueuedAt: 0, attempts: 1 } } as never;
  const epCtx = (id = USER) => ({ ...botCore, user: { id, is_bot: false, first_name: 'U' }, via: 'miniapp', email: null }) as never;
  return { env: botCore.env, api, kv, raw, queued, say, click, texts, last, rows, taskCtx, epCtx };
}

const sha1 = (s: string) => createHash('sha1').update(s, 'utf8').digest('hex').toUpperCase() as string;

test('phish: domains, candidates and host parsing', () => {
  assert.equal(registrableDomain('a.b.garantibbva.com.tr'), 'garantibbva.com.tr');
  assert.equal(registrableDomain('login.garanti.com.tr.evil.xyz'), 'evil.xyz');
  assert.deepEqual(hostCandidates('a.b.evil.xyz'), ['a.b.evil.xyz', 'b.evil.xyz', 'evil.xyz']);
  assert.equal(parseHost('https://Evil.XYZ/path'), 'evil.xyz');
  assert.equal(parseHost('*.evil.xyz'), 'evil.xyz');
  assert.throws(() => parseHost('not a host'));
  assert.equal(extractUrl('look: paypa1-secure.com/verify now'), 'http://paypa1-secure.com/verify');
});

test('phish: heuristics flag classic tricks and leave real sites clean', () => {
  const at = analyze('https://login.microsoftonline.com@secure-auth.top/');
  assert.equal(at.host, 'secure-auth.top');
  assert.ok(at.reasons.includes('userinfo'));
  assert.equal(at.verdict, 'danger');

  const typo = analyze('https://paypa1-secure.com/verify');
  assert.ok(typo.reasons.includes('lookalike'));
  assert.equal(typo.brand, 'paypal');
  assert.notEqual(typo.verdict, 'clean');

  const ptt = analyze('http://ptt-kargo-takip.xyz/odeme');
  assert.ok(ptt.reasons.includes('brand_elsewhere') && ptt.reasons.includes('risky_tld'));
  assert.equal(ptt.verdict, 'danger');

  assert.ok(analyze('https://bit.ly/3abc').reasons.includes('shortener'));
  assert.ok(analyze('http://203.0.113.9/login').reasons.includes('ip_host'));
  assert.ok(analyze('https://xn--pypal-4ve.com/').reasons.includes('punycode'));

  for (const ok of ['https://www.paypal.com/signin', 'https://www.turkiye.gov.tr/', 'https://github.com/keyvanarasteh/workers-lab']) {
    assert.equal(analyze(ok).verdict, 'clean', ok);
  }
  assert.equal(analyze('https://evil.xyz', { blocked: true, allowed: false, feed: false }).verdict, 'danger');
  assert.equal(analyze('http://paypa1.xyz/login', { blocked: false, allowed: true, feed: false }).verdict, 'clean');
  assert.throws(() => analyze('javascript:alert(1)'));
  assert.throws(() => analyze(`https://x.test/${'a'.repeat(2100)}`), /too long/);
});

test('k-anonymity: only SHA-1 accepted, padding never matches', () => {
  const h = sha1('password123');
  assert.equal(parseSha1(h.toLowerCase()), h);
  assert.equal(parseSha1('password123'), null);
  const body = `${h.slice(5)}:251682\r\n${'0'.repeat(35)}:0\r\n`;
  assert.equal(matchRange(body, h), 251682);
  assert.equal(matchRange(body, sha1('another one')), 0);
  assert.equal(matchRange(`${'0'.repeat(35)}:0`, `ABCDE${'0'.repeat(35)}`), 0);
});

test('/check: analyzes without fetching, records host only, report button reaches admins', async () => {
  const s = setup();
  const realFetch = globalThis.fetch;
  let fetched = 0;
  globalThis.fetch = (async () => { fetched++; return new Response('x'); }) as typeof fetch;
  try {
    await s.say('/check https://paypa1-secure.com/verify?session=secret-token');
  } finally {
    globalThis.fetch = realFetch;
  }
  assert.equal(fetched, 0, 'the link must never be opened');
  assert.match(s.last(), /paypal|PayPal/i);
  const checks = s.rows<{ host: string; verdict: string }>('SELECT host, verdict FROM pg_checks');
  assert.deepEqual(checks.map((c) => c.host), ['paypa1-secure.com']);
  assert.ok(!JSON.stringify(s.rows('SELECT * FROM pg_checks')).includes('secret-token'), 'no path or query stored');

  const id = s.rows<{ id: number }>('SELECT id FROM pg_checks')[0]!.id;
  await s.click(`pg:r:${id}`, 999); // someone else's check: refused
  assert.equal(s.queued.length, 0);
  await s.click(`pg:r:${id}`);
  assert.deepEqual(s.queued.map((q) => q.name), ['pgReport']);
  await s.click(`pg:r:${id}`); // duplicate
  assert.equal(s.queued.length, 1);
});

test('reports: a non-admin cannot decide; an admin block makes the host dangerous', async () => {
  const s = setup();
  await s.say('/report https://evil-login.top/x');
  const rid = s.rows<{ id: string }>('SELECT id FROM pg_reports')[0]!.id;
  await s.click(`pg:b:${rid}`, USER);
  assert.equal(s.rows("SELECT * FROM pg_lists WHERE kind = 'block'").length, 0);
  await s.click(`pg:b:${rid}`, ADMIN);
  assert.equal(s.rows<{ status: string }>('SELECT status FROM pg_reports')[0]!.status, 'blocked');
  await s.say('/check https://www.evil-login.top/');
  assert.match(s.last(), /TEHLİKELİ|DANGEROUS/);
  await s.click(`pg:i:${rid}`, ADMIN); // already decided
  assert.equal(s.rows<{ status: string }>('SELECT status FROM pg_reports')[0]!.status, 'blocked');
});

test('admin lists: users are refused; allow-list overrides heuristics', async () => {
  const s = setup();
  await s.say('/block evil.xyz', USER);
  assert.equal(s.rows('SELECT * FROM pg_lists').length, 0);
  await s.say('/allow istinye-login.xyz okul', ADMIN);
  await s.say('/check http://istinye-login.xyz/giris');
  assert.match(s.last(), /Bilinen bir tehlike işareti bulunmadı|No known red flags/);
  await s.say('/unblock istinye-login.xyz', ADMIN);
  await s.say('/check http://istinye-login.xyz/giris');
  assert.ok(!/Bilinen bir tehlike işareti bulunmadı|No known red flags/.test(s.last()));
});

test('/breach_sha1: a plain password is refused and deleted; only 5 characters leave', async () => {
  const s = setup();
  await s.say('/breach_sha1 hunter2');
  assert.match(s.last(), /Reddedildi|Refused/);
  assert.ok(s.api.calls.some((c) => c.method === 'deleteMessage'));

  const h = sha1('hunter2');
  const realFetch = globalThis.fetch;
  const urls: string[] = [];
  globalThis.fetch = (async (u: string) => { urls.push(String(u)); return new Response(`${h.slice(5)}:17\n`); }) as typeof fetch;
  try {
    await s.say(`/breach_sha1 ${h}`);
  } finally {
    globalThis.fetch = realFetch;
  }
  assert.deepEqual(urls, [`https://api.pwnedpasswords.com/range/${h.slice(0, 5)}`]);
  assert.match(s.last(), /17/);
});

test('rate limit: the 11th check in 10 minutes is refused', async () => {
  const s = setup();
  for (let i = 0; i < 11; i++) await s.say(`/check https://example${i}.com/`);
  assert.equal(s.rows('SELECT * FROM pg_checks').length, 10);
  assert.match(s.last(), /Çok fazla|Too many/);
});

test('quiz: answers are scored in D1; /forget removes the user', async () => {
  const s = setup();
  await s.say('/quiz');
  await s.click('pg:q:0:p'); // scenario 0 is phishing
  await s.click('pg:q:1:p'); // scenario 1 is legit
  assert.deepEqual(s.rows('SELECT correct, total FROM pg_quiz WHERE user_id = ?', USER).map((r) => ({ ...(r as object) })), [{ correct: 1, total: 2 }]);
  await s.say('/tips on');
  await s.say('/check https://example.com/');
  const forget = guard.forget!;
  await forget(s.env.DB, USER);
  for (const t of ['pg_quiz', 'pg_subs', 'pg_checks']) assert.equal(s.rows(`SELECT * FROM ${t}`).length, 0, t);
});

test('feed and tips tasks: hosts are stored, a feed hit is dangerous, tips go to subscribers', async () => {
  const s = setup();
  assert.deepEqual(feedHosts('https://a.evil.test/x\nnot a url\nhttp://A.evil.test/y\nftp://x.test/\n'), ['a.evil.test']);
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async () => new Response('https://kargo-ptt.evil.test/login\n')) as typeof fetch;
  try {
    await refreshFeed({}, s.taskCtx);
  } finally {
    globalThis.fetch = realFetch;
  }
  assert.ok(s.kv.map.has('pg:feed:meta'));
  await s.say('/check https://kargo-ptt.evil.test/odeme');
  assert.match(s.last(), /OpenPhish/);

  await s.say('/tips on');
  const before = s.api.sent().length;
  await sendTips({ after: 0 }, s.taskCtx);
  assert.equal(s.api.sent().length, before + 1);
});

test('Mini App endpoints: check works, range takes a prefix only', async () => {
  const s = setup();
  const r = await checkEndpoint({ url: 'http://203.0.113.9/login', lang: 'en' }, s.epCtx()) as { verdict: string; reasons: string[] };
  assert.notEqual(r.verdict, 'clean');
  assert.ok(r.reasons.some((x) => /IP/.test(x)));
  await assert.rejects(rangeEndpoint({ prefix: sha1('x') }, s.epCtx()), /prefix/);
});
