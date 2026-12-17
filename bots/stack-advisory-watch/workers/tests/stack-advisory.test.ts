import { test } from 'node:test';
import assert from 'node:assert/strict';
import { basics, createBot, handleCallbackQuery, handleMessage, type Env, type TaskContext } from '@workers-lab/engine';
import { fakeCallback, fakeCore, fakeMessage, fakeUser } from '../../../../workers-engine/tests/fixtures/telegram';
import saw, { enrichTask, kevTask, scanTask } from '../module';
import {
  addComponent, cvss3Score, forgetUser, inScope, isFeedUrl, parseBatch, parseKevIds, parseOsvVuln, parseScopeEntry,
  parseStackArgs, relevance, retention, scannable, severityOf, storeKev, topFindings,
} from '../logic';
import { sqliteD1 } from './sqlite-d1.mjs';

const MIG = 'bots/stack-advisory-watch/workers/migrations';
const NOW = 1_800_000_000;
const freshDb = () => sqliteD1([`${MIG}/0001_engine.sql`, `${MIG}/0100_stack_advisory_watch.sql`]);

async function engagement() {
  const db = freshDb();
  await db.prepare("INSERT INTO saw_engagements (slug, name, alert_chat, created_by, created_at) VALUES ('acme', 'ACME test', -100, 7, 0)").run();
  await db.prepare("INSERT INTO saw_scope VALUES ('acme', 'domain', 'acme.example', 7, 0), ('acme', 'cidr', '203.0.113.0/24', 7, 0)").run();
  return db;
}

test('scope: domains cover subdomains, CIDRs cover their IPs, nothing else; bad entries refused', () => {
  const scope = [{ kind: 'domain', value: 'acme.example' }, { kind: 'cidr', value: '203.0.113.0/24' }];
  assert.equal(inScope('api.acme.example', scope), true);
  assert.equal(inScope('acme.example', scope), true);
  assert.equal(inScope('evilacme.example', scope), false);
  assert.equal(inScope('acme.example.evil.com', scope), false);
  assert.equal(inScope('203.0.113.9', scope), true);
  assert.equal(inScope('198.51.100.1', scope), false);
  assert.equal(inScope('api.acme.example', []), false);
  assert.deepEqual(parseScopeEntry('203.0.113.0/24'), { kind: 'cidr', value: '203.0.113.0/24' });
  assert.throws(() => parseScopeEntry('0.0.0.0/0'), /CIDR/);
  assert.throws(() => parseScopeEntry('http://x'), /domain/);
  assert.throws(() => parseStackArgs(['api.acme.example', 'cobol', 'x', '1']), /Ecosystem/);
  assert.equal(parseStackArgs(['API.acme.example', 'NPM', 'express', '4.17.1']).ecosystem, 'npm');
});

test('feeds: only https OSV and CISA hosts may be fetched', () => {
  assert.equal(isFeedUrl('https://api.osv.dev/v1/querybatch'), true);
  assert.equal(isFeedUrl('http://api.osv.dev/v1/querybatch'), false);
  assert.equal(isFeedUrl('https://api.acme.example/'), false);
  assert.equal(isFeedUrl('https://127.0.0.1/'), false);
});

test('CVSS 3.1 base scores match the spec examples', () => {
  assert.equal(cvss3Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), 9.8);
  assert.equal(cvss3Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H'), 10);
  assert.equal(cvss3Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'), 6.1);
  assert.equal(cvss3Score('CVSS:3.0/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N'), 5.5);
  assert.equal(cvss3Score('CVSS:4.0/AV:N'), null);
  assert.equal(severityOf(9.8), 'CRITICAL');
  assert.equal(severityOf(null), 'UNKNOWN');
});

test('OSV parsing keeps safe fields, finds PoC references, falls back to the CVSS vector', () => {
  const a = parseOsvVuln({
    id: 'GHSA-xxxx-yyyy-zzzz', aliases: ['CVE-2026-1111'], summary: 'Prototype   pollution <script>',
    severity: [{ type: 'CVSS_V3', score: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' }],
    references: [{ type: 'WEB', url: 'https://github.com/someone/CVE-2026-1111-poc/' }],
  });
  assert.deepEqual(a, { id: 'GHSA-xxxx-yyyy-zzzz', aliases: ['CVE-2026-1111'], summary: 'Prototype pollution <script>', severity: 'CRITICAL', poc: true });
  assert.equal(parseOsvVuln({ id: '<bad id>' }), null);
  assert.equal(parseOsvVuln({ id: 'GHSA-1', database_specific: { severity: 'MODERATE' } })?.severity, 'MODERATE');
  assert.deepEqual(parseBatch({ results: [{ vulns: [{ id: 'A' }] }, {}] }, 3), [['A'], [], []]);
  assert.deepEqual(parseKevIds({ vulnerabilities: [{ cveID: 'CVE-2026-1111', dateAdded: '2026-12-01' }, { cveID: 'junk' }] }), [{ cve: 'CVE-2026-1111', added: '2026-12-01' }]);
});

test('relevance ranks exploited, PoC-backed advisories on crown jewels first', () => {
  assert.equal(relevance({ severity: 'CRITICAL', kev: true, poc: true }, 1), 100);
  assert.equal(relevance({ severity: 'LOW', kev: false, poc: false }, 3), 10);
  assert.ok(relevance({ severity: 'HIGH', kev: true, poc: false }, 2) > relevance({ severity: 'CRITICAL', kev: false, poc: false }, 2));
});

test('scope first: an out-of-scope asset cannot join the stack, and a shrunk scope drops it from scans', async () => {
  const db = await engagement();
  await assert.rejects(addComponent(db, NOW, 7, 'acme', parseStackArgs(['shop.other.example', 'npm', 'express', '4.17.1'])), /not in this engagement's scope/);
  await addComponent(db, NOW, 7, 'acme', parseStackArgs(['api.acme.example', 'npm', 'express', '4.17.1', '1']));
  assert.equal((await scannable(db, 'acme')).length, 1);
  await db.prepare("DELETE FROM saw_scope WHERE value = 'acme.example'").run();
  assert.equal((await scannable(db, 'acme')).length, 0);
  const actions = db.raw.prepare('SELECT action FROM saw_audit ORDER BY id').all().map((r) => (r as { action: string }).action);
  assert.deepEqual(actions, ['stack_refused_out_of_scope', 'stack_add']);
});

function osvFake(calls: string[]) {
  return (async (url: string, init?: RequestInit) => {
    calls.push(String(url));
    if (String(url).endsWith('/querybatch')) {
      const q = JSON.parse(String(init?.body)) as { queries: { package: { name: string } }[] };
      return Response.json({ results: q.queries.map((x) => (x.package.name === 'express' ? { vulns: [{ id: 'GHSA-aaaa-bbbb-cccc' }] } : {})) });
    }
    if (String(url).includes('/vulns/')) {
      return Response.json({ id: 'GHSA-aaaa-bbbb-cccc', aliases: ['CVE-2026-1111'], summary: 'RCE in <express>', database_specific: { severity: 'HIGH' }, references: [{ type: 'EVIDENCE', url: 'https://example.org' }] });
    }
    if (String(url).includes('cisa.gov')) return Response.json({ vulnerabilities: [{ cveID: 'CVE-2026-1111', dateAdded: '2026-12-01' }] });
    return new Response('nope', { status: 404 });
  }) as typeof fetch;
}

test('pipeline: scan queries OSV once, enrich ranks with KEV + PoC, alerts once, never contacts the asset', async () => {
  const db = await engagement();
  await addComponent(db, NOW, 7, 'acme', parseStackArgs(['api.acme.example', 'npm', 'express', '4.17.1', '1']));
  await addComponent(db, NOW, 7, 'acme', parseStackArgs(['203.0.113.5', 'PyPI', 'flask', '3.0.0']));
  const calls: string[] = [];
  const queued: { name: string; input: unknown }[] = [];
  const sent: { chat_id: number; text: string }[] = [];
  const c = {
    env: { DB: db } as unknown as Env,
    api: { sendMessage: async (p: { chat_id: number; text: string }) => void sent.push(p) },
    enqueue: async (name: string, input: unknown) => void queued.push({ name, input }),
  } as unknown as TaskContext;
  const real = globalThis.fetch;
  globalThis.fetch = osvFake(calls);
  try {
    await kevTask({}, c);
    await scanTask({ engagement: 'acme' }, c);
    assert.equal(queued.length, 1);
    await enrichTask(queued[0]!.input as never, c);
    await scanTask({ engagement: 'acme' }, c);
  } finally {
    globalThis.fetch = real;
  }
  assert.equal(queued.length, 1, 'a known finding is not queued again');
  assert.ok(calls.every((u) => /^https:\/\/(api\.osv\.dev|www\.cisa\.gov)\//.test(u)), 'only feed hosts were fetched');
  assert.equal(sent.length, 1);
  assert.equal(sent[0]!.chat_id, -100);
  assert.match(sent[0]!.text, /🔥 KEV 💣 PoC/);
  assert.match(sent[0]!.text, /&lt;express&gt;/);
  const top = await topFindings(db, 'acme');
  assert.equal(top[0]!.score, 30 + 30 + 15 + 15);
});

test('a feed that redirects is refused, and fetch is called with a redirect mode Workers support', async () => {
  const db = await engagement();
  await addComponent(db, NOW, 7, 'acme', parseStackArgs(['api.acme.example', 'npm', 'express', '4.17.1']));
  const modes: unknown[] = [];
  const real = globalThis.fetch;
  globalThis.fetch = (async (_url: string, init?: RequestInit) => {
    modes.push(init?.redirect);
    return new Response(null, { status: 302, headers: { location: 'https://evil.example/' } });
  }) as typeof fetch;
  try {
    await assert.rejects(scanTask({ engagement: 'acme' }, { env: { DB: db }, enqueue: async () => {} } as unknown as TaskContext), /redirected; refused/);
  } finally {
    globalThis.fetch = real;
  }
  assert.ok(modes.every((m) => m === 'follow' || m === 'manual'));
});

test('an empty scope means the scan does nothing and says so in the audit log', async () => {
  const db = freshDb();
  await db.prepare("INSERT INTO saw_engagements (slug, name, created_by, created_at) VALUES ('bare', 'No scope', 7, 0)").run();
  const calls: string[] = [];
  const real = globalThis.fetch;
  globalThis.fetch = osvFake(calls);
  try {
    await scanTask({ engagement: 'bare' }, { env: { DB: db }, enqueue: async () => {} } as unknown as TaskContext);
  } finally {
    globalThis.fetch = real;
  }
  assert.equal(calls.length, 0);
  assert.equal((db.raw.prepare('SELECT action FROM saw_audit').get() as { action: string }).action, 'scan_skipped_empty_scope_or_stack');
});

async function botWith(db: D1Database) {
  const bot = createBot([basics, saw]);
  const { core, api } = fakeCore({ ADMIN_CHAT_IDS: '7' });
  const queued: { name: string; input: unknown }[] = [];
  const botCore = { ...core, bot, env: { ...core.env, DB: db }, enqueue: async (name: string, input: unknown) => void queued.push({ name, input }) };
  return { bot, api, queued, botCore };
}

const admin = (text: string) => fakeMessage(text, { from: fakeUser({ id: 7 }), chat: { id: 7, type: 'private' } });

test('bot: a non-admin is refused everything; an admin builds an engagement and /scan is gated and rate limited', async () => {
  const db = freshDb();
  const { bot, api, queued, botCore } = await botWith(db);
  await handleMessage(bot.registry, fakeMessage('/engage acme ACME test'), botCore);
  assert.match(String(api.sent().at(-1)?.text), /admins/i);

  await handleMessage(bot.registry, admin('/engage acme ACME external test'), botCore);
  await handleMessage(bot.registry, admin('/scan acme'), botCore);
  assert.match(String(api.sent().at(-1)?.text), /scope is empty/);
  await handleMessage(bot.registry, admin('/scope acme add acme.example'), botCore);
  await handleMessage(bot.registry, admin('/stack acme add api.acme.example npm express 4.17.1 1'), botCore);
  await handleMessage(bot.registry, admin('/stack acme add evil.example npm express 4.17.1'), botCore);
  assert.match(String(api.sent().at(-1)?.text), /not in this engagement's scope/);
  await handleMessage(bot.registry, admin('/scan acme'), botCore);
  await handleMessage(bot.registry, admin('/scan acme'), botCore);
  assert.match(String(api.sent().at(-1)?.text), /less than 10 minutes/);
  assert.deepEqual(queued.map((q) => q.name), ['scan']);
});

test('bot: triage buttons need an admin; /forget removes the admin\'s engagements; retention trims old rows', async () => {
  const db = await engagement();
  const id = await addComponent(db, NOW, 7, 'acme', parseStackArgs(['api.acme.example', 'npm', 'express', '4.17.1']));
  await db.prepare('INSERT INTO saw_findings (engagement, component_id, vuln_id, first_seen, updated_at) VALUES (?, ?, ?, ?, ?)').bind('acme', id, 'GHSA-1', NOW, NOW).run();
  const { bot, api, botCore } = await botWith(db);
  await handleCallbackQuery(bot.registry, fakeCallback('saw:fix:1', { from: fakeUser({ id: 99 }) }), botCore);
  assert.match(String(api.sent('answerCallbackQuery').at(-1)?.text), /admins/i);
  await handleCallbackQuery(bot.registry, fakeCallback('saw:fix:1', { from: fakeUser({ id: 7 }) }), botCore);
  assert.equal((db.raw.prepare('SELECT status FROM saw_findings').get() as { status: string }).status, 'fixed');

  assert.deepEqual(await retention(db, NOW + 91 * 86_400), { findings: 1, audit: 2 });
  await storeKev(db, [{ cve: 'CVE-2026-1', added: '' }]);
  await forgetUser(db, 7);
  assert.equal((db.raw.prepare('SELECT COUNT(*) AS n FROM saw_engagements').get() as { n: number }).n, 0);
  assert.equal((db.raw.prepare('SELECT COUNT(*) AS n FROM saw_stack').get() as { n: number }).n, 0);
});
