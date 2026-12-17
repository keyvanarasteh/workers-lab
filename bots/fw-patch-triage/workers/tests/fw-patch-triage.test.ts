import { test } from 'node:test';
import assert from 'node:assert/strict';
// @ts-expect-error the root typecheck has no Node types; the test runner is Node
import { readdirSync, readFileSync } from 'node:fs';
// @ts-expect-error the root typecheck has no Node types; the test runner is Node
import { DatabaseSync } from 'node:sqlite';
import { basics, createBot, handleCallbackQuery, handleMessage, TelegramError, type TaskContext } from '@workers-lab/engine';
import { fakeCallback, fakeCore, fakeMessage } from '../../../../workers-engine/tests/fixtures/telegram';
import fwPatchTriage, { addAsset, pollKev, sendAlerts, setStatus, triage } from '../module';
import {
  allowedFetchTarget, cvssFromNvd, matches, parseAssetArgs, parseKevFirewall, parseStatusCallback, parseThreshold,
  passesThreshold, vendorKeyOf,
} from '../triage';

/** A D1 stand-in over node:sqlite with every migration of this bot applied, so the SQL itself is tested. */
function sqliteD1() {
  const sql = new DatabaseSync(':memory:');
  // tests run from the repository root
  const dir = 'bots/fw-patch-triage/workers/migrations';
  for (const f of (readdirSync(dir) as string[]).sort()) sql.exec(readFileSync(`${dir}/${f}`, 'utf8'));
  const stmt = (query: string, binds: unknown[] = []) => ({
    bind: (...b: unknown[]) => stmt(query, b),
    async first<T>(): Promise<T | null> { return (sql.prepare(query).get(...(binds as never[])) as T) ?? null; },
    async all<T>(): Promise<{ results: T[] }> { return { results: sql.prepare(query).all(...(binds as never[])) as T[] }; },
    async run() { const r = sql.prepare(query).run(...(binds as never[])); return { meta: { changes: Number(r.changes) } }; },
  });
  const db = {
    sql,
    prepare: (q: string) => stmt(q),
    async batch(list: { run(): Promise<unknown> }[]) { const out = []; for (const s of list) out.push(await s.run()); return out; },
  };
  return db;
}

const kevEntry = (cveID: string, vendorProject: string, product: string, extra: Record<string, string> = {}) => ({
  cveID, vendorProject, product, vulnerabilityName: `${vendorProject} ${product} <b>RCE</b>`, dateAdded: '2026-12-01', dueDate: '2026-12-22', ...extra,
});

function withFetch(handler: (url: string) => unknown) {
  const real = globalThis.fetch;
  const urls: string[] = [];
  globalThis.fetch = (async (u: string | URL) => {
    urls.push(String(u));
    const body = handler(String(u));
    return body === undefined ? new Response('no', { status: 404 }) : Response.json(body);
  }) as typeof fetch;
  return { urls, restore: () => { globalThis.fetch = real; } };
}

function taskCtx(db: ReturnType<typeof sqliteD1>, onSend: (p: Record<string, unknown>) => void = () => {}) {
  const queued: { name: string; input: unknown; delay?: number }[] = [];
  const sent: Record<string, unknown>[] = [];
  const c = {
    env: { DB: db as unknown as D1Database },
    api: { sendMessage: async (p: Record<string, unknown>) => { onSend(p); sent.push(p); return { message_id: 1 }; } },
    enqueue: async (name: string, input: unknown, opts?: { delay?: number }) => void queued.push({ name, input, delay: opts?.delay }),
  } as unknown as TaskContext;
  return { c, queued, sent };
}

test('vendor allow-list maps KEV vendors and keeps only firewall products of broad vendors', () => {
  assert.equal(vendorKeyOf('Fortinet', 'FortiOS'), 'fortinet');
  assert.equal(vendorKeyOf('Cisco', 'Adaptive Security Appliance (ASA)'), 'cisco');
  assert.equal(vendorKeyOf('Cisco', 'IOS XE Software'), null);
  assert.equal(vendorKeyOf('Microsoft', 'Windows'), null);
  assert.equal(vendorKeyOf('Netgate', 'pfSense'), 'pfsense');
});

test('parseKevFirewall validates feed data and sorts newest first', () => {
  const items = parseKevFirewall({
    vulnerabilities: [
      kevEntry('CVE-2026-0001', 'Fortinet', 'FortiOS', { dateAdded: '2026-11-01', knownRansomwareCampaignUse: 'Known' }),
      kevEntry('CVE-2026-0002', 'Palo Alto Networks', 'PAN-OS', { dateAdded: '2026-12-05' }),
      kevEntry('not-a-cve', 'Fortinet', 'FortiOS'),
      kevEntry('CVE-2026-0003', 'Microsoft', 'Exchange'),
      kevEntry('CVE-2026-0004', 'SonicWall', 'SonicOS', { dueDate: 'tomorrow' }),
    ],
  });
  assert.deepEqual(items.map((i) => i.cveId), ['CVE-2026-0002', 'CVE-2026-0004', 'CVE-2026-0001']);
  assert.equal(items[2]!.ransomware, true);
  assert.equal(items[1]!.dueDate, '');
  assert.deepEqual(parseKevFirewall({ vulnerabilities: 'x' }), []);
  assert.deepEqual(parseKevFirewall(null), []);
});

test('matching, input grammar, threshold and callback parsing fail closed', () => {
  assert.equal(matches({ vendor: 'fortinet', product: 'FortiOS' }, { vendor: 'fortinet', product: 'FortiOS and FortiProxy' }), true);
  assert.equal(matches({ vendor: 'paloalto', product: 'PAN-OS' }, { vendor: 'paloalto', product: 'PAN-OS' }), true);
  assert.equal(matches({ vendor: 'fortinet', product: 'FortiWeb' }, { vendor: 'fortinet', product: 'FortiOS' }), false);
  assert.equal(matches({ vendor: 'sophos', product: 'FortiOS' }, { vendor: 'fortinet', product: 'FortiOS' }), false);

  assert.deepEqual(parseAssetArgs('Fortinet FortiOS 7.2.4 HQ edge'), { vendor: 'fortinet', product: 'FortiOS', version: '7.2.4', label: 'HQ edge' });
  assert.throws(() => parseAssetArgs('fortinet'), /Usage/);
  assert.throws(() => parseAssetArgs('acme Wall'), /Unknown vendor/);
  assert.throws(() => parseAssetArgs('fortinet <script>'), /Product must/);
  assert.throws(() => parseAssetArgs(`fortinet FortiOS 7.2 ${'x'.repeat(41)}`), /Label/);

  assert.equal(parseThreshold('8.25'), 8.3);
  assert.throws(() => parseThreshold(''), /between/);
  assert.throws(() => parseThreshold('11'), /between/);
  assert.equal(passesThreshold(null, 9), true);
  assert.equal(passesThreshold(6.5, 7), false);

  assert.deepEqual(parseStatusCallback('p:abc123xyz:CVE-2026-12345'), { status: 'patched', findingId: 'abc123xyz:CVE-2026-12345' });
  assert.equal(parseStatusCallback('x:abc123xyz:CVE-2026-12345'), null);
  assert.equal(parseStatusCallback("p:abc123xyz:CVE-2026-1' OR 1=1"), null);
});

test('only the two allow-listed https hosts may be fetched; NVD scores are read from v4.0 / v3.x', () => {
  assert.equal(allowedFetchTarget('https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-0001'), true);
  assert.equal(allowedFetchTarget('https://evil.example.com/'), false);
  assert.equal(allowedFetchTarget('http://www.cisa.gov/'), false);
  assert.equal(allowedFetchTarget('https://127.0.0.1/'), false);
  const nvd = (key: string, score: unknown) => ({ vulnerabilities: [{ cve: { metrics: { [key]: [{ cvssData: { baseScore: score } }] } } }] });
  assert.equal(cvssFromNvd(nvd('cvssMetricV31', 9.8)), 9.8);
  assert.equal(cvssFromNvd(nvd('cvssMetricV40', 9.3)), 9.3);
  assert.equal(cvssFromNvd(nvd('cvssMetricV31', 'high')), null);
  assert.equal(cvssFromNvd({}), null);
});

test('poll: the first run stores without alerting, a later new entry is triaged with alerts, KV refusal is survived', async () => {
  const db = sqliteD1();
  const feed = { vulnerabilities: [kevEntry('CVE-2026-0001', 'Fortinet', 'FortiOS')] };
  const f = withFetch(() => feed);
  const queued: { name: string; input: { cveId: string; alert: boolean }; delay?: number }[] = [];
  const CACHE = { put: async () => { throw new Error('KV put() limit exceeded for the day.'); }, get: async () => null };
  const c = {
    ...fakeCore().core,
    env: { DB: db, CACHE },
    enqueue: async (name: string, input: unknown, o?: { delay?: number }) => void queued.push({ name, input: input as never, delay: o?.delay }),
  } as never;
  try {
    await pollKev(c);
    feed.vulnerabilities.push(kevEntry('CVE-2026-0002', 'Fortinet', 'FortiOS', { dateAdded: '2026-12-10' }));
    await pollKev(c);
    await pollKev(c);
  } finally {
    f.restore();
  }
  assert.deepEqual(queued.map((q) => [q.input.cveId, q.input.alert]), [['CVE-2026-0001', false], ['CVE-2026-0002', true]]);
  assert.equal((db.sql.prepare('SELECT COUNT(*) AS n FROM fwp_advisories').get() as { n: number }).n, 2);
});

test('triage scores from NVD, opens findings on matching assets only, and alerts escape feed text', async () => {
  const db = sqliteD1();
  const d1 = db as unknown as D1Database;
  db.sql.prepare("INSERT INTO fwp_advisories VALUES ('CVE-2026-0007','fortinet','FortiOS','Forti <img> RCE',NULL,1,'2026-12-01','2026-12-22',0)").run();
  await addAsset(d1, -100, 1, 'fortinet FortiOS 7.2.4 hq');
  db.sql.prepare('DELETE FROM fwp_findings').run(); // pretend the asset predates the advisory
  await addAsset(d1, -200, 2, 'fortinet FortiWeb 7.0');
  await addAsset(d1, -300, 3, 'paloalto PAN-OS 11.1');

  const f = withFetch((u) => (u.includes('nvd') ? { vulnerabilities: [{ cve: { metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.6 } }] } } }] } : undefined));
  const { c, queued, sent } = taskCtx(db);
  try {
    await triage({ cveId: 'CVE-2026-0007', alert: true }, c);
    await triage({ cveId: "CVE-2026-0007'; DROP TABLE fwp_assets;--", alert: true }, c);
  } finally {
    f.restore();
  }
  assert.equal(f.urls.length, 1);
  assert.equal((db.sql.prepare("SELECT cvss FROM fwp_advisories WHERE cve_id = 'CVE-2026-0007'").get() as { cvss: number }).cvss, 9.6);
  const findings = db.sql.prepare('SELECT chat_id, alerted FROM fwp_findings').all() as { chat_id: number; alerted: number }[];
  assert.deepEqual(findings.map((r) => [r.chat_id, r.alerted]), [[-100, 0]]);
  assert.deepEqual(queued.map((q) => q.name), ['alert']);

  await sendAlerts({}, c);
  assert.equal(sent.length, 1);
  assert.equal(sent[0]!.chat_id, -100);
  assert.match(String(sent[0]!.text), /Forti &lt;img&gt; RCE/);
  const kb = (sent[0]!.reply_markup as { inline_keyboard: { callback_data: string }[][] }).inline_keyboard[0]!;
  for (const b of kb) assert.ok(new TextEncoder().encode(b.callback_data).length <= 64);
  await sendAlerts({}, c);
  assert.equal(sent.length, 1, 'a finding is alerted at most once');
});

test('alerts respect the chat threshold and continue after Telegram flood control', async () => {
  const db = sqliteD1();
  const d1 = db as unknown as D1Database;
  db.sql.prepare("INSERT INTO fwp_advisories VALUES ('CVE-2026-0008','sophos','SFOS','Low',5.0,0,'2026-12-01','',0)").run();
  db.sql.prepare("INSERT INTO fwp_advisories VALUES ('CVE-2026-0009','sophos','SFOS','High',9.1,0,'2026-12-02','',0)").run();
  for (const chat of [-1, -2]) await addAsset(d1, chat, 1, 'sophos SFOS 19');
  db.sql.prepare('UPDATE fwp_findings SET alerted = 0').run();
  db.sql.prepare('INSERT INTO fwp_settings VALUES (-2, 9.5, 0)').run();

  let refused = false;
  const { c, queued, sent } = taskCtx(db, (p) => {
    if (!refused) { refused = true; throw new TelegramError('sendMessage', 429, 'Too Many Requests', 5); }
    void p;
  });
  await sendAlerts({}, c);
  assert.equal(queued[0]?.delay, 5);
  await sendAlerts({}, c);
  // chat -1 (default 7.0) gets the 9.1 one; chat -2 (9.5) gets nothing; the 5.0 one alerts nobody
  assert.deepEqual(sent.map((s) => s.chat_id), [-1]);
  assert.equal((db.sql.prepare('SELECT COUNT(*) AS n FROM fwp_findings WHERE alerted = 0').get() as { n: number }).n, 0);
});

test('commands: non-admins are refused, admins add assets with back-filled findings', async () => {
  const db = sqliteD1();
  db.sql.prepare("INSERT INTO fwp_advisories VALUES ('CVE-2026-0010','paloalto','PAN-OS','GlobalProtect RCE',10,0,'2026-12-01','2000-01-01',0)").run();
  const bot = createBot([basics, fwPatchTriage]);
  const run = async (text: string, admins: string) => {
    const { core, api } = fakeCore({ DB: db as unknown as D1Database, ADMIN_CHAT_IDS: admins });
    await handleMessage(bot.registry, fakeMessage(text), { ...core, bot });
    return api.sent().map((p) => String(p.text));
  };

  const refused = await run('/addasset paloalto PAN-OS 11.1 dmz', '');
  assert.match(refused[0] ?? '', /admins/i);
  assert.equal((db.sql.prepare('SELECT COUNT(*) AS n FROM fwp_assets').get() as { n: number }).n, 0);

  const ok = await run('/addasset paloalto PAN-OS 11.1 dmz', '42');
  assert.match(ok[0] ?? '', /1 known advisories/);
  const stats = await run('/patchstats', '42');
  assert.match(stats[0] ?? '', /open 1 .*\n.*due date: 1/);
  const bad = await run('/addasset acme Wall', '42');
  assert.match(bad[0] ?? '', /Unknown vendor/);
  const list = await run('/fwcves', '');
  assert.match(list[0] ?? '', /CVE-2026-0010/);
});

test('triage buttons only change findings of the chat they were pressed in, and only for admins', async () => {
  const db = sqliteD1();
  const d1 = db as unknown as D1Database;
  db.sql.prepare("INSERT INTO fwp_advisories VALUES ('CVE-2026-0011','zyxel','USG','Zyxel RCE',9.8,0,'2026-12-01','',0)").run();
  const res = await addAsset(d1, 42, 42, 'zyxel USG FLEX');
  assert.ok(!res.limit);
  const findingId = `${res.id}:CVE-2026-0011`;

  assert.equal(await setStatus(d1, 999, 42, findingId, 'patched'), null, 'another chat cannot touch it');

  const bot = createBot([basics, fwPatchTriage]);
  const press = async (data: string, admins: string) => {
    const { core, api } = fakeCore({ DB: d1, ADMIN_CHAT_IDS: admins });
    await handleCallbackQuery(bot.registry, fakeCallback(data), { ...core, bot });
    return api;
  };
  await press(`fws:p:${findingId}`, '');
  assert.equal((db.sql.prepare('SELECT status FROM fwp_findings').get() as { status: string }).status, 'open');
  await press('fws:p:../../etc', '42');
  await press(`fws:p:${findingId}`, '42');
  assert.equal((db.sql.prepare('SELECT status, updated_by FROM fwp_findings').get() as { status: string }).status, 'patched');
  const events = db.sql.prepare('SELECT action FROM fwp_events ORDER BY id').all() as { action: string }[];
  assert.deepEqual(events.map((e) => e.action), ['asset.add', 'finding.patched']);
});

test('forget deletes the private inventory and removes the user id from team rows', async () => {
  const db = sqliteD1();
  const d1 = db as unknown as D1Database;
  await addAsset(d1, 42, 42, 'pfsense pfSense 2.7');
  await addAsset(d1, -100, 42, 'opnsense OPNsense 24.7');
  await fwPatchTriage.forget!(d1, 42);
  const rows = db.sql.prepare('SELECT chat_id, created_by FROM fwp_assets').all() as { chat_id: number; created_by: number | null }[];
  assert.deepEqual(rows.map((r) => [r.chat_id, r.created_by]), [[-100, null]]);
  assert.equal((db.sql.prepare('SELECT COUNT(*) AS n FROM fwp_events WHERE actor = 42').get() as { n: number }).n, 0);
});

test('/refresh: bot owners only, once an hour, and it queues the feed poll', async () => {
  const db = sqliteD1();
  const bot = createBot([basics, fwPatchTriage]);
  const queued: string[] = [];
  const run = async (admins: string) => {
    const { core, api } = fakeCore({ DB: db as unknown as D1Database, ADMIN_CHAT_IDS: admins });
    await handleMessage(bot.registry, fakeMessage('/refresh'), { ...core, bot, enqueue: async (name) => void queued.push(name) });
    return String(api.sent()[0]?.text ?? '');
  };
  assert.match(await run(''), /admins/i);
  assert.match(await run('42'), /queued/);
  assert.match(await run('42'), /already read this hour/);
  assert.deepEqual(queued, ['poll']);
});
