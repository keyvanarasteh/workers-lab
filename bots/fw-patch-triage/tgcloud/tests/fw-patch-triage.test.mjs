import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { calls, db, kv, onFetch, queued, reset, sent } from '../../../../workers-engine-tgcloud/testing/register.mjs';

const { bot } = await import('../tgcloud/lib/config.js');
const { advisories, assets, events, findings, settings } = await import('../tgcloud/schema.js');
const triageLib = await import('../tgcloud/lib/triage.js');
const { default: pollKev } = await import('../tgcloud/tasks/pollKev.js');
const { default: triage } = await import('../tgcloud/tasks/triage.js');
const { default: alert } = await import('../tgcloud/tasks/alert.js');
const { default: digest } = await import('../tgcloud/tasks/digest.js');
const { default: cleanup } = await import('../tgcloud/tasks/cleanup.js');
const { default: summary } = await import('../tgcloud/endpoints/summary.js');

beforeEach(reset);

const ADMIN = 42;
const msg = (text, id = ADMIN, chat = id) => ({ text, from: { id }, chat: { id: chat, type: chat < 0 ? 'group' : 'private' } });
const press = (data, id = ADMIN, chat = id) => bot.callbackQuery({ id: 'q', data, from: { id }, message: { message_id: 9, chat: { id: chat } } });
const kev = (cveID, vendorProject, product, extra = {}) => ({
  cveID, vendorProject, product, vulnerabilityName: `${product} <b>RCE</b>`, dateAdded: '2026-12-01', dueDate: '2026-12-22', ...extra,
});
const adv = (cveId, vendor, product, extra = {}) => ({
  cveId, vendor, product, title: `${product} RCE`, cvss: 9.8, ransomware: 0, added: '2026-12-01', dueDate: '', ...extra,
});

test('pure rules match the Workers half: allow-list, grammar, callbacks, NVD scores', () => {
  assert.equal(triageLib.vendorKeyOf('Cisco', 'IOS XE'), null);
  assert.equal(triageLib.vendorKeyOf('Cisco', 'Adaptive Security Appliance (ASA)'), 'cisco');
  const items = triageLib.parseKevFirewall({ vulnerabilities: [kev('CVE-2026-1', 'Fortinet', 'FortiOS'), kev('CVE-2026-0002', 'Fortinet', 'FortiOS'), kev('CVE-2026-0003', 'Microsoft', 'Windows')] });
  assert.deepEqual(items.map((i) => i.cveId), ['CVE-2026-0002']);
  assert.throws(() => triageLib.parseAssetArgs('acme wall'), /Unknown vendor/);
  assert.throws(() => triageLib.parseAssetArgs('fortinet <x>'), /Product/);
  assert.equal(triageLib.parseStatusCallback('p:abc123xyz:CVE-2026-0001').status, 'patched');
  assert.equal(triageLib.parseStatusCallback('p:../x:CVE-2026-0001'), null);
  assert.equal(triageLib.cvssFromNvd({ vulnerabilities: [{ cve: { metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.1 } }] } } }] }), 9.1);
  for (const b of triageLib.triageButtons('abcdefghi:CVE-2026-1234567')) assert.ok(triageLib.parseStatusCallback(b.data.slice(4)) && b.data.length <= 64);
});

test('non-admins are refused; an admin adds an asset and known advisories become findings', async () => {
  await db.insert(advisories).values(adv('CVE-2026-0010', 'paloalto', 'PAN-OS', { dueDate: '2000-01-01' })).run();
  await bot.message(msg('/addasset paloalto PAN-OS 11.1 dmz'));
  assert.equal(sent()[0].text, 'Admins only.');
  assert.equal(await db.$count(assets), 0);

  await kv.set('admin:ids', [ADMIN]);
  await bot.message(msg('/addasset paloalto PAN-OS 11.1 dmz'));
  assert.match(sent()[1].text, /1 known advisories match/);
  await bot.message(msg('/addasset acme Wall'));
  assert.match(sent()[2].text, /Unknown vendor/);
  await bot.message(msg('/patchstats'));
  assert.match(sent()[3].text, /open 1 .*\n.*due date: 1/);
  await bot.message(msg('/threshold 11'));
  assert.match(sent()[4].text, /between 0.0 and 10.0/);
});

test('poll: the first run alerts nobody; a new entry is triaged, scored by NVD and alerted once, escaped', async () => {
  const feed = { vulnerabilities: [kev('CVE-2026-0001', 'Fortinet', 'FortiOS')] };
  onFetch((url) => (url.includes('nvd') ? { vulnerabilities: [{ cve: { metrics: { cvssMetricV31: [{ cvssData: { baseScore: 9.6 } }] } } }] } : feed));
  await pollKev();
  assert.deepEqual(queued.map((q) => q.input), [{ ids: ['CVE-2026-0001'], alert: false }]);
  await triage(queued.shift().input);
  assert.equal((await db.select().from(advisories).get()).cvss, 9.6);

  await kv.set('admin:ids', [ADMIN]);
  await bot.message(msg('/addasset fortinet FortiOS 7.2.4 hq', ADMIN, -100));
  await bot.message(msg('/addasset sophos SFOS 19', ADMIN, -200));
  feed.vulnerabilities.push(kev('CVE-2026-0002', 'Fortinet', 'FortiOS and FortiProxy', { dateAdded: '2026-12-10' }));
  await pollKev();
  await pollKev();
  assert.equal(queued.length, 1);
  await triage(queued.shift().input);
  assert.deepEqual(queued.map((q) => q.name), ['alert']);

  calls.length = 0;
  await alert();
  await alert();
  assert.deepEqual(sent().map((m) => m.chat_id), [-100]);
  assert.match(sent()[0].text, /&lt;b&gt;RCE&lt;\/b&gt;/);
});

test('alerts respect the chat threshold and wait out flood control', async () => {
  await db.insert(advisories).values([adv('CVE-2026-0008', 'sophos', 'SFOS', { cvss: 5 }), adv('CVE-2026-0009', 'sophos', 'SFOS', { cvss: 9.1 })]).run();
  await kv.set('admin:ids', [ADMIN]);
  for (const chat of [-1, -2]) await bot.message(msg('/addasset sophos SFOS 19', ADMIN, chat));
  for (const f of await db.select().from(findings).all()) {
    await db.insert(findings).values(f).onConflictDoUpdate({ target: findings.id, set: { alerted: 0 } }).run();
  }
  await db.insert(settings).values({ chatId: -2, minCvss: 9.5, updatedAt: 0 }).run();
  calls.length = 0;
  await alert();
  assert.deepEqual(sent().map((m) => m.chat_id), [-1]);
  assert.equal(await db.$count(findings, (r) => r.alerted === 0), 0);
});

test('triage buttons: only admins, only in the finding\'s own chat; every change is audited', async () => {
  await db.insert(advisories).values(adv('CVE-2026-0011', 'zyxel', 'USG')).run();
  await kv.set('admin:ids', [ADMIN]);
  await bot.message(msg('/addasset zyxel USG FLEX', ADMIN, -100));
  const f = await db.select().from(findings).get();

  calls.length = 0;
  await press(`fws:p:${f.id}`, 7, -100);
  assert.equal(sent()[0].text, 'Admins only.');
  await press(`fws:p:${f.id}`, ADMIN, -999);
  assert.equal(sent()[1].text, 'Invalid or expired button.');
  await press('fws:p:zzz', ADMIN, -100);
  assert.equal((await db.select().from(findings).get()).status, 'open');

  await press(`fws:p:${f.id}`, ADMIN, -100);
  assert.equal((await db.select().from(findings).get()).status, 'patched');
  assert.ok(calls.some(([m, p]) => m === 'editMessageText' && /✅/.test(p.text)));
  assert.deepEqual((await db.select().from(events).all()).map((e) => e.action), ['asset.add', 'finding.patched']);
});

test('/forget deletes the private inventory and clears the user id from team rows', async () => {
  await kv.set('admin:ids', [ADMIN]);
  await bot.message(msg('/addasset pfsense pfSense 2.7'));
  await bot.message(msg('/addasset opnsense OPNsense 24.7 lab', ADMIN, -100));
  await bot.callbackQuery({ id: 'q', data: 'forget:confirm', from: { id: ADMIN } });
  const rows = await db.select().from(assets).all();
  assert.deepEqual(rows.map((r) => [r.chatId, r.createdBy]), [[-100, null]]);
  assert.equal(await db.$count(events, (e) => e.actor === ADMIN), 0);
});

test('digest reminds about overdue findings; cleanup keeps open ones; the Mini App endpoint is per user', async () => {
  await db.insert(advisories).values(adv('CVE-2026-0012', 'watchguard', 'Fireware', { dueDate: '2000-01-01' })).run();
  await kv.set('admin:ids', [ADMIN]);
  await bot.message(msg('/addasset watchguard Fireware 12.10'));
  calls.length = 0;
  await digest();
  assert.match(sent()[0].text, /1 open findings are past/);

  await db.insert(findings).values({ id: 'old', chatId: 1, assetId: 'x', cveId: 'y', status: 'patched', alerted: 1, updatedBy: null, updatedAt: 0 }).run();
  await cleanup();
  assert.deepEqual((await db.select().from(findings).all()).map((f) => f.status), ['open']);

  const res = await summary({ chatId: 999 }, { initData: { user: { id: ADMIN } } });
  assert.equal(res.stats.open, 1);
  assert.equal((await summary({}, { initData: { user: { id: 7 } } })).stats.open, 0);
  assert.equal(res.advisories[0].cveId, 'CVE-2026-0012');
});

test('/refresh: admins only, once an hour, and it queues the feed poll', async () => {
  await bot.message(msg('/refresh'));
  assert.equal(sent()[0].text, 'Admins only.');
  await kv.set('admin:ids', [ADMIN]);
  await bot.message(msg('/refresh'));
  await bot.message(msg('/refresh'));
  assert.match(sent()[1].text, /queued/);
  assert.match(sent()[2].text, /already read this hour/);
  assert.deepEqual(queued.map((q) => q.name), ['pollKev']);
});
