import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { db, kv, onFetch, queued, reset, sent } from '../../../../workers-engine-tgcloud/testing/register.mjs';

const { bot } = await import('../tgcloud/lib/config.js');
const adv = await import('../tgcloud/lib/advisory.js');
const store = await import('../tgcloud/lib/store.js');
const { engagements, findings, stack, auditLog } = await import('../tgcloud/schema.js');
const { default: scan } = await import('../tgcloud/tasks/scan.js');
const { default: enrich } = await import('../tgcloud/tasks/enrich.js');
const { default: kevTask } = await import('../tgcloud/tasks/kev.js');
const { default: pollAll } = await import('../tgcloud/tasks/pollAll.js');
const { default: findingsEndpoint } = await import('../tgcloud/endpoints/findings.js');

const msg = (text, id = 7) => ({ text, from: { id }, chat: { id, type: 'private' } });
const lastText = () => sent().at(-1)?.text ?? '';

beforeEach(async () => {
  reset();
  await kv.set('admin:ids', [7]);
});

async function ready() {
  await bot.message(msg('/engage acme ACME external test'));
  await bot.message(msg('/scope acme add acme.example'));
  await bot.message(msg('/stack acme add api.acme.example npm express 4.17.1 1'));
  await bot.message(msg('/watch acme'));
}

test('scope, CIDR and CVSS helpers behave like the Workers half', () => {
  const scope = [{ kind: 'domain', value: 'acme.example' }, { kind: 'cidr', value: '203.0.113.0/24' }, { kind: 'cidr', value: '2001:db8::/32' }];
  assert.equal(adv.inScope('a.b.acme.example', scope), true);
  assert.equal(adv.inScope('notacme.example', scope), false);
  assert.equal(adv.inScope('203.0.113.200', scope), true);
  assert.equal(adv.inScope('203.0.114.1', scope), false);
  assert.equal(adv.inScope('2001:db8::1', scope), true);
  assert.equal(adv.cvss3Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H'), 9.8);
  assert.equal(adv.cvss3Score('CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N'), 6.1);
  assert.throws(() => adv.parseScopeEntry('10.0.0.0/8'), /CIDR/);
  assert.equal(adv.isFeedUrl('https://api.osv.dev/v1/vulns/X'), true);
  assert.equal(adv.isFeedUrl('https://api.acme.example/'), false);
  assert.equal(adv.relevance({ severity: 'CRITICAL', kev: true, poc: true }, 1), 100);
});

test('every command refuses a non-admin', async () => {
  for (const c of ['/engagements', '/engage x Name', '/scope acme', '/stack acme', '/scan acme', '/findings acme', '/watch acme']) {
    await bot.message(msg(c, 99));
  }
  assert.ok(sent().every((m) => m.text === 'Admins only.'));
  assert.equal(await db.$count(engagements), 0);
});

test('scope first: empty scope blocks /scan, an out-of-scope asset is refused and audited', async () => {
  await bot.message(msg('/engage acme ACME external test'));
  await bot.message(msg('/scan acme'));
  assert.match(lastText(), /scope is empty/);
  await bot.message(msg('/scope acme add acme.example'));
  await bot.message(msg('/stack acme add shop.other.example npm express 4.17.1'));
  assert.match(lastText(), /not in this engagement's scope/);
  const actions = (await db.select().from(auditLog).limit(50).all()).map((a) => a.action);
  assert.ok(actions.includes('stack_refused_out_of_scope'));
  await bot.message(msg('/scan acme'));
  await bot.message(msg('/scan acme'));
  assert.match(lastText(), /less than 10 minutes/);
  assert.deepEqual(queued.map((q) => q.name), ['scan']);
});

test('pipeline: KEV + OSV only, one finding per advisory, ranked alert to the private chat, escaped', async () => {
  await ready();
  const urls = [];
  onFetch((url) => {
    urls.push(url);
    if (url.includes('cisa.gov')) return { vulnerabilities: [{ cveID: 'CVE-2026-1111', dateAdded: '2026-12-01' }] };
    if (url.endsWith('/querybatch')) return { results: [{ vulns: [{ id: 'GHSA-aaaa-bbbb-cccc' }] }] };
    if (url.includes('/vulns/')) return { id: 'GHSA-aaaa-bbbb-cccc', aliases: ['CVE-2026-1111'], summary: 'RCE in <express>', database_specific: { severity: 'HIGH' }, references: [{ type: 'WEB', url: 'https://www.exploit-db.com/exploits/1' }] };
  });
  await kevTask();
  await scan({ engagement: 'acme' });
  const job = queued.find((q) => q.name === 'enrich');
  await enrich(job.input);
  await enrich(job.input);
  assert.ok(urls.every((u) => u.startsWith('https://api.osv.dev/') || u.startsWith('https://www.cisa.gov/')));
  assert.equal(await db.$count(findings), 1);
  const alert = sent().filter((m) => /new advisor/.test(m.text));
  assert.equal(alert.length, 1);
  assert.match(alert[0].text, /🔥 KEV 💣 PoC/);
  assert.match(alert[0].text, /&lt;express&gt;/);
  const [top] = await store.topFindings('acme');
  assert.equal(top.score, 90);

  queued.length = 0;
  await scan({ engagement: 'acme' });
  assert.equal(queued.length, 0, 'a known finding is not queued again');
});

test('triage needs an admin; the Mini App endpoint is admin-only; pollAll queues each engagement', async () => {
  await ready();
  const comp = (await db.select().from(stack).limit(1).all())[0];
  const f = await store.storeFinding(adv.nowSec(), 'acme', comp, { id: 'GHSA-1', aliases: [], summary: 's', severity: 'LOW', poc: false }, false);
  await bot.callbackQuery({ id: 'q', data: `saw:fix:${f.id}`, from: { id: 99 } });
  assert.equal(lastText(), 'Admins only.');
  await bot.callbackQuery({ id: 'q', data: `saw:fix:${f.id}`, from: { id: 7 } });
  assert.equal((await db.select().from(findings).limit(1).all())[0].status, 'fixed');

  await assert.rejects(findingsEndpoint({ engagement: 'acme' }, { initData: { user: { id: 99 } } }), /Admins only/);
  assert.deepEqual((await findingsEndpoint({ engagement: 'acme' }, { initData: { user: { id: 7 } } })).findings, []);

  queued.length = 0;
  await pollAll();
  assert.deepEqual(queued, [{ name: 'scan', input: { engagement: 'acme' }, options: undefined }]);
});

test('/forget deletes the admin\'s engagements with everything in them; retention trims old rows', async () => {
  await ready();
  await db.insert(auditLog).values({ key: 'old', at: 0, actorId: 1, engagement: 'x', action: 'old' }).run();
  await store.retention();
  assert.equal((await db.select().from(auditLog).limit(100).all()).some((a) => a.key === 'old'), false);
  await bot.callbackQuery({ id: 'q', data: 'forget:confirm', from: { id: 7 } });
  assert.equal(await db.$count(engagements), 0);
  assert.equal(await db.$count(stack), 0);
});
