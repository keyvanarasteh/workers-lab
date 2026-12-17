import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { cache, db, kv, onFetch, queued, reset, sent } from '../../../../workers-engine-tgcloud/testing/register.mjs';

const { bot, syncDomain } = await import('../tgcloud/lib/config.js');
const { validatePublicIp } = await import('../tgcloud/lib/ct.js');
const { ctDomains, ctIpLookups, ctIpQuotas, ctSubdomains } = await import('../tgcloud/schema.js');
const { default: pollCt } = await import('../tgcloud/tasks/pollCt.js');
const { default: notifySubdomains } = await import('../tgcloud/tasks/notifySubdomains.js');
const { default: summary } = await import('../tgcloud/endpoints/summary.js');

beforeEach(reset);

const msg = (text, id = 42) => ({ text, from: { id }, chat: { id, type: 'private' } });

test('validatePublicIp allows public IPv4/IPv6 and rejects private/loopback ranges', () => {
  assert.equal(validatePublicIp('1.1.1.1').version, 4);
  assert.equal(validatePublicIp('2606:4700:4700::1111').version, 6);
  assert.ok(validatePublicIp('1:2').error);
  assert.ok(validatePublicIp('2001:db8::1').error);
  assert.ok(validatePublicIp('224.0.0.1').error);
  assert.ok(validatePublicIp('192.0.2.1').error);
  for (const bad of ['127.0.0.1', '10.0.0.1', '192.168.0.1', '169.254.169.254', '::1', 'fe80::1', 'fc00::1']) {
    assert.ok(validatePublicIp(bad).error, `should reject ${bad}`);
  }
});

test('non-admin /domain is refused; private /ip is refused; allow-listed CT poll queues new subdomains', async () => {
  await bot.message(msg('/domain add example.org', 42));
  assert.equal(sent()[0].text, 'Admins only.');

  await bot.message(msg('/ip 127.0.0.1', 42));
  assert.match(sent()[1].text, /Refused|private/i);

  await kv.set('admin:ids', [42]);
  await bot.message(msg('/domain add example.org', 42));
  assert.equal(await db.$count(ctDomains), 1);

  onFetch((url) => {
    if (String(url).includes('crt.sh')) {
      return [{ name_value: 'api.example.org\n<b>bad</b>.example.org\nevil.org', issuer_name: 'LetsEncrypt' }];
    }
    return { name: 'APNIC-LABS', country: 'AU', handle: 'NET-1-1-1-0' };
  });

  await pollCt();
  assert.equal(await db.$count(ctSubdomains), 1);
  assert.equal(queued.length, 1);
  assert.equal(queued[0].name, 'notifySubdomains');

  await notifySubdomains(queued[0].input);
  assert.match(sent()[sent().length - 1].text, /api\.example\.org/);

  await bot.message(msg('/ip 1.1.1.1', 42));
  assert.equal(await db.$count(ctIpLookups), 1);

  await db.insert(ctDomains).values({ id: '43:other.org', chatId: 43, rootDomain: 'other.org', createdAt: 1 }).run();
  await db.insert(ctSubdomains).values({ id: 'other-subdomain', chatId: 43, rootDomain: 'other.org', subdomain: 'api.other.org', issuer: 'test', status: 'new', firstSeenAt: 1 }).run();
  await db.insert(ctIpLookups).values({ id: 'other-lookup', userId: 43, ip: '8.8.8.8', version: 4, verdict: 'unknown', org: 'test', country: 'US', createdAt: 1 }).run();
  await db.insert(ctIpQuotas).values({ id: '43:2026-12-17', userId: 43, dayKey: '2026-12-17', count: 1 }).run();
  await db.insert(ctDomains).values({ id: '-10042:group.example', chatId: -10042, ownerId: 42, rootDomain: 'group.example', createdAt: 1 }).run();
  await db.insert(ctSubdomains).values({ id: 'group-subdomain', chatId: -10042, ownerId: 42, rootDomain: 'group.example', subdomain: 'api.group.example', issuer: 'test', status: 'new', firstSeenAt: 1 }).run();

  const dash = await summary({}, { initData: { user: { id: 42 } } });
  assert.equal(dash.domains.length, 2, 'dashboard includes the user-owned group domain');
  assert.equal(dash.subdomains.length, 2, 'dashboard includes the user-owned group subdomain');
  assert.equal(dash.lookups.length, 1);

  // /forget deletes all user rows
  await bot.message(msg('/forget', 42));
  const forgetBtn = sent()[sent().length - 1].reply_markup?.inline_keyboard?.[0]?.[0]?.callback_data;
  await bot.callbackQuery({ id: 'cb1', from: { id: 42 }, message: { chat: { id: 42 } }, data: forgetBtn });
  assert.equal(await db.$count(ctDomains, (row) => row.chatId === 42), 0);
  assert.equal(await db.$count(ctSubdomains, (row) => row.chatId === 42), 0);
  assert.equal(await db.$count(ctIpLookups, (row) => row.userId === 42), 0);
  assert.equal(await db.$count(ctIpQuotas, (row) => row.userId === 42), 0);
  assert.equal(await db.$count(ctDomains, (row) => row.chatId === 43), 1);
  assert.equal(await db.$count(ctSubdomains, (row) => row.chatId === 43), 1);
  assert.equal(await db.$count(ctIpLookups, (row) => row.userId === 43), 1);
  assert.equal(await db.$count(ctIpQuotas, (row) => row.userId === 43), 1);
  assert.equal(await db.$count(ctDomains, (row) => row.ownerId === 42), 0, 'forget removes the user-owned group domain');
  assert.equal(await db.$count(ctSubdomains, (row) => row.ownerId === 42), 0, 'forget removes the user-owned group subdomain');
});

test('long root domains and subdomains use complete stored callback IDs', async () => {
  await kv.set('admin:ids', [42]);
  const rootDomain = `${'r'.repeat(60)}.org`;
  const subdomain = `api.${rootDomain}`;
  const id = 'a'.repeat(32);
  await db.insert(ctSubdomains).values({ id, chatId: 42, rootDomain, subdomain, issuer: 'test', status: 'new', firstSeenAt: 1 }).run();

  await bot.message(msg('/subdomains', 42));
  const keyboard = sent()[sent().length - 1].reply_markup.inline_keyboard;
  assert.equal(keyboard[0][0].callback_data, `ct:ack:${id}`);
  assert.equal(keyboard[0][1].callback_data, `ct:flag:${id}`);
  assert.ok(keyboard[0][0].callback_data.length <= 64);

  await bot.callbackQuery({ id: 'cb-long', from: { id: 42 }, message: { chat: { id: 42 } }, data: `ct:ack:${id}` });
  const row = await db.select().from(ctSubdomains).where((entry) => entry.id === id).get();
  assert.equal(row.status, 'acked');
});

test('concurrent CT scans enqueue only the alert from the insert that wins', async () => {
  const chatId = 42;
  const rootDomain = 'race.example.org';
  await db.insert(ctDomains).values({ id: `${chatId}:${rootDomain}`, chatId, ownerId: chatId, rootDomain, createdAt: 1 }).run();
  onFetch(() => [{ name_value: 'new.race.example.org', issuer_name: 'test' }]);

  const originalInsert = db.insert;
  const insertedIds = new Set();
  db.insert = (table) => {
    const builder = originalInsert(table);
    if (table !== ctSubdomains) return builder;
    return {
      values(value) {
        const insert = builder.values(value);
        return {
          run() {
            if (insertedIds.has(value.id)) throw new Error('UNIQUE constraint failed: ct_subdomains.id');
            insertedIds.add(value.id);
            return insert.run();
          },
        };
      },
    };
  };

  try {
    const results = await Promise.all([syncDomain(chatId, rootDomain), syncDomain(chatId, rootDomain)]);
    assert.equal(results.reduce((sum, result) => sum + result.added.length, 0), 1);
    assert.equal(queued.filter((task) => task.name === 'notifySubdomains').length, 1);
    assert.equal(await db.$count(ctSubdomains, (row) => row.subdomain === 'new.race.example.org'), 1);
  } finally {
    db.insert = originalInsert;
  }
});

test('a delayed RDAP failure cannot overwrite a successful cached report', async () => {
  let requests = 0;
  onFetch(async (url) => {
    if (!String(url).includes('rdap.org')) return undefined;
    requests++;
    if (requests === 1) {
      await new Promise((resolve) => setTimeout(resolve, 20));
      return undefined;
    }
    return { name: 'Fast Registry', country: 'US', handle: 'NET-8-8-8-0' };
  });

  const outcomes = await Promise.allSettled([
    bot.message(msg('/ip 8.8.8.8', 42)),
    bot.message(msg('/ip 8.8.8.8', 42)),
  ]);
  const report = await cache.get('ct:ip:8.8.8.8');
  assert.equal(requests, 2);
  assert.equal(outcomes.filter((outcome) => outcome.status === 'fulfilled').length, 1);
  assert.equal(report.org, 'Fast Registry');
});

test('a scan already in flight cannot restore group data after /forget', async () => {
  const chatId = -10042;
  const ownerId = 42;
  const rootDomain = 'group.example';
  await db.insert(ctDomains).values({ id: `${chatId}:${rootDomain}`, chatId, ownerId, rootDomain, createdAt: 1 }).run();

  let resolveFetchStarted;
  let releaseFetch;
  const fetchStarted = new Promise((resolve) => { resolveFetchStarted = resolve; });
  const fetchGate = new Promise((resolve) => { releaseFetch = resolve; });
  onFetch(async () => {
    resolveFetchStarted();
    await fetchGate;
    return [{ name_value: 'late.group.example', issuer_name: 'test' }];
  });

  const scan = syncDomain(chatId, rootDomain);
  await fetchStarted;
  await bot.message(msg('/forget', ownerId));
  const forgetBtn = sent()[sent().length - 1].reply_markup.inline_keyboard[0][0].callback_data;
  await bot.callbackQuery({ id: 'cb-race', from: { id: ownerId }, message: { chat: { id: ownerId } }, data: forgetBtn });
  releaseFetch();
  const result = await scan;

  assert.deepEqual(result.added, []);
  assert.equal(await db.$count(ctDomains, (row) => row.ownerId === ownerId), 0);
  assert.equal(await db.$count(ctSubdomains, (row) => row.ownerId === ownerId), 0);
  assert.equal(queued.filter((task) => task.name === 'notifySubdomains').length, 0);
});
