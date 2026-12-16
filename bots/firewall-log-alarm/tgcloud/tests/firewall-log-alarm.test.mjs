import { beforeEach, test } from 'node:test';
import assert from 'node:assert/strict';
import { cache, calls, db, kv, queued, reset, sent } from '../../../../workers-engine-tgcloud/testing/register.mjs';

const { bot, splitIngest, parseIpArg } = await import('../tgcloud/lib/config.js');
const { parseLine, parseBatch, classify, isExposure } = await import('../tgcloud/lib/parse.js');
const { inCidr } = await import('../tgcloud/lib/ip.js');
const { ingest, summary, MAX_INCIDENTS } = await import('../tgcloud/lib/store.js');
const { chats, incidents, stats } = await import('../tgcloud/schema.js');
const { default: alert } = await import('../tgcloud/tasks/alert.js');
const { default: escalate } = await import('../tgcloud/tasks/escalate.js');
const { default: digest } = await import('../tgcloud/tasks/digest.js');
const { default: cleanup } = await import('../tgcloud/tasks/cleanup.js');
const { default: ingestEndpoint } = await import('../tgcloud/endpoints/ingest.js');
const { default: summaryEndpoint } = await import('../tgcloud/endpoints/summary.js');

beforeEach(reset);

const ADMIN = 42;
const ufw = (src, dpt, action = 'BLOCK', dst = '10.0.0.5') =>
  `Dec 15 10:01:22 fw kernel: [UFW ${action}] IN=eth0 OUT= SRC=${src} DST=${dst} LEN=60 TTL=50 PROTO=TCP SPT=51515 DPT=${dpt} SYN`;
const burst = (src, n, port = 22) => Array.from({ length: n }, () => ufw(src, port)).join('\n');
const msg = (text, id = ADMIN, chat = { id, type: 'private' }) => ({ text, from: { id, first_name: 'Irem' }, chat });
const cb = (data, id = ADMIN) => ({ id: 'q', data, from: { id, first_name: 'Irem' }, message: { message_id: 9, chat: { id: -100 } } });
const asAdmin = () => kv.set('admin:ids', [ADMIN]);
/** The texts of every editMessageText call, in order (the alarm the whole chat sees after a button). */
const edits = () => calls.filter(([m]) => m === 'editMessageText').map(([, p]) => p.text);
const lastEdit = () => edits().at(-1);

test('parser: same rules as the Workers half (UFW, pfSense v4/v6, fail closed)', () => {
  assert.equal(parseLine(ufw('203.0.113.7', 22)).dport, 22);
  assert.equal(parseLine('filterlog[1]: 5,,,1000000103,igb0,match,pass,in,4,0x0,,64,0,0,DF,6,tcp,60,198.51.100.9,10.0.0.1,51234,3389,0,S').action, 'allow');
  assert.equal(parseLine('filterlog[1]: 7,,,1,igb0,match,block,in,6,0x00,0x00000,64,udp,17,40,2001:db8:bad::7,2001:db8::1,5000,53,40').src, '2001:db8:bad::7');
  assert.equal(parseLine(ufw('<img src=x>', 22)), null);
  assert.equal(parseLine(ufw('203.0.113.7', 22, 'AUDIT')), null);
  assert.equal(classify(parseLine(ufw('192.168.1.10', 5353, 'BLOCK', '224.0.0.251'))), 'noise');
  assert.equal(classify(parseLine(ufw('198.51.100.7', 22)), ['198.51.100.0/24']), 'trusted');
  assert.equal(isExposure(parseLine(ufw('203.0.113.7', 3389, 'ALLOW'))), true);
  assert.equal(inCidr('2001:db8::5', '2001:db8::/32'), true);
  assert.equal(inCidr('10.1.2.3', '2001:db8::/32'), false);
  assert.equal(parseBatch('junk\n' + burst('203.0.113.7', 3), [], 2).ignored, 3); // junk + the two lines over the cap
  assert.equal(parseIpArg('203.0.113.7'), '203.0.113.7');
  assert.throws(() => parseIpArg('evil.com'), /valid IPv4/);
  assert.deepEqual(splitIngest('/ingest Lab-FW\na\nb'), { sensor: 'lab-fw', lines: 'a\nb' });
});

test('parser: the shared field patterns give the same answer on every line and match whole field names', () => {
  const lines = Array.from({ length: 500 }, (_, i) => ufw(`203.0.113.${i % 250}`, 1000 + i));
  assert.ok(lines.map(parseLine).every((e, i) => e?.src === `203.0.113.${i % 250}` && e.dport === 1000 + i));
  assert.deepEqual(parseLine(lines[7]), parseLine(lines[7]));
  const tricky = ufw('203.0.113.7', 22).replace('SRC=', 'XSRC=198.51.100.1 SRC=').replace('DPT=', 'ODPT=9 DPT=');
  assert.deepEqual([parseLine(tricky).src, parseLine(tricky).dport], ['203.0.113.7', 22]);
});

test('/ingest is admin-only; an admin paste crossing the threshold opens one incident and queues alert + escalation', async () => {
  await bot.message(msg(`/ingest lab-fw\n${burst('203.0.113.7', 25)}`, 7));
  assert.equal(sent()[0].text, 'Admins only.');
  assert.equal(await db.$count(stats), 0);

  await asAdmin();
  await bot.message(msg(`/ingest lab-fw\n${burst('203.0.113.7', 25)}\n${ufw('192.168.1.10', 1900, 'BLOCK', '239.255.255.250')}`));
  assert.match(sent()[1].text, /25 events, 1 noise, 0 trusted, 0 ignored → <b>1<\/b> new incidents/);
  const [inc] = await db.select().from(incidents).all();
  assert.deepEqual([inc.kind, inc.severity, inc.src, inc.dport, inc.status], ['burst', 'high', '203.0.113.7', 22, 'open']);
  assert.deepEqual(queued.map((q) => [q.name, q.options?.delay]), [['alert', undefined], ['escalate', 900]]);

  // same window, more hits: counted, not alarmed again
  const again = await ingest('lab-fw', burst('203.0.113.7', 10));
  assert.equal(again.incidents, 0);
  assert.equal((await db.select().from(stats).all())[0].hits, 35);
});

test('muted and trusted sources never alarm; internet RDP allowed is a critical exposure once per hour', async () => {
  await kv.set('fla:settings', { trusted: ['198.51.100.0/24'] });
  await cache.set('fla:mute:203.0.113.50', 1);
  assert.equal((await ingest('lab-fw', burst('203.0.113.50', 40))).incidents, 0);
  const t = await ingest('lab-fw', burst('198.51.100.7', 40));
  assert.deepEqual([t.incidents, t.trusted], [0, 40]);

  assert.equal((await ingest('lab-fw', `${ufw('203.0.113.77', 3389, 'ALLOW')}\n${ufw('203.0.113.77', 3389, 'ALLOW')}`)).incidents, 1);
  assert.equal((await ingest('lab-fw', ufw('203.0.113.77', 3389, 'ALLOW'))).incidents, 0);
  const [inc] = await db.select().from(incidents).all();
  assert.deepEqual([inc.kind, inc.severity], ['exposure', 'critical']);
  await assert.rejects(ingest('Bad Sensor', 'x'), /Sensor name/);
});

test('200 ALLOW lines from one source to SSH are one exposure, checked once in the cache', async () => {
  const add = cache.add;
  let adds = 0;
  cache.add = async (...a) => (adds++, add(...a));
  try {
    const r = await ingest('lab-fw', Array.from({ length: 200 }, () => ufw('203.0.113.80', 22, 'ALLOW')).join('\n'));
    assert.deepEqual([r.events, r.incidents], [200, 1]);
    assert.equal(adds, 1);
    // 30 different open doors already alarmed this hour: at most 10 pairs are checked, not 30
    const doors = Array.from({ length: 30 }, (_, i) => `203.0.113.${150 + i}`);
    for (const ip of doors) await cache.set(`fla:exp:${ip}:3389`, 1);
    adds = 0;
    const again = await ingest('lab-fw', doors.map((ip) => ufw(ip, 3389, 'ALLOW')).join('\n'));
    assert.deepEqual([adds, again.incidents], [10, 0]);
  } finally {
    cache.add = add;
  }
  const exposures = await db.select().from(incidents).all();
  assert.deepEqual(exposures.map((i) => [i.kind, i.src, i.dport]), [['exposure', '203.0.113.80', 22]]);
});

test('at most 9 incidents per batch, and every one of them gets its alert (9 alerts + 1 escalation = 10 tasks)', async () => {
  assert.equal(MAX_INCIDENTS, 9);
  const lines = Array.from({ length: 12 }, (_, i) => burst(`203.0.113.${100 + i}`, 20)).join('\n');
  const r = await ingest('lab-fw', lines);
  assert.equal(r.incidents, 9);
  const alerts = queued.filter((q) => q.name === 'alert').map((q) => q.input.id);
  const [esc] = queued.filter((q) => q.name === 'escalate');
  assert.equal(queued.length, 10);
  assert.equal(alerts.length, 9);
  assert.deepEqual(esc.input.ids, alerts);
});

test('alert task sends escaped text with 64-byte-safe buttons; ack by a non-admin is refused, by an admin closes it', async () => {
  await asAdmin();
  await db.insert(chats).values([{ chatId: -100, createdAt: 0 }, { chatId: -200, createdAt: 0 }]).run();
  await ingest('lab-fw', burst('203.0.113.7', 25));
  await alert(queued[0].input);
  assert.deepEqual(sent().map((m) => m.chat_id), [-200, -100]);
  assert.match(sent()[0].text, /Attack burst #1[\s\S]*203\.0\.113\.7/);
  const buttons = sent()[0].reply_markup.inline_keyboard.flat().map((b) => b.callback_data);
  assert.deepEqual(buttons, ['fla:ack:1', 'fla:mute:1', 'fla:esc:1']);

  await bot.callbackQuery(cb('fla:ack:1', 7));
  assert.equal(sent().at(-1).text, 'Admins only.');
  assert.equal((await db.select().from(incidents).get()).status, 'open');

  await bot.callbackQuery(cb('fla:ack:1'));
  assert.equal((await db.select().from(incidents).get()).status, 'acked');
  const edited = calls.filter(([m]) => m === 'editMessageText').map(([, p]) => p);
  assert.match(edited[0].text, /#1 acknowledged by Irem/);

  // the delayed escalation and a late alert both stay quiet now
  const before = sent().length;
  await escalate(queued[1].input);
  await alert(queued[0].input);
  assert.equal(sent().length, before);
});

test('mute sets a 1-hour cache key; escalation goes to admins once; forged ids are refused', async () => {
  await asAdmin();
  await ingest('lab-fw', burst('203.0.113.7', 25));
  await escalate(queued[1].input);
  assert.deepEqual(sent().map((m) => m.chat_id), [ADMIN]);
  assert.match(sent()[0].text, /Escalation #1/);
  await escalate(queued[1].input);
  assert.equal(sent().length, 1);

  await bot.callbackQuery(cb('fla:mute:1'));
  assert.equal(await cache.get('fla:mute:203.0.113.7'), 1);
  assert.equal((await db.select().from(incidents).get()).status, 'muted');
  assert.equal(lastEdit(), '🔇 #1 muted: <code>203.0.113.7</code> raises no alarm for 1 hour (Irem).');
  await bot.callbackQuery(cb('fla:ack:1;DROP'));
  await bot.callbackQuery(cb('fla:ack:999'));
  assert.ok(sent().slice(-2).every((m) => /already closed/.test(m.text)));
});

test('a refused mute write leaves the incident muted, and the edited alarm says alarms keep coming', async () => {
  await asAdmin();
  await ingest('lab-fw', burst('203.0.113.7', 25)); // incident #1
  await ingest('lab-fw', burst('203.0.113.8', 25)); // incident #2
  const set = cache.set;
  try {
    cache.set = async () => false; // the store refuses the write
    await bot.callbackQuery(cb('fla:mute:1'));
    cache.set = async () => { throw new Error('cache unavailable'); }; // or the call fails
    await bot.callbackQuery(cb('fla:mute:2'));
  } finally {
    cache.set = set;
  }
  const status = Object.fromEntries((await db.select().from(incidents).all()).map((i) => [i.id, i.status]));
  assert.deepEqual(status, { 1: 'muted', 2: 'muted' });
  assert.equal(await cache.get('fla:mute:203.0.113.7'), null);
  assert.equal(await cache.get('fla:mute:203.0.113.8'), null);

  const [first, second] = edits().slice(-2);
  assert.equal(first, '⚠️ #1 closed (Irem), but the mute for <code>203.0.113.7</code> could not be saved. Alarms keep coming.');
  assert.equal(second, '⚠️ #2 closed (Irem), but the mute for <code>203.0.113.8</code> could not be saved. Alarms keep coming.');
  assert.ok([first, second].every((t) => !/acknowledged|1 hour/.test(t)));
});

test('/mute silences a source; /unmute lifts it; a bad IP is refused', async () => {
  await asAdmin();
  await bot.message(msg('/mute 203.0.113.7'));
  assert.equal(await cache.get('fla:mute:203.0.113.7'), 1);
  assert.equal((await ingest('lab-fw', burst('203.0.113.7', 25))).incidents, 0);
  await bot.message(msg('/mute evil.com'));
  assert.match(sent().at(-1).text, /valid IPv4/);
  await bot.message(msg('/unmute 203.0.113.7'));
  assert.equal(await cache.get('fla:mute:203.0.113.7'), null);
});

test('Mini App endpoints: admin-only, input checked, summary has the numbers', async () => {
  const ctx = (id) => ({ initData: { user: { id } } });
  await assert.rejects(ingestEndpoint({ text: burst('203.0.113.7', 3) }, ctx(7)), /Admins only/);
  await assert.rejects(summaryEndpoint({}, ctx(7)), /Admins only/);
  await asAdmin();
  await assert.rejects(ingestEndpoint({ text: '   ' }, ctx(ADMIN)), /Paste some/);
  await assert.rejects(ingestEndpoint({ sensor: 'NOT OK', text: 'x' }, ctx(ADMIN)), /Sensor name/);
  const r = await ingestEndpoint({ sensor: 'lab-fw', text: burst('203.0.113.7', 21) }, ctx(ADMIN));
  assert.equal(r.incidents, 1);
  const s = await summaryEndpoint({}, ctx(ADMIN));
  assert.deepEqual([s.blocked, s.open, s.topSources[0].src, s.incidents[0].id], [21, 1, '203.0.113.7', 1]);
});

test('/status, /alerts, /rules, /digest, /alarm_on, digest, /forget and cleanup', async () => {
  await asAdmin();
  await ingest('lab-fw', burst('203.0.113.7', 5));
  await bot.message(msg('/alarm_on', ADMIN, { id: -300, type: 'supergroup' }));
  await bot.message(msg('/alarm_on', ADMIN));
  assert.equal(await db.$count(chats), 2);

  await bot.message(msg('/status'));
  assert.match(sent().at(-1).text, /Blocked: <b>5<\/b>[\s\S]*203\.0\.113\.7<\/code> — 5/);
  await bot.message(msg('/alerts'));
  assert.equal(sent().at(-1).text, 'No open incidents. 🎉');
  await bot.message(msg('/rules'));
  assert.match(sent().at(-1).text, /≥ 20 times within 300 s[\s\S]*3389/);
  await bot.message(msg('/digest'));
  assert.match(sent().at(-1).text, /Daily firewall digest/);
  await bot.message(msg('/status', 7));
  assert.equal(sent().at(-1).text, 'Admins only.');

  const before = sent().length;
  await digest({});
  assert.deepEqual(sent().slice(before).map((m) => m.chat_id), [-300, ADMIN]); // both subscribed chats

  await bot.callbackQuery({ id: 'q', data: 'forget:confirm', from: { id: ADMIN } });
  assert.deepEqual((await db.select().from(chats).all()).map((c) => c.chatId), [-300]);

  const [s] = await db.select().from(stats).all();
  await db.insert(stats).values({ ...s, hour: 0 }).onConflictDoUpdate({ target: stats.key, set: { hour: 0 } }).run();
  await cleanup();
  assert.equal(await db.$count(stats), 0);
  assert.equal((await summary(0)).blocked, 0);
});
