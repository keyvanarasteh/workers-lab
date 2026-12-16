import { test } from 'node:test';
import assert from 'node:assert/strict';
import {
  basics, createBot, handleCallbackQuery, handleMessage, toResponse, useBot, type BotContext, type Env, type TaskContext,
} from '@workers-lab/engine';
import { FakeApi, fakeCallback, fakeCore, fakeMessage } from '../../../../workers-engine/tests/fixtures/telegram';
import module, { handleIngest, parseIpArg } from '../module';
import { MAX_INCIDENTS } from '../store';
import { escalate, sendAlert, summary } from '../alerts';
import { MIN_SECRET_LEN, sign, verifyIngest } from '../auth';
import { classify, isExposure, parseBatch, parseLine } from '../parse';
import { memoryKv, sqliteD1 } from './d1';

const SECRET = 'x'.repeat(MIN_SECRET_LEN);
const now = () => Math.floor(Date.now() / 1000);

const ufw = (src: string, dpt: number, action = 'BLOCK', dst = '10.0.0.5') =>
  `Dec 15 10:01:22 fw kernel: [12345.678] [UFW ${action}] IN=eth0 OUT= MAC=aa:bb:cc SRC=${src} DST=${dst} LEN=60 TOS=0x00 PREC=0x00 TTL=50 ID=1 DF PROTO=TCP SPT=51515 DPT=${dpt} WINDOW=64240 RES=0x00 SYN URGP=0`;
const pf4 = (src: string, dport: number, action = 'block') =>
  `Dec 15 10:01:22 pfSense filterlog[4321]: 5,,,1000000103,igb0,match,${action},in,4,0x0,,64,0,0,DF,6,tcp,60,${src},10.0.0.1,51234,${dport},0,S,123,,64240,,mss`;
const pf6 = (src: string, dport: number) =>
  `filterlog[1]: 7,,,1000000105,igb0,match,block,in,6,0x00,0x00000,64,udp,17,40,${src},2001:db8::1,5000,${dport},40`;

// ---------- parser ----------

test('parse: UFW and pfSense (IPv4 and IPv6) lines become events', () => {
  assert.deepEqual(parseLine(ufw('203.0.113.7', 22)), {
    fmt: 'ufw', action: 'block', src: '203.0.113.7', dst: '10.0.0.5', proto: 'tcp', dport: 22, iface: 'eth0',
  });
  assert.equal(parseLine(ufw('203.0.113.7', 80, 'ALLOW'))?.action, 'allow');
  assert.equal(parseLine(ufw('203.0.113.7', 22, 'LIMIT BLOCK'))?.action, 'block');
  const p = parseLine(pf4('198.51.100.9', 3389));
  assert.equal(p?.fmt, 'pfsense');
  assert.equal(p?.dport, 3389);
  assert.equal(parseLine(pf4('198.51.100.9', 443, 'pass'))?.action, 'allow');
  const v6 = parseLine(pf6('2001:db8:bad::7', 53));
  assert.equal(v6?.src, '2001:db8:bad::7');
  assert.equal(v6?.proto, 'udp');
  assert.equal(v6?.dport, 53);
});

test('parse: fails closed on garbage, injected markup and audit lines', () => {
  assert.equal(parseLine('hello world'), null);
  assert.equal(parseLine(ufw('<b>evil</b>', 22)), null);
  assert.equal(parseLine(ufw('203.0.113.7', 22).replace('PROTO=TCP', 'PROTO=<script>')), null);
  assert.equal(parseLine(ufw('203.0.113.7', 22, 'AUDIT')), null);
  assert.equal(parseLine(pf4('999.1.1.1', 22)), null);
  assert.equal(parseLine(`${ufw('203.0.113.7', 22)} ${'A'.repeat(3000)}`), null);
});

test('parse: the shared field patterns give the same answer on every line and match whole field names', () => {
  // the patterns are built once at module level: parsing many lines in a row must not carry state between them
  const lines = Array.from({ length: 500 }, (_, i) => ufw(`203.0.113.${i % 250}`, 1000 + i));
  const parsed = lines.map(parseLine);
  assert.ok(parsed.every((e, i) => e?.src === `203.0.113.${i % 250}` && e.dport === 1000 + i));
  assert.deepEqual(parseLine(lines[7]!), parseLine(lines[7]!));
  // XSRC= and ODPT= are other fields, not SRC= and DPT=
  const tricky = ufw('203.0.113.7', 22).replace('SRC=', 'XSRC=198.51.100.1 SRC=').replace('DPT=', 'ODPT=9 DPT=');
  assert.deepEqual([parseLine(tricky)?.src, parseLine(tricky)?.dport], ['203.0.113.7', 22]);
});

test('classify: multicast and LAN chatter are noise, trusted CIDRs never alarm', () => {
  const e = parseLine(ufw('203.0.113.7', 22))!;
  assert.equal(classify(e, []), 'event');
  assert.equal(classify(e, ['203.0.113.0/24']), 'trusted');
  assert.equal(classify(parseLine(ufw('192.168.1.10', 1900, 'BLOCK', '239.255.255.250'))!, []), 'noise');
  assert.equal(classify(parseLine(ufw('192.168.1.10', 137, 'BLOCK', '192.168.1.255'))!, []), 'noise');
  assert.equal(isExposure(parseLine(ufw('203.0.113.7', 3389, 'ALLOW'))!), true);
  assert.equal(isExposure(parseLine(ufw('192.168.1.20', 3389, 'ALLOW'))!), false); // from the LAN
  assert.equal(isExposure(parseLine(ufw('203.0.113.7', 443, 'ALLOW'))!), false);

  const b = parseBatch([ufw('203.0.113.7', 22), 'junk', ufw('192.168.1.10', 5353)].join('\n'), [], 2);
  assert.deepEqual([b.events.length, b.noise, b.ignored], [1, 0, 2]); // the third line is over the cap
});

test('parseIpArg accepts IPv4/IPv6 and refuses anything else', () => {
  assert.equal(parseIpArg(' 203.0.113.7 '), '203.0.113.7');
  assert.equal(parseIpArg('2001:db8::1'), '2001:db8::1');
  assert.throws(() => parseIpArg('example.com'), /valid IPv4/);
  assert.throws(() => parseIpArg('1.2.3.4; rm -rf'), /valid IPv4/);
});

// ---------- signed ingest ----------

async function signedRequest(body: string, o: { secret?: string; ts?: number; sensor?: string; sig?: string } = {}) {
  const ts = o.ts ?? now();
  const sensor = o.sensor ?? 'lab-fw';
  const sig = o.sig ?? (await sign(o.secret ?? SECRET, ts, sensor, body));
  return new Request('https://bot.example/m/firewall-log-alarm/ingest', {
    method: 'POST', body,
    headers: { 'content-type': 'text/plain', 'x-fla-sensor': sensor, 'x-fla-timestamp': String(ts), 'x-fla-signature': sig },
  });
}

test('auth: only a fresh, correctly signed, small batch passes', async () => {
  const body = ufw('203.0.113.7', 22);
  assert.equal((await verifyIngest(await signedRequest(body), SECRET, now())).sensor, 'lab-fw');
  await assert.rejects(verifyIngest(await signedRequest(body), '', now()), (e: { status: number }) => e.status === 403);
  await assert.rejects(verifyIngest(await signedRequest(body, { secret: 'y'.repeat(40) }), SECRET, now()), (e: { status: number }) => e.status === 401);
  await assert.rejects(verifyIngest(await signedRequest(body, { ts: now() - 3600 }), SECRET, now()), (e: { status: number }) => e.status === 401);
  await assert.rejects(verifyIngest(await signedRequest(body, { sensor: 'Bad Sensor!' }), SECRET, now()), (e: { status: number }) => e.status === 401);
  await assert.rejects(verifyIngest(await signedRequest('A'.repeat(70 * 1024)), SECRET, now()), (e: { status: number }) => e.status === 413);
  // a changed body breaks the signature
  const req = await signedRequest(body);
  const tampered = new Request(req.url, { method: 'POST', headers: req.headers, body: ufw('203.0.113.8', 22) });
  await assert.rejects(verifyIngest(tampered, SECRET, now()), (e: { status: number }) => e.status === 401);
});

function setup(envExtra: Partial<Env> & Record<string, string> = {}) {
  const bot = createBot([basics, module]);
  useBot(bot);
  const DB = sqliteD1();
  const CACHE = memoryKv();
  const queued: { name: string; input: Record<string, unknown>; delay: number }[] = [];
  const TASKS = {
    async send(body: { name: string; input: Record<string, unknown> }, opts?: { delaySeconds?: number }) {
      queued.push({ name: body.name, input: body.input, delay: opts?.delaySeconds ?? 0 });
    },
  } as unknown as Queue;
  const base = fakeCore();
  const env = { ...base.core.env, DB, CACHE, TASKS, INGEST_SECRET: SECRET, ADMIN_CHAT_IDS: '42', ...envExtra } as unknown as Env;
  const core: BotContext = {
    ...base.core, bot, env,
    enqueue: async (name, input, opts) => { queued.push({ name, input: input as Record<string, unknown>, delay: opts?.delay ?? 0 }); },
  };
  const ctx = { waitUntil() {}, passThroughOnException() {} } as unknown as ExecutionContext;
  const call = (req: Request) => handleIngest(req, env, ctx).catch(toResponse);
  const ingest = async (lines: string[], o = {}) => call(await signedRequest(lines.join('\n'), o));
  return { bot, DB, CACHE, env, core, api: base.api, queued, ingest, call };
}

const burst = (src: string, n: number, port = 22) => Array.from({ length: n }, () => ufw(src, port));

test('ingest: a burst crosses the threshold once per window and queues alert + delayed escalation', async () => {
  const s = setup();
  const res = await s.ingest([...burst('203.0.113.7', 25), ufw('192.168.1.10', 5353), 'not a log line']);
  assert.equal(res.status, 200);
  assert.deepEqual(await res.json(), { ok: true, events: 25, noise: 1, trusted: 0, ignored: 1, incidents: 1 });

  const inc = await s.DB.prepare('SELECT * FROM fla_incidents').all<{ kind: string; severity: string; src: string; dport: number; hits: number }>();
  assert.equal(inc.results.length, 1);
  assert.deepEqual([inc.results[0]!.kind, inc.results[0]!.severity, inc.results[0]!.dport], ['burst', 'high', 22]);
  assert.deepEqual(s.queued.map((q) => [q.name, q.delay]), [['alert', 0], ['escalate', 900]]);

  // more of the same source in the same window: counted, but no second alarm
  const again = await (await s.ingest(burst('203.0.113.7', 30))).json() as { incidents: number };
  assert.equal(again.incidents, 0);
  const stat = await s.DB.prepare("SELECT SUM(hits) AS n FROM fla_stats WHERE src = '203.0.113.7'").first<{ n: number }>();
  assert.equal(stat?.n, 55);

  // below the threshold: no alarm
  assert.equal((await (await s.ingest(burst('198.51.100.2', 5, 80))).json() as { incidents: number }).incidents, 0);
});

test('ingest: a replayed batch is refused; a muted or trusted source raises nothing', async () => {
  const s = setup({ TRUSTED_CIDRS: '198.51.100.0/24' });
  const req = await signedRequest(burst('203.0.113.9', 3).join('\n'));
  const copy = req.clone();
  assert.equal((await s.call(req)).status, 200);
  assert.equal((await s.call(copy)).status, 409);

  s.CACHE.map.set('fla:mute:203.0.113.50', '1');
  const r1 = await (await s.ingest(burst('203.0.113.50', 40))).json() as { incidents: number };
  const r2 = await (await s.ingest(burst('198.51.100.7', 40))).json() as { incidents: number; trusted: number };
  assert.equal(r1.incidents, 0);
  assert.deepEqual([r2.incidents, r2.trusted], [0, 40]);
  assert.equal(s.queued.length, 0);
});

test('ingest: an internet source ALLOWED on RDP is a critical exposure, once per hour', async () => {
  const s = setup();
  const r = await (await s.ingest([ufw('203.0.113.77', 3389, 'ALLOW'), ufw('203.0.113.77', 3389, 'ALLOW')])).json() as { incidents: number };
  assert.equal(r.incidents, 1);
  assert.equal((await (await s.ingest([ufw('203.0.113.77', 3389, 'ALLOW')])).json() as { incidents: number }).incidents, 0);
  const inc = await s.DB.prepare('SELECT kind, severity FROM fla_incidents').first<{ kind: string; severity: string }>();
  assert.deepEqual(inc, { kind: 'exposure', severity: 'critical' });
});

test('ingest: unsigned requests fail before touching the database', async () => {
  const s = setup({ INGEST_SECRET: '' });
  assert.equal((await s.ingest(burst('203.0.113.7', 25))).status, 403);
  const n = await s.DB.prepare('SELECT COUNT(*) AS n FROM fla_stats').first<{ n: number }>();
  assert.equal(n?.n, 0);
});

test('ingest: with the secret set, a request without signature headers gets 401 and writes nothing', async () => {
  const s = setup();
  const bare = new Request('https://bot.example/m/firewall-log-alarm/ingest', {
    method: 'POST', body: burst('203.0.113.7', 25).join('\n'), headers: { 'content-type': 'text/plain' },
  });
  const res = await s.call(bare);
  assert.equal(res.status, 401);
  assert.equal((await s.DB.prepare('SELECT COUNT(*) AS n FROM fla_stats').first<{ n: number }>())?.n, 0);
  assert.equal(s.queued.length, 0);
});

/** D1 queries + KV reads and writes + Queue sends: the free plan allows 50 per invocation. */
const bindingCalls = (s: ReturnType<typeof setup>) => s.DB.queries + s.CACHE.gets + s.CACHE.puts + s.queued.length;

test('ingest: 200 ALLOW lines from one source to SSH are one exposure, checked once', async () => {
  const s = setup();
  s.DB.queries = 0;
  const res = await s.ingest(Array.from({ length: 200 }, () => ufw('203.0.113.80', 22, 'ALLOW')));
  assert.equal(res.status, 200);
  const calls = { d1: s.DB.queries, kv: s.CACHE.gets + s.CACHE.puts, queue: s.queued.length };
  // rate limit + replay lock + batch + one exposure lock + one incident; one mute read; alert + escalation
  assert.deepEqual(calls, { d1: 5, kv: 1, queue: 2 });
  const body = await res.json() as { events: number; incidents: number };
  assert.deepEqual([body.events, body.incidents], [200, 1]);
  const inc = await s.DB.prepare('SELECT kind, src, dport FROM fla_incidents').all();
  assert.deepEqual(inc.results, [{ kind: 'exposure', src: '203.0.113.80', dport: 22 }]);
});

test('ingest: a worst-case batch stays under 50 D1 + KV + Queue calls', async () => {
  const s = setup();
  // 12 sources cross the threshold and all are muted; 60 different open doors whose hour lock is already taken
  const crossing = Array.from({ length: 12 }, (_, i) => `203.0.113.${100 + i}`);
  for (const ip of crossing) s.CACHE.map.set(`fla:mute:${ip}`, '1');
  const doors = Array.from({ length: 60 }, (_, i) => `203.0.113.${150 + i}`);
  for (const ip of doors) {
    await s.DB.prepare('INSERT INTO locks (key, until) VALUES (?, ?)').bind(`fla:exp:${ip}:3389`, now() + 3_600).run();
  }
  const lines = [...crossing.flatMap((ip) => burst(ip, 20)), ...doors.map((ip) => ufw(ip, 3389, 'ALLOW'))];

  s.DB.queries = 0;
  const res = await s.ingest(lines);
  assert.equal(res.status, 200);
  const calls = bindingCalls(s);
  assert.ok(calls < 50, `${calls} binding calls`);
  // 10 mute reads, then the last 2 sources alarm (an unchecked mute alarms rather than hides); 10 lock checks, not 60
  assert.equal(s.CACHE.gets, 10);
  assert.equal(s.DB.queries, 3 + 2 + 10);
  const r = await res.json() as { incidents: number };
  assert.ok(r.incidents <= MAX_INCIDENTS);
  assert.equal(r.incidents, 2);
});

test('ingest: never more than MAX_INCIDENTS (5) incidents per batch', async () => {
  const s = setup();
  const lines = Array.from({ length: 12 }, (_, i) => burst(`203.0.113.${100 + i}`, 20)).flat();
  s.DB.queries = 0;
  const r = await (await s.ingest(lines)).json() as { incidents: number };
  assert.equal(r.incidents, 5);
  assert.equal(s.queued.length, 10);
  assert.ok(bindingCalls(s) < 50);
});

// ---------- alarms, buttons, escalation ----------

async function withIncident() {
  const s = setup();
  await s.DB.prepare("INSERT INTO fla_chats (chat_id, lang, created_at) VALUES (-1001, 'tr', 0), (-1002, 'en', 0)").run();
  await s.ingest(burst('203.0.113.7', 25));
  s.queued.length = 0;
  const task = (name: string) => ({ ...s.core, task: { name, enqueuedAt: 0, attempts: 1 } }) as TaskContext;
  return { ...s, task };
}

test('alert task: every subscribed chat gets the alarm with ack / mute / escalate buttons', async () => {
  const s = await withIncident();
  await sendAlert({ id: 1 }, s.task('alert'));
  const sent = s.api.sent();
  assert.deepEqual(sent.map((m) => m.chat_id), [-1002, -1001]); // by chat id, so a cursor can resume
  assert.match(String(sent[0]!.text), /Attack burst #1[\s\S]*203\.0\.113\.7/);
  assert.match(String(sent[1]!.text), /Saldırı patlaması #1/);
  const kb = (sent[0]!.reply_markup as { inline_keyboard: { callback_data: string }[][] }).inline_keyboard.flat();
  assert.deepEqual(kb.map((b) => b.callback_data), ['fla:ack:1', 'fla:mute:1', 'fla:esc:1']);
  for (const b of kb) assert.ok(new TextEncoder().encode(b.callback_data).length <= 64);
});

test('buttons: a non-admin cannot ack; an owner can, and the escalation then stays quiet', async () => {
  const s = await withIncident();
  const stranger = fakeCallback('fla:ack:1', { from: { id: 7, is_bot: false, first_name: 'Mallory' } });
  await handleCallbackQuery(s.bot.registry, stranger, s.core);
  assert.equal((await s.DB.prepare('SELECT status FROM fla_incidents WHERE id = 1').first<{ status: string }>())?.status, 'open');
  assert.match(String(s.api.sent('answerCallbackQuery').at(-1)?.text), /admin/i);

  await handleCallbackQuery(s.bot.registry, fakeCallback('fla:ack:1'), s.core); // user 42 is in ADMIN_CHAT_IDS
  const row = await s.DB.prepare('SELECT status, acked_by FROM fla_incidents WHERE id = 1').first();
  assert.deepEqual(row, { status: 'acked', acked_by: 42 });

  const before = s.api.sent().length;
  assert.equal(await escalate({ id: 1 }, s.task('escalate')), false);
  await sendAlert({ id: 1 }, s.task('alert')); // queued before the ack: now skipped
  assert.equal(s.api.sent().length, before);
});

test('buttons: mute writes one KV key with a TTL; a forged incident id is refused', async () => {
  const s = await withIncident();
  await handleCallbackQuery(s.bot.registry, fakeCallback('fla:mute:1'), s.core);
  assert.equal(s.CACHE.map.get('fla:mute:203.0.113.7'), '1');
  assert.equal(s.CACHE.puts, 1);
  assert.equal((await s.DB.prepare('SELECT status FROM fla_incidents WHERE id = 1').first<{ status: string }>())?.status, 'muted');
  assert.match(String(s.api.sent('editMessageText').at(-1)?.text), /#1 muted: <code>203\.0\.113\.7<\/code> raises no alarm for 1 hour/);

  await handleCallbackQuery(s.bot.registry, fakeCallback('fla:ack:1 OR 1=1'), s.core);
  await handleCallbackQuery(s.bot.registry, fakeCallback('fla:ack:999'), s.core);
  const answers = s.api.sent('answerCallbackQuery').slice(-2).map((a) => String(a.text));
  assert.ok(answers.every((t) => /closed|kapatıldı/.test(t)));
});

test('buttons: a refused mute write leaves the incident muted and warns, in the pop-up and in the edited alarm', async () => {
  const s = await withIncident();
  s.CACHE.failPuts = true;
  await handleCallbackQuery(s.bot.registry, fakeCallback('fla:mute:1'), s.core);
  assert.equal((await s.DB.prepare('SELECT status FROM fla_incidents WHERE id = 1').first<{ status: string }>())?.status, 'muted');
  assert.equal(s.CACHE.map.has('fla:mute:203.0.113.7'), false);
  // the pop-up for the person who pressed
  const answer = s.api.sent('answerCallbackQuery').at(-1);
  assert.match(String(answer?.text), /could not be saved[\s\S]*keep coming/);
  assert.equal(answer?.show_alert, true);
  // the alarm message the whole chat sees: no promise of a 1-hour mute
  const edited = String(s.api.sent('editMessageText').at(-1)?.text);
  assert.match(edited, /#1 closed \(Ada\), but the mute for <code>203\.0\.113\.7<\/code> could not be saved\. Alarms keep coming\./);
  assert.ok(!/1 hour/.test(edited), edited);

  // the same in Turkish, for a Turkish-speaking owner
  await s.DB.prepare("UPDATE fla_incidents SET status = 'open' WHERE id = 1").run();
  await handleCallbackQuery(s.bot.registry, fakeCallback('fla:mute:1', {
    from: { id: 42, is_bot: false, first_name: 'Ada', language_code: 'tr' },
  }), s.core);
  const editedTr = String(s.api.sent('editMessageText').at(-1)?.text);
  assert.match(editedTr, /#1 kapatıldı \(Ada\), ama <code>203\.0\.113\.7<\/code> için sessize alma \(mute\) kaydedilemedi\. Alarmlar gelmeye devam edecek\./);
  assert.ok(!/1 saat/.test(editedTr), editedTr);
  assert.match(String(s.api.sent('answerCallbackQuery').at(-1)?.text), /kaydedilemedi[\s\S]*devam edecek/);
});

test('escalation: an unacknowledged incident goes to the owners, once', async () => {
  const s = await withIncident();
  assert.equal(await escalate({ id: 1 }, s.task('escalate')), true);
  assert.deepEqual(s.api.sent().map((m) => m.chat_id), [42]);
  assert.match(String(s.api.sent()[0]!.text), /Escalation #1/);
  assert.equal(await escalate({ id: 1 }, s.task('escalate')), false); // already escalated
  // the button forces it again, and an owner can still acknowledge an escalated incident
  await handleCallbackQuery(s.bot.registry, fakeCallback('fla:esc:1'), s.core);
  assert.equal(s.api.sent().length, 2);
  await handleCallbackQuery(s.bot.registry, fakeCallback('fla:ack:1'), s.core);
  assert.equal((await s.DB.prepare('SELECT status FROM fla_incidents WHERE id = 1').first<{ status: string }>())?.status, 'acked');
});

// ---------- who is an admin ----------

const MALLORY = { id: 7, is_bot: false, first_name: 'Mallory' };
const inGroup = (chatId: number) => ({ from: MALLORY, chat: { id: chatId, type: 'supergroup' as const, title: 'group' } });

/** getChatMember answers "creator" for everyone: whoever writes founded the chat they write in. */
function everyoneIsCreator(api: FakeApi) {
  const call = api.call.bind(api);
  api.call = async <T>(method: string, params: object = {}): Promise<T> => {
    if (method !== 'getChatMember') return call<T>(method, params);
    api.calls.push({ method, params: params as Record<string, unknown> });
    return { status: 'creator', user: MALLORY } as T;
  };
}

test('owner commands: the creator of some other group cannot use /alarm_on, /mute, /status or the rest', async () => {
  const s = await withIncident();
  everyoneIsCreator(s.api);
  s.CACHE.map.set('fla:mute:198.51.100.9', '1');
  const commands = ['/alarm_on', '/alarm_off', '/mute 203.0.113.7', '/unmute 198.51.100.9', '/status', '/alerts', '/digest', '/rules'];
  for (const cmd of commands) await handleMessage(s.bot.registry, fakeMessage(cmd, inGroup(-5555)), s.core);

  const replies = s.api.sent().map((m) => String(m.text));
  assert.equal(replies.length, commands.length);
  assert.ok(replies.every((t) => t === 'Admins only.'), replies.join(' | '));
  assert.equal((await s.DB.prepare('SELECT COUNT(*) AS n FROM fla_chats WHERE chat_id = -5555').first<{ n: number }>())?.n, 0);
  assert.equal(s.CACHE.map.has('fla:mute:203.0.113.7'), false);
  assert.equal(s.CACHE.map.has('fla:mute:198.51.100.9'), true);
  // ownerOnly decides from ADMIN_CHAT_IDS alone: Telegram is not even asked
  assert.equal(s.api.calls.filter((c) => c.method === 'getChatMember').length, 0);

  // the owner (user 42 in ADMIN_CHAT_IDS) can still subscribe a group
  await handleMessage(s.bot.registry, fakeMessage('/alarm_on', { chat: { id: -5555, type: 'supergroup', title: 'group' } }), s.core);
  assert.equal((await s.DB.prepare('SELECT COUNT(*) AS n FROM fla_chats WHERE chat_id = -5555').first<{ n: number }>())?.n, 1);
});

test('buttons: refused in a chat that is not on the alarm list, allowed for an admin of a listed chat', async () => {
  const s = await withIncident(); // -1001 and -1002 are on the alarm list
  everyoneIsCreator(s.api);
  const press = (data: string, chatId: number) => handleCallbackQuery(s.bot.registry, fakeCallback(data, {
    from: MALLORY, message: fakeMessage('alarm', { chat: { id: chatId, type: 'supergroup', title: 'group' } }),
  }), s.core);
  const status = async () => (await s.DB.prepare('SELECT status FROM fla_incidents WHERE id = 1').first<{ status: string }>())?.status;

  // Mallory founded -5555 and added the bot, but -5555 is not an alarm chat
  for (const data of ['fla:ack:1', 'fla:mute:1', 'fla:esc:1']) await press(data, -5555);
  assert.equal(await status(), 'open');
  assert.equal(s.CACHE.map.has('fla:mute:203.0.113.7'), false);
  assert.equal(s.api.sent().length, 0); // no escalation went out
  assert.ok(s.api.sent('answerCallbackQuery').every((a) => a.text === 'Admins only.'));
  assert.equal(s.api.calls.filter((c) => c.method === 'getChatMember').length, 0); // refused before asking Telegram

  // an administrator of the listed alarm chat -1001 may acknowledge
  await press('fla:ack:1', -1001);
  assert.deepEqual(await s.DB.prepare('SELECT status, acked_by FROM fla_incidents WHERE id = 1').first(), { status: 'acked', acked_by: 7 });
  assert.equal(s.api.calls.filter((c) => c.method === 'getChatMember').length, 1);
});

// ---------- commands, privacy, cleanup ----------

test('/status and /alarm_on are admin-only; an admin sees the 24 h numbers', async () => {
  const s = await withIncident();
  const stranger = { from: { id: 7, is_bot: false, first_name: 'Mallory' }, chat: { id: 7, type: 'private' as const } };
  await handleMessage(s.bot.registry, fakeMessage('/status', stranger), s.core);
  await handleMessage(s.bot.registry, fakeMessage('/alarm_on', stranger), s.core);
  assert.ok(s.api.sent().every((m) => /admin/i.test(String(m.text))));
  assert.equal((await s.DB.prepare('SELECT COUNT(*) AS n FROM fla_chats WHERE chat_id = 7').first<{ n: number }>())?.n, 0);

  await handleMessage(s.bot.registry, fakeMessage('/status'), s.core);
  const text = String(s.api.sent().at(-1)?.text);
  assert.match(text, /Blocked: <b>25<\/b>/);
  assert.match(text, /203\.0\.113\.7<\/code> — 25/);
  assert.match(text, /Open incidents: <b>1<\/b>/);

  await handleMessage(s.bot.registry, fakeMessage('/alerts'), s.core);
  assert.match(String(s.api.sent().at(-1)?.text), /#1<\/b> burst\/high/);
  await handleMessage(s.bot.registry, fakeMessage('/digest'), s.core);
  assert.match(String(s.api.sent().at(-1)?.text), /Daily firewall digest[\s\S]*Blocked: <b>25/);
  await handleMessage(s.bot.registry, fakeMessage('/rules'), s.core);
  assert.match(String(s.api.sent().at(-1)?.text), /≥ 20 times within 300 s[\s\S]*3389/);

  const sm = await summary(s.DB, 0);
  assert.deepEqual([sm.blocked, sm.sensors, sm.topPorts[0]?.dport], [25, 1, 22]);
});

test('/mute silences a source for an hour; a bad IP is refused; /unmute lifts it', async () => {
  const s = setup();
  await handleMessage(s.bot.registry, fakeMessage('/mute 203.0.113.7'), s.core);
  assert.equal(s.CACHE.map.get('fla:mute:203.0.113.7'), '1');
  assert.equal((await (await s.ingest(burst('203.0.113.7', 25))).json() as { incidents: number }).incidents, 0);
  await handleMessage(s.bot.registry, fakeMessage('/mute not-an-ip'), s.core);
  assert.match(String(s.api.sent().at(-1)?.text), /valid IPv4/);
  await handleMessage(s.bot.registry, fakeMessage('/unmute 203.0.113.7'), s.core);
  assert.equal(s.CACHE.map.has('fla:mute:203.0.113.7'), false);
});

test('forget removes the chat subscription and the acknowledging user id; cleanup drops old rows', async () => {
  const s = await withIncident();
  await s.DB.prepare("INSERT INTO fla_chats (chat_id, lang, created_at) VALUES (42, 'en', 0)").run();
  await handleCallbackQuery(s.bot.registry, fakeCallback('fla:ack:1'), s.core);
  await module.forget!(s.DB, 42);
  assert.equal((await s.DB.prepare('SELECT COUNT(*) AS n FROM fla_chats WHERE chat_id = 42').first<{ n: number }>())?.n, 0);
  assert.equal((await s.DB.prepare('SELECT acked_by FROM fla_incidents WHERE id = 1').first<{ acked_by: number | null }>())?.acked_by, null);

  await s.DB.prepare('UPDATE fla_stats SET hour = 0').run();
  await s.DB.prepare('UPDATE fla_incidents SET created_at = 0').run();
  const counts = await module.cleanup!(s.core);
  assert.deepEqual(counts && [counts.stats, counts.incidents], [1, 1]);
});
