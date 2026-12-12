import { test } from 'node:test';
import assert from 'node:assert/strict';
import { Registry } from '../src/core/registry';
import { handleCallbackQuery, handleInlineQuery, handleMessage } from '../src/core/dispatcher';
import { i18nMiddleware } from '../src/core/middleware';
import { Locales } from '../src/core/i18n';
import { UserError } from '../src/core/errors';
import { clearConversation, setConversation } from '../src/core/conversation';
import { requireEmail } from '../src/core/validate';
import { chunkText, escapeHtml, escapeMarkdown } from '../src/core/format';
import { inlineKeyboard } from '../src/core/keyboard';
import { parseStartParam, startLink } from '../src/core/deeplink';
import { formatOffset, parseOffset } from '../src/core/time';
import { sessionKey } from '../src/core/session';
import { paginationKeyboard } from '../src/core/paginate';
import { guarded, adminOnly } from '../src/core/admin';
import { fakeCallback, fakeCore, fakeInline, fakeMessage } from './fixtures/telegram';

const locales = new Locales('en').define('en', { error_generic: 'oops', admins_only: 'no', hi: 'Hi {name}' }).define('tr', { hi: 'Selam {name}' });
const texts = (api: { sent(): Record<string, unknown>[] }) => api.sent().map((p) => p.text);

test('message routing: command, then conversation, then text, then fallback', async () => {
  const reg = new Registry()
    .use(i18nMiddleware(locales))
    .onCommand('help', (c) => c.reply('help'))
    .onConversation('ask', async (c, conv) => { await clearConversation(c); return c.reply(`got ${c.text} at ${conv.step}`); })
    .onText(/^hi (\w+)$/i, (c, { params }) => c.reply(c.t('hi', { name: params?.[0] })))
    .setFallback((c) => c.reply('?'));
  const { core, api, sessions } = fakeCore();

  await handleMessage(reg, fakeMessage('/help@WorkersLabBot'), core);
  await handleMessage(reg, fakeMessage('/help@SomeoneElse'), core); // not ours → fallback
  await handleMessage(reg, fakeMessage('hi Ada'), core);
  await handleMessage(reg, fakeMessage('hi Ada', { from: { id: 42, is_bot: false, first_name: 'A', language_code: 'tr' } }), core);
  await sessions.set(sessionKey(42, 42), { conv: { name: 'ask', step: 'one' } });
  await handleMessage(reg, fakeMessage('/help'), core); // a command wins over the conversation
  await handleMessage(reg, fakeMessage('blue'), core);
  await handleMessage(reg, fakeMessage('blue'), core); // conversation cleared → fallback

  assert.deepEqual(texts(api), ['help', '?', 'Hi Ada', 'Selam Ada', 'help', 'got blue at one', '?']);
  assert.equal(sessions.data.size, 0);
});

test('middleware that does not call next stops the update', async () => {
  const reg = new Registry().use(async () => {}).setFallback((c) => c.reply('reached'));
  const { core, api } = fakeCore();
  await handleMessage(reg, fakeMessage('x'), core);
  assert.equal(api.calls.length, 0);
});

test('errors: UserError reaches the user, others get the generic text, 403 is swallowed', async () => {
  const reg = new Registry()
    .use(i18nMiddleware(locales))
    .onCommand('bad', () => { throw new UserError('That is not allowed.'); })
    .onCommand('boom', () => { throw new Error('secret internal detail'); })
    .onConversation('signup', async (c) => { requireEmail(c.text, 'Bad email'); return c.reply('ok'); });
  const { core, api, sessions, pending, db } = fakeCore();
  await handleMessage(reg, fakeMessage('/bad'), core);
  await handleMessage(reg, fakeMessage('/boom'), core);
  await sessions.set(sessionKey(42, 42), { conv: { name: 'signup', step: 'email' } });
  await handleMessage(reg, fakeMessage('not-an-email'), core);
  assert.deepEqual(texts(api), ['That is not allowed.', 'oops', 'Bad email']);
  assert.equal((await sessions.get(sessionKey(42, 42))).conv?.step, 'email', 'a bad answer keeps the step');

  api.fail.sendMessage = 403;
  await handleMessage(reg, fakeMessage('/bad'), core); // must not throw
  await Promise.all(pending);
  assert.ok(db.statements.some((st) => /UPDATE users SET blocked/.test(st.sql)), 'a 403 marks the user blocked');
});

test('callbacks: exact before prefix, longest prefix wins, always answered once', async () => {
  const seen: string[] = [];
  const reg = new Registry()
    .onCallback('menu:x', async (c) => { seen.push('exact'); await c.answer('hey'); await c.answer('twice'); })
    .onCallbackPrefix('menu:', async (_c, { rest }) => { seen.push(`menu:${rest}`); })
    .onCallbackPrefix('menu:deep:', async (_c, { rest }) => { seen.push(`deep:${rest}`); })
    .onCallbackPrefix('boom:', () => { throw new Error('x'); });
  const { core, api } = fakeCore();
  for (const d of ['menu:x', 'menu:y', 'menu:deep:z', 'boom:1', 'nobody']) await handleCallbackQuery(reg, fakeCallback(d), core);
  assert.deepEqual(seen, ['exact', 'menu:y', 'deep:z']);
  const answers = api.sent('answerCallbackQuery');
  assert.equal(answers.length, 5, 'one answer per query, even when the handler throws or nothing matches');
  assert.equal(answers[0]?.text, 'hey');
});

test('inline queries are always answered', async () => {
  const { core, api } = fakeCore();
  await handleInlineQuery(new Registry(), fakeInline('x'), core);
  await handleInlineQuery(new Registry().onInlineQuery(() => { throw new Error('x'); }), fakeInline('x'), core);
  await handleInlineQuery(new Registry().onInlineQuery((c) => c.answerInline!([{ type: 'article', id: '1', title: 't', input_message_content: { message_text: 'm' } }])), fakeInline('x'), core);
  const answers = api.sent('answerInlineQuery');
  assert.equal(answers.length, 3);
  assert.deepEqual(answers.map((a) => (a.results as unknown[]).length), [0, 0, 1]);
});

test('adminOnly guards one command', async () => {
  const reg = new Registry().use(i18nMiddleware(locales)).onCommand('broadcast', guarded(adminOnly(), (c) => c.reply('sent')));
  const outsider = fakeCore({ ADMIN_CHAT_IDS: '7' });
  outsider.api.fail.getChatMember = 400;
  await handleMessage(reg, fakeMessage('/broadcast hi'), outsider.core);
  assert.deepEqual(texts(outsider.api), ['no']);
  const admin = fakeCore({ ADMIN_CHAT_IDS: '7,42' });
  await handleMessage(reg, fakeMessage('/broadcast hi'), admin.core);
  assert.deepEqual(texts(admin.api), ['sent']);
});

test('ownerOnly guards ADMIN_CHAT_IDS only and ignores chat admins', async () => {
  const { ownerOnly } = await import('../src/core/admin');
  const reg = new Registry().use(i18nMiddleware(locales)).onCommand('broadcast', guarded(ownerOnly(), (c) => c.reply('sent')));
  // A group admin whose id is not in ADMIN_CHAT_IDS is refused even when getChatMember returns "administrator".
  const groupAdmin = fakeCore({ ADMIN_CHAT_IDS: '42' });
  groupAdmin.api.getChatMember = async () => ({ status: 'administrator' }) as never;
  await handleMessage(reg, fakeMessage('/broadcast hi', { from: { id: 99, is_bot: false, first_name: 'Mod' }, chat: { id: -100, type: 'supergroup' } }), groupAdmin.core);
  assert.deepEqual(texts(groupAdmin.api), ['no']);
  const owner = fakeCore({ ADMIN_CHAT_IDS: '42' });
  await handleMessage(reg, fakeMessage('/broadcast hi'), owner.core);
  assert.deepEqual(texts(owner.api), ['sent']);
});

test('basics /broadcast refuses group admins not in ADMIN_CHAT_IDS and allows owner', async () => {
  const { createBot } = await import('../src/engine/bot');
  const { basics } = await import('../src/modules/basics');
  const bot = createBot([basics]);

  const mod = fakeCore({ ADMIN_CHAT_IDS: '42' });
  mod.api.getChatMember = async () => ({ status: 'administrator' }) as never;
  await handleMessage(bot.registry, fakeMessage('/broadcast hello', { from: { id: 99, is_bot: false, first_name: 'Mod' }, chat: { id: -100, type: 'supergroup' } }), { ...mod.core, bot });
  assert.match(String(texts(mod.api)[0] ?? ''), /admins|yönetici/i);

  const owner = fakeCore({ ADMIN_CHAT_IDS: '42' });
  const enqueued: unknown[] = [];
  owner.core.enqueue = async (task, payload) => { enqueued.push({ task, payload }); };
  await handleMessage(bot.registry, fakeMessage('/broadcast hello'), { ...owner.core, bot });
  assert.equal(enqueued.length, 1);
});

test('setConversation keeps the name; sessions without a chat use the user key', async () => {
  const reg = new Registry().onCommand('go', (c) => setConversation(c, 'signup', { step: 'email' }));
  const { core, sessions } = fakeCore();
  await handleMessage(reg, fakeMessage('/go'), core);
  assert.deepEqual(await sessions.get('session:42:42'), { conv: { step: 'email', name: 'signup' } });
  assert.equal(sessionKey(null, 5), 'session:u5:5');
  assert.equal(sessionKey(null, null), 'session:u0:0');
});

test('format, keyboard, deeplink, time, paginate helpers', () => {
  assert.equal(escapeHtml('<a href="x">&</a>'), '&lt;a href=&quot;x&quot;&gt;&amp;&lt;/a&gt;');
  assert.equal(escapeMarkdown('1.5 (ok)!'), '1\\.5 \\(ok\\)\\!');
  const chunks = chunkText(`${'a'.repeat(3000)}\n${'b'.repeat(3000)}`);
  assert.deepEqual(chunks.map((c) => c.length), [3000, 3000]);
  assert.ok(chunkText('x'.repeat(9000)).every((c) => c.length <= 4000));
  assert.deepEqual(inlineKeyboard([[{ text: 'A', data: 'a' }, { text: 'B', url: 'https://x' }]]).inline_keyboard[0], [
    { text: 'A', callback_data: 'a' }, { text: 'B', url: 'https://x' },
  ]);
  assert.throws(() => inlineKeyboard([[{ text: 'x', data: 'ş'.repeat(40) }]]), /64 bytes/);
  assert.deepEqual(parseStartParam('ref_123'), { name: 'ref', args: ['123'], raw: 'ref_123' });
  assert.equal(parseStartParam('  '), null);
  assert.equal(startLink('WorkersLabBot', 'signup'), 'https://t.me/WorkersLabBot?start=signup');
  assert.throws(() => startLink('WorkersLabBot', 'a b'));
  assert.equal(parseOffset('+3'), 180);
  assert.equal(parseOffset('UTC-5:30'), -330);
  assert.equal(parseOffset('+15'), null);
  assert.equal(parseOffset('3'), null);
  assert.equal(formatOffset(330), 'UTC+5:30');
  assert.deepEqual(paginationKeyboard('rem:', { page: 1, hasMore: true }), [[{ text: '«', data: 'rem:0' }, { text: '»', data: 'rem:2' }]]);
  assert.deepEqual(paginationKeyboard('rem:', { page: 0, hasMore: false }), []);
});
