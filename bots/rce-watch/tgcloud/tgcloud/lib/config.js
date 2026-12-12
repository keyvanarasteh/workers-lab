import { db } from 'sdk';
import { desc, eq } from 'sdk/db';
import { advisories, subscriptions } from '../schema.js';
import { requireAdmin } from './engine/admin.js';
import { createBot } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { UserError } from './engine/validate.js';
import { advisoryText, parseMinCvss } from './feed.js';

export const latestAdvisories = (limit = 5) => db.select().from(advisories).orderBy(desc(advisories.added)).limit(limit).all();

const unsubscribe = (chatId) => db.delete(subscriptions).where(eq(subscriptions.chatId, chatId)).run();

export const commands = {
  cves: {
    description: 'Latest RCE advisories',
    run: async ({ reply }) => {
      const list = await latestAdvisories();
      if (!list.length) return reply('No advisories yet. The feed is read every 12 hours.');
      await reply(`<b>Latest RCE advisories</b>\n\n${list.map((a) => `• <b>${escapeHtml(a.id)}</b> — ${escapeHtml(a.title)}`).join('\n')}`, {
        reply_markup: inlineKeyboard(list.map((a) => [{ text: a.id, data: `cve:${a.id}` }])),
      });
    },
  },
  subscribe: {
    description: 'Send alerts to this chat (admin)',
    run: async ({ userId, chatId, args, reply }) => {
      await requireAdmin(userId);
      const minCvss = parseMinCvss(args);
      if (minCvss === null) throw new UserError('CVSS threshold must be between 0.0 and 10.0.');
      await db
        .insert(subscriptions)
        .values({ chatId, minCvss, createdAt: Math.floor(Date.now() / 1000) })
        .onConflictDoUpdate({ target: subscriptions.chatId, set: { minCvss } })
        .run();
      await reply(`Subscribed this chat to alerts (min CVSS: ${minCvss.toFixed(1)}).`);
    },
  },
  unsubscribe: {
    description: 'Stop alerts in this chat (admin)',
    run: async ({ userId, chatId, reply }) => {
      await requireAdmin(userId);
      await unsubscribe(chatId);
      await reply('Unsubscribed this chat from alerts.');
    },
  },
};

export const bot = createBot({
  title: 'RCE Watch',
  commands,
  privacyLines: ['Only subscribed chat ids and their CVSS threshold.'],
  forgetHooks: [unsubscribe],
  callbacks: {
    'cve:': async ({ rest, reply }) => {
      const a = await db.select().from(advisories).where(eq(advisories.id, rest)).get();
      await reply(a ? advisoryText(a) : 'That advisory is no longer listed.');
    },
  },
});
