import { api, db } from 'sdk';
import { eq } from 'sdk/db';
import { chats } from '../schema.js';
import { isAdmin, requireAdmin } from './engine/admin.js';
import { createBot } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { UserError } from './engine/validate.js';
import { parseIp } from './ip.js';
import {
  ingest, mute, now, openIncidents, settings, summary, summaryText, transition, unmute,
} from './store.js';
import { NOISE_PORTS, SENSITIVE_PORTS } from './parse.js';
import { escalateOne } from '../tasks/escalate.js';

const unsubscribe = (chatId) => db.delete(chats).where(eq(chats.chatId, chatId)).run();

export function parseIpArg(raw) {
  const ip = String(raw ?? '').trim();
  if (!ip || ip.length > 45 || !parseIp(ip)) throw new UserError('Send a valid IPv4 or IPv6 address.');
  return ip;
}

/** `/ingest [sensor]` on the first line, log lines below it (the shared parser collapses spaces in args). */
export function splitIngest(text) {
  const [first = '', ...rest] = String(text ?? '').split(/\r?\n/);
  const sensor = first.trim().split(/\s+/)[1] ?? 'telegram';
  return { sensor: sensor.toLowerCase(), lines: rest.join('\n') };
}

export const commands = {
  status: {
    description: 'Firewall summary of the last 24 hours (admin)',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      await reply(summaryText(await summary(now() - 86400)));
    },
  },
  alerts: {
    description: 'Open alarms (admin)',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      const list = await openIncidents(10);
      if (!list.length) return reply('No open incidents. 🎉');
      const lines = list.map((i) => `• <b>#${i.id}</b> ${escapeHtml(i.kind)}/${escapeHtml(i.severity)} <code>${escapeHtml(i.src)}</code> → ${i.dport || 'icmp'} (${i.hits})${i.status === 'escalated' ? ' ⏫' : ''}`);
      await reply(`<b>Open incidents</b>\n\n${lines.join('\n')}`, {
        reply_markup: inlineKeyboard(list.slice(0, 5).map((i) => [{ text: `✅ #${i.id}`, data: `fla:ack:${i.id}` }, { text: `🔇 #${i.id}`, data: `fla:mute:${i.id}` }])),
      });
    },
  },
  digest: {
    description: 'Send the daily digest now (admin)',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      await reply(`📊 <b>Daily firewall digest</b>\n\n${summaryText(await summary(now() - 86400))}`);
    },
  },
  rules: {
    description: 'Alarm rules and thresholds (admin)',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      const cfg = await settings();
      await reply([
        '<b>Alarm rules</b>',
        `🚨 Attack burst: one source blocked ≥ ${cfg.threshold} times within ${cfg.windowSec} s`,
        '🔥 Open door: an internet source ALLOWED on a sensitive port',
        `⏫ Escalation: an incident not acknowledged within ${Math.round(cfg.escalateAfter / 60)} min goes to the admins`,
        '',
        `Sensitive ports: ${[...SENSITIVE_PORTS].join(', ')}`,
        `Ports counted as noise: ${[...NOISE_PORTS].join(', ')}`,
        `Trusted sources: ${cfg.trusted.length ? escapeHtml(cfg.trusted.join(', ')) : '—'}`,
      ].join('\n'));
    },
  },
  mute: {
    description: 'Mute alarms for one IP for 1 hour (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const ip = parseIpArg(args);
      if (!(await mute(ip))) return reply('The mute could not be saved. Alarms keep coming.');
      await reply(`🔇 <code>${escapeHtml(ip)}</code> raises no alarm for 1 hour.`);
    },
  },
  ingest: {
    description: 'Paste UFW / pfSense lines below the command (admin)',
    run: async ({ message, userId, reply }) => {
      await requireAdmin(userId);
      const { sensor, lines } = splitIngest(message.text);
      if (!lines.trim()) throw new UserError('Put the log lines on the lines below /ingest [sensor].');
      const r = await ingest(sensor, lines);
      await reply(`Received from <code>${escapeHtml(sensor)}</code>: ${r.events} events, ${r.noise} noise, ${r.trusted} trusted, ${r.ignored} ignored → <b>${r.incidents}</b> new incidents.`);
    },
  },
  alarm_on: {
    description: 'Send alarms and the daily digest to this chat (admin)',
    run: async ({ userId, chatId, reply }) => {
      await requireAdmin(userId);
      await db.insert(chats).values({ chatId, createdAt: now() }).onConflictDoUpdate({ target: chats.chatId, set: { chatId } }).run();
      await reply('This chat now receives alarms and the daily digest.');
    },
  },
  alarm_off: {
    description: 'Stop alarms in this chat (admin)',
    run: async ({ userId, chatId, reply }) => {
      await requireAdmin(userId);
      await unsubscribe(chatId);
      await reply('This chat was removed from the alarm list.');
    },
  },
  unmute: {
    description: 'Remove a mute for one IP (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const ip = parseIpArg(args);
      await unmute(ip);
      await reply(`Mute removed for <code>${escapeHtml(ip)}</code>.`);
    },
  },
};

const who = (from) => escapeHtml(from?.username ? `@${from.username}` : from?.first_name ?? String(from?.id));

/** Edits the alarm the button belongs to, so the whole chat sees who handled it. */
function edit(query, text) {
  if (!query.message) return null;
  return api.editMessageText({ chat_id: query.message.chat.id, message_id: query.message.message_id, text, parse_mode: 'HTML' });
}

async function onButton(action, { query, userId, rest, reply }) {
  if (!/^\d{1,12}$/.test(rest)) return reply('This incident is already closed or deleted.');
  if (!(await isAdmin(userId))) return reply('Admins only.');
  const id = Number(rest);
  if (action === 'esc') {
    return reply((await escalateOne(id, true)) ? `⏫ #${id} sent to the admins.` : 'This incident is already closed or deleted.');
  }
  const inc = await transition(id, action === 'ack' ? 'acked' : 'muted', ['open', 'escalated']);
  if (!inc) return reply('This incident is already closed or deleted.');
  if (action === 'ack') return edit(query, `✅ #${id} acknowledged by ${who(query.from)}\n<code>${escapeHtml(inc.src)}</code> → ${inc.dport || 'icmp'}`);
  const saved = await mute(inc.src);
  // the whole chat sees the edited alarm: it must not promise a mute that was never stored (same text as Workers)
  return edit(query, saved
    ? `🔇 #${id} muted: <code>${escapeHtml(inc.src)}</code> raises no alarm for 1 hour (${who(query.from)}).`
    : `⚠️ #${id} closed (${who(query.from)}), but the mute for <code>${escapeHtml(inc.src)}</code> could not be saved. Alarms keep coming.`);
}

export const bot = createBot({
  title: 'Firewall Log Alarm',
  commands,
  privacyLines: [
    'No raw log lines: only hourly totals of firewall decisions (source IP, port, protocol), kept 14 days.',
    'Incidents (source IP, port, status), kept 30 days; no user ids are stored with them.',
    'The ids of chats that receive alarms, until /alarm_off or /forget.',
  ],
  forgetHooks: [unsubscribe],
  callbacks: {
    'fla:ack:': (ctx) => onButton('ack', ctx),
    'fla:mute:': (ctx) => onButton('mute', ctx),
    'fla:esc:': (ctx) => onButton('esc', ctx),
  },
});

