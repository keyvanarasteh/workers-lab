import { db } from 'sdk';
import { eq } from 'sdk/db';
import { alerts, users } from '../schema.js';
import { createBot } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { UserError } from './engine/validate.js';

const now = () => Math.floor(Date.now() / 1000);

const PATTERNS = [
  { id: 'aws-access-key', regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/ },
  { id: 'github-pat', regex: /\bgh[pousr]_[A-Za-z0-9_]{36,}\b/ },
  { id: 'private-key', regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/ },
];

function maskValue(raw) {
  if (raw.length <= 8) return '****';
  return `${raw.slice(0, 4)}...${raw.slice(-4)}`;
}

export const commands = {
  status: {
    description: 'Show WRK-11 sentinel summary',
    run: async ({ userId, reply }) => {
      const rows = await db.select().from(alerts).where(eq(alerts.userId, userId)).all();
      const openCount = rows.filter((r) => r.status === 'open').length;
      return reply(`<b>WRK-11 Sentinel (tgcloud)</b>\nAlerts: <b>${rows.length}</b> (Open: <b>${openCount}</b>)`);
    },
  },
  scan: {
    description: 'Scan a snippet for leaked secret patterns',
    run: async ({ userId, args, reply }) => {
      if (!args.trim()) throw new UserError('Usage: /scan <snippet>');
      const hit = PATTERNS.find((p) => p.regex.test(args));
      if (!hit) return reply('No secret pattern matched in snippet.');

      const match = args.match(hit.regex)?.[0] ?? 'secret';
      const masked = maskValue(match);
      const alertId = `tg_${Date.now().toString(36)}`;
      await db.insert(alerts).values({
        alertId,
        userId,
        repo: 'manual-snippet',
        ruleId: hit.id,
        maskedMatch: masked,
        status: 'open',
        createdAt: now(),
      }).run();

      return reply(
        `<b>Secret Pattern Matched</b>\nRule: <code>${escapeHtml(hit.id)}</code>\nMatch: <code>${escapeHtml(masked)}</code>`,
        {
          reply_markup: inlineKeyboard([[
            { text: 'Acknowledge', data: `sentinel:ack:${alertId}` },
            { text: 'False Positive', data: `sentinel:fp:${alertId}` },
          ]]),
        },
      );
    },
  },
  alerts: {
    description: 'List your recorded alerts',
    run: async ({ userId, reply }) => {
      const rows = await db.select().from(alerts).where(eq(alerts.userId, userId)).all();
      if (!rows.length) return reply('No alerts recorded yet.');
      const lines = rows.slice(0, 5).map(
        (r) => `• <code>${escapeHtml(r.ruleId)}</code> (${escapeHtml(r.maskedMatch)}) — <b>${escapeHtml(r.status)}</b>`,
      );
      return reply(`<b>Your Alerts</b>\n${lines.join('\n')}`);
    },
  },
};

async function setAlertStatus(alertId, status) {
  const existing = await db.select().from(alerts).where(eq(alerts.alertId, alertId)).get();
  if (!existing) return false;
  await db
    .insert(alerts)
    .values({ ...existing, status })
    .onConflictDoUpdate({ target: alerts.alertId, set: { status } })
    .run();
  return true;
}

export const callbacks = {
  'sentinel:ack:': async ({ rest, reply }) => {
    const updated = await setAlertStatus(rest, 'acknowledged');
    if (!updated) return reply(`Alert <code>${escapeHtml(rest)}</code> not found.`);
    return reply(`Alert <code>${escapeHtml(rest)}</code> marked as <b>acknowledged</b>.`);
  },
  'sentinel:fp:': async ({ rest, reply }) => {
    const updated = await setAlertStatus(rest, 'false_positive');
    if (!updated) return reply(`Alert <code>${escapeHtml(rest)}</code> not found.`);
    return reply(`Alert <code>${escapeHtml(rest)}</code> marked as <b>false_positive</b>.`);
  },
};

export const bot = createBot({
  title: 'WRK-11 Secret-Leak Sentinel',
  commands,
  callbacks,
  privacyLines: [
    'Your Telegram user id, first name and masked secret-scan alerts, deleted on /forget or after 180 days.',
  ],
  forgetHooks: [
    (userId) => db.delete(alerts).where(eq(alerts.userId, userId)).run(),
    (userId) => db.delete(users).where(eq(users.userId, userId)).run(),
  ],
  onMessage: async ({ from }) => {
    const row = { firstName: from.first_name ?? null, seenAt: now() };
    await db.insert(users).values({ userId: from.id, ...row }).onConflictDoUpdate({ target: users.userId, set: row }).run();
  },
});
