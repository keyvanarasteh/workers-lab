import { db, kv } from 'sdk';
import { eq } from 'sdk/db';
import { auditLogs, blockedIps, users } from '../schema.js';
import { requireAdmin } from './engine/admin.js';
import { createBot } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { UserError, requireInt, requireText } from './engine/validate.js';

const now = () => Math.floor(Date.now() / 1000);

function isValidPublicIpv4(raw) {
  const parts = String(raw ?? '').trim().split('.');
  if (parts.length !== 4) return false;
  const nums = parts.map((p) => (/^\d{1,3}$/.test(p) ? Number(p) : -1));
  if (nums.some((n) => n < 0 || n > 255)) return false;
  const [a, b] = nums;
  if (a === 0 || a === 10 || a === 127 || a >= 224) return false;
  if (a === 172 && b >= 16 && b <= 31) return false;
  if (a === 192 && b === 168) return false;
  return !(a === 169 && b === 254);
}

async function syncKvCache(userId) {
  const ts = now();
  const rows = await db.select().from(blockedIps).where(eq(blockedIps.ownerId, userId)).all();
  const active = rows.filter((r) => r.expiresAt === 0 || r.expiresAt > ts);
  await kv.set(`fw:active:${userId}`, active.map((r) => r.ip));
  return active;
}

export const commands = {
  status: {
    description: 'Show active nftables blocklist',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      const ts = now();
      const active = await syncKvCache(userId);
      const lines = ['<b>NFT Shield Sync (tgcloud)</b>', `Aktif Kural: <b>${active.length}</b>`, ''];
      if (active.length === 0) lines.push('Aktif engelli IP bulunmuyor.');
      for (const r of active.slice(0, 15)) {
        const exp = r.expiresAt === 0 ? 'Kalici' : `${Math.max(1, Math.round((r.expiresAt - ts) / 60))} dk`;
        lines.push(`• <code>${escapeHtml(r.ip)}</code> (${exp}) — ${escapeHtml(r.reason)}`);
      }
      return reply(lines.join('\n'), {
        reply_markup: inlineKeyboard([[{ text: 'nftables Sync Komutu Uret', data: 'sync:now' }]]),
      });
    },
  },
  block: {
    description: 'Block a public IPv4 address: /block <ip> [minutes] [reason]',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const tokens = requireText(args, 7, 200, 'IP and reason').split(/\s+/);
      const ip = tokens[0];
      if (!isValidPublicIpv4(ip)) throw new UserError('Gecersiz veya yerel/ozel IPv4 adresi.');
      const mins = tokens[1] && /^\d+$/.test(tokens[1]) ? requireInt(tokens[1], 1, 43200, 'Minutes') : 0;
      const reason = (mins > 0 ? tokens.slice(2) : tokens.slice(1)).join(' ') || 'manual-block';
      const ts = now();
      const existing = await db.select().from(blockedIps).where(eq(blockedIps.ownerId, userId)).all();
      for (const row of existing.filter((r) => r.ip === ip)) {
        await db.delete(blockedIps).where(eq(blockedIps.id, row.id)).run();
      }
      await db.insert(blockedIps).values({ ownerId: userId, ip, reason: reason.slice(0, 120), expiresAt: mins > 0 ? ts + mins * 60 : 0, createdAt: ts }).run();
      await db.insert(auditLogs).values({ ownerId: userId, action: 'BLOCK', ip, detail: reason.slice(0, 120), createdAt: ts }).run();
      await syncKvCache(userId);
      return reply(`<b>Engellendi:</b> <code>${escapeHtml(ip)}</code> (${mins > 0 ? `${mins} dk` : 'Kalici'})`, {
        reply_markup: inlineKeyboard([[{ text: `Engeli Kaldir (${ip})`, data: `unblock:${ip}` }]]),
      });
    },
  },
  unblock: {
    description: 'Unblock an IPv4 address: /unblock <ip>',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const ip = requireText(args, 7, 45, 'IP').split(/\s+/)[0];
      if (!isValidPublicIpv4(ip)) throw new UserError('Gecersiz IPv4 adresi.');
      const existing = await db.select().from(blockedIps).where(eq(blockedIps.ownerId, userId)).all();
      for (const row of existing.filter((r) => r.ip === ip)) {
        await db.delete(blockedIps).where(eq(blockedIps.id, row.id)).run();
      }
      await db.insert(auditLogs).values({ ownerId: userId, action: 'UNBLOCK', ip, detail: 'manual-unblock', createdAt: now() }).run();
      await syncKvCache(userId);
      return reply(`<b>Engel Kaldirildi:</b> <code>${escapeHtml(ip)}</code>`);
    },
  },
  sync: {
    description: 'Generate nftables set update commands',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      const active = await syncKvCache(userId);
      if (active.length === 0) return reply('Aktif engelli IP bulunmuyor.');
      return reply(`<pre>nft flush set inet filter blackhole\nnft add element inet filter blackhole { ${active.map((r) => escapeHtml(r.ip)).join(', ')} }</pre>`);
    },
  },
};

export const bot = createBot({
  title: 'NFT Shield Sync',
  commands,
  callbacks: {
    'unblock:': async ({ userId, rest, reply }) => {
      await requireAdmin(userId);
      const ip = rest.trim();
      const existing = await db.select().from(blockedIps).where(eq(blockedIps.ownerId, userId)).all();
      for (const row of existing.filter((r) => r.ip === ip)) {
        await db.delete(blockedIps).where(eq(blockedIps.id, row.id)).run();
      }
      await db.insert(auditLogs).values({ ownerId: userId, action: 'UNBLOCK', ip, detail: 'inline-button', createdAt: now() }).run();
      await syncKvCache(userId);
      await reply(`<b>Buton ile Engel Kaldirildi:</b> <code>${escapeHtml(ip)}</code>`);
    },
    'sync:': async ({ userId, reply }) => {
      await requireAdmin(userId);
      const active = await syncKvCache(userId);
      if (active.length === 0) return reply('Aktif engelli IP bulunmuyor.');
      await reply(`<pre>nft flush set inet filter blackhole\nnft add element inet filter blackhole { ${active.map((r) => escapeHtml(r.ip)).join(', ')} }</pre>`);
    },
  },
  privacyLines: ['Your Telegram user id, first name, blocked public IPs, and firewall audit logs are stored in Serverless DB and KV.'],
  forgetHooks: [
    async (userId) => {
      await db.delete(blockedIps).where(eq(blockedIps.ownerId, userId)).run();
      await db.delete(auditLogs).where(eq(auditLogs.ownerId, userId)).run();
      await db.delete(users).where(eq(users.userId, userId)).run();
      await kv.set(`fw:active:${userId}`, []);
    },
  ],
  onMessage: async ({ from }) => {
    const row = { firstName: from.first_name ?? null, seenAt: now() };
    await db.insert(users).values({ userId: from.id, ...row }).onConflictDoUpdate({ target: users.userId, set: row }).run();
  },
});
