import { db } from 'sdk';
import { asc, eq } from 'sdk/db';
import { allowlist, servers } from '../schema.js';
import { isAdmin, requireAdmin } from './engine/admin.js';
import { createBot } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { UserError } from './engine/validate.js';
import {
  addAllowlist,
  applyBan,
  buildDigestHtml,
  forgetUser,
  getActiveBans,
  ignoreIp,
  nowSec,
  recordAudit,
  recordReport,
  removeAllowlist,
  removeBan,
} from './fleet.js';
import { DEFAULT_TTL_SEC, formatDuration, parseTtlSec, validateServerName } from './net.js';

export const commands = {
  servers: {
    description: 'List registered servers and heartbeats',
    run: async ({ reply }) => {
      const now = nowSec();
      const rows = await db.select().from(servers).orderBy(asc(servers.name)).all();
      if (!rows.length) return reply('No servers registered yet. Add one with <code>/agent_add vps-1</code>.');
      const lines = rows.map((s) => {
        const status =
          s.lastSeenAt === 0
            ? '⚪ awaiting first report'
            : now - s.lastSeenAt <= 1800
              ? `🟢 ${formatDuration(now - s.lastSeenAt)} ago`
              : `🟡 silent (${formatDuration(now - s.lastSeenAt)})`;
        return `• <code>${escapeHtml(s.name)}</code> — ${status}`;
      });
      await reply(`<b>Fleet Shield — Registered Servers</b>\n\n${lines.join('\n')}`);
    },
  },
  agent_add: {
    description: 'Register a fleet server (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const name = validateServerName(args);
      const existing = await db.select().from(servers).where(eq(servers.name, name)).get();
      if (existing) throw new UserError(`Server ${name} is already registered.`);
      const now = nowSec();
      await db.insert(servers).values({ name, createdBy: userId, createdAt: now, lastSeenAt: 0 }).run();
      await recordAudit(userId, 'agent_add', name, now);
      await reply(`Registered server <code>${escapeHtml(name)}</code>. Report events with <code>/report ${escapeHtml(name)} &lt;ip&gt; [jail]</code>.`);
    },
  },
  agent_del: {
    description: 'Remove a registered server (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const name = validateServerName(args);
      const existing = await db.select().from(servers).where(eq(servers.name, name)).get();
      if (!existing) throw new UserError(`Server ${name} was not found.`);
      await db.delete(servers).where(eq(servers.name, name)).run();
      await recordAudit(userId, 'agent_del', name);
      await reply(`Removed server <code>${escapeHtml(name)}</code>.`);
    },
  },
  report: {
    description: 'Report an IP event from a server (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const [rawServer = '', rawIp = '', rawJail = 'sshd'] = args.trim().split(/\s+/);
      if (!rawServer || !rawIp) throw new UserError('Usage: /report <server> <ip> [jail]');
      const res = await recordReport({ serverName: rawServer, rawIp, rawJail, actorId: userId });
      if (res.ignored) return reply(`Ignored: <code>${escapeHtml(res.ip)}</code> matches the protected allow-list.`);
      await reply(
        `Recorded event: <code>${escapeHtml(res.server)}</code> → <code>${escapeHtml(res.ip)}</code> (${escapeHtml(res.jail)})` +
          (res.correlated ? ' — cross-server alert queued.' : '.'),
      );
    },
  },
  bans: {
    description: 'List active fleet bans',
    run: async ({ reply }) => {
      const now = nowSec();
      const active = await getActiveBans(now);
      if (!active.length) return reply('No active fleet bans right now.');
      const top = active.slice(0, 8);
      const lines = top.map(
        (b) => `• <code>${escapeHtml(b.target)}</code> — ${escapeHtml(formatDuration(b.expiresAt - now))} left · ${escapeHtml(b.reason)}`,
      );
      await reply(`<b>Active Fleet Bans (${active.length})</b>\n\n${lines.join('\n')}`, {
        reply_markup: inlineKeyboard(top.map((b) => [{ text: `🔓 Unban ${b.target}`, data: `unban:${b.target}` }])),
      });
    },
  },
  ban: {
    description: 'Ban an IP or CIDR across the fleet (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const tokens = args.trim().split(/\s+/).filter(Boolean);
      if (!tokens.length) throw new UserError('Usage: /ban <ip|cidr> [ttl: 24h|7d] [reason]');
      const rawTarget = tokens[0] ?? '';
      let ttlSec = DEFAULT_TTL_SEC;
      let reasonStart = 1;
      if (tokens[1] && /^\d{1,7}(s|m|h|d)?$/i.test(tokens[1])) {
        ttlSec = parseTtlSec(tokens[1]);
        reasonStart = 2;
      }
      const reason = tokens.slice(reasonStart).join(' ') || 'manual ban';
      const { target } = await applyBan({ target: rawTarget, ttlSec, reason, actorId: userId });
      await reply(`<b>Banned across fleet:</b> <code>${escapeHtml(target)}</code>\nTTL: ${escapeHtml(formatDuration(ttlSec))} · Reason: ${escapeHtml(reason)}`);
    },
  },
  unban: {
    description: 'Remove an active ban (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      if (!args.trim()) throw new UserError('Usage: /unban <ip|cidr>');
      const { target, removed } = await removeBan({ target: args.trim(), actorId: userId });
      await reply(removed ? `Removed active ban for <code>${escapeHtml(target)}</code>.` : `No active ban found for <code>${escapeHtml(target)}</code>.`);
    },
  },
  allow: {
    description: 'Manage protected allow-list ranges (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const tokens = args.trim().split(/\s+/).filter(Boolean);
      if (!tokens.length) {
        const rows = await db.select().from(allowlist).all();
        if (!rows.length) return reply('Allow-list is empty. Add one with <code>/allow 198.51.100.0/24 office</code>.');
        const lines = rows.map((a) => `• <code>${escapeHtml(a.cidr)}</code>${a.note ? ` — ${escapeHtml(a.note)}` : ''}`);
        return reply(`<b>Protected Allow-list</b>\n\n${lines.join('\n')}`);
      }
      if (tokens[0] === 'del' || tokens[0] === 'rm') {
        if (!tokens[1]) throw new UserError('Usage: /allow del <ip|cidr>');
        const { cidr, removed } = await removeAllowlist({ cidr: tokens[1], actorId: userId });
        return reply(removed ? `Removed from allow-list: <code>${escapeHtml(cidr)}</code>.` : `Range <code>${escapeHtml(cidr)}</code> was not in the allow-list.`);
      }
      const { cidr, deactivatedBans } = await addAllowlist({ cidr: tokens[0], note: tokens.slice(1).join(' '), actorId: userId });
      const extra = deactivatedBans > 0 ? ` (${deactivatedBans} overlapping ban(s) removed)` : '';
      return reply(`Protected range added: <code>${escapeHtml(cidr)}</code>${extra}`);
    },
  },
  digest: {
    description: 'Show 24h fleet security digest',
    run: async ({ reply }) => reply(await buildDigestHtml()),
  },
};

async function guardCallback(userId, reply) {
  if (await isAdmin(userId)) return true;
  await reply('Admins only.');
  return false;
}

export const bot = createBot({
  title: 'Fleet Shield',
  commands,
  privacyLines: [
    'Registered server names, reported offending IPs, active bans, allow-list ranges, and admin audit actions.',
    'Reports and audit records are cleaned up after 30 days; /forget removes your reports and anonymizes your references.',
  ],
  forgetHooks: [forgetUser],
  callbacks: {
    'ban24:': async ({ userId, rest, reply }) => {
      if (!(await guardCallback(userId, reply))) return;
      const { target } = await applyBan({ target: rest, ttlSec: 86_400, reason: 'correlation alert', actorId: userId });
      await reply(`✅ Decided: banned <code>${escapeHtml(target)}</code> across the fleet for <b>24h</b>.`);
    },
    'ban7d:': async ({ userId, rest, reply }) => {
      if (!(await guardCallback(userId, reply))) return;
      const { target } = await applyBan({ target: rest, ttlSec: 7 * 86_400, reason: 'correlation alert', actorId: userId });
      await reply(`✅ Decided: banned <code>${escapeHtml(target)}</code> across the fleet for <b>7d</b>.`);
    },
    'ign:': async ({ userId, rest, reply }) => {
      if (!(await guardCallback(userId, reply))) return;
      const { ip } = await ignoreIp({ ip: rest, actorId: userId });
      await reply(`✅ Decided: ignored correlation alert for <code>${escapeHtml(ip)}</code>.`);
    },
    'alw:': async ({ userId, rest, reply }) => {
      if (!(await guardCallback(userId, reply))) return;
      const { cidr } = await addAllowlist({ cidr: rest, note: 'approved via alert', actorId: userId });
      await reply(`🛡 Decided: added <code>${escapeHtml(cidr)}</code> to protected allow-list.`);
    },
    'unban:': async ({ userId, rest, reply }) => {
      if (!(await guardCallback(userId, reply))) return;
      const { target, removed } = await removeBan({ target: rest, actorId: userId });
      await reply(removed ? `Removed active ban for <code>${escapeHtml(target)}</code>.` : `No active ban found for <code>${escapeHtml(target)}</code>.`);
    },
  },
});
