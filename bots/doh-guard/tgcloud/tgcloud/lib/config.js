import { db } from 'sdk';
import { users } from '../schema.js';
import { requireAdmin } from './engine/admin.js';
import { createBot } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';
import { requireInt, UserError } from './engine/validate.js';
import { CURATED_FEEDS, fetchThreatFeed } from './feeds.js';
import {
  evaluatePolicy,
  requireValidDomain,
  validateFirewallMode,
  validateSinkholeMode,
} from './policy.js';
import {
  countRules,
  deleteRule,
  forgetUser,
  getAlertById,
  getSettings,
  getStats,
  listRecentAudits,
  listRules,
  loadPolicySnapshot,
  nowSec,
  recordAudit,
  setSetting,
  updateAlertStatus,
  upsertFeedRules,
  upsertRule,
} from './storage.js';

export async function syncAllFeeds(opts = {}) {
  let feedsSynced = 0;
  let domainsUpserted = 0;

  for (const feed of CURATED_FEEDS) {
    try {
      const result = await fetchThreatFeed(feed, opts);
      feedsSynced += 1;
      domainsUpserted += await upsertFeedRules(result.domains, feed.category);
    } catch (e) {
      console.warn('tgcloud feed sync failed', feed.id, String(e));
    }
  }
  return { feedsSynced, domainsUpserted };
}

export const commands = {
  check: {
    description: 'Dry-run domain policy check',
    run: async ({ args, reply }) => {
      if (!args.trim()) return reply('Usage: /check &lt;domain&gt; (e.g. /check ads.example.com)');
      const domain = requireValidDomain(args);
      const snapshot = await loadPolicySnapshot();
      const verdict = evaluatePolicy(domain, snapshot);
      return reply(
        [
          '<b>Policy Check</b>',
          `Domain: <code>${escapeHtml(verdict.domain)}</code>`,
          `Decision: <b>${escapeHtml(verdict.decision)}</b>`,
          `Mode: <code>${escapeHtml(snapshot.mode)}</code> (${escapeHtml(snapshot.sinkholeMode)})`,
          `Matched rule: <code>${escapeHtml(verdict.matchedRule ?? 'none')}</code>`,
          `Reason: ${escapeHtml(verdict.reason)}`,
        ].join('\n'),
      );
    },
  },
  status: {
    description: 'Firewall mode and 24h status',
    run: async ({ reply }) => {
      const [settings, rules, stats24] = await Promise.all([
        getSettings(),
        countRules(),
        getStats(24),
      ]);
      const ratio = (stats24.blockRatio * 100).toFixed(1);
      return reply(
        [
          '<b>DoH Guard Status (tgcloud)</b>',
          `Firewall mode: <code>${escapeHtml(settings.mode)}</code>`,
          `Sinkhole mode: <code>${escapeHtml(settings.sinkholeMode)}</code>`,
          `Rules: ${rules.total} (Blocked: ${rules.blocked}, Allowed: ${rules.allowed})`,
          `Last 24h: ${stats24.total} queries, ${stats24.blocked} blocked (${ratio}%)`,
        ].join('\n'),
      );
    },
  },
  setup: {
    description: 'Mini App simulator & DoH endpoint guide',
    run: ({ reply }) =>
      reply(
        [
          '<b>DoH Guard Setup</b>',
          '• <b>Mini App Policy Simulator:</b> Open the bot Menu Button in Telegram to inspect live mode, rules, and simulate domains.',
          '• <b>Device DoH Resolver (Cloudflare Workers):</b> Point browser/Android/iOS Private DNS to <code>https://&lt;your-worker&gt;.workers.dev/m/doh-guard/dns-query</code> (RFC 8484) or <code>/m/doh-guard/resolve</code> (JSON).',
          '• Raw client IPs are never stored on either platform.',
        ].join('\n'),
      ),
  },
  block: {
    description: 'Block a domain (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const parts = args.trim().split(/\s+/).filter(Boolean);
      if (!parts[0]) return reply('Usage: /block &lt;domain&gt; [category]');
      const domain = requireValidDomain(parts[0]);
      const category = (parts[1] ?? 'custom').toLowerCase().replace(/[^a-z0-9_-]/g, '').slice(0, 32) || 'custom';
      await upsertRule({ domain, action: 'block', category, matchSubdomains: true, createdBy: userId });
      await recordAudit({ actorId: userId, action: 'block', target: domain, detail: category });
      return reply(`Blocked: <code>${escapeHtml(domain)}</code> (category: <code>${escapeHtml(category)}</code>).`);
    },
  },
  allow: {
    description: 'Allowlist a domain (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      if (!args.trim()) return reply('Usage: /allow &lt;domain&gt;');
      const domain = requireValidDomain(args);
      await upsertRule({ domain, action: 'allow', category: 'allowlist', matchSubdomains: true, createdBy: userId });
      await recordAudit({ actorId: userId, action: 'allow', target: domain });
      return reply(`Allowlisted: <code>${escapeHtml(domain)}</code>.`);
    },
  },
  unblock: {
    description: 'Remove a domain rule (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      if (!args.trim()) return reply('Usage: /unblock &lt;domain&gt;');
      const domain = requireValidDomain(args);
      const removed = await deleteRule(domain);
      if (!removed) return reply(`No rule found for <code>${escapeHtml(domain)}</code>.`);
      await recordAudit({ actorId: userId, action: 'unblock', target: domain });
      return reply(`Rule removed: <code>${escapeHtml(domain)}</code>.`);
    },
  },
  rules: {
    description: 'List active firewall rules (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const pageNum = args.trim() ? requireInt(args, 1, 1000, 'Page') : 1;
      const page = await listRules({ page: pageNum - 1, size: 10 });
      if (!page.rows.length) return reply('No policy rules configured.');
      const lines = page.rows.map(
        (r) => `• <code>${escapeHtml(r.domain)}</code> [${escapeHtml(r.action)} / ${escapeHtml(r.category)}]`,
      );
      return reply(`<b>Policy Rules</b> (page ${pageNum}, total ${page.total})\n\n${lines.join('\n')}`);
    },
  },
  mode: {
    description: 'Set firewall mode (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      if (!args.trim()) return reply('Usage: /mode &lt;normal|strict|lockdown&gt;');
      const mode = validateFirewallMode(args);
      await setSetting('firewall_mode', mode, userId);
      await recordAudit({ actorId: userId, action: 'mode', target: mode });
      return reply(`Firewall mode updated to <code>${escapeHtml(mode)}</code>.`);
    },
  },
  sinkhole: {
    description: 'Set sinkhole response mode (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      if (!args.trim()) return reply('Usage: /sinkhole &lt;zero_ip|nxdomain&gt;');
      const sinkhole = validateSinkholeMode(args);
      await setSetting('sinkhole_mode', sinkhole, userId);
      await recordAudit({ actorId: userId, action: 'sinkhole', target: sinkhole });
      return reply(`Sinkhole response mode updated to <code>${escapeHtml(sinkhole)}</code>.`);
    },
  },
  stats: {
    description: 'Query stats 24h/7d (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const arg = args.trim().toLowerCase() || '24h';
      if (arg !== '24h' && arg !== '7d') throw new UserError('Usage: /stats [24h|7d]');
      const summary = await getStats(arg === '7d' ? 168 : 24);
      const ratio = (summary.blockRatio * 100).toFixed(1);
      const header = [
        `<b>DoH Guard Stats (${escapeHtml(arg)})</b>`,
        `Total queries: ${summary.total}`,
        `Allowed: ${summary.allowed}`,
        `Blocked: ${summary.blocked} (${ratio}%)`,
      ].join('\n');
      const top = summary.topBlocked.length
        ? summary.topBlocked.map((item) => `• <code>${escapeHtml(item.domain)}</code> — ${item.hits}`).join('\n')
        : 'No blocked queries recorded in this window.';
      return reply(`${header}\n\n${top}`);
    },
  },
  sync: {
    description: 'Sync allow-listed threat feeds (admin)',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      const res = await syncAllFeeds();
      await recordAudit({
        actorId: userId,
        action: 'sync',
        target: 'curated-feeds',
        detail: `${res.feedsSynced} feeds, ${res.domainsUpserted} domains`,
      });
      return reply(`Threat feeds synced: ${res.feedsSynced} feed(s), ${res.domainsUpserted} new domain(s) added.`);
    },
  },
  audit: {
    description: 'Recent admin audit logs (admin)',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      const rows = await listRecentAudits(10);
      if (!rows.length) return reply('No admin audit entries recorded yet.');
      const lines = rows.map(
        (r) => `• <code>${escapeHtml(r.action)}</code> <code>${escapeHtml(r.target)}</code> (${r.actorId})`,
      );
      return reply(`<b>Recent Admin Audit Log</b>\n\n${lines.join('\n')}`);
    },
  },
};

export const bot = createBot({
  title: 'DoH Guard',
  commands,
  privacyLines: [
    'Your Telegram user id, first name and last activity time.',
    'Anonymized policy simulation telemetry (no raw IPs, purged after 14 days), configured rules, and admin audit logs.',
  ],
  forgetHooks: [forgetUser],
  onMessage: async ({ from }) => {
    const row = { firstName: from.first_name ?? null, seenAt: nowSec() };
    await db
      .insert(users)
      .values({ userId: from.id, ...row })
      .onConflictDoUpdate({ target: users.userId, set: row })
      .run();
  },
  callbacks: {
    'doh:': async ({ userId, rest, reply }) => {
      try {
        await requireAdmin(userId);
      } catch (e) {
        return reply(escapeHtml(e instanceof UserError ? e.message : 'Admins only.'));
      }

      const [op = '', idRaw = ''] = rest.split(':');
      const alertId = Number(idRaw);
      if (!Number.isInteger(alertId) || alertId < 1 || !['allow', 'lock', 'ack'].includes(op)) {
        return reply('Invalid alert triage action.');
      }

      const alert = await getAlertById(alertId);
      if (!alert) return reply('Alert record not found.');

      if (op === 'allow') {
        await upsertRule({
          domain: alert.domain,
          action: 'allow',
          category: 'alert-triage',
          matchSubdomains: true,
          createdBy: userId,
        });
        await updateAlertStatus(alertId, 'allowed');
        await recordAudit({ actorId: userId, action: 'triage:allow', target: alert.domain, detail: `alert #${alertId}` });
        return reply(`Allowed: <code>${escapeHtml(alert.domain)}</code> added to allowlist.`);
      }

      if (op === 'lock') {
        await setSetting('firewall_mode', 'lockdown', userId);
        await updateAlertStatus(alertId, 'locked');
        await recordAudit({ actorId: userId, action: 'triage:lock', target: alert.domain, detail: `alert #${alertId}` });
        return reply('Locked down: firewall switched to <code>lockdown</code> mode.');
      }

      await updateAlertStatus(alertId, 'acked');
      await recordAudit({ actorId: userId, action: 'triage:ack', target: alert.domain, detail: `alert #${alertId}` });
      return reply(`Alert #${alertId} (<code>${escapeHtml(alert.domain)}</code>) acknowledged.`);
    },
  },
});
