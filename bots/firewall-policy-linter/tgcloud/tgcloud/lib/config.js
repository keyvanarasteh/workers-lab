import { db } from 'sdk';
import { desc, eq } from 'sdk/db';
import { firewallChecks, users } from '../schema.js';
import { createBot } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { findFirewallProducts, HARDENED_PROFILES, lintFirewallPolicy } from './linter.js';

const now = () => Math.floor(Date.now() / 1000);

function renderReport(report) {
  const lines = [
    `<b>Firewall Policy Audit</b> (<code>${escapeHtml(report.engine)}</code> · ${report.rulesAnalyzed} rule(s))`,
    `Risk Score: <b>${report.riskScore}/100</b> [${escapeHtml(report.severity)}]`,
    '',
  ];
  if (!report.findings.length) {
    lines.push('✅ No critical exposures detected. Default-deny and port restrictions look solid.');
    return lines.join('\n');
  }
  for (const f of report.findings.slice(0, 6)) {
    lines.push(
      `• <b>[${escapeHtml(f.severity)}]</b> L${f.ruleLine} <code>${escapeHtml(f.code)}</code>: ${escapeHtml(f.message)}\n  ↳ Fix: <code>${escapeHtml(f.fix)}</code>`,
    );
  }
  return lines.join('\n');
}

export const commands = {
  lint: {
    description: 'Audit UFW or nftables firewall rules',
    run: async ({ userId, args, reply }) => {
      const report = lintFirewallPolicy(args);
      await db.insert(firewallChecks).values({
        userId,
        engine: report.engine,
        riskScore: report.riskScore,
        severity: report.severity,
        summary: args.trim().slice(0, 200),
        createdAt: now(),
      }).run();
      return reply(renderReport(report));
    },
  },
  profiles: {
    description: 'Hardened firewall baseline templates',
    run: ({ reply }) => {
      const rows = Object.entries(HARDENED_PROFILES).map(([key, p]) => [{ text: p.title, data: `profile:${key}` }]);
      return reply('<b>Hardened Firewall Baseline Profiles</b> — select a template:', {
        reply_markup: inlineKeyboard(rows),
      });
    },
  },
  finder: {
    description: 'Enterprise firewall product finder',
    run: ({ args, reply }) => {
      const seg = args.trim().toLowerCase();
      if (seg) {
        const list = findFirewallProducts({ segment: seg });
        const rows = list.map((p) => `• <b>${escapeHtml(p.name)}</b> (${escapeHtml(p.vendor)}) — ${p.throughputGbps} Gbps FW / ${p.ngfwGbps} Gbps NGFW\n  ${escapeHtml(p.highlights)}`);
        return reply(`<b>Enterprise Firewall Product Finder</b> [<code>${escapeHtml(seg)}</code>]\n\n${rows.join('\n')}`);
      }
      return reply('<b>Enterprise Firewall Product Finder</b> — choose deployment tier:', {
        reply_markup: inlineKeyboard([
          [{ text: 'SMB / Lab', data: 'finder:smb' }, { text: 'Branch / Campus', data: 'finder:branch' }],
          [{ text: 'Data Center', data: 'finder:datacenter' }, { text: 'Cloud / Edge', data: 'finder:cloud' }],
        ]),
      });
    },
  },
  history: {
    description: 'Your recent policy lint history',
    run: async ({ userId, reply }) => {
      const rows = await db
        .select()
        .from(firewallChecks)
        .where(eq(firewallChecks.userId, userId))
        .orderBy(desc(firewallChecks.createdAt))
        .limit(5)
        .all();
      if (!rows.length) return reply('No stored policy audits yet. Try: <code>/lint ufw allow 22/tcp</code>');
      const lines = rows.map(
        (r, i) => `${i + 1}. [<b>${escapeHtml(r.severity)}</b> ${r.riskScore}/100] (<code>${escapeHtml(r.engine)}</code>) <code>${escapeHtml(r.summary.slice(0, 60))}</code>`,
      );
      return reply(`<b>Your Recent Policy Audits</b>\n\n${lines.join('\n')}`);
    },
  },
};

export const callbacks = {
  'profile:': async ({ rest, reply }) => {
    const profile = HARDENED_PROFILES[rest];
    if (!profile) return reply('Unknown profile.');
    return reply(`<b>${escapeHtml(profile.title)}</b> (<code>${escapeHtml(profile.engine)}</code>)\n<pre>${escapeHtml(profile.rules)}</pre>`);
  },
  'finder:': async ({ rest, reply }) => {
    const list = findFirewallProducts({ segment: rest });
    const rows = list.map((p) => `• <b>${escapeHtml(p.name)}</b> (${escapeHtml(p.vendor)}) — ${p.throughputGbps} Gbps FW / ${p.ngfwGbps} Gbps NGFW\n  ${escapeHtml(p.highlights)}`);
    return reply(`<b>Enterprise Firewall Product Finder</b> [<code>${escapeHtml(rest)}</code>]\n\n${rows.join('\n')}`);
  },
};

export const bot = createBot({
  title: 'Firewall Policy Linter',
  commands,
  callbacks,
  privacyLines: [
    'Your Telegram user id, first name and last activity timestamp (deleted after 180 days).',
    'Your recent firewall lint summaries in firewall_checks (deleted after 90 days or immediately via /forget).',
  ],
  forgetHooks: [
    (userId) => db.delete(firewallChecks).where(eq(firewallChecks.userId, userId)).run(),
    (userId) => db.delete(users).where(eq(users.userId, userId)).run(),
  ],
  onMessage: async ({ from }) => {
    const row = { firstName: from.first_name ?? null, seenAt: now() };
    await db.insert(users).values({ userId: from.id, ...row }).onConflictDoUpdate({ target: users.userId, set: row }).run();
  },
});
