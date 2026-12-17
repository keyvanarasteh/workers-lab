import { cache, db } from 'sdk';
import { desc, eq } from 'sdk/db';
import { osAuditLog, osAudits, osCidrSnapshots, osDomains } from '../schema.js';
import { requireAdmin } from './engine/admin.js';
import { createBot } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { UserError } from './engine/validate.js';
import {
  analyzeCloaking, buildCidrBundle, buildPostureMarkdown, collectPassivePosture,
  DEFAULT_CF_IPV4, DEFAULT_CF_IPV6, generateOriginFirewall, lintFirewallConfig, normalizeDomain,
} from './analyzer.js';

const nowSec = () => Math.floor(Date.now() / 1000);
const uid = (prefix) => `${prefix}:${Date.now()}:${Math.floor(Math.random() * 1e6)}`;

export async function recordAuditLog(actorId, action, target, decision, detail) {
  await db
    .insert(osAuditLog)
    .values({
      id: uid('log'),
      actorId,
      action,
      target: String(target).slice(0, 120),
      decision,
      detail: String(detail).slice(0, 240),
      createdAt: nowSec(),
    })
    .run();
}

export async function getActiveCidrs() {
  const cached = await cache.get('os:cf:cidrs');
  if (cached && Array.isArray(cached.ipv4) && Array.isArray(cached.ipv6)) return cached;
  const snap = await db.select().from(osCidrSnapshots).orderBy(desc(osCidrSnapshots.createdAt)).limit(1).get();
  if (snap) {
    try {
      const parsed = JSON.parse(snap.cidrsJson);
      return { ipv4: parsed.ipv4, ipv6: parsed.ipv6, fingerprint: snap.fingerprint, fetchedAt: snap.createdAt };
    } catch {
      // fall through
    }
  }
  return buildCidrBundle(DEFAULT_CF_IPV4, DEFAULT_CF_IPV6, nowSec());
}

export async function requireAllowListed(actorId, action, rawDomain) {
  const domain = normalizeDomain(rawDomain);
  const row = await db.select().from(osDomains).where(eq(osDomains.domain, domain)).get();
  if (!row) {
    await recordAuditLog(actorId, action, domain, 'DENY', 'Domain not in allow-list (fail-closed)');
    throw new UserError(`Refused (fail-closed): ${domain} is not in the authorized allow-list.`);
  }
  return row;
}

export async function runDomainAudit(actorId, rawDomain) {
  const row = await requireAllowListed(actorId, 'audit', rawDomain);
  const cidrs = await getActiveCidrs();
  const { dns, edge } = await collectPassivePosture(row.domain);
  const report = analyzeCloaking(row.domain, dns, edge, cidrs);
  const now = nowSec();
  await db
    .insert(osAudits)
    .values({
      id: uid('aud'),
      domain: row.domain,
      actorId,
      score: report.score,
      grade: report.grade,
      cloaked: report.cloaked ? 1 : 0,
      findingsJson: JSON.stringify(report.findings),
      createdAt: now,
    })
    .run();
  await db
    .insert(osDomains)
    .values({ ...row, lastScore: report.score, lastGrade: report.grade, updatedAt: now })
    .onConflictDoUpdate({
      target: osDomains.domain,
      set: { lastScore: report.score, lastGrade: report.grade, updatedAt: now },
    })
    .run();
  await recordAuditLog(actorId, 'audit', row.domain, 'ALLOW', `score=${report.score} grade=${report.grade}`);
  return report;
}

function formatAuditHtml(report) {
  const badge = report.cloaked ? '🛡️ CLOAKED' : '⚠️ BYPASS RISK';
  const lines = [
    `<b>Origin Shield Audit — ${escapeHtml(report.domain)}</b>`,
    `Status: <b>${badge}</b> · Score: <b>${report.score}/100 (${report.grade})</b>`,
    `DNS A: <code>${escapeHtml((report.dns.a ?? []).join(', ') || 'none')}</code>`,
    `CF-Ray: <code>${escapeHtml(report.edge?.cfRay ?? 'missing')}</code>`,
    '',
  ];
  if (!report.findings.length) {
    lines.push('✅ No origin exposure or cloaking issues detected.');
  } else {
    for (const f of report.findings.slice(0, 6)) {
      lines.push(`• <b>[${f.severity}] ${escapeHtml(f.code)}</b> — ${escapeHtml(f.title)}`);
      lines.push(`  <i>${escapeHtml(f.detail)}</i>`);
    }
  }
  return lines.join('\n');
}

export const commands = {
  allow: {
    description: 'Manage authorized domain allow-list (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const [sub = 'list', rawDomain = ''] = args.trim().split(/\s+/);
      const now = nowSec();
      if (sub === 'list') {
        const list = await db.select().from(osDomains).limit(30).all();
        if (!list.length) return reply('Allow-list is empty (fail-closed). Add a domain with <code>/allow add example.com</code>.');
        const lines = list.map(
          (d) => `• <code>${escapeHtml(d.domain)}</code>` + (d.lastScore != null ? ` — ${d.lastScore}/100 (${escapeHtml(d.lastGrade ?? '-')})` : ' — pending'),
        );
        return reply(`<b>Authorized Origin Shield Domains</b>\n\n${lines.join('\n')}`);
      }
      if (sub === 'add') {
        const domain = normalizeDomain(rawDomain);
        await db
          .insert(osDomains)
          .values({ domain, addedBy: userId, lastScore: null, lastGrade: null, mutedUntil: 0, createdAt: now, updatedAt: now })
          .onConflictDoUpdate({ target: osDomains.domain, set: { updatedAt: now } })
          .run();
        await recordAuditLog(userId, 'allow_add', domain, 'ALLOW', 'Added via command');
        return reply(`Added <code>${escapeHtml(domain)}</code> to the authorized allow-list.`);
      }
      if (sub === 'remove') {
        const domain = normalizeDomain(rawDomain);
        await db.delete(osDomains).where(eq(osDomains.domain, domain)).run();
        await recordAuditLog(userId, 'allow_remove', domain, 'ALLOW', 'Removed via command');
        return reply(`Removed <code>${escapeHtml(domain)}</code> from the allow-list.`);
      }
      throw new UserError('Usage: /allow add <domain> | /allow list | /allow remove <domain>');
    },
  },
  audit: {
    description: 'Passive origin cloaking & WAF bypass audit (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const target = args.trim().split(/\s+/)[0] ?? '';
      if (!target) throw new UserError('Usage: /audit <allow-listed-domain>');
      const report = await runDomainAudit(userId, target);
      const d = report.domain.slice(0, 48);
      return reply(formatAuditHtml(report), {
        reply_markup: inlineKeyboard([
          [
            { text: 'UFW Rules', data: `os:gen:ufw:${d}` },
            { text: 'Nginx mTLS', data: `os:gen:nginx:${d}` },
          ],
          [
            { text: 'Acknowledge', data: `os:ack:${d}` },
            { text: 'Mute 24h', data: `os:mute:${d}` },
          ],
        ]),
      });
    },
  },
  genfw: {
    description: 'Generate Cloudflare-only + mTLS origin firewall rules (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const [fmtRaw = '', target = ''] = args.trim().split(/\s+/);
      const fmt = fmtRaw.toLowerCase();
      if (!['ufw', 'nftables', 'nginx'].includes(fmt) || !target) {
        throw new UserError('Usage: /genfw <ufw|nftables|nginx> <allow-listed-domain>');
      }
      const row = await requireAllowListed(userId, 'genfw', target);
      const cidrs = await getActiveCidrs();
      const cfg = generateOriginFirewall(fmt, row.domain, cidrs);
      await recordAuditLog(userId, 'genfw', row.domain, 'ALLOW', `format=${fmt}`);
      return reply(`<b>Origin Firewall (${escapeHtml(fmt.toUpperCase())}) — ${escapeHtml(row.domain)}</b>\n<pre>${escapeHtml(cfg.slice(0, 3400))}</pre>`);
    },
  },
  lintfw: {
    description: 'Lint UFW/nftables/Nginx rules for WAF bypass flaws',
    run: async ({ args, reply }) => {
      const report = lintFirewallConfig(args);
      const lines = [
        '<b>Origin Firewall Bypass Linter</b>',
        `Risk: <b>${report.risk}</b> · Lines: ${report.linesChecked} · Findings: ${report.findings.length}`,
        '',
      ];
      if (!report.findings.length) {
        lines.push('✅ No WAF-bypass or real-IP spoofing flaws detected.');
      } else {
        for (const f of report.findings.slice(0, 8)) {
          lines.push(`• <b>[${f.severity}] ${escapeHtml(f.code)}</b> (L${f.line}) — ${escapeHtml(f.title)}`);
          lines.push(`  <i>Fix:</i> ${escapeHtml(f.fix)}`);
        }
      }
      return reply(lines.join('\n'));
    },
  },
  cidrs: {
    description: 'Show active Cloudflare edge CIDR baseline',
    run: async ({ reply }) => {
      const cidrs = await getActiveCidrs();
      return reply(
        `<b>Cloudflare Edge CIDR Baseline</b>\n` +
          `Fingerprint: <code>${escapeHtml(cidrs.fingerprint)}</code>\n` +
          `IPv4 ranges: <b>${cidrs.ipv4.length}</b> · IPv6 ranges: <b>${cidrs.ipv6.length}</b>`,
      );
    },
  },
  report: {
    description: 'Generate sanitized Markdown posture report (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const target = args.trim().split(/\s+/)[0] ?? '';
      if (!target) throw new UserError('Usage: /report <allow-listed-domain>');
      const row = await requireAllowListed(userId, 'report', target);
      const latest = await db.select().from(osAudits).where(eq(osAudits.domain, row.domain)).orderBy(desc(osAudits.createdAt)).limit(1).get();
      if (!latest) throw new UserError(`No audit stored yet for ${row.domain}. Run /audit ${row.domain} first.`);
      const cidrs = await getActiveCidrs();
      const md = buildPostureMarkdown(
        { domain: latest.domain, score: latest.score, grade: latest.grade, cloaked: latest.cloaked === 1, findings: JSON.parse(latest.findingsJson) },
        cidrs.fingerprint,
      );
      return reply(`<pre>${escapeHtml(md.slice(0, 3500))}</pre>`);
    },
  },
};

async function forgetUser(userId) {
  await db.delete(osDomains).where(eq(osDomains.addedBy, userId)).run();
  await db.delete(osAudits).where(eq(osAudits.actorId, userId)).run();
  await db.delete(osAuditLog).where(eq(osAuditLog.actorId, userId)).run();
}

export const bot = createBot({
  title: 'Origin Shield',
  commands,
  privacyLines: [
    'Stores only allow-listed domains, passive DNS/edge audit summaries, Cloudflare CIDR snapshots, and 30-day audit logs.',
    'All user records are deleted by /forget.',
  ],
  forgetHooks: [forgetUser],
  callbacks: {
    'os:': async ({ userId, rest, reply }) => {
      try {
        await requireAdmin(userId);
      } catch {
        return reply('Admins only.');
      }
      const parts = rest.split(':');
      if (parts[0] === 'gen' && parts.length >= 3) {
        const fmt = parts[1];
        const domain = normalizeDomain(parts.slice(2).join(':'));
        const row = await requireAllowListed(userId, 'cb_genfw', domain);
        const cidrs = await getActiveCidrs();
        const cfg = generateOriginFirewall(fmt, row.domain, cidrs);
        return reply(`<b>${escapeHtml(fmt.toUpperCase())} — ${escapeHtml(row.domain)}</b>\n<pre>${escapeHtml(cfg.slice(0, 3400))}</pre>`);
      }
      if (parts[0] === 'mute' && parts.length >= 2) {
        const domain = normalizeDomain(parts.slice(1).join(':'));
        const row = await db.select().from(osDomains).where(eq(osDomains.domain, domain)).get();
        if (row) {
          await db
            .insert(osDomains)
            .values({ ...row, mutedUntil: nowSec() + 86_400 })
            .onConflictDoUpdate({ target: osDomains.domain, set: { mutedUntil: nowSec() + 86_400 } })
            .run();
        }
        await recordAuditLog(userId, 'mute', domain, 'ALLOW', 'Muted 24h');
        return reply(`Muted drift alerts for <code>${escapeHtml(domain)}</code> for 24 hours.`);
      }
      if (parts[0] === 'ack' && parts.length >= 2) {
        const domain = normalizeDomain(parts.slice(1).join(':'));
        await recordAuditLog(userId, 'ack', domain, 'ALLOW', 'Acknowledged');
        return reply(`Acknowledged latest posture findings for <code>${escapeHtml(domain)}</code>.`);
      }
    },
  },
});
