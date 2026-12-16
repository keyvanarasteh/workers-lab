import { db } from 'sdk';
import { desc, eq } from 'sdk/db';
import { slAuditLog, slFindings, slScope, slSnapshots } from '../schema.js';
import { requireAdmin } from './engine/admin.js';
import { createBot } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { UserError } from './engine/validate.js';
import {
  analyzePassiveSurface, buildFindingReportMarkdown, fetchPassiveHeaders, isTargetInScope,
  normalizeScopeEntry, parsePublicInspectUrl,
} from './analyzer.js';

const nowSec = () => Math.floor(Date.now() / 1000);
const uid = (p) => `${p}${Date.now().toString(36)}${Math.floor(Math.random() * 1e4).toString(36)}`;

export async function recordAuditLog(actorId, action, target, decision, detail) {
  await db
    .insert(slAuditLog)
    .values({
      id: uid('l'),
      actorId,
      action,
      target: String(target).slice(0, 120),
      decision,
      detail: String(detail).slice(0, 240),
      createdAt: nowSec(),
    })
    .run();
}

export async function assertInScope(actorId, action, targetHost) {
  const rows = await db.select().from(slScope).limit(50).all();
  if (!rows.length) {
    await recordAuditLog(actorId, action, targetHost, 'DENY', 'Scope allow-list is empty (fail-closed)');
    throw new UserError('Refused (fail-closed): engagement scope allow-list is empty. Add an authorized target with /scope add first.');
  }
  if (!isTargetInScope(targetHost, rows.map((r) => r.entry))) {
    await recordAuditLog(actorId, action, targetHost, 'DENY', 'Target outside authorized engagement scope');
    throw new UserError(`Refused (out-of-scope): "${targetHost}" is not in the authorized engagement scope.`);
  }
}

export async function persistAnalysis(actorId, target, source, report) {
  const now = nowSec();
  await db
    .insert(slSnapshots)
    .values({
      id: uid('s'),
      target,
      source,
      actorId,
      score: report.score,
      grade: report.grade,
      headersJson: JSON.stringify(report.redactedHeaders),
      createdAt: now,
    })
    .run();

  const ids = [];
  for (const f of report.findings) {
    const fid = uid('f');
    ids.push(fid);
    await db
      .insert(slFindings)
      .values({
        id: fid,
        target,
        actorId,
        code: f.code,
        severity: f.severity,
        title: f.title,
        detail: f.detail,
        remediation: f.remediation,
        status: 'open',
        createdAt: now,
        updatedAt: now,
      })
      .run();
  }

  const scopeRow = await db.select().from(slScope).where(eq(slScope.entry, target)).get();
  if (scopeRow) {
    await db
      .insert(slScope)
      .values({ ...scopeRow, lastScore: report.score, updatedAt: now })
      .onConflictDoUpdate({ target: slScope.entry, set: { lastScore: report.score, updatedAt: now } })
      .run();
  }
  await recordAuditLog(actorId, source, target, 'ALLOW', `score=${report.score} grade=${report.grade} findings=${report.findings.length}`);
  return ids;
}

export async function runPassiveInspect(actorId, rawUrl) {
  const { url, host } = parsePublicInspectUrl(rawUrl);
  await assertInScope(actorId, 'inspect', host);
  const headers = await fetchPassiveHeaders(url);
  const report = analyzePassiveSurface(host, headers);
  const findingIds = await persistAnalysis(actorId, host, 'passive_get', report);
  return { report, findingIds };
}

function formatReportHtml(report) {
  const lines = [
    `<b>Surface Lens Passive Audit — ${escapeHtml(report.target)}</b>`,
    `Score: <b>${report.score}/100 (${report.grade})</b> · Findings: <b>${report.findings.length}</b>`,
    `Cookies inspected: ${report.cookieFlags.length} (values redacted)`,
    '',
  ];
  if (!report.findings.length) {
    lines.push('✅ No passive CSP, CORS, cookie, or header issues detected.');
  } else {
    for (const f of report.findings.slice(0, 6)) {
      lines.push(`• <b>[${f.severity}] ${escapeHtml(f.code)}</b> — ${escapeHtml(f.title)}`);
      lines.push(`  <i>${escapeHtml(f.detail)}</i>`);
    }
  }
  return lines.join('\n');
}

export const commands = {
  scope: {
    description: 'Manage authorized engagement scope (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const [sub = 'list', raw = ''] = args.trim().split(/\s+/);
      const now = nowSec();
      if (sub === 'list') {
        const rows = await db.select().from(slScope).limit(50).all();
        if (!rows.length) {
          return reply('Scope allow-list is EMPTY (fail-closed). Zero target operations are allowed until you run <code>/scope add</code>.');
        }
        const lines = rows.map(
          (r) => `• <code>${escapeHtml(r.entry)}</code> [${escapeHtml(r.kind)}]` + (r.lastScore != null ? ` — ${r.lastScore}/100` : ''),
        );
        return reply(`<b>Authorized Engagement Scope (Fail-Closed)</b>\n\n${lines.join('\n')}`);
      }
      if (sub === 'add') {
        const parsed = normalizeScopeEntry(raw);
        await db
          .insert(slScope)
          .values({ entry: parsed.entry, kind: parsed.kind, addedBy: userId, lastScore: null, createdAt: now, updatedAt: now })
          .onConflictDoUpdate({ target: slScope.entry, set: { updatedAt: now } })
          .run();
        await recordAuditLog(userId, 'scope_add', parsed.entry, 'ALLOW', `kind=${parsed.kind}`);
        return reply(`Authorized scope entry added: <code>${escapeHtml(parsed.entry)}</code> (${parsed.kind}).`);
      }
      if (sub === 'remove') {
        const parsed = normalizeScopeEntry(raw);
        await db.delete(slScope).where(eq(slScope.entry, parsed.entry)).run();
        await recordAuditLog(userId, 'scope_remove', parsed.entry, 'ALLOW', 'Removed via command');
        return reply(`Removed scope entry: <code>${escapeHtml(parsed.entry)}</code>.`);
      }
      throw new UserError('Usage: /scope add <domain|*.domain|lab:name> | /scope list | /scope remove <entry>');
    },
  },
  roe: {
    description: 'Show Rules of Engagement (RoE) and active scope',
    run: async ({ reply }) => {
      const rows = await db.select().from(slScope).limit(50).all();
      const summary = rows.length ? rows.map((r) => `<code>${escapeHtml(r.entry)}</code>`).join(', ') : '<i>EMPTY — fail-closed (0 ops allowed)</i>';
      return reply(
        `<b>Surface Lens — Rules of Engagement (MYO062 / WPT-20)</b>\n\n` +
          `• <b>Scope First (Fail-Closed):</b> ${summary}\n` +
          `• <b>Passive Only:</b> Single passive GET, zero scanning/fuzzing/exploitation.\n` +
          `• <b>Confidentiality:</b> Cookie/Auth values redacted; findings visible only to admins.\n` +
          `• <b>Retention &amp; Wipe:</b> 30-day automatic cleanup + immediate <code>/forget</code> wipe.`,
      );
    },
  },
  inspect: {
    description: 'Scope-gated passive CSP/CORS/Cookie audit (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const targetUrl = args.trim().split(/\s+/)[0] ?? '';
      if (!targetUrl) throw new UserError('Usage: /inspect <https://in-scope-host/...>');
      const { report, findingIds } = await runPassiveInspect(userId, targetUrl);
      const firstId = findingIds[0];
      if (firstId) {
        return reply(formatReportHtml(report), {
          reply_markup: inlineKeyboard([[
            { text: 'Confirm', data: `sl:st:confirmed:${firstId}` },
            { text: 'False Positive', data: `sl:st:fp:${firstId}` },
            { text: 'Resolved', data: `sl:st:resolved:${firstId}` },
          ]]),
        });
      }
      return reply(formatReportHtml(report));
    },
  },
  findings: {
    description: 'List confidential findings (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const host = args.trim().toLowerCase();
      const rows = host
        ? await db.select().from(slFindings).where(eq(slFindings.target, host)).orderBy(desc(slFindings.createdAt)).limit(10).all()
        : await db.select().from(slFindings).orderBy(desc(slFindings.createdAt)).limit(10).all();
      if (!rows.length) return reply('No confidential findings recorded yet.');
      const lines = rows.map(
        (f) => `• <b>[${escapeHtml(f.severity)}] ${escapeHtml(f.code)}</b> (${escapeHtml(f.target)}) — ${escapeHtml(f.title)} [<i>${escapeHtml(f.status)}</i>]`,
      );
      const top = rows[0];
      return reply(`<b>Confidential Findings (Admin-Only)</b>\n\n${lines.join('\n')}`, {
        reply_markup: inlineKeyboard([[
          { text: 'Confirm', data: `sl:st:confirmed:${top.id}` },
          { text: 'FP', data: `sl:st:fp:${top.id}` },
          { text: 'Resolve', data: `sl:st:resolved:${top.id}` },
        ]]),
      });
    },
  },
  auditlog: {
    description: 'Show immutable target audit log (admin)',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      const rows = await db.select().from(slAuditLog).orderBy(desc(slAuditLog.createdAt)).limit(12).all();
      if (!rows.length) return reply('No target actions recorded yet.');
      const lines = rows.map(
        (l) => `• <b>[${escapeHtml(l.decision)}]</b> <code>${escapeHtml(l.action)}</code> → <code>${escapeHtml(l.target)}</code> (${escapeHtml(l.detail)})`,
      );
      return reply(`<b>Surface Lens Audit Log</b>\n\n${lines.join('\n')}`);
    },
  },
  report: {
    description: 'Export sanitized Markdown finding report (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const target = args.trim().split(/\s+/)[0]?.toLowerCase() ?? '';
      if (!target) throw new UserError('Usage: /report <in-scope-host>');
      await assertInScope(userId, 'report', target);
      const snap = await db.select().from(slSnapshots).where(eq(slSnapshots.target, target)).orderBy(desc(slSnapshots.createdAt)).limit(1).get();
      const rows = await db.select().from(slFindings).where(eq(slFindings.target, target)).orderBy(desc(slFindings.createdAt)).limit(20).all();
      const md = buildFindingReportMarkdown(target, snap?.score ?? 100, snap?.grade ?? 'A', rows);
      return reply(`<pre>${escapeHtml(md.slice(0, 3500))}</pre>`);
    },
  },
};

async function forgetUser(userId) {
  await db.delete(slScope).where(eq(slScope.addedBy, userId)).run();
  await db.delete(slSnapshots).where(eq(slSnapshots.actorId, userId)).run();
  await db.delete(slFindings).where(eq(slFindings.actorId, userId)).run();
  await db.delete(slAuditLog).where(eq(slAuditLog.actorId, userId)).run();
}

export const bot = createBot({
  title: 'Surface Lens',
  commands,
  privacyLines: [
    'Stores only authorized scope entries, redacted passive HTTP header summaries, confidential findings (admin-only), and 30-day audit logs.',
    'All user records are permanently deleted by /forget.',
  ],
  forgetHooks: [forgetUser],
  callbacks: {
    'sl:': async ({ userId, rest, reply }) => {
      try {
        await requireAdmin(userId);
      } catch {
        return reply('Admins only.');
      }
      const parts = rest.split(':');
      if (parts[0] === 'st' && parts.length === 3) {
        const status = parts[1];
        const id = parts[2];
        if (!['confirmed', 'fp', 'resolved'].includes(status)) return reply('Invalid status.');
        const existing = await db.select().from(slFindings).where(eq(slFindings.id, id)).get();
        if (existing) {
          await db
            .insert(slFindings)
            .values({ ...existing, status, updatedAt: nowSec() })
            .onConflictDoUpdate({ target: slFindings.id, set: { status, updatedAt: nowSec() } })
            .run();
        }
        await recordAuditLog(userId, 'triage', `finding:${id}`, 'ALLOW', `status=${status}`);
        return reply(`Updated finding <code>${escapeHtml(id)}</code> status to <code>${escapeHtml(status)}</code>.`);
      }
    },
  },
});
