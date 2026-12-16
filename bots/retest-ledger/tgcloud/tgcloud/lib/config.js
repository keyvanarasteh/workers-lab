import { db } from 'sdk';
import { eq } from 'sdk/db';
import { findings, runs, scope } from '../schema.js';
import { isAdmin, requireAdmin } from './engine/admin.js';
import { createBot } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { UserError } from './engine/validate.js';
import {
  buildAttestation,
  createFinding,
  forgetUser,
  listFindings,
  listScope,
  nowSec,
  recordAudit,
  runPassiveProbe,
  validateScopeDomain,
} from './ledger.js';

const ROE_TEXT =
  '<b>📜 Retest Ledger — Rules of Engagement (RoE)</b>\n' +
  '• <b>Scope First (Fail Closed):</b> Only authorized domains in <code>/scope_add</code> can be checked; empty scope refuses every target.\n' +
  '• <b>100% Passive Only:</b> Each retest sends a single passive HTTP <code>GET</code> (no redirects). Zero port scans, brute force, or payloads.\n' +
  '• <b>Confidential Evidence:</b> Findings, scope lists, and attestations are restricted to admins only.\n' +
  '• <b>Audit &amp; Retention:</b> Every target-touching action is logged and deleted by <code>/forget</code> or 30-day cleanup.';

function statusBadge(status) {
  if (status === 'fixed') return '🟢 fixed';
  if (status === 'regressed') return '🔴 regressed';
  return '🟡 open';
}

function findingButtons(id) {
  return inlineKeyboard([[
    { text: '🔄 Passive Retest', data: `retest:${id}` },
    { text: '📜 Attest', data: `attest:${id}` },
    { text: '🗑 Delete', data: `del:${id}` },
  ]]);
}

export const commands = {
  roe: {
    description: 'Show Rules of Engagement (RoE)',
    run: ({ reply }) => reply(ROE_TEXT),
  },
  scope_add: {
    description: 'Add an authorized domain to scope (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const [rawDomain = '', ...noteParts] = args.trim().split(/\s+/);
      if (!rawDomain) throw new UserError('Usage: /scope_add <domain> [note]');
      const domain = validateScopeDomain(rawDomain);
      const note = noteParts.join(' ').slice(0, 120);
      const now = nowSec();
      await db
        .insert(scope)
        .values({ domain, note, addedBy: userId, createdAt: now })
        .onConflictDoUpdate({ target: scope.domain, set: { note, addedBy: userId, createdAt: now } })
        .run();
      await recordAudit(userId, 'scope_add', domain, note, now);
      await reply(`Added to authorized scope: <code>${escapeHtml(domain)}</code>`);
    },
  },
  scope_list: {
    description: 'List authorized scope domains (admin)',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      const rows = await listScope();
      if (!rows.length) return reply('Engagement scope is empty. Add an authorized domain with <code>/scope_add portal.example.com</code>.');
      const lines = rows.map((s) => `• <code>${escapeHtml(s.domain)}</code>${s.note ? ` — ${escapeHtml(s.note)}` : ''}`);
      await reply(`<b>🎯 Authorized Engagement Scope</b>\n\n${lines.join('\n')}`);
    },
  },
  scope_del: {
    description: 'Remove a domain from scope (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      if (!args.trim()) throw new UserError('Usage: /scope_del <domain>');
      const domain = validateScopeDomain(args);
      const existing = await db.select().from(scope).where(eq(scope.domain, domain)).get();
      if (!existing) return reply(`<code>${escapeHtml(domain)}</code> was not in the scope list.`);
      await db.delete(scope).where(eq(scope.domain, domain)).run();
      await recordAudit(userId, 'scope_del', domain);
      await reply(`Removed from scope: <code>${escapeHtml(domain)}</code>`);
    },
  },
  finding_add: {
    description: 'Record a finding for passive retesting (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const [severity = '', checkKind = '', url = '', ...titleParts] = args.trim().split(/\s+/);
      const title = titleParts.join(' ').trim();
      if (!severity || !checkKind || !url || !title) {
        throw new UserError('Usage: /finding_add <low|medium|high|critical> <hsts|csp|xfo|nosniff|cors-strict|cookie-flags|security-txt> <url> <title>');
      }
      const row = await createFinding({ severity, checkKind, url, title, actorId: userId });
      await reply(
        `<b>📌 Finding ${escapeHtml(row.id)} recorded</b> (${escapeHtml(row.severity)})\n` +
          `Check: <code>${escapeHtml(row.checkKind)}</code> · Status: <code>open</code>\n` +
          `Target: <code>${escapeHtml(row.targetUrl)}</code>\n` +
          `Baseline SHA-256: <code>${escapeHtml(row.baselineHash.slice(0, 16))}…</code>`,
        { reply_markup: findingButtons(row.id) },
      );
    },
  },
  findings: {
    description: 'List confidential engagement findings (admin)',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      const rows = await listFindings();
      if (!rows.length) return reply('No confidential findings recorded yet.');
      const top = rows.slice(0, 6);
      const lines = top.map(
        (f) =>
          `• <b>${escapeHtml(f.id)}</b> [${escapeHtml(f.severity)}] ${statusBadge(f.status)} — <b>${escapeHtml(f.title)}</b>\n` +
          `  <code>${escapeHtml(f.checkKind)}</code> · <code>${escapeHtml(f.targetUrl)}</code>`,
      );
      await reply(`<b>🔐 Confidential Findings (${rows.length})</b>\n\n${lines.join('\n')}`, {
        reply_markup: inlineKeyboard(top.map((f) => [
          { text: `🔄 ${f.id}`, data: `retest:${f.id}` },
          { text: `📜 ${f.id}`, data: `attest:${f.id}` },
        ])),
      });
    },
  },
  retest: {
    description: 'Run a passive retest on a finding (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const id = args.trim();
      if (!id) throw new UserError('Usage: /retest <finding-id>');
      const finding = await db.select().from(findings).where(eq(findings.id, id)).get();
      if (!finding) throw new UserError(`Finding ${id} was not found.`);
      const out = await runPassiveProbe(finding, userId);
      await reply(
        `<b>🔄 Retest ${escapeHtml(id)} — ${statusBadge(out.nextStatus)}</b>\n` +
          `Finding: <b>${escapeHtml(finding.title)}</b>\n` +
          `Target: <code>${escapeHtml(finding.targetUrl)}</code>\n` +
          `Detail: ${escapeHtml(out.detail)}\n` +
          `Evidence SHA-256: <code>${escapeHtml(out.evidenceHash)}</code>`,
        { reply_markup: findingButtons(id) },
      );
    },
  },
  attest: {
    description: 'Generate a signed remediation attestation (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const id = args.trim();
      if (!id) throw new UserError('Usage: /attest <finding-id>');
      const finding = await db.select().from(findings).where(eq(findings.id, id)).get();
      if (!finding) throw new UserError(`Finding ${id} was not found.`);
      const { markdown } = await buildAttestation(finding, userId);
      await reply(`<pre>${escapeHtml(markdown)}</pre>`);
    },
  },
};

async function guardCb(userId, reply) {
  if (await isAdmin(userId)) return true;
  await reply('Admins only.');
  return false;
}

export const bot = createBot({
  title: 'Retest Ledger',
  commands,
  privacyLines: [
    'Authorized scope domains, admin-only confidential findings, passive HTTP retest SHA-256 hashes, and audit logs.',
    'Runs and audit logs older than 30 days are cleaned up automatically; /forget deletes your records.',
  ],
  forgetHooks: [forgetUser],
  callbacks: {
    'retest:': async ({ userId, rest, reply }) => {
      if (!(await guardCb(userId, reply))) return;
      const finding = await db.select().from(findings).where(eq(findings.id, rest)).get();
      if (!finding) return reply(`Finding ${escapeHtml(rest)} was not found.`);
      const out = await runPassiveProbe(finding, userId);
      await reply(
        `<b>🔄 Retest ${escapeHtml(rest)} — ${statusBadge(out.nextStatus)}</b>\n` +
          `Detail: ${escapeHtml(out.detail)}\n` +
          `Evidence SHA-256: <code>${escapeHtml(out.evidenceHash)}</code>`,
      );
    },
    'attest:': async ({ userId, rest, reply }) => {
      if (!(await guardCb(userId, reply))) return;
      const finding = await db.select().from(findings).where(eq(findings.id, rest)).get();
      if (!finding) return reply(`Finding ${escapeHtml(rest)} was not found.`);
      const { markdown } = await buildAttestation(finding, userId);
      await reply(`<pre>${escapeHtml(markdown)}</pre>`);
    },
    'del:': async ({ userId, rest, reply }) => {
      if (!(await guardCb(userId, reply))) return;
      await db.delete(runs).where(eq(runs.findingId, rest)).run();
      await db.delete(findings).where(eq(findings.id, rest)).run();
      await recordAudit(userId, 'finding_del', rest);
      await reply(`Deleted finding <code>${escapeHtml(rest)}</code>.`);
    },
  },
});
