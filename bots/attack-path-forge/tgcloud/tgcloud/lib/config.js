import { db, tasks } from 'sdk';
import { desc, eq } from 'sdk/db';
import { attackEdges, auditLogs, scopeEntries } from '../schema.js';
import { requireAdmin } from './engine/admin.js';
import { createBot } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { UserError } from './engine/validate.js';
import {
  buildAttackChains, evaluateScope, parseNodeTarget, parseScopeEntry,
  parseSeverity, parseTechnique, sanitizeNote, tacticForTechnique,
} from './graph.js';

const nowSec = () => Math.floor(Date.now() / 1000);
const shortId = (prefix) => `${prefix}-${crypto.randomUUID().slice(0, 8)}`;

export const listScope = () => db.select().from(scopeEntries).orderBy(desc(scopeEntries.createdAt)).limit(100).all();
export const listEdges = (limit = 100) => db.select().from(attackEdges).orderBy(desc(attackEdges.createdAt)).limit(limit).all();

async function recordAudit(actorId, action, target, decision, reason) {
  await db
    .insert(auditLogs)
    .values({
      id: shortId('a'),
      actorId,
      action,
      target: String(target).slice(0, 120),
      decision,
      reason: String(reason).slice(0, 200),
      createdAt: nowSec(),
    })
    .run();
}

const forgetUser = async (userId) => {
  await db.delete(attackEdges).where(eq(attackEdges.ownerId, userId)).run();
  await db.delete(scopeEntries).where(eq(scopeEntries.addedBy, userId)).run();
  await db.delete(auditLogs).where(eq(auditLogs.actorId, userId)).run();
};

export const commands = {
  scope: {
    description: 'List authorized lab scope (admin)',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      const list = await listScope();
      if (!list.length) {
        return reply(
          'No authorized lab targets in scope yet. All target operations are blocked (fail-closed).\n' +
          'Use <code>/scope_add &lt;cidr|ip|host&gt; [label]</code>.',
        );
      }
      const lines = list.map(
        (e) => `• <code>${escapeHtml(e.target)}</code> (${escapeHtml(e.kind)})${e.label ? ` — ${escapeHtml(e.label)}` : ''}`,
      );
      await reply(`<b>Authorized Lab Scope</b> (${list.length} target(s))\n\n${lines.join('\n')}`);
    },
  },
  scope_add: {
    description: 'Add authorized lab CIDR/IP/host (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const parts = args.trim().split(/\s+/).filter(Boolean);
      if (!parts.length) throw new UserError('Usage: /scope_add <cidr|ip|host> [label]');
      const { target, kind } = parseScopeEntry(parts[0]);
      const label = sanitizeNote(parts.slice(1).join(' ')).slice(0, 80);
      await db
        .insert(scopeEntries)
        .values({ target, kind, label, addedBy: userId, createdAt: nowSec() })
        .onConflictDoUpdate({ target: scopeEntries.target, set: { kind, label } })
        .run();
      await recordAudit(userId, 'scope_add', target, 'allow', label || kind);
      await reply(`Added to scope: <code>${escapeHtml(target)}</code> (${escapeHtml(kind)})`);
    },
  },
  scope_del: {
    description: 'Remove target from scope (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const target = args.trim().toLowerCase();
      if (!target) throw new UserError('Usage: /scope_del <target>');
      const existing = await db.select().from(scopeEntries).where(eq(scopeEntries.target, target)).get();
      if (!existing) return reply(`Target not found in scope: <code>${escapeHtml(target)}</code>`);
      await db.delete(scopeEntries).where(eq(scopeEntries.target, target)).run();
      await recordAudit(userId, 'scope_del', target, 'allow', 'removed');
      await reply(`Removed from scope: <code>${escapeHtml(target)}</code>`);
    },
  },
  scope_check: {
    description: 'Check if a target is in authorized lab scope',
    run: async ({ userId, args, reply }) => {
      const raw = args.trim();
      if (!raw) throw new UserError('Usage: /scope_check <ip|host>');
      const candidate = parseNodeTarget(raw);
      const scope = await listScope();
      const verdict = evaluateScope(candidate, scope);
      await recordAudit(userId, 'scope_check', candidate, verdict.allowed ? 'allow' : 'deny', verdict.reason);
      if (verdict.allowed) {
        await reply(`<b>IN SCOPE</b> — <code>${escapeHtml(candidate)}</code> (${escapeHtml(verdict.reason)})`);
      } else {
        await reply(`<b>BLOCKED (Out of Scope)</b> — <code>${escapeHtml(candidate)}</code>\nReason: ${escapeHtml(verdict.reason)}`);
      }
    },
  },
  edge_add: {
    description: 'Record passive lab attack edge (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const parts = args.trim().split(/\s+/).filter(Boolean);
      if (parts.length < 4) {
        return reply(
          'Usage: <code>/edge_add &lt;src&gt; &lt;dst&gt; &lt;T-ID&gt; &lt;low|medium|high|critical&gt; &lt;summary&gt;</code>\n' +
          'Example: <code>/edge_add 10.10.0.5 10.10.0.10 T1021.002 high SMB lateral movement</code>',
        );
      }
      const [rawSrc, rawDst, rawTech, rawSev, ...rest] = parts;
      const src = parseNodeTarget(rawSrc);
      const dst = parseNodeTarget(rawDst);
      const technique = parseTechnique(rawTech);
      const severity = parseSeverity(rawSev);
      const note = sanitizeNote(rest.join(' '));
      const scope = await listScope();

      const srcVerdict = evaluateScope(src, scope);
      if (!srcVerdict.allowed) {
        await recordAudit(userId, 'edge_add', src, 'deny', srcVerdict.reason);
        throw new UserError(`Blocked (source out of scope): ${srcVerdict.reason}`);
      }
      const dstVerdict = evaluateScope(dst, scope);
      if (!dstVerdict.allowed) {
        await recordAudit(userId, 'edge_add', dst, 'deny', dstVerdict.reason);
        throw new UserError(`Blocked (target out of scope): ${dstVerdict.reason}`);
      }

      const edge = {
        id: shortId('e'),
        ownerId: userId,
        src,
        dst,
        technique,
        tactic: tacticForTechnique(technique),
        severity,
        status: 'open',
        note,
        createdAt: nowSec(),
      };
      await db.insert(attackEdges).values(edge).run();
      await recordAudit(userId, 'edge_add', `${src}->${dst}`, 'allow', `${technique} (${severity})`);

      const chains = buildAttackChains(await listEdges(100), dst, 5);
      const chainDepth = chains[0]?.edges.length ?? 1;
      if (severity === 'high' || severity === 'critical' || chainDepth >= 2) {
        await tasks.enqueue('notify', {
          edgeId: edge.id,
          src: edge.src,
          dst: edge.dst,
          technique: edge.technique,
          tactic: edge.tactic,
          severity: edge.severity,
          note: edge.note,
          chainDepth,
        });
      }

      await reply(
        `Recorded edge <code>${escapeHtml(edge.id)}</code>:\n` +
        `<code>${escapeHtml(edge.src)}</code> → <code>${escapeHtml(edge.dst)}</code>\n` +
        `<b>${escapeHtml(edge.technique)}</b> (${escapeHtml(edge.tactic)}) | <b>${escapeHtml(edge.severity)}</b>`,
      );
    },
  },
  edges: {
    description: 'List recent passive lab attack edges (admin)',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      const edges = await listEdges(10);
      if (!edges.length) {
        return reply('No passive lab edges recorded yet. Add scope with <code>/scope_add</code> then record an edge with <code>/edge_add</code>.');
      }
      const lines = edges.map(
        (e) =>
          `• <code>${escapeHtml(e.id)}</code> [<b>${escapeHtml(e.severity)}</b>|${escapeHtml(e.status)}] ` +
          `<code>${escapeHtml(e.src)}</code> → <code>${escapeHtml(e.dst)}</code> (${escapeHtml(e.technique)} / ${escapeHtml(e.tactic)})`,
      );
      const kb = edges.slice(0, 5).map((e) => [
        { text: `Verify ${e.id}`, data: `apf:verify:${e.id}` },
        { text: `FP ${e.id}`, data: `apf:fp:${e.id}` },
        { text: `Del ${e.id}`, data: `apf:del:${e.id}` },
      ]);
      await reply(`<b>Recent Lab Attack Edges</b>\n\n${lines.join('\n')}`, { reply_markup: inlineKeyboard(kb) });
    },
  },
  chains: {
    description: 'Correlate multi-hop attack chains (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const scope = await listScope();
      if (!scope.length) {
        return reply('No authorized lab targets in scope yet. All target operations are blocked (fail-closed).');
      }
      const filterNode = args.trim() ? parseNodeTarget(args.trim()) : '';
      if (filterNode) {
        const verdict = evaluateScope(filterNode, scope);
        if (!verdict.allowed) {
          await recordAudit(userId, 'chains', filterNode, 'deny', verdict.reason);
          throw new UserError(`Blocked (out of scope): ${verdict.reason}`);
        }
      }
      const chains = buildAttackChains(await listEdges(100), filterNode, 8);
      if (!chains.length) return reply('No active attack chains found for the current scope.');
      const lines = chains.map((ch, idx) => {
        const pathStr = ch.nodes.map((n) => `<code>${escapeHtml(n)}</code>`).join(' → ');
        const techs = ch.edges.map((e) => escapeHtml(e.technique)).join(', ');
        return `${idx + 1}. [<b>${escapeHtml(ch.maxSeverity)}</b> | score ${ch.score}] ${pathStr}\n   MITRE: ${techs}`;
      });
      await recordAudit(userId, 'chains', filterNode || 'all-in-scope', 'allow', `${chains.length} chain(s)`);
      await reply(`<b>Correlated Lab Attack Chains</b>\n\n${lines.join('\n')}`);
    },
  },
  audit: {
    description: 'Show recent scope & action audit log (admin)',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const limit = Math.min(20, Math.max(1, Number(args.trim()) || 10));
      const rows = await db.select().from(auditLogs).orderBy(desc(auditLogs.createdAt)).limit(limit).all();
      if (!rows.length) return reply('No audit log entries yet.');
      const lines = rows.map(
        (r) =>
          `• [<b>${escapeHtml(r.decision.toUpperCase())}</b>] <code>${escapeHtml(r.action)}</code> ` +
          `<code>${escapeHtml(r.target)}</code> — ${escapeHtml(r.reason)}`,
      );
      await reply(`<b>Recent Scope &amp; Action Audit Log</b>\n\n${lines.join('\n')}`);
    },
  },
};

export const bot = createBot({
  title: 'Attack Path Forge',
  commands,
  privacyLines: [
    'Stores only authorized lab scope targets, passive attack-graph edge summaries, and action audit logs.',
    'All records you created are deleted immediately on /forget and expired automatically after 30 days.',
  ],
  forgetHooks: [forgetUser],
  callbacks: {
    'apf:': async ({ userId, rest, reply }) => {
      try {
        await requireAdmin(userId);
      } catch {
        return reply('Admins only.');
      }
      const [op, edgeId] = rest.split(':');
      if (!op || !edgeId) return reply('Edge not found.');
      const existing = await db.select().from(attackEdges).where(eq(attackEdges.id, edgeId)).get();
      if (!existing) return reply('Edge not found.');
      if (op === 'del') {
        await db.delete(attackEdges).where(eq(attackEdges.id, edgeId)).run();
        await recordAudit(userId, 'edge_triage', edgeId, 'allow', 'deleted');
        return reply(`Edge <code>${escapeHtml(edgeId)}</code> deleted.`);
      }
      const nextStatus = op === 'verify' ? 'verified' : op === 'fp' ? 'false_positive' : null;
      if (!nextStatus) return reply('Unknown action.');
      await db
        .insert(attackEdges)
        .values({ ...existing, status: nextStatus })
        .onConflictDoUpdate({ target: attackEdges.id, set: { status: nextStatus } })
        .run();
      await recordAudit(userId, 'edge_triage', edgeId, 'allow', nextStatus);
      return reply(`Edge <code>${escapeHtml(edgeId)}</code> marked as <b>${escapeHtml(nextStatus)}</b>.`);
    },
  },
});
