import { db } from 'sdk';
import { users } from '../schema.js';
import { isAdmin, requireAdmin } from './engine/admin.js';
import { createBot } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { UserError } from './engine/validate.js';
import { evaluateRule, parseRuleSpec } from './linter.js';
import {
  buildReport,
  createChangeRequest,
  decideChangeRequest,
  deleteZone,
  forgetAllUserData,
  getZoneMap,
  listAuditLogs,
  listExpiringSoon,
  listRequests,
  listZones,
  nowSec,
  revokeChangeRequest,
  upsertZone,
} from './store.js';

function formatCard(req) {
  return (
    `<b>${escapeHtml(req.id)}</b> [${escapeHtml(req.status.toUpperCase())}] — ` +
    `<b>${escapeHtml(req.severity)}</b> (${req.riskScore}/100)\n` +
    `<code>${escapeHtml(req.action)} ${escapeHtml(req.srcCidr)} → ${escapeHtml(req.dstCidr)} (${escapeHtml(req.proto)}/${escapeHtml(req.portSpec)})</code>\n` +
    `Zones: <code>${escapeHtml(req.zoneIn)}→${escapeHtml(req.zoneOut)}</code> | TTL: ${req.ttlHours}h\n` +
    `Reason: ${escapeHtml(req.reason)}`
  );
}

export const commands = {
  policy: {
    description: 'Change-control policy and risk rubric',
    run: ({ reply }) => reply(
      '<b>Firewall Change Gate Policy</b>\n' +
      '• Fail-closed zone gate: only allow-listed zones from /zone_add are accepted.\n' +
      '• Deterministic risk score 0–100 (LOW &lt;25, MEDIUM 25–49, HIGH 50–74, CRITICAL ≥75).\n' +
      '• <b>Four-Eyes:</b> HIGH/CRITICAL rules require 2 distinct admins when multiple admins exist.\n' +
      '• <b>TTL:</b> 1–168h temporary window; expired rules are flagged with rollback CLI alerts.',
    ),
  },
  lint: {
    description: 'Run instant offline risk analysis on a rule',
    run: async ({ args, reply }) => {
      const raw = args.trim();
      if (!raw) throw new UserError('Usage: /lint src=0.0.0.0/0 dst=10.0.2.10/32 proto=tcp port=22 action=allow zone_in=edge zone_out=mgmt ttl=4h reason="SSH patch"');
      const parsed = parseRuleSpec(raw);
      const zones = await getZoneMap();
      const res = evaluateRule(parsed, zones, { requireZones: false, requireTtl: false });
      const lines = res.findings.length
        ? res.findings.map((f) => `• <b>${escapeHtml(f.code)}</b> (${escapeHtml(f.severity)}, +${f.points}): ${escapeHtml(f.message)}`)
        : ['• No risk findings detected.'];
      return reply(
        `<b>Dry-Run Risk Lint</b> — <b>${escapeHtml(res.severity)}</b> (${res.riskScore}/100)\n` +
        `Approvals needed: ${res.requiredApprovals}\n` +
        `<code>${escapeHtml(parsed.action)} ${escapeHtml(parsed.srcCidr)} → ${escapeHtml(parsed.dstCidr)} (${escapeHtml(parsed.proto)}/${escapeHtml(parsed.portSpec)})</code>\n\n` +
        lines.join('\n'),
      );
    },
  },
  zone_add: {
    description: 'Add or update an allow-listed firewall zone',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const [name, cidr, trust] = args.trim().split(/\s+/);
      if (!name || !cidr || !trust) throw new UserError('Usage: /zone_add <name> <cidr> <edge|dmz|internal|mgmt>');
      const z = await upsertZone(userId, name, cidr, trust);
      return reply(`Zone saved: <b>${escapeHtml(z.name)}</b> (<code>${escapeHtml(z.cidr)}</code>, trust: <code>${escapeHtml(z.trust)}</code>)`);
    },
  },
  zone_list: {
    description: 'List allow-listed firewall zones',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      const zones = await listZones();
      if (!zones.length) return reply('No firewall zones configured.');
      return reply(`<b>Allow-Listed Zones</b>\n\n${zones.map((z) => `• <b>${escapeHtml(z.name)}</b> — <code>${escapeHtml(z.cidr)}</code> (${escapeHtml(z.trust)})`).join('\n')}`);
    },
  },
  zone_del: {
    description: 'Delete an allow-listed firewall zone',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const name = args.trim();
      if (!name) throw new UserError('Usage: /zone_del <name>');
      const ok = await deleteZone(userId, name);
      return reply(ok ? `Zone deleted: <b>${escapeHtml(name)}</b>` : `Zone not found: <b>${escapeHtml(name)}</b>`);
    },
  },
  propose: {
    description: 'Submit a firewall rule change proposal',
    run: async ({ userId, chatId, args, reply }) => {
      await requireAdmin(userId);
      if (!args.trim()) throw new UserError('Usage: /propose src=... dst=... proto=tcp port=443 action=allow zone_in=edge zone_out=dmz ttl=4h reason="Enable portal"');
      const res = await createChangeRequest(userId, chatId, args);
      const fLines = res.lint.findings.length
        ? res.lint.findings.map((f) => `• <b>${escapeHtml(f.code)}</b> (+${f.points}): ${escapeHtml(f.message)}`).join('\n')
        : '• No risk findings.';
      return reply(
        `${formatCard(res.request)}\nSHA-256: <code>${escapeHtml(res.ruleHash)}</code> | Required approvals: ${res.lint.requiredApprovals}\n\n${fLines}`,
        {
          reply_markup: inlineKeyboard([[
            { text: 'Approve', data: `fcg:ok:${res.id}` },
            { text: 'Reject', data: `fcg:no:${res.id}` },
            { text: 'Rollback', data: `fcg:rb:${res.id}` },
          ]]),
        },
      );
    },
  },
  pending: {
    description: 'List pending approval requests',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      const rows = await listRequests(['pending'], 5);
      if (!rows.length) return reply('No pending requests.');
      for (const req of rows) {
        await reply(formatCard(req), {
          reply_markup: inlineKeyboard([[
            { text: 'Approve', data: `fcg:ok:${req.id}` },
            { text: 'Reject', data: `fcg:no:${req.id}` },
          ]]),
        });
      }
    },
  },
  active: {
    description: 'List active TTL rules',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      const rows = await listRequests(['active'], 5);
      if (!rows.length) return reply('No active rules.');
      for (const req of rows) {
        await reply(formatCard(req), {
          reply_markup: inlineKeyboard([[
            { text: 'Revoke Now', data: `fcg:rv:${req.id}` },
            { text: 'Rollback CLI', data: `fcg:rb:${req.id}` },
          ]]),
        });
      }
    },
  },
  expiring: {
    description: 'List expiring or overdue rules',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      const rows = await listExpiringSoon(4 * 3600);
      if (!rows.length) return reply('No expiring or expired rules.');
      return reply(rows.map((r) => formatCard(r)).join('\n\n'));
    },
  },
  rollback: {
    description: 'Generate rollback CLI and change report',
    run: async ({ userId, args, reply }) => {
      await requireAdmin(userId);
      const id = args.trim().toUpperCase();
      if (!id) throw new UserError('Usage: /rollback FCG-XXXXXXXX');
      const { request, snippets } = await buildReport(id);
      return reply(
        `<b>Rollback CLI (${escapeHtml(request.id)})</b>\n\n` +
        `<b>UFW:</b>\n<code>${escapeHtml(snippets.ufw)}</code>\n\n` +
        `<b>nftables:</b>\n<code>${escapeHtml(snippets.nftables)}</code>\n\n` +
        `<b>FortiGate:</b>\n<pre>${escapeHtml(snippets.fortigate)}</pre>`,
      );
    },
  },
  auditlog: {
    description: 'View recent change-control audit log',
    run: async ({ userId, reply }) => {
      await requireAdmin(userId);
      const rows = await listAuditLogs(12);
      if (!rows.length) return reply('No audit records found.');
      const lines = rows.map((a) => `• actor=<code>${a.actorId}</code> <b>${escapeHtml(a.action)}</b> ${a.requestId ? `<code>${escapeHtml(a.requestId)}</code> ` : ''}— ${escapeHtml(a.detail)}`);
      return reply(`<b>Recent Audit Log</b>\n\n${lines.join('\n')}`);
    },
  },
};

const callbacks = {
  'fcg:ok:': async ({ userId, rest, reply }) => {
    if (!(await isAdmin(userId))) return reply('Admins only.');
    try {
      const out = await decideChangeRequest(userId, rest, 'approve');
      return reply(`<b>${escapeHtml(rest)}</b>: status=<code>${escapeHtml(out.status)}</code> (${out.approvals}/${out.required})`);
    } catch (e) {
      if (e instanceof UserError) return reply(escapeHtml(e.message));
      throw e;
    }
  },
  'fcg:no:': async ({ userId, rest, reply }) => {
    if (!(await isAdmin(userId))) return reply('Admins only.');
    try {
      await decideChangeRequest(userId, rest, 'reject');
      return reply(`<b>${escapeHtml(rest)}</b>: <code>REJECTED</code>`);
    } catch (e) {
      if (e instanceof UserError) return reply(escapeHtml(e.message));
      throw e;
    }
  },
  'fcg:rv:': async ({ userId, rest, reply }) => {
    if (!(await isAdmin(userId))) return reply('Admins only.');
    try {
      const out = await revokeChangeRequest(userId, rest);
      return reply(`<b>${escapeHtml(out.id)}</b> REVOKED.\n<code>${escapeHtml(out.ufw)}</code>`);
    } catch (e) {
      if (e instanceof UserError) return reply(escapeHtml(e.message));
      throw e;
    }
  },
  'fcg:rb:': async ({ userId, rest, reply }) => {
    if (!(await isAdmin(userId))) return reply('Admins only.');
    try {
      const { snippets } = await buildReport(rest);
      return reply(`<b>Rollback (${escapeHtml(rest)})</b>\n<code>${escapeHtml(snippets.ufw)}</code>`);
    } catch (e) {
      if (e instanceof UserError) return reply(escapeHtml(e.message));
      throw e;
    }
  },
};

export const bot = createBot({
  title: 'Firewall Change Gate',
  commands,
  callbacks,
  privacyLines: [
    'Stores your Telegram user ID, configured firewall zones, rule change tickets (with SHA-256 digests), risk findings, admin approvals, and 30-day audit logs; deleted by /forget.',
  ],
  forgetHooks: [(userId) => forgetAllUserData(userId)],
  onMessage: async ({ from }) => {
    const row = { firstName: from.first_name ?? null, seenAt: nowSec() };
    await db.insert(users).values({ userId: from.id, ...row }).onConflictDoUpdate({ target: users.userId, set: row }).run();
  },
});
