import { cache, db, tasks } from 'sdk';
import { desc, eq, gt } from 'sdk/db';
import { egressAlerts, egressDecisions, egressQuarantine, egressRules } from '../schema.js';
import { isAdmin, requireAdmin } from './engine/admin.js';
import { createBot } from './engine/bot.js';
import { escapeHtml } from './engine/format.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { UserError } from './engine/validate.js';
import { evaluateEgress, normalizeRuleDomain } from './policy.js';

export const COST_WINDOW_SEC = 900;
export const COST_BUDGET = 25;
export const TEMP_ALLOW_TTL_SEC = 3600;
export const QUARANTINE_TTL_SEC = 3600;

export const nowSec = () => Math.floor(Date.now() / 1000);

export function sanitizeClientId(raw, fallback) {
  const cleaned = String(raw ?? '').trim().replace(/[^a-zA-Z0-9._:-]/g, '').slice(0, 48);
  return cleaned || fallback;
}

function makeDecisionId() {
  return `${nowSec().toString(36)}${Math.random().toString(36).slice(2, 8)}`;
}

export function actionKeyboard(decisionId) {
  return inlineKeyboard([
    [
      { text: '⏱ Temp Allow 1h', data: `eg:ta:${decisionId}` },
      { text: '🚫 Permanent Block', data: `eg:pb:${decisionId}` },
    ],
    [{ text: '🔒 Quarantine Client', data: `eg:qc:${decisionId}` }],
  ]);
}

export function formatDecisionHtml(id, clientId, ev, windowCost, quarantined) {
  const icon = ev.verdict === 'allow' ? '✅' : '🛑';
  const ips = ev.dnsIps.length ? ev.dnsIps.join(', ') : ev.dnsStatus;
  return (
    `${icon} <b>Egress ${ev.verdict.toUpperCase()}</b> (<code>${escapeHtml(id)}</code>)\n` +
    `• <b>Client:</b> <code>${escapeHtml(clientId)}</code>${quarantined ? ' 🔒 <b>QUARANTINED</b>' : ''}\n` +
    `• <b>Host:</b> <code>${escapeHtml(ev.host)}</code>\n` +
    `• <b>Reason:</b> <code>${escapeHtml(ev.reason)}</code>` +
    (ev.matchedRule ? ` (rule: <code>${escapeHtml(ev.matchedRule)}</code>)` : '') + '\n' +
    `• <b>Entropy / Exfil:</b> <code>${ev.entropy.toFixed(2)}</code> bits · score <code>${ev.exfilScore}/100</code>\n` +
    `• <b>DNS A:</b> <code>${escapeHtml(ips)}</code>\n` +
    `• <b>Weighted Cost:</b> +${ev.cost} (15m total: <code>${windowCost}/${COST_BUDGET}</code>)`
  );
}

export async function runEgressCheck({ rawTarget, clientId, userId }) {
  const now = nowSec();
  const qRow = await db.select().from(egressQuarantine).where(eq(egressQuarantine.clientId, clientId)).get();
  const alreadyQuarantined = Boolean(qRow && qRow.expiresAt > now);
  const rules = await db.select().from(egressRules).all();

  const evaluation = await evaluateEgress(rawTarget, rules, now, { quarantined: alreadyQuarantined });
  const win = Math.floor(now / COST_WINDOW_SEC);
  const windowCost = await cache.incr(`egress:cost:${clientId}:${win}`, evaluation.cost);

  let quarantined = alreadyQuarantined;
  if (!alreadyQuarantined && (windowCost > COST_BUDGET || evaluation.reason === 'dns_rebinding' || evaluation.reason === 'dns_tunnel_suspected')) {
    const qReason = windowCost > COST_BUDGET ? `weighted_quota_exceeded:${windowCost}` : evaluation.reason;
    await db
      .insert(egressQuarantine)
      .values({
        clientId,
        reason: qReason,
        score: Math.max(evaluation.exfilScore, windowCost),
        quarantinedAt: now,
        expiresAt: now + QUARANTINE_TTL_SEC,
      })
      .onConflictDoUpdate({
        target: egressQuarantine.clientId,
        set: {
          reason: qReason,
          score: Math.max(evaluation.exfilScore, windowCost),
          quarantinedAt: now,
          expiresAt: now + QUARANTINE_TTL_SEC,
        },
      })
      .run();
    quarantined = true;
  }

  const id = makeDecisionId();
  await db
    .insert(egressDecisions)
    .values({
      id,
      userId,
      clientId,
      target: evaluation.target,
      host: evaluation.host,
      verdict: evaluation.verdict,
      reason: evaluation.reason,
      entropy: evaluation.entropy,
      exfilScore: evaluation.exfilScore,
      cost: evaluation.cost,
      dnsIps: evaluation.dnsIps.join(','),
      createdAt: now,
    })
    .run();

  if (evaluation.verdict === 'block' || quarantined) {
    await tasks.enqueue('notify', {
      decisionId: id,
      clientId,
      host: evaluation.host,
      verdict: evaluation.verdict,
      reason: evaluation.reason,
      entropy: evaluation.entropy,
      exfilScore: evaluation.exfilScore,
      cost: evaluation.cost,
      windowCost,
      quarantined,
    });
  }

  return { id, evaluation, windowCost, quarantined };
}

export async function getDashboardData() {
  const now = nowSec();
  const decisions = await db.select().from(egressDecisions).orderBy(desc(egressDecisions.createdAt)).limit(25).all();
  const allQuarantines = await db.select().from(egressQuarantine).where(gt(egressQuarantine.expiresAt, now)).all();
  const allRules = await db.select().from(egressRules).all();
  const rules = allRules.filter((r) => r.expiresAt == null || r.expiresAt > now);

  const blocked = decisions.filter((d) => d.verdict === 'block').length;
  const highEntropy = decisions.filter((d) => d.exfilScore >= 60).length;

  return {
    stats: {
      total: decisions.length,
      allowed: decisions.length - blocked,
      blocked,
      highEntropy,
      activeQuarantines: allQuarantines.length,
      activeRules: rules.length,
    },
    decisions,
    quarantines: allQuarantines,
    rules,
  };
}

const forgetUser = async (userId) => {
  await db.delete(egressDecisions).where(eq(egressDecisions.userId, userId)).run();
  await db.delete(egressAlerts).where(eq(egressAlerts.chatId, userId)).run();
  await db.delete(egressQuarantine).where(eq(egressQuarantine.clientId, `tg:${userId}`)).run();
};

export const commands = {
  check: {
    description: 'Evaluate an egress target (SSRF/DoH/entropy)',
    run: async ({ userId, args, reply }) => {
      const parts = args.trim().split(/\s+/).filter(Boolean);
      const target = parts[0];
      if (!target) return reply('Usage: <code>/check &lt;url-or-domain&gt; [client_id]</code>');
      const clientId = sanitizeClientId(parts[1], `tg:${userId}`);
      const res = await runEgressCheck({ rawTarget: target, clientId, userId });
      const html = formatDecisionHtml(res.id, clientId, res.evaluation, res.windowCost, res.quarantined);
      if ((await isAdmin(userId)) && res.evaluation.verdict === 'block') {
        return reply(html, { reply_markup: actionKeyboard(res.id) });
      }
      return reply(html);
    },
  },
  allow: {
    description: 'Manage egress allow-list (add/list/remove)',
    run: async ({ userId, args, reply }) => {
      const parts = args.trim().split(/\s+/).filter(Boolean);
      const sub = (parts[0] ?? 'list').toLowerCase();
      const now = nowSec();

      if (sub === 'list') {
        const rules = (await db.select().from(egressRules).all()).filter((r) => r.expiresAt == null || r.expiresAt > now);
        if (!rules.length) return reply('Allow-list is empty (fail-closed: all egress targets are blocked).');
        const lines = rules.map((r) => {
          const badge = r.action === 'allow' ? '✅' : '🚫';
          const ttl = r.expiresAt ? ` (TTL ${Math.max(1, Math.ceil((r.expiresAt - now) / 60))}m)` : '';
          return `${badge} <code>${escapeHtml(r.domain)}</code>${ttl}`;
        });
        return reply(`<b>Egress Policy Rules</b>\n\n${lines.join('\n')}`);
      }

      await requireAdmin(userId);
      const domain = normalizeRuleDomain(parts[1] ?? '');
      if (!domain) throw new UserError('Invalid domain pattern. Use api.example.com or *.example.com (no IPs or punycode).');

      if (sub === 'add') {
        await db
          .insert(egressRules)
          .values({ domain, action: 'allow', expiresAt: null, createdBy: userId, createdAt: now })
          .onConflictDoUpdate({ target: egressRules.domain, set: { action: 'allow', expiresAt: null, createdBy: userId } })
          .run();
        return reply(`Allowed egress domain: <code>${escapeHtml(domain)}</code>`);
      }

      if (sub === 'remove' || sub === 'rm') {
        await db.delete(egressRules).where(eq(egressRules.domain, domain)).run();
        return reply(`Removed rule for: <code>${escapeHtml(domain)}</code>`);
      }

      return reply('Usage: <code>/allow add &lt;domain&gt;</code>, <code>/allow remove &lt;domain&gt;</code>, or <code>/allow list</code>');
    },
  },
  quarantine: {
    description: 'List or release quarantined clients',
    run: async ({ userId, args, reply }) => {
      const parts = args.trim().split(/\s+/).filter(Boolean);
      const sub = (parts[0] ?? 'list').toLowerCase();
      const now = nowSec();

      if (sub === 'list') {
        const list = await db.select().from(egressQuarantine).where(gt(egressQuarantine.expiresAt, now)).all();
        if (!list.length) return reply('No clients are currently quarantined.');
        const lines = list.map((q) => {
          const mins = Math.max(1, Math.ceil((q.expiresAt - now) / 60));
          return `🔒 <code>${escapeHtml(q.clientId)}</code> — ${escapeHtml(q.reason)} (score ${q.score}, ${mins}m left)`;
        });
        return reply(`<b>Quarantined Clients</b>\n\n${lines.join('\n')}`);
      }

      if (sub === 'release') {
        await requireAdmin(userId);
        const clientId = sanitizeClientId(parts[1], '');
        if (!clientId) return reply('Usage: <code>/quarantine release &lt;client_id&gt;</code>');
        await db.delete(egressQuarantine).where(eq(egressQuarantine.clientId, clientId)).run();
        return reply(`Released client <code>${escapeHtml(clientId)}</code> from quarantine.`);
      }

      return reply('Usage: <code>/quarantine list</code> or <code>/quarantine release &lt;client_id&gt;</code>');
    },
  },
  alerts: {
    description: 'Toggle egress alerts for this chat (admin)',
    run: async ({ userId, chatId, args, reply }) => {
      await requireAdmin(userId);
      const mode = args.trim().toLowerCase();
      if (mode === 'on') {
        await db
          .insert(egressAlerts)
          .values({ chatId, createdAt: nowSec() })
          .onConflictDoUpdate({ target: egressAlerts.chatId, set: { createdAt: nowSec() } })
          .run();
        return reply('This chat will now receive egress alerts and daily digests.');
      }
      if (mode === 'off') {
        await db.delete(egressAlerts).where(eq(egressAlerts.chatId, chatId)).run();
        return reply('Stopped egress alerts for this chat.');
      }
      return reply('Usage: <code>/alerts on</code> or <code>/alerts off</code>');
    },
  },
};

export const bot = createBot({
  title: 'Egress Gate',
  commands,
  privacyLines: [
    'Stores egress allow/block rules, active client quarantines, 14-day egress decision logs, and alert chat IDs.',
  ],
  forgetHooks: [forgetUser],
  callbacks: {
    'eg:': async ({ userId, rest, reply }) => {
      await requireAdmin(userId);
      const [action, decisionId] = rest.split(':');
      const dec = decisionId ? await db.select().from(egressDecisions).where(eq(egressDecisions.id, decisionId)).get() : null;
      if (!dec) return reply('Decision record not found.');

      const now = nowSec();
      if (action === 'ta') {
        const domain = normalizeRuleDomain(dec.host);
        if (!domain) return reply('Cannot create a domain rule for an invalid or IP-literal host.');
        await db
          .insert(egressRules)
          .values({ domain, action: 'allow', expiresAt: now + TEMP_ALLOW_TTL_SEC, createdBy: userId, createdAt: now })
          .onConflictDoUpdate({
            target: egressRules.domain,
            set: { action: 'allow', expiresAt: now + TEMP_ALLOW_TTL_SEC, createdBy: userId },
          })
          .run();
        return reply(`⏱ Temp-allowed <code>${escapeHtml(domain)}</code> for 60m.`);
      }
      if (action === 'pb') {
        const domain = normalizeRuleDomain(dec.host);
        if (!domain) return reply('Cannot create a domain rule for an invalid or IP-literal host.');
        await db
          .insert(egressRules)
          .values({ domain, action: 'block', expiresAt: null, createdBy: userId, createdAt: now })
          .onConflictDoUpdate({
            target: egressRules.domain,
            set: { action: 'block', expiresAt: null, createdBy: userId },
          })
          .run();
        return reply(`🚫 Permanently blocked <code>${escapeHtml(domain)}</code>.`);
      }
      if (action === 'qc') {
        await db
          .insert(egressQuarantine)
          .values({
            clientId: dec.clientId,
            reason: `admin_quarantine:${dec.id}`,
            score: dec.exfilScore,
            quarantinedAt: now,
            expiresAt: now + QUARANTINE_TTL_SEC,
          })
          .onConflictDoUpdate({
            target: egressQuarantine.clientId,
            set: {
              reason: `admin_quarantine:${dec.id}`,
              score: dec.exfilScore,
              quarantinedAt: now,
              expiresAt: now + QUARANTINE_TTL_SEC,
            },
          })
          .run();
        return reply(`🔒 Quarantined client <code>${escapeHtml(dec.clientId)}</code> for 60m.`);
      }
      return reply('Unknown action.');
    },
  },
});
