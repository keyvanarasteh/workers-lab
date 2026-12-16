import {
  acquireLock, contextFor, defineModule, envOf, escapeHtml, guarded, HttpError, isChatAdmin, isGlobalAdmin, json,
  nowSec, ownerOnly, parseIp, rateLimit, UserError, type AppContext, type Env,
} from '@workers-lab/engine';
import { escalate, sendAlert, sendDigest, summary, summaryText } from './alerts';
import { SIG_WINDOW_SEC, verifyIngest } from './auth';
import { en, tr } from './locales';
import { NOISE_PORTS, parseBatch, SENSITIVE_PORTS } from './parse';
import { config, getIncident, mute, MUTE_PREFIX, record, transition, type FlaEnv } from './store';

export const MAX_LINES = 500;
/** Signed batches one sensor may send per minute. */
export const INGEST_PER_MIN = 30;

/**
 * POST /m/firewall-log-alarm/ingest — newline-separated UFW or pfSense lines from a sensor,
 * HMAC-signed (see auth.ts and agent/ship-logs.mjs). Order: signature, rate limit, replay, parse.
 */
export async function handleIngest(req: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
  const now = nowSec();
  const secret = envOf<FlaEnv>({ env }).INGEST_SECRET ?? '';
  const { sensor, body, signature } = await verifyIngest(req, secret, now);

  if (!(await rateLimit(env.DB, `fla:ingest:${sensor}`, INGEST_PER_MIN, 60))) {
    throw new HttpError(429, 'Too many batches', { 'retry-after': '60' });
  }
  // the same signed request again (a replay) is refused for as long as its timestamp could be accepted
  if (!(await acquireLock(env.DB, `fla:sig:${signature.slice(7, 39)}`, 2 * SIG_WINDOW_SEC))) {
    throw new HttpError(409, 'Batch already received');
  }

  const cfg = config(env);
  const batch = parseBatch(body, cfg.trusted, MAX_LINES);
  const result = await record(env.DB, env.CACHE, sensor, batch, now, cfg);

  const c = contextFor(env, ctx);
  for (const id of result.incidents) {
    await c.enqueue('alert', { id });
    await c.enqueue('escalate', { id }, { delay: cfg.escalateAfter });
  }
  return json({
    ok: true, events: result.stored, noise: batch.noise, trusted: batch.trusted,
    ignored: batch.ignored + result.dropped, incidents: result.incidents.length,
  });
}

const who = (c: AppContext) => escapeHtml(c.from?.username ? `@${c.from.username}` : c.from?.first_name ?? String(c.userId));

/**
 * Who may press an incident button: an owner (ADMIN_CHAT_IDS), or an administrator of a chat that is on the
 * alarm list (fla_chats, which only an owner can add with /alarm_on). Being the creator of some other group
 * is not enough: anyone can make a group and add the bot to it.
 */
export async function mayHandle(c: AppContext): Promise<boolean> {
  if (isGlobalAdmin(c)) return true;
  if (c.chatId == null) return false;
  const listed = await c.env.DB.prepare('SELECT 1 AS ok FROM fla_chats WHERE chat_id = ?').bind(c.chatId).first();
  return listed !== null && (await isChatAdmin(c));
}

/** Buttons are pressed in a shared alarm chat: see mayHandle for who may change an incident. */
async function onIncidentButton(c: AppContext, action: string, rest: string): Promise<unknown> {
  if (!/^\d{1,12}$/.test(rest)) return c.answer(c.t('fla_gone'), { show_alert: true });
  if (!(await mayHandle(c))) return c.answer(c.t('admins_only'), { show_alert: true });
  const id = Number(rest);
  const inc = await getIncident(c.env.DB, id);
  if (!inc) return c.answer(c.t('fla_gone'), { show_alert: true });
  const now = nowSec();

  if (action === 'ack') {
    if (!(await transition(c.env.DB, id, 'acked', ['open', 'escalated'], c.userId, now))) return c.answer(c.t('fla_gone'), { show_alert: true });
    await c.answer();
    return c.edit(`${c.t('fla_acked', { id, who: who(c) })}\n<code>${escapeHtml(inc.src)}</code> → ${inc.dport || 'icmp'}`);
  }
  if (action === 'mute') {
    if (!(await transition(c.env.DB, id, 'muted', ['open', 'escalated'], c.userId, now))) return c.answer(c.t('fla_gone'), { show_alert: true });
    const saved = await mute(c.env.CACHE, inc.src);
    await c.answer(saved ? undefined : c.t('fla_mute_failed'), { show_alert: !saved });
    // the whole chat sees the edited alarm: it must not promise a mute that was never stored
    return c.edit(c.t(saved ? 'fla_muted' : 'fla_muted_unsaved', { id, src: escapeHtml(inc.src), who: who(c) }));
  }
  // escalate now
  const sent = await escalate({ id, force: true }, c.core);
  if (!sent) return c.answer(c.t('fla_gone'), { show_alert: true });
  return c.answer(c.t('fla_esc_sent'));
}

function requireChat(c: AppContext): number {
  if (c.chatId == null) throw new UserError('Chat required.');
  return c.chatId;
}

export function parseIpArg(raw: string): string {
  const ip = raw.trim();
  if (!ip || ip.length > 45 || !parseIp(ip)) throw new UserError('Send a valid IPv4 or IPv6 address.');
  return ip;
}

export default defineModule({
  name: 'firewall-log-alarm',
  commands: [
    { command: 'status', description: { tr: 'Son 24 saatin güvenlik duvarı özeti', en: 'Firewall summary of the last 24 hours' } },
    { command: 'alerts', description: { tr: 'Açık alarmlar', en: 'Open alarms' } },
    { command: 'digest', description: { tr: 'Günlük özeti şimdi gönder', en: 'Send the daily digest now' } },
    { command: 'rules', description: { tr: 'Alarm kuralları ve eşikler', en: 'Alarm rules and thresholds' } },
    { command: 'mute', description: { tr: 'Bir IP için alarmı 1 saat sustur', en: 'Mute alarms for one IP for 1 hour' }, admin: true },
    { command: 'alarm_on', description: { tr: 'Bu sohbete alarm gönder', en: 'Send alarms to this chat' }, admin: true },
    { command: 'alarm_off', description: { tr: 'Bu sohbete alarmı durdur', en: 'Stop alarms in this chat' }, admin: true },
    { command: 'unmute', description: { tr: 'Bir IP için sessize almayı kaldır', en: 'Remove a mute for one IP' }, admin: true },
  ],
  locales: { tr, en },
  register(r) {
    // Every command reads or changes data shared by all chats (attack data, mutes, the alarm list), so it is for
    // the owners in ADMIN_CHAT_IDS only. adminOnly() would also let in the creator of any group the bot is added to.
    r.onCommand('status', guarded(ownerOnly(), async (c) => {
      const s = await summary(c.env.DB, nowSec() - 86_400);
      return c.reply(summaryText(c.core.bot, c.locale, s));
    }));

    r.onCommand('alerts', guarded(ownerOnly(), async (c) => {
      const { results } = await c.env.DB
        .prepare("SELECT id, kind, severity, src, dport, hits, status FROM fla_incidents WHERE status IN ('open', 'escalated') ORDER BY id DESC LIMIT 10")
        .all<{ id: number; kind: string; severity: string; src: string; dport: number; hits: number; status: string }>();
      if (!results.length) return c.reply(c.t('fla_incidents_empty'));
      const lines = results.map((i) =>
        `• <b>#${i.id}</b> ${escapeHtml(i.kind)}/${escapeHtml(i.severity)} <code>${escapeHtml(i.src)}</code> → ${i.dport || 'icmp'} (${i.hits})${i.status === 'escalated' ? ' ⏫' : ''}`);
      const rows = results.slice(0, 5).map((i) => [
        { text: `✅ #${i.id}`, data: `fla:ack:${i.id}` }, { text: `🔇 #${i.id}`, data: `fla:mute:${i.id}` },
      ]);
      return c.replyWithKeyboard(`${c.t('fla_incidents_title')}\n\n${lines.join('\n')}`, rows);
    }));

    r.onCommand('digest', guarded(ownerOnly(), async (c) => {
      const s = await summary(c.env.DB, nowSec() - 86_400);
      return c.reply(`${c.t('fla_digest_title')}\n\n${summaryText(c.core.bot, c.locale, s)}`);
    }));

    r.onCommand('rules', guarded(ownerOnly(), async (c) => {
      const cfg = config(c.env);
      return c.reply(c.t('fla_rules', {
        threshold: cfg.threshold, window: cfg.windowSec, minutes: Math.round(cfg.escalateAfter / 60),
        sensitive: [...SENSITIVE_PORTS].join(', '), noise: [...NOISE_PORTS].join(', '),
        trusted: cfg.trusted.length ? escapeHtml(cfg.trusted.join(', ')) : '—',
      }));
    }));

    r.onCommand('mute', guarded(ownerOnly(), async (c, cmd) => {
      if (!cmd.args.trim()) return c.reply(c.t('fla_mute_usage'));
      const ip = parseIpArg(cmd.args);
      if (!(await mute(c.env.CACHE, ip))) return c.reply(c.t('fla_mute_failed'));
      return c.reply(c.t('fla_mute_ok', { src: escapeHtml(ip) }));
    }));

    r.onCommand('alarm_on', guarded(ownerOnly(), async (c) => {
      const chatId = requireChat(c);
      await c.env.DB.prepare(
        'INSERT INTO fla_chats (chat_id, lang, created_at) VALUES (?, ?, ?) ON CONFLICT (chat_id) DO UPDATE SET lang = excluded.lang',
      ).bind(chatId, c.locale, nowSec()).run();
      return c.reply(c.t('fla_on'));
    }));

    r.onCommand('alarm_off', guarded(ownerOnly(), async (c) => {
      await c.env.DB.prepare('DELETE FROM fla_chats WHERE chat_id = ?').bind(requireChat(c)).run();
      return c.reply(c.t('fla_off'));
    }));

    r.onCommand('unmute', guarded(ownerOnly(), async (c, cmd) => {
      if (!cmd.args.trim()) return c.reply(c.t('fla_unmute_usage'));
      const ip = parseIpArg(cmd.args);
      await c.env.CACHE.delete(`${MUTE_PREFIX}${ip}`);
      return c.reply(c.t('fla_unmuted', { src: escapeHtml(ip) }));
    }));

    r.onCallbackPrefix('fla:ack:', (c, { rest }) => onIncidentButton(c, 'ack', rest));
    r.onCallbackPrefix('fla:mute:', (c, { rest }) => onIncidentButton(c, 'mute', rest));
    r.onCallbackPrefix('fla:esc:', (c, { rest }) => onIncidentButton(c, 'esc', rest));
  },
  routes: [{ method: 'POST', path: '/ingest', handler: handleIngest }],
  tasks: {
    alert: sendAlert,
    escalate: async (input, c) => { await escalate(input, c); },
    digest: sendDigest,
  },
  schedules: {
    // 06:00 UTC = 09:00 Istanbul
    '0 6 * * *': async (c) => { await c.enqueue('digest', {}); },
  },
  privacy: {
    tr: 'firewall-log-alarm ham log satırı saklamaz: yalnızca saatlik toplamlar (kaynak IP, port, protokol; 14 gün), olaylar ve onaylayan kullanıcı kimliği (30 gün) ve alarm alan sohbet kimlikleri tutulur.',
    en: 'firewall-log-alarm stores no raw log lines: only hourly totals (source IP, port, protocol; 14 days), incidents with the id of who acknowledged them (30 days), and the ids of chats that receive alarms.',
  },
  async forget(db, userId) {
    await db.batch([
      db.prepare('DELETE FROM fla_chats WHERE chat_id = ?').bind(userId),
      db.prepare('UPDATE fla_incidents SET acked_by = NULL WHERE acked_by = ?').bind(userId),
    ]);
  },
  async cleanup(c) {
    const now = nowSec();
    const cfg = config(c.env);
    const [stats, noise, bursts, incidents] = await c.env.DB.batch([
      c.env.DB.prepare('DELETE FROM fla_stats WHERE hour < ?').bind(now - 14 * 86_400),
      c.env.DB.prepare('DELETE FROM fla_noise WHERE hour < ?').bind(now - 14 * 86_400),
      c.env.DB.prepare('DELETE FROM fla_bursts WHERE win < ?').bind(Math.floor((now - 86_400) / cfg.windowSec)),
      c.env.DB.prepare('DELETE FROM fla_incidents WHERE created_at < ?').bind(now - 30 * 86_400),
    ]);
    return {
      stats: stats?.meta.changes ?? 0, noise: noise?.meta.changes ?? 0,
      bursts: bursts?.meta.changes ?? 0, incidents: incidents?.meta.changes ?? 0,
    };
  },
});
