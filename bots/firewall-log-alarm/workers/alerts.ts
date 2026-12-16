import { escapeHtml, list, log, TelegramError, type Bot, type BotContext, type TaskContext } from '@workers-lab/engine';
import { config, getIncident, transition, type Incident } from './store';

/** The free plan allows 50 subrequests per invocation: one run messages one batch of chats. */
export const ALERT_BATCH = 25;

const t = (bot: Bot, lang: string, key: string, params: Record<string, unknown> = {}) => bot.locales.t(lang, key, params);

export function alertText(bot: Bot, lang: string, i: Incident, windowSec: number): string {
  const p = {
    id: i.id, severity: escapeHtml(i.severity), sensor: escapeHtml(i.sensor), src: escapeHtml(i.src),
    port: i.dport || 'icmp', hits: i.hits, window: windowSec,
  };
  return t(bot, lang, i.kind === 'exposure' ? 'fla_alert_exposure' : 'fla_alert_burst', p);
}

/** Every button carries only the incident id: `fla:ack:123` is far below the 64-byte limit. */
export function alertButtons(bot: Bot, lang: string, id: number) {
  return [
    [{ text: t(bot, lang, 'fla_btn_ack'), data: `fla:ack:${id}` }, { text: t(bot, lang, 'fla_btn_mute'), data: `fla:mute:${id}` }],
    [{ text: t(bot, lang, 'fla_btn_esc'), data: `fla:esc:${id}` }],
  ];
}

const keyboard = (rows: { text: string; data: string }[][]) => ({
  inline_keyboard: rows.map((r) => r.map((b) => ({ text: b.text, callback_data: b.data }))),
});

interface AlertInput { id: number; cursor?: number }

/** Sends one incident to one batch of subscribed chats, then queues itself with a cursor for the rest. */
export async function sendAlert(input: AlertInput, c: TaskContext): Promise<void> {
  const inc = await getIncident(c.env.DB, Number(input?.id));
  if (!inc || inc.status !== 'open') return; // acked or muted before the queue got to it
  const cursor = input.cursor ?? Number.MIN_SAFE_INTEGER;
  const { results } = await c.env.DB
    .prepare('SELECT chat_id, lang FROM fla_chats WHERE chat_id > ? ORDER BY chat_id LIMIT ?')
    .bind(cursor, ALERT_BATCH)
    .all<{ chat_id: number; lang: string }>();
  const windowSec = config(c.env).windowSec;

  let last = cursor;
  for (const row of results) {
    try {
      await c.api.sendMessage({
        chat_id: row.chat_id, text: alertText(c.bot, row.lang, inc, windowSec), parse_mode: 'HTML',
        reply_markup: keyboard(alertButtons(c.bot, row.lang, inc.id)),
      });
    } catch (err) {
      if (err instanceof TelegramError && err.retryAfter) {
        await c.enqueue('alert', { id: inc.id, cursor: last }, { delay: err.retryAfter });
        return;
      }
      log('warn', 'fla alert failed', { chatId: row.chat_id, error: String(err) });
    }
    last = row.chat_id;
  }
  if (results.length === ALERT_BATCH) await c.enqueue('alert', { id: inc.id, cursor: last }, { delay: 1 });
}

/**
 * Queued with a delay when the incident opens. If nobody acknowledged or muted it by then, the owners
 * (ADMIN_CHAT_IDS) get it in their private chat. `force` is the Escalate button.
 */
export async function escalate(input: { id: number; force?: boolean }, c: TaskContext | BotContext): Promise<boolean> {
  const id = Number(input?.id);
  const from: Incident['status'][] = input.force ? ['open', 'escalated'] : ['open'];
  const inc = await getIncident(c.env.DB, id);
  if (!inc || !from.includes(inc.status)) return false;
  if (inc.status === 'open' && !(await transition(c.env.DB, id, 'escalated', ['open'], null, 0))) return false;

  const cfg = config(c.env);
  const minutes = Math.max(1, Math.round((Math.floor(Date.now() / 1000) - inc.created_at) / 60));
  const owners = list(c.env.ADMIN_CHAT_IDS).map(Number).filter((n) => Number.isSafeInteger(n) && n > 0).slice(0, ALERT_BATCH);
  const lang = c.bot.locales.fallback;
  const text = `${t(c.bot, lang, 'fla_escalated', { id, minutes })}\n\n${alertText(c.bot, lang, inc, cfg.windowSec)}`;
  for (const chat_id of owners) {
    try {
      await c.api.sendMessage({ chat_id, text, parse_mode: 'HTML', reply_markup: keyboard(alertButtons(c.bot, lang, id).slice(0, 1)) });
    } catch (err) {
      log('warn', 'fla escalation failed', { chatId: chat_id, error: String(err) });
    }
  }
  return true;
}

export interface Summary {
  blocked: number;
  allowed: number;
  noise: number;
  trusted: number;
  sensors: number;
  open: number;
  topSources: { src: string; hits: number }[];
  topPorts: { dport: number; hits: number }[];
}

export async function summary(db: D1Database, since: number): Promise<Summary> {
  const [totals, noise, open, src, ports] = await db.batch([
    db.prepare("SELECT COALESCE(SUM(CASE WHEN action = 'block' THEN hits END), 0) AS blocked, COALESCE(SUM(CASE WHEN action = 'allow' THEN hits END), 0) AS allowed, COUNT(DISTINCT sensor) AS sensors FROM fla_stats WHERE hour >= ?").bind(since),
    db.prepare('SELECT COALESCE(SUM(noise), 0) AS noise, COALESCE(SUM(trusted), 0) AS trusted FROM fla_noise WHERE hour >= ?').bind(since),
    db.prepare("SELECT COUNT(*) AS open FROM fla_incidents WHERE status IN ('open', 'escalated')"),
    db.prepare("SELECT src, SUM(hits) AS hits FROM fla_stats WHERE hour >= ? AND action = 'block' GROUP BY src ORDER BY hits DESC LIMIT 5").bind(since),
    db.prepare("SELECT dport, SUM(hits) AS hits FROM fla_stats WHERE hour >= ? AND action = 'block' GROUP BY dport ORDER BY hits DESC LIMIT 5").bind(since),
  ]);
  const first = <T>(r: D1Result | undefined) => (r?.results?.[0] ?? {}) as Partial<T>;
  const a = first<{ blocked: number; allowed: number; sensors: number }>(totals);
  const n = first<{ noise: number; trusted: number }>(noise);
  return {
    blocked: Number(a.blocked ?? 0), allowed: Number(a.allowed ?? 0), sensors: Number(a.sensors ?? 0),
    noise: Number(n.noise ?? 0), trusted: Number(n.trusted ?? 0),
    open: Number(first<{ open: number }>(open).open ?? 0),
    topSources: (src?.results ?? []) as Summary['topSources'],
    topPorts: (ports?.results ?? []) as Summary['topPorts'],
  };
}

export function summaryText(bot: Bot, lang: string, s: Summary): string {
  if (!s.blocked && !s.allowed && !s.noise && !s.trusted) return t(bot, lang, 'fla_status_empty');
  const lines = [t(bot, lang, 'fla_status', { ...s })];
  if (s.topSources.length) {
    lines.push(t(bot, lang, 'fla_top_src'), ...s.topSources.map((r) => `• <code>${escapeHtml(r.src)}</code> — ${Number(r.hits)}`));
  }
  if (s.topPorts.length) {
    lines.push(t(bot, lang, 'fla_top_port'), ...s.topPorts.map((r) => `• ${Number(r.dport) || 'icmp'} — ${Number(r.hits)}`));
  }
  return lines.join('\n');
}

/** Daily digest: one batch of subscribed chats per run, cursor for the rest (same pattern as alerts). */
export async function sendDigest(input: { cursor?: number } | undefined, c: TaskContext): Promise<void> {
  const cursor = input?.cursor ?? Number.MIN_SAFE_INTEGER;
  const s = await summary(c.env.DB, Math.floor(Date.now() / 1000) - 86_400);
  const { results } = await c.env.DB
    .prepare('SELECT chat_id, lang FROM fla_chats WHERE chat_id > ? ORDER BY chat_id LIMIT ?')
    .bind(cursor, ALERT_BATCH)
    .all<{ chat_id: number; lang: string }>();
  let last = cursor;
  for (const row of results) {
    try {
      await c.api.sendMessage({ chat_id: row.chat_id, text: `${t(c.bot, row.lang, 'fla_digest_title')}\n\n${summaryText(c.bot, row.lang, s)}`, parse_mode: 'HTML' });
    } catch (err) {
      if (err instanceof TelegramError && err.retryAfter) {
        await c.enqueue('digest', { cursor: last }, { delay: err.retryAfter });
        return;
      }
      log('warn', 'fla digest failed', { chatId: row.chat_id, error: String(err) });
    }
    last = row.chat_id;
  }
  if (results.length === ALERT_BATCH) await c.enqueue('digest', { cursor: last }, { delay: 1 });
}
