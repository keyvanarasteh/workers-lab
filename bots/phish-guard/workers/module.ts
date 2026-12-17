/**
 * Phish Guard (WRK-07): a phishing-link checker, a k-anonymity password-breach check and a phishing-awareness
 * trainer, in chat and in a Mini App.
 *
 * - Links are analyzed, never opened: no fetch of a user's URL, no redirect followed (phish.ts).
 * - Breach checks send only the first 5 hex characters of a SHA-1 out. The Mini App hashes on the device, so
 *   in the Mini App this Worker never even sees the full hash; in chat a plain-text password is refused.
 * - Admin block/allow lists and a daily OpenPhish snapshot live in D1; users report hosts, admins decide with
 *   inline buttons; the daily cron refreshes the feed and sends opt-in tips through the queue.
 */
import {
  defineEndpoint, defineModule, escapeHtml, HttpError, isGlobalAdmin, list, log, nowSec, rateLimit,
  type AppContext, type BotContext, type CommandHandler, type EndpointContext, type Env, type ParsedCommand, type TaskContext,
} from '@workers-lab/engine';
import { en, tr } from './locales';
import {
  analyze, hostCandidates, isPrefix, matchRange, parseHost, parseLink, parseSha1, QUIZ, rangeUrl, reasonText, TIPS,
  type Analysis, type Lang, type ListHit,
} from './phish';

const MODULE = 'phish-guard';
export const FEED_URL = 'https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt';
const FEED_META = 'pg:feed:meta';
const FEED_MAX_HOSTS = 3000;
const FEED_KEEP_SEC = 7 * 86_400;
const KEEP_SEC = 30 * 86_400;
const DAILY = '0 6 * * *';
const TIP_BATCH = 50;

const LIMITS = {
  check: [10, 600],
  report: [5, 3600],
  breach: [10, 600],
  quiz: [30, 600],
} as const;

const langOf = (c: { locale?: string }): Lang => (c.locale === 'en' ? 'en' : 'tr');
const args = (cmd: ParsedCommand) => cmd.args.trim().split(/\s+/).filter(Boolean);
const newId = (bytes = 6) => [...crypto.getRandomValues(new Uint8Array(bytes))].map((b) => b.toString(16).padStart(2, '0')).join('');

/** Turns the plain Errors of phish.ts into messages the user sees. */
function userError(e: unknown): never {
  if (e instanceof Error && !(e instanceof HttpError)) throw new HttpError(400, e.message);
  throw e;
}

async function limited(db: D1Database, kind: keyof typeof LIMITS, userId: number): Promise<boolean> {
  const [n, sec] = LIMITS[kind];
  return !(await rateLimit(db, `pg:${kind}:${userId}`, n, sec));
}

// ── lists and checks ────────────────────────────────────────────────────────────────────────────────────────

/** What the block list, the allow list and the feed say about a host or any parent domain of it. */
export async function listHit(db: D1Database, host: string): Promise<ListHit> {
  const hosts = hostCandidates(host);
  const marks = hosts.map(() => '?').join(',');
  const { results } = await db.prepare(`SELECT kind FROM pg_lists WHERE host IN (${marks})`).bind(...hosts).all<{ kind: string }>();
  const feed = await db.prepare(`SELECT 1 AS hit FROM pg_feed WHERE host IN (${marks}) LIMIT 1`).bind(...hosts).first();
  return { blocked: results.some((r) => r.kind === 'block'), allowed: results.some((r) => r.kind === 'allow'), feed: !!feed };
}

/** Analyzes a link and records only host, verdict and score. Throws Error on a bad link. */
export async function checkLink(db: D1Database, userId: number, raw: string): Promise<{ a: Analysis; id: number }> {
  const host = parseLink(raw).hostname.toLowerCase();
  const a = analyze(raw, await listHit(db, host));
  const row = await db.prepare('INSERT INTO pg_checks (user_id, host, verdict, score, at) VALUES (?, ?, ?, ?, ?) RETURNING id')
    .bind(userId, a.host, a.verdict, a.score, nowSec()).first<{ id: number }>();
  return { a, id: row?.id ?? 0 };
}

export function renderCheck(t: AppContext['t'], lang: Lang, a: Analysis): string {
  const reasons = a.reasons.length
    ? a.reasons.map((r) => `• ${escapeHtml(reasonText(r, lang, a.brand))}`).join('\n')
    : t('pg_no_reasons');
  return t('pg_check_body', {
    head: t(`pg_verdict_${a.verdict}`, { score: a.score }),
    domain: escapeHtml(a.domain),
    host: escapeHtml(a.host),
    reasons,
  });
}

const check: CommandHandler = async (c, cmd) => {
  const uid = c.userId ?? 0;
  if (!cmd.args.trim()) return c.reply(c.t('pg_usage_check'));
  if (await limited(c.env.DB, 'check', uid)) return c.reply(c.t('pg_rate_limited'));
  let res: { a: Analysis; id: number };
  try {
    res = await checkLink(c.env.DB, uid, cmd.args);
  } catch (e) {
    return c.reply(escapeHtml(e instanceof Error ? e.message : String(e)));
  }
  const text = renderCheck(c.t.bind(c), langOf(c), res.a);
  const rows = res.a.reasons.includes('blocked') ? [] : [[{ text: c.t('pg_btn_report'), data: `pg:r:${res.id}` }]];
  return c.replyWithKeyboard(text, rows, { link_preview_options: { is_disabled: true } });
};

// ── reports: user reports, admin decides ────────────────────────────────────────────────────────────────────

/** Files a report for a host, unless it is already blocked or has an open report; admins hear about it. */
export async function fileReport(env: Env, enqueue: BotContext['enqueue'], userId: number, host: string): Promise<'sent' | 'dup'> {
  const db = env.DB;
  const listed = await db.prepare("SELECT 1 FROM pg_lists WHERE host = ? AND kind = 'block'").bind(host).first();
  const open = await db.prepare("SELECT 1 FROM pg_reports WHERE host = ? AND status = 'open'").bind(host).first();
  if (listed || open) return 'dup';
  const id = newId();
  await db.prepare('INSERT INTO pg_reports (id, host, reporter, status, at) VALUES (?, ?, ?, ?, ?)').bind(id, host, userId, 'open', nowSec()).run();
  await enqueue('pgReport', { id, host, by: userId });
  return 'sent';
}

async function reportAs(c: AppContext, host: string) {
  if (await limited(c.env.DB, 'report', c.userId ?? 0)) return c.reply(c.t('pg_rate_limited'));
  const r = await fileReport(c.env, c.core.enqueue, c.userId ?? 0, host);
  return c.reply(r === 'sent' ? c.t('pg_report_sent', { host: escapeHtml(host) }) : c.t('pg_report_dup'));
}

const report: CommandHandler = async (c, cmd) => {
  let host: string;
  try {
    host = parseLink(cmd.args).hostname.toLowerCase();
  } catch {
    return c.reply(c.t('pg_usage_check'));
  }
  return reportAs(c, host);
};

/** Queue task: every admin gets the report with Block / Ignore buttons. */
export async function sendReport(input: unknown, c: TaskContext): Promise<void> {
  const { id, host, by } = (input ?? {}) as { id?: string; host?: string; by?: number };
  if (!id || !host) return;
  const t = (k: string, v: Record<string, string | number>) => c.bot.locales.t('tr', k, v);
  for (const chat of list(c.env.ADMIN_CHAT_IDS)) {
    await c.api.sendMessage({
      chat_id: Number(chat),
      parse_mode: 'HTML',
      text: t('pg_report_admin', { host: escapeHtml(host), by: Number(by) || 0 }),
      reply_markup: { inline_keyboard: [[
        { text: t('pg_btn_block', {}), callback_data: `pg:b:${id}` },
        { text: t('pg_btn_ignore', {}), callback_data: `pg:i:${id}` },
      ]] },
    }).catch((e: unknown) => log('warn', 'phish-guard report alert failed', { error: String(e) }));
  }
}

/** Admin decision on a report. Non-admins are refused; a decided report cannot be decided again. */
export async function decideReport(c: AppContext, id: string, block: boolean) {
  if (!isGlobalAdmin(c)) return c.answer(c.t('admins_only'), { show_alert: true });
  const db = c.env.DB;
  const actor = c.userId ?? 0;
  const done = await db.prepare("UPDATE pg_reports SET status = ?, decided_by = ? WHERE id = ? AND status = 'open' RETURNING host")
    .bind(block ? 'blocked' : 'ignored', actor, id).first<{ host: string }>();
  if (!done) return c.answer(c.t('pg_report_gone'), { show_alert: true });
  if (block) await upsertList(db, done.host, 'block', 'user report', actor);
  await c.answer();
  return c.edit(c.t(block ? 'pg_report_blocked' : 'pg_report_ignored', { host: escapeHtml(done.host), by: actor }));
}

async function upsertList(db: D1Database, host: string, kind: 'block' | 'allow', note: string | null, by: number) {
  await db.prepare('INSERT INTO pg_lists (host, kind, note, added_by, added_at) VALUES (?, ?, ?, ?, ?) ON CONFLICT(host) DO UPDATE SET kind = excluded.kind, note = excluded.note, added_by = excluded.added_by, added_at = excluded.added_at')
    .bind(host, kind, note, by, nowSec()).run();
}

/** Admins only; anyone else gets the engine's refusal. */
const adminCmd = (fn: CommandHandler): CommandHandler => async (c, cmd) => (isGlobalAdmin(c) ? fn(c, cmd) : c.reply(c.t('admins_only')));

const listCmd = (name: string, kind: 'block' | 'allow') => adminCmd(async (c, cmd) => {
  const [raw, ...note] = args(cmd);
  let host: string;
  try {
    host = parseHost(raw ?? '');
  } catch {
    return c.reply(c.t('pg_usage_host', { cmd: name }));
  }
  await upsertList(c.env.DB, host, kind, note.join(' ').slice(0, 200) || null, c.userId ?? 0);
  return c.reply(c.t('pg_listed', { icon: kind === 'block' ? '⛔' : '✅', host: escapeHtml(host), kind }));
});

const unlist = adminCmd(async (c, cmd) => {
  let host: string;
  try {
    host = parseHost(args(cmd)[0] ?? '');
  } catch {
    return c.reply(c.t('pg_usage_host', { cmd: 'unblock' }));
  }
  await c.env.DB.prepare('DELETE FROM pg_lists WHERE host = ?').bind(host).run();
  return c.reply(c.t('pg_unlisted', { host: escapeHtml(host) }));
});

// ── breach check (k-anonymity) ──────────────────────────────────────────────────────────────────────────────

/** GET the range for a 5-character prefix. Fixed host, no user URL; cached at the edge for a day. */
export async function fetchRange(prefix: string): Promise<string> {
  if (!isPrefix(prefix)) throw new HttpError(400, 'bad prefix');
  const res = await fetch(rangeUrl(prefix), {
    headers: { 'Add-Padding': 'true', 'user-agent': 'workers-lab-phish-guard' },
    signal: AbortSignal.timeout(8000),
    cf: { cacheTtl: 86_400, cacheEverything: true },
  } as RequestInit);
  if (!res.ok) throw new Error(`range ${res.status}`);
  return (await res.text()).slice(0, 300_000);
}

const miniAppUrl = (env: Env) => `${env.PUBLIC_URL.replace(/\/$/, '')}/tg/app/`;

const breach: CommandHandler = (c) =>
  c.isPrivate
    ? c.replyWithKeyboard(c.t('pg_breach_intro'), [[{ text: c.t('pg_btn_miniapp'), web_app: { url: miniAppUrl(c.env) } }]])
    : c.reply(c.t('pg_breach_intro'));

const breachSha1: CommandHandler = async (c, cmd) => {
  // whatever was sent, it should not stay in the chat history
  if (c.chatId && c.messageId) await c.api.call('deleteMessage', { chat_id: c.chatId, message_id: c.messageId }).catch(() => null);
  const sha1 = parseSha1(cmd.args);
  if (!sha1) return c.reply(c.t('pg_breach_not_hash'));
  if (await limited(c.env.DB, 'breach', c.userId ?? 0)) return c.reply(c.t('pg_rate_limited'));
  let body: string;
  try {
    body = await fetchRange(sha1.slice(0, 5));
  } catch (e) {
    log('warn', 'phish-guard range failed', { error: String(e) });
    return c.reply(c.t('pg_breach_down'));
  }
  const count = matchRange(body, sha1);
  const head = count ? c.t('pg_breach_found', { count: count.toLocaleString('tr-TR') }) : c.t('pg_breach_clean');
  return c.reply(head + c.t('pg_breach_note', { prefix: sha1.slice(0, 5) }));
};

// ── awareness quiz and tips ─────────────────────────────────────────────────────────────────────────────────

export const randomIndex = (n: number) => crypto.getRandomValues(new Uint32Array(1))[0]! % n;

/** Records one answer and returns the new score. */
export async function answerQuiz(db: D1Database, userId: number, idx: number, saidPhish: boolean) {
  const s = QUIZ[idx];
  if (!s) throw new HttpError(400, 'bad question');
  const right = s.phish === saidPhish;
  const row = await db.prepare(
    'INSERT INTO pg_quiz (user_id, correct, total, updated_at) VALUES (?, ?, 1, ?) ON CONFLICT(user_id) DO UPDATE SET correct = correct + excluded.correct, total = total + 1, updated_at = excluded.updated_at RETURNING correct, total',
  ).bind(userId, right ? 1 : 0, nowSec()).first<{ correct: number; total: number }>();
  return { right, scenario: s, correct: row?.correct ?? 0, total: row?.total ?? 0 };
}

const quiz: CommandHandler = async (c) => {
  if (await limited(c.env.DB, 'quiz', c.userId ?? 0)) return c.reply(c.t('pg_rate_limited'));
  const i = randomIndex(QUIZ.length);
  return c.replyWithKeyboard(c.t('pg_quiz_q', { n: i + 1, total: QUIZ.length, text: escapeHtml(QUIZ[i]!.text[langOf(c)]) }), [[
    { text: c.t('pg_btn_phish'), data: `pg:q:${i}:p` },
    { text: c.t('pg_btn_legit'), data: `pg:q:${i}:l` },
  ]]);
};

const tips: CommandHandler = async (c, cmd) => {
  const [mode] = args(cmd);
  const chat = c.chatId ?? c.userId ?? 0;
  if (mode === 'on') {
    await c.env.DB.prepare('INSERT INTO pg_subs (chat_id, user_id, lang, created_at) VALUES (?, ?, ?, ?) ON CONFLICT(chat_id) DO UPDATE SET lang = excluded.lang')
      .bind(chat, c.userId ?? 0, langOf(c), nowSec()).run();
    return c.reply(c.t('pg_tips_on'));
  }
  if (mode === 'off') {
    await c.env.DB.prepare('DELETE FROM pg_subs WHERE chat_id = ?').bind(chat).run();
    return c.reply(c.t('pg_tips_off'));
  }
  return c.reply(c.t('pg_tips_usage'));
};

export const tipOfDay = (day = Math.floor(nowSec() / 86_400)) => TIPS[day % TIPS.length]!;

/** Queue task: today's tip to one page of subscribers, then queues the next page. */
export async function sendTips(input: unknown, c: TaskContext): Promise<void> {
  const after = Number((input as { after?: number })?.after ?? 0) || 0;
  const { results } = await c.env.DB.prepare('SELECT chat_id, lang FROM pg_subs WHERE chat_id > ? ORDER BY chat_id LIMIT ?')
    .bind(after, TIP_BATCH).all<{ chat_id: number; lang: string }>();
  const tip = tipOfDay();
  for (const s of results) {
    const lang: Lang = s.lang === 'en' ? 'en' : 'tr';
    await c.api.sendMessage({ chat_id: s.chat_id, parse_mode: 'HTML', text: c.bot.locales.t(lang, 'pg_tip', { tip: escapeHtml(tip[lang]) }) })
      .catch((e: unknown) => log('warn', 'phish-guard tip failed', { error: String(e) }));
  }
  if (results.length === TIP_BATCH) await c.enqueue('pgTips', { after: results.at(-1)!.chat_id });
}

// ── public phishing feed ────────────────────────────────────────────────────────────────────────────────────

/** Host names out of a feed body (one URL per line), deduplicated and capped. */
export function feedHosts(body: string): string[] {
  const out = new Set<string>();
  for (const line of body.split('\n')) {
    if (out.size >= FEED_MAX_HOSTS) break;
    try {
      const u = new URL(line.trim());
      if (u.protocol === 'http:' || u.protocol === 'https:') out.add(u.hostname.toLowerCase());
    } catch {
      // not a URL: skip
    }
  }
  return [...out];
}

/** Queue task: refreshes the D1 snapshot of the feed (fixed URL, daily, 10 s timeout); one KV write for the meta. */
export async function refreshFeed(_input: unknown, c: TaskContext): Promise<void> {
  const res = await fetch(FEED_URL, { headers: { 'user-agent': 'workers-lab-phish-guard' }, signal: AbortSignal.timeout(10_000) });
  if (!res.ok) {
    log('warn', 'phish-guard feed failed', { status: res.status });
    return;
  }
  const hosts = feedHosts((await res.text()).slice(0, 2_000_000));
  const now = nowSec();
  const db = c.env.DB;
  for (let i = 0; i < hosts.length; i += 100) {
    await db.batch(hosts.slice(i, i + 100).map((h) =>
      db.prepare('INSERT INTO pg_feed (host, seen_at) VALUES (?, ?) ON CONFLICT(host) DO UPDATE SET seen_at = excluded.seen_at').bind(h, now)));
  }
  await db.prepare('DELETE FROM pg_feed WHERE seen_at < ?').bind(now - FEED_KEEP_SEC).run();
  try {
    await c.env.CACHE.put(FEED_META, JSON.stringify({ count: hosts.length, at: now }));
  } catch (e) {
    log('warn', 'phish-guard feed meta write refused', { error: String(e) }); // KV: 1,000 writes a day
  }
}

const stats = adminCmd(async (c) => {
  const db = c.env.DB;
  const since = nowSec() - 7 * 86_400;
  const { results } = await db.prepare('SELECT verdict, count(*) AS n FROM pg_checks WHERE at >= ? GROUP BY verdict').bind(since).all<{ verdict: string; n: number }>();
  const by = Object.fromEntries(results.map((r) => [r.verdict, r.n]));
  const one = async (sql: string) => (await db.prepare(sql).first<{ n: number }>())?.n ?? 0;
  const meta = await c.env.CACHE.get(FEED_META, 'json').catch(() => null) as { at?: number } | null;
  return c.reply(c.t('pg_stats', {
    checks: (by.danger ?? 0) + (by.suspicious ?? 0) + (by.clean ?? 0),
    danger: by.danger ?? 0, suspicious: by.suspicious ?? 0, clean: by.clean ?? 0,
    reports: await one("SELECT count(*) AS n FROM pg_reports WHERE status = 'open'"),
    blocked: await one("SELECT count(*) AS n FROM pg_lists WHERE kind = 'block'"),
    allowed: await one("SELECT count(*) AS n FROM pg_lists WHERE kind = 'allow'"),
    feed: await one('SELECT count(*) AS n FROM pg_feed'),
    feedAt: meta?.at ? new Date(meta.at * 1000).toISOString().slice(0, 16).replace('T', ' ') : '—',
  }));
});

const feedRefresh = adminCmd(async (c) => {
  await c.core.enqueue('pgFeed', {});
  return c.reply(c.t('pg_feed_queued'));
});

// ── Mini App endpoints (init data proves the user) ──────────────────────────────────────────────────────────

const inputLang = (input: Record<string, unknown>): Lang => (input.lang === 'en' ? 'en' : 'tr');

export const checkEndpoint = defineEndpoint('check', async (input: Record<string, unknown>, c: EndpointContext) => {
  if (await limited(c.env.DB, 'check', c.user.id)) throw new HttpError(429, 'Too many requests');
  const lang = inputLang(input);
  const { a } = await checkLink(c.env.DB, c.user.id, String(input.url ?? '')).catch(userError);
  return { verdict: a.verdict, score: a.score, host: a.host, domain: a.domain, reasons: a.reasons.map((r) => reasonText(r, lang, a.brand)) };
});

/** Proxies one range. The full hash never reaches this Worker: the Mini App sends 5 characters only. */
export const rangeEndpoint = defineEndpoint('range', async (input: Record<string, unknown>, c: EndpointContext) => {
  const prefix = String(input.prefix ?? '').toUpperCase();
  if (!isPrefix(prefix)) throw new HttpError(400, 'Send a 5-character SHA-1 prefix');
  if (await limited(c.env.DB, 'breach', c.user.id)) throw new HttpError(429, 'Too many requests');
  try {
    return { prefix, body: await fetchRange(prefix) };
  } catch {
    throw new HttpError(502, 'Breach service unreachable');
  }
});

export const quizEndpoint = defineEndpoint('quiz', async (input: Record<string, unknown>, _c: EndpointContext) => {
  const i = randomIndex(QUIZ.length);
  return { id: i, total: QUIZ.length, text: QUIZ[i]!.text[inputLang(input)] };
});

export const quizAnswerEndpoint = defineEndpoint('quiz_answer', async (input: Record<string, unknown>, c: EndpointContext) => {
  if (await limited(c.env.DB, 'quiz', c.user.id)) throw new HttpError(429, 'Too many requests');
  const r = await answerQuiz(c.env.DB, c.user.id, Number(input.id), input.phish === true);
  return { right: r.right, why: r.scenario.why[inputLang(input)], correct: r.correct, total: r.total };
});

// ── module ──────────────────────────────────────────────────────────────────────────────────────────────────

const cmd = (command: string, trText: string, enText: string, admin = false) => ({ command, description: { tr: trText, en: enText }, ...(admin ? { admin } : {}) });

export default defineModule({
  name: MODULE,
  commands: [
    cmd('check', 'Linki aç(ma)dan oltalama kontrolü', 'Check a link without opening it'),
    cmd('report', 'Bir linki oltalama olarak bildir', 'Report a link as phishing'),
    cmd('breach', 'Şifrem sızdı mı? (k-anonimlik)', 'Was my password leaked? (k-anonymity)'),
    cmd('breach_sha1', 'SHA-1 özetiyle sızıntı kontrolü', 'Breach check by SHA-1 hash'),
    cmd('quiz', 'Oltalama farkındalık testi', 'Phishing awareness quiz'),
    cmd('tips', 'Günlük güvenlik ipucu (on/off)', 'Daily security tip (on/off)'),
    cmd('block', 'Alan adını kara listeye al', 'Block a domain', true),
    cmd('allow', 'Alan adını güvenli listeye al', 'Allow-list a domain', true),
    cmd('unblock', 'Alan adını listelerden çıkar', 'Remove a domain from the lists', true),
    cmd('stats', 'İstatistikler', 'Statistics', true),
    cmd('feed_refresh', 'Oltalama akışını şimdi güncelle', 'Refresh the phishing feed now', true),
  ],
  locales: { tr, en },
  register(r) {
    r.onCommand('check', check)
      .onCommand('report', report)
      .onCommand('breach', breach)
      .onCommand('breach_sha1', breachSha1)
      .onCommand('quiz', quiz)
      .onCommand('tips', tips)
      .onCommand('block', listCmd('block', 'block'))
      .onCommand('allow', listCmd('allow', 'allow'))
      .onCommand('unblock', unlist)
      .onCommand('stats', stats)
      .onCommand('feed_refresh', feedRefresh);

    r.onCallbackPrefix('pg:r:', async (c, { rest }) => {
      const row = await c.env.DB.prepare('SELECT host FROM pg_checks WHERE id = ? AND user_id = ?').bind(Number(rest), c.userId ?? 0).first<{ host: string }>();
      await c.answer();
      if (!row) return c.reply(c.t('pg_report_gone'));
      return reportAs(c, row.host);
    });
    r.onCallbackPrefix('pg:b:', (c, { rest }) => decideReport(c, rest, true));
    r.onCallbackPrefix('pg:i:', (c, { rest }) => decideReport(c, rest, false));
    r.onCallbackPrefix('pg:q:', async (c, { rest }) => {
      const [idx, said] = rest.split(':');
      if (await limited(c.env.DB, 'quiz', c.userId ?? 0)) return c.answer(c.t('pg_rate_limited'), { show_alert: true });
      const res = await answerQuiz(c.env.DB, c.userId ?? 0, Number(idx), said === 'p');
      await c.answer();
      return c.edit(c.t('pg_quiz_result', {
        mark: c.t(res.right ? 'pg_quiz_right' : 'pg_quiz_wrong'), why: escapeHtml(res.scenario.why[langOf(c)]), correct: res.correct, total: res.total,
      }));
    });
  },
  tasks: { pgReport: sendReport, pgTips: sendTips, pgFeed: refreshFeed },
  schedules: {
    [DAILY]: async (c: BotContext) => {
      await c.enqueue('pgFeed', {});
      await c.enqueue('pgTips', { after: 0 });
    },
  },
  endpoints: { check: checkEndpoint, range: rangeEndpoint, quiz: quizEndpoint, quiz_answer: quizAnswerEndpoint },
  privacy: {
    tr: 'phish-guard kontrol ettiğin linkin yalnızca alan adını, kararını ve puanını (30 gün), bildirdiğin alan adlarını, quiz skorunu ve ipucu aboneliğini saklar. Tam link, şifre veya şifre özeti asla saklanmaz; sızıntı kontrolünde dışarı yalnızca SHA-1 özetinin ilk 5 karakteri gider.',
    en: 'phish-guard stores only the host, verdict and score of links you check (30 days), hosts you report, your quiz score and tip subscription. No full link, password or password hash is ever stored; a breach check sends only the first 5 characters of a SHA-1 hash out.',
  },
  async forget(db, userId) {
    await db.batch([
      db.prepare('DELETE FROM pg_checks WHERE user_id = ?').bind(userId),
      db.prepare('DELETE FROM pg_reports WHERE reporter = ?').bind(userId),
      db.prepare('DELETE FROM pg_quiz WHERE user_id = ?').bind(userId),
      db.prepare('DELETE FROM pg_subs WHERE user_id = ?').bind(userId),
    ]);
  },
  async cleanup(c: BotContext) {
    const before = nowSec() - KEEP_SEC;
    const res = await c.env.DB.batch([
      c.env.DB.prepare('DELETE FROM pg_checks WHERE at < ?').bind(before),
      c.env.DB.prepare("DELETE FROM pg_reports WHERE at < ? AND status != 'open'").bind(before),
    ]);
    return { checks: res[0]!.meta.changes, reports: res[1]!.meta.changes };
  },
});
