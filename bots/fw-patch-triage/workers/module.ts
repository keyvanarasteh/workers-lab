import {
  adminOnly, defineEndpoint, defineModule, escapeHtml, guarded, isChatAdmin, log, nowSec, ownerOnly, rateLimit, TelegramError, UserError,
  type BotContext, type Btn, type EndpointContext, type TaskContext,
} from '@workers-lab/engine';
import { en, tr } from './locales';
import {
  ASSET_ID_RE, CVE_RE, daysUntil, fetchCvss, fetchKev, matches, newAssetId, parseAssetArgs, parseStatusCallback,
  parseThreshold, passesThreshold, STATUS_ICON, VENDORS, type Advisory, type Status,
} from './triage';

const LATEST_KEY = 'fwp:latest';
const MAX_ASSETS = 50;
const DEFAULT_MIN_CVSS = 7.0;
/** One alert run sends at most this many messages (free plan: 50 subrequests per invocation). */
const ALERT_BATCH = 20;
/** NVD allows 5 requests per 30 s without a key: space the enrich tasks out. */
const NVD_SPACING_SEC = 7;
const RETAIN_SEC = 180 * 86_400;

interface AdvisoryRow {
  cve_id: string; vendor: string; product: string; title: string; cvss: number | null;
  ransomware: number; added: string; due_date: string;
}
interface AssetRow { id: string; chat_id: number; vendor: string; product: string; version: string; label: string }
interface FindingView {
  id: string; chat_id: number; status: Status; cve_id: string; title: string; cvss: number | null; due_date: string;
  ransomware: number; product: string; version: string; label: string; min_cvss: number | null;
}

const assetName = (a: Pick<AssetRow, 'product' | 'version' | 'label'>) =>
  escapeHtml([a.product, a.version, a.label && `(${a.label})`].filter(Boolean).join(' '));

const score = (cvss: number | null) => (cvss === null ? 'KEV' : `CVSS ${cvss.toFixed(1)}`);

function dueText(dueDate: string): string {
  const d = daysUntil(dueDate);
  if (d === null) return '';
  return d < 0 ? ` · ⏰ ${-d}d overdue` : ` · due in ${d}d`;
}

export function advisoryText(a: AdvisoryRow): string {
  return (
    `<b>${escapeHtml(a.cve_id)}</b> · ${escapeHtml(a.product)} (${score(a.cvss)})` +
    `${a.ransomware ? ' · 💀 ransomware' : ''}\n${escapeHtml(a.title)}` +
    `${a.due_date ? `\nCISA due date: ${escapeHtml(a.due_date)}` : ''}\n` +
    `<a href="https://nvd.nist.gov/vuln/detail/${encodeURIComponent(a.cve_id)}">NVD</a>`
  );
}

export function findingLine(f: FindingView): string {
  return `${STATUS_ICON[f.status]} <b>${escapeHtml(f.cve_id)}</b> · ${assetName(f)} · ${score(f.cvss)}${dueText(f.due_date)}` +
    `${f.ransomware ? ' 💀' : ''}\n   ${escapeHtml(f.title)}`;
}

/** Three triage buttons for one finding; callback data stays under 64 bytes (`fws:p:<10>:<CVE-…>`). */
export function triageButtons(findingId: string): Btn[] {
  return [
    { text: '👀 Ack', data: `fws:a:${findingId}` },
    { text: '✅ Patched', data: `fws:p:${findingId}` },
    { text: '🚫 N/A', data: `fws:n:${findingId}` },
  ];
}

const FINDING_VIEW_SQL =
  'SELECT f.id, f.chat_id, f.status, f.cve_id, v.title, v.cvss, v.due_date, v.ransomware, ' +
  'a.product, a.version, a.label, s.min_cvss ' +
  'FROM fwp_findings f JOIN fwp_assets a ON a.id = f.asset_id JOIN fwp_advisories v ON v.cve_id = f.cve_id ' +
  'LEFT JOIN fwp_settings s ON s.chat_id = f.chat_id ';

async function audit(db: D1Database, chatId: number, actor: number | null, action: string, target: string) {
  await db.prepare('INSERT INTO fwp_events (chat_id, actor, action, target, at) VALUES (?, ?, ?, ?, ?)')
    .bind(chatId, actor, action, target.slice(0, 80), nowSec()).run();
}

/** KV allows 1,000 writes a day per account: one snapshot per poll, and a refused write is only logged. */
async function writeSnapshot(cache: KVNamespace | undefined, items: Advisory[]) {
  if (!cache) return;
  try {
    await cache.put(LATEST_KEY, JSON.stringify(items.slice(0, 15)), { expirationTtl: 3 * 86_400 });
  } catch (e) {
    log('warn', 'fw-patch-triage snapshot write failed', { error: String(e) });
  }
}

async function readSnapshot(c: { env: { CACHE?: KVNamespace; DB: D1Database } }): Promise<AdvisoryRow[]> {
  try {
    const raw = await c.env.CACHE?.get(LATEST_KEY);
    if (raw) {
      const list = JSON.parse(raw) as Advisory[];
      if (Array.isArray(list) && list.length) {
        // the snapshot has no scores: read them from D1 in one query
        const { results } = await c.env.DB.prepare(
          `SELECT * FROM fwp_advisories WHERE cve_id IN (${list.map(() => '?').join(',')})`,
        ).bind(...list.map((a) => a.cveId)).all<AdvisoryRow>();
        const byId = new Map(results.map((r) => [r.cve_id, r]));
        return list.map((a) => byId.get(a.cveId)).filter((r): r is AdvisoryRow => !!r);
      }
    }
  } catch (e) {
    log('warn', 'fw-patch-triage snapshot read failed', { error: String(e) });
  }
  const { results } = await c.env.DB.prepare('SELECT * FROM fwp_advisories ORDER BY added DESC, cve_id DESC LIMIT 15')
    .all<AdvisoryRow>();
  return results;
}

/**
 * Cron, every 12 hours: read KEV once, store firewall entries that are new, queue one `triage` task each.
 * The first run fills the table without alerting (nobody wants the whole backlog as alerts).
 */
export async function pollKev(c: BotContext): Promise<void> {
  const items = await fetchKev();
  if (!items.length) return;
  await writeSnapshot(c.env.CACHE, items);

  const ids = items.map((i) => i.cveId);
  const known = await c.env.DB.prepare(`SELECT cve_id FROM fwp_advisories WHERE cve_id IN (${ids.map(() => '?').join(',')})`)
    .bind(...ids).all<{ cve_id: string }>();
  const seen = new Set(known.results.map((r) => r.cve_id));
  const fresh = items.filter((i) => !seen.has(i.cveId));
  if (!fresh.length) return;

  const firstRun = !(await c.env.DB.prepare('SELECT 1 AS x FROM fwp_advisories LIMIT 1').first());
  const now = nowSec();
  await c.env.DB.batch(fresh.map((a) => c.env.DB.prepare(
    'INSERT OR IGNORE INTO fwp_advisories (cve_id, vendor, product, title, cvss, ransomware, added, due_date, created_at) ' +
    'VALUES (?, ?, ?, ?, NULL, ?, ?, ?, ?)',
  ).bind(a.cveId, a.vendor, a.product, a.title, a.ransomware ? 1 : 0, a.added, a.dueDate, now)));

  for (const [i, a] of fresh.entries()) {
    await c.enqueue('triage', { cveId: a.cveId, alert: !firstRun }, { delay: i * NVD_SPACING_SEC });
  }
}

/** Queue task: score one advisory from NVD, open findings on every matching asset, then queue alerts. */
export async function triage(input: unknown, c: TaskContext): Promise<void> {
  const { cveId, alert } = (input ?? {}) as { cveId?: string; alert?: boolean };
  if (typeof cveId !== 'string' || !CVE_RE.test(cveId)) return;
  const adv = await c.env.DB.prepare('SELECT * FROM fwp_advisories WHERE cve_id = ?').bind(cveId).first<AdvisoryRow>();
  if (!adv) return;

  if (adv.cvss === null) {
    const cvss = await fetchCvss(cveId);
    if (cvss !== null) await c.env.DB.prepare('UPDATE fwp_advisories SET cvss = ? WHERE cve_id = ?').bind(cvss, cveId).run();
  }

  const { results: assets } = await c.env.DB.prepare('SELECT * FROM fwp_assets WHERE vendor = ?').bind(adv.vendor).all<AssetRow>();
  const hits = assets.filter((a) => matches(a, adv));
  if (!hits.length) return;
  const now = nowSec();
  await c.env.DB.batch(hits.map((a) => c.env.DB.prepare(
    'INSERT OR IGNORE INTO fwp_findings (id, chat_id, asset_id, cve_id, status, alerted, updated_at) VALUES (?, ?, ?, ?, \'open\', ?, ?)',
  ).bind(`${a.id}:${cveId}`, a.chat_id, a.id, cveId, alert ? 0 : 1, now)));
  if (alert) await c.enqueue('alert', {});
}

/**
 * Queue task: send findings not yet alerted, at most ALERT_BATCH messages, then queue itself again.
 * A finding below the chat's CVSS threshold is marked alerted without a message (it stays in /findings).
 */
export async function sendAlerts(_input: unknown, c: TaskContext): Promise<void> {
  const { results } = await c.env.DB.prepare(`${FINDING_VIEW_SQL}WHERE f.alerted = 0 ORDER BY f.chat_id LIMIT ?`)
    .bind(ALERT_BATCH).all<FindingView>();
  const done: string[] = [];
  let flood = 0;
  for (const f of results) {
    if (passesThreshold(f.cvss, f.min_cvss ?? DEFAULT_MIN_CVSS)) {
      try {
        await c.api.sendMessage({
          chat_id: f.chat_id,
          text: `${'🚨 <b>New KEV vulnerability affecting your inventory</b>'}\n\n${findingLine(f)}`,
          parse_mode: 'HTML',
          link_preview_options: { is_disabled: true },
          reply_markup: { inline_keyboard: [triageButtons(f.id).map((b) => ({ text: b.text, callback_data: b.data! }))] },
        });
      } catch (err) {
        if (err instanceof TelegramError && err.retryAfter) { flood = err.retryAfter; break; }
        // e.g. the bot was removed from the chat: never retry this one
        log('warn', 'fw-patch-triage alert failed', { chatId: f.chat_id, error: String(err) });
      }
    }
    done.push(f.id);
  }
  if (done.length) {
    await c.env.DB.prepare(`UPDATE fwp_findings SET alerted = 1 WHERE id IN (${done.map(() => '?').join(',')})`)
      .bind(...done).run();
  }
  if (flood) await c.enqueue('alert', {}, { delay: flood });
  else if (results.length === ALERT_BATCH) await c.enqueue('alert', {}, { delay: 1 });
}

/** Once a day (the 12:00 UTC poll): remind chats that have open findings past CISA's due date. */
export async function overdueDigest(c: BotContext): Promise<void> {
  const today = new Date().toISOString().slice(0, 10);
  const { results } = await c.env.DB.prepare(
    'SELECT f.chat_id, COUNT(*) AS n FROM fwp_findings f JOIN fwp_advisories v ON v.cve_id = f.cve_id ' +
    "WHERE f.status IN ('open', 'ack') AND v.due_date != '' AND v.due_date < ? GROUP BY f.chat_id ORDER BY f.chat_id LIMIT ?",
  ).bind(today, ALERT_BATCH).all<{ chat_id: number; n: number }>();
  for (const r of results) {
    try {
      await c.api.sendMessage({ chat_id: r.chat_id, text: `⏰ <b>${r.n} open findings are past their CISA due date.</b> /findings`, parse_mode: 'HTML' });
    } catch (err) {
      log('warn', 'fw-patch-triage digest failed', { chatId: r.chat_id, error: String(err) });
    }
  }
}

/** One cron expression for both jobs: the account has only 5 cron triggers. */
export async function onSchedule(c: BotContext): Promise<void> {
  await pollKev(c);
  if (new Date().getUTCHours() === 12) await overdueDigest(c);
}

/** Add an asset to this chat and open (silent) findings for the advisories already known. */
export async function addAsset(db: D1Database, chatId: number, actor: number | null, args: string) {
  const input = parseAssetArgs(args);
  const count = await db.prepare('SELECT COUNT(*) AS n FROM fwp_assets WHERE chat_id = ?').bind(chatId).first<{ n: number }>();
  if ((count?.n ?? 0) >= MAX_ASSETS) return { limit: true as const };
  const id = newAssetId();
  const now = nowSec();
  await db.prepare(
    'INSERT INTO fwp_assets (id, chat_id, vendor, product, version, label, created_by, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)',
  ).bind(id, chatId, input.vendor, input.product, input.version, input.label, actor, now).run();

  const { results } = await db.prepare('SELECT cve_id, vendor, product FROM fwp_advisories WHERE vendor = ?')
    .bind(input.vendor).all<Pick<AdvisoryRow, 'cve_id' | 'vendor' | 'product'>>();
  const hits = results.filter((a) => matches(input, a));
  if (hits.length) {
    await db.batch(hits.map((a) => db.prepare(
      'INSERT OR IGNORE INTO fwp_findings (id, chat_id, asset_id, cve_id, status, alerted, updated_at) VALUES (?, ?, ?, ?, \'open\', 1, ?)',
    ).bind(`${id}:${a.cve_id}`, chatId, id, a.cve_id, now)));
  }
  await audit(db, chatId, actor, 'asset.add', `${id} ${input.vendor} ${input.product}`);
  return { limit: false as const, id, input, matched: hits.length };
}

export async function deleteAsset(db: D1Database, chatId: number, actor: number | null, id: string): Promise<boolean> {
  if (!ASSET_ID_RE.test(id)) return false;
  const res = await db.prepare('DELETE FROM fwp_assets WHERE id = ? AND chat_id = ?').bind(id, chatId).run();
  if (!res.meta?.changes) return false;
  await db.prepare('DELETE FROM fwp_findings WHERE asset_id = ? AND chat_id = ?').bind(id, chatId).run();
  await audit(db, chatId, actor, 'asset.delete', id);
  return true;
}

/** Change a finding's status. The finding must belong to the chat the button was pressed in. */
export async function setStatus(db: D1Database, chatId: number, actor: number | null, findingId: string, status: Status) {
  const res = await db.prepare('UPDATE fwp_findings SET status = ?, updated_by = ?, updated_at = ? WHERE id = ? AND chat_id = ?')
    .bind(status, actor, nowSec(), findingId, chatId).run();
  if (!res.meta?.changes) return null;
  await audit(db, chatId, actor, `finding.${status}`, findingId);
  return db.prepare(`${FINDING_VIEW_SQL}WHERE f.id = ?`).bind(findingId).first<FindingView>();
}

export async function patchStats(db: D1Database, chatId: number) {
  const { results } = await db.prepare('SELECT status, COUNT(*) AS n FROM fwp_findings WHERE chat_id = ? GROUP BY status')
    .bind(chatId).all<{ status: Status; n: number }>();
  const counts: Record<Status, number> = { open: 0, ack: 0, patched: 0, na: 0 };
  for (const r of results) counts[r.status] = r.n;
  const overdue = await db.prepare(
    'SELECT COUNT(*) AS n FROM fwp_findings f JOIN fwp_advisories v ON v.cve_id = f.cve_id ' +
    "WHERE f.chat_id = ? AND f.status IN ('open', 'ack') AND v.due_date != '' AND v.due_date < ?",
  ).bind(chatId, new Date().toISOString().slice(0, 10)).first<{ n: number }>();
  return { ...counts, overdue: overdue?.n ?? 0 };
}

const chatOf = (c: { chatId: number | null }) => {
  if (c.chatId == null) throw new UserError('Chat required.');
  return c.chatId;
};

/** Mini App: the public advisory list, plus the caller's own private-chat inventory status. */
const summary = defineEndpoint('summary', async (_input: Record<string, unknown>, c: EndpointContext) => {
  const advisories = (await readSnapshot(c)).map((a) => ({
    cveId: a.cve_id, vendor: a.vendor, product: a.product, title: a.title, cvss: a.cvss, dueDate: a.due_date, ransomware: !!a.ransomware,
  }));
  return { advisories, stats: await patchStats(c.env.DB, c.user.id) };
});

export default defineModule({
  name: 'fw-patch-triage',
  commands: [
    { command: 'fwcves', description: { tr: 'Son güvenlik duvarı KEV açıkları', en: 'Latest firewall KEV advisories' } },
    { command: 'vendors', description: { tr: 'Takip edilen üreticiler', en: 'Vendors we follow' } },
    { command: 'addasset', description: { tr: 'Envantere cihaz ekle', en: 'Add a firewall to the inventory' }, admin: true },
    { command: 'assets', description: { tr: 'Envanteri listele', en: 'List the inventory' }, admin: true },
    { command: 'delasset', description: { tr: 'Envanterden cihaz sil', en: 'Remove a firewall' }, admin: true },
    { command: 'findings', description: { tr: 'Açık bulgular ve triyaj', en: 'Open findings and triage' }, admin: true },
    { command: 'threshold', description: { tr: 'Uyarı CVSS eşiği', en: 'Alert CVSS threshold' }, admin: true },
    { command: 'patchstats', description: { tr: 'Yama durumu özeti', en: 'Patch status summary' }, admin: true },
    { command: 'refresh', description: { tr: 'KEV akışını şimdi oku (saatte 1)', en: 'Read the KEV feed now (once an hour)' }, admin: true },
  ],
  locales: { tr, en },
  register(r) {
    r.onCommand('vendors', (c) => c.reply(
      `${c.t('vendors_title')}\n\n${Object.entries(VENDORS).map(([k, v]) => `• <code>${k}</code> — ${escapeHtml(v.label)}`).join('\n')}`,
    ));

    r.onCommand('fwcves', async (c, cmd) => {
      const vendor = cmd.args.trim().toLowerCase();
      if (vendor && !Object.hasOwn(VENDORS, vendor)) throw new UserError('Unknown vendor. See /vendors.');
      const list = (await readSnapshot(c)).filter((a) => !vendor || a.vendor === vendor).slice(0, 8);
      if (!list.length) return c.reply(c.t('cves_empty'));
      const lines = list.map((a) => `• <b>${escapeHtml(a.cve_id)}</b> · ${escapeHtml(a.product)} (${score(a.cvss)})`);
      return c.replyWithKeyboard(`${c.t('cves_title')}\n\n${lines.join('\n')}`, list.map((a) => [{ text: a.cve_id, data: `fwc:${a.cve_id}` }]));
    });

    r.onCallbackPrefix('fwc:', async (c, { rest }) => {
      if (!CVE_RE.test(rest)) return c.answer(c.t('bad_button'), { show_alert: true });
      const a = await c.env.DB.prepare('SELECT * FROM fwp_advisories WHERE cve_id = ?').bind(rest).first<AdvisoryRow>();
      if (!a) return c.answer(c.t('cve_not_found'), { show_alert: true });
      await c.answer();
      return c.reply(advisoryText(a), { link_preview_options: { is_disabled: true } });
    });

    r.onCommand('addasset', guarded(adminOnly(), async (c, cmd) => {
      const chatId = chatOf(c);
      const res = await addAsset(c.env.DB, chatId, c.userId, cmd.args);
      if (res.limit) return c.reply(c.t('asset_limit', { max: MAX_ASSETS }));
      return c.reply(c.t('asset_added', { asset: assetName(res.input), id: res.id, count: res.matched }));
    }));

    r.onCommand('assets', guarded(adminOnly(), async (c) => {
      const chatId = chatOf(c);
      const { results } = await c.env.DB.prepare('SELECT * FROM fwp_assets WHERE chat_id = ? ORDER BY created_at')
        .bind(chatId).all<AssetRow>();
      if (!results.length) return c.reply(c.t('assets_empty'));
      const lines = results.map((a) => `• <code>${a.id}</code> ${escapeHtml(a.vendor)} ${assetName(a)}`);
      const kb = results.slice(0, 10).map((a) => [{ text: `🗑 ${a.id} ${a.product}`.slice(0, 40), data: `fwd:${a.id}` }]);
      return c.replyWithKeyboard(`${c.t('assets_title', { count: results.length })}\n\n${lines.join('\n')}`, kb);
    }));

    r.onCommand('delasset', guarded(adminOnly(), async (c, cmd) => {
      const id = cmd.args.trim();
      if (!(await deleteAsset(c.env.DB, chatOf(c), c.userId, id))) return c.reply(c.t('asset_missing'));
      return c.reply(c.t('asset_deleted', { id: escapeHtml(id) }));
    }));

    r.onCallbackPrefix('fwd:', async (c, { rest }) => {
      if (!(await isChatAdmin(c))) return c.answer(c.t('admins_only'), { show_alert: true });
      if (c.chatId == null || !(await deleteAsset(c.env.DB, c.chatId, c.userId, rest))) {
        return c.answer(c.t('asset_missing'), { show_alert: true });
      }
      await c.answer();
      return c.edit(c.t('asset_deleted', { id: escapeHtml(rest) }));
    });

    r.onCommand('findings', guarded(adminOnly(), async (c) => {
      const chatId = chatOf(c);
      const { results } = await c.env.DB.prepare(
        `${FINDING_VIEW_SQL}WHERE f.chat_id = ? AND f.status IN ('open', 'ack') ORDER BY v.due_date, f.id LIMIT 30`,
      ).bind(chatId).all<FindingView>();
      if (!results.length) return c.reply(c.t('findings_empty'));
      const top = results.slice(0, 5);
      const kb = top.flatMap((f) => [[{ text: `${STATUS_ICON[f.status]} ${f.cve_id} · ${f.product}`.slice(0, 50), data: `fwc:${f.cve_id}` }], triageButtons(f.id)]);
      return c.replyWithKeyboard(`${c.t('findings_title', { count: results.length })}\n\n${results.map(findingLine).join('\n')}`.slice(0, 4000), kb);
    }));

    r.onCallbackPrefix('fws:', async (c, { rest }) => {
      const parsed = parseStatusCallback(rest);
      if (!parsed || c.chatId == null) return c.answer(c.t('bad_button'), { show_alert: true });
      if (!(await isChatAdmin(c))) return c.answer(c.t('admins_only'), { show_alert: true });
      const f = await setStatus(c.env.DB, c.chatId, c.userId, parsed.findingId, parsed.status);
      if (!f) return c.answer(c.t('bad_button'), { show_alert: true });
      await c.answer(`${STATUS_ICON[f.status]} ${f.status}`);
      return c.edit(findingLine(f), { rows: [triageButtons(f.id)] });
    });

    r.onCommand('threshold', guarded(adminOnly(), async (c, cmd) => {
      const chatId = chatOf(c);
      const min = parseThreshold(cmd.args);
      await c.env.DB.prepare(
        'INSERT INTO fwp_settings (chat_id, min_cvss, updated_at) VALUES (?, ?, ?) ' +
        'ON CONFLICT(chat_id) DO UPDATE SET min_cvss = excluded.min_cvss, updated_at = excluded.updated_at',
      ).bind(chatId, min, nowSec()).run();
      await audit(c.env.DB, chatId, c.userId, 'threshold', String(min));
      return c.reply(c.t('threshold_ok', { cvss: min.toFixed(1) }));
    }));

    r.onCommand('patchstats', guarded(adminOnly(), async (c) => {
      const s = await patchStats(c.env.DB, chatOf(c));
      return c.reply(`${c.t('stats_title')}\n${c.t('stats_line', s)}`);
    }));

    // Bot owners only (ADMIN_CHAT_IDS), once an hour for the whole bot: the feed is 2 MB and NVD is rate limited.
    r.onCommand('refresh', guarded(ownerOnly(), async (c) => {
      if (!(await rateLimit(c.env.DB, 'fwp:refresh', 1, 3600))) return c.reply(c.t('refresh_wait'));
      await c.core.enqueue('poll', {});
      return c.reply(c.t('refresh_ok'));
    }));
  },
  schedules: {
    '0 */12 * * *': onSchedule,
  },
  tasks: {
    poll: (_input: unknown, c: TaskContext) => pollKev(c),
    triage,
    alert: sendAlerts,
  },
  endpoints: {
    summary,
  },
  privacy: {
    tr: 'fw-patch-triage sohbet başına güvenlik duvarı envanterini (üretici, ürün, sürüm, etiket), bulguların durumunu, ' +
      'CVSS eşiğini ve 180 gün tutulan bir işlem kaydını (kim, ne, ne zaman) saklar. IP adresi veya hostname saklamaz.',
    en: 'fw-patch-triage stores a per-chat firewall inventory (vendor, product, version, label), finding statuses, ' +
      'the CVSS threshold and a 180-day audit trail (who, what, when). It stores no IP addresses or hostnames.',
  },
  /** The user's private-chat inventory goes; in team chats their id is removed from every row. */
  async forget(db, userId) {
    await db.batch([
      db.prepare('DELETE FROM fwp_findings WHERE chat_id = ?').bind(userId),
      db.prepare('DELETE FROM fwp_assets WHERE chat_id = ?').bind(userId),
      db.prepare('DELETE FROM fwp_settings WHERE chat_id = ?').bind(userId),
      db.prepare('DELETE FROM fwp_events WHERE chat_id = ?').bind(userId),
      db.prepare('UPDATE fwp_assets SET created_by = NULL WHERE created_by = ?').bind(userId),
      db.prepare('UPDATE fwp_findings SET updated_by = NULL WHERE updated_by = ?').bind(userId),
      db.prepare('UPDATE fwp_events SET actor = NULL WHERE actor = ?').bind(userId),
    ]);
  },
  async cleanup(c) {
    const cutoff = nowSec() - RETAIN_SEC;
    const ev = await c.env.DB.prepare('DELETE FROM fwp_events WHERE at < ?').bind(cutoff).run();
    const fi = await c.env.DB.prepare("DELETE FROM fwp_findings WHERE status IN ('patched', 'na') AND updated_at < ?").bind(cutoff).run();
    return { fwp_events: ev.meta?.changes ?? 0, fwp_findings: fi.meta?.changes ?? 0 };
  },
});
