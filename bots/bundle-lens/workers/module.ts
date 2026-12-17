import {
  defineEndpoint, defineModule, escapeHtml, guarded, HttpError, isGlobalAdmin, list, log, nowSec,
  ownerOnly, paginationKeyboard, rateLimit, requireInt, TelegramError, UserError,
  type AppContext, type BotContext, type EndpointContext, type TaskContext,
} from '@workers-lab/engine';
import { scanBundleUrl, type ScanResult } from './fetcher';
import { en, tr } from './locales';
import { MAX_SCOPE_ENTRIES, normalizeScopeRule, validateTargetUrl } from './scope';
import {
  addScope, cleanupRetention, forgetUser, getSummaryStats, getTargetById, getTargetByUrl,
  hashActorId, listAllTargetsBatch, listAudit, listFindingsPage, listScope, listScopeDomains, listTargets,
  recordAudit, removeScope, removeTarget, saveFindings, updateTargetScanState, upsertWatchedTarget,
  type FindingRow,
} from './store';

export const SCAN_RATE_LIMIT = 5;
export const SCAN_RATE_WINDOW_SEC = 60;
const DRIFT_BATCH = 25;
const DRIFT_KV_TTL_SEC = 86_400;
const DRIFT_KV_PREFIX = 'bl:drift:';

export interface DriftAlertInput {
  chatId: number;
  targetId: number;
  url: string;
  prevSha: string;
  nextSha: string;
  secretCount: number;
  xssCount: number;
  sourcemapExposed: boolean;
}

/** KV allows 1,000 writes/day per account; a refused write logs a warning and continues. */
export async function tryPutKv(cache: KVNamespace | undefined, key: string, value: string, ttlSec = DRIFT_KV_TTL_SEC): Promise<boolean> {
  if (!cache) return false;
  try {
    await cache.put(key, value, { expirationTtl: ttlSec });
    return true;
  } catch (err) {
    log('warn', 'bundle-lens cache write failed', { key, error: String(err) });
    return false;
  }
}

function formatScanSummary(
  c: AppContext,
  res: ScanResult,
  opts: { prevSha?: string | null; watchedId?: number } = {},
): string {
  const lines = [
    c.t('scan_summary_title'),
    `URL: <code>${escapeHtml(res.url)}</code>`,
    `HTTP: ${res.status} | Size: ${res.bytes}B${res.truncated ? ' (capped 256KB)' : ''}`,
    `SHA-256: <code>${res.sha256.slice(0, 16)}</code>`,
    `Secrets (masked): ${res.secretCount} | DOM-XSS sinks: ${res.xssCount} | Sourcemap: ${res.sourcemapExposed ? 'exposed' : res.sourcemapUrl ? 'ref-only' : 'none'}`,
  ];
  if (opts.watchedId !== undefined) {
    lines.push(`Target ID: #${opts.watchedId}`);
  }
  if (opts.prevSha && opts.prevSha !== res.sha256) {
    lines.push(c.t('scan_drift_detected', { prev: opts.prevSha.slice(0, 12), next: res.sha256.slice(0, 12) }));
  }
  if (!res.findings.length) {
    lines.push('', c.t('scan_no_findings'));
  } else {
    lines.push('');
    for (const f of res.findings.slice(0, 12)) {
      const loc = f.lineNo > 0 ? `L${f.lineNo}` : 'meta';
      lines.push(`• [${escapeHtml(f.severity)}] <b>${escapeHtml(f.ruleId)}</b> (${loc}): <code>${f.maskedPreview}</code>`);
    }
    if (res.findings.length > 12 || res.truncatedFindings) {
      lines.push(`<i>…${res.findings.length} finding(s) recorded (masked). Use /findings to browse all.</i>`);
    }
  }
  return lines.join('\n');
}

function renderFindingsBody(c: AppContext, rows: readonly FindingRow[], page: number): string {
  const lines = [c.t('findings_title', { page: page + 1 }), ''];
  for (const r of rows) {
    const loc = r.line_no > 0 ? `L${r.line_no}` : 'meta';
    lines.push(
      `• #${r.id} [${escapeHtml(r.severity)}] <b>${escapeHtml(r.rule_id)}</b> (${loc})\n` +
      `  <code>${escapeHtml(r.url)}</code>\n` +
      `  <code>${r.masked_preview}</code>`,
    );
  }
  return lines.join('\n');
}

async function runAuthorizedScan(c: AppContext, rawUrl: string): Promise<{ result: ScanResult; prevSha: string | null; targetId: number | null }> {
  const userId = c.userId!;
  const chatId = c.chatId!;
  const now = nowSec();
  const allowed = await rateLimit(c.env.DB, `bl:scan:${userId}`, SCAN_RATE_LIMIT, SCAN_RATE_WINDOW_SEC);
  if (!allowed) {
    await recordAudit(c.env.DB, { actorId: userId, chatId, action: 'scan', target: rawUrl, outcome: 'rate_limited', now });
    throw new UserError(c.t('scan_rate_limited', { limit: SCAN_RATE_LIMIT }));
  }

  const scopeRules = await listScopeDomains(c.env.DB);
  let result: ScanResult;
  try {
    result = await scanBundleUrl(rawUrl, scopeRules);
  } catch (err) {
    const outcome = err instanceof UserError ? `denied:${err.message.slice(0, 80)}` : 'error:fetch_failed';
    await recordAudit(c.env.DB, { actorId: userId, chatId, action: 'scan', target: rawUrl, outcome, now });
    if (err instanceof UserError) throw err;
    throw new UserError('Could not fetch target bundle passively (network or timeout error).');
  }

  const watched = await getTargetByUrl(c.env.DB, chatId, result.url);
  const prevSha = watched?.last_sha256 ?? null;
  const drifted = Boolean(watched && prevSha && prevSha !== result.sha256);

  if (watched) {
    await updateTargetScanState(c.env.DB, {
      id: watched.id,
      sha256: result.sha256,
      size: result.bytes,
      status: result.status,
      sourcemapUrl: result.sourcemapUrl,
      sourcemapExposed: result.sourcemapExposed,
      drifted,
      now,
    });
  }

  await saveFindings(c.env.DB, {
    targetId: watched?.id ?? null,
    chatId,
    url: result.url,
    findings: result.findings,
    now,
  });

  await recordAudit(c.env.DB, {
    actorId: userId,
    chatId,
    action: 'scan',
    target: result.url,
    outcome: `ok:findings=${result.findings.length}${drifted ? ':drift' : ''}`,
    now,
  });

  return { result, prevSha, targetId: watched?.id ?? null };
}

/** Cron handler (every 6h): reads watched targets from D1 and fans out to Queue tasks without fetching inline. */
export async function dispatchDriftChecks(c: BotContext, afterId = 0): Promise<void> {
  const targets = await listAllTargetsBatch(c.env.DB, afterId, DRIFT_BATCH);
  if (!targets.length) return;
  let lastId = afterId;
  for (const t of targets) {
    await c.enqueue('scan_target', { targetId: t.id, chatId: t.chat_id });
    lastId = t.id;
  }
  if (targets.length === DRIFT_BATCH) {
    await c.enqueue('check_drift', { afterId: lastId }, { delay: 1 });
  }
}

export async function checkDriftTask(input: unknown, c: TaskContext): Promise<void> {
  const { afterId = 0 } = (input ?? {}) as { afterId?: number };
  await dispatchDriftChecks(c, afterId);
}

/** Queue task: scans one watched target passively, records findings, and enqueues drift alert on hash change. */
export async function scanTargetTask(input: unknown, c: TaskContext): Promise<void> {
  const { targetId, chatId } = (input ?? {}) as { targetId?: number; chatId?: number };
  if (!targetId || !chatId) return;
  const target = await getTargetById(c.env.DB, chatId, targetId);
  if (!target) return;

  const now = nowSec();
  const scopeRules = await listScopeDomains(c.env.DB);
  let result: ScanResult;
  try {
    result = await scanBundleUrl(target.url, scopeRules);
  } catch (err) {
    const outcome = err instanceof UserError ? `denied:${err.message.slice(0, 80)}` : 'error:fetch_failed';
    await recordAudit(c.env.DB, { actorId: target.added_by, chatId, action: 'cron_scan', target: target.url, outcome, now });
    return;
  }

  const prevSha = target.last_sha256 ?? '';
  const drifted = Boolean(prevSha && prevSha !== result.sha256);

  await updateTargetScanState(c.env.DB, {
    id: target.id,
    sha256: result.sha256,
    size: result.bytes,
    status: result.status,
    sourcemapUrl: result.sourcemapUrl,
    sourcemapExposed: result.sourcemapExposed,
    drifted,
    now,
  });

  if (drifted || !prevSha) {
    await saveFindings(c.env.DB, {
      targetId: target.id,
      chatId,
      url: target.url,
      findings: result.findings,
      now,
    });
  }

  await recordAudit(c.env.DB, {
    actorId: target.added_by,
    chatId,
    action: 'cron_scan',
    target: target.url,
    outcome: drifted ? `drift:${result.sha256.slice(0, 12)}` : `unchanged:${result.sha256.slice(0, 12)}`,
    now,
  });

  if (!drifted) return;

  const dedupKey = `${DRIFT_KV_PREFIX}${target.id}:${result.sha256.slice(0, 16)}`;
  let alreadySent = false;
  try {
    alreadySent = (await c.env.CACHE?.get(dedupKey)) === '1';
  } catch (err) {
    log('warn', 'bundle-lens cache read failed', { key: dedupKey, error: String(err) });
  }
  if (alreadySent) return;

  await tryPutKv(c.env.CACHE, dedupKey, '1');
  const alert: DriftAlertInput = {
    chatId,
    targetId: target.id,
    url: target.url,
    prevSha,
    nextSha: result.sha256,
    secretCount: result.secretCount,
    xssCount: result.xssCount,
    sourcemapExposed: result.sourcemapExposed,
  };
  await c.enqueue('alert_drift', alert);
}

/** Queue task: sends HTML-escaped SHA-256 drift alert and respects Telegram 429 retry_after. */
export async function alertDriftTask(input: unknown, c: TaskContext): Promise<void> {
  const alert = (input ?? {}) as Partial<DriftAlertInput>;
  if (!alert.chatId || !alert.url || !alert.nextSha) return;

  const text = [
    '<b>BundleLens SHA-256 Drift Alert</b>',
    `Target #${alert.targetId ?? '-'}: <code>${escapeHtml(alert.url)}</code>`,
    `SHA-256: <code>${escapeHtml((alert.prevSha ?? '').slice(0, 12))}</code> → <code>${escapeHtml(alert.nextSha.slice(0, 12))}</code>`,
    `Secrets (masked): ${alert.secretCount ?? 0} | DOM-XSS sinks: ${alert.xssCount ?? 0} | Sourcemap: ${alert.sourcemapExposed ? 'exposed' : 'none'}`,
  ].join('\n');

  try {
    await c.api.sendMessage({ chat_id: alert.chatId, text, parse_mode: 'HTML' });
  } catch (err) {
    if (err instanceof TelegramError && err.retryAfter) {
      await c.enqueue('alert_drift', alert, { delay: err.retryAfter });
      return;
    }
    log('warn', 'bundle-lens alert failed', { chatId: alert.chatId, error: String(err) });
  }
}

export const summaryEndpoint = defineEndpoint('summary', async (_input: Record<string, unknown>, c: EndpointContext) => {
  if (!list(c.env.ADMIN_CHAT_IDS).includes(String(c.user.id))) {
    throw new HttpError(403, 'Admins only');
  }
  return getSummaryStats(c.env.DB, 10);
});

export default defineModule({
  name: 'bundle-lens',
  commands: [
    { command: 'scope', description: { tr: 'Yetkili kapsam izin listesi (admin)', en: 'Authorized scope allow-list (admin)' }, admin: true },
    { command: 'scan', description: { tr: 'JS bundle pasif tarama (admin)', en: 'Passive JS bundle scan (admin)' }, admin: true },
    { command: 'watch', description: { tr: 'SHA-256 drift izlemeye ekle (admin)', en: 'Watch bundle for SHA-256 drift (admin)' }, admin: true },
    { command: 'unwatch', description: { tr: 'İzlenen hedefi çıkar (admin)', en: 'Stop watching a target (admin)' }, admin: true },
    { command: 'targets', description: { tr: 'İzlenen hedefleri listele (admin)', en: 'List watched bundle targets (admin)' }, admin: true },
    { command: 'findings', description: { tr: 'Maskeli bulguları listele (admin)', en: 'Browse masked findings (admin)' }, admin: true },
    { command: 'audit', description: { tr: 'Denetim kaydını görüntüle (admin)', en: 'View audit log (admin)' }, admin: true },
  ],
  locales: { tr, en },
  register(r) {
    r.onCommand('scope', guarded(ownerOnly(), async (c, cmd) => {
      if (c.userId == null || c.chatId == null) throw new UserError('Chat required.');
      const parts = cmd.args.trim().split(/\s+/).filter(Boolean);
      const sub = (parts[0] ?? 'list').toLowerCase();
      const arg = parts[1] ?? '';
      const now = nowSec();

      if (sub === 'list') {
        const rows = await listScope(c.env.DB);
        if (!rows.length) return c.reply(c.t('scope_empty'));
        const body = rows.map((row) => `• <code>${escapeHtml(row.domain)}</code>`).join('\n');
        return c.reply(`${c.t('scope_title')}\n\n${body}`);
      }

      if (sub === 'add') {
        if (!arg) throw new UserError(c.t('scope_usage'));
        const rule = normalizeScopeRule(arg);
        await addScope(c.env.DB, rule, c.userId, now, MAX_SCOPE_ENTRIES);
        await recordAudit(c.env.DB, { actorId: c.userId, chatId: c.chatId, action: 'scope_add', target: rule, outcome: 'ok', now });
        return c.reply(c.t('scope_added', { domain: escapeHtml(rule) }));
      }

      if (sub === 'rm' || sub === 'remove' || sub === 'del') {
        if (!arg) throw new UserError(c.t('scope_usage'));
        const rule = normalizeScopeRule(arg);
        const removed = await removeScope(c.env.DB, rule);
        await recordAudit(c.env.DB, {
          actorId: c.userId,
          chatId: c.chatId,
          action: 'scope_rm',
          target: rule,
          outcome: removed ? 'ok' : 'not_found',
          now,
        });
        return c.reply(c.t(removed ? 'scope_removed' : 'scope_not_found', { domain: escapeHtml(rule) }));
      }

      throw new UserError(c.t('scope_usage'));
    }));

    r.onCommand('scan', guarded(ownerOnly(), async (c, cmd) => {
      if (c.userId == null || c.chatId == null) throw new UserError('Chat required.');
      const rawUrl = cmd.args.trim();
      if (!rawUrl) throw new UserError(c.t('scan_usage'));
      const { result, prevSha, targetId } = await runAuthorizedScan(c, rawUrl);
      return c.replyChunked(formatScanSummary(c, result, { prevSha, ...(targetId !== null ? { watchedId: targetId } : {}) }));
    }));

    r.onCommand('watch', guarded(ownerOnly(), async (c, cmd) => {
      if (c.userId == null || c.chatId == null) throw new UserError('Chat required.');
      const rawUrl = cmd.args.trim();
      if (!rawUrl) throw new UserError(c.t('watch_usage'));
      const now = nowSec();
      const allowed = await rateLimit(c.env.DB, `bl:scan:${c.userId}`, SCAN_RATE_LIMIT, SCAN_RATE_WINDOW_SEC);
      if (!allowed) {
        await recordAudit(c.env.DB, { actorId: c.userId, chatId: c.chatId, action: 'watch', target: rawUrl, outcome: 'rate_limited', now });
        throw new UserError(c.t('scan_rate_limited', { limit: SCAN_RATE_LIMIT }));
      }

      const scopeRules = await listScopeDomains(c.env.DB);
      let validated: { url: string; host: string };
      let result: ScanResult;
      try {
        validated = validateTargetUrl(rawUrl, scopeRules);
        result = await scanBundleUrl(validated.url, scopeRules);
      } catch (err) {
        const outcome = err instanceof UserError ? `denied:${err.message.slice(0, 80)}` : 'error:fetch_failed';
        await recordAudit(c.env.DB, { actorId: c.userId, chatId: c.chatId, action: 'watch', target: rawUrl, outcome, now });
        if (err instanceof UserError) throw err;
        throw new UserError('Could not fetch target bundle passively.');
      }

      const { target } = await upsertWatchedTarget(c.env.DB, {
        chatId: c.chatId,
        url: result.url,
        host: result.host,
        addedBy: c.userId,
        sha256: result.sha256,
        size: result.bytes,
        status: result.status,
        sourcemapUrl: result.sourcemapUrl,
        sourcemapExposed: result.sourcemapExposed,
        now,
      });

      await saveFindings(c.env.DB, {
        targetId: target.id,
        chatId: c.chatId,
        url: result.url,
        findings: result.findings,
        now,
      });

      await recordAudit(c.env.DB, {
        actorId: c.userId,
        chatId: c.chatId,
        action: 'watch',
        target: result.url,
        outcome: `ok:target=${target.id}:findings=${result.findings.length}`,
        now,
      });

      return c.reply(
        c.t('watch_ok', {
          id: target.id,
          url: escapeHtml(result.url),
          hash: result.sha256.slice(0, 16),
          count: result.findings.length,
        }),
      );
    }));

    r.onCommand('unwatch', guarded(ownerOnly(), async (c, cmd) => {
      if (c.userId == null || c.chatId == null) throw new UserError('Chat required.');
      const arg = cmd.args.trim();
      if (!arg) throw new UserError(c.t('unwatch_usage'));
      const removed = await removeTarget(c.env.DB, c.chatId, arg);
      await recordAudit(c.env.DB, {
        actorId: c.userId,
        chatId: c.chatId,
        action: 'unwatch',
        target: arg,
        outcome: removed ? `ok:target=${removed.id}` : 'not_found',
        now: nowSec(),
      });
      if (!removed) return c.reply(c.t('unwatch_not_found'));
      return c.reply(c.t('unwatch_ok', { id: removed.id }));
    }));

    r.onCommand('targets', guarded(ownerOnly(), async (c) => {
      if (c.chatId == null) throw new UserError('Chat required.');
      const rows = await listTargets(c.env.DB, c.chatId);
      if (!rows.length) return c.reply(c.t('targets_empty'));

      const lines = [c.t('targets_title'), ''];
      const kb = [];
      for (const t of rows) {
        const hash = (t.last_sha256 ?? '-').slice(0, 12);
        const mapBadge = t.sourcemap_exposed ? ' | map:exposed' : '';
        lines.push(`• #${t.id} <code>${escapeHtml(t.url)}</code>\n  sha: <code>${escapeHtml(hash)}</code> | drift: ${t.drift_count}${mapBadge}`);
        kb.push([
          { text: `#${t.id} ${c.t('btn_scan')}`, data: `bl:scan:${t.id}` },
          { text: c.t('btn_findings'), data: `bl:find:${t.id}:0` },
          { text: c.t('btn_unwatch'), data: `bl:rm:${t.id}` },
        ]);
      }
      return c.replyWithKeyboard(lines.join('\n'), kb);
    }));

    r.onCommand('findings', guarded(ownerOnly(), async (c, cmd) => {
      if (c.chatId == null) throw new UserError('Chat required.');
      const arg = cmd.args.trim();
      const targetId = arg ? requireInt(arg, { min: 1, name: 'target_id' }) : null;
      const page = await listFindingsPage(c.env.DB, c.chatId, targetId, 0, 6);
      if (!page.rows.length) return c.reply(c.t('findings_empty'));
      const prefix = `bl:fpg:${targetId ?? 'all'}:`;
      const kb = paginationKeyboard(prefix, page);
      return c.replyWithKeyboard(renderFindingsBody(c, page.rows, page.page), kb);
    }));

    r.onCommand('audit', guarded(ownerOnly(), async (c) => {
      if (c.chatId == null) throw new UserError('Chat required.');
      const rows = await listAudit(c.env.DB, c.chatId, 15);
      if (!rows.length) return c.reply(c.t('audit_empty'));
      const lines = [c.t('audit_title'), ''];
      for (const a of rows) {
        const ts = new Date(a.created_at * 1000).toISOString().slice(0, 19) + 'Z';
        const actorRef = await hashActorId(a.actor_id);
        lines.push(`• <code>${ts}</code> <code>${escapeHtml(actorRef)}</code> <b>${escapeHtml(a.action)}</b> <code>${escapeHtml(a.target)}</code> → ${escapeHtml(a.outcome)}`);
      }
      return c.replyChunked(lines.join('\n'));
    }));

    r.onCallbackPrefix('bl:scan:', async (c, { rest }) => {
      if (!isGlobalAdmin(c)) return c.answer(c.t('admins_only'), { show_alert: true });
      if (c.chatId == null || c.userId == null) return c.answer();
      const id = Number(rest);
      const target = Number.isInteger(id) && id > 0 ? await getTargetById(c.env.DB, c.chatId, id) : null;
      if (!target) return c.answer(c.t('cb_target_missing'), { show_alert: true });
      const { result, prevSha } = await runAuthorizedScan(c, target.url);
      await c.answer(c.t('cb_scanned'));
      return c.replyChunked(formatScanSummary(c, result, { prevSha, watchedId: target.id }));
    });

    r.onCallbackPrefix('bl:find:', async (c, { rest }) => {
      if (!isGlobalAdmin(c)) return c.answer(c.t('admins_only'), { show_alert: true });
      if (c.chatId == null) return c.answer();
      const [idStr, pageStr] = rest.split(':');
      const targetId = Number(idStr);
      const pageNum = Math.max(0, Number(pageStr ?? '0') || 0);
      if (!Number.isInteger(targetId) || targetId < 1) return c.answer(c.t('cb_target_missing'), { show_alert: true });
      const page = await listFindingsPage(c.env.DB, c.chatId, targetId, pageNum, 6);
      await c.answer();
      if (!page.rows.length) return c.reply(c.t('findings_empty'));
      const kb = paginationKeyboard(`bl:fpg:${targetId}:`, page);
      return c.replyWithKeyboard(renderFindingsBody(c, page.rows, page.page), kb);
    });

    r.onCallbackPrefix('bl:fpg:', async (c, { rest }) => {
      if (!isGlobalAdmin(c)) return c.answer(c.t('admins_only'), { show_alert: true });
      if (c.chatId == null) return c.answer();
      const [scopePart, pageStr] = rest.split(':');
      const targetId = scopePart === 'all' ? null : Number(scopePart);
      if (targetId !== null && (!Number.isInteger(targetId) || targetId < 1)) return c.answer();
      const pageNum = Math.max(0, Number(pageStr ?? '0') || 0);
      const page = await listFindingsPage(c.env.DB, c.chatId, targetId, pageNum, 6);
      await c.answer();
      if (!page.rows.length) return c.edit(c.t('findings_empty'));
      const kb = paginationKeyboard(`bl:fpg:${targetId ?? 'all'}:`, page);
      return c.edit(renderFindingsBody(c, page.rows, page.page), { rows: kb });
    });

    r.onCallbackPrefix('bl:rm:', async (c, { rest }) => {
      if (!isGlobalAdmin(c)) return c.answer(c.t('admins_only'), { show_alert: true });
      if (c.chatId == null || c.userId == null) return c.answer();
      const removed = await removeTarget(c.env.DB, c.chatId, rest);
      await recordAudit(c.env.DB, {
        actorId: c.userId,
        chatId: c.chatId,
        action: 'unwatch',
        target: rest,
        outcome: removed ? `ok:target=${removed.id}` : 'not_found',
        now: nowSec(),
      });
      if (!removed) return c.answer(c.t('cb_target_missing'), { show_alert: true });
      await c.answer(c.t('cb_unwatched'));
      return c.reply(c.t('unwatch_ok', { id: removed.id }));
    });
  },
  schedules: {
    '0 */6 * * *': (c) => dispatchDriftChecks(c, 0),
  },
  tasks: {
    check_drift: checkDriftTask,
    scan_target: scanTargetTask,
    alert_drift: alertDriftTask,
  },
  endpoints: {
    summary: summaryEndpoint,
  },
  privacy: {
    tr: 'BundleLens yetkili kapsam alan adlarını, izlenen JS bundle URL/SHA-256 özetlerini, yalnızca maskelenmiş bulgu önizlemelerini ve 30 gün saklanan denetim kayıtlarını tutar; ham sırları asla saklamaz.',
    en: 'BundleLens stores authorized scope domains, watched JS bundle URL/SHA-256 metadata, masked-only finding previews, and 30-day audit logs; raw secret values are never stored.',
  },
  async forget(db, userId) {
    await forgetUser(db, userId);
  },
  async cleanup(c) {
    return cleanupRetention(c.env.DB, nowSec());
  },
});
