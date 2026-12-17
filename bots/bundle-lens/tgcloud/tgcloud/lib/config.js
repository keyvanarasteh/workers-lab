import { api } from 'sdk';
import { requireAdmin } from './engine/admin.js';
import { createBot } from './engine/bot.js';
import { chunkLines, escapeHtml } from './engine/format.js';
import { inlineKeyboard } from './engine/keyboard.js';
import { rateLimit } from './engine/ratelimit.js';
import { requireInt, UserError } from './engine/validate.js';
import { normalizeScopeRule, validateTargetUrl } from './scope.js';
import {
  addScope, forgetAllForUser, formatScanSummary, getTarget, getTargetByUrl,
  hashActorId, listAudit, listFindings, listScope, listScopeDomains, listTargets,
  nowSec, recordAudit, removeScope, removeTarget, saveFindings,
  scanBundleUrl, updateTargetScanState, upsertWatchedTarget,
} from './scanner.js';

export const SCAN_RATE_LIMIT = 5;
export const SCAN_RATE_WINDOW_SEC = 60;

async function replyChunked(reply, lines) {
  const parts = chunkLines(lines, 4000);
  for (const part of parts) {
    await reply(part);
  }
}

function findingsKeyboard(prefix, page) {
  const row = [];
  if (page.page > 0) row.push({ text: '«', data: `${prefix}${page.page - 1}` });
  if (page.hasMore) row.push({ text: '»', data: `${prefix}${page.page + 1}` });
  return row.length ? inlineKeyboard([row]) : undefined;
}

function renderFindingsLines(pageData) {
  const lines = [`<b>Recorded Findings</b> (Page ${pageData.page + 1})`, ''];
  for (const r of pageData.rows) {
    const loc = r.lineNo > 0 ? `L${r.lineNo}` : 'meta';
    lines.push(
      `• [${escapeHtml(r.severity)}] <b>${escapeHtml(r.ruleId)}</b> (${loc})\n` +
      `  <code>${escapeHtml(r.url)}</code>\n` +
      `  <code>${r.maskedPreview}</code>`,
    );
  }
  return lines;
}

async function runAuthorizedScan(userId, chatId, rawUrl) {
  const now = nowSec();
  if (!(await rateLimit(`blscan:${userId}`, SCAN_RATE_LIMIT, SCAN_RATE_WINDOW_SEC))) {
    await recordAudit({ actorId: userId, chatId, action: 'scan', target: rawUrl, outcome: 'rate_limited', now });
    throw new UserError(`Scan rate limit exceeded (max ${SCAN_RATE_LIMIT} per minute). Please wait.`);
  }

  const scopeRules = await listScopeDomains();
  let result;
  try {
    result = await scanBundleUrl(rawUrl, scopeRules);
  } catch (err) {
    const outcome = err instanceof UserError ? `denied:${err.message.slice(0, 80)}` : 'error:fetch_failed';
    await recordAudit({ actorId: userId, chatId, action: 'scan', target: rawUrl, outcome, now });
    if (err instanceof UserError) throw err;
    throw new UserError('Could not fetch target bundle passively.');
  }

  const watched = await getTargetByUrl(chatId, result.url);
  const prevSha = watched?.lastSha256 ?? null;
  const drifted = Boolean(watched && prevSha && prevSha !== result.sha256);

  if (watched) {
    await updateTargetScanState(watched, result, drifted, now);
  }

  await saveFindings({
    targetId: watched?.id ?? null,
    chatId,
    url: result.url,
    list: result.findings,
    now,
  });

  await recordAudit({
    actorId: userId,
    chatId,
    action: 'scan',
    target: result.url,
    outcome: `ok:findings=${result.findings.length}${drifted ? ':drift' : ''}`,
    now,
  });

  return { result, prevSha, watchedId: watched?.id ?? null };
}

export const commands = {
  scope: {
    description: 'Authorized scope allow-list (admin)',
    run: async ({ userId, chatId, args, reply }) => {
      await requireAdmin(userId);
      const parts = String(args ?? '').trim().split(/\s+/).filter(Boolean);
      const sub = (parts[0] ?? 'list').toLowerCase();
      const arg = parts[1] ?? '';
      const now = nowSec();

      if (sub === 'list') {
        const rows = await listScope();
        if (!rows.length) return reply('Scope allow-list is empty (fail-closed). Add one with: <code>/scope add example.com</code>');
        return reply(`<b>Authorized Scope Allow-List</b>\n\n${rows.map((r) => `• <code>${escapeHtml(r.domain)}</code>`).join('\n')}`);
      }

      if (sub === 'add') {
        if (!arg) throw new UserError('Usage: /scope add <domain|*.domain>');
        const rule = normalizeScopeRule(arg);
        await addScope(rule, userId, now);
        await recordAudit({ actorId: userId, chatId, action: 'scope_add', target: rule, outcome: 'ok', now });
        return reply(`Added to scope: <code>${escapeHtml(rule)}</code>`);
      }

      if (sub === 'rm' || sub === 'remove' || sub === 'del') {
        if (!arg) throw new UserError('Usage: /scope rm <domain|*.domain>');
        const rule = normalizeScopeRule(arg);
        const removed = await removeScope(rule);
        await recordAudit({ actorId: userId, chatId, action: 'scope_rm', target: rule, outcome: removed ? 'ok' : 'not_found', now });
        return reply(removed ? `Removed from scope: <code>${escapeHtml(rule)}</code>` : `Scope rule not found: <code>${escapeHtml(rule)}</code>`);
      }

      throw new UserError('Usage: /scope list | /scope add <domain|*.domain> | /scope rm <domain>');
    },
  },

  scan: {
    description: 'Passive JS bundle scan (admin)',
    run: async ({ userId, chatId, args, reply }) => {
      await requireAdmin(userId);
      const rawUrl = String(args ?? '').trim();
      if (!rawUrl) throw new UserError('Usage: /scan <https://...>');
      const { result, prevSha, watchedId } = await runAuthorizedScan(userId, chatId, rawUrl);
      await replyChunked(reply, formatScanSummary(result, { prevSha, watchedId }));
    },
  },

  watch: {
    description: 'Watch bundle for SHA-256 drift (admin)',
    run: async ({ userId, chatId, args, reply }) => {
      await requireAdmin(userId);
      const rawUrl = String(args ?? '').trim();
      if (!rawUrl) throw new UserError('Usage: /watch <https://...>');
      const now = nowSec();

      if (!(await rateLimit(`blscan:${userId}`, SCAN_RATE_LIMIT, SCAN_RATE_WINDOW_SEC))) {
        await recordAudit({ actorId: userId, chatId, action: 'watch', target: rawUrl, outcome: 'rate_limited', now });
        throw new UserError(`Scan rate limit exceeded (max ${SCAN_RATE_LIMIT} per minute). Please wait.`);
      }

      const scopeRules = await listScopeDomains();
      let result;
      try {
        const validated = validateTargetUrl(rawUrl, scopeRules);
        result = await scanBundleUrl(validated.url, scopeRules);
      } catch (err) {
        const outcome = err instanceof UserError ? `denied:${err.message.slice(0, 80)}` : 'error:fetch_failed';
        await recordAudit({ actorId: userId, chatId, action: 'watch', target: rawUrl, outcome, now });
        if (err instanceof UserError) throw err;
        throw new UserError('Could not fetch target bundle passively.');
      }

      const target = await upsertWatchedTarget({
        chatId,
        url: result.url,
        host: result.host,
        addedBy: userId,
        scan: result,
        now,
      });

      await saveFindings({ targetId: target.id, chatId, url: result.url, list: result.findings, now });
      await recordAudit({
        actorId: userId,
        chatId,
        action: 'watch',
        target: result.url,
        outcome: `ok:target=${target.id}:findings=${result.findings.length}`,
        now,
      });

      await reply(
        `Watching target #<code>${escapeHtml(target.id)}</code>: <code>${escapeHtml(result.url)}</code>\n` +
        `SHA-256: <code>${result.sha256.slice(0, 16)}</code> | Findings: ${result.findings.length}`,
      );
    },
  },

  unwatch: {
    description: 'Stop watching a target (admin)',
    run: async ({ userId, chatId, args, reply }) => {
      await requireAdmin(userId);
      const arg = String(args ?? '').trim();
      if (!arg) throw new UserError('Usage: /unwatch <target_id|url>');
      const removed = await removeTarget(chatId, arg);
      await recordAudit({
        actorId: userId,
        chatId,
        action: 'unwatch',
        target: arg,
        outcome: removed ? `ok:target=${removed.id}` : 'not_found',
        now: nowSec(),
      });
      await reply(removed ? `Stopped watching target #<code>${escapeHtml(removed.id)}</code>.` : 'Watched target not found.');
    },
  },

  targets: {
    description: 'List watched bundle targets (admin)',
    run: async ({ userId, chatId, reply }) => {
      await requireAdmin(userId);
      const rows = await listTargets(chatId);
      if (!rows.length) return reply('No watched targets in this chat. Add one with: <code>/watch &lt;url&gt;</code>');

      const lines = ['<b>Watched JS Bundle Targets</b>', ''];
      const kb = [];
      for (const t of rows) {
        const hash = String(t.lastSha256 ?? '-').slice(0, 12);
        const mapBadge = t.sourcemapExposed ? ' | map:exposed' : '';
        lines.push(`• #<code>${escapeHtml(t.id)}</code> <code>${escapeHtml(t.url)}</code>\n  sha: <code>${escapeHtml(hash)}</code> | drift: ${t.driftCount}${mapBadge}`);
        kb.push([
          { text: `Scan ${t.id.slice(0, 6)}`, data: `bl:scan:${t.id}` },
          { text: 'Findings', data: `bl:find:${t.id}:0` },
          { text: 'Unwatch', data: `bl:rm:${t.id}` },
        ]);
      }
      await reply(lines.join('\n'), { reply_markup: inlineKeyboard(kb) });
    },
  },

  findings: {
    description: 'Browse masked findings (admin)',
    run: async ({ userId, chatId, args, reply }) => {
      await requireAdmin(userId);
      const filter = String(args ?? '').trim() || null;
      const pageData = await listFindings(chatId, filter, 0, 6);
      if (!pageData.rows.length) return reply('No recorded findings yet.');
      const kb = findingsKeyboard(`bl:fpg:${filter ?? 'all'}:`, pageData);
      await reply(renderFindingsLines(pageData).join('\n'), kb ? { reply_markup: kb } : {});
    },
  },

  audit: {
    description: 'View audit log (admin)',
    run: async ({ userId, chatId, reply }) => {
      await requireAdmin(userId);
      const rows = await listAudit(chatId, 15);
      if (!rows.length) return reply('No audit entries yet.');
      const lines = ['<b>Recent Audit Log</b>', ''];
      for (const a of rows) {
        const ts = new Date(a.createdAt * 1000).toISOString().slice(0, 19) + 'Z';
        lines.push(`• <code>${ts}</code> <code>${escapeHtml(hashActorId(a.actorId))}</code> <b>${escapeHtml(a.action)}</b> <code>${escapeHtml(a.target)}</code> → ${escapeHtml(a.outcome)}`);
      }
      await replyChunked(reply, lines);
    },
  },
};

function wrapCallback(fn) {
  return async (ctx) => {
    try {
      await requireAdmin(ctx.userId);
      await fn(ctx);
    } catch (e) {
      if (e instanceof UserError) {
        await ctx.reply(escapeHtml(e.message));
        return;
      }
      throw e;
    }
  };
}

export const bot = createBot({
  title: 'BundleLens',
  commands,
  privacyLines: [
    'Authorized scope domains, watched JS bundle URL/SHA-256 metadata, masked-only finding previews, and 30-day audit logs.',
    'Raw secret values and sourcemap sourcesContent are never stored.',
  ],
  forgetHooks: [forgetAllForUser],
  callbacks: {
    'bl:scan:': wrapCallback(async ({ userId, chatId, rest, reply }) => {
      const target = await getTarget(chatId, rest);
      if (!target) return reply('Target no longer exists.');
      const { result, prevSha } = await runAuthorizedScan(userId, chatId, target.url);
      await replyChunked(reply, formatScanSummary(result, { prevSha, watchedId: target.id }));
    }),

    'bl:find:': wrapCallback(async ({ chatId, rest, reply }) => {
      const [targetId, pageStr] = rest.split(':');
      if (!targetId) return reply('Target no longer exists.');
      const pageNum = pageStr ? requireInt(pageStr, 0, 1000, 'Page') : 0;
      const pageData = await listFindings(chatId, targetId, pageNum, 6);
      if (!pageData.rows.length) return reply('No recorded findings yet.');
      const kb = findingsKeyboard(`bl:fpg:${targetId}:`, pageData);
      await reply(renderFindingsLines(pageData).join('\n'), kb ? { reply_markup: kb } : {});
    }),

    'bl:fpg:': wrapCallback(async ({ query, chatId, rest, reply }) => {
      const [scopePart, pageStr] = rest.split(':');
      const filter = scopePart === 'all' || !scopePart ? null : scopePart;
      const pageNum = pageStr ? requireInt(pageStr, 0, 1000, 'Page') : 0;
      const pageData = await listFindings(chatId, filter, pageNum, 6);
      const text = pageData.rows.length ? renderFindingsLines(pageData).join('\n') : 'No recorded findings yet.';
      const kb = pageData.rows.length ? findingsKeyboard(`bl:fpg:${filter ?? 'all'}:`, pageData) : undefined;
      const messageId = query.message?.message_id;
      if (messageId) {
        try {
          await api.editMessageText({
            chat_id: chatId,
            message_id: messageId,
            text,
            parse_mode: 'HTML',
            link_preview_options: { is_disabled: true },
            ...(kb ? { reply_markup: kb } : {}),
          });
          return;
        } catch (err) {
          if (err?.code === 400) return;
        }
      }
      await reply(text, kb ? { reply_markup: kb } : {});
    }),

    'bl:rm:': wrapCallback(async ({ userId, chatId, rest, reply }) => {
      const removed = await removeTarget(chatId, rest);
      await recordAudit({
        actorId: userId,
        chatId,
        action: 'unwatch',
        target: rest,
        outcome: removed ? `ok:target=${removed.id}` : 'not_found',
        now: nowSec(),
      });
      await reply(removed ? `Stopped watching target #<code>${escapeHtml(removed.id)}</code>.` : 'Watched target not found.');
    }),
  },
});
