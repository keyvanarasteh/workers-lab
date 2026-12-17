import { cache, db, tasks } from 'sdk';
import { eq } from 'sdk/db';
import { targets } from '../schema.js';
import { send } from '../lib/engine/bot.js';
import { UserError } from '../lib/engine/validate.js';
import {
  formatDriftAlert, listScopeDomains, nowSec, recordAudit,
  saveFindings, scanBundleUrl, updateTargetScanState,
} from '../lib/scanner.js';

async function sendAlertWithRetry(targetId, alertPayload, sendFn) {
  try {
    await sendFn(alertPayload.chatId, formatDriftAlert(alertPayload));
  } catch (e) {
    const wait = e?.parameters?.retry_after;
    if (wait) {
      await tasks.enqueue('scanTarget', { targetId, alertPayload }, { delay: wait });
      return;
    }
    console.warn('drift alert failed', e?.code ?? e?.message ?? String(e));
  }
}

export async function runScanTarget(input = {}, sendFn = send) {
  if (input?.alertPayload) {
    await sendAlertWithRetry(input.targetId ?? input.alertPayload.targetId, input.alertPayload, sendFn);
    return;
  }
  if (!input?.targetId) return;

  const target = await db.select().from(targets).where(eq(targets.id, input.targetId)).get();
  if (!target) return;

  const now = nowSec();
  const scopeRules = await listScopeDomains();
  let res;
  try {
    res = await scanBundleUrl(target.url, scopeRules);
  } catch (err) {
    const outcome = err instanceof UserError ? `denied:${err.message.slice(0, 80)}` : 'error:fetch_failed';
    await recordAudit({ actorId: target.addedBy, chatId: target.chatId, action: 'cron_scan', target: target.url, outcome, now });
    return;
  }

  const prevSha = target.lastSha256 ?? '';
  const drifted = Boolean(prevSha && prevSha !== res.sha256);

  await updateTargetScanState(target, res, drifted, now);

  if (drifted || !prevSha) {
    await saveFindings({
      targetId: target.id,
      chatId: target.chatId,
      url: target.url,
      list: res.findings,
      now,
    });
  }

  await recordAudit({
    actorId: target.addedBy,
    chatId: target.chatId,
    action: 'cron_scan',
    target: target.url,
    outcome: drifted ? `drift:${res.sha256.slice(0, 12)}` : `unchanged:${res.sha256.slice(0, 12)}`,
    now,
  });

  if (!drifted) return;

  const dedupKey = `bl:drift:${target.id}:${res.sha256.slice(0, 16)}`;
  let shouldAlert = true;
  try {
    shouldAlert = await cache.add(dedupKey, 1, { ttl: 86_400 });
  } catch (err) {
    console.warn('cache.add failed', err?.message ?? String(err));
  }
  if (!shouldAlert) return;

  const alertPayload = {
    chatId: target.chatId,
    targetId: target.id,
    url: res.url,
    prevSha,
    nextSha: res.sha256,
    secretCount: res.secretCount,
    xssCount: res.xssCount,
    sourcemapExposed: res.sourcemapExposed,
  };
  await sendAlertWithRetry(target.id, alertPayload, sendFn);
}

export default async function (input = {}) {
  await runScanTarget(input);
}
