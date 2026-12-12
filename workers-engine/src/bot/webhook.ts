import { errorText, json, log, problem, readJson, safeEqual, type Handler } from '../edge';
import type { Env } from '../env';
import { allowedUpdates, handlerFor } from '../handlers';
import { contextFor, currentBot } from '../lib/context';
import { claimUpdate } from '../lib/seen';
import type { Update, UpdateType } from './types';

/**
 * POST /tg/webhook. Three checks, then answer 200 fast and do the work in waitUntil:
 *   1. the secret token Telegram echoes back (set in setWebhook), compared in constant time; no secret = closed;
 *   2. a size cap on the body;
 *   3. update_id seen before? Telegram retries on any non-2xx, so the same update can arrive twice.
 */
export const handleWebhook: Handler<Env> = async (req, env, ctx) => {
  const secret = req.headers.get('x-telegram-bot-api-secret-token') ?? '';
  if (!env.TELEGRAM_WEBHOOK_SECRET || !safeEqual(secret, env.TELEGRAM_WEBHOOK_SECRET)) return problem(401, 'Bad secret token');

  const update = await readJson<Update>(req, 1_000_000);
  if (typeof update.update_id !== 'number') return problem(400, 'Not an update');

  if (!(await claimUpdate(env.DB, update.update_id))) return json({ ok: true, duplicate: true });

  ctx.waitUntil(dispatch(update, env, ctx));
  return json({ ok: true });
};

export async function dispatch(update: Update, env: Env, ctx: ExecutionContext): Promise<void> {
  const type = (Object.keys(update) as (keyof Update)[]).find((k) => k !== 'update_id') as UpdateType | undefined;
  if (!type || !allowedUpdates(currentBot()).includes(type)) return; // Telegram should not have sent it
  try {
    await handlerFor(type)(update[type], contextFor(env, ctx, update));
  } catch (err) {
    log('error', 'handler failed', { type, updateId: update.update_id, error: errorText(err) });
  }
}
