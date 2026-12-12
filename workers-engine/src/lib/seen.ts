import { errorText, log } from '../edge';
import { nowSec } from './context';

/**
 * Claim an update id. false = it was handled before. One INSERT, so two deliveries at once cannot both win.
 * A database error lets the update through: a rare double reply is better than a silent bot.
 */
export async function claimUpdate(db: D1Database, updateId: number): Promise<boolean> {
  try {
    const res = await db
      .prepare('INSERT INTO seen_updates (update_id, seen_at) VALUES (?, ?) ON CONFLICT(update_id) DO NOTHING')
      .bind(updateId, nowSec())
      .run();
    return res.meta.changes > 0;
  } catch (err) {
    log('warn', 'update de-dup unavailable', { updateId, error: errorText(err) });
    return true;
  }
}

/** Nightly: Telegram retries for at most a day. */
export async function sweepUpdates(db: D1Database): Promise<number> {
  const res = await db.prepare('DELETE FROM seen_updates WHERE seen_at < ?').bind(nowSec() - 86_400).run();
  return res.meta.changes;
}
