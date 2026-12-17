import { db, tasks } from 'sdk';
import { asc, gt } from 'sdk/db';
import { targets } from '../schema.js';

const BATCH = 9;

export default async function (input = {}) {
  let query = db.select().from(targets);
  if (input?.cursor) query = query.where(gt(targets.id, input.cursor));
  const rows = await query.orderBy(asc(targets.id)).limit(BATCH + 1).all();
  if (!rows.length) return;

  const slice = rows.slice(0, BATCH);
  for (const t of slice) {
    await tasks.enqueue('scanTarget', { targetId: t.id });
  }
  if (rows.length > BATCH) {
    await tasks.enqueue('checkDrift', { cursor: slice[slice.length - 1].id });
  }
}
