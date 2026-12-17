import { kv } from 'sdk';
import { db, gt } from 'sdk/db';
import { inspections } from '../schema.js';
import { ADMIN_KEY, normalizeIds } from '../lib/engine/admin.js';
import { send } from '../lib/engine/bot.js';
import { nowSec } from '../lib/store.js';

export default async function () {
  const since = nowSec() - 86_400;
  const rows = await db.select().from(inspections).where(gt(inspections.createdAt, since)).all();
  if (!rows.length) return;

  let allow = 0;
  let warn = 0;
  let block = 0;
  for (const r of rows) {
    if (r.decision === 'ALLOW') allow++;
    else if (r.decision === 'WARN') warn++;
    else if (r.decision === 'BLOCK') block++;
  }
  if (allow + warn + block === 0) return;

  const text = `🧱 <b>SkillWall — 24h</b>\n✅ ALLOW ${allow} · ⚠️ WARN ${warn} · ⛔ BLOCK ${block}`;
  for (const adminId of normalizeIds(await kv.get(ADMIN_KEY))) {
    try {
      await send(adminId, text);
    } catch (e) {
      console.warn('skillwall summary failed', String(e));
    }
  }
}
