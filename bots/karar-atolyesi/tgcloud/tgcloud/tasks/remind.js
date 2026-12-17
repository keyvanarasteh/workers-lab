import { db } from 'sdk';
import { eq } from 'sdk/db';
import { isAdmin } from '../lib/engine/admin.js';
import { send } from '../lib/engine/bot.js';
import { day, weekday, tip } from '../lib/lesson.js';
import { read } from '../lib/store.js';
import { deliveries } from '../schema.js';

export default async function remind() {
  const job = await read('reminder');
  if (!job || job.updated <= day()-90 || job.value !== String(weekday()) || !await isAdmin(job.owner)) return;
  const today = day();
  if (await db.select().from(deliveries).where(eq(deliveries.day, today)).get()) return;
  // The unique day must be claimed BEFORE sending, even if two schedules overlap.
  await db.insert(deliveries).values({day: today}).run();
  const current = await read('reminder');
  if (!current || current.target !== job.target || current.value !== job.value ||
      current.owner !== job.owner || !await isAdmin(current.owner)) return;
  await send(job.target, tip);
}
