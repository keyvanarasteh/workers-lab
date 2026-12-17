import { db, cache } from 'sdk';
import { eq, gt, lt } from 'sdk/db';
import { results, settings, deliveries } from '../schema.js';
import { day, report, topics } from './lesson.js';

export function read(name) {
  return db.select().from(settings).where(eq(settings.name, name)).get();
}
export async function save(name, owner, target, value) {
  const row = { owner, target, value, updated: day() };
  await db.insert(settings).values({ name, ...row }).onConflictDoUpdate({target: settings.name, set: row}).run();
}
export const remove = name => db.delete(settings).where(eq(settings.name, name)).run();

export async function record(user, result) {
  const today = day();
  const key = 'decision:' + today + ':' + user + ':' + result.key;
  if (!await cache.add(key, 1, { ttl: 86400 })) return false;
  try {
    await db.insert(results).values({ day: today, topic: result.key, safe: Number(result.correct) }).run();
    return true;
  } catch (error) {
    await cache.delete(key);
    throw error;
  }
}
export async function summary() {
  const rows = topics.map(t => ({key: t.id, total: 0, safe: 0}));
  const answers = await db.select().from(results).where(gt(results.day, day() - 30)).all();
  for (const a of answers) {
    const row = rows.find(r => r.key === a.topic);
    if (row) { row.total++; row.safe += a.safe; }
  }
  return report(rows);
}
export async function forget(id) {
  await db.delete(settings).where(eq(settings.owner, id)).run();
  for (const t of topics) {
    await cache.delete('decision:' + day() + ':' + id + ':' + t.id);
  }
}
export async function sweep() {
  await db.delete(results).where(lt(results.day, day() - 29)).run();
  await db.delete(deliveries).where(lt(deliveries.day, day() - 1)).run();
  await db.delete(settings).where(lt(settings.updated, day() - 89)).run();
}
