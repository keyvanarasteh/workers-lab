import { db, cache } from 'sdk';
import { eq, gt, lt } from 'sdk/db';
import { results, settings, deliveries } from '../schema.js';
import { day, report, topics } from './lesson.js';
import { UserError } from './engine/validate.js';

export function read(name) {
  return db.select().from(settings).where(eq(settings.name, name)).get();
}
export async function save(name, owner, target, value) {
  const row = { owner, target, value, updated: day() };
  await db.insert(settings).values({ name, ...row }).onConflictDoUpdate({target: settings.name, set: row}).run();
}
export const remove = name => db.delete(settings).where(eq(settings.name, name)).run();

async function exclusive(user, operation) {
  const lock = 'writing:' + user;
  if (!await cache.add(lock, 1, {ttl: 30})) throw new UserError('İşlem sürüyor. Kısa süre sonra tekrar dene.');
  try {
    return await operation();
  } finally {
    await cache.delete(lock);
  }
}
export function record(user, result) {
  return exclusive(user, async () => {
    const today = day();
    const key = 'decision:' + today + ':' + user + ':' + result.key;
    const ttl = Math.max(1, Math.ceil((today + 1) * 86400 - Date.now() / 1000));
    // A pending insert keeps its anonymous row ID across timeouts. After success,
    // replace it with a flag so the cache cannot link the user to the answer.
    let id = await cache.get(key);
    if (id === 1) return false;
    if (id == null) {
      // Non-secret positive SQLite key. Check for collisions before reserving it.
      id = 2 + Math.floor(Math.random() * 2 ** 52);
      if (await db.select().from(results).where(eq(results.id, id)).get()) throw new UserError('Tekrar dene.');
      if (!await cache.add(key, id, {ttl})) return false;
    }
    const present = await db.select().from(results).where(eq(results.id, id)).get();
    if (!present) {
      await db.insert(results).values({id, day:today, topic:result.key, safe:Number(result.correct)})
        .onConflictDoUpdate({target:results.id, set:{id}}).run();
    }
    await cache.set(key, 1, {ttl});
    return !present;
  });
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
export function forget(id) {
  return exclusive(id, async () => {
    await db.delete(settings).where(eq(settings.owner, id)).run();
    const today = day();
    for (const date of [today, today - 1]) {
      for (const t of topics) await cache.delete('decision:' + date + ':' + id + ':' + t.id);
    }
    for (const prefix of ['rl:msg:', 'rl:cb:', 'rl:app:', 'forget:']) await cache.delete(prefix + id);
  });
}
export async function sweep() {
  await db.delete(results).where(lt(results.day, day() - 29)).run();
  await db.delete(deliveries).where(lt(deliveries.day, day() - 1)).run();
  await db.delete(settings).where(lt(settings.updated, day() - 89)).run();
}
