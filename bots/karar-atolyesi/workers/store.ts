import { day, report, type Result } from '../tgcloud/tgcloud/lib/lesson.js';

type Setting = {owner:number; target:number; value:string; updated:number};
export const read = (db:D1Database, key:string) =>
  db.prepare('SELECT * FROM ka_settings WHERE name=?').bind(key).first<Setting>();

export function save(db:D1Database, name:string, owner:number, target:number, value:string) {
  return db.prepare('INSERT OR REPLACE INTO ka_settings(name, owner, target, value, updated) VALUES(?,?,?,?,?)')
    .bind(name, owner, target, value, day()).run();
}

export async function record(db:D1Database, member:number, result:Result, source:'app'|'callback_query') {
  // D1 batch is a transaction. The counter changes only if the unique claim is absent.
  const today = day();
  // Both transports already passed rateLimit. A concurrent /forget removes that
  // request's counter. Check it in the same transaction as both writes.
  const counter = source + ':' + member;
  const commands = [
    db.prepare(`INSERT INTO ka_totals(day,topic,total,safe)
      SELECT ?,?,1,? WHERE EXISTS (SELECT 1 FROM counters WHERE key=?) AND NOT EXISTS
        (SELECT 1 FROM ka_claims WHERE day=? AND member=? AND topic=?)
      ON CONFLICT(day,topic) DO UPDATE SET total=total+1, safe=safe+excluded.safe`)
      .bind(today,result.key,Number(result.correct),counter,today,member,result.key),
    db.prepare(`INSERT OR IGNORE INTO ka_claims(day,member,topic)
      SELECT ?,?,? WHERE EXISTS (SELECT 1 FROM counters WHERE key=?)`)
      .bind(today,member,result.key,counter),
  ];
  const [, claim] = await db.batch(commands);
  return claim?.meta.changes === 1;
}

export async function summary(db:D1Database) {
  const { results } = await db.prepare(`SELECT topic AS key, SUM(total) AS total, SUM(safe) AS safe
      FROM ka_totals WHERE day>? GROUP BY topic ORDER BY topic`).bind(day()-30)
    .all<{key:string;total:number;safe:number}>();
  return report(results);
}

export async function forget(db:D1Database, id:number) {
  await db.batch([
    db.prepare('DELETE FROM ka_settings WHERE owner=?').bind(id),
    db.prepare('DELETE FROM ka_claims WHERE member=?').bind(id),
    db.prepare("DELETE FROM counters WHERE key IN (?,?,?, ?,?)")
      .bind('message:'+id, 'callback_query:'+id, 'app:'+id, 'warned:message:'+id, 'warned:callback_query:'+id),
  ]);
}

export async function cleanup(db:D1Database) {
  const today = day();
  await db.batch([
    db.prepare('DELETE FROM ka_totals WHERE day<=?').bind(today-30),
    db.prepare('DELETE FROM ka_claims WHERE day<?').bind(today),
    db.prepare('DELETE FROM ka_settings WHERE updated<=?').bind(today-90),
    db.prepare('DELETE FROM ka_dispatch WHERE day<?').bind(today-1),
    db.prepare('DELETE FROM users WHERE seen_at<? AND banned=0').bind((today-30)*86400),
    db.prepare('DELETE FROM seen_updates WHERE seen_at<?').bind((today-1)*86400),
    db.prepare('DELETE FROM counters WHERE win<?').bind((today-1)*1440),
    db.prepare('DELETE FROM sessions WHERE expires_at<=?').bind(today*86400),
  ]);
}
