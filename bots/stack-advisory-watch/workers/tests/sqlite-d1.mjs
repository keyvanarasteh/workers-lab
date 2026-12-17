/** A D1Database on node:sqlite, so the module's real SQL (RETURNING, ON CONFLICT, triggers) runs in tests. */
import { readFileSync } from 'node:fs';
import { DatabaseSync } from 'node:sqlite';

const norm = (v) => (v === undefined ? null : typeof v === 'boolean' ? Number(v) : v);

export function sqliteD1(migrationFiles = []) {
  const raw = new DatabaseSync(':memory:');
  for (const f of migrationFiles) raw.exec(readFileSync(f, 'utf8'));
  const statement = (sql, binds = []) => {
    const run = () => {
      const r = raw.prepare(sql).run(...binds);
      return { success: true, meta: { changes: Number(r.changes), last_row_id: Number(r.lastInsertRowid) } };
    };
    const st = {
      bind: (...b) => statement(sql, b.map(norm)),
      first: async () => raw.prepare(sql).get(...binds) ?? null,
      all: async () => ({ success: true, results: raw.prepare(sql).all(...binds), meta: {} }),
      run: async () => run(),
      _run: run,
    };
    return st;
  };
  return {
    raw,
    prepare: (sql) => statement(sql),
    batch: async (stmts) => {
      raw.exec('BEGIN');
      try {
        const out = stmts.map((s) => s._run());
        raw.exec('COMMIT');
        return out;
      } catch (e) {
        raw.exec('ROLLBACK');
        throw e;
      }
    },
    exec: async (sql) => (raw.exec(sql), { count: 0, duration: 0 }),
  };
}
