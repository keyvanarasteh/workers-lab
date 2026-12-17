// An in-memory SQLite database behind the part of the D1 API AuthDiff uses, built from this bot's own
// migrations, so the tests run the real SQL. Tests run from the repository root.
// @ts-expect-error the root typecheck has no Node types; the test runner is Node
import { readdirSync, readFileSync } from 'node:fs';
// @ts-expect-error the root typecheck has no Node types; the test runner is Node
import { DatabaseSync } from 'node:sqlite';

const MIGRATIONS = 'bots/authdiff/workers/migrations';

export function memoryD1() {
  const sql = new DatabaseSync(':memory:');
  for (const f of (readdirSync(MIGRATIONS) as string[]).filter((n) => n.endsWith('.sql')).sort()) {
    sql.exec(readFileSync(`${MIGRATIONS}/${f}`, 'utf8'));
  }
  const norm = (v: unknown) => (v === undefined ? null : typeof v === 'boolean' ? Number(v) : v);

  const prepare = (query: string) => {
    let binds: unknown[] = [];
    const stmt = {
      bind(...values: unknown[]) {
        binds = values.map(norm);
        return stmt;
      },
      async first<T>(col?: string): Promise<T | null> {
        const row = sql.prepare(query).get(...binds) as Record<string, unknown> | undefined;
        if (!row) return null;
        return (col ? row[col] : { ...row }) as T;
      },
      async all<T>() {
        return { results: (sql.prepare(query).all(...binds) as object[]).map((r) => ({ ...r })) as T[] };
      },
      async run() {
        const r = sql.prepare(query).run(...binds) as { changes: number | bigint };
        return { meta: { changes: Number(r.changes) } };
      },
    };
    return stmt;
  };

  const db = {
    prepare,
    async batch(stmts: { run(): Promise<unknown> }[]) {
      const out = [];
      for (const s of stmts) out.push(await s.run());
      return out;
    },
  };
  const rows = <T = Record<string, unknown>>(query: string, ...binds: unknown[]) =>
    (sql.prepare(query).all(...binds.map(norm)) as object[]).map((r) => ({ ...r })) as T[];
  const exec = (query: string, ...binds: unknown[]) => sql.prepare(query).run(...binds.map(norm));
  return { db: db as unknown as D1Database, rows, exec };
}
