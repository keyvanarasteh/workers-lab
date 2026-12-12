// @ts-expect-error the root typecheck has no Node types; the test runner is Node
import { readFileSync } from 'node:fs';
// @ts-expect-error the root typecheck has no Node types; the test runner is Node
import { DatabaseSync } from 'node:sqlite';

/** `hub_cache` in a real SQLite database, built from its migration (tests run from the repository root). */
export function cacheDb(): D1Database {
  const sql = new DatabaseSync(':memory:');
  sql.exec(readFileSync('lab/hub/workers/migrations/0103_hub_cache.sql', 'utf8'));
  return {
    prepare(query: string) {
      let binds: unknown[] = [];
      const statement = {
        bind(...values: unknown[]) { binds = values; return statement; },
        // other tables are not modelled: they read as empty and ignore writes
        async first() { return query.includes('hub_cache') ? (sql.prepare(query).get(...binds) ?? null) : null; },
        async all() { return { results: [] }; },
        async run() { if (query.includes('hub_cache')) sql.prepare(query).run(...binds); return { meta: { changes: 0 } }; },
      };
      return statement;
    },
  } as unknown as D1Database;
}
