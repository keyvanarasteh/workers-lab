/** A real SQLite database behind the D1 calls this module makes, with the bot's own migrations applied. */
// @ts-expect-error the root typecheck has no Node types; the test runner is Node
import { readFileSync } from 'node:fs';
// @ts-expect-error the root typecheck has no Node types; the test runner is Node
import { DatabaseSync } from 'node:sqlite';

const MIGRATIONS = ['0001_engine.sql', '0002_seen_updates.sql', '0100_firewall_log_alarm.sql'];

type Row = Record<string, unknown>;
interface SqliteDb {
  exec(sql: string): void;
  prepare(sql: string): { all(...p: unknown[]): unknown[]; run(...p: unknown[]): { changes: number | bigint } };
}

class Statement {
  constructor(
    private readonly db: SqliteDb, readonly sql: string, private readonly binds: unknown[] = [],
    private readonly counted: () => void = () => {},
  ) {}

  bind(...b: unknown[]) { return new Statement(this.db, this.sql, b, this.counted); }

  exec(): { results: Row[]; meta: { changes: number } } {
    const params = this.binds.map((v) => (v === undefined ? null : v));
    const st = this.db.prepare(this.sql);
    if (/^\s*select\b|\breturning\b/i.test(this.sql)) {
      const results = (st.all(...params) as Row[]).map((r) => ({ ...r }));
      return { results, meta: { changes: results.length } };
    }
    return { results: [], meta: { changes: Number(st.run(...params).changes) } };
  }

  async first<T = Row>(): Promise<T | null> { this.counted(); return (this.exec().results[0] as T | undefined) ?? null; }
  async all<T = Row>() { this.counted(); return this.exec() as unknown as { results: T[]; meta: { changes: number } }; }
  async run() { this.counted(); return this.exec(); }
}

/** `queries` counts D1 queries the way Cloudflare does: one per first/all/run, and one per db.batch(). */
export function sqliteD1(): D1Database & { raw: SqliteDb; queries: number } {
  const db: SqliteDb = new DatabaseSync(':memory:');
  for (const f of MIGRATIONS) db.exec(readFileSync(`bots/firewall-log-alarm/workers/migrations/${f}`, 'utf8'));
  const d1 = {
    raw: db,
    queries: 0,
    prepare: (sql: string) => new Statement(db, sql, [], () => { d1.queries++; }),
    batch: async (list: Statement[]) => { d1.queries++; return list.map((s) => s.exec()); },
  };
  return d1 as unknown as D1Database & { raw: SqliteDb; queries: number };
}

export function memoryKv(): KVNamespace & { map: Map<string, string>; gets: number; puts: number; failPuts: boolean } {
  const map = new Map<string, string>();
  const kv = {
    map, gets: 0, puts: 0, failPuts: false,
    async get(k: string) { kv.gets++; return map.get(k) ?? null; },
    async put(k: string, v: string) {
      if (kv.failPuts) throw new Error('KV put() limit exceeded for the day.');
      kv.puts++;
      map.set(k, v);
    },
    async delete(k: string) { map.delete(k); },
  };
  return kv as unknown as KVNamespace & { map: Map<string, string>; gets: number; puts: number; failPuts: boolean };
}
