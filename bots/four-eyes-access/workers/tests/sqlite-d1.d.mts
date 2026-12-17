export function sqliteD1(migrationFiles?: string[]): D1Database & {
  raw: { exec(sql: string): void; prepare(sql: string): { all(...p: unknown[]): unknown[]; get(...p: unknown[]): unknown } };
};
