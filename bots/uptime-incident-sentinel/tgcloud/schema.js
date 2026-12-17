export const TGCLOUD_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS tgcloud_incidents (
  id TEXT PRIMARY KEY,
  target_id TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL,
  state TEXT NOT NULL,
  assigned_to TEXT,
  user_key TEXT
);

CREATE TABLE IF NOT EXISTS tgcloud_checks (
  target_id TEXT PRIMARY KEY,
  last_status TEXT NOT NULL,
  checked_at TEXT NOT NULL
);
`;

export function createMemoryStore() {
  const incidents = new Map();
  const checks = new Map();

  return {
    incidents,
    checks,
    clearUserData(userKey) {
      let removed = 0;
      for (const [id, item] of incidents.entries()) {
        if (item.userKey === userKey) {
          incidents.delete(id);
          removed += 1;
        }
      }
      return removed;
    },
  };
}
