CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY,
  target_id TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'sev2',
  state TEXT NOT NULL DEFAULT 'open',
  assigned_to TEXT,
  created_by TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS target_checks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  target_id TEXT NOT NULL,
  status TEXT NOT NULL,
  checked_at TEXT NOT NULL
);
