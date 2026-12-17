CREATE TABLE IF NOT EXISTS roe_scopes (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id   INTEGER NOT NULL,
  domain     TEXT NOT NULL,
  note       TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_roe_scope_owner_domain ON roe_scopes (owner_id, domain);

CREATE TABLE IF NOT EXISTS roe_findings (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id   INTEGER NOT NULL,
  domain     TEXT NOT NULL,
  severity   TEXT NOT NULL,
  title      TEXT NOT NULL,
  source     TEXT NOT NULL DEFAULT 'telegram',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_roe_findings_owner ON roe_findings (owner_id, domain, created_at);
