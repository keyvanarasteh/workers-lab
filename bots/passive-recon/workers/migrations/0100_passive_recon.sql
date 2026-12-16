CREATE TABLE IF NOT EXISTS recon_targets (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  chat_id    INTEGER NOT NULL,
  domain     TEXT NOT NULL,
  added_by   INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE(chat_id, domain)
);

CREATE TABLE IF NOT EXISTS recon_runs (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  chat_id      INTEGER NOT NULL,
  domain       TEXT NOT NULL,
  ct_new_count INTEGER NOT NULL,
  dns_summary  TEXT NOT NULL,
  tls_grade    TEXT NOT NULL,
  created_at   INTEGER NOT NULL
);
