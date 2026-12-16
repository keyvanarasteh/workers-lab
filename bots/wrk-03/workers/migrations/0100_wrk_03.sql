CREATE TABLE IF NOT EXISTS posture_domains (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  chat_id    INTEGER NOT NULL,
  domain     TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE(chat_id, domain)
);

CREATE TABLE IF NOT EXISTS posture_history (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  chat_id    INTEGER NOT NULL,
  domain     TEXT NOT NULL,
  tls_days   INTEGER NOT NULL,
  dns_diff   TEXT NOT NULL,
  hdr_grade  TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
