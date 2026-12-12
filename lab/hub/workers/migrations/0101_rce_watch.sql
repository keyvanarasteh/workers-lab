CREATE TABLE IF NOT EXISTS rce_subscriptions (
  chat_id    INTEGER PRIMARY KEY,
  min_cvss   REAL NOT NULL DEFAULT 9.0,
  created_at INTEGER NOT NULL
);
