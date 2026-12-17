-- WRK-11: Public Repo Secret-Leak Sentinel & Signed Relay
CREATE TABLE IF NOT EXISTS sentinel_alerts (
  id           TEXT PRIMARY KEY,
  delivery_id  TEXT NOT NULL,
  repo         TEXT NOT NULL,
  branch       TEXT NOT NULL,
  commit_sha   TEXT NOT NULL,
  commit_url   TEXT NOT NULL,
  author       TEXT NOT NULL,
  rule_id      TEXT NOT NULL,
  severity     TEXT NOT NULL,
  file_path    TEXT NOT NULL,
  masked_match TEXT NOT NULL,
  status       TEXT NOT NULL DEFAULT 'open',
  relayed_at   INTEGER,
  created_at   INTEGER NOT NULL,
  updated_at   INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_sentinel_alerts_created
  ON sentinel_alerts(created_at DESC);

CREATE TABLE IF NOT EXISTS sentinel_subscribers (
  chat_id    INTEGER PRIMARY KEY,
  created_at INTEGER NOT NULL
);
