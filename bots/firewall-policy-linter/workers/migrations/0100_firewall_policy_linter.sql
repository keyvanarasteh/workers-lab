CREATE TABLE IF NOT EXISTS firewall_lint_logs (
  id              INTEGER PRIMARY KEY AUTOINCREMENT,
  chat_id         INTEGER NOT NULL,
  user_id         INTEGER NOT NULL,
  engine          TEXT NOT NULL,
  ruleset_snippet TEXT NOT NULL,
  risk_score      INTEGER NOT NULL,
  severity        TEXT NOT NULL,
  findings_json   TEXT NOT NULL,
  created_at      INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_fw_logs_user ON firewall_lint_logs(user_id, created_at DESC);

CREATE TABLE IF NOT EXISTS firewall_subscribers (
  chat_id    INTEGER PRIMARY KEY,
  added_by   INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
