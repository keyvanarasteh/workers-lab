-- BundleLens (WPT-20) schema: scope allow-list, watched JS bundle targets, masked findings, and audit trail.

CREATE TABLE IF NOT EXISTS bl_scope (
  domain     TEXT PRIMARY KEY,
  added_by   INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS bl_targets (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  chat_id           INTEGER NOT NULL,
  url               TEXT NOT NULL,
  host              TEXT NOT NULL,
  added_by          INTEGER NOT NULL,
  last_sha256       TEXT,
  last_size         INTEGER NOT NULL DEFAULT 0,
  last_status       INTEGER NOT NULL DEFAULT 0,
  sourcemap_url     TEXT,
  sourcemap_exposed INTEGER NOT NULL DEFAULT 0,
  drift_count       INTEGER NOT NULL DEFAULT 0,
  last_scanned_at   INTEGER,
  created_at        INTEGER NOT NULL,
  UNIQUE(chat_id, url)
);
CREATE INDEX IF NOT EXISTS idx_bl_targets_chat ON bl_targets (chat_id, id);

CREATE TABLE IF NOT EXISTS bl_findings (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  target_id      INTEGER,
  chat_id        INTEGER NOT NULL,
  url            TEXT NOT NULL,
  category       TEXT NOT NULL,
  rule_id        TEXT NOT NULL,
  severity       TEXT NOT NULL,
  line_no        INTEGER NOT NULL DEFAULT 0,
  masked_preview TEXT NOT NULL,
  created_at     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_bl_findings_chat ON bl_findings (chat_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_bl_findings_target ON bl_findings (target_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_bl_findings_created ON bl_findings (created_at);

CREATE TABLE IF NOT EXISTS bl_audit_log (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_id   TEXT NOT NULL,
  chat_id    INTEGER NOT NULL,
  action     TEXT NOT NULL,
  target     TEXT NOT NULL,
  outcome    TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_bl_audit_created ON bl_audit_log (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_bl_audit_chat ON bl_audit_log (chat_id, created_at DESC);
