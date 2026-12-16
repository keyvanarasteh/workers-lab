-- Surface Lens (WPT-20 / MYO062) fail-closed scope allow-list, passive snapshots, confidential findings, and immutable audit log.

CREATE TABLE IF NOT EXISTS sl_scope (
  entry      TEXT PRIMARY KEY,
  kind       TEXT NOT NULL CHECK (kind IN ('domain', 'wildcard', 'lab')),
  added_by   INTEGER NOT NULL,
  last_score INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sl_snapshots (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  target       TEXT NOT NULL,
  source       TEXT NOT NULL CHECK (source IN ('passive_get', 'os_lab_ingest', 'offline')),
  actor_id     INTEGER NOT NULL,
  score        INTEGER NOT NULL,
  grade        TEXT NOT NULL,
  headers_json TEXT NOT NULL,
  created_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sl_snapshots_target_idx ON sl_snapshots (target, created_at);
CREATE INDEX IF NOT EXISTS sl_snapshots_actor_idx ON sl_snapshots (actor_id, created_at);

CREATE TABLE IF NOT EXISTS sl_findings (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  target      TEXT NOT NULL,
  actor_id    INTEGER NOT NULL,
  code        TEXT NOT NULL,
  severity    TEXT NOT NULL CHECK (severity IN ('CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO')),
  title       TEXT NOT NULL,
  detail      TEXT NOT NULL,
  remediation TEXT NOT NULL,
  status      TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'confirmed', 'fp', 'resolved')),
  created_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sl_findings_target_idx ON sl_findings (target, status);
CREATE INDEX IF NOT EXISTS sl_findings_actor_idx ON sl_findings (actor_id, created_at);

CREATE TABLE IF NOT EXISTS sl_audit_log (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_id   INTEGER NOT NULL,
  action     TEXT NOT NULL,
  target     TEXT NOT NULL,
  decision   TEXT NOT NULL CHECK (decision IN ('ALLOW', 'DENY')),
  detail     TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sl_audit_log_actor_idx ON sl_audit_log (actor_id, created_at);
