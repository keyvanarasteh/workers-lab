-- API Spec Auditor (WPT-20, MYO062)
-- All engagement scopes, registered specs, snapshots, findings, and audit logs.
-- Every table is keyed by owner_id so /forget can completely delete a user's records.

CREATE TABLE IF NOT EXISTS asa_scopes (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id   INTEGER NOT NULL,
  pattern    TEXT NOT NULL,
  note       TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  UNIQUE(owner_id, pattern)
);

CREATE TABLE IF NOT EXISTS asa_specs (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id    INTEGER NOT NULL,
  name        TEXT NOT NULL,
  source_url  TEXT NOT NULL DEFAULT '',
  spec_kind   TEXT NOT NULL DEFAULT 'openapi',
  last_hash   TEXT NOT NULL DEFAULT '',
  last_run_at INTEGER NOT NULL DEFAULT 0,
  created_at  INTEGER NOT NULL,
  UNIQUE(owner_id, name)
);

CREATE TABLE IF NOT EXISTS asa_snapshots (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id       INTEGER NOT NULL,
  spec_name      TEXT NOT NULL,
  spec_kind      TEXT NOT NULL,
  spec_hash      TEXT NOT NULL,
  endpoint_count INTEGER NOT NULL DEFAULT 0,
  summary_json   TEXT NOT NULL,
  created_at     INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_asa_snapshots_spec
  ON asa_snapshots (owner_id, spec_name, created_at DESC);

CREATE TABLE IF NOT EXISTS asa_findings (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id    INTEGER NOT NULL,
  spec_name   TEXT NOT NULL,
  rule_id     TEXT NOT NULL,
  owasp       TEXT NOT NULL,
  severity    TEXT NOT NULL,
  endpoint    TEXT NOT NULL,
  title       TEXT NOT NULL,
  detail      TEXT NOT NULL,
  remediation TEXT NOT NULL,
  status      TEXT NOT NULL DEFAULT 'open',
  fingerprint TEXT NOT NULL,
  created_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL,
  UNIQUE(owner_id, spec_name, fingerprint)
);

CREATE INDEX IF NOT EXISTS idx_asa_findings_owner
  ON asa_findings (owner_id, severity, status);

CREATE TABLE IF NOT EXISTS asa_audit_log (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id   INTEGER NOT NULL,
  actor_id   INTEGER NOT NULL,
  action     TEXT NOT NULL,
  target     TEXT NOT NULL,
  outcome    TEXT NOT NULL,
  detail     TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_asa_audit_log_time
  ON asa_audit_log (owner_id, created_at DESC);
