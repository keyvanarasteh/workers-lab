-- Evidence Vault (WPT-08): engagements, scope, sealed evidence, custody chain, transfers, reviewer links, audit log.
-- The audit and custody tables are append-only: the module never runs UPDATE on them. Rows leave only through
-- /forget and the nightly retention cleanup.

CREATE TABLE IF NOT EXISTS ev_engagements (
  code       TEXT PRIMARY KEY,
  title      TEXT NOT NULL,
  created_by INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS ev_scope (
  code       TEXT NOT NULL,
  target     TEXT NOT NULL,
  added_by   INTEGER NOT NULL,
  added_at   INTEGER NOT NULL,
  PRIMARY KEY (code, target)
);

CREATE TABLE IF NOT EXISTS ev_items (
  id         TEXT PRIMARY KEY,
  code       TEXT NOT NULL,
  target     TEXT NOT NULL,
  label      TEXT NOT NULL,
  sha256     TEXT NOT NULL,
  size       INTEGER,
  has_blob   INTEGER NOT NULL DEFAULT 0,
  holder     INTEGER NOT NULL,
  created_by INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ev_items_code ON ev_items (code, created_at);

CREATE TABLE IF NOT EXISTS ev_custody (
  evidence_id TEXT NOT NULL,
  seq         INTEGER NOT NULL,
  action      TEXT NOT NULL,
  actor       INTEGER NOT NULL,
  holder      INTEGER NOT NULL,
  at          INTEGER NOT NULL,
  prev_hash   TEXT NOT NULL,
  hash        TEXT NOT NULL,
  PRIMARY KEY (evidence_id, seq)
);

CREATE TABLE IF NOT EXISTS ev_transfers (
  id          TEXT PRIMARY KEY,
  evidence_id TEXT NOT NULL,
  from_user   INTEGER NOT NULL,
  to_user     INTEGER NOT NULL,
  created_at  INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS ev_links (
  id          TEXT PRIMARY KEY,
  evidence_id TEXT NOT NULL,
  created_by  INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL,
  max_uses    INTEGER NOT NULL,
  uses        INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS ev_audit (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  actor       INTEGER NOT NULL,
  action      TEXT NOT NULL,
  evidence_id TEXT,
  target      TEXT,
  outcome     TEXT NOT NULL,
  at          INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ev_audit_at ON ev_audit (at);
