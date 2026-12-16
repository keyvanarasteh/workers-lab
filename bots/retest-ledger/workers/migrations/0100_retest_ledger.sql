-- Retest Ledger schema (MYO062 WPT-20): authorized engagement scope, confidential findings,
-- passive retest runs, single-use lab ingest nonces, and target-touching audit log.

CREATE TABLE IF NOT EXISTS rl_scope (
  domain     TEXT PRIMARY KEY,
  note       TEXT NOT NULL DEFAULT '',
  added_by   INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS rl_findings (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  title         TEXT NOT NULL,
  severity      TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  check_kind    TEXT NOT NULL,
  target_url    TEXT NOT NULL,
  status        TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'fixed', 'regressed')),
  baseline_hash TEXT NOT NULL,
  last_hash     TEXT NOT NULL DEFAULT '',
  last_detail   TEXT NOT NULL DEFAULT '',
  created_by    INTEGER NOT NULL,
  created_at    INTEGER NOT NULL,
  checked_at    INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS rl_findings_status_checked ON rl_findings (status, checked_at);

CREATE TABLE IF NOT EXISTS rl_runs (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  finding_id    INTEGER NOT NULL,
  verdict       TEXT NOT NULL,
  evidence_hash TEXT NOT NULL,
  detail        TEXT NOT NULL,
  actor_id      INTEGER NOT NULL,
  created_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS rl_runs_finding_time ON rl_runs (finding_id, created_at);

CREATE TABLE IF NOT EXISTS rl_nonces (
  nonce      TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS rl_nonces_exp ON rl_nonces (expires_at);

CREATE TABLE IF NOT EXISTS rl_audit_log (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_id   INTEGER NOT NULL,
  action     TEXT NOT NULL,
  target     TEXT NOT NULL,
  detail     TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS rl_audit_time ON rl_audit_log (created_at);
