-- AuthDiff tables. Findings hold only numbers and booleans as evidence: never bodies, values or tokens.

-- Scope allow-list: exact host, host:port or *.domain. Empty table = every analysis refused (fail closed).
CREATE TABLE IF NOT EXISTS ad_scope (
  host       TEXT PRIMARY KEY,
  added_by   INTEGER NOT NULL,
  added_at   INTEGER NOT NULL
);

-- One analysed batch. cells_json is the Role x Endpoint matrix (verdict per cell), counts_json per verdict.
CREATE TABLE IF NOT EXISTS ad_runs (
  id           TEXT PRIMARY KEY,
  admin_id     INTEGER NOT NULL,
  label        TEXT NOT NULL,
  target_hosts TEXT NOT NULL,
  agent        TEXT NOT NULL,
  roles_json   TEXT NOT NULL,
  counts_json  TEXT NOT NULL,
  cells_json   TEXT NOT NULL,
  source       TEXT NOT NULL,
  created_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ad_runs_admin ON ad_runs(admin_id, created_at);
CREATE INDEX IF NOT EXISTS ad_runs_created ON ad_runs(created_at);

CREATE TABLE IF NOT EXISTS ad_findings (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  run_id        TEXT NOT NULL,
  admin_id      INTEGER NOT NULL,
  req           TEXT NOT NULL,
  verdict       TEXT NOT NULL,
  severity      TEXT NOT NULL,
  owasp         TEXT NOT NULL,
  method        TEXT NOT NULL,
  path_template TEXT NOT NULL,
  role          TEXT NOT NULL,
  owner_role    TEXT,
  evidence_json TEXT NOT NULL,
  triage        TEXT NOT NULL DEFAULT 'new',
  created_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ad_findings_run ON ad_findings(run_id);
CREATE INDEX IF NOT EXISTS ad_findings_admin ON ad_findings(admin_id, created_at);
CREATE INDEX IF NOT EXISTS ad_findings_created ON ad_findings(created_at);

-- Every target-related action and every refusal: who, what, target, result, when.
CREATE TABLE IF NOT EXISTS ad_audit (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_id   INTEGER,
  action     TEXT NOT NULL,
  target     TEXT,
  result     TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ad_audit_actor ON ad_audit(actor_id, created_at);
CREATE INDEX IF NOT EXISTS ad_audit_created ON ad_audit(created_at);

-- Used ingest nonces, kept until the signature window has passed (replay protection).
CREATE TABLE IF NOT EXISTS ad_nonces (
  nonce      TEXT PRIMARY KEY,
  expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ad_nonces_expires ON ad_nonces(expires_at);
