-- WPT-07: os-lab VM & Mobile Lab Telemetry Bridge (MYO062)
-- Stores only sanitized VM job lifecycle events, MobSF static-scan summaries, and audit logs.
-- No raw binaries, APKs, or PII are stored. Cleared by /forget and nightly retention cleanup.

CREATE TABLE IF NOT EXISTS oslab_runs (
  run_id          TEXT PRIMARY KEY,
  vm_id           TEXT NOT NULL,
  platform        TEXT NOT NULL,
  event_type      TEXT NOT NULL,
  status          TEXT NOT NULL,
  app_name        TEXT,
  artifact_sha256 TEXT,
  security_score  INTEGER,
  high_count      INTEGER NOT NULL DEFAULT 0,
  medium_count    INTEGER NOT NULL DEFAULT 0,
  low_count       INTEGER NOT NULL DEFAULT 0,
  summary         TEXT,
  triage_status   TEXT NOT NULL DEFAULT 'new',
  triaged_by      INTEGER,
  triaged_at      INTEGER,
  created_at      INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_oslab_runs_created ON oslab_runs(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_oslab_runs_vm ON oslab_runs(vm_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_oslab_runs_triage ON oslab_runs(triage_status, created_at DESC);

CREATE TABLE IF NOT EXISTS oslab_audit_log (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  actor       TEXT NOT NULL,
  action      TEXT NOT NULL,
  target      TEXT NOT NULL,
  outcome     TEXT NOT NULL,
  detail      TEXT,
  created_at  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_oslab_audit_created ON oslab_audit_log(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_oslab_audit_target ON oslab_audit_log(target, created_at DESC);
