-- DoH Guard (WRK-30) schema: rules, settings, anonymized query telemetry, admin audit logs, and triage alerts.
-- Privacy invariant: NEVER store raw client IP addresses in any table.

CREATE TABLE IF NOT EXISTS doh_rules (
  domain           TEXT PRIMARY KEY,
  action           TEXT NOT NULL CHECK (action IN ('block', 'allow')),
  category         TEXT NOT NULL DEFAULT 'custom',
  match_subdomains INTEGER NOT NULL DEFAULT 1 CHECK (match_subdomains IN (0, 1)),
  created_by       INTEGER,
  created_at       INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS doh_rules_action ON doh_rules (action);
CREATE INDEX IF NOT EXISTS doh_rules_category ON doh_rules (category);
CREATE INDEX IF NOT EXISTS doh_rules_creator ON doh_rules (created_by);

CREATE TABLE IF NOT EXISTS doh_settings (
  key        TEXT PRIMARY KEY,
  value      TEXT NOT NULL,
  updated_by INTEGER,
  updated_at INTEGER NOT NULL
);

INSERT OR IGNORE INTO doh_settings (key, value, updated_by, updated_at)
VALUES
  ('firewall_mode', 'normal', NULL, 0),
  ('sinkhole_mode', 'zero_ip', NULL, 0);

-- Anonymized query telemetry (profile_hash is an opaque hash; raw client IPs are never persisted).
CREATE TABLE IF NOT EXISTS doh_query_logs (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  domain       TEXT NOT NULL,
  qtype        TEXT NOT NULL,
  decision     TEXT NOT NULL CHECK (decision IN ('ALLOW', 'SINKHOLE', 'NXDOMAIN', 'DENY')),
  matched_rule TEXT,
  category     TEXT,
  profile_hash TEXT NOT NULL,
  created_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS doh_query_logs_created ON doh_query_logs (created_at);
CREATE INDEX IF NOT EXISTS doh_query_logs_decision ON doh_query_logs (decision, created_at);
CREATE INDEX IF NOT EXISTS doh_query_logs_domain ON doh_query_logs (domain);

CREATE TABLE IF NOT EXISTS doh_audit_logs (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_id   INTEGER NOT NULL,
  action     TEXT NOT NULL,
  target     TEXT NOT NULL,
  detail     TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS doh_audit_logs_actor ON doh_audit_logs (actor_id, created_at);
CREATE INDEX IF NOT EXISTS doh_audit_logs_created ON doh_audit_logs (created_at);

CREATE TABLE IF NOT EXISTS doh_alerts (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  domain     TEXT NOT NULL,
  category   TEXT NOT NULL,
  status     TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'allowed', 'locked', 'acked')),
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS doh_alerts_status ON doh_alerts (status, created_at);
CREATE INDEX IF NOT EXISTS doh_alerts_domain ON doh_alerts (domain);
