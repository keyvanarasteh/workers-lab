-- Module tables for Firewall Change Gate (WRK-30)

CREATE TABLE IF NOT EXISTS fcg_zones (
  name       TEXT PRIMARY KEY,
  cidr       TEXT NOT NULL,
  trust      TEXT NOT NULL,
  created_by INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS fcg_requests (
  id                 TEXT PRIMARY KEY,
  requester_id       INTEGER NOT NULL,
  chat_id            INTEGER NOT NULL,
  vendor             TEXT NOT NULL,
  action             TEXT NOT NULL,
  src_cidr           TEXT NOT NULL,
  dst_cidr           TEXT NOT NULL,
  proto              TEXT NOT NULL,
  port_spec          TEXT NOT NULL,
  zone_in            TEXT NOT NULL,
  zone_out           TEXT NOT NULL,
  waf_protected      INTEGER NOT NULL DEFAULT 0,
  ttl_hours          INTEGER NOT NULL,
  reason             TEXT NOT NULL,
  rule_hash          TEXT NOT NULL,
  risk_score         INTEGER NOT NULL,
  severity           TEXT NOT NULL,
  required_approvals INTEGER NOT NULL,
  status             TEXT NOT NULL,
  created_at         INTEGER NOT NULL,
  approved_at        INTEGER,
  expires_at         INTEGER,
  closed_at          INTEGER
);

CREATE TABLE IF NOT EXISTS fcg_findings (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  request_id TEXT NOT NULL,
  code       TEXT NOT NULL,
  severity   TEXT NOT NULL,
  points     INTEGER NOT NULL,
  message    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS fcg_approvals (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  request_id TEXT NOT NULL,
  admin_id   INTEGER NOT NULL,
  decision   TEXT NOT NULL,
  note       TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS fcg_audit_log (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_id   INTEGER NOT NULL,
  action     TEXT NOT NULL,
  request_id TEXT,
  severity   TEXT,
  detail     TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_fcg_req_status_exp ON fcg_requests(status, expires_at);
CREATE INDEX IF NOT EXISTS idx_fcg_req_user ON fcg_requests(requester_id);
CREATE INDEX IF NOT EXISTS idx_fcg_findings_req ON fcg_findings(request_id);
CREATE INDEX IF NOT EXISTS idx_fcg_approvals_req ON fcg_approvals(request_id);
CREATE INDEX IF NOT EXISTS idx_fcg_audit_time ON fcg_audit_log(created_at);
