-- Origin Shield (WRK-30) domain allow-list, passive cloaking audits, Cloudflare CIDR baselines, and audit trail.

CREATE TABLE IF NOT EXISTS os_domains (
  domain      TEXT PRIMARY KEY,
  added_by    INTEGER NOT NULL,
  last_score  INTEGER,
  last_grade  TEXT,
  muted_until INTEGER NOT NULL DEFAULT 0,
  created_at  INTEGER NOT NULL,
  updated_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS os_audits (
  id            INTEGER PRIMARY KEY AUTOINCREMENT,
  domain        TEXT NOT NULL,
  actor_id      INTEGER NOT NULL,
  score         INTEGER NOT NULL,
  grade         TEXT NOT NULL,
  cloaked       INTEGER NOT NULL,
  findings_json TEXT NOT NULL,
  created_at    INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS os_audits_domain_idx ON os_audits (domain, created_at);
CREATE INDEX IF NOT EXISTS os_audits_actor_idx ON os_audits (actor_id, created_at);

CREATE TABLE IF NOT EXISTS os_cidr_snapshots (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  sha256      TEXT NOT NULL,
  ipv4_count  INTEGER NOT NULL,
  ipv6_count  INTEGER NOT NULL,
  cidrs_json  TEXT NOT NULL,
  created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS os_audit_log (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_id    INTEGER NOT NULL,
  action      TEXT NOT NULL,
  target      TEXT NOT NULL,
  decision    TEXT NOT NULL,
  detail      TEXT NOT NULL,
  created_at  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS os_audit_log_actor_idx ON os_audit_log (actor_id, created_at);
