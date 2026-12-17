-- stack-advisory-watch: scope-gated, passive advisory / PoC / CVE correlation for a declared engagement stack.

-- An authorised engagement. Nothing is watched until it has a scope (fail closed).
CREATE TABLE IF NOT EXISTS saw_engagements (
  slug       TEXT PRIMARY KEY,
  name       TEXT NOT NULL,
  alert_chat INTEGER,               -- where alerts go; set with /watch by an admin
  active     INTEGER NOT NULL DEFAULT 1,
  created_by INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

-- Scope allow-list: domains (suffix match) and CIDRs you own or are authorised to test.
CREATE TABLE IF NOT EXISTS saw_scope (
  engagement TEXT NOT NULL,
  kind       TEXT NOT NULL CHECK (kind IN ('domain', 'cidr')),
  value      TEXT NOT NULL,
  added_by   INTEGER NOT NULL,
  added_at   INTEGER NOT NULL,
  PRIMARY KEY (engagement, value)
);

-- The declared technology stack: one package version on one in-scope asset.
CREATE TABLE IF NOT EXISTS saw_stack (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  engagement TEXT NOT NULL,
  asset      TEXT NOT NULL,
  ecosystem  TEXT NOT NULL,
  package    TEXT NOT NULL,
  version    TEXT NOT NULL,
  tier       INTEGER NOT NULL DEFAULT 2 CHECK (tier BETWEEN 1 AND 3),  -- 1 = crown jewel
  added_by   INTEGER NOT NULL,
  added_at   INTEGER NOT NULL,
  UNIQUE (engagement, asset, ecosystem, package, version)
);

-- One advisory matched to one stack component. The primary key is the de-duplication: alert once.
CREATE TABLE IF NOT EXISTS saw_findings (
  engagement   TEXT NOT NULL,
  component_id INTEGER NOT NULL,
  vuln_id      TEXT NOT NULL,
  aliases      TEXT NOT NULL DEFAULT '',
  summary      TEXT NOT NULL DEFAULT '',
  severity     TEXT NOT NULL DEFAULT 'UNKNOWN',
  kev          INTEGER NOT NULL DEFAULT 0,
  poc          INTEGER NOT NULL DEFAULT 0,
  score        INTEGER NOT NULL DEFAULT 0,
  status       TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'ack', 'ignored', 'fixed')),
  first_seen   INTEGER NOT NULL,
  updated_at   INTEGER NOT NULL,
  PRIMARY KEY (engagement, component_id, vuln_id)
);
CREATE INDEX IF NOT EXISTS saw_findings_rank ON saw_findings (engagement, status, score);

-- CVE ids on CISA's Known Exploited Vulnerabilities list, refreshed daily.
CREATE TABLE IF NOT EXISTS saw_kev (
  cve_id     TEXT PRIMARY KEY,
  added      TEXT NOT NULL
);

-- Who did what to which target, when (MYO062 rule 5).
CREATE TABLE IF NOT EXISTS saw_audit (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  at         INTEGER NOT NULL,
  actor_id   INTEGER NOT NULL,
  engagement TEXT,
  action     TEXT NOT NULL,
  target     TEXT
);
CREATE INDEX IF NOT EXISTS saw_audit_at ON saw_audit (engagement, at);
