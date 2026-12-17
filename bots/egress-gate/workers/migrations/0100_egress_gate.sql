-- egress-gate (WRK-30) schema: fail-closed egress rules, client quarantines, decision audit log, alert chats.

CREATE TABLE egress_rules (
  domain     TEXT PRIMARY KEY,
  action     TEXT NOT NULL CHECK (action IN ('allow', 'block')),
  expires_at INTEGER,                 -- NULL = permanent, unix seconds = TTL temp rule
  created_by INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX egress_rules_expiry ON egress_rules (expires_at);

CREATE TABLE egress_quarantine (
  client_id      TEXT PRIMARY KEY,
  reason         TEXT NOT NULL,
  score          INTEGER NOT NULL DEFAULT 0,
  quarantined_at INTEGER NOT NULL,
  expires_at     INTEGER NOT NULL
);
CREATE INDEX egress_quarantine_expiry ON egress_quarantine (expires_at);

CREATE TABLE egress_decisions (
  id          TEXT PRIMARY KEY,
  user_id     INTEGER NOT NULL,       -- 0 for HTTP API callers
  client_id   TEXT NOT NULL,
  target      TEXT NOT NULL,
  host        TEXT NOT NULL,
  verdict     TEXT NOT NULL CHECK (verdict IN ('allow', 'block')),
  reason      TEXT NOT NULL,
  entropy     REAL NOT NULL DEFAULT 0,
  exfil_score INTEGER NOT NULL DEFAULT 0,
  cost        INTEGER NOT NULL DEFAULT 1,
  dns_ips     TEXT,                   -- comma-separated resolved public IPs
  created_at  INTEGER NOT NULL
);
CREATE INDEX egress_decisions_user ON egress_decisions (user_id, created_at);
CREATE INDEX egress_decisions_created ON egress_decisions (created_at);

CREATE TABLE egress_alerts (
  chat_id    INTEGER PRIMARY KEY,
  created_at INTEGER NOT NULL
);
