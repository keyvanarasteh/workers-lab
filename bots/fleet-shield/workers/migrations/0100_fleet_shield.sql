-- Fleet Shield schema: agents, replay nonces, ingested events, cross-server candidates,
-- active/expired bans, protected allowlist, alert subscribers, and immutable audit log.

CREATE TABLE IF NOT EXISTS fs_agents (
  name            TEXT PRIMARY KEY,
  key_salt        TEXT NOT NULL,
  key_hash        TEXT NOT NULL,
  created_by      INTEGER NOT NULL,
  created_at      INTEGER NOT NULL,
  last_seen_at    INTEGER NOT NULL DEFAULT 0,
  alerted_offline INTEGER NOT NULL DEFAULT 0,
  enabled         INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS fs_nonces (
  agent_name TEXT NOT NULL,
  nonce      TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (agent_name, nonce)
);
CREATE INDEX IF NOT EXISTS fs_nonces_exp ON fs_nonces (expires_at);

CREATE TABLE IF NOT EXISTS fs_events (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  agent_name TEXT NOT NULL,
  ip         TEXT NOT NULL,
  jail       TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS fs_events_ip_time ON fs_events (ip, created_at);
CREATE INDEX IF NOT EXISTS fs_events_agent_time ON fs_events (agent_name, created_at);

CREATE TABLE IF NOT EXISTS fs_candidates (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  ip           TEXT NOT NULL UNIQUE,
  servers_json TEXT NOT NULL,
  hit_count    INTEGER NOT NULL DEFAULT 1,
  status       TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'banned', 'ignored', 'allowed')),
  alerted_at   INTEGER NOT NULL DEFAULT 0,
  updated_at   INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS fs_bans (
  target     TEXT PRIMARY KEY,
  reason     TEXT NOT NULL,
  source     TEXT NOT NULL,
  created_by INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  active     INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS fs_bans_active_exp ON fs_bans (active, expires_at);

CREATE TABLE IF NOT EXISTS fs_allowlist (
  cidr       TEXT PRIMARY KEY,
  note       TEXT NOT NULL DEFAULT '',
  created_by INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS fs_subscribers (
  chat_id    INTEGER PRIMARY KEY,
  user_id    INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS fs_audit_log (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_id   INTEGER NOT NULL,
  action     TEXT NOT NULL,
  target     TEXT NOT NULL,
  detail     TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS fs_audit_time ON fs_audit_log (created_at);
