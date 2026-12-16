-- firewall-log-alarm: parsed, aggregated firewall decisions. Raw log lines are never stored.

-- chats that receive alarms and the daily digest
CREATE TABLE IF NOT EXISTS fla_chats (
  chat_id    INTEGER PRIMARY KEY,
  lang       TEXT    NOT NULL DEFAULT 'en',
  created_at INTEGER NOT NULL
);

-- hourly roll-up: one row per (hour, sensor, source, port, protocol, action); kept 14 days
CREATE TABLE IF NOT EXISTS fla_stats (
  hour   INTEGER NOT NULL,
  sensor TEXT    NOT NULL,
  src    TEXT    NOT NULL,
  dport  INTEGER NOT NULL,
  proto  TEXT    NOT NULL,
  action TEXT    NOT NULL,
  hits   INTEGER NOT NULL,
  PRIMARY KEY (hour, sensor, src, dport, proto, action)
);

-- filtered noise and trusted-source lines, counted only
CREATE TABLE IF NOT EXISTS fla_noise (
  hour    INTEGER NOT NULL,
  sensor  TEXT    NOT NULL,
  noise   INTEGER NOT NULL DEFAULT 0,
  trusted INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (hour, sensor)
);

-- blocked hits per source per burst window; kept 1 day
CREATE TABLE IF NOT EXISTS fla_bursts (
  src  TEXT    NOT NULL,
  win  INTEGER NOT NULL,
  hits INTEGER NOT NULL,
  PRIMARY KEY (src, win)
);

-- alarms and their lifecycle: open -> acked | muted | escalated -> acked; kept 30 days
CREATE TABLE IF NOT EXISTS fla_incidents (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  kind       TEXT    NOT NULL,           -- burst | exposure
  severity   TEXT    NOT NULL,           -- medium | high | critical
  sensor     TEXT    NOT NULL,
  src        TEXT    NOT NULL,
  dport      INTEGER NOT NULL,
  hits       INTEGER NOT NULL,
  status     TEXT    NOT NULL DEFAULT 'open',
  created_at INTEGER NOT NULL,
  acked_by   INTEGER,
  acked_at   INTEGER
);
CREATE INDEX IF NOT EXISTS fla_incidents_status ON fla_incidents (status, created_at);
