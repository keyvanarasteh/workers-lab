CREATE TABLE IF NOT EXISTS fw_blocked_ips (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id   INTEGER NOT NULL,
  ip         TEXT NOT NULL,
  reason     TEXT NOT NULL,
  source     TEXT NOT NULL DEFAULT 'telegram',
  expires_at INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_fw_blocked_owner_ip ON fw_blocked_ips (owner_id, ip);

CREATE TABLE IF NOT EXISTS fw_audit_logs (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  owner_id   INTEGER NOT NULL,
  action     TEXT NOT NULL,
  ip         TEXT NOT NULL,
  detail     TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_fw_audit_owner ON fw_audit_logs (owner_id, created_at);
