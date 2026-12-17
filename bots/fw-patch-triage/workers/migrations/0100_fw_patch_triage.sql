-- FW Patch Triage: firewall advisories from CISA KEV, per-chat appliance inventory, findings and an audit trail.

-- Public feed data (no personal data). cvss is NULL until NVD answers.
CREATE TABLE IF NOT EXISTS fwp_advisories (
  cve_id     TEXT PRIMARY KEY,
  vendor     TEXT NOT NULL,
  product    TEXT NOT NULL,
  title      TEXT NOT NULL,
  cvss       REAL,
  ransomware INTEGER NOT NULL DEFAULT 0,
  added      TEXT NOT NULL,
  due_date   TEXT NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS fwp_advisories_vendor ON fwp_advisories (vendor, added);

-- The firewall inventory of one team chat (no IPs or hostnames: vendor, product, version and a free label).
CREATE TABLE IF NOT EXISTS fwp_assets (
  id         TEXT PRIMARY KEY,
  chat_id    INTEGER NOT NULL,
  vendor     TEXT NOT NULL,
  product    TEXT NOT NULL,
  version    TEXT NOT NULL DEFAULT '',
  label      TEXT NOT NULL DEFAULT '',
  created_by INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS fwp_assets_chat ON fwp_assets (chat_id);
CREATE INDEX IF NOT EXISTS fwp_assets_vendor ON fwp_assets (vendor);

-- One advisory on one asset. id = '<asset id>:<cve id>'.
CREATE TABLE IF NOT EXISTS fwp_findings (
  id         TEXT PRIMARY KEY,
  chat_id    INTEGER NOT NULL,
  asset_id   TEXT NOT NULL,
  cve_id     TEXT NOT NULL,
  status     TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'ack', 'patched', 'na')),
  alerted    INTEGER NOT NULL DEFAULT 0,
  updated_by INTEGER,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS fwp_findings_chat ON fwp_findings (chat_id, status);
CREATE INDEX IF NOT EXISTS fwp_findings_alert ON fwp_findings (alerted, chat_id);

-- Per-chat alert threshold.
CREATE TABLE IF NOT EXISTS fwp_settings (
  chat_id    INTEGER PRIMARY KEY,
  min_cvss   REAL NOT NULL DEFAULT 7.0,
  updated_at INTEGER NOT NULL
);

-- Append-only audit trail of inventory and triage actions; 180-day retention, actor cleared by /forget.
CREATE TABLE IF NOT EXISTS fwp_events (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  chat_id    INTEGER NOT NULL,
  actor      INTEGER,
  action     TEXT NOT NULL,
  target     TEXT NOT NULL,
  at         INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS fwp_events_chat ON fwp_events (chat_id, at);
