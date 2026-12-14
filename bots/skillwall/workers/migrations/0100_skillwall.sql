-- SkillWall tables. Raw skill / MCP content is never stored: only metadata.

-- The team policy: one row (id = 1) holding the toggles as JSON.
CREATE TABLE IF NOT EXISTS skillwall_policy (
  id         INTEGER PRIMARY KEY CHECK (id = 1),
  json       TEXT    NOT NULL,
  updated_by INTEGER,
  updated_at INTEGER NOT NULL
);

-- Extra hosts an inspected file may download from or send to (on top of the defaults).
CREATE TABLE IF NOT EXISTS skillwall_allowlist (
  host       TEXT    PRIMARY KEY,
  added_by   INTEGER,
  added_at   INTEGER NOT NULL
);

-- One row per inspection: who, which file name, the decision and the finding codes.
CREATE TABLE IF NOT EXISTS skillwall_inspections (
  id           INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id      INTEGER,            -- Telegram user, NULL for API calls
  source       TEXT    NOT NULL,   -- telegram | api | miniapp
  name         TEXT    NOT NULL,
  kind         TEXT    NOT NULL,   -- skill | mcp
  decision     TEXT    NOT NULL,   -- ALLOW | WARN | BLOCK
  risk         INTEGER NOT NULL,
  capabilities TEXT    NOT NULL,   -- JSON array
  findings     TEXT    NOT NULL,   -- JSON array of {code, line, detail}
  size         INTEGER NOT NULL,
  created_at   INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS skillwall_inspections_user ON skillwall_inspections (user_id);
CREATE INDEX IF NOT EXISTS skillwall_inspections_time ON skillwall_inspections (created_at);
