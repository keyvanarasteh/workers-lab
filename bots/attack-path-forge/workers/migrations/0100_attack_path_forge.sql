-- Attack Path Forge (WPT-20) tables: Fail-Closed lab scope allow-list, passive attack-graph edges, and audit log.

CREATE TABLE IF NOT EXISTS apf_scope (
  target      TEXT PRIMARY KEY,
  kind        TEXT NOT NULL CHECK (kind IN ('cidr', 'ip', 'host')),
  label       TEXT NOT NULL DEFAULT '',
  added_by    INTEGER NOT NULL,
  created_at  INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS apf_edges (
  id          TEXT PRIMARY KEY,
  owner_id    INTEGER NOT NULL,
  src         TEXT NOT NULL,
  dst         TEXT NOT NULL,
  technique   TEXT NOT NULL,
  tactic      TEXT NOT NULL,
  severity    TEXT NOT NULL CHECK (severity IN ('low', 'medium', 'high', 'critical')),
  status      TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'verified', 'false_positive')),
  note        TEXT NOT NULL DEFAULT '',
  created_at  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_apf_edges_created ON apf_edges(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_apf_edges_owner ON apf_edges(owner_id);

CREATE TABLE IF NOT EXISTS apf_audit (
  id          INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_id    INTEGER NOT NULL,
  action      TEXT NOT NULL,
  target      TEXT NOT NULL,
  decision    TEXT NOT NULL CHECK (decision IN ('allow', 'deny')),
  reason      TEXT NOT NULL DEFAULT '',
  created_at  INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_apf_audit_created ON apf_audit(created_at DESC);
CREATE INDEX IF NOT EXISTS idx_apf_audit_actor ON apf_audit(actor_id);
