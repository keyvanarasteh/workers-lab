-- WPT-02: OOB Interaction Catcher & Canary Tokens (MYO062)

CREATE TABLE IF NOT EXISTS oob_scopes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  chat_id INTEGER NOT NULL,
  target TEXT NOT NULL,
  kind TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE(chat_id, target)
);

CREATE INDEX IF NOT EXISTS idx_oob_scopes_chat ON oob_scopes(chat_id);

CREATE TABLE IF NOT EXISTS oob_tokens (
  token_id TEXT PRIMARY KEY,
  chat_id INTEGER NOT NULL,
  kind TEXT NOT NULL,
  label TEXT NOT NULL,
  scope_target TEXT NOT NULL,
  decoy_value TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  hit_count INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  pull_key_hash TEXT
);

CREATE INDEX IF NOT EXISTS idx_oob_tokens_chat ON oob_tokens(chat_id, active);

CREATE TABLE IF NOT EXISTS oob_hits (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  token_id TEXT NOT NULL,
  chat_id INTEGER NOT NULL,
  method TEXT NOT NULL,
  path TEXT NOT NULL,
  ip_hash TEXT NOT NULL,
  user_agent TEXT NOT NULL,
  headers_json TEXT NOT NULL,
  body_preview TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  dedup_key TEXT,
  alerted INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_oob_hits_chat ON oob_hits(chat_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_oob_hits_token ON oob_hits(token_id, created_at DESC);
CREATE UNIQUE INDEX IF NOT EXISTS idx_oob_hits_dedup ON oob_hits(token_id, dedup_key) WHERE dedup_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_oob_hits_unalerted ON oob_hits(alerted, created_at ASC);

CREATE TABLE IF NOT EXISTS oob_audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  actor_id INTEGER NOT NULL,
  action TEXT NOT NULL,
  target TEXT NOT NULL,
  detail TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_oob_audit_actor ON oob_audit_log(actor_id, created_at DESC);
