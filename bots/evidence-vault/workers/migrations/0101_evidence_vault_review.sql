-- Evidence Vault (WPT-08), review fixes.
-- chain_v: how an item's custody chain is bound. 1 = legacy rows sealed before this migration (digest only),
-- 2 = digest + engagement, target and label, 3 = the same as an HMAC under VAULT_LINK_SECRET.
ALTER TABLE ev_items ADD COLUMN chain_v INTEGER NOT NULL DEFAULT 1;

-- /evidence and the Mini App list the latest items across all engagements.
CREATE INDEX IF NOT EXISTS ev_items_created ON ev_items (created_at);

-- A /forget tombstone, kept for one day: a seal or upload that started before it cannot write afterwards.
CREATE TABLE IF NOT EXISTS ev_forgets (
  user_id INTEGER NOT NULL,
  at      INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS ev_forgets_user ON ev_forgets (user_id, at);

-- KV file bytes of forgotten evidence, deleted by the nightly cleanup (the forget hook has no KV handle).
CREATE TABLE IF NOT EXISTS ev_purge (
  blob_id TEXT PRIMARY KEY,
  at      INTEGER NOT NULL
);
