-- Group data is owned by the admin who created it, for dashboard and /forget scoping.
ALTER TABLE ct_domains ADD COLUMN owner_user_id INTEGER NOT NULL DEFAULT 0;
ALTER TABLE ct_subdomains ADD COLUMN owner_user_id INTEGER NOT NULL DEFAULT 0;

CREATE INDEX IF NOT EXISTS idx_ct_domains_owner ON ct_domains(owner_user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_ct_subdomains_owner ON ct_subdomains(owner_user_id, first_seen_at DESC);
