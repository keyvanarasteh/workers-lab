-- WRK-05: Attack Surface CT Subdomain & IP Reputation Monitor (BGT207)

CREATE TABLE IF NOT EXISTS ct_domains (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  chat_id INTEGER NOT NULL,
  root_domain TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE(chat_id, root_domain)
);

CREATE INDEX IF NOT EXISTS idx_ct_domains_chat ON ct_domains(chat_id);

CREATE TABLE IF NOT EXISTS ct_subdomains (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  chat_id INTEGER NOT NULL,
  root_domain TEXT NOT NULL,
  subdomain TEXT NOT NULL,
  issuer TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'new',
  first_seen_at INTEGER NOT NULL,
  UNIQUE(chat_id, root_domain, subdomain)
);

CREATE INDEX IF NOT EXISTS idx_ct_subdomains_chat ON ct_subdomains(chat_id, first_seen_at DESC);

CREATE TABLE IF NOT EXISTS ct_ip_quotas (
  user_id INTEGER NOT NULL,
  day_key TEXT NOT NULL,
  count INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (user_id, day_key)
);

CREATE TABLE IF NOT EXISTS ct_ip_lookups (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL,
  ip TEXT NOT NULL,
  version INTEGER NOT NULL,
  verdict TEXT NOT NULL,
  org TEXT NOT NULL,
  country TEXT NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ct_ip_lookups_user ON ct_ip_lookups(user_id, created_at DESC);
