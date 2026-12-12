CREATE TABLE IF NOT EXISTS hub_cf_accounts (
  user_id    INTEGER PRIMARY KEY,
  account_id TEXT NOT NULL,
  enc_token  TEXT NOT NULL,
  iv         TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);
