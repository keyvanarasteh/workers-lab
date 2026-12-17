-- Phish Guard (WRK-07). No full URL, no password and no hash is ever stored: only host names and verdicts.

-- Admin-managed lists: kind 'block' (always danger) or 'allow' (trusted, e.g. the university's own domain).
CREATE TABLE IF NOT EXISTS pg_lists (
  host       TEXT PRIMARY KEY,
  kind       TEXT NOT NULL CHECK (kind IN ('block', 'allow')),
  note       TEXT,
  added_by   INTEGER NOT NULL,
  added_at   INTEGER NOT NULL
);

-- Snapshot of the public OpenPhish feed, refreshed by the daily cron through the queue. Hosts only.
CREATE TABLE IF NOT EXISTS pg_feed (
  host       TEXT PRIMARY KEY,
  seen_at    INTEGER NOT NULL
);

-- One row per /check: who asked (for /forget and stats), the host, verdict and score. Kept 30 days.
CREATE TABLE IF NOT EXISTS pg_checks (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id    INTEGER NOT NULL,
  host       TEXT NOT NULL,
  verdict    TEXT NOT NULL,
  score      INTEGER NOT NULL,
  at         INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS pg_checks_user ON pg_checks (user_id);
CREATE INDEX IF NOT EXISTS pg_checks_at ON pg_checks (at);

-- User reports of a phishing host, decided by an admin with the inline Block / Ignore buttons.
CREATE TABLE IF NOT EXISTS pg_reports (
  id         TEXT PRIMARY KEY,
  host       TEXT NOT NULL,
  reporter   INTEGER NOT NULL,
  status     TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'blocked', 'ignored')),
  decided_by INTEGER,
  at         INTEGER NOT NULL
);

-- Awareness quiz: a running score only (no grades, no student numbers).
CREATE TABLE IF NOT EXISTS pg_quiz (
  user_id    INTEGER PRIMARY KEY,
  correct    INTEGER NOT NULL DEFAULT 0,
  total      INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL
);

-- Opt-in daily security tip (/tips on).
CREATE TABLE IF NOT EXISTS pg_subs (
  chat_id    INTEGER PRIMARY KEY,
  user_id    INTEGER NOT NULL,
  lang       TEXT NOT NULL DEFAULT 'tr',
  created_at INTEGER NOT NULL
);
