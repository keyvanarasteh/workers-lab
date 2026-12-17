-- four-eyes-access: time-boxed access grants that need two distinct admin approvals.

-- What can be requested. Admins add and remove resources; max_minutes caps every grant (Queues delay: 12 h max).
CREATE TABLE IF NOT EXISTS fe_resources (
  name        TEXT PRIMARY KEY,
  description TEXT NOT NULL,
  max_minutes INTEGER NOT NULL CHECK (max_minutes BETWEEN 5 AND 480),
  created_by  INTEGER NOT NULL,
  created_at  INTEGER NOT NULL
);

-- One access request and, once approved, the grant itself. Status only moves forward:
-- pending -> approved | denied | cancelled | expired ; approved -> expired | revoked
CREATE TABLE IF NOT EXISTS fe_requests (
  id             INTEGER PRIMARY KEY AUTOINCREMENT,
  requester_id   INTEGER NOT NULL,
  resource       TEXT NOT NULL,
  minutes        INTEGER NOT NULL CHECK (minutes BETWEEN 5 AND 480),
  reason         TEXT NOT NULL,
  status         TEXT NOT NULL DEFAULT 'pending'
                 CHECK (status IN ('pending', 'approved', 'denied', 'cancelled', 'expired', 'revoked')),
  created_at     INTEGER NOT NULL,
  decided_at     INTEGER,
  expires_at     INTEGER
);
CREATE INDEX IF NOT EXISTS fe_requests_user ON fe_requests (requester_id, status);
CREATE INDEX IF NOT EXISTS fe_requests_status ON fe_requests (status, expires_at);

-- One vote per admin per request: the primary key is what makes "two distinct approvers" hold.
CREATE TABLE IF NOT EXISTS fe_votes (
  request_id  INTEGER NOT NULL,
  approver_id INTEGER NOT NULL,
  decision    TEXT NOT NULL CHECK (decision IN ('approve', 'deny')),
  at          INTEGER NOT NULL,
  PRIMARY KEY (request_id, approver_id)
);

-- Login/session events pushed by your own servers (HMAC-signed). The nonce is the replay guard.
CREATE TABLE IF NOT EXISTS fe_sessions (
  nonce     TEXT PRIMARY KEY,
  user_id   INTEGER NOT NULL,
  resource  TEXT NOT NULL,
  source    TEXT NOT NULL,
  had_grant INTEGER NOT NULL,
  status    TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new', 'confirmed', 'panic')),
  at        INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS fe_sessions_user ON fe_sessions (user_id, at);

-- Append-only audit log. Rows cannot be changed, and cannot be deleted before they are 90 days old,
-- so a stolen account cannot erase its own trail (not even with /forget).
CREATE TABLE IF NOT EXISTS fe_audit (
  id         INTEGER PRIMARY KEY AUTOINCREMENT,
  at         INTEGER NOT NULL,
  actor_id   INTEGER NOT NULL,
  action     TEXT NOT NULL,
  request_id INTEGER,
  resource   TEXT,
  detail     TEXT
);
CREATE INDEX IF NOT EXISTS fe_audit_at ON fe_audit (at);

CREATE TRIGGER IF NOT EXISTS fe_audit_no_update BEFORE UPDATE ON fe_audit
BEGIN
  SELECT RAISE(ABORT, 'fe_audit is append-only');
END;

CREATE TRIGGER IF NOT EXISTS fe_audit_retention BEFORE DELETE ON fe_audit
WHEN OLD.at > CAST(strftime('%s', 'now') AS INTEGER) - 90 * 86400
BEGIN
  SELECT RAISE(ABORT, 'fe_audit rows are kept for 90 days');
END;
