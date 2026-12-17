-- Anonymous counters and the owner-controlled settings never join.
CREATE TABLE ka_totals (
  day INTEGER NOT NULL,
  topic TEXT NOT NULL,
  total INTEGER NOT NULL DEFAULT 0 CHECK(total >= 0),
  safe INTEGER NOT NULL DEFAULT 0 CHECK(safe BETWEEN 0 AND total),
  PRIMARY KEY(day, topic)
);
CREATE TABLE ka_settings (
  name TEXT PRIMARY KEY CHECK(name IN ('focus','reminder')),
  owner INTEGER NOT NULL,
  target INTEGER NOT NULL,
  value TEXT NOT NULL,
  updated INTEGER NOT NULL
);
-- First decision per topic and UTC day, separate from anonymous counts.
CREATE TABLE ka_claims (day INTEGER NOT NULL, member INTEGER NOT NULL, topic TEXT NOT NULL,
  PRIMARY KEY(day, member, topic));
CREATE TABLE ka_dispatch (day INTEGER PRIMARY KEY);
