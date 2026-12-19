-- Encrypted additions. The Worker cannot read ct; owner is the SHA-256 of a
-- random secret kept by the device that made the addition.
CREATE TABLE adds (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  id TEXT NOT NULL UNIQUE,
  at TEXT NOT NULL,
  ct TEXT NOT NULL,
  owner TEXT NOT NULL,
  photos TEXT NOT NULL DEFAULT '',
  hidden INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX adds_at ON adds (at);

-- One row per encrypted photo in KV, for the daily and total limits.
CREATE TABLE photos (
  id TEXT PRIMARY KEY,
  at TEXT NOT NULL,
  size INTEGER NOT NULL
);
CREATE INDEX photos_at ON photos (at);
