-- One row per finish. The key is the whole record (see netlify/lib/game.mjs), so the primary key index serves the prefix scans.
CREATE TABLE solves (key TEXT PRIMARY KEY) WITHOUT ROWID;
