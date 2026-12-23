CREATE TABLE IF NOT EXISTS targets (
  url TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  sort INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS checks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  target TEXT NOT NULL,
  ts INTEGER NOT NULL,
  ok INTEGER NOT NULL,
  ms INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_checks_target_ts ON checks (target, ts);

CREATE TABLE IF NOT EXISTS login_fails (
  ip TEXT PRIMARY KEY,
  count INTEGER NOT NULL,
  last_ts INTEGER NOT NULL
);

INSERT OR IGNORE INTO targets (url, label, sort) VALUES
  ('https://afno.top', 'afno.top', 1),
  ('https://tools.afno.top', 'tools.afno.top', 2),
  ('https://link.afno.top', 'link.afno.top', 3),
  ('https://afnano.com', 'afnano.com', 4),
  ('https://admin.afnano.com', 'admin.afnano.com', 5),
  ('https://social.afnano.com', 'social.afnano.com', 6);
