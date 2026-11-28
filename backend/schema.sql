CREATE TABLE IF NOT EXISTS runs (
  id                INTEGER PRIMARY KEY AUTOINCREMENT,
  started_at        TEXT DEFAULT CURRENT_TIMESTAMP,
  status            TEXT DEFAULT 'running',
  plan              TEXT,
  compliance_json   TEXT,
  correlations_json TEXT,
  cost_json         TEXT
);
CREATE TABLE IF NOT EXISTS events (
  run_id      INTEGER REFERENCES runs(id),
  agent       TEXT,
  summary     TEXT,
  finished_at TEXT DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS findings (
  run_id INTEGER REFERENCES runs(id),
  id TEXT, source TEXT, category TEXT, severity TEXT,
  title TEXT, evidence TEXT, cve TEXT, fix TEXT,
  in_kev INTEGER DEFAULT 0, epss REAL
);
