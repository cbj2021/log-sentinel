-- log-sentinel schema
PRAGMA foreign_keys = ON;

-- Sources register where logs come from.
CREATE TABLE IF NOT EXISTS sources (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,   -- e.g. "nginx", "sshd", "app"
    format      TEXT NOT NULL DEFAULT 'json',  -- json | syslog | cef
    path        TEXT                    -- file path (nullable for stdin)
);

-- Alert rules evaluated against every parsed log line.
CREATE TABLE IF NOT EXISTS rules (
    id          INTEGER PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE,
    source_id   INTEGER REFERENCES sources(id),  -- NULL = all sources
    severity    TEXT NOT NULL DEFAULT 'warning',  -- info|warning|critical
    field       TEXT,          -- field name to match (NULL = full-line regex)
    operator    TEXT NOT NULL DEFAULT 'regex',    -- regex|eq|contains|gt|lt
    value       TEXT NOT NULL,                    -- pattern or threshold
    description TEXT NOT NULL DEFAULT ''
);

-- Every ingested log line.
CREATE TABLE IF NOT EXISTS log_lines (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    source_id   INTEGER REFERENCES sources(id),
    ingested_at INTEGER NOT NULL,
    ts          INTEGER,        -- parsed timestamp from the log (epoch)
    raw         TEXT NOT NULL,
    parsed_json TEXT            -- normalized JSON representation
);

-- Alerts fired when a rule matches a log line.
CREATE TABLE IF NOT EXISTS alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id     INTEGER NOT NULL REFERENCES rules(id),
    line_id     INTEGER NOT NULL REFERENCES log_lines(id),
    source_id   INTEGER REFERENCES sources(id),
    severity    TEXT NOT NULL,
    fired_at    INTEGER NOT NULL,
    detail      TEXT NOT NULL
);

-- Alert clusters: groups of related alerts within a time window.
CREATE TABLE IF NOT EXISTS clusters (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id     INTEGER REFERENCES rules(id),
    severity    TEXT NOT NULL,
    first_at    INTEGER NOT NULL,
    last_at     INTEGER NOT NULL,
    alert_count INTEGER NOT NULL DEFAULT 1,
    summary     TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_alerts_rule    ON alerts(rule_id);
CREATE INDEX IF NOT EXISTS idx_alerts_line    ON alerts(line_id);
CREATE INDEX IF NOT EXISTS idx_alerts_fired   ON alerts(fired_at);
CREATE INDEX IF NOT EXISTS idx_lines_source   ON log_lines(source_id);
CREATE INDEX IF NOT EXISTS idx_clusters_rule  ON clusters(rule_id);
