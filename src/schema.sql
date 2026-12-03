CREATE TABLE IF NOT EXISTS authentication_events (
    id INTEGER PRIMARY KEY,
    occurred_at TEXT NOT NULL,
    username TEXT NOT NULL,
    source_ip TEXT NOT NULL,
    source_port INTEGER CHECK (source_port BETWEEN 1 AND 65535),
    hostname TEXT,
    process TEXT,
    process_id INTEGER,
    raw_line TEXT NOT NULL,
    source_file TEXT NOT NULL,
    line_number INTEGER NOT NULL CHECK (line_number > 0),
    ingested_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (source_file, line_number)
);

CREATE INDEX IF NOT EXISTS idx_auth_events_time
    ON authentication_events (occurred_at);
CREATE INDEX IF NOT EXISTS idx_auth_events_ip_time
    ON authentication_events (source_ip, occurred_at);
