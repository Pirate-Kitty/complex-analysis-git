-- cti SQLite schema. Loaded once by db/connection.py to initialize a new database.
-- All timestamps are stored as ISO-8601 TEXT.

CREATE TABLE IF NOT EXISTS sources (
    id            INTEGER PRIMARY KEY,
    source_type   TEXT NOT NULL,   -- json|csv|stix|misp|sysmon|cloudtrail|azure|gcp
    origin        TEXT NOT NULL,   -- file path or feed URL
    ingested_at   TEXT NOT NULL,
    metadata_json TEXT
);

CREATE TABLE IF NOT EXISTS indicators (
    id                INTEGER PRIMARY KEY,
    source_id         INTEGER REFERENCES sources(id),
    ioc_type          TEXT NOT NULL,   -- ip|domain|url|hash_md5|hash_sha1|hash_sha256|email|other
    ioc_value         TEXT NOT NULL,   -- original value as ingested
    normalized_value  TEXT NOT NULL,   -- canonicalized value used for matching
    first_seen        TEXT,
    last_seen         TEXT,
    confidence        INTEGER DEFAULT 50,   -- 0-100
    tlp               TEXT,                  -- TLP:CLEAR/GREEN/AMBER/RED
    tags_json         TEXT,
    description       TEXT,
    raw_json          TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_indicators_type_value
    ON indicators(ioc_type, normalized_value);

CREATE TABLE IF NOT EXISTS endpoint_events (
    id             INTEGER PRIMARY KEY,
    source_id      INTEGER REFERENCES sources(id),
    host           TEXT,
    event_type     TEXT,     -- process_create|network_connect|file_write|...
    timestamp      TEXT,
    process_name   TEXT,
    process_hash   TEXT,
    parent_process TEXT,
    dest_ip        TEXT,
    dest_port      INTEGER,
    domain         TEXT,
    user           TEXT,
    raw_json       TEXT
);
CREATE INDEX IF NOT EXISTS ix_endpoint_events_hash   ON endpoint_events(process_hash);
CREATE INDEX IF NOT EXISTS ix_endpoint_events_ip     ON endpoint_events(dest_ip);
CREATE INDEX IF NOT EXISTS ix_endpoint_events_domain ON endpoint_events(domain);

CREATE TABLE IF NOT EXISTS endpoint_findings (
    id                    INTEGER PRIMARY KEY,
    event_id              INTEGER REFERENCES endpoint_events(id),
    finding_type          TEXT,    -- anomaly|ioc_match|suspicious_behavior
    severity              TEXT,    -- low|medium|high|critical
    confidence            INTEGER,
    summary               TEXT,
    details_json          TEXT,
    matched_indicator_id  INTEGER REFERENCES indicators(id),
    model_backend         TEXT,    -- claude|litellm|ollama|NULL (deterministic-only match)
    model_name            TEXT,
    created_at            TEXT
);
CREATE INDEX IF NOT EXISTS ix_endpoint_findings_indicator
    ON endpoint_findings(matched_indicator_id);

CREATE TABLE IF NOT EXISTS cloud_events (
    id          INTEGER PRIMARY KEY,
    source_id   INTEGER REFERENCES sources(id),
    provider    TEXT,   -- aws|azure|gcp
    event_name  TEXT,
    timestamp   TEXT,
    actor       TEXT,
    source_ip   TEXT,
    resource    TEXT,
    region      TEXT,
    raw_json    TEXT
);
CREATE INDEX IF NOT EXISTS ix_cloud_events_ip ON cloud_events(source_ip);

CREATE TABLE IF NOT EXISTS cloud_findings (
    id                    INTEGER PRIMARY KEY,
    event_id              INTEGER REFERENCES cloud_events(id),
    finding_type          TEXT,
    severity              TEXT,
    confidence            INTEGER,
    summary               TEXT,
    details_json          TEXT,
    matched_indicator_id  INTEGER REFERENCES indicators(id),
    model_backend         TEXT,
    model_name            TEXT,
    created_at            TEXT
);
CREATE INDEX IF NOT EXISTS ix_cloud_findings_indicator
    ON cloud_findings(matched_indicator_id);

CREATE TABLE IF NOT EXISTS correlations (
    id                    INTEGER PRIMARY KEY,
    indicator_id          INTEGER REFERENCES indicators(id),
    endpoint_finding_id   INTEGER REFERENCES endpoint_findings(id),
    cloud_finding_id      INTEGER REFERENCES cloud_findings(id),
    match_basis           TEXT,   -- ioc_value|both (both = ioc_value + time proximity)
    score                 REAL,
    severity              TEXT,
    summary               TEXT,
    created_at            TEXT
);
CREATE INDEX IF NOT EXISTS ix_correlations_score ON correlations(score DESC);
