-- Backup: one row per backup run (scheduled, on demand from the admin UI or
-- the CLI). Rows left 'running' by a crash are marked failed at start.
CREATE TABLE backup_runs (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    trigger     TEXT    NOT NULL,                  -- schedule | admin | cli
    actor       TEXT    NOT NULL DEFAULT '',       -- admin email for 'admin'
    status      TEXT    NOT NULL CHECK (status IN ('running', 'ok', 'failed')),
    started_at  INTEGER NOT NULL,
    finished_at INTEGER NOT NULL DEFAULT 0,
    object_key  TEXT    NOT NULL DEFAULT '',       -- archive key in the bucket
    bytes       INTEGER NOT NULL DEFAULT 0,        -- encrypted archive size
    raw_bytes   INTEGER NOT NULL DEFAULT 0,        -- file bytes before compression
    objects     INTEGER NOT NULL DEFAULT 0,        -- files in the archive
    blobs       INTEGER NOT NULL DEFAULT 0,        -- message blobs among them
    pruned      INTEGER NOT NULL DEFAULT 0,        -- old archives deleted by retention
    error       TEXT    NOT NULL DEFAULT '',
    warning     TEXT    NOT NULL DEFAULT ''
);
CREATE INDEX backup_runs_started ON backup_runs (started_at);
