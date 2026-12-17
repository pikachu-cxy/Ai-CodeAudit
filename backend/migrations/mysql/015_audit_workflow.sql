CREATE TABLE IF NOT EXISTS audit_plans (
    id VARCHAR(32) PRIMARY KEY,
    scan_id INTEGER NOT NULL,
    revision VARCHAR(128) NOT NULL,
    digest VARCHAR(64) NOT NULL,
    expires_at INTEGER NOT NULL,
    payload JSON NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scan_tasks(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS audit_leases (
    scan_id INTEGER PRIMARY KEY,
    owner VARCHAR(32) NOT NULL UNIQUE,
    kind VARCHAR(32) NOT NULL,
    run_id INTEGER,
    expires_at INTEGER NOT NULL,
    cancelled BOOLEAN NOT NULL DEFAULT FALSE,
    FOREIGN KEY (scan_id) REFERENCES scan_tasks(id) ON DELETE CASCADE
);
ALTER TABLE audit_runs MODIFY COLUMN config_snapshot MEDIUMTEXT NOT NULL;
