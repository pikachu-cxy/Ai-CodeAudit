CREATE TABLE IF NOT EXISTS scan_audit_options (
    scan_id INTEGER PRIMARY KEY,
    options JSON NOT NULL,
    FOREIGN KEY (scan_id) REFERENCES scan_tasks(id) ON DELETE CASCADE
);
