CREATE TABLE IF NOT EXISTS audit_skill_definitions (
    id INTEGER NOT NULL PRIMARY KEY AUTOINCREMENT,
    skill_id VARCHAR(64) NOT NULL,
    version VARCHAR(32) NOT NULL,
    name VARCHAR(255) NOT NULL,
    sha256 VARCHAR(64) NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT 0,
    manifest JSON NOT NULL,
    instructions TEXT NOT NULL,
    files JSON NOT NULL,
    created_at DATETIME NOT NULL,
    CONSTRAINT uq_audit_skill_version UNIQUE (skill_id, version)
);
