CREATE TABLE IF NOT EXISTS audit_skill_definitions (
    id INT NOT NULL AUTO_INCREMENT PRIMARY KEY,
    skill_id VARCHAR(64) NOT NULL,
    version VARCHAR(32) NOT NULL,
    name VARCHAR(255) NOT NULL,
    sha256 VARCHAR(64) NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT FALSE,
    manifest JSON NOT NULL,
    instructions MEDIUMTEXT NOT NULL,
    files JSON NOT NULL,
    created_at DATETIME NOT NULL,
    CONSTRAINT uq_audit_skill_version UNIQUE (skill_id, version)
) ENGINE=InnoDB;
