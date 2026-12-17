CREATE TABLE IF NOT EXISTS audit_skill_files (
    definition_id INTEGER NOT NULL,
    path_hash VARCHAR(64) NOT NULL,
    path TEXT NOT NULL,
    document BOOLEAN NOT NULL,
    content BLOB NOT NULL,
    PRIMARY KEY (definition_id, path_hash),
    FOREIGN KEY (definition_id) REFERENCES audit_skill_definitions(id) ON DELETE CASCADE
);
