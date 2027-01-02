-- +goose Up
CREATE TABLE command_rules (
    id          TEXT PRIMARY KEY,
    kind        TEXT NOT NULL CHECK (kind IN ('command', 'prefix', 'contains')),
    pattern     TEXT NOT NULL,
    category    TEXT NOT NULL CHECK (category IN ('destructive', 'persistence')),
    scope       TEXT NOT NULL CHECK (scope IN ('local', 'all')),
    description TEXT NOT NULL DEFAULT '',
    enabled     INTEGER NOT NULL DEFAULT 1
);

-- +goose Down
DROP TABLE command_rules;
