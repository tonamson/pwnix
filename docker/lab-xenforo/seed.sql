-- Pwnix V4 owner-built XenForo-style lab fixture seed.
-- LAB ONLY: deterministic fixture credentials and data; never reuse outside
-- the isolated lab. Re-running this script resets all mutable fixture tables.

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('user', 'admin')),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS forums (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS threads (
    id TEXT PRIMARY KEY,
    forum_id INTEGER NOT NULL REFERENCES forums(id),
    title TEXT NOT NULL,
    author_id INTEGER NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS posts (
    id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL REFERENCES threads(id),
    author_id INTEGER NOT NULL REFERENCES users(id),
    body TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id TEXT NOT NULL REFERENCES posts(id),
    reporter_id INTEGER NOT NULL REFERENCES users(id),
    reason TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS admin_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target_user_id INTEGER,
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS xss_executions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id TEXT NOT NULL,
    thread_id TEXT NOT NULL,
    payload TEXT NOT NULL,
    action TEXT NOT NULL,
    result TEXT NOT NULL,
    created_at TEXT NOT NULL
);

DELETE FROM xss_executions;
DELETE FROM admin_actions;
DELETE FROM reports;
DELETE FROM posts;
DELETE FROM sessions;
DELETE FROM threads;
DELETE FROM forums;
DELETE FROM users;
DELETE FROM sqlite_sequence;

INSERT INTO users (id, username, password, role, created_at) VALUES
    (1, 'alice', 'alice-lab-pass', 'user', '2026-01-01T00:00:00Z'),
    (2, 'bob', 'bob-lab-pass', 'user', '2026-01-01T00:00:00Z'),
    (3, 'admin', 'admin-lab-pass', 'admin', '2026-01-01T00:00:00Z');

INSERT INTO forums (id, name, description) VALUES
    (1, 'Pwnix Lab General', 'Owner-built isolated lab forum fixture.'),
    (2, 'Pwnix Lab Security', 'Stored XSS, session and admin takeover lab paths.');

INSERT INTO threads (id, forum_id, title, author_id, created_at) VALUES
    ('thread-1', 1, 'Welcome to the Pwnix Lab forum', 3, '2026-01-01T00:00:00Z'),
    ('thread-2', 2, 'Security lab announcements', 3, '2026-01-01T00:00:00Z');

INSERT INTO posts (id, thread_id, author_id, body, created_at) VALUES
    ('post-1', 'thread-1', 3, 'Welcome to the owner-built XenForo-style lab fixture.', '2026-01-01T00:00:00Z'),
    ('post-2', 'thread-2', 3, 'Report lab findings to the owner-controlled admin bot.', '2026-01-01T00:00:00Z');

-- Deliberately predictable seeded sessions (lab-only session/ATO weakness).
INSERT INTO sessions (token, user_id, created_at) VALUES
    ('xfsess-alice', 1, '2026-01-01T00:00:00Z'),
    ('xfsess-bob', 2, '2026-01-01T00:00:00Z'),
    ('xfsess-admin', 3, '2026-01-01T00:00:00Z');
