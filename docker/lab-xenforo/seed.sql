-- Pwnix V4 owner-built XenForo-style lab fixture seed.
-- LAB ONLY: deterministic fixture credentials and data; never reuse outside
-- the isolated lab. Re-running this script drops and recreates all fixture
-- tables so reset is deterministic across schema and autoincrement state.

PRAGMA foreign_keys = ON;

DROP TABLE IF EXISTS xss_executions;
DROP TABLE IF EXISTS admin_actions;
DROP TABLE IF EXISTS reports;
DROP TABLE IF EXISTS posts;
DROP TABLE IF EXISTS sessions;
DROP TABLE IF EXISTS threads;
DROP TABLE IF EXISTS forums;
DROP TABLE IF EXISTS users;

CREATE TABLE users (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    password TEXT NOT NULL,
    role TEXT NOT NULL CHECK (role IN ('user', 'admin')),
    created_at TEXT NOT NULL
);

CREATE TABLE forums (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    description TEXT NOT NULL
);

CREATE TABLE threads (
    id TEXT PRIMARY KEY,
    forum_id INTEGER NOT NULL REFERENCES forums(id),
    title TEXT NOT NULL,
    author_id INTEGER NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL
);

CREATE TABLE posts (
    id TEXT PRIMARY KEY,
    thread_id TEXT NOT NULL REFERENCES threads(id),
    author_id INTEGER NOT NULL REFERENCES users(id),
    body TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE TABLE reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id TEXT NOT NULL REFERENCES posts(id),
    reporter_id INTEGER NOT NULL REFERENCES users(id),
    reason TEXT NOT NULL,
    status TEXT NOT NULL DEFAULT 'open',
    created_at TEXT NOT NULL
);

CREATE TABLE sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id),
    created_at TEXT NOT NULL
);

CREATE TABLE admin_actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target_user_id INTEGER,
    detail TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL
);

CREATE TABLE xss_executions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    post_id TEXT NOT NULL,
    thread_id TEXT NOT NULL,
    payload TEXT NOT NULL,
    action TEXT NOT NULL,
    result TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT 'simulation',
    created_at TEXT NOT NULL
);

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
    ('post-2', 'thread-2', 3, 'Report lab findings to the owner-controlled admin bot simulation.', '2026-01-01T00:00:00Z');

-- Deliberately predictable seeded sessions (lab-only session/ATO weakness).
INSERT INTO sessions (token, user_id, created_at) VALUES
    ('xfsess-alice', 1, '2026-01-01T00:00:00Z'),
    ('xfsess-bob', 2, '2026-01-01T00:00:00Z'),
    ('xfsess-admin', 3, '2026-01-01T00:00:00Z');
