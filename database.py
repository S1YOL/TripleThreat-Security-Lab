"""
database.py -- SQLite helpers for TripleThreat Security Lab.

Provides both vulnerable (string-concat) and secure (parameterized + bcrypt)
paths so the lab can toggle between them at runtime.
"""

import sqlite3
import time
import bcrypt
from datetime import datetime

DB_PATH = "attack_defend.db"

# ── Connection ──────────────────────────────────────────────────────────────

def get_db():
    """Return a sqlite3 connection with row_factory set to dict."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


# ── Schema & Seed ───────────────────────────────────────────────────────────

SEED_USERS = [
    ("admin", "password123", "admin"),
    ("alice", "alice2024",   "alice"),
    ("bob",   "letmein",     "bob"),
]


def init_db():
    """Create tables if missing and seed default users."""
    conn = get_db()
    cur = conn.cursor()

    cur.execute("""
        CREATE TABLE IF NOT EXISTS users (
            id             INTEGER PRIMARY KEY AUTOINCREMENT,
            username       TEXT UNIQUE NOT NULL,
            password_plain TEXT NOT NULL,
            password_hash  TEXT NOT NULL,
            display_name   TEXT,
            created_at     DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS comments (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            author     TEXT NOT NULL,
            content    TEXT NOT NULL,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id         INTEGER PRIMARY KEY AUTOINCREMENT,
            event_type TEXT NOT NULL,
            detail     TEXT,
            ip         TEXT,
            suspicious INTEGER DEFAULT 0,
            risk_score INTEGER DEFAULT 0,
            mode       TEXT,
            created_at DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    """)

    cur.execute("""
        CREATE TABLE IF NOT EXISTS settings (
            key   TEXT PRIMARY KEY,
            value TEXT
        )
    """)

    # Seed users if the table is empty
    cur.execute("SELECT COUNT(*) FROM users")
    if cur.fetchone()[0] == 0:
        for username, plain, display in SEED_USERS:
            hashed = bcrypt.hashpw(plain.encode(), bcrypt.gensalt()).decode()
            cur.execute(
                "INSERT INTO users (username, password_plain, password_hash, display_name) VALUES (?, ?, ?, ?)",
                (username, plain, hashed, display),
            )

    conn.commit()
    conn.close()


# ── Settings ────────────────────────────────────────────────────────────────

def get_setting(key, default=None):
    conn = get_db()
    row = conn.execute("SELECT value FROM settings WHERE key = ?", (key,)).fetchone()
    conn.close()
    return row["value"] if row else default


def set_setting(key, value):
    conn = get_db()
    conn.execute(
        "INSERT INTO settings (key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value),
    )
    conn.commit()
    conn.close()


# ── User helpers ────────────────────────────────────────────────────────────

def _row_to_dict(row):
    if row is None:
        return None
    return dict(row)


def get_all_users():
    conn = get_db()
    rows = conn.execute("SELECT * FROM users ORDER BY id").fetchall()
    conn.close()
    return [dict(r) for r in rows]


def get_user_by_id(user_id):
    conn = get_db()
    row = conn.execute("SELECT * FROM users WHERE id = ?", (user_id,)).fetchone()
    conn.close()
    return _row_to_dict(row)


# ── Login (vulnerable vs secure) ───────────────────────────────────────────

def login_vulnerable(username, password):
    """String-concatenation SQL -- intentionally injectable."""
    conn = get_db()
    query = "SELECT * FROM users WHERE username='{}' AND password_plain='{}'".format(
        username, password
    )
    try:
        row = conn.execute(query).fetchone()
    except Exception:
        row = None
    conn.close()
    return _row_to_dict(row)


def login_secure(username, password):
    """Parameterized query + bcrypt password check."""
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM users WHERE username = ?", (username,)
    ).fetchone()
    conn.close()
    if row is None:
        return None
    user = dict(row)
    try:
        if bcrypt.checkpw(password.encode(), user["password_hash"].encode()):
            return user
    except Exception:
        pass
    return None


# ── Comments ────────────────────────────────────────────────────────────────

def get_comments(limit=50):
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM comments ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def add_comment(author, content):
    conn = get_db()
    conn.execute(
        "INSERT INTO comments (author, content) VALUES (?, ?)",
        (author, content),
    )
    conn.commit()
    conn.close()


# ── Blind SQL Injection probes ──────────────────────────────────────────────

def blind_probe_vulnerable(username):
    """String-concat probe -- injectable."""
    conn = get_db()
    query = "SELECT id FROM users WHERE username='{}'".format(username)
    t0 = time.perf_counter()
    try:
        row = conn.execute(query).fetchone()
        found = row is not None
    except Exception:
        found = False
    elapsed = time.perf_counter() - t0
    conn.close()
    elapsed_ms = round(elapsed * 1000, 2)
    return {
        "found": found,
        "query": query,
        "elapsed_ms": elapsed_ms,
        "time_based": elapsed_ms > 500,
    }


def blind_probe_secure(username):
    """Parameterized probe -- safe."""
    conn = get_db()
    query = "SELECT id FROM users WHERE username = ?"
    t0 = time.perf_counter()
    try:
        row = conn.execute(query, (username,)).fetchone()
        found = row is not None
    except Exception:
        found = False
    elapsed = time.perf_counter() - t0
    conn.close()
    elapsed_ms = round(elapsed * 1000, 2)
    return {
        "found": found,
        "query": query + "  -- param: ['" + username + "']",
        "elapsed_ms": elapsed_ms,
        "time_based": elapsed_ms > 500,
    }


# ── Second-order injection ──────────────────────────────────────────────────

def set_display_name(user_id, display_name):
    """Always parameterized -- safe storage."""
    conn = get_db()
    conn.execute(
        "UPDATE users SET display_name = ? WHERE id = ?",
        (display_name, user_id),
    )
    conn.commit()
    conn.close()


def second_order_query_vulnerable(display_name):
    """Uses stored display_name unsafely -- injectable at Stage 2."""
    conn = get_db()
    query = "SELECT * FROM users WHERE username='{}'".format(display_name)
    try:
        row = conn.execute(query).fetchone()
    except Exception:
        row = None
    conn.close()
    return _row_to_dict(row)


def second_order_query_secure(display_name):
    """Parameterized -- safe."""
    conn = get_db()
    try:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ?", (display_name,)
        ).fetchone()
    except Exception:
        row = None
    conn.close()
    return _row_to_dict(row)


# ── Logging ─────────────────────────────────────────────────────────────────

def log_event(event_type, detail, ip, suspicious, mode, risk_score=0):
    conn = get_db()
    conn.execute(
        "INSERT INTO logs (event_type, detail, ip, suspicious, risk_score, mode) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (event_type, detail, ip, int(suspicious), risk_score, mode),
    )
    conn.commit()
    conn.close()


def get_logs(limit=100):
    conn = get_db()
    rows = conn.execute(
        "SELECT * FROM logs ORDER BY id DESC LIMIT ?", (limit,)
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def clear_logs():
    conn = get_db()
    cur = conn.execute("DELETE FROM logs")
    count = cur.rowcount
    conn.commit()
    conn.close()
    return count
