"""SQLite storage for NetWatch.

Three tables:
- checks:          one row for each network check (TCP, DNS, HTTP)
- security_events: one row for each SSH authentication failure found in logs
- alerts:          alerts created by NetWatch (service down, SSH brute force)
"""

import sqlite3
from datetime import datetime
from pathlib import Path

from netwatch import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS checks (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    checked_at  TEXT NOT NULL,          -- ISO 8601 local time
    check_type  TEXT NOT NULL,          -- TCP, DNS or HTTP
    target      TEXT NOT NULL,          -- e.g. 8.8.8.8:53, google.com, https://...
    status      TEXT NOT NULL,          -- UP or DOWN
    latency_ms  REAL,                   -- response time (NULL when not measured)
    detail      TEXT                    -- IP list, HTTP code or error message
);

CREATE TABLE IF NOT EXISTS security_events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    event_time   TEXT NOT NULL,         -- time written in the log
    event_type   TEXT NOT NULL,         -- FAILED_PASSWORD or INVALID_USER
    username     TEXT,
    source_ip    TEXT,
    source_port  INTEGER,
    raw_line     TEXT NOT NULL UNIQUE,  -- UNIQUE: the same log line is saved only once
    collected_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS alerts (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at  TEXT NOT NULL,
    alert_type  TEXT NOT NULL,          -- SERVICE_DOWN or SSH_BRUTE_FORCE
    severity    TEXT NOT NULL,          -- WARNING or HIGH
    source      TEXT NOT NULL,          -- target or IP address
    message     TEXT NOT NULL,
    alert_key   TEXT NOT NULL UNIQUE    -- UNIQUE: avoids duplicated alerts
);

CREATE INDEX IF NOT EXISTS idx_checks_target ON checks (target, checked_at);
CREATE INDEX IF NOT EXISTS idx_events_ip ON security_events (source_ip, event_time);
"""


def now_iso():
    """Current local time with timezone, e.g. 2026-11-27T19:05:00-03:00."""
    return datetime.now().astimezone().isoformat(timespec="seconds")


def connect(db_path=None):
    """Open the database and create the tables if they do not exist."""
    path = Path(db_path or config.DB_PATH)
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(path)
    conn.row_factory = sqlite3.Row  # rows behave like dicts: row["status"]
    conn.executescript(SCHEMA)
    return conn


def save_check(conn, result):
    """Save one network check result (a dict from network.py). Returns the row id."""
    cursor = conn.execute(
        "INSERT INTO checks (checked_at, check_type, target, status, latency_ms, detail) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (
            result.get("checked_at", now_iso()),
            result["check_type"],
            result["target"],
            result["status"],
            result.get("latency_ms"),
            result.get("detail"),
        ),
    )
    conn.commit()
    return cursor.lastrowid


def last_status(conn, target, check_type):
    """Return the most recent status of a target, or None if never checked."""
    row = conn.execute(
        "SELECT status FROM checks WHERE target = ? AND check_type = ? "
        "ORDER BY id DESC LIMIT 1",
        (target, check_type),
    ).fetchone()
    return row["status"] if row else None


def save_security_event(conn, event):
    """Save one security event. Returns True if it is new, False if duplicated."""
    cursor = conn.execute(
        "INSERT OR IGNORE INTO security_events "
        "(event_time, event_type, username, source_ip, source_port, raw_line, collected_at) "
        "VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            event["event_time"],
            event["event_type"],
            event.get("username"),
            event.get("source_ip"),
            event.get("source_port"),
            event["raw_line"],
            now_iso(),
        ),
    )
    conn.commit()
    return cursor.rowcount == 1


def save_alert(conn, alert_type, severity, source, message, alert_key):
    """Save an alert. Returns True if it is new, False if it already existed."""
    cursor = conn.execute(
        "INSERT OR IGNORE INTO alerts (created_at, alert_type, severity, source, message, alert_key) "
        "VALUES (?, ?, ?, ?, ?, ?)",
        (now_iso(), alert_type, severity, source, message, alert_key),
    )
    conn.commit()
    return cursor.rowcount == 1


def failed_password_events(conn):
    """Return (source_ip, event_time) of all FAILED_PASSWORD events, oldest first."""
    return conn.execute(
        "SELECT source_ip, event_time FROM security_events "
        "WHERE event_type = 'FAILED_PASSWORD' AND source_ip IS NOT NULL "
        "ORDER BY source_ip, event_time"
    ).fetchall()
