import sqlite3
import json
from datetime import datetime, timezone

from flask import current_app, g


SCHEMA = """
CREATE TABLE IF NOT EXISTS devices (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ip_address TEXT NOT NULL UNIQUE,
    hostname TEXT,
    mac_address TEXT,
    device_type TEXT NOT NULL DEFAULT 'Unknown',
    status TEXT NOT NULL DEFAULT 'Unknown',
    last_seen TEXT,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS measurements (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL,
    checked_at TEXT NOT NULL,
    reachable INTEGER NOT NULL,
    latency_ms REAL,
    packet_loss_pct REAL DEFAULT 0,
    FOREIGN KEY (device_id) REFERENCES devices (id)
);
CREATE TABLE IF NOT EXISTS port_scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER NOT NULL,
    scanned_at TEXT NOT NULL,
    port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    state TEXT NOT NULL,
    service TEXT,
    FOREIGN KEY (device_id) REFERENCES devices (id)
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    device_id INTEGER,
    created_at TEXT NOT NULL,
    severity TEXT NOT NULL,
    rule_name TEXT NOT NULL,
    message TEXT NOT NULL,
    acknowledged INTEGER NOT NULL DEFAULT 0,
    FOREIGN KEY (device_id) REFERENCES devices (id)
);
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    event_type TEXT NOT NULL,
    message TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS inventory_archives (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    device_count INTEGER NOT NULL,
    contents_json TEXT NOT NULL
);
"""


def now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def get_db():
    if "db" not in g:
        # WAL allows readers while a short write is in progress. The timeout and
        # busy handler prevent normal background activity from failing instantly.
        g.db = sqlite3.connect(current_app.config["DATABASE"], timeout=15)
        g.db.row_factory = sqlite3.Row
        g.db.execute("PRAGMA busy_timeout = 15000")
        g.db.execute("PRAGMA journal_mode = WAL")
        g.db.execute("PRAGMA synchronous = NORMAL")
        g.db.execute("PRAGMA foreign_keys = ON")
    return g.db


def close_db(_error=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def init_db():
    db = get_db()
    db.executescript(SCHEMA)
    # Lightweight migration for databases created before device types existed.
    columns = {row["name"] for row in db.execute("PRAGMA table_info(devices)").fetchall()}
    if "device_type" not in columns:
        db.execute("ALTER TABLE devices ADD COLUMN device_type TEXT NOT NULL DEFAULT 'Unknown'")
    db.commit()


def log_event(event_type, message):
    db = get_db()
    db.execute("INSERT INTO events (created_at, event_type, message) VALUES (?, ?, ?)", (now(), event_type, message))
    db.commit()


def init_app(app):
    app.extensions.setdefault("netwatch_monitor_lock", __import__("threading").RLock())
    app.teardown_appcontext(close_db)
    with app.app_context():
        init_db()
