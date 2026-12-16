import json

def _safe_loads(raw):
    if not raw:
        return None
    try:
        return json.loads(raw)
    except Exception:
        return None

import sqlite3
from pathlib import Path

DB_PATH = Path(__file__).with_name("security_events.db")


def initialize():
    with sqlite3.connect(DB_PATH) as connection:
        connection.execute("""
            CREATE TABLE IF NOT EXISTS security_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                device_id TEXT NOT NULL,
                risk_score INTEGER,
                risk_level TEXT,
                action TEXT,
                reasons_json TEXT NOT NULL,
                event_json TEXT NOT NULL,
                UNIQUE(device_id, timestamp)
            )
        """)


def save_assessments(assessments):
    initialize()
    saved = 0

    with sqlite3.connect(DB_PATH) as connection:
        for event in assessments:
            device_id = event.get("device_id")
            timestamp = event.get("timestamp")

            if not isinstance(device_id, str) or not device_id:
                continue
            if not isinstance(timestamp, str) or not timestamp:
                continue

            connection.execute("""
                INSERT OR IGNORE INTO security_events
                (timestamp, device_id, risk_score, risk_level, action,
                 reasons_json, event_json)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                timestamp,
                device_id,
                event.get("risk_score"),
                event.get("risk_level"),
                event.get("action"),
                json.dumps(event.get("reasons", [])),
                json.dumps(event),
            ))

            if connection.execute("SELECT changes()").fetchone()[0]:
                saved += 1

    return saved


def get_recent_events(limit=100):
    initialize()
    limit = max(1, min(int(limit), 500))

    with sqlite3.connect(DB_PATH) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute("""
            SELECT event_json
            FROM security_events
            ORDER BY id DESC
            LIMIT ?
        """, (limit,)).fetchall()

    return [e for row in reversed(rows) if (e := _safe_loads(row["event_json"])) is not None]

def get_latest_events_per_device():
    """Return the latest saved assessment for each device."""
    initialize()

    with sqlite3.connect(DB_PATH) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute("""
            SELECT event_json
            FROM security_events AS current
            WHERE id = (
                SELECT previous.id
                FROM security_events AS previous
                WHERE previous.device_id = current.device_id
                ORDER BY previous.timestamp DESC, previous.id DESC
                LIMIT 1
            )
            ORDER BY device_id
        """).fetchall()

    return [e for row in rows if (e := _safe_loads(row["event_json"])) is not None]

def get_high_risk_events(limit=100):
    """Return the most recent saved HIGH-risk events, including older history."""
    initialize()
    limit = max(1, min(int(limit), 500))

    with sqlite3.connect(DB_PATH) as connection:
        connection.row_factory = sqlite3.Row
        rows = connection.execute("""
            SELECT event_json
            FROM security_events
            WHERE risk_level = 'HIGH'
            ORDER BY timestamp DESC, id DESC
            LIMIT ?
        """, (limit,)).fetchall()

    return [e for row in reversed(rows) if (e := _safe_loads(row["event_json"])) is not None]

