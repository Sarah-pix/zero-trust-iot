#!/usr/bin/env python3
"""Cryptographic SHA-256 tamper-evident audit log chain for Zero Trust IoT."""
import argparse
import hashlib
import json
import sqlite3
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DB_PATH = ROOT / "monitoring" / "dashboard" / "security_events.db"
GENESIS_HASH = "0" * 64


def init_chain_table(conn):
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS tamper_evident_audit (
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT NOT NULL,
            device_id TEXT NOT NULL,
            risk_level TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            action TEXT NOT NULL,
            prev_hash TEXT NOT NULL,
            record_hash TEXT NOT NULL
        )
        """
    )


def compute_hash(prev_hash, timestamp, device_id, risk_level, risk_score, action):
    canonical = f"{prev_hash}|{timestamp}|{device_id}|{risk_level}|{risk_score}|{action}"
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def sync_from_security_events(db_path=DB_PATH):
    """Append any unchained rows from security_events into the hash chain."""
    if not Path(db_path).is_file():
        return {"synced": 0, "status": "db_not_found"}

    conn = sqlite3.connect(str(db_path))
    init_chain_table(conn)
    cur = conn.cursor()

    cur.execute("SELECT COUNT(*) FROM tamper_evident_audit")
    chained_count = cur.fetchone()[0]

    cur.execute("SELECT record_hash FROM tamper_evident_audit ORDER BY seq DESC LIMIT 1")
    row = cur.fetchone()
    prev_hash = row[0] if row else GENESIS_HASH

    # Check if security_events table exists
    cur.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name='security_events'"
    )
    if not cur.fetchone():
        conn.close()
        return {"synced": 0, "status": "no_events_table"}

    cur.execute(
        "SELECT timestamp, device_id, risk_level, risk_score, action "
        "FROM security_events ORDER BY rowid ASC LIMIT -1 OFFSET ?",
        (chained_count,),
    )
    new_rows = cur.fetchall()
    for ts, dev, level, score, action in new_rows:
        ts_s = str(ts or "")
        dev_s = str(dev or "")
        lvl_s = str(level or "UNKNOWN")
        scr_i = int(score or 0)
        act_s = str(action or "UNKNOWN")
        rec_hash = compute_hash(prev_hash, ts_s, dev_s, lvl_s, scr_i, act_s)
        cur.execute(
            """
            INSERT INTO tamper_evident_audit
            (timestamp, device_id, risk_level, risk_score, action, prev_hash, record_hash)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (ts_s, dev_s, lvl_s, scr_i, act_s, prev_hash, rec_hash),
        )
        prev_hash = rec_hash

    conn.commit()
    conn.close()
    return {"synced": len(new_rows), "status": "ok"}


def verify_chain(db_path=DB_PATH):
    """Verify every block in the SHA-256 audit chain."""
    if not Path(db_path).is_file():
        return {"valid": True, "total_records": 0, "broken_seq": None, "head_hash": GENESIS_HASH}

    sync_from_security_events(db_path)
    conn = sqlite3.connect(str(db_path))
    init_chain_table(conn)
    cur = conn.cursor()
    cur.execute(
        "SELECT seq, timestamp, device_id, risk_level, risk_score, action, prev_hash, record_hash "
        "FROM tamper_evident_audit ORDER BY seq ASC"
    )
    rows = cur.fetchall()
    conn.close()

    expected_prev = GENESIS_HASH
    for seq, ts, dev, level, score, action, prev_hash, record_hash in rows:
        recomputed = compute_hash(expected_prev, ts, dev, level, score, action)
        if prev_hash != expected_prev or record_hash != recomputed:
            return {
                "valid": False,
                "total_records": len(rows),
                "broken_seq": seq,
                "head_hash": expected_prev,
            }
        expected_prev = record_hash

    return {
        "valid": True,
        "total_records": len(rows),
        "broken_seq": None,
        "head_hash": expected_prev,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Verify Tamper-Evident Audit Chain")
    parser.add_argument("--verify", action="store_true", help="Verify hash chain integrity")
    args = parser.parse_args()
    print(json.dumps(verify_chain(), indent=2))
