import hashlib, json, sqlite3, time

class TamperEvidentAuditLog:
    def __init__(self, db_path: str = "security/audit_chain.db"):
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self.conn.execute("""
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp REAL NOT NULL,
                event_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                curr_hash TEXT NOT NULL
            )
        """)
        self.conn.commit()

    def _compute_hash(self, prev_hash: str, timestamp: float, event_json: str) -> str:
        payload = f"{prev_hash}|{timestamp:.6f}|{event_json}".encode("utf-8")
        return hashlib.sha256(payload).hexdigest()

    def append(self, event: dict) -> str:
        cur = self.conn.execute("SELECT curr_hash FROM audit_log ORDER BY id DESC LIMIT 1")
        row = cur.fetchone()
        prev_hash = row[0] if row else "0" * 64
        ts = time.time()
        event_json = json.dumps(event, sort_keys=True)
        curr_hash = self._compute_hash(prev_hash, ts, event_json)
        self.conn.execute(
            "INSERT INTO audit_log (timestamp, event_json, prev_hash, curr_hash) VALUES (?, ?, ?, ?)",
            (ts, event_json, prev_hash, curr_hash),
        )
        self.conn.commit()
        return curr_hash

    def verify_integrity(self) -> tuple[bool, int]:
        rows = self.conn.execute(
            "SELECT id, timestamp, event_json, prev_hash, curr_hash FROM audit_log ORDER BY id ASC"
        ).fetchall()
        expected_prev = "0" * 64
        for row_id, ts, event_json, prev_hash, curr_hash in rows:
            if prev_hash != expected_prev:
                return False, row_id
            if self._compute_hash(prev_hash, ts, event_json) != curr_hash:
                return False, row_id
            expected_prev = curr_hash
        return True, len(rows)

if __name__ == "__main__":
    log = TamperEvidentAuditLog(":memory:")
    log.append({"device": "iot-sensor-001", "risk": "LOW", "action": "ACCEPT"})
    log.append({"device": "quarantine-test-01", "risk": "HIGH", "action": "QUARANTINE"})
    ok, count = log.verify_integrity()
    print(f"Before tampering -> intact={ok}, records={count}")

    # Simulate attacker altering row 1
    log.conn.execute("UPDATE audit_log SET event_json='{\"tampered\":true}' WHERE id=1")
    ok, broken_id = log.verify_integrity()
    print(f"After tampering  -> intact={ok}, broken_at_id={broken_id}")
