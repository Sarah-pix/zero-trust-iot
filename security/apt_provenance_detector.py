import json
import sqlite3
from datetime import datetime, timezone
from audit_chain import DB_PATH
from audit_logger import record_security_event

APT_KILL_CHAIN = ["RPL_ROGUE_SINK_REJECTED", "ABAC_DENY", "ALERT"]


def scan_provenance_chain(window_limit: int = 25) -> dict:
    conn = sqlite3.connect(DB_PATH)
    rows = conn.execute(
        "SELECT timestamp, device_id, action FROM security_events ORDER BY id DESC LIMIT ?",
        (window_limit,),
    ).fetchall()
    conn.close()

    actions_seen = [r[2] for r in reversed(rows)]
    matched_stages = [
        stage for stage in APT_KILL_CHAIN if any(stage in act for act in actions_seen)
    ]
    apt_detected = len(matched_stages) >= 2

    report = {
        "event": "temporal_provenance_scan",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "events_analyzed": len(rows),
        "matched_kill_chain_stages": matched_stages,
        "apt_multi_step_alert": apt_detected,
    }
    if apt_detected:
        record_security_event(
            "cluster-mesh",
            "HIGH",
            95,
            "APT_MULTI_STEP_CHAIN_DETECTED",
            f"Stages={matched_stages}",
        )
    return report


if __name__ == "__main__":
    print(json.dumps(scan_provenance_chain(), indent=2))
