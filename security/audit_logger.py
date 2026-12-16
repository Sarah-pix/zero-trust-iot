import json
import sqlite3
from datetime import datetime, timezone
from audit_chain import DB_PATH, sync_from_security_events


def record_security_event(device_id, risk_level, risk_score, action, details=""):
    ts = datetime.now(timezone.utc).isoformat()
    reasons_list = [details] if details else [action]
    conn = sqlite3.connect(DB_PATH)
    try:
        info = conn.execute("PRAGMA table_info(security_events)").fetchall()
        row_data = {
            "timestamp": ts,
            "device_id": device_id,
            "risk_level": risk_level,
            "risk_score": risk_score,
            "action": action,
            "reasons_json": json.dumps(reasons_list),
            "reasons": json.dumps(reasons_list),
            "details": details,
        }
        insert_cols = []
        insert_vals = []
        for cid, name, col_type, notnull, dflt_value, pk in info:
            if pk:
                continue
            if name in row_data:
                insert_cols.append(name)
                insert_vals.append(row_data[name])
            elif notnull and dflt_value is None:
                insert_cols.append(name)
                insert_vals.append(0 if "INT" in col_type.upper() else "")

        placeholders = ", ".join(["?"] * len(insert_cols))
        conn.execute(
            f"INSERT INTO security_events ({', '.join(insert_cols)}) VALUES ({placeholders})",
            insert_vals,
        )
        conn.commit()
    finally:
        conn.close()
    sync_from_security_events(DB_PATH)
