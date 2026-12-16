import argparse
import json
import sqlite3
import time
from audit_chain import DB_PATH
from closed_loop_pipeline import run_autonomous_pipeline


def watch_live_k3s_stream(poll_interval: float = 3.0, single_pass: bool = False):
    conn = sqlite3.connect(DB_PATH)
    last_id = conn.execute("SELECT COALESCE(MAX(id), 0) FROM security_events").fetchone()[0]
    conn.close()

    print(f"[SOAR-DAEMON] Watching live K3s security_events after id={last_id}...")
    while True:
        conn = sqlite3.connect(DB_PATH)
        new_rows = conn.execute(
            "SELECT id, device_id, risk_level, risk_score, action FROM security_events WHERE id > ? ORDER BY id ASC",
            (last_id,),
        ).fetchall()
        conn.close()

        for row_id, device_id, risk_level, risk_score, action in new_rows:
            last_id = row_id
            # Only trigger full pipeline on real K3s telemetry/alerts to avoid recursive loops
            if device_id == "quarantine-test-01" and ("ALERT" in action or "TELEMETRY" in action):
                simulated_temp = 44.0 if risk_level == "HIGH" else 4.1
                verdict = run_autonomous_pipeline(
                    device_id=device_id,
                    pod_name="quarantine-test",
                    temp_c=simulated_temp,
                    humidity_pct=62.0,
                )
                print(json.dumps({
                    "event": "live_k3s_soar_reaction",
                    "trigger_event_id": row_id,
                    "trigger_action": action,
                    "pipeline_verdict": verdict["final_verdict"],
                }, indent=2))

        if single_pass:
            break
        time.sleep(poll_interval)


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Live K3s Telemetry-to-SOAR Daemon")
    p.add_argument("--once", action="store_true", help="Run a single poll check and exit")
    args = p.parse_args()
    watch_live_k3s_stream(single_pass=args.once)
