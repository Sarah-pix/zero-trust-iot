#!/usr/bin/env python3
"""Controlled Device Recovery Workflow for Zero Trust IoT Quarantine."""
import argparse
import json
import sqlite3
import subprocess
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DB_PATH = ROOT / "monitoring" / "dashboard" / "security_events.db"


def get_latest_risk(device_id):
    if not DB_PATH.is_file():
        return None
    try:
        conn = sqlite3.connect(str(DB_PATH))
        cur = conn.cursor()
        cur.execute(
            "SELECT risk_level, risk_score, timestamp FROM security_events "
            "WHERE device_id = ? ORDER BY timestamp DESC LIMIT 1",
            (device_id,),
        )
        row = cur.fetchone()
        conn.close()
        return row
    except sqlite3.Error:
        return None


def main():
    parser = argparse.ArgumentParser(description="Controlled Zero Trust Device Recovery")
    parser.add_argument("--device", default="quarantine-test-01", help="Device ID")
    parser.add_argument("--pod", default="quarantine-test", help="Kubernetes pod name")
    parser.add_argument("--namespace", default="seg-iot", help="Kubernetes namespace")
    parser.add_argument("--force", action="store_true", help="Bypass latest risk check for demo reset")
    args = parser.parse_args()

    latest = get_latest_risk(args.device)
    if latest and latest[0] == "HIGH" and not args.force:
        print(
            f"[RECOVERY BLOCKED] Latest recorded assessment for {args.device} is still HIGH "
            f"(score={latest[1]} at {latest[2]}). Send clean telemetry first or pass --force.",
            flush=True,
        )
        return

    cmd = ["kubectl", "label", "pod", args.pod, "-n", args.namespace, "security-state-"]
    res = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        print(f"[RECOVERY ERROR] kubectl failed: {res.stderr.strip()}", flush=True)
        return

    record = {
        "event": "device_recovery_completed",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "device_id": args.device,
        "namespace": args.namespace,
        "pod": args.pod,
        "quarantine_label_removed": True,
        "forced": args.force,
    }
    print(json.dumps(record), flush=True)


if __name__ == "__main__":
    main()
