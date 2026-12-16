import json
import socket
import urllib.request
import urllib.error

SOURCE_DEVICE = "iot-sensor-001"
SOURCE_SEGMENT = "seg-iot"
TARGET_SEGMENT = "seg-db"
TARGET_HOST = "127.0.0.1"
TARGET_PORT = 5432  # Restricted database segment port

print(f"[1/3] Device '{SOURCE_DEVICE}' ({SOURCE_SEGMENT}) attempting cross-segment access -> {TARGET_SEGMENT}:{TARGET_PORT}...")

# Step 1: Attempt direct network socket connection to restricted segment
try:
    with socket.create_connection((TARGET_HOST, TARGET_PORT), timeout=2):
        print("[UNEXPECTED] Connection succeeded!")
except (socket.timeout, ConnectionRefusedError, OSError) as net_err:
    print(f"[2/3] NETWORK LAYER DENIED: Connection to {TARGET_SEGMENT} blocked ({net_err})")

# Step 2: Report unauthorized cross-segment access attempt to Zero Trust Master Gateway (8095) & Telemetry Receiver (8083)
violation_payload = {
    "device_id": SOURCE_DEVICE,
    "source_segment": SOURCE_SEGMENT,
    "target_segment": TARGET_SEGMENT,
    "action_attempted": "cross_segment_lateral_access",
    "temperature_c": 47.5,
    "humidity_percent": 88.0,
    "battery_percent": 22,
    "risk_score": 85,
    "risk_level": "HIGH",
    "decision": "DENY",
    "reasons": [
        f"unauthorized_cross_segment_access:{SOURCE_SEGMENT}->{TARGET_SEGMENT}",
        "default_deny_networkpolicy_violation",
    ],
}

for url in ["http://127.0.0.1:8095/ingest", "http://127.0.0.1:8095/telemetry", "http://127.0.0.1:8083/event"]:
    req = urllib.request.Request(
        url,
        data=json.dumps(violation_payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=2) as resp:
            print(f"[3/3] POLICY ENGINE LOGGED DENY -> {url} (HTTP {resp.status})")
    except Exception as e:
        print(f"   [WARN] {url} -> {e}")
        pass
