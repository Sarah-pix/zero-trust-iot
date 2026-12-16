import json
import urllib.request

SOURCE_DEVICE = "coldchain-reefer-02"
SOURCE_SEGMENT = "seg-iot"
TARGET_SEGMENT = "seg-app"

print(f"[1/2] Device '{SOURCE_DEVICE}' ({SOURCE_SEGMENT}) requesting authorized access -> {TARGET_SEGMENT}...")

accept_payload = {
    "device_id": SOURCE_DEVICE,
    "source_segment": SOURCE_SEGMENT,
    "target_segment": TARGET_SEGMENT,
    "action_attempted": "authorized_telemetry_ingest",
    "temperature_c": 3.9,
    "humidity_percent": 55.2,
    "battery_percent": 96,
    "risk_score": 5,
    "risk_level": "LOW",
    "decision": "ALLOW",
    "action": "ACCEPT",
    "reasons": [
        "identity_and_segment_approved",
        "digital_twin_thermal_baseline_verified",
    ],
}

for url in ["http://127.0.0.1:8095/ingest", "http://127.0.0.1:8095/telemetry", "http://127.0.0.1:8083/event"]:
    req = urllib.request.Request(
        url,
        data=json.dumps(accept_payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=2) as resp:
            print(f"[2/2] POLICY ENGINE ACCEPTED -> {url} (HTTP {resp.status})")
    except Exception as e:
        print(f"   [WARN] {url} -> {e}")
        pass
