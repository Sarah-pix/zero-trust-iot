import json
import random
import sys
import time
import urllib.request

ENDPOINTS = [
    "http://127.0.0.1:8083/event",
    "http://127.0.0.1:8095/telemetry",
]

DEVICES = [
    {"device_id": "iot-sensor-001", "temp": (23.5, 25.5), "hum": (45.0, 52.0), "bat": 85},
    {"device_id": "quarantine-test-01", "temp": (22.0, 24.5), "hum": (44.0, 50.0), "bat": 90},
    {"device_id": "coldchain-reefer-02", "temp": (3.2, 4.5), "hum": (58.0, 64.0), "bat": 94},
    {"device_id": "scada-plc-01", "temp": (28.5, 31.0), "hum": (39.0, 44.0), "bat": 100},
    {"device_id": "edge-ai-node-01", "temp": (42.0, 46.0), "hum": (35.0, 41.0), "bat": 88},
    {"device_id": "5g-urllc-gateway-01", "temp": (34.0, 37.5), "hum": (43.0, 48.0), "bat": 97},
]

def post_json(url, payload):
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=2) as resp:
            return resp.status
    except Exception:
        return None

def run_normal_loop(interval=4):
    print("Streaming live telemetry for all 6 IoT devices (Ctrl+C to stop)...")
    while True:
        for d in DEVICES:
            payload = {
                "device_id": d["device_id"],
                "temperature_c": round(random.uniform(*d["temp"]), 1),
                "humidity_percent": round(random.uniform(*d["hum"]), 1),
                "battery_percent": d["bat"],
            }
            for ep in ENDPOINTS:
                post_json(ep, payload)
        print(f"Sent batch for 6 devices -> waiting {interval}s")
        time.sleep(interval)

def trigger_attack_spike(target="quarantine-test-01"):
    payload = {
        "device_id": target,
        "temperature_c": 48.9,
        "humidity_percent": 92.0,
        "battery_percent": 19,
        "attack_type": "thermal_zscore_and_puf_replay",
    }
    for ep in ENDPOINTS:
        status = post_json(ep, payload)
        print(f"Injected HIGH-RISK spike on {target} -> {ep} (status={status})")

if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "attack":
        target_dev = sys.argv[2] if len(sys.argv) > 2 else "quarantine-test-01"
        trigger_attack_spike(target_dev)
    else:
        run_normal_loop()
