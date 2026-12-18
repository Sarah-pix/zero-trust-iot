import json
import random
import time
import urllib.request

URL = "http://127.0.0.1:8088/api/v1/simulate/telemetry"


def send_event(mode: str, device_id: str = "iot-sensor-001"):
    payload = json.dumps({"mode": mode, "device_id": device_id}).encode("utf-8")
    req = urllib.request.Request(
        URL,
        data=payload,
        headers={"Content-Type": "application/json", "X-Role": "operator"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=5) as resp:
        return json.loads(resp.read().decode("utf-8"))


if __name__ == "__main__":
    print("Streaming live telemetry to Control Plane (Ctrl+C to stop)...")
    while True:
        r = random.random()
        mode = "normal" if r < 0.75 else ("replay" if r < 0.90 else "ai_burst")
        try:
            res = send_event(mode)
            print(f"[{time.strftime('%H:%M:%S')}] mode={mode:<8} action={res.get('action'):<10} latency={res.get('total_ms')} ms")
        except Exception as e:
            print(f"[{time.strftime('%H:%M:%S')}] error: {e}")
        time.sleep(2.0)
