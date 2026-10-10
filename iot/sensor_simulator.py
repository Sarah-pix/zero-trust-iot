import json
import random
import time
import urllib.request
from datetime import datetime, timezone

DEVICE_ID = "iot-sensor-001"
RECEIVER_URL = "http://telemetry-receiver.seg-app.svc.cluster.local:8080/telemetry"

def generate_reading():
    return {
        "device_id": DEVICE_ID,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "temperature_c": round(random.uniform(20.0, 35.0), 2),
        "humidity_percent": round(random.uniform(30.0, 80.0), 2),
        "battery_percent": random.randint(50, 100),
    }

if __name__ == "__main__":
    print(f"Sending sensor readings to {RECEIVER_URL}")
    try:
        while True:
            reading = generate_reading()
            payload = json.dumps(reading).encode("utf-8")
            request = urllib.request.Request(
                RECEIVER_URL,
                data=payload,
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            try:
                with urllib.request.urlopen(request, timeout=3) as response:
                    print(response.read().decode("utf-8"), flush=True)
            except Exception as error:
                print(f"Telemetry send failed: {error}", flush=True)
            time.sleep(5)
    except KeyboardInterrupt:
        print("\nSensor simulator stopped.")
