"""Authenticated end-to-end telemetry and quarantine dry-run test."""

import json
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONTROLLER = PROJECT_ROOT / "security" / "quarantine_controller.py"

# Authenticate and send synthetic high-temperature telemetry inside the cluster.
cluster_test = r'''
import json
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
import os
import sys

# Use the simulator's existing authentication implementation.
sys.path.insert(0, "/app")
from device_identity import sign_challenge
from sensor_simulator import build_url_opener

device_id = "quarantine-test-01"
base_url = "https://telemetry-receiver.seg-app.svc.cluster.local:8080"
opener = build_url_opener(device_id)

reading = {
    "device_id": device_id,
    "timestamp": datetime.now(timezone.utc).isoformat(),
    "temperature_c": 99,
    "humidity_percent": 54.2,
    "battery_percent": 88,
}

# Load the device key from the simulator's mounted secret directory.
secret_dir = Path(os.environ.get("DEVICE_SECRETS_DIR", "/run/device-secrets"))
key = bytes.fromhex((secret_dir / f"{device_id}.key").read_text().strip())

# Request a fresh challenge.
challenge_url = (
    f"{base_url}/challenge?device_id={device_id}"
)
with opener.open(challenge_url, timeout=5) as response:
    challenge_result = json.loads(response.read().decode())

challenge = challenge_result["challenge"]

# Sign the exact telemetry payload.
signature = sign_challenge(
    device_id,
    challenge,
    key,
    payload=reading,
)

request = urllib.request.Request(
    f"{base_url}/telemetry",
    data=json.dumps(
        reading, separators=(",", ":"), allow_nan=False
    ).encode(),
    headers={
        "Content-Type": "application/json",
        "X-Device-Challenge": challenge,
        "X-Device-Signature": signature,
    },
    method="POST",
)

with opener.open(request, timeout=5) as response:
    print(response.read().decode())
'''

try:
    response = subprocess.run(
        [
            "kubectl", "exec", "-n", "seg-iot",
            "deployment/iot-sensor-simulator", "--",
            "python", "-c", cluster_test,
        ],
        capture_output=True,
        text=True,
        timeout=15,
    )

    if response.returncode != 0:
        raise RuntimeError(response.stderr.strip() or "kubectl exec failed")

    receiver_result = json.loads(response.stdout.strip())
    assessment = receiver_result.get("security_assessment")

    if not isinstance(assessment, dict):
        raise ValueError("Receiver returned no security assessment")

    event = {
        "device_id": "quarantine-test-01",
        "risk_level": assessment.get("risk_level"),
        "action": assessment.get("action"),
    }

    decision_result = subprocess.run(
        [sys.executable, str(CONTROLLER), "--dry-run"],
        input=json.dumps(event),
        capture_output=True,
        text=True,
        cwd=PROJECT_ROOT,
        timeout=10,
    )

    if decision_result.returncode != 0:
        raise RuntimeError(
            decision_result.stderr.strip() or "Controller dry-run failed"
        )

    decision = json.loads(decision_result.stdout)

    print(json.dumps({
        "telemetry_assessment": assessment,
        "quarantine_decision": decision,
        "kubernetes_changed": decision.get("kubernetes_changed"),
    }, indent=2))

except Exception as exc:
    print(f"End-to-end dry-run failed: {exc}", file=sys.stderr)
    sys.exit(1)
