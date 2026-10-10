import json
import subprocess
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
CONTROLLER = PROJECT_ROOT / "security" / "quarantine_controller.py"

# Run the telemetry request inside Kubernetes, where cluster DNS works.
cluster_test = r'''
import json
import urllib.request
from datetime import datetime, timezone

reading = {
    "device_id": "quarantine-test-01",
    "timestamp": datetime.now(timezone.utc).isoformat(),
    "temperature_c": 99,
    "humidity_percent": 54.2,
    "battery_percent": 88,
}
request = urllib.request.Request(
    "http://telemetry-receiver.seg-app.svc.cluster.local:8080/telemetry",
    data=json.dumps(reading).encode(),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(request, timeout=5) as response:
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
