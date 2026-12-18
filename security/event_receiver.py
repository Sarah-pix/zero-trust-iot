import hmac
import json
import logging
import urllib.request
import urllib.error
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from kubernetes import client, config
from kubernetes.client.rest import ApiException

HOST = "0.0.0.0"
PORT = 8083
MAX_BODY_BYTES = 16384
EVENT_TOKEN = os.environ.get("EVENT_TOKEN", "")
REGISTRY_PATH = Path(__file__).with_name("device_registry.json")

SAFE_TEST_DEVICE_ID = "quarantine-test-01"
SAFE_NAMESPACE = "seg-iot"
SAFE_WORKLOAD = "quarantine-test"
SAFE_SELECTOR = {"app": "quarantine-test"}

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s %(levelname)s %(message)s",
)


def load_registry():
    with REGISTRY_PATH.open(encoding="utf-8") as file:
        registry = json.load(file)
    if not isinstance(registry, dict):
        raise ValueError("Device registry must be a JSON object")
    return registry


def validate_event(event, registry):
    if not isinstance(event, dict):
        raise ValueError("Event must be a JSON object")

    device_id = event.get("device_id")
    risk_level = event.get("risk_level")
    action = event.get("action")

    if not isinstance(device_id, str) or not device_id.strip():
        raise ValueError("Invalid device_id")
    if risk_level not in {"LOW", "MEDIUM", "HIGH"}:
        raise ValueError("Invalid risk_level")
    if action not in {"ACCEPT", "ALERT"}:
        raise ValueError("Invalid action")
    if (risk_level in {"MEDIUM", "HIGH"}) != (action == "ALERT"):
        raise ValueError("Inconsistent assessment")

    device = registry.get(device_id)
    if not isinstance(device, dict):
        raise ValueError("Unregistered device_id")
    if device_id != SAFE_TEST_DEVICE_ID:
        raise ValueError("Testing is restricted to quarantine-test-01")
    if device.get("namespace") != SAFE_NAMESPACE:
        raise ValueError("Unexpected namespace")
    if device.get("workload") != SAFE_WORKLOAD:
        raise ValueError("Unexpected workload")
    if device.get("selector") != SAFE_SELECTOR:
        raise ValueError("Unexpected pod selector")

    return device_id, risk_level, action


def read_and_validate_target(v1):
    pods = v1.list_namespaced_pod(
        namespace=SAFE_NAMESPACE,
        label_selector="app=quarantine-test",
    ).items

    if len(pods) != 1:
        raise ValueError(
            f"Expected exactly one target pod; found {len(pods)}"
        )

    pod = pods[0]
    labels = pod.metadata.labels or {}
    statuses = pod.status.container_statuses or []
    ready = bool(statuses) and all(status.ready for status in statuses)

    if pod.metadata.name != SAFE_WORKLOAD:
        raise ValueError("Unexpected target pod name")
    if labels.get("app") != "quarantine-test":
        raise ValueError("Target pod label validation failed")
    if pod.status.phase != "Running":
        raise ValueError("Target pod is not Running")
    if not ready:
        raise ValueError("Target pod is not fully ready")

    return {
        "pod_name": pod.metadata.name,
        "phase": pod.status.phase,
        "ready": True,
        "labels": labels,
    }


def make_decision(event, device_id, risk_level, action, target):
    quarantine = risk_level == "HIGH" and action == "ALERT"
    return {
        "device_id": device_id,
        "namespace": SAFE_NAMESPACE,
        "workload": SAFE_WORKLOAD,
        "target_validation": target,
        "risk_level": risk_level,
        "monitor_action": action,
        "decision": "WOULD_QUARANTINE" if quarantine else "NO_QUARANTINE",
        "planned_label_change": (
            {"security-state": "quarantined"} if quarantine else None
        ),
        "dry_run": True,
        "kubernetes_changed": False,
        "mode": "READ_ONLY",
    }
ENFORCER_URL = os.environ.get(
    "ENFORCER_URL",
    "http://quarantine-enforcer.seg-iot.svc.cluster.local:8084/event"
)
def forward_to_enforcer(event):
    request = urllib.request.Request(
        ENFORCER_URL,
        data=json.dumps(event).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "X-Event-Token": EVENT_TOKEN,
        },
        method="POST",
    )

    with urllib.request.urlopen(request, timeout=5) as response:
        result = json.loads(response.read().decode("utf-8"))

    return result
class EventHandler(BaseHTTPRequestHandler):
    v1 = None

    def send_json(self, status, body):
        payload = json.dumps(body).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
            return True
        except (
            BrokenPipeError,
            ConnectionResetError,
            ConnectionAbortedError,
        ):
            logging.debug(
                "Client disconnected before HTTP response completed"
            )
            return False

    def do_GET(self):
        if self.path == "/health":
            self.send_json(200, {"status": "healthy", "mode": "READ_ONLY"})
        else:
            self.send_json(404, {"error": "not_found"})

    def do_POST(self):
        if self.path != "/event":
            self.send_json(404, {"error": "not_found"})
            return

        if not EVENT_TOKEN:
            self.send_json(503, {"error": "event_receiver_not_configured"})
            return

        supplied_token = self.headers.get("X-Event-Token", "")
        if not hmac.compare_digest(supplied_token, EVENT_TOKEN):
            self.send_json(401, {"error": "unauthorized"})
            return

        try:
            length = int(self.headers.get("Content-Length", "0"))
            if length <= 0 or length > MAX_BODY_BYTES:
                self.send_json(400, {"error": "invalid_content_length"})
                return

            event = json.loads(self.rfile.read(length))
            registry = load_registry()
            device_id, risk_level, action = validate_event(event, registry)
            target = read_and_validate_target(self.v1)
            result = make_decision(
                event, device_id, risk_level, action, target
            )
            enforcer_result = forward_to_enforcer(event)
            result["enforcer_result"] = enforcer_result

            logging.info(json.dumps({
                "event": "security_event_processed",
                "device_id": device_id,
                "risk_level": risk_level,
                "action": action,
                "decision": result["decision"],
                "mode": "READ_ONLY",
                "kubernetes_changed": False,
            }))
            self.send_json(200, result)

        except (ValueError, json.JSONDecodeError) as exc:
            self.send_json(400, {"error": str(exc)})
        except ApiException as exc:
            logging.error(
                "Kubernetes API error: status=%s reason=%s",
                exc.status, exc.reason,
            )
            self.send_json(503, {"error": "kubernetes_api_unavailable"})
        except Exception:
            logging.exception("Event processing failed")
            self.send_json(500, {"error": "event_processing_failed"})

    def log_message(self, fmt, *args):
        logging.info("%s - %s", self.client_address[0], fmt % args)


def main():
    if not EVENT_TOKEN:
        raise SystemExit("EVENT_TOKEN must be set; refusing to start")

    config.load_incluster_config()
    EventHandler.v1 = client.CoreV1Api()

    server = ThreadingHTTPServer((HOST, PORT), EventHandler)
    logging.info(
        "Authenticated read-only event receiver listening on %s:%s",
        HOST, PORT,
    )
    try:
        server.serve_forever()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
