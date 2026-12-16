import hmac
import json
import logging
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from kubernetes import client, config
from kubernetes.client.rest import ApiException


HOST = "0.0.0.0"
PORT = 8084
MAX_BODY_BYTES = 16384

EVENT_TOKEN = os.environ.get("EVENT_TOKEN", "")
ENFORCE_QUARANTINE = (
    os.environ.get("ENFORCE_QUARANTINE", "false").lower() == "true"
)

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
        raise ValueError("Invalid device registry")

    return registry


def validate_event(event, registry):
    if not isinstance(event, dict):
        raise ValueError("Event must be a JSON object")

    device_id = event.get("device_id")
    risk_level = event.get("risk_level")
    action = event.get("action")

    if device_id != SAFE_TEST_DEVICE_ID:
        raise ValueError("Unauthorized test device")

    if risk_level not in {"LOW", "MEDIUM", "HIGH"}:
        raise ValueError("Invalid risk level")

    if action not in {"ACCEPT", "ALERT"}:
        raise ValueError("Invalid action")

    if (risk_level == "HIGH") != (action == "ALERT"):
        raise ValueError("Inconsistent assessment")

    device = registry.get(device_id)

    if not isinstance(device, dict):
        raise ValueError("Unregistered device")

    if device.get("namespace") != SAFE_NAMESPACE:
        raise ValueError("Unexpected namespace")

    if device.get("workload") != SAFE_WORKLOAD:
        raise ValueError("Unexpected workload")

    if device.get("selector") != SAFE_SELECTOR:
        raise ValueError("Unexpected pod selector")

    return risk_level, action


def validate_target(v1):
    pod = v1.read_namespaced_pod(
        name=SAFE_WORKLOAD,
        namespace=SAFE_NAMESPACE,
    )

    labels = pod.metadata.labels or {}

    statuses = pod.status.container_statuses or []
    ready = bool(statuses) and all(s.ready for s in statuses)

    if pod.metadata.name != SAFE_WORKLOAD:
        raise ValueError("Unexpected pod")

    if labels.get("app") != SAFE_SELECTOR["app"]:
        raise ValueError("Pod label validation failed")

    if pod.status.phase != "Running":
        raise ValueError("Pod is not Running")

    if not ready:
        raise ValueError("Pod is not ready")

    return labels


def process_event(event, registry, v1):
    risk_level, action = validate_event(event, registry)

    if risk_level != "HIGH" or action != "ALERT":
        return {
            "decision": "NO_QUARANTINE",
            "mode": "ENFORCEMENT" if ENFORCE_QUARANTINE else "DRY_RUN",
            "kubernetes_changed": False,
        }

    labels = validate_target(v1)

    if labels.get("security-state") == "quarantined":
        return {
            "decision": "ALREADY_QUARANTINED",
            "kubernetes_changed": False,
        }

    if not ENFORCE_QUARANTINE:
        return {
            "decision": "WOULD_QUARANTINE",
            "planned_label_change": {
                "security-state": "quarantined"
            },
            "mode": "DRY_RUN",
            "kubernetes_changed": False,
        }

    v1.patch_namespaced_pod(
        name=SAFE_WORKLOAD,
        namespace=SAFE_NAMESPACE,
        body={
            "metadata": {
                "labels": {
                    "security-state": "quarantined"
                }
            }
        },
    )

    logging.warning("Test pod quarantined: %s", SAFE_WORKLOAD)

    return {
        "decision": "QUARANTINED",
        "mode": "ENFORCEMENT",
        "kubernetes_changed": True,
    }


class EnforcerHandler(BaseHTTPRequestHandler):
    v1 = None

    def send_json(self, status, body):
        payload = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        if self.path == "/health":
            self.send_json(200, {
                "status": "healthy",
                "mode": "ENFORCEMENT" if ENFORCE_QUARANTINE else "DRY_RUN",
            })
        else:
            self.send_json(404, {"error": "not_found"})

    def do_POST(self):
        if self.path != "/event":
            self.send_json(404, {"error": "not_found"})
            return

        if not EVENT_TOKEN:
            self.send_json(503, {"error": "not_configured"})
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

            result = process_event(
                event,
                load_registry(),
                self.v1,
            )

            self.send_json(200, result)

        except (ValueError, json.JSONDecodeError) as exc:
            self.send_json(400, {"error": str(exc)})

        except ApiException:
            logging.exception("Kubernetes API error")
            self.send_json(503, {"error": "kubernetes_api_error"})

        except Exception:
            logging.exception("Enforcement error")
            self.send_json(500, {"error": "internal_error"})

    def log_message(self, fmt, *args):
        logging.info(fmt, *args)


def main():
    if not EVENT_TOKEN:
        raise SystemExit("EVENT_TOKEN must be configured")

    config.load_incluster_config()
    EnforcerHandler.v1 = client.CoreV1Api()

    server = ThreadingHTTPServer((HOST, PORT), EnforcerHandler)

    logging.info(
        "Quarantine enforcer started; mode=%s",
        "ENFORCEMENT" if ENFORCE_QUARANTINE else "DRY_RUN",
    )

    server.serve_forever()


if __name__ == "__main__":
    main()
