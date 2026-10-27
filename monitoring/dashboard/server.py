#!/usr/bin/env python3
"""Local read-only dashboard API for Zero Trust IoT telemetry."""
import json
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse
from event_store import save_assessments, get_recent_events, get_latest_events_per_device
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "security"))
from zero_trust_policy import evaluate_access

ROOT = Path(__file__).resolve().parents[2]
HTML_FILE = ROOT / "monitoring" / "dashboard" / "index.html"
HOST = "127.0.0.1"
PORT = 8000

def read_microsegmentation_policies():
    """Read Kubernetes NetworkPolicies without changing the cluster."""
    command = [
        "kubectl", "get", "networkpolicies",
        "--all-namespaces", "-o", "json",
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return {
            "available": False,
            "error": "kubectl_unavailable",
            "policies": [],
        }

    if result.returncode != 0:
        return {
            "available": False,
            "error": "policy_read_failed",
            "policies": [],
        }

    try:
        items = json.loads(result.stdout).get("items", [])
    except (json.JSONDecodeError, AttributeError):
        return {
            "available": False,
            "error": "invalid_policy_response",
            "policies": [],
        }

    policies = []

    for item in items:
        metadata = item.get("metadata", {})
        spec = item.get("spec", {})

        rules = []
        for direction in ("ingress", "egress"):
            for rule in spec.get(direction, []):
                peers = rule.get("from" if direction == "ingress" else "to", [])

                ports = [
                    {
                        "protocol": p.get("protocol", "TCP"),
                        "port": p.get("port", "ALL"),
                    }
                    for p in rule.get("ports", [])
                ]

                rules.append({
                    "direction": direction.upper(),
                    "peers": peers,
                    "ports": ports or [{"protocol": "ALL", "port": "ALL"}],
                })

        policies.append({
            "namespace": metadata.get("namespace", "unknown"),
            "name": metadata.get("name", "unknown"),
            "pod_selector": spec.get("podSelector", {}),
            "policy_types": spec.get("policyTypes", []),
            "ingress_rule_count": len(spec.get("ingress", [])),
            "egress_rule_count": len(spec.get("egress", [])),
            "rules": rules,
        })

    policies.sort(key=lambda p: (p["namespace"], p["name"]))

    return {
        "available": True,
        "error": None,
        "policies": policies,
    }


def read_logs(namespace, workload, tail=300):
    command = [
        "kubectl", "logs",
        "-n", namespace, f"deployment/{workload}",
        f"--tail={tail}",
    ]
    try:
        result = subprocess.run(
            command, capture_output=True, text=True, timeout=8, check=False
        )
    except (OSError, subprocess.TimeoutExpired):
        return [], "log_command_failed"

    if result.returncode != 0:
        return [], "log_access_unavailable"

    records = []
    for line in result.stdout.splitlines():
        # Telemetry logs are standalone JSON lines.
        try:
            item = json.loads(line)
            if isinstance(item, dict):
                records.append(item)
                continue
        except json.JSONDecodeError:
            pass

        # Monitor logs prefix JSON with timestamp and "INFO security_assessment".
        marker = "INFO security_assessment "
        if marker in line:
            payload = line.split(marker, 1)[1]
            try:
                event = json.loads(payload)
            except json.JSONDecodeError:
                continue
            if isinstance(event, dict):
                records.append({"event": "security_assessment", **event})

    return records, None


def snapshot():
    telemetry_logs, telemetry_error = read_logs(
        "seg-app", "telemetry-receiver"
    )
    monitor_logs, monitor_error = read_logs(
        "seg-security", "zero-trust-security-monitor"
    )

    telemetry = []
    for record in telemetry_logs:
        if record.get("event") != "telemetry_received":
            continue
        reading = record.get("telemetry")
        if isinstance(reading, dict) and isinstance(reading.get("device_id"), str):
            telemetry.append({
                "received_at": record.get("received_at"),
                "device_id": reading.get("device_id"),
                "timestamp": reading.get("timestamp"),
                "temperature_c": reading.get("temperature_c"),
                "humidity_percent": reading.get("humidity_percent"),
                "battery_percent": reading.get("battery_percent"),
            })

    assessments = []

    # Receiver logs contain the authoritative assessment nested in each
    # telemetry record. Include these so test-device events are visible too.
    for record in telemetry_logs:
        if record.get("event") != "security_assessment":
            continue
        event = record.get("assessment")
        if isinstance(event, dict) and isinstance(event.get("device_id"), str):
            assessments.append({
                "timestamp": event.get("timestamp"),
                "device_id": event.get("device_id"),
                "risk_score": event.get("risk_score"),
                "risk_level": event.get("risk_level"),
                "reasons": event.get("reasons", []),
                "action": event.get("action"),
                "event_delivery": event.get("event_delivery", {}),
            })

    # Also include monitor assessments; deduplicate identical device/timestamp
    # events because the same assessment can be logged by both components.
    for record in monitor_logs:
        if record.get("event") != "security_assessment":
            continue
        try:
            event = json.loads(record.get("message", ""))
        except (json.JSONDecodeError, TypeError):
            event = record
        if isinstance(event, dict) and isinstance(event.get("device_id"), str):
            assessments.append({
                "timestamp": event.get("timestamp"),
                "device_id": event.get("device_id"),
                "risk_score": event.get("risk_score"),
                "risk_level": event.get("risk_level"),
                "reasons": event.get("reasons", []),
                "action": event.get("action"),
                "event_delivery": event.get("event_delivery", {}),
            })

    unique_assessments = {}
    for event in assessments:
        unique_assessments[(event["device_id"], event["timestamp"])] = event
    assessments = sorted(
        unique_assessments.values(),
        key=lambda event: event.get("timestamp") or "",
    )

    latest_by_device = {}
    for event in assessments:
        latest_by_device[event["device_id"]] = event

    devices = []
    for reading in telemetry:
        devices.append({
            **reading,
            "assessment": latest_by_device.get(reading["device_id"]),
        })

    save_assessments(assessments)
    persistent_assessments = get_recent_events(100)
    latest_device_assessments = get_latest_events_per_device()

    # Demonstration only: device identity is not verified by this dashboard.

    # Demonstration only: device identity is not verified by this dashboard.
    # This does not authenticate devices or modify Kubernetes resources.
    from datetime import datetime, timezone

    zero_trust_decisions = []

    for event in latest_device_assessments:
        assessment_available = (
            isinstance(event, dict)
            and isinstance(event.get("risk_score"), (int, float))
            and not isinstance(event.get("risk_score"), bool)
            and event.get("risk_level") in {"LOW", "MEDIUM", "HIGH"}
        )

        zero_trust_decisions.append(evaluate_access(
            device_id=event.get("device_id"),
            identity_verified=False,
            risk_score=(
                event.get("risk_score")
                if assessment_available
                else None
            ),
            requested_segment="seg-iot",
            allowed_segments=["seg-iot"],
            last_verified=None,
            assessment_available=assessment_available,
        ))


    # Preserve older HIGH-risk events alongside the recent event window.
    from event_store import get_high_risk_events
    high_risk_events = get_high_risk_events(100)
    combined = {
        (event.get("device_id"), event.get("timestamp")): event
        for event in persistent_assessments
    }
    for event in high_risk_events:
        combined[(event.get("device_id"), event.get("timestamp"))] = event
    persistent_assessments = sorted(
        combined.values(),
        key=lambda event: event.get("timestamp") or "",
    )

    return {
        "telemetry": devices[-50:],
        "assessments": assessments[-50:],
        "persistent_assessments": persistent_assessments,
        "latest_device_assessments": latest_device_assessments,
        "zero_trust_decisions": zero_trust_decisions,
        "source": "Kubernetes telemetry and assessment records",
        "history_source": "Local persistent event store",
        "microsegmentation": read_microsegmentation_policies(),
        "notes": [
            "Data is limited to the latest retained Kubernetes log lines.",
            "Missing data means unavailable, not zero risk.",
            "Quarantine is not triggered by this dashboard.",
        ],
    }

class Handler(BaseHTTPRequestHandler):
    def send_bytes(self, status, content_type, payload):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/api/snapshot":
            data = json.dumps(snapshot(), allow_nan=False).encode("utf-8")
            self.send_bytes(200, "application/json; charset=utf-8", data)
        elif path == "/api/microsegmentation":
            data = json.dumps(
                read_microsegmentation_policies(),
                allow_nan=False,
            ).encode("utf-8")
            self.send_bytes(200, "application/json; charset=utf-8", data)
        elif path == "/" or path == "/index.html":
            if not HTML_FILE.is_file():
                self.send_bytes(404, "text/plain; charset=utf-8", b"Dashboard file missing")
                return
            self.send_bytes(200, "text/html; charset=utf-8", HTML_FILE.read_bytes())
        else:
            self.send_bytes(404, "application/json", b'{"error":"not_found"}')

    def log_message(self, fmt, *args):
        # Keep local server logs concise; never print environment secrets.
        print("%s - %s" % (self.client_address[0], fmt % args), flush=True)


if __name__ == "__main__":
    print(f"Local dashboard server: http://{HOST}:{PORT}", flush=True)
    print("API: http://127.0.0.1:8000/api/snapshot", flush=True)
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
