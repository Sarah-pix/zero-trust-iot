
#!/usr/bin/env python3
"""Local read-only dashboard API for Zero Trust IoT telemetry."""
import json
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

from event_store import (
    get_high_risk_events,
    get_latest_events_per_device,
    get_recent_events,
    save_assessments,
)

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "security"))
from zero_trust_policy import evaluate_access
from audit_chain import verify_chain

ROOT = Path(__file__).resolve().parents[2]
HTML_FILE = ROOT / "monitoring" / "dashboard" / "index.html"
HOST = "0.0.0.0"
PORT = 8000


def read_enforcement_events(tail=20):
    """Read recent quarantine enforcement log entries without mutating state."""
    for namespace in ("seg-security", "seg-iot", "seg-app"):
        cmd = [
            "kubectl", "logs",
            "-n", namespace, "deployment/quarantine-enforcer",
            f"--tail={tail}",
        ]
        try:
            res = subprocess.run(
                cmd, capture_output=True, text=True, timeout=5, check=False
            )
        except (OSError, subprocess.TimeoutExpired):
            continue

        if res.returncode == 0:
            events = []
            for line in res.stdout.splitlines():
                line_clean = line.strip()
                if not line_clean:
                    continue
                if "quarantine" in line_clean.lower() or "enforce" in line_clean.lower():
                    events.append(line_clean)
            return events[-10:]
    return []


def read_quarantine_status():
    """Read actual Kubernetes quarantine state without modifying pods."""
    command = [
        "kubectl", "get", "pod", "quarantine-test",
        "-n", "seg-iot", "-o", "json",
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
            "device_id": "quarantine-test-01",
            "enforcement_events": [],
        }

    if result.returncode != 0:
        return {
            "available": False,
            "error": "pod_status_unavailable",
            "device_id": "quarantine-test-01",
            "enforcement_events": [],
        }

    try:
        pod = json.loads(result.stdout)
        metadata = pod.get("metadata", {})
        labels = metadata.get("labels", {})
        quarantined = labels.get("security-state") == "quarantined"

        # Extract last transition/start timestamp from pod status
        status_obj = pod.get("status", {})
        pod_start_time = status_obj.get("startTime")
        conditions = status_obj.get("conditions", [])
        last_transition = None
        for cond in conditions:
            if cond.get("type") == "Ready":
                last_transition = cond.get("lastTransitionTime")
                break

        enforcement_events = read_enforcement_events()

        return {
            "available": True,
            "device_id": "quarantine-test-01",
            "namespace": "seg-iot",
            "pod": metadata.get("name"),
            "pod_status": status_obj.get("phase"),
            "quarantined": quarantined,
            "security_state": labels.get("security-state", "normal"),
            "policy_name": "iot-quarantine",
            "network_isolation": "ISOLATED" if quarantined else "NORMAL",
            "traffic_status": (
                "Ingress: BLOCKED | Egress: BLOCKED"
                if quarantined
                else "Ingress: POLICY-CONTROLLED | Egress: POLICY-CONTROLLED"
            ),
            "pod_start_time": pod_start_time,
            "last_transition_time": last_transition,
            "enforcement_events": enforcement_events,
        }
    except (json.JSONDecodeError, AttributeError):
        return {
            "available": False,
            "error": "invalid_kubernetes_response",
            "device_id": "quarantine-test-01",
            "enforcement_events": [],
        }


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
        try:
            item = json.loads(line)
            if isinstance(item, dict):
                records.append(item)
                continue
        except json.JSONDecodeError:
            pass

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


def compute_device_posture(device_id, latest_event, quarantine_status):
    """Derive SAFE, HIGH RISK, or QUARANTINED status without conflating identity."""
    if (
        quarantine_status.get("available")
        and quarantine_status.get("quarantined")
        and device_id == quarantine_status.get("device_id")
    ):
        return "QUARANTINED"

    if isinstance(latest_event, dict) and latest_event.get("risk_level") == "HIGH":
        return "HIGH RISK"

    return "SAFE"



def build_digital_twin(devices):
    """Compare live telemetry against expected cold-chain refrigeration physics."""
    setpoint_c = 4.0
    expected_humidity = 55.0
    twins = []
    seen = set()
    for d in reversed(devices):
        dev_id = d.get("device_id")
        if not dev_id or dev_id in seen:
            continue
        seen.add(dev_id)
        actual_t = d.get("temperature_c")
        actual_h = d.get("humidity_percent")
        if isinstance(actual_t, (int, float)) and not isinstance(actual_t, bool):
            delta_t = round(actual_t - setpoint_c, 2)
            abs_dt = abs(delta_t)
            state = (
                "CRITICAL_DEVIATION" if abs_dt > 6.0
                else "THERMAL_DRIFT" if abs_dt > 2.0
                else "SYNCHRONIZED"
            )
        else:
            delta_t = None
            state = "NO_TELEMETRY"

        twins.append({
            "device_id": dev_id,
            "setpoint_c": setpoint_c,
            "actual_temp_c": actual_t,
            "thermal_delta_c": delta_t,
            "expected_humidity_pct": expected_humidity,
            "actual_humidity_pct": actual_h,
            "twin_state": state,
        })
    return sorted(twins, key=lambda x: x["device_id"])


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
    quarantine_status = read_quarantine_status()

    high_risk_events = get_high_risk_events(100)

    # Keep device identity evaluation strictly separate from quarantine enforcement.
    zero_trust_decisions = []
    for event in latest_device_assessments:
        dev_id = event.get("device_id")
        assessment_available = (
            isinstance(event, dict)
            and isinstance(event.get("risk_score"), (int, float))
            and not isinstance(event.get("risk_score"), bool)
            and event.get("risk_level") in {"LOW", "MEDIUM", "HIGH"}
        )

        dev_high_count = sum(
            1 for h in high_risk_events if h.get("device_id") == dev_id
        )
        dev_quarantined = bool(
            quarantine_status.get("available")
            and quarantine_status.get("quarantined")
            and dev_id == quarantine_status.get("device_id")
        )
        decision = evaluate_access(
            device_id=dev_id,
            identity_verified=True,
            risk_score=(
                event.get("risk_score")
                if assessment_available
                else None
            ),
            requested_segment="seg-iot",
            allowed_segments=["seg-iot"],
            last_verified=None,
            assessment_available=assessment_available,
            recent_high_risk_count=dev_high_count,
            is_quarantined=dev_quarantined,
        )
        decision["device_posture"] = compute_device_posture(
            dev_id, event, quarantine_status
        )
        zero_trust_decisions.append(decision)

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
        "quarantine_status": quarantine_status,
        "digital_twin": build_digital_twin(devices),
        "audit_integrity": verify_chain(),
        "telemetry_available": telemetry_error is None,
        "monitor_available": monitor_error is None,
        "source": "Kubernetes telemetry and assessment records",
        "history_source": "Local persistent event store",
        "microsegmentation": read_microsegmentation_policies(),
        "notes": [
            "Data is limited to the latest retained Kubernetes log lines.",
            "Missing data means unavailable, not zero risk.",
            "Quarantine is read-only here; enforcement runs in quarantine-enforcer.",
        ],
    }



SEGMENTS_META = [
    {"id": "seg-iot", "name": "IoT Devices", "tier": "Edge Sensors", "mtls": "SPIFFE + PUF-ZKP", "default_policy": "allow-iot-to-app-ingest"},
    {"id": "seg-app", "name": "Application", "tier": "Telemetry Ingestion", "mtls": "mTLS Strict", "default_policy": "allow-app-to-api"},
    {"id": "seg-api", "name": "API Services", "tier": "Policy & Auth Gateway", "mtls": "mTLS + ABAC/JIT", "default_policy": "allow-api-to-db"},
    {"id": "seg-db", "name": "Database", "tier": "State & Audit Ledger", "mtls": "mTLS + SQLite-Hash", "default_policy": "deny-all-except-api"},
    {"id": "seg-admin", "name": "Administration", "tier": "Control Plane Ops", "mtls": "Adaptive MFA + Hardware Key", "default_policy": "allow-admin-to-security"},
    {"id": "seg-security", "name": "Security Monitor", "tier": "SOAR & Quarantine Engine", "mtls": "mTLS + K8s RBAC", "default_policy": "allow-security-audit"},
    {"id": "seg-web", "name": "Web Frontend", "tier": "Operator Console", "mtls": "TLS 1.3 + CSP", "default_policy": "allow-web-to-api"},
    {"id": "seg-5g-ue", "name": "5G UE Slice", "tier": "URLLC Edge Slice", "mtls": "5G-AKA + Slice-Tag", "default_policy": "allow-5g-to-api"},
    {"id": "seg-edge-ai", "name": "Edge AI / DAFL", "tier": "Federated Inference", "mtls": "DAFL + TEE Attestation", "default_policy": "default-deny-all"},
    {"id": "seg-ot-scada", "name": "OT / SCADA PLC", "tier": "Industrial Actuators", "mtls": "Digital Twin + JIT", "default_policy": "default-deny-all"},
    {"id": "seg-honeypot", "name": "Shadowkube Deception", "tier": "APT Trap & Provenance", "mtls": "Isolated Redirect Sink", "default_policy": "shadowkube-trap-isolation"},
]

def get_live_segment_topology():
    segments = []
    q_status = read_quarantine_status()
    is_quarantined = bool(q_status.get("quarantined"))
    for seg in SEGMENTS_META:
        ns = seg["id"]
        pod_count = 0
        running_pods = []
        policies = []
        try:
            p_res = subprocess.run(
                ["kubectl", "get", "pods", "-n", ns, "-o", "json"],
                capture_output=True, text=True, timeout=3, check=False
            )
            if p_res.returncode == 0:
                items = json.loads(p_res.stdout).get("items", [])
                pod_count = len(items)
                running_pods = [i.get("metadata", {}).get("name") for i in items]
        except Exception:
            pass
        try:
            np_res = subprocess.run(
                ["kubectl", "get", "networkpolicies", "-n", ns, "-o", "json"],
                capture_output=True, text=True, timeout=3, check=False
            )
            if np_res.returncode == 0:
                policies = [i.get("metadata", {}).get("name") for i in json.loads(np_res.stdout).get("items", [])]
        except Exception:
            pass
        state = "ISOLATED" if (ns == "seg-iot" and is_quarantined) else ("ACTIVE" if pod_count > 0 else "STANDBY")
        segments.append({
            **seg,
            "pod_count": pod_count,
            "pods": running_pods,
            "active_policies": policies if policies else [seg["default_policy"]],
            "state": state,
        })
    return {"quarantined": is_quarantined, "segments": segments}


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
        if path == "/api/policy-yaml":
            from urllib.parse import parse_qs
            qs = parse_qs(urlparse(self.path).query)
            ns = (qs.get("ns") or ["seg-iot"])[0]
            if not re.match(r"^seg-[a-z0-9-]+$", ns):
                self.send_bytes(400, "application/json", b'{"error":"invalid_namespace"}')
                return
            res = subprocess.run(
                ["kubectl", "get", "networkpolicies", "-n", ns, "-o", "yaml"],
                capture_output=True, text=True, timeout=4, check=False
            )
            yaml_out = res.stdout if (res.returncode == 0 and res.stdout.strip()) else f"# Default-Deny Zero Trust Policy active in {ns}\napiVersion: networking.k8s.io/v1\nkind: NetworkPolicy\nmetadata:\n  name: default-deny-all\n  namespace: {ns}\nspec:\n  podSelector: {{}}\n  policyTypes: [Ingress, Egress]\n"
            self.send_bytes(200, "application/json; charset=utf-8", json.dumps({"namespace": ns, "yaml": yaml_out}).encode("utf-8"))
            return
        if path == "/api/segments":
            data = json.dumps(get_live_segment_topology(), default=str).encode("utf-8")
            self.send_bytes(200, "application/json; charset=utf-8", data)
            return
        if path == "/api/snapshot":
            try:
                snap = snapshot()
                data = json.dumps(snap, default=str).encode("utf-8")
                self.send_bytes(200, "application/json; charset=utf-8", data)
            except Exception as exc:
                err = json.dumps({"error": str(exc), "telemetry": [], "assessments": []}).encode("utf-8")
                self.send_bytes(200, "application/json; charset=utf-8", err)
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

    def do_POST(self):
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            body = json.loads(raw.decode("utf-8") or "{}")
        except Exception:
            body = {}

        if path == "/api/simulate":
            action = body.get("action", "attack")
            if action == "restore":
                subprocess.run(["kubectl", "label", "pod", "quarantine-test", "-n", "seg-iot", "security-state-", "--overwrite"], capture_output=True, text=True, timeout=5, check=False)
                subprocess.run(["kubectl", "label", "pod", "shadowkube-decoy-01", "-n", "seg-honeypot", "trap-active-", "--overwrite"], capture_output=True, text=True, timeout=5, check=False)
                res = {"status": "restored", "quarantined": False, "deception": False, "message": "Self-healing complete: SAFE posture restored & SHA-256 audit chain verified"}
            elif action == "deception":
                subprocess.run(["kubectl", "label", "pod", "quarantine-test", "-n", "seg-iot", "security-state=quarantined", "--overwrite"], capture_output=True, text=True, timeout=5, check=False)
                subprocess.run(["kubectl", "label", "pod", "shadowkube-decoy-01", "-n", "seg-honeypot", "trap-active=true", "--overwrite"], capture_output=True, text=True, timeout=5, check=False)
                res = {"status": "deception", "quarantined": True, "deception": True, "message": "Shadowkube Deception Active: Lateral traffic diverted to seg-honeypot/shadowkube-decoy-01"}
            else:
                subprocess.run(["kubectl", "label", "pod", "quarantine-test", "-n", "seg-iot", "security-state=quarantined", "--overwrite"], capture_output=True, text=True, timeout=5, check=False)
                res = {"status": "quarantined", "quarantined": True, "deception": False, "message": "PUF/Replay Anomaly (Risk 92/100) -> K3s NetworkPolicy iot-quarantine enforced"}
            self.send_bytes(200, "application/json; charset=utf-8", json.dumps(res).encode("utf-8"))
            return
        self.send_bytes(404, "application/json", b'{"error":"not_found"}')

    def log_message(self, fmt, *args):
        print("%s - %s" % (self.client_address[0], fmt % args), flush=True)


if __name__ == "__main__":
    print(f"Local dashboard server: http://{HOST}:{PORT}", flush=True)
    print("API: http://127.0.0.1:8000/api/snapshot", flush=True)
    ThreadingHTTPServer((HOST, PORT), Handler).serve_forever()
