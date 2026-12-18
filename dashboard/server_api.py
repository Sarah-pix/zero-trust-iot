import threading
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from dashboard.api_extensions import DashboardDataAggregator, RoleBasedAccessControl
from iot.device_registry import IoTDeviceRegistry
from iot.digital_twin import IoTDigitalTwin
from security.brute_force import BruteForceDetector
from security.syslog_sink import SyslogSink
from security.threat_intel import Indicator, ThreatIntelStore
from security.zt_engine import UnifiedZeroTrustEngine
from security.correlator import SecurityEventCorrelator
from security.incident_reporter import IncidentComplianceReporter
from security.metrics_exporter import ZeroTrustMetricsExporter
from security.segment_scorer import SegmentSecurityMonitor
from security.trust_score import DynamicTrustScoreManager
from security.xai_explainer import ExplainableSecurityAI


class ZeroTrustControlPlane:
    def __init__(self):
        self.trust = DynamicTrustScoreManager()
        self.brute_force = BruteForceDetector(max_failures=3, window_seconds=60)
        self.allowed_matrix = {
            "seg-iot": {"seg-app", "seg-security"},
            "seg-app": {"seg-security"},
            "seg-ot-scada": {"seg-security"},
            "seg-honeypot": set(),
        }
        self.segment_monitor = SegmentSecurityMonitor(self.allowed_matrix)
        self.correlator = SecurityEventCorrelator(window_seconds=120)
        self.reporter = IncidentComplianceReporter()
        self.metrics = ZeroTrustMetricsExporter()
        self.xai = ExplainableSecurityAI([25.0, 50.0, 90.0, 5.0], [1.2, 3.0, 2.0, 0.3])
        self.registry = IoTDeviceRegistry()
        self.twins: dict[str, IoTDigitalTwin] = {}
        self.rbac = RoleBasedAccessControl()
        self.dashboard = DashboardDataAggregator()

        # Seed default device for instant demo
        self.registry.register("iot-sensor-001", namespace="seg-iot", firmware_version="1.2.0", location="Lab-A")
        self.registry.transition("iot-sensor-001", "ACTIVE")
        self.twins["iot-sensor-001"] = IoTDigitalTwin("iot-sensor-001", expected_temp=25.0, expected_fw="1.2.0")
        self.engine_lock = threading.Lock()
        self.zt_engine = UnifiedZeroTrustEngine({"iot-sensor-001": b"demo-shared-secret"}, audit_db=":memory:")
        self.last_nonce = "n-init"
        self.threat_intel = ThreatIntelStore([
            Indicator("ip", "10.99.0.5", "high", "lab-feed"),
            Indicator("device", "rogue-node-99", "critical", "lab-feed"),
        ])
        self.syslog = SyslogSink(fallback_path="logs/zt_syslog.jsonl")

    def get_snapshot(self) -> dict:
        scores = self.segment_monitor.segment_scores()
        devices = []
        for dev_id, info in self.registry.devices.items():
            profile = self.trust.profiles.get(dev_id)
            devices.append({
                **info,
                "trust_score": round(profile.score, 1) if profile else 100.0,
            })
        return {
            "topology": self.dashboard.build_topology_json(self.allowed_matrix, scores),
            "heatmap": self.dashboard.build_risk_heatmap(devices),
            "incidents": self.correlator.incidents[-10:],
            "notifications": self.dashboard.notifications[-10:],
            "compliance": self.reporter.generate_compliance_summary(
                active_netpols=43,
                audit_intact=True,
                audit_records=max(1, len(self.segment_monitor.history)),
                quarantined_devices=sum(1 for d in devices if d["state"] == "QUARANTINED"),
            ),
        }


CONTROL_PLANE = ZeroTrustControlPlane()


class ZeroTrustAPIHandler(BaseHTTPRequestHandler):
    def _send_json(self, code: int, payload: dict):
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urlparse(self.path)
        role = self.headers.get("X-Role", "viewer")

        if self.path.startswith("/api/v1/threat-intel/lookup"):
            from urllib.parse import parse_qs, urlparse
            qs = parse_qs(urlparse(self.path).query)
            kind = qs.get("kind", ["ip"])[0]
            value = qs.get("value", [""])[0]
            with CONTROL_PLANE.engine_lock:
                hit = CONTROL_PLANE.threat_intel.lookup(kind, value)
            self._send_json(200, {"matched": hit is not None, "indicator": hit.__dict__ if hit else None})
            return
        if parsed.path in {"/", "/index.html"}:
            with open("dashboard/ui.html", "rb") as fh:
                html = fh.read()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html)))
            self.end_headers()
            self.wfile.write(html)
            return

        if parsed.path == "/metrics":
            data = CONTROL_PLANE.metrics.to_prometheus_text().encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return

        if parsed.path == "/api/v1/snapshot":
            auth = CONTROL_PLANE.rbac.authorize(role, "read_metrics")
            if not auth["allowed"]:
                self._send_json(403, auth)
                return
            self._send_json(200, CONTROL_PLANE.get_snapshot())
            return

        if parsed.path == "/api/v1/reports/heatmap.csv":
            auth = CONTROL_PLANE.rbac.authorize(role, "read_reports")
            if not auth["allowed"]:
                self._send_json(403, auth)
                return
            csv_data = CONTROL_PLANE.dashboard.export_report_csv(CONTROL_PLANE.get_snapshot()["heatmap"]).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/csv")
            self.send_header("Content-Disposition", "attachment; filename=risk_heatmap.csv")
            self.send_header("Content-Length", str(len(csv_data)))
            self.end_headers()
            self.wfile.write(csv_data)
            return

        self._send_json(404, {"error": "Endpoint not found", "path": parsed.path})

    def do_POST(self):
        parsed = urlparse(self.path)
        role = self.headers.get("X-Role", "viewer")
        length = int(self.headers.get("Content-Length", "0"))
        payload = json.loads(self.rfile.read(length).decode("utf-8")) if length else {}

        if parsed.path == "/api/v1/simulate/flow":
            auth = CONTROL_PLANE.rbac.authorize(role, "simulate_attack")
            if not auth["allowed"]:
                self._send_json(403, auth)
                return
            src = payload.get("src_ns", "seg-iot")
            dst = payload.get("dst_ns", "seg-ot-scada")
            port = int(payload.get("port", 502))
            dev = payload.get("device_id", "iot-sensor-001")
            res = CONTROL_PLANE.segment_monitor.evaluate_flow(src, dst, port)
            if res["decision"] == "DENY":
                CONTROL_PLANE.trust.record_event(dev, "UNAUTHORIZED_NS")
                CONTROL_PLANE.correlator.ingest(dev, "UNAUTHORIZED_CROSS_NS", f"{src} -> {dst}:{port}")
                CONTROL_PLANE.dashboard.push_notification("HIGH", f"Blocked {src} -> {dst}:{port}", dev)
                CONTROL_PLANE.metrics.record("zt_quarantines_triggered_total", 1)
            self._send_json(200, res)
            return

        if parsed.path == "/api/v1/simulate/telemetry":
            auth = CONTROL_PLANE.rbac.authorize(role, "simulate_attack")
            if not auth["allowed"]:
                self._send_json(403, auth)
                return
            import hashlib, hmac, time
            mode = payload.get("mode", "normal")
            dev = payload.get("device_id", "iot-sensor-001")
            secret = b"demo-shared-secret"
            if not hasattr(CONTROL_PLANE, "zt_engine"):
                CONTROL_PLANE.zt_engine = UnifiedZeroTrustEngine({dev: secret}, audit_db=":memory:")
                CONTROL_PLANE.last_nonce = "n-init"
            body = json.dumps({"device": dev}).encode()
            valid_sig = hmac.new(secret, body, hashlib.sha256).hexdigest()
            now = time.time()

            if mode == "replay":
                with CONTROL_PLANE.engine_lock:
                    res = CONTROL_PLANE.zt_engine.evaluate_packet(dev, body, valid_sig, now, CONTROL_PLANE.last_nonce, 25.0, 50.0, 90.0, 5.0)
            elif mode == "spoof":
                with CONTROL_PLANE.engine_lock:
                    res = CONTROL_PLANE.zt_engine.evaluate_packet(dev, body, "bad-hmac", now, f"n-{now}", 25.0, 50.0, 90.0, 5.0)
            elif mode == "ai_burst":
                nonce = f"n-{now}"
                CONTROL_PLANE.last_nonce = nonce
                with CONTROL_PLANE.engine_lock:
                    res = CONTROL_PLANE.zt_engine.evaluate_packet(dev, body, valid_sig, now, nonce, 82.0, 8.0, 12.0, 0.05)
            else:
                nonce = f"n-{now}"
                CONTROL_PLANE.last_nonce = nonce
                with CONTROL_PLANE.engine_lock:
                    res = CONTROL_PLANE.zt_engine.evaluate_packet(dev, body, valid_sig, now, nonce, 25.1, 49.8, 90.0, 5.0)

            if res["action"] == "QUARANTINE":
                CONTROL_PLANE.trust.record_event(dev, "AI_ANOMALY_HIGH" if mode == "ai_burst" else "REPLAY_DETECTED")
                CONTROL_PLANE.registry.transition(dev, "QUARANTINED")
                CONTROL_PLANE.dashboard.push_notification("CRITICAL", f"{mode.upper()} blocked ({res['total_ms']} ms): {res['reason']}", dev)
                CONTROL_PLANE.metrics.record("zt_quarantines_triggered_total", 1, latency_ms=res["total_ms"])
                if mode == "replay":
                    CONTROL_PLANE.metrics.record("zt_replay_blocked_total", 1)
                elif mode == "ai_burst":
                    CONTROL_PLANE.metrics.record("zt_ai_anomalies_total", 1)
            else:
                CONTROL_PLANE.trust.record_event(dev, "CLEAN")
                CONTROL_PLANE.metrics.record("zt_packets_verified_total", 1, latency_ms=res["total_ms"])
            self._send_json(200, res)
            return

        if parsed.path == "/api/v1/admin/reset":
            auth = CONTROL_PLANE.rbac.authorize(role, "manage_policies")
            if not auth["allowed"]:
                self._send_json(403, auth)
                return
            CONTROL_PLANE.registry.transition("iot-sensor-001", "ACTIVE")
            if "iot-sensor-001" in CONTROL_PLANE.trust.profiles:
                CONTROL_PLANE.trust.profiles["iot-sensor-001"].score = 100.0
            CONTROL_PLANE.segment_monitor.violations.clear()
            CONTROL_PLANE.correlator.incidents.clear()
            CONTROL_PLANE.dashboard.push_notification("INFO", "Baseline restored by admin", "iot-sensor-001")
            self._send_json(200, {"status": "RESET_OK"})
            return

        self._send_json(404, {"error": "Endpoint not found", "path": parsed.path})


if __name__ == "__main__":
    host, port = "127.0.0.1", 8088
    print(f"Zero Trust Control Plane API running on http://{host}:{port}")
    HTTPServer.allow_reuse_address = True
    HTTPServer((host, port), ZeroTrustAPIHandler).serve_forever()
