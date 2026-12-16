import json
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from closed_loop_pipeline import run_autonomous_pipeline
from abac_engine import load_k8s, collect_attributes, evaluate_abac
from shadowkube_honeypot import divert_to_shadow_honeypot
from audit_logger import record_security_event


def process_live_packet(payload: dict) -> dict:
    device_id = payload.get("device_id", "quarantine-test-01")
    pod_name = payload.get("pod_name", "quarantine-test")
    namespace = payload.get("namespace", "seg-iot")
    temp_c = float(payload.get("temp_c", 4.1))
    humidity_pct = float(payload.get("humidity_pct", 62.0))
    req_rate = int(payload.get("req_rate", 2))
    cloned = bool(payload.get("cloned_chip", False))

    # 1. Run full 5-stage autonomous security pipeline
    pipeline_res = run_autonomous_pipeline(
        device_id=device_id,
        pod_name=pod_name,
        temp_c=temp_c,
        humidity_pct=humidity_pct,
        req_rate=req_rate,
        cloned_chip=cloned,
    )

    # 2. Enforce real K3s pod labels based on verdict
    v1 = load_k8s()
    if pipeline_res["final_verdict"] == "QUARANTINE_TRIGGERED":
        v1.patch_namespaced_pod(
            name=pod_name,
            namespace=namespace,
            body={"metadata": {"labels": {"security-state": "quarantined"}}},
        )
        record_security_event(device_id, "HIGH", 95, "K3S_LIVE_QUARANTINE_ENFORCED", f"Pod {pod_name} isolated")
    elif "BLOCKED" in pipeline_res["final_verdict"]:
        divert_to_shadow_honeypot(namespace, pod_name, enable=True)

    # 3. Evaluate live K3s ABAC state post-enforcement
    attrs = collect_attributes(v1, namespace, pod_name, device_id, "HIGH" if "QUARANTINE" in pipeline_res["final_verdict"] else "LOW")
    abac_res = evaluate_abac(attrs, "SUBMIT_TELEMETRY", "seg-telemetry")

    return {
        "gateway": "zt_master_gateway",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "pipeline_verdict": pipeline_res["final_verdict"],
        "stages": pipeline_res["stages"],
        "k3s_abac_posture": abac_res["decision"],
        "audit_head_hash": pipeline_res["audit_chain"]["head_hash"],
    }


class GatewayHandler(BaseHTTPRequestHandler):
    def do_POST(self):
        if self.path != "/ingest":
            self.send_response(404)
            self.end_headers()
            return
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8") if length else "{}"
        result = process_live_packet(json.loads(raw))
        body = json.dumps(result, indent=2).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        return


if __name__ == "__main__":
    server = HTTPServer(("127.0.0.1", 8095), GatewayHandler)
    print("Unified Zero Trust Master Gateway listening on http://127.0.0.1:8095/ingest")
    server.serve_forever()
