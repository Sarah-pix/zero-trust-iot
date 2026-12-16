import json
import subprocess
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse
from audit_chain import DB_PATH, verify_chain
from governance_rosi_report import generate_governance_report

PY = sys.executable

MODULE_COMMANDS = {
    "puf_auth": [PY, "security/puf_quantum_auth.py"],
    "puf_clone_attack": [PY, "security/puf_quantum_auth.py", "--clone"],
    "pq_zkp": [PY, "security/pq_zkp_verifier.py"],
    "pq_zkp_forge": [PY, "security/pq_zkp_verifier.py", "--forge"],
    "bama_anon": [PY, "security/bama_anon_auth.py"],
    "tee_attest": [PY, "security/tee_attestation.py"],
    "tee_tamper": [PY, "security/tee_attestation.py", "--tamper"],
    "traffic_shield": [PY, "security/traffic_shield.py"],
    "traffic_ddos": [PY, "security/traffic_shield.py", "--rate", "50"],
    "rpl_roam": [PY, "security/rpl_trust_router.py", "--roam", "gateway-dock-south"],
    "rpl_spoof": [PY, "security/rpl_trust_router.py", "--roam", "gateway-rogue-99", "--spoof-sink"],
    "risk_gateway_hhh": [PY, "security/risk_segment_gateway.py", "--risk-score", "85"],
    "tlto_offload": [PY, "security/tlto_task_offloader.py", "--confidential"],
    "tbac_eval": [PY, "security/tbac_engine.py", "--risk", "LOW"],
    "ps_abacs": [PY, "security/ps_abacs_privacy.py"],
    "ai_iam_pam": [PY, "security/ai_iam_pam.py", "--hour", "3"],
    "adaptive_mfa": [PY, "security/adaptive_mfa.py", "--otp", "auto"],
    "fog_consensus": [PY, "security/fog_threshold_ledger.py", "--compromised", "FN1"],
    "dafl_dag": [PY, "security/dafl_dag_aggregator.py"],
    "dqn_triage": [PY, "security/dqn_triage_agent.py", "--risk", "88", "--prob", "0.94"],
    "xai_explain": [PY, "security/xai_explainer.py", "--temp", "42.5", "--rpl-trust", "0.42"],
    "apt_provenance": [PY, "security/apt_provenance_detector.py"],
    "shadowkube_on": [PY, "security/shadowkube_honeypot.py"],
    "self_heal": [PY, "security/self_healing_orchestrator.py"],
    "digital_twin_ok": [PY, "security/digital_twin_sync.py", "--temp", "4.1"],
    "digital_twin_drift": [PY, "security/digital_twin_sync.py", "--temp", "38.0"],
    "predictive_compliance": [PY, "security/predictive_compliance_ai.py"],
    "predictive_compliance": [PY, "security/predictive_compliance_ai.py"],
}

HTML_PAGE = """<!doctype html>
<html>
<head>
  <meta charset="utf-8">
  <title>Zero Trust IoT — 20-Module Research Control Plane</title>
  <style>
    body { font-family: system-ui, sans-serif; background: #0f172a; color: #e2e8f0; margin: 0; padding: 20px; }
    h1 { color: #38bdf8; margin-bottom: 4px; }
    .sub { color: #94a3b8; margin-bottom: 20px; }
    .grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(240px, 1fr)); gap: 10px; }
    button { background: #1e293b; color: #f8fafc; border: 1px solid #334155; padding: 10px 12px;
             border-radius: 8px; cursor: pointer; text-align: left; font-weight: 600; }
    button:hover { border-color: #38bdf8; background: #0f2942; }
    button.atk { border-left: 4px solid #f43f5e; }
    button.def { border-left: 4px solid #10b981; }
    pre { background: #020617; border: 1px solid #1e293b; padding: 16px; border-radius: 8px;
          overflow-x: auto; color: #a7f3d0; font-size: 13px; margin-top: 20px; }
  </style>
</head>
<body>
  <h1>Zero Trust IoT — Research & Policy Control Plane</h1>
  <div class="sub">Click any module to execute live against K3s, Python PDP/PEP engines, and the SHA-256 Audit Chain.</div>
  <div class="grid" id="btns"></div>
  <pre id="out">Ready. Select a module above to execute...</pre>
  <script>
    const items = [
      ["puf_auth", "1. PUF Quantum Handshake (Pass)", "def"],
      ["puf_clone_attack", "1b. PUF Cloned Chip (Reject)", "atk"],
      ["pq_zkp", "2. Post-Quantum ZKP Auth (Pass)", "def"],
      ["pq_zkp_forge", "2b. Post-Quantum ZKP Forgery (Reject)", "atk"],
      ["bama_anon", "3. BAMA Anonymous Mutual Auth", "def"],
      ["tee_attest", "4. TEE Enclave Attestation (Pass)", "def"],
      ["tee_tamper", "4b. TEE Trojan Firmware (Reject)", "atk"],
      ["traffic_shield", "5. Traffic Shield Padding", "def"],
      ["traffic_ddos", "5b. DDoS Flood Rate-Limit", "atk"],
      ["rpl_roam", "6. RPL Mobile Sink Handoff", "def"],
      ["rpl_spoof", "6b. Rogue Mobile Sink Spoof", "atk"],
      ["risk_gateway_hhh", "7. Segmentation Gateway (HHH)", "atk"],
      ["tlto_offload", "8. TLTO Confidential Offload", "def"],
      ["tbac_eval", "9. Dynamic TBAC (T >= mu_tt)", "def"],
      ["ps_abacs", "10. PS-ABACS Privacy & MPC", "def"],
      ["ai_iam_pam", "11. AI-IAM Off-Hours PAM Block", "atk"],
      ["adaptive_mfa", "12. Adaptive Step-Up TOTP MFA", "def"],
      ["fog_consensus", "13. Fog t-of-n Threshold Ledger", "def"],
      ["dafl_dag", "14. DAFL Decentralized Model DAG", "def"],
      ["dqn_triage", "15. DQN Triage + NIST AI RMF", "atk"],
      ["xai_explain", "16. XAI Feature Attribution", "def"],
      ["apt_provenance", "17. Temporal APT Kill-Chain Scan", "atk"],
      ["shadowkube_on", "18. Shadowkube Honeypot Divert", "atk"],
      ["self_heal", "19. Autonomous Self-Healing Reset", "def"],
      ["digital_twin_ok", "21. Digital Twin Physics Check (Sync)", "def"],
      ["digital_twin_drift", "21b. Digital Twin Slew Spoof (Alert)", "atk"],
      ["predictive_compliance", "22. AI Predictive Compliance Review", "def"],
      ["predictive_compliance", "22. AI Predictive Compliance Review", "def"]
    ];
    const grid = document.getElementById("btns");
    items.forEach(([key, label, cls]) => {
      const b = document.createElement("button");
      b.className = cls;
      b.textContent = label;
      b.onclick = async () => {
        document.getElementById("out").textContent = "Running " + label + "...";
        const res = await fetch("/api/run/" + key);
        const data = await res.json();
        document.getElementById("out").textContent = JSON.stringify(data, null, 2);
      };
      grid.appendChild(b);
    });
  </script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def _send_json(self, payload, status=200):
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/":
            body = HTML_PAGE.encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif path == "/api/status":
            self._send_json({
                "audit_chain": verify_chain(DB_PATH),
                "governance_rosi": generate_governance_report(),
            })
        elif path.startswith("/api/run/"):
            mod = path.split("/api/run/", 1)[1]
            cmd = MODULE_COMMANDS.get(mod)
            if not cmd:
                self._send_json({"error": f"Unknown module '{mod}'"}, 404)
                return
            out = subprocess.check_output(cmd, text=True)
            try:
                parsed = json.loads(out)
            except json.JSONDecodeError:
                parsed = {"raw_output": out.strip()}
            self._send_json({
                "module": mod,
                "result": parsed,
                "audit_chain": verify_chain(DB_PATH),
            })
        else:
            self._send_json({"error": "Not found"}, 404)

    def log_message(self, fmt, *args):
        return


if __name__ == "__main__":
    server = HTTPServer(("127.0.0.1", 8090), Handler)
    print("Research Control Plane running at http://127.0.0.1:8090/")
    server.serve_forever()
