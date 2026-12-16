import json
import subprocess
import sys
from audit_chain import DB_PATH, verify_chain

PY = sys.executable

TESTS = [
    ("01. PUF Quantum Auth (Valid)", [PY, "security/puf_quantum_auth.py"]),
    ("02. PUF Quantum Auth (Clone Attack)", [PY, "security/puf_quantum_auth.py", "--clone"]),
    ("03. Post-Quantum ZKP (Valid)", [PY, "security/pq_zkp_verifier.py"]),
    ("04. Post-Quantum ZKP (Forgery Attack)", [PY, "security/pq_zkp_verifier.py", "--forge"]),
    ("05. BAMA Anonymous Mutual Auth", [PY, "security/bama_anon_auth.py", "--test-replay"]),
    ("06. TEE Enclave Attestation (Clean)", [PY, "security/tee_attestation.py"]),
    ("07. TEE Enclave Attestation (Trojan)", [PY, "security/tee_attestation.py", "--tamper"]),
    ("08. Traffic Shield (Padding & DoS)", [PY, "security/traffic_shield.py", "--rate", "2"]),
    ("09. RPL Mobile Sink Handoff & Spoof", [PY, "security/rpl_trust_router.py", "--roam", "gateway-dock-south"]),
    ("10. Risk Segmentation Gateway (HHH)", [PY, "security/risk_segment_gateway.py", "--risk-score", "85"]),
    ("11. TLTO Confidential Task Offload", [PY, "security/tlto_task_offloader.py", "--confidential"]),
    ("12. Dynamic ABAC Policy Engine", [PY, "security/abac_engine.py", "--action", "CROSS_SEGMENT_ACCESS", "--target", "seg-maintenance", "--risk", "LOW"]),
    ("13. Dynamic TBAC (T >= mu_tt)", [PY, "security/tbac_engine.py", "--risk", "LOW"]),
    ("14. PS-ABACS Privacy & MPC Shares", [PY, "security/ps_abacs_privacy.py"]),
    ("15. AI-Driven IAM & Behavioral PAM", [PY, "security/ai_iam_pam.py", "--hour", "3"]),
    ("16. Risk-Adaptive Step-Up MFA", [PY, "security/adaptive_mfa.py", "--otp", "auto"]),
    ("17. Fog t-of-n Threshold Consensus", [PY, "security/fog_threshold_ledger.py", "--compromised", "FN1"]),
    ("18. Decentralized DAG Federated Learning", [PY, "security/dafl_dag_aggregator.py"]),
    ("19. DQN Triage + NIST AI RMF", [PY, "security/dqn_triage_agent.py", "--risk", "88", "--prob", "0.94"]),
    ("20. Explainable AI (XAI) Attribution", [PY, "security/xai_explainer.py", "--temp", "42.5", "--rpl-trust", "0.42"]),
    ("21. Temporal APT Provenance Detector", [PY, "security/apt_provenance_detector.py"]),
    ("22. Digital Twin Consistency Sync", [PY, "security/digital_twin_sync.py", "--temp", "4.1"]),
    ("23. Predictive Compliance Optimizer", [PY, "security/predictive_compliance_ai.py"]),
    ("24. Live K3s SOAR Daemon Poll", [PY, "security/live_k3s_soar_daemon.py", "--once"]),
    ("25. Governance & ROSI Report", [PY, "security/governance_rosi_report.py"]),
    ("26. Autonomous Self-Healing Reset", [PY, "security/self_healing_orchestrator.py"]),
]

if __name__ == "__main__":
    passed = 0
    for name, cmd in TESTS:
        proc = subprocess.run(cmd, capture_output=True, text=True)
        ok = proc.returncode == 0
        passed += int(ok)
        status = "PASS" if ok else "FAIL"
        print(f"[{status}] {name}")
        if not ok:
            print(proc.stderr.strip())

    chain = verify_chain(DB_PATH)
    print("\n=== FINAL VERIFICATION SUMMARY ===")
    print(json.dumps({
        "modules_passed": f"{passed}/{len(TESTS)}",
        "sha256_audit_chain": chain,
    }, indent=2))
