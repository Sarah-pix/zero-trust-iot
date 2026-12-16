import subprocess
import sys

PY = sys.executable

STEPS = [
    ("1. PUF Quantum-Resistant Bidirectional Auth", [PY, "security/puf_quantum_auth.py"]),
    ("2. Post-Quantum Zero-Knowledge Proof (ZKP)", [PY, "security/pq_zkp_verifier.py"]),
    ("3. Blockchain Anonymous Mutual Auth (BAMA)", [PY, "security/bama_anon_auth.py"]),
    ("4. TEE Hardware Enclave Attestation", [PY, "security/tee_attestation.py"]),
    ("5. Traffic Shield (Anti-DoS, Side-Channel & Padding)", [PY, "security/traffic_shield.py"]),
    ("6. Trust-Aware RPL & Mobile Sink Handoff", [PY, "security/rpl_trust_router.py", "--roam", "gateway-dock-south"]),
    ("7. Risk-Tiered Segmentation Gateway (HHH/HLH/LLL)", [PY, "security/risk_segment_gateway.py", "--risk-score", "15"]),
    ("8. Trust & Latency-Aware Task Offloading (TLTO)", [PY, "security/tlto_task_offloader.py", "--confidential"]),
    ("9. Dynamic Trust-Based Access Control (TBAC)", [PY, "security/tbac_engine.py", "--risk", "LOW"]),
    ("10. PS-ABACS Healthcare Privacy & MPC Masking", [PY, "security/ps_abacs_privacy.py"]),
    ("11. AI-Driven IAM & Behavioral PAM", [PY, "security/ai_iam_pam.py", "--hour", "14"]),
    ("12. Risk-Adaptive MFA Step-Up Verification", [PY, "security/adaptive_mfa.py", "--otp", "auto"]),
    ("13. Fog t-of-n Threshold Consensus Ledger", [PY, "security/fog_threshold_ledger.py", "--compromised", "FN1"]),
    ("14. Decentralized DAG Federated Learning (DAFL)", [PY, "security/dafl_dag_aggregator.py"]),
    ("15. DQN Triage Agent + NIST AI RMF Guardrail", [PY, "security/dqn_triage_agent.py", "--risk", "20", "--prob", "0.10"]),
    ("16. Explainable AI (XAI) Feature Attribution", [PY, "security/xai_explainer.py", "--temp", "4.2", "--rpl-trust", "0.95"]),
    ("17. Temporal APT Provenance Graph Detector", [PY, "security/apt_provenance_detector.py"]),
    ("18. Autonomous Self-Healing & Key Rotation", [PY, "security/self_healing_orchestrator.py"]),
    ("19. Continuous Governance & Security ROSI Report", [PY, "security/governance_rosi_report.py"]),
    ("20. SHA-256 Tamper-Evident Audit Chain Verify", [PY, "security/audit_chain.py", "--verify"]),
]

if __name__ == "__main__":
    for title, cmd in STEPS:
        print(f"\n==================== {title} ====================")
        out = subprocess.check_output(cmd, text=True)
        print(out.strip())
