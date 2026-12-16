# Zero Trust IoT Architecture — Complete Concept-to-Code Matrix

| # | Literature Concept / Paper Pillar | Implemented Module | Core Security Mechanism |
|---|---|---|---|
| 1 | Zero Trust Control & Data Plane (NIST SP 800-207) | `security/abac_engine.py`, `k8s/` | Dynamic Policy Decision Point (PDP) + K3s `NetworkPolicy` PEP |
| 2 | Just-in-Time (JIT) Least Privilege | `security/jit_access.py` | Ephemeral TTL-bound cross-segment access with auto-revocation |
| 3 | Trust-Aware RPL & Mobile Sink Auth (Rakesh & H.) | `security/rpl_trust_router.py` | HMAC-SHA256 DIO beacon verification + OF-Trust DODAG rerouting |
| 4 | Trust-Based Access Control (`TBAC`) | `security/tbac_engine.py` | Dynamic threshold authorization ($T \ge \mu_{tt}$) adjusted by risk |
| 5 | Fog-to-Cloud $t$-of-$n$ Threshold Ledger | `security/fog_threshold_ledger.py` | 3-of-4 fog validator signature aggregation + consortium block ledger |
| 6 | Risk-Tiered Segmentation Gateway (`HHH`/`HLH`/`LLL`) | `security/risk_segment_gateway.py` | Capability & risk-based microsegment traffic classification |
| 7 | Decentralized DAG Federated Learning (`DAFL`) | `security/dafl_dag_aggregator.py` | Hash-linked DAG model updates with gradient poisoning rejection |
| 8 | Temporal APT Provenance Graph Detector | `security/apt_provenance_detector.py` | Sliding-window multi-step kill-chain correlation |
| 9 | PUF Quantum-Resistant Bidirectional Auth | `security/puf_quantum_auth.py` | Simulated SRAM PUF challenge-response + SHA3-256 handshake |
| 10 | Post-Quantum Threshold & Zero-Knowledge Proof (`ZKP`) | `security/pq_zkp_verifier.py` | Non-interactive Fiat-Shamir ZKP proving key ownership without exposure |
| 11 | Blockchain Anonymous Mutual Auth (`BAMA`) | `security/bama_anon_auth.py` | Rotating unlinkable pseudonyms (`PID`), session keys & replay defense |
| 12 | Trusted Execution Environment (`TEE`) Attestation | `security/tee_attestation.py` | Remote `MRENCLAVE` binary measurement quote verification |
| 13 | Hardware/Network Threat Shield (Table 8) | `security/traffic_shield.py` | DDoS token-bucket rate limit, side-channel power guard & frame padding |
| 14 | Trust & Latency-Aware Task Offloading (`TLTO`) | `security/tlto_task_offloader.py` | Edge/Fog/Cloud scheduling optimizing trust, latency & confidentiality |
| 15 | PS-ABACS Healthcare Privacy & MPC | `security/ps_abacs_privacy.py` | Randomized differential masking + multi-party share splitting |
| 16 | AI-Driven IAM & Behavioral PAM (Ajish 2024) | `security/ai_iam_pam.py` | Behavioral off-hours anomaly scoring & automated de-provisioning |
| 17 | Risk-Adaptive Multi-Factor Auth (`MFA`) | `security/adaptive_mfa.py` | Frictionless low-risk pass + step-up TOTP for privileged/risky ops |
| 18 | Shadowkube Behavioral Honeypot Deception | `security/shadowkube_honeypot.py` | Dynamic pod label diversion (`shadow-route=honeypot-decoy`) |
| 19 | DQN Triage + NIST AI RMF Guardrail (`DLCD-ZT`) | `security/dqn_triage_agent.py` | 4-action Q-value triage with deterministic high-uncertainty fallback |
| 20 | Explainable AI (`XAI`) Attribution | `security/xai_explainer.py` | Feature risk decomposition + counterfactual recovery thresholds |
| 21 | Edge-to-Cloud Digital Twin Sync | `security/digital_twin_sync.py` | Thermal slew-rate physics check ($\Delta T / \Delta t$) against virtual twin |
| 22 | Predictive Compliance, ROSI & Self-Healing SOAR | `predictive_compliance_ai.py`, `governance_rosi_report.py`, `self_healing_orchestrator.py`, `zt_master_gateway.py` | Automated policy drift review, ROSI calculation, key rotation & live K3s enforcement |
