import argparse
import json
from datetime import datetime, timezone
from puf_quantum_auth import bidirectional_handshake
from pq_zkp_verifier import zkp_prove_and_verify
from traffic_shield import inspect_and_pad_frame
from rpl_trust_router import load_state, evaluate_parent_routing
from risk_segment_gateway import classify_segment
from digital_twin_sync import verify_against_digital_twin
from tbac_engine import evaluate_tbac
from ps_abacs_privacy import evaluate_ps_abacs
from dqn_triage_agent import triage_decision
from xai_explainer import explain_risk_decision
from fog_threshold_ledger import commit_with_threshold
from self_healing_orchestrator import execute_self_healing
from audit_chain import DB_PATH, verify_chain


def run_autonomous_pipeline(
    device_id: str,
    pod_name: str,
    temp_c: float,
    humidity_pct: float,
    req_rate: int = 2,
    power_mw: float = 145.0,
    cloned_chip: bool = False,
) -> dict:
    trace = {"device_id": device_id, "timestamp": datetime.now(timezone.utc).isoformat(), "stages": {}}

    # Stage 1: Hardware PUF & Post-Quantum ZKP Identity Verification
    puf = bidirectional_handshake(device_id, cloned_hardware=cloned_chip)
    zkp = zkp_prove_and_verify(device_id, forge_key=cloned_chip)
    trace["stages"]["1_cryptographic_identity"] = {"puf_ok": puf["authenticated"], "zkp_ok": zkp["zkp_verified"]}
    if not (puf["authenticated"] and zkp["zkp_verified"]):
        trace["final_verdict"] = "BLOCKED_AT_IDENTITY_LAYER"
        trace["audit_chain"] = verify_chain(DB_PATH)
        return trace

    # Stage 2: Anti-DoS, Side-Channel & Constant-Size Traffic Shield
    shield = inspect_and_pad_frame(device_id, {"temp": temp_c, "hum": humidity_pct}, req_rate, power_mw)
    trace["stages"]["2_traffic_shield"] = shield["status"]
    if shield["status"] != "FORWARDED_CONSTANT_SIZE_FRAME":
        trace["final_verdict"] = f"BLOCKED_BY_TRAFFIC_SHIELD ({shield['status']})"
        trace["audit_chain"] = verify_chain(DB_PATH)
        return trace

    # Stage 3: RPL Trust Routing & Risk-Tiered Segmentation Gateway
    topo = load_state()
    rpl_trust = topo["nodes"].get(device_id, {}).get("trust_score", 0.96)
    evaluate_parent_routing(topo, device_id)
    xai = explain_risk_decision(device_id, temp_c=temp_c, humidity_pct=humidity_pct, rpl_trust=rpl_trust, off_hours=False)
    risk_score = xai["predicted_risk_score"]
    twin = verify_against_digital_twin(device_id, observed_temp=temp_c, observed_humidity=humidity_pct)
    if not twin["physics_consistent"]:
        risk_score = max(risk_score, 88)
    seg = classify_segment(device_id, high_capability=False, risk_score=risk_score)
    trace["stages"]["3_routing_and_segment"] = {
        "rpl_trust": rpl_trust,
        "digital_twin_consistent": twin["physics_consistent"],
        "assigned_segment": seg["assigned_segment"],
        "risk_score": risk_score,
    }

    # Stage 4: Dynamic TBAC & PS-ABACS Privacy Gate
    env_risk = "HIGH" if risk_score >= 70 else ("MEDIUM" if risk_score >= 30 else "LOW")
    tbac = evaluate_tbac(device_id, "SUBMIT_TELEMETRY", env_risk=env_risk)
    privacy = evaluate_ps_abacs(device_id, "STANDARD_COLDCHAIN", social_trust=rpl_trust, reading_val=temp_c)
    trace["stages"]["4_access_and_privacy"] = {"tbac": tbac["decision"], "ps_abacs": privacy["decision"]}

    # Stage 5: DQN Autonomous Triage, Fog t-of-n Consensus & SOAR Remediation
    anomaly_prob = min(0.99, round(risk_score / 100.0, 2))
    dqn = triage_decision(device_id, risk_score=risk_score, anomaly_prob=anomaly_prob, uncertainty=0.10)
    fog = commit_with_threshold(device_id, {"temp_c": temp_c, "risk": risk_score}, compromised_nodes=[])

    if risk_score >= 70:
        soar_action = f"ENFORCED_{dqn['selected_action']} (Top XAI driver: {xai['primary_driver']})"
    else:
        heal = execute_self_healing("seg-iot", pod_name, device_id)
        soar_action = f"VERIFIED_SAFE_AND_KEY_ROTATED ({heal['new_session_key_fingerprint']})"

    trace["stages"]["5_ai_consensus_and_soar"] = {
        "dqn_action": dqn["selected_action"],
        "xai_top_driver": xai["primary_driver"],
        "fog_consensus": fog["consensus"],
        "soar_outcome": soar_action,
    }
    trace["final_verdict"] = "QUARANTINE_TRIGGERED" if risk_score >= 70 else "AUTHORIZED_AND_COMMITTED"
    trace["audit_chain"] = verify_chain(DB_PATH)
    return trace


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Unified Closed-Loop Zero Trust IoT Pipeline")
    p.add_argument("--device", default="quarantine-test-01")
    p.add_argument("--pod", default="quarantine-test")
    p.add_argument("--temp", type=float, default=4.1)
    p.add_argument("--humidity", type=float, default=62.0)
    p.add_argument("--rate", type=int, default=2)
    p.add_argument("--cloned", action="store_true")
    args = p.parse_args()
    print(json.dumps(run_autonomous_pipeline(args.device, args.pod, args.temp, args.humidity, args.rate, cloned_chip=args.cloned), indent=2))
