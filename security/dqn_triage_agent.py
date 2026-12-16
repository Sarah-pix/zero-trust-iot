import argparse
import json
from datetime import datetime, timezone
from audit_logger import record_security_event

ACTIONS = ["0:MONITOR", "1:RATE_LIMIT", "2:SHADOW_HONEYPOT", "3:FULL_QUARANTINE"]


def q_values(risk_score: int, anomaly_prob: float) -> list[float]:
    r = risk_score / 100.0
    return [
        round(1.0 - r, 3),
        round(0.6 * r + 0.2 * (1 - abs(r - 0.45)), 3),
        round(0.75 * r if 0.45 <= r < 0.80 else 0.25 * r, 3),
        round(1.15 * r * anomaly_prob, 3),
    ]


def triage_decision(device_id: str, risk_score: int, anomaly_prob: float, uncertainty: float) -> dict:
    qs = q_values(risk_score, anomaly_prob)
    best_idx = max(range(len(qs)), key=lambda i: qs[i])
    chosen_action = ACTIONS[best_idx]
    governance_override = False

    # NIST AI RMF Guardrail: deterministic safe fallback when epistemic uncertainty is high
    if uncertainty > 0.35:
        governance_override = True
        chosen_action = "1:RATE_LIMIT" if risk_score < 75 else "3:FULL_QUARANTINE"

    result = {
        "event": "dlcd_zt_dqn_triage",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "device_id": device_id,
        "risk_score": risk_score,
        "anomaly_probability": anomaly_prob,
        "uncertainty": uncertainty,
        "q_values": dict(zip(ACTIONS, qs)),
        "selected_action": chosen_action,
        "nist_ai_rmf_fallback_triggered": governance_override,
    }
    record_security_event(
        device_id,
        "HIGH" if risk_score >= 70 else ("MEDIUM" if risk_score >= 35 else "LOW"),
        risk_score,
        f"DQN_TRIAGE_{chosen_action.split(':')[1]}",
        f"uncertainty={uncertainty}, fallback={governance_override}",
    )
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="DQN Triage Agent with NIST AI RMF Governance")
    p.add_argument("--device", default="quarantine-test-01")
    p.add_argument("--risk", type=int, default=88)
    p.add_argument("--prob", type=float, default=0.94)
    p.add_argument("--uncertainty", type=float, default=0.12)
    args = p.parse_args()
    print(json.dumps(triage_decision(args.device, args.risk, args.prob, args.uncertainty), indent=2))
