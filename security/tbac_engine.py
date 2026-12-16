import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from audit_logger import record_security_event

RPL_STATE = Path(__file__).with_name("rpl_topology_state.json")

BASE_THRESHOLDS = {
    "READ_TELEMETRY": 0.50,
    "SUBMIT_TELEMETRY": 0.65,
    "CROSS_SEGMENT_ACCESS": 0.80,
    "FIRMWARE_UPDATE": 0.90,
}

RISK_MULTIPLIER = {"LOW": 0.0, "MEDIUM": 0.10, "HIGH": 0.25}


def get_device_trust(device_id: str) -> float:
    if RPL_STATE.exists():
        nodes = json.loads(RPL_STATE.read_text()).get("nodes", {})
        if device_id in nodes:
            return float(nodes[device_id].get("trust_score", 0.85))
    return 0.85


def evaluate_tbac(device_id: str, permission: str, env_risk: str = "LOW") -> dict:
    trust_T = get_device_trust(device_id)
    base_mu = BASE_THRESHOLDS.get(permission, 0.75)
    dynamic_mu = min(0.99, round(base_mu + RISK_MULTIPLIER.get(env_risk.upper(), 0.15), 3))
    authorized = trust_T >= dynamic_mu

    decision = {
        "event": "tbac_authorization",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "device_id": device_id,
        "permission": permission,
        "env_risk": env_risk.upper(),
        "trust_score_T": trust_T,
        "dynamic_threshold_mu": dynamic_mu,
        "decision": "ALLOW" if authorized else "DENY",
    }
    record_security_event(
        device_id,
        env_risk.upper(),
        10 if authorized else 80,
        f"TBAC_{decision['decision']}_{permission}",
        f"T={trust_T} vs mu_tt={dynamic_mu}",
    )
    return decision


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Dynamic Trust-Based Access Control (TBAC)")
    p.add_argument("--device", default="quarantine-test-01")
    p.add_argument("--perm", default="CROSS_SEGMENT_ACCESS")
    p.add_argument("--risk", default="LOW", choices=["LOW", "MEDIUM", "HIGH"])
    args = p.parse_args()
    print(json.dumps(evaluate_tbac(args.device, args.perm, args.risk), indent=2))
