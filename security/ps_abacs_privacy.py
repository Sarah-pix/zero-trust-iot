import argparse
import hashlib
import json
import os
import random
from datetime import datetime, timezone
from audit_logger import record_security_event


def evaluate_ps_abacs(device_id: str, sensitivity: str, social_trust: float, reading_val: float) -> dict:
    # Randomized strategy: probabilistic noise injection & threshold trust check
    min_trust = 0.85 if sensitivity.upper() == "CRITICAL_HEALTH" else 0.65
    allowed = social_trust >= min_trust

    if not allowed:
        record_security_event(
            device_id,
            "HIGH",
            85,
            "PS_ABACS_PRIVACY_DENY",
            f"social_trust={social_trust} < {min_trust} for {sensitivity}",
        )
        return {
            "event": "ps_abacs_privacy_gate",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "device_id": device_id,
            "decision": "DENY",
            "reason": f"Insufficient physical-social trust ({social_trust} < {min_trust})",
        }

    # Secure Multi-Party / Randomized Differential Masking
    epsilon_noise = round(random.uniform(-0.15, 0.15), 3)
    masked_value = round(reading_val + epsilon_noise, 3)
    share_a = round(masked_value * 0.6, 3)
    share_b = round(masked_value - share_a, 3)
    session_key_id = hashlib.sha256(os.urandom(16)).hexdigest()[:12]

    record_security_event(
        device_id,
        "LOW",
        5,
        "PS_ABACS_PRIVACY_ALLOW",
        f"Randomized masking applied (key={session_key_id})",
    )
    return {
        "event": "ps_abacs_privacy_gate",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "device_id": device_id,
        "decision": "ALLOW_WITH_RANDOMIZED_PRIVACY",
        "social_trust": social_trust,
        "ephemeral_session_key": session_key_id,
        "mpc_shares": {"fog_share_a": share_a, "cloud_share_b": share_b},
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="PS-ABACS Privacy & Randomized Access Control")
    p.add_argument("--device", default="quarantine-test-01")
    p.add_argument("--sensitivity", default="CRITICAL_HEALTH")
    p.add_argument("--trust", type=float, default=0.92)
    p.add_argument("--value", type=float, default=4.0)
    args = p.parse_args()
    print(json.dumps(evaluate_ps_abacs(args.device, args.sensitivity, args.trust, args.value), indent=2))
