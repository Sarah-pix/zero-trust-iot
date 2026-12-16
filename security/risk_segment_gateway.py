import argparse
import json
from datetime import datetime, timezone
from audit_logger import record_security_event


def classify_segment(device_id: str, high_capability: bool, risk_score: int) -> dict:
    if risk_score >= 70:
        tier = "HHH-High-Risk-Segment"
        policy = "ISOLATE_AND_INSPECT_ALL_PACKETS"
    elif risk_score >= 30 or not high_capability:
        tier = "HLH-Medium-Risk-Segment"
        policy = "RATE_LIMIT_AND_DEEP_TELEMETRY_INSPECTION"
    else:
        tier = "LLL-Low-Risk-Segment"
        policy = "STANDARD_ZERO_TRUST_MTLS_FLOW"

    decision = {
        "event": "segmentation_gateway_routing",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "device_id": device_id,
        "capability": "HIGH" if high_capability else "CONSTRAINED",
        "risk_score": risk_score,
        "assigned_segment": tier,
        "enforcement_policy": policy,
    }
    record_security_event(
        device_id,
        "HIGH" if risk_score >= 70 else ("MEDIUM" if risk_score >= 30 else "LOW"),
        risk_score,
        f"SG_ROUTE_{tier.split('-')[0]}",
        policy,
    )
    return decision


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Risk-Based Segmentation Gateway (HHH/HLH/LLL)")
    p.add_argument("--device", default="quarantine-test-01")
    p.add_argument("--high-cap", action="store_true")
    p.add_argument("--risk-score", type=int, default=15)
    args = p.parse_args()
    print(json.dumps(classify_segment(args.device, args.high_cap, args.risk_score), indent=2))
