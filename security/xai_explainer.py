import argparse
import json
from datetime import datetime, timezone
from audit_logger import record_security_event


def explain_risk_decision(
    device_id: str,
    temp_c: float = 42.5,
    humidity_pct: float = 60.0,
    rpl_trust: float = 0.42,
    off_hours: bool = True,
) -> dict:
    # Baseline cold-chain normal: temp ~ 4.0C, humidity ~ 62%, rpl_trust >= 0.85
    contrib_temp = min(50.0, round(abs(temp_c - 4.0) * 1.3, 1))
    contrib_rpl = min(30.0, round(max(0.0, 0.85 - rpl_trust) * 65.0, 1))
    contrib_hum = 12.0 if humidity_pct in (0.0, 100.0) else round(abs(humidity_pct - 62.0) * 0.2, 1)
    contrib_time = 15.0 if off_hours else 0.0

    total_risk = min(100, int(round(contrib_temp + contrib_rpl + contrib_hum + contrib_time)))
    attributions = {
        "temperature_deviation_c": contrib_temp,
        "rpl_routing_trust_drop": contrib_rpl,
        "humidity_sensor_drift": contrib_hum,
        "off_hours_behavioral_context": contrib_time,
    }
    top_driver = max(attributions, key=attributions.get)

    counterfactuals = []
    if contrib_temp > 10:
        counterfactuals.append(f"Stabilize temperature from {temp_c}°C back within [2.0°C, 6.0°C]")
    if contrib_rpl > 5:
        counterfactuals.append(f"Restore RPL forwarding trust from {rpl_trust} to >= 0.85")
    if contrib_time > 0:
        counterfactuals.append("Re-authenticate via step-up TOTP MFA during off-hours window")

    report = {
        "event": "xai_risk_explanation",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "device_id": device_id,
        "predicted_risk_score": total_risk,
        "decision": "QUARANTINE_AND_DENY" if total_risk >= 70 else "ALLOW_MONITORED",
        "primary_driver": top_driver,
        "feature_contributions": attributions,
        "counterfactual_remediation": counterfactuals,
    }
    record_security_event(
        device_id,
        "HIGH" if total_risk >= 70 else "LOW",
        total_risk,
        "XAI_EXPLANATION_GENERATED",
        f"Top driver={top_driver} ({attributions[top_driver]} pts)",
    )
    return report


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="Explainable AI (XAI) Risk Attribution Engine")
    p.add_argument("--device", default="quarantine-test-01")
    p.add_argument("--temp", type=float, default=42.5)
    p.add_argument("--rpl-trust", type=float, default=0.42)
    args = p.parse_args()
    print(json.dumps(explain_risk_decision(args.device, temp_c=args.temp, rpl_trust=args.rpl_trust), indent=2))
