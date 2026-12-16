
"""Read-only Zero Trust access policy evaluation."""

from datetime import datetime, timezone


def evaluate_access(
    device_id,
    identity_verified,
    risk_score,
    requested_segment,
    allowed_segments,
    last_verified=None,
    assessment_available=True,
    ai_anomaly_score=0.0,
    recent_high_risk_count=0,
    is_quarantined=False,
):
    """Return an access decision without changing Kubernetes resources."""

    reasons = []

    # Fail closed when security verification is unavailable.
    if assessment_available is not True:
        return {
            "device_id": device_id,
            "decision": "DENY",
            "reasons": ["security_assessment_unavailable"],
            "policy_changed": False,
            "mode": "READ_ONLY",
        }

    # Validate device identity.
    if not isinstance(device_id, str) or not device_id.strip():
        return {
            "decision": "DENY",
            "reasons": ["invalid_device_identity"],
            "policy_changed": False,
            "mode": "READ_ONLY",
        }

    # Identity must be explicitly verified.
    if identity_verified is not True:
        return {
            "device_id": device_id,
            "decision": "DENY",
            "reasons": ["identity_not_verified"],
            "policy_changed": False,
            "mode": "READ_ONLY",
        }

    # Validate the risk score.
    if (
        not isinstance(risk_score, (int, float))
        or isinstance(risk_score, bool)
    ):
        return {
            "device_id": device_id,
            "decision": "DENY",
            "reasons": ["invalid_risk_score"],
            "policy_changed": False,
            "mode": "READ_ONLY",
        }

    if not 0 <= risk_score <= 100:
        return {
            "device_id": device_id,
            "decision": "DENY",
            "reasons": ["risk_score_out_of_range"],
            "policy_changed": False,
            "mode": "READ_ONLY",
        }

    # Check whether identity verification is still fresh.
    if last_verified is not None:
        try:
            verified_at = datetime.fromisoformat(last_verified)

            if verified_at.tzinfo is None:
                raise ValueError("timezone_missing")

            age_seconds = (
                datetime.now(timezone.utc)
                - verified_at.astimezone(timezone.utc)
            ).total_seconds()

            if age_seconds > 300 or age_seconds < -30:
                reasons.append("identity_verification_stale")

        except (ValueError, TypeError):
            reasons.append("identity_verification_invalid")

    if reasons:
        return {
            "device_id": device_id,
            "decision": "DENY",
            "reasons": reasons,
            "policy_changed": False,
            "mode": "READ_ONLY",
        }

    # Validate the requested network segment.
    if (
        not isinstance(allowed_segments, (list, tuple, set))
        or not isinstance(requested_segment, str)
        or requested_segment not in allowed_segments
    ):
        return {
            "device_id": device_id,
            "requested_segment": requested_segment,
            "decision": "DENY",
            "reasons": ["segment_not_authorized"],
            "policy_changed": False,
            "mode": "READ_ONLY",
        }

    # Dynamic Zero Trust context evaluation
    ai_penalty = 0
    if isinstance(ai_anomaly_score, (int, float)) and not isinstance(ai_anomaly_score, bool):
        clamped_ai = max(0.0, min(1.0, float(ai_anomaly_score)))
        ai_penalty = int(round(clamped_ai * 25))

    history_penalty = 0
    if isinstance(recent_high_risk_count, int) and not isinstance(recent_high_risk_count, bool):
        history_penalty = min(30, max(0, recent_high_risk_count) * 10)

    trust_score = max(0, min(100, 100 - int(risk_score) - ai_penalty - history_penalty))

    if is_quarantined:
        trust_score = 0
        decision = "DENY"
        reasons.append("device_currently_quarantined")
    elif risk_score >= 70:
        decision = "DENY"
        reasons.append("risk_critical")
    elif risk_score >= 40:
        decision = "RESTRICT"
        reasons.append("risk_elevated")
    elif trust_score < 60:
        decision = "RESTRICT"
        reasons.append("dynamic_trust_degraded")
    else:
        decision = "ALLOW"
        reasons.append("identity_and_segment_approved")

    if ai_penalty >= 15:
        reasons.append("ai_behavioral_drift_penalty")
    if history_penalty >= 10:
        reasons.append("repeat_high_risk_history")

    if decision == "DENY":
        recommended_action = "TRIGGER_QUARANTINE"
    elif decision == "RESTRICT":
        recommended_action = "STEP_UP_CHALLENGE" if ai_penalty >= 15 else "RATE_LIMIT_SEGMENT"
    else:
        recommended_action = "ALLOW_FULL_ACCESS"

    return {
        "device_id": device_id,
        "requested_segment": requested_segment,
        "risk_score": risk_score,
        "trust_score": trust_score,
        "decision": decision,
        "recommended_action": recommended_action,
        "reasons": reasons,
        "policy_changed": False,
        "mode": "READ_ONLY",
    }


if __name__ == "__main__":
    import json

    now = datetime.now(timezone.utc).isoformat()

    examples = [
        ("iot-sensor-001", True, 0, "seg-iot"),
        ("quarantine-test-01", True, 40, "seg-iot"),
        ("unknown-device", False, 10, "seg-iot"),
        ("iot-sensor-001", True, 85, "seg-iot"),
        ("iot-sensor-001", True, 5, "seg-database"),
    ]

    for device_id, verified, risk, segment in examples:
        result = evaluate_access(
            device_id=device_id,
            identity_verified=verified,
            risk_score=risk,
            requested_segment=segment,
            allowed_segments=["seg-iot"],
            last_verified=now,
        )
        print(json.dumps(result))

    # Demonstrate fail-safe behavior without changing resources.
    fail_safe_result = evaluate_access(
        device_id="iot-sensor-001",
        identity_verified=True,
        risk_score=0,
        requested_segment="seg-iot",
        allowed_segments=["seg-iot"],
        last_verified=now,
        assessment_available=False,
    )
    print(json.dumps(fail_safe_result))
