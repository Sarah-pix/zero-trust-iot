import argparse
import json
from datetime import datetime, timezone
from audit_logger import record_security_event

PROFILES = {
    "operator-saniya": {"role": "iot-maintainer", "usual_hours": range(8, 22), "baseline_risk": 10},
    "contractor-temp": {"role": "guest-auditor", "usual_hours": range(9, 18), "baseline_risk": 25},
}


def evaluate_iam_pam(principal: str, action: str, hour_of_day: int, departed: bool = False) -> dict:
    profile = PROFILES.get(principal, {"role": "unregistered", "usual_hours": range(0, 0), "baseline_risk": 90})

    # 3.1 Automated De-provisioning for departed or unregistered identities
    if departed or profile["role"] == "unregistered":
        record_security_event(principal, "HIGH", 90, "IAM_AUTO_DEPROVISIONED", "Account disabled & tokens revoked")
        return {
            "event": "ai_iam_pam_lifecycle",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "principal": principal,
            "decision": "DEPROVISIONED_AND_REVOKED",
            "reason": "Identity departed or unregistered; all group/role bindings stripped",
        }

    # 4.3 Behavioral PAM anomaly scoring
    off_hours = hour_of_day not in profile["usual_hours"]
    privileged_op = action in {"PRIVILEGE_ELEVATION", "POLICY_OVERRIDE", "ROOT_SHELL"}
    pam_risk = profile["baseline_risk"] + (45 if off_hours else 0) + (35 if privileged_op else 0)

    if pam_risk >= 70:
        decision = "BLOCK_AND_STEP_UP_PAM_REVIEW"
        severity = "HIGH"
    elif pam_risk >= 35:
        decision = "AUTO_PROVISION_SCOPED_JIT_LEAST_PRIVILEGE"
        severity = "MEDIUM"
    else:
        decision = "FRICTIONLESS_LEAST_PRIVILEGE_ALLOW"
        severity = "LOW"

    record_security_event(principal, severity, pam_risk, f"IAM_PAM_{decision}", f"hour={hour_of_day}, op={action}")
    return {
        "event": "ai_iam_pam_lifecycle",
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "principal": principal,
        "role": profile["role"],
        "pam_risk_score": pam_risk,
        "off_hours_anomaly": off_hours,
        "decision": decision,
    }


if __name__ == "__main__":
    p = argparse.ArgumentParser(description="AI-Driven IAM & Privileged Access Management (PAM)")
    p.add_argument("--user", default="operator-saniya")
    p.add_argument("--action", default="PRIVILEGE_ELEVATION")
    p.add_argument("--hour", type=int, default=3, help="Hour of day (0-23)")
    p.add_argument("--departed", action="store_true")
    args = p.parse_args()
    print(json.dumps(evaluate_iam_pam(args.user, args.action, args.hour, args.departed), indent=2))
