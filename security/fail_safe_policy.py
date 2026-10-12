
"""
Fail-safe authorization policy.

This module makes a local authorization decision only.
It does not modify Kubernetes resources or quarantine devices.
"""


def evaluate_access(assessment):
    """
    Deny access if the security assessment is missing or invalid.

    Expected assessment fields:
      - risk_score: integer from 0 to 100
      - risk_level: LOW, MEDIUM, or HIGH
      - action: ACCEPT, RESTRICT, or DENY
    """
    if not isinstance(assessment, dict):
        return {
            "decision": "DENY",
            "reason": "security_assessment_unavailable",
        }

    score = assessment.get("risk_score")
    risk_level = assessment.get("risk_level")
    action = assessment.get("action")

    # Reject malformed or unverified assessments.
    if (
        isinstance(score, bool)
        or not isinstance(score, int)
        or not 0 <= score <= 100
        or risk_level not in {"LOW", "MEDIUM", "HIGH"}
        or action not in {"ACCEPT", "RESTRICT", "DENY"}
    ):
        return {
            "decision": "DENY",
            "reason": "invalid_security_assessment",
        }

    # Never authorize access if the monitor says DENY.
    if action == "DENY":
        return {
            "decision": "DENY",
            "reason": "security_policy_denied",
        }

    # Only a low-risk assessment with ACCEPT permits access.
    if score < 20 and risk_level == "LOW" and action == "ACCEPT":
        return {
            "decision": "ALLOW",
            "reason": "verified_low_risk_assessment",
        }

    # Higher risk or inconsistent fields must not be allowed.
    return {
        "decision": "DENY",
        "reason": "assessment_does_not_meet_allow_policy",
    }
