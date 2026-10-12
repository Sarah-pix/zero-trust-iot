
import unittest
from datetime import datetime, timezone

from zero_trust_policy import evaluate_access


class ZeroTrustPolicyTests(unittest.TestCase):
    def evaluate(
        self,
        verified=True,
        risk=0,
        segment="seg-iot",
        allowed=None,
        last_verified=None,
        assessment_available=True,
    ):
        return evaluate_access(
            device_id="iot-sensor-001",
            identity_verified=verified,
            risk_score=risk,
            requested_segment=segment,
            allowed_segments=allowed or ["seg-iot"],
            last_verified=last_verified,
            assessment_available=assessment_available,
        )

    def test_critical_risk_is_denied(self):
        self.assertEqual(self.evaluate(risk=85)["decision"], "DENY")

    def test_elevated_risk_is_restricted(self):
        self.assertEqual(self.evaluate(risk=40)["decision"], "RESTRICT")

    def test_invalid_risk_is_denied(self):
        self.assertEqual(self.evaluate(risk=101)["decision"], "DENY")

    def test_policy_does_not_modify_resources(self):
        result = self.evaluate(risk=40)
        self.assertFalse(result["policy_changed"])

    def test_risk_100_is_denied(self):
        self.assertEqual(self.evaluate(risk=100)["decision"], "DENY")

    def test_risk_39_is_allowed(self):
        self.assertEqual(self.evaluate(risk=39)["decision"], "ALLOW")

    def test_risk_40_is_restricted(self):
        self.assertEqual(self.evaluate(risk=40)["decision"], "RESTRICT")

    def test_risk_69_is_restricted(self):
        self.assertEqual(self.evaluate(risk=69)["decision"], "RESTRICT")

    def test_risk_70_is_denied(self):
        self.assertEqual(self.evaluate(risk=70)["decision"], "DENY")

    def test_stale_identity_is_denied(self):
        stale_time = "2000-01-01T00:00:00+00:00"
        result = self.evaluate(last_verified=stale_time)
        self.assertEqual(result["decision"], "DENY")
        self.assertIn("identity_verification_stale", result["reasons"])

    def test_unauthorized_segment_is_denied(self):
        self.assertEqual(
            self.evaluate(segment="seg-database")["decision"],
            "DENY",
        )

    def test_unverified_identity_is_denied(self):
        self.assertEqual(
            self.evaluate(verified=False)["decision"],
            "DENY",
        )

    def test_verified_low_risk_device_is_allowed(self):
        self.assertEqual(self.evaluate()["decision"], "ALLOW")

    def test_unavailable_assessment_is_denied(self):
        result = self.evaluate(assessment_available=False)

        self.assertEqual(result["decision"], "DENY")
        self.assertIn(
            "security_assessment_unavailable",
            result["reasons"],
        )
        self.assertFalse(result["policy_changed"])
        self.assertEqual(result["mode"], "READ_ONLY")


if __name__ == "__main__":
    unittest.main(verbosity=2)
