
import unittest

from fail_safe_policy import evaluate_access


class FailSafePolicyTests(unittest.TestCase):
    def test_missing_assessment_denies_access(self):
        result = evaluate_access(None)
        self.assertEqual(result["decision"], "DENY")
        self.assertEqual(
            result["reason"],
            "security_assessment_unavailable",
        )

    def test_verified_low_risk_assessment_allows_access(self):
        result = evaluate_access({
            "risk_score": 0,
            "risk_level": "LOW",
            "action": "ACCEPT",
        })
        self.assertEqual(result["decision"], "ALLOW")

    def test_high_risk_assessment_does_not_allow_access(self):
        result = evaluate_access({
            "risk_score": 40,
            "risk_level": "HIGH",
            "action": "RESTRICT",
        })
        self.assertEqual(result["decision"], "DENY")

    def test_explicit_deny_is_preserved(self):
        result = evaluate_access({
            "risk_score": 80,
            "risk_level": "HIGH",
            "action": "DENY",
        })
        self.assertEqual(result["decision"], "DENY")
        self.assertEqual(result["reason"], "security_policy_denied")

    def test_invalid_assessment_denies_access(self):
        result = evaluate_access({
            "risk_score": 150,
            "risk_level": "LOW",
            "action": "ACCEPT",
        })
        self.assertEqual(result["decision"], "DENY")
        self.assertEqual(
            result["reason"],
            "invalid_security_assessment",
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
