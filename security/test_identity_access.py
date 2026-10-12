import unittest
from datetime import datetime, timezone

from device_identity import ChallengeManager, sign_challenge
from identity_access import evaluate_authenticated_access


class IdentityAccessTests(unittest.TestCase):
    def setUp(self):
        self.manager = ChallengeManager()
        self.device_id = "iot-test-01"
        self.secret_key = b"A" * 32
        self.challenge = self.manager.issue(self.device_id)
        self.response = sign_challenge(
            self.device_id, self.challenge, self.secret_key
        )
        self.common = {
            "manager": self.manager,
            "device_id": self.device_id,
            "challenge": self.challenge,
            "secret_key": self.secret_key,
            "risk_score": 10,
            "requested_segment": "seg-iot",
            "allowed_segments": ["seg-iot"],
            "last_verified": datetime.now(timezone.utc).isoformat(),
        }

    def test_valid_identity_and_low_risk_are_allowed(self):
        result = evaluate_authenticated_access(
            **self.common, response=self.response
        )
        self.assertEqual(result["decision"], "ALLOW")

    def test_invalid_response_is_denied(self):
        result = evaluate_authenticated_access(
            **self.common, response="0" * 64
        )
        self.assertEqual(result["decision"], "DENY")
        self.assertIn("identity_not_verified", result["reasons"])

    def test_replayed_challenge_is_denied(self):
        first = evaluate_authenticated_access(
            **self.common, response=self.response
        )
        second = evaluate_authenticated_access(
            **self.common, response=self.response
        )
        self.assertEqual(first["decision"], "ALLOW")
        self.assertEqual(second["decision"], "DENY")

    def test_unavailable_assessment_is_denied(self):
        result = evaluate_authenticated_access(
            **self.common,
            response=self.response,
            assessment_available=False,
        )
        self.assertEqual(result["decision"], "DENY")

    def test_modified_payload_is_denied(self):
        challenge = self.manager.issue(self.device_id)
        payload = {"device_id": self.device_id, "temperature_c": 25.0}
        response = sign_challenge(
            self.device_id, challenge, self.secret_key, payload=payload
        )
        result = evaluate_authenticated_access(
            **{**self.common, "challenge": challenge},
            response=response,
            payload={**payload, "temperature_c": 99.0},
        )
        self.assertEqual(result["decision"], "DENY")
        self.assertIn("identity_not_verified", result["reasons"])

    def test_high_risk_is_denied_even_with_valid_identity(self):
        result = evaluate_authenticated_access(
            **{**self.common, "risk_score": 85},
            response=self.response,
        )
        self.assertEqual(result["decision"], "DENY")


if __name__ == "__main__":
    unittest.main()
